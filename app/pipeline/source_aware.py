#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import textwrap
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:
    raise SystemExit("缺少依赖 PyYAML") from exc

class StrictBoolLoader(yaml.SafeLoader):
    """YAML Loader：仅 true/false 解析为 bool，避免 off/on 被误转。"""

StrictBoolLoader.yaml_implicit_resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)
for first, mappings in list(StrictBoolLoader.yaml_implicit_resolvers.items()):
    StrictBoolLoader.yaml_implicit_resolvers[first] = [
        (tag, regexp) for tag, regexp in mappings if tag != "tag:yaml.org,2002:bool"
    ]
STRICT_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
for first in "tTfF":
    StrictBoolLoader.add_implicit_resolver("tag:yaml.org,2002:bool", STRICT_BOOL_RE, [first])

SINGBOX_NON_PROXY_TYPES = {
    "direct","block","dns","selector","urltest","url-test","fallback","loadbalance","load-balance",
    "logical","reject","route","default","mixed","tun","shadowsocks-inbound","socks","http"
}

import base64
import hashlib
import zlib
import os
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

MIHOMO_PROXY_TYPES = {
    "http", "socks", "socks5", "ss", "shadowsocks", "ssr", "snell",
    "vmess", "vless", "trojan", "nexo", "anytls", "mieru", "sudoku",
    "hysteria", "hysteria2", "hy2", "tuic", "shadowquic", "wireguard",
    "tailscale", "ssh", "masque", "trusttunnel", "zerotier", "openvpn",
}

_EXTRA_PROXY_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,63}$")


def allowed_proxy_types() -> set[str]:
    """Return built-in proxy types plus optional NQ_EXTRA_PROXY_TYPES allowlist."""
    raw = os.environ.get("NQ_EXTRA_PROXY_TYPES", "")
    if not raw or not raw.strip():
        return set(MIHOMO_PROXY_TYPES)
    extra = set()
    for token in re.split(r"[,;\s]+", raw.strip()):
        kind = token.strip().lower()
        if kind and _EXTRA_PROXY_TYPE_RE.fullmatch(kind) and kind not in SINGBOX_NON_PROXY_TYPES:
            extra.add(kind)
    return MIHOMO_PROXY_TYPES | extra

TYPE_ALIASES = {
    "shadowsocks": "ss",
    "socks": "socks5",
    "hy2": "hysteria2",
}

TRUE_VALUES = {"1", "true", "yes", "on"}
FALSE_VALUES = {"0", "false", "no", "off", ""}

@dataclass
class InputIssue:
    code: str
    message: str
    source_index: int | None = None
    severity: str = "warning"

    def as_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.source_index is not None:
            value["source_index"] = self.source_index
        return value

@dataclass
class InputReport:
    valid: list[dict[str, Any]] = field(default_factory=list)
    issues: list[InputIssue] = field(default_factory=list)
    source_kind: str = "raw"
    format_kinds: list[str] = field(default_factory=list)
    # candidate_count = 成功提取为“节点候选”的数量；在任何结构校验/去重前统计。
    # 节点整理属于非破坏性整理器：凭据内容（例如 UUID）不做真实性/格式合法性判断。
    candidate_count: int = 0
    rejected_count: int = 0
    rejected_by_code: dict[str, int] = field(default_factory=dict)
    # duplicate_count 保留原语义：本阶段实际删除的重复数量。新版 SourceAware 不提前删除，因此恒为 0。
    # duplicate_candidate_count 仅统计“检测到重复候选”，真正删除发生在名称过滤之后。
    duplicate_count: int = 0
    duplicate_candidate_count: int = 0
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    http_status: int | None = None
    http_version: str | None = None
    final_url: str | None = None

    def add_issue(
        self,
        code: str,
        message: str,
        source_index: int | None = None,
        severity: str = "warning",
    ) -> None:
        self.issues.append(InputIssue(code, message, source_index, severity))

    def add_format(self, value: str) -> None:
        if value and value not in self.format_kinds:
            self.format_kinds.append(value)

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate_count": self.candidate_count,
            "valid_count": len(self.valid),
            "rejected_count": self.rejected_count,
            "rejected_by_code": dict(self.rejected_by_code),
            "issues": [issue.as_dict() for issue in self.issues],
            "source_kind": self.source_kind,
            "format_kinds": list(self.format_kinds),
            "duplicate_count": self.duplicate_count,
            "duplicate_candidate_count": self.duplicate_candidate_count,
            "duplicates": list(self.duplicates),
            "http_status": self.http_status,
            "http_version": self.http_version,
            "final_url": self.final_url,
        }

def _normalized_text(text: str) -> str:
    if text is None:
        return ""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    return textwrap.dedent(normalized).strip()

def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in TRUE_VALUES

def _first(query: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = query.get(key)
        if values:
            return str(values[0])
    return default

def _all(query: dict[str, list[str]], *keys: str) -> list[str]:
    output: list[str] = []
    for key in keys:
        output.extend(str(value) for value in query.get(key, []))
    return output

def _split_csv(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in str(value or "").split(",") if item.strip()]

def _b64_decode_text(value: str) -> str | None:
    compact = re.sub(r"\s+", "", value or "")
    if len(compact) < 8 or re.search(r"[^A-Za-z0-9_+/=-]", compact):
        return None
    padded = compact + "=" * (-len(compact) % 4)
    decoded_bytes: bytes | None = None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded_bytes = decoder(padded)
            break
        except Exception:
            continue
    if not decoded_bytes:
        return None
    try:
        decoded = decoded_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    decoded = _normalized_text(decoded)
    if not decoded or decoded == _normalized_text(value):
        return None
    printable = sum(char.isprintable() or char in "\n\t" for char in decoded)
    if printable / max(1, len(decoded)) < 0.9:
        return None
    return decoded

def _strip_wrapping_quotes(value: str) -> str:
    text = value.strip().rstrip(",")
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1].strip()
    return text

def _safe_url(value: str) -> str:
    """Return enough origin information for diagnosis without leaking tokens."""
    try:
        parsed = urlsplit(value)
        parsed_port = parsed.port
    except ValueError:
        return "<订阅地址>"
    host = parsed.hostname or "订阅地址"
    port = f":{parsed_port}" if parsed_port else ""
    return f"{parsed.scheme}://{host}{port}/…"

def _redact_urls(value: str) -> str:
    return re.sub(r"https?://[^\s'\"<>]+", lambda match: _safe_url(match.group(0)), str(value))

def _url_parts(uri: str, default_port: int | None = None) -> tuple[Any, dict[str, list[str]], str, int, str, str]:
    parsed = urlsplit(uri)
    query = parse_qs(parsed.query, keep_blank_values=True)
    host = parsed.hostname or ""
    if not host:
        raise ValueError("节点缺少 server")
    try:
        port = parsed.port
    except ValueError:
        
        authority = parsed.netloc.rsplit("@", 1)[-1]
        port_text = authority.rsplit(":", 1)[-1]
        match = re.search(r"\d+", port_text)
        port = int(match.group(0)) if match else None
    if port is None:
        candidate = _first(query, "port")
        port = int(candidate) if candidate.isdigit() else default_port
    if port is None:
        raise ValueError("节点缺少 port")
    userinfo = ""
    if "@" in parsed.netloc:
        userinfo = unquote(parsed.netloc.rsplit("@", 1)[0])
    elif parsed.username is not None:
        userinfo = unquote(parsed.username)
    name = unquote(parsed.fragment or "").strip()
    return parsed, query, host, int(port), userinfo, name

def _transport_fields(query: dict[str, list[str]], parsed_path: str = "") -> dict[str, Any]:
    network = _first(query, "type", "net", "network", default="tcp").lower() or "tcp"
    if network == "raw":
        network = "tcp"
    result: dict[str, Any] = {"network": network}
    path = unquote(_first(query, "path", default=parsed_path or ""))
    host = unquote(_first(query, "host"))

    if network in {"ws", "websocket"}:
        options: dict[str, Any] = {"path": path or "/"}
        if host:
            options["headers"] = {"Host": host}
        early = _first(query, "ed", "maxEarlyData", "max-early-data")
        if early.isdigit():
            options["max-early-data"] = int(early)
        early_header = _first(query, "eh", "earlyDataHeaderName", "early-data-header-name")
        if early_header:
            options["early-data-header-name"] = early_header
        result["ws-opts"] = options
    elif network == "grpc":
        service = _first(query, "serviceName", "service-name", "service_name") or path.lstrip("/")
        result["grpc-opts"] = {"grpc-service-name": service} if service else {}
    elif network in {"http", "h2"}:
        key = "h2-opts" if network == "h2" else "http-opts"
        options = {}
        if host:
            options["host"] = [host]
        if path:
            options["path"] = path if network == "h2" else [path]
        result[key] = options
    elif network in {"xhttp", "splithttp"}:
        result["network"] = "xhttp"
        options = {}
        if path:
            options["path"] = path
        if host:
            options["host"] = host
        mode = _first(query, "mode")
        if mode:
            options["mode"] = mode
        result["xhttp-opts"] = options
    elif network in {"mkcp", "kcp"}:
        result["network"] = "mkcp"
        result["mkcp-opts"] = {
            key: value for key, value in {
                "seed": _first(query, "seed"),
                "header-type": _first(query, "headerType", "header-type"),
            }.items() if value
        }
    elif network == "mekya":
        result["mekya-opts"] = {
            key: value for key, value in {
                "url": _first(query, "url"),
                "h2-pool-size": _first(query, "h2PoolSize", "h2-pool-size"),
            }.items() if value
        }
    elif network in {"httpupgrade", "http-upgrade"}:
        result["network"] = "httpupgrade"
        result["http-upgrade-opts"] = {
            key: value for key, value in {"path": path or "/", "host": host}.items() if value
        }
    return result

def _security_fields(query: dict[str, list[str]], protocol: str) -> dict[str, Any]:
    security = _first(query, "security", "tls", default="").lower()
    result: dict[str, Any] = {}
    if security in {"tls", "reality", "xtls"} or protocol in {"trojan", "anytls"}:
        result["tls"] = True
    sni = _first(query, "sni", "servername", "server-name", "peer")
    if sni:
        result["servername"] = sni
    alpn = _split_csv(_first(query, "alpn"))
    if alpn:
        result["alpn"] = alpn
    insecure = _first(query, "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify")
    if insecure:
        result["skip-cert-verify"] = _truthy(insecure)
    fingerprint = _first(query, "fp", "fingerprint", "client-fingerprint")
    if fingerprint:
        result["client-fingerprint"] = fingerprint

    if security == "reality" or _first(query, "pbk", "public-key"):
        reality = {
            "public-key": _first(query, "pbk", "public-key"),
            "short-id": _first(query, "sid", "short-id"),
            "fingerprint": fingerprint or "chrome",
        }
        result["reality-opts"] = {key: value for key, value in reality.items() if value != ""}
        result["tls"] = True
    ech = _all(query, "ech")
    if ech:
        result["ech-opts"] = {
            "enable": True,
            "config": ech[0] if len(ech) == 1 else ech,
        }
    option_aliases = {
        "shadowtls": "shadow-tls-opts",
        "shadow-tls": "shadow-tls-opts",
        "restls": "restls-opts",
        "jls": "jls-opts",
        "tlsmirror": "tlsmirror-opts",
    }
    if security in option_aliases:
        result["tls"] = True
        result[option_aliases[security]] = {
            key: values[0] if len(values) == 1 else list(values)
            for key, values in query.items()
            if key not in {"security", "type", "net", "network"}
        }
    return result

def parse_ss_uri(uri: str, index: int) -> dict[str, Any]:
    body = uri[len("ss://"):]
    name = f"ss-{index}"
    if "#" in body:
        body, fragment = body.split("#", 1)
        name = unquote(fragment).strip() or name
    query: dict[str, list[str]] = {}
    if "?" in body:
        body, query_text = body.split("?", 1)
        query = parse_qs(query_text, keep_blank_values=True)

    userinfo = ""
    server_part = ""
    if "@" in body:
        raw_userinfo, server_part = body.rsplit("@", 1)
        decoded = _b64_decode_text(raw_userinfo)
        userinfo = decoded if decoded and ":" in decoded else unquote(raw_userinfo)
    else:
        decoded = _b64_decode_text(body)
        if decoded and "@" in decoded:
            userinfo, server_part = decoded.rsplit("@", 1)
    if ":" not in userinfo or not server_part:
        raise ValueError("ss:// 缺少 method:password@server:port")
    cipher, password = userinfo.split(":", 1)
    if server_part.startswith("["):
        match = re.match(r"^\[(.+)]:(\d+)$", server_part)
        if not match:
            raise ValueError("ss:// IPv6 地址格式错误")
        server, port_text = match.group(1), match.group(2)
    else:
        server, separator, port_text = server_part.rpartition(":")
        if not separator:
            raise ValueError("ss:// 缺少端口")
    item: dict[str, Any] = {
        "name": name,
        "type": "ss",
        "server": unquote(server).strip(),
        "port": int(port_text),
        "cipher": unquote(cipher),
        "password": unquote(password),
    }
    plugin_spec = unquote(_first(query, "plugin"))
    if plugin_spec:
        plugin, separator, options = plugin_spec.partition(";")
        item["plugin"] = plugin
        if separator and options:
            item["plugin-opts"] = options
    return item

def _vmess_json_to_proxy(data: dict[str, Any], index: int) -> dict[str, Any]:
    item: dict[str, Any] = copy.deepcopy(data)
    aliases = {
        "ps": "name", "add": "server", "id": "uuid", "aid": "alterId",
        "scy": "cipher", "net": "network",
    }
    for old, new in aliases.items():
        if new not in item and old in item:
            item[new] = item[old]
    item["name"] = str(item.get("name") or f"vmess-{index}")
    item["type"] = "vmess"
    item["port"] = int(item.get("port") or 0)
    item["alterId"] = int(item.get("alterId") or 0)
    item["cipher"] = str(item.get("cipher") or "auto")
    network = str(item.get("network") or "tcp").lower()
    query: dict[str, list[str]] = {
        "type": [network],
        "path": [str(item.get("path") or "")],
        "host": [str(item.get("host") or "")],
        "serviceName": [str(item.get("serviceName") or "")],
    }
    item.update(_transport_fields(query))
    tls_value = str(item.get("tls") or "").lower()
    if tls_value not in FALSE_VALUES and tls_value != "none":
        item["tls"] = True
    if item.get("sni") and not item.get("servername"):
        item["servername"] = item["sni"]
    if item.get("fp") and not item.get("client-fingerprint"):
        item["client-fingerprint"] = item["fp"]
    return item

def parse_vmess_uri(uri: str, index: int) -> dict[str, Any]:
    payload = uri[len("vmess://"):]
    decoded = _b64_decode_text(payload)
    if decoded:
        try:
            value = json.loads(decoded)
        except json.JSONDecodeError:
            value = None
        if isinstance(value, dict):
            return _vmess_json_to_proxy(value, index)

    parsed, query, host, port, userinfo, name = _url_parts(uri)
    uuid_value = unquote(userinfo.split(":", 1)[0])
    if not uuid_value:
        raise ValueError("vmess:// authority 变体缺少 UUID")
    item: dict[str, Any] = {
        "name": name or f"vmess-{index}",
        "type": "vmess",
        "server": host,
        "port": port,
        "uuid": uuid_value,
        "alterId": int(_first(query, "aid", "alterId", default="0") or 0),
        "cipher": _first(query, "scy", "cipher", default="auto") or "auto",
    }
    item.update(_transport_fields(query, parsed.path))
    item.update(_security_fields(query, "vmess"))
    return item

def _parse_v2ray_authority_uri(uri: str, index: int, protocol: str) -> dict[str, Any]:
    parsed, query, host, port, userinfo, name = _url_parts(uri)
    credential = unquote(userinfo)
    if not credential:
        raise ValueError(f"{protocol}:// 缺少认证字段")
    item: dict[str, Any] = {
        "name": name or f"{protocol}-{index}",
        "type": protocol,
        "server": host,
        "port": port,
    }
    if protocol == "vless":
        item["uuid"] = credential
        flow = _first(query, "flow")
        if flow:
            item["flow"] = flow
    else:
        item["password"] = credential
    item.update(_transport_fields(query, parsed.path))
    item.update(_security_fields(query, protocol))
    return item

def parse_vless_uri(uri: str, index: int) -> dict[str, Any]:
    return _parse_v2ray_authority_uri(uri, index, "vless")

def parse_trojan_uri(uri: str, index: int) -> dict[str, Any]:
    return _parse_v2ray_authority_uri(uri, index, "trojan")

def parse_hysteria1_uri(uri: str, index: int) -> dict[str, Any]:
    _parsed, query, host, port, userinfo, name = _url_parts(uri, 443)
    auth = _first(query, "auth", "auth-str", "auth_str") or userinfo
    item: dict[str, Any] = {
        "name": name or f"hysteria-{index}",
        "type": "hysteria",
        "server": host,
        "port": port,
    }
    if auth:
        item["auth-str"] = auth
    sni = _first(query, "peer", "sni")
    if sni:
        item["sni"] = sni
    if _first(query, "insecure", "allow_insecure"):
        item["skip-cert-verify"] = _truthy(_first(query, "insecure", "allow_insecure"))
    aliases = {
        "upmbps": "up", "up": "up", "downmbps": "down", "down": "down",
        "obfs": "obfs", "obfsParam": "obfs-param", "obfs-param": "obfs-param",
        "protocol": "protocol", "alpn": "alpn",
    }
    for source, target in aliases.items():
        value = _first(query, source)
        if value:
            item[target] = int(value) if target in {"up", "down"} and value.isdigit() else value
    return item

def parse_hysteria2_uri(uri: str, index: int) -> dict[str, Any]:
    parsed, query, host, port, userinfo, name = _url_parts(uri, 443)
    password = unquote(userinfo) or _first(query, "auth", "password")
    item: dict[str, Any] = {
        "name": name or f"hysteria2-{index}",
        "type": "hysteria2",
        "server": host,
        "port": port,
        "password": password,
    }
    authority = parsed.netloc.rsplit("@", 1)[-1]
    if authority.startswith("["):
        port_expression = authority.rsplit("]:", 1)[1] if "]:" in authority else ""
    else:
        port_expression = authority.rsplit(":", 1)[1] if ":" in authority else ""
    if "," in port_expression or "-" in port_expression:
        item["ports"] = port_expression
    for source, target in (
        ("obfs", "obfs"), ("obfs-password", "obfs-password"),
        ("pinSHA256", "fingerprint"), ("sni", "sni"),
    ):
        value = _first(query, source)
        if value:
            item[target] = value
    if item.get("sni"):
        item["servername"] = item["sni"]
    ech = _all(query, "ech")
    if ech:
        item["ech-opts"] = {
            "enable": True,
            "config": ech[0] if len(ech) == 1 else ech,
        }
    if _first(query, "insecure"):
        item["skip-cert-verify"] = _truthy(_first(query, "insecure"))
    return item

def parse_hysteria2_realm_uri(uri: str, index: int) -> dict[str, Any]:
    parsed, query, host, port, token, name = _url_parts(uri, 443)
    auth = _first(query, "auth")
    realm_id = unquote(parsed.path.strip("/"))
    if not token or not auth or not realm_id:
        raise ValueError("Hysteria2 Realm 需要 token、realm-id 与 auth")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    rendezvous_scheme = "http" if uri.lower().startswith("hysteria2+realm+http://") else "https"
    realm_opts: dict[str, Any] = {
        "enable": True,
        "server-url": f"{rendezvous_scheme}://{authority}",
        "token": token,
        "realm-id": realm_id,
    }
    stun = _all(query, "stun")
    if stun:
        realm_opts["stun-servers"] = stun
    item: dict[str, Any] = {
        "name": name or f"hysteria2-realm-{index}",
        "type": "hysteria2",
        "server": host,
        "port": port,
        "password": auth,
        "realm-opts": realm_opts,
    }
    for source, target in (("obfs", "obfs"), ("obfs-password", "obfs-password"), ("sni", "sni"), ("pinSHA256", "fingerprint")):
        value = _first(query, source)
        if value:
            item[target] = value
    if item.get("sni"):
        item["servername"] = item["sni"]
    ech = _all(query, "ech")
    if ech:
        item["ech-opts"] = {"enable": True, "config": ech[0] if len(ech) == 1 else ech}
    if _first(query, "insecure"):
        item["skip-cert-verify"] = _truthy(_first(query, "insecure"))
    if _first(query, "lport"):
        item["local-port"] = _first(query, "lport")
    return item

def parse_anytls_uri(uri: str, index: int) -> dict[str, Any]:
    _parsed, query, host, port, password, name = _url_parts(uri, 443)
    item: dict[str, Any] = {
        "name": name or f"anytls-{index}",
        "type": "anytls",
        "server": host,
        "port": port,
        "password": password or _first(query, "password", "auth"),
        "tls": True,
    }
    item.update(_security_fields(query, "anytls"))
    return item

def parse_tuic_uri(uri: str, index: int) -> dict[str, Any]:
    _parsed, query, host, port, userinfo, name = _url_parts(uri, 443)
    item: dict[str, Any] = {
        "name": name or f"tuic-{index}",
        "type": "tuic",
        "server": host,
        "port": port,
    }
    decoded_userinfo = unquote(userinfo)
    if ":" in decoded_userinfo:
        item["uuid"], item["password"] = decoded_userinfo.split(":", 1)
        item["version"] = 5
    elif decoded_userinfo:
        item["token"] = decoded_userinfo
        item["version"] = 4
    token = _first(query, "token")
    if token:
        item["token"] = token
        item["version"] = 4
    aliases = {
        "congestion_control": "congestion-controller",
        "congestion-controller": "congestion-controller",
        "udp_relay_mode": "udp-relay-mode",
        "udp-relay-mode": "udp-relay-mode",
        "heartbeat": "heartbeat-interval",
        "heartbeat_interval": "heartbeat-interval",
        "sni": "sni",
        "alpn": "alpn",
        "disable_sni": "disable-sni",
        "reduce_rtt": "reduce-rtt",
    }
    for source, target in aliases.items():
        value = _first(query, source)
        if value:
            if target in {"disable-sni", "reduce-rtt"}:
                item[target] = _truthy(value)
            elif target == "alpn":
                item[target] = _split_csv(value)
            else:
                item[target] = value
    insecure = _first(query, "allow_insecure", "allowInsecure", "insecure")
    if insecure:
        item["skip-cert-verify"] = _truthy(insecure)
    return item

def parse_ssh_uri(uri: str, index: int) -> dict[str, Any]:
    _parsed, query, host, port, userinfo, name = _url_parts(uri, 22)
    username, separator, password = unquote(userinfo).partition(":")
    item: dict[str, Any] = {
        "name": name or f"ssh-{index}",
        "type": "ssh",
        "server": host,
        "port": port,
        "username": username,
    }
    if separator:
        item["password"] = password
    aliases = {
        "pk": "private-key", "private_key": "private-key", "private-key": "private-key",
        "pk_passphrase": "private-key-passphrase",
        "hk": "host-key", "host_key": "host-key", "host-key": "host-key",
    }
    for source, target in aliases.items():
        value = _first(query, source)
        if value:
            item[target] = unquote(value)
    return item

def _parse_reserved(value: str) -> list[int] | None:
    if not value:
        return None
    parts = [part for part in re.split(r"[,.:\-]", value) if part != ""]
    if len(parts) == 3 and all(part.strip().isdigit() for part in parts):
        output = [int(part) for part in parts]
        if all(0 <= part <= 255 for part in output):
            return output
    decoded = _b64_decode_text(value)
    if decoded:
        return _parse_reserved(decoded)
    return None

def parse_wireguard_uri(uri: str, index: int) -> dict[str, Any]:
    _parsed, query, host, port, userinfo, name = _url_parts(uri, 51820)
    private_key = _first(query, "private-key", "private_key", "secretkey", "secret-key") or unquote(userinfo)
    public_key = _first(query, "public-key", "public_key", "peer-public-key", "peer_public_key")
    item: dict[str, Any] = {
        "name": name or f"wireguard-{index}",
        "type": "wireguard",
        "server": host,
        "port": port,
        "private-key": private_key,
        "public-key": public_key,
    }
    local = _all(query, "address", "local-address", "local_address")
    if local:
        item["local-address"] = [part for value in local for part in _split_csv(value)]
    for source, target in (
        ("ip", "ip"), ("ipv6", "ipv6"), ("mtu", "mtu"),
        ("pre-shared-key", "pre-shared-key"), ("preshared-key", "pre-shared-key"),
    ):
        value = _first(query, source)
        if value:
            item[target] = int(value) if target == "mtu" and value.isdigit() else value
    allowed = _all(query, "allowed-ips", "allowed_ips")
    if allowed:
        item["allowed-ips"] = [part for value in allowed for part in _split_csv(value)]
    reserved = _parse_reserved(_first(query, "reserved"))
    if reserved:
        item["reserved"] = reserved
    return item

def parse_ssr_uri(uri: str, index: int) -> dict[str, Any]:
    decoded = _b64_decode_text(uri[len("ssr://"):])
    if not decoded:
        raise ValueError("ssr:// Base64 解码失败")
    main, _, query_text = decoded.partition("/?")
    parts = main.split(":")
    if len(parts) < 6:
        raise ValueError("ssr:// 主体字段不足")
    server, port, protocol, cipher, obfs = parts[:5]
    password = _b64_decode_text(parts[5]) or parts[5]
    query = parse_qs(query_text, keep_blank_values=True)
    remarks = _b64_decode_text(_first(query, "remarks")) or f"ssr-{index}"
    return {
        "name": remarks,
        "type": "ssr",
        "server": server,
        "port": int(port),
        "protocol": protocol,
        "cipher": cipher,
        "obfs": obfs,
        "password": password,
        "protocol-param": _b64_decode_text(_first(query, "protoparam")) or "",
        "obfs-param": _b64_decode_text(_first(query, "obfsparam")) or "",
    }

URI_PARSERS: dict[str, Callable[[str, int], dict[str, Any]]] = {
    "ss": parse_ss_uri,
    "ssr": parse_ssr_uri,
    "vmess": parse_vmess_uri,
    "vless": parse_vless_uri,
    "trojan": parse_trojan_uri,
    "tuic": parse_tuic_uri,
    "hysteria": parse_hysteria1_uri,
    "hysteria2": parse_hysteria2_uri,
    "hy2": parse_hysteria2_uri,
    "hysteria2+realm": parse_hysteria2_realm_uri,
    "hysteria2+realm+http": parse_hysteria2_realm_uri,
    "anytls": parse_anytls_uri,
    "ssh": parse_ssh_uri,
    "wg": parse_wireguard_uri,
}

def _looks_like_proxy_dict(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    kind = value.get("type") or value.get("protocol")
    kind_text = str(kind or "").lower()
    server = value.get("server") or value.get("add") or value.get("address")
    port = value.get("port") or value.get("server_port") or value.get("server-port")
    if kind_text in {"hysteria2", "hy2"} and server and value.get("server_ports"):
        return True
    if kind_text == "wireguard" and value.get("private_key") and value.get("peers"):
        return True
    return bool(kind and (server or kind_text in {"direct", "block", "dns", "selector", "urltest", "url-test", "logical", "reject", "route", "default"}) and (port or kind_text in {"direct", "block", "dns", "selector", "urltest", "url-test", "logical", "reject", "route", "default"}))

def _singbox_transport_to_mihomo(transport: Any) -> dict[str, Any]:
    if not isinstance(transport, dict):
        return {}
    kind = str(transport.get("type") or "").lower()
    if not kind:
        return {}
    result: dict[str, Any] = {"network": kind}
    if kind == "ws":
        options = {"path": transport.get("path", "/")}
        if transport.get("headers"):
            options["headers"] = copy.deepcopy(transport["headers"])
        if transport.get("max_early_data") is not None:
            options["max-early-data"] = transport["max_early_data"]
        if transport.get("early_data_header_name"):
            options["early-data-header-name"] = transport["early_data_header_name"]
        result["ws-opts"] = options
    elif kind == "grpc":
        result["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
    elif kind in {"http", "h2"}:
        result[f"{kind}-opts" if kind == "h2" else "http-opts"] = {
            key: copy.deepcopy(value) for key, value in transport.items()
            if key in {"host", "path", "method", "headers"}
        }
    elif kind == "httpupgrade":
        result["http-upgrade-opts"] = {
            key: copy.deepcopy(value) for key, value in transport.items()
            if key in {"host", "path"}
        }
    return result

def normalize_proxy_dict(value: dict[str, Any], index: int, source_format: str) -> dict[str, Any]:
    item = copy.deepcopy(value)
    source_kind = str(item.get("type") or item.get("protocol") or "").lower().strip()
    if source_kind == "wireguard" and isinstance(item.get("peers"), list) and item["peers"]:
        peer = item["peers"][0]
        if isinstance(peer, dict):
            item = {
                "name": item.get("tag") or item.get("name") or f"wireguard-{index}",
                "type": "wireguard",
                "server": peer.get("address") or peer.get("server"),
                "port": peer.get("port") or peer.get("server_port"),
                "private-key": item.get("private_key") or item.get("private-key"),
                "public-key": peer.get("public_key") or peer.get("public-key"),
                "local-address": copy.deepcopy(item.get("address") or item.get("local_address") or []),
                "allowed-ips": copy.deepcopy(peer.get("allowed_ips") or peer.get("allowed-ips") or []),
                "pre-shared-key": peer.get("pre_shared_key") or peer.get("pre-shared-key"),
                "reserved": copy.deepcopy(peer.get("reserved")),
            }
            item = {key: value for key, value in item.items() if value not in (None, "", [])}
    aliases = {
        "ps": "name", "tag": "name", "add": "server", "address": "server",
        "server_port": "port", "server-port": "port", "id": "uuid",
        "aid": "alterId", "method": "cipher", "net": "network",
        "sni": "servername", "server-name": "servername",
    }
    if source_kind in {"nexo", "anytls"}:
        aliases.pop("sni", None)
    for old, new in aliases.items():
        if new not in item and old in item:
            item[new] = item[old]
    if item.get("server_ports") not in (None, "") and item.get("ports") in (None, ""):
        raw_ports = item["server_ports"]
        port_values = raw_ports if isinstance(raw_ports, list) else [raw_ports]
        item["ports"] = ",".join(
            str(port_value).replace(":", "-") for port_value in port_values
        )
    if item.get("hop_interval") not in (None, "") and item.get("hop-interval") in (None, ""):
        interval = str(item["hop_interval"]).strip()
        item["hop-interval"] = (
            interval[:-1]
            if interval.endswith("s") and interval[:-1].replace(".", "", 1).isdigit()
            else interval
        )
    if source_kind in {"hysteria2", "hy2"}:
        if item.get("up_mbps") not in (None, "") and item.get("up") in (None, ""):
            item["up"] = item["up_mbps"]
        if item.get("down_mbps") not in (None, "") and item.get("down") in (None, ""):
            item["down"] = item["down_mbps"]
        if isinstance(item.get("obfs"), dict):
            obfs = item["obfs"]
            item["obfs"] = obfs.get("type", "")
            if obfs.get("password") and not item.get("obfs-password"):
                item["obfs-password"] = obfs["password"]
    kind = str(item.get("type") or item.get("protocol") or "").lower().strip()
    item["type"] = TYPE_ALIASES.get(kind, kind)
    item["name"] = str(item.get("name") or f"{item['type'] or 'node'}-{index}").strip()
    if item.get("port") not in (None, ""):
        item["port"] = int(item["port"])

    tls = item.get("tls")
    if isinstance(tls, dict):
        tls_options = copy.deepcopy(tls)
        item["tls"] = bool(tls_options.get("enabled", True))
        if tls_options.get("server_name") and not item.get("servername"):
            item["servername"] = tls_options["server_name"]
        if tls_options.get("insecure") is not None:
            item["skip-cert-verify"] = bool(tls_options["insecure"])
        if tls_options.get("alpn"):
            item["alpn"] = copy.deepcopy(tls_options["alpn"])
        if isinstance(tls_options.get("utls"), dict):
            item["client-fingerprint"] = tls_options["utls"].get("fingerprint", "chrome")
        if isinstance(tls_options.get("reality"), dict) and tls_options["reality"].get("enabled", True):
            reality = tls_options["reality"]
            item["reality-opts"] = {
                "public-key": reality.get("public_key") or reality.get("public-key"),
                "short-id": reality.get("short_id") or reality.get("short-id") or "",
                "fingerprint": item.get("client-fingerprint", "chrome"),
            }
    if isinstance(item.get("transport"), dict):
        item.update(_singbox_transport_to_mihomo(item["transport"]))

    for old in aliases:
        if old not in {"server", "port", "type", "name", "sni"}:
            item.pop(old, None)
    item.pop("transport", None)
    for source_only in ("server_ports", "hop_interval", "up_mbps", "down_mbps"):
        item.pop(source_only, None)
    item["_input_format"] = source_format
    return item


def _validate_port_expression(value: Any, allow_list: bool) -> bool:
    values = value if isinstance(value, list) else str(value or "").split(",")
    if not allow_list and len(values) != 1:
        return False
    found = False
    for raw in values:
        token = str(raw).strip()
        match = re.fullmatch(r"(\d+)(?:\s*[-:]\s*(\d+))?", token)
        if not match:
            return False
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if not 1 <= start <= end <= 65535:
            return False
        found = True
    return found

def validate_proxy(item: dict[str, Any]) -> tuple[bool, str, str]:
    kind = str(item.get("type") or "").lower()
    if kind not in allowed_proxy_types():
        return False, "UNSUPPORTED_PROXY_TYPE", f"未知或未注册的 YAML/JSON 节点类型：{kind or '(空)'}"
    elif kind == "tailscale":
        required = ()
    elif kind == "zerotier":
        required = ("network",)
    elif kind == "mieru":
        required = ("server",)
    elif kind in {"hysteria2", "hy2"}:
        required = ("server",)
    else:
        required = ("server", "port")
    missing = [key for key in required if item.get(key) in (None, "")]
    if missing:
        return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 缺少字段：{', '.join(missing)}"
    alternate_port = (
        kind == "mieru" and item.get("port-range") not in (None, "")
    ) or (
        kind in {"hysteria2", "hy2"} and item.get("ports") not in (None, "")
    )
    if kind not in {"tailscale", "zerotier"} and item.get("port") in (None, "") and not alternate_port:
        return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 缺少字段：port"
    if kind not in {"tailscale", "zerotier"} and item.get("port") not in (None, ""):
        try:
            port = int(item["port"])
        except (TypeError, ValueError):
            return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 的端口不是整数"
        if not 1 <= port <= 65535:
            return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 的端口超出 1..65535"
        if not str(item.get("server") or "").strip():
            return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 的 server 为空"
    if kind == "mieru" and item.get("port") not in (None, "") and item.get("port-range") not in (None, ""):
        return False, "UNSUPPORTED_COMBINATION", "Mieru 的 port 与 port-range 不能同时设置。"
    if kind == "mieru" and item.get("port-range") not in (None, "") and not _validate_port_expression(item["port-range"], False):
        return False, "PARSE_ERROR", f"Mieru 节点 {item.get('name', '')} 的 port-range 格式无效"
    if kind in {"hysteria2", "hy2"} and item.get("ports") not in (None, "") and not _validate_port_expression(item["ports"], True):
        return False, "PARSE_ERROR", f"Hysteria2 节点 {item.get('name', '')} 的 ports 格式无效"

    # 重要维护规则：
    # 节点整理不是连接有效性/账号真实性检测器。UUID、token、password 等认证字段
    # 可能在进入本动作前已被脱敏、占位或经过上游转换，因此绝不能用“标准 UUID 格式”
    # 作为过滤条件。这里只检查 VLESS / VMess 所需字段是否存在，具体可用性留给 Mihomo/诊断阶段。
    if kind in {"vmess", "vless"} and not str(item.get("uuid") or "").strip():
        return False, "PARSE_ERROR", f"节点 {item.get('name', '')} 缺少 uuid"
    if kind in {"trojan", "nexo"} and not item.get("password"):
        label = "Nexo" if kind == "nexo" else "Trojan"
        return False, "PARSE_ERROR", f"{label} 节点 {item.get('name', '')} 缺少 password"
    if kind in {"ss", "shadowsocks", "ssr"} and (not item.get("cipher") or not item.get("password")):
        return False, "PARSE_ERROR", f"Shadowsocks 节点 {item.get('name', '')} 缺少 cipher/password"
    if kind == "anytls":
        if not item.get("password"):
            return False, "PARSE_ERROR", f"AnyTLS 节点 {item.get('name', '')} 缺少 password"
        if item.get("reality-opts"):
            return False, "UNSUPPORTED_COMBINATION", "Mihomo 不支持 AnyTLS + Reality；可使用 ECH/ShadowTLS/ResTLS/JLS"
    if item.get("tlsmirror-opts") and kind != "vmess":
        return False, "UNSUPPORTED_COMBINATION", "Mihomo 的 TLSMirror 当前只能用于 VMess。"
    if kind == "tuic":
        has_v4 = bool(item.get("token"))
        has_v5 = bool(item.get("uuid") and item.get("password"))
        if not (has_v4 or has_v5):
            return False, "PARSE_ERROR", f"TUIC 节点 {item.get('name', '')} 缺少 v4 token 或 v5 uuid+password"
        # TUIC v5 同样只检查 uuid/password 是否存在，不校验 uuid 文本格式。
    if kind in {"hysteria2", "hy2"} and not (item.get("password") or item.get("auth")):
        return False, "PARSE_ERROR", f"Hysteria2 节点 {item.get('name', '')} 缺少 auth/password"
    if kind in {"hysteria2", "hy2"} and item.get("realm-opts"):
        realm = item.get("realm-opts")
        if not isinstance(realm, dict):
            return False, "PARSE_ERROR", f"Hysteria2 Realm 节点 {item.get('name', '')} 的 realm-opts 必须是对象"
        required_realm = ("server-url", "token", "realm-id")
        missing_realm = [key for key in required_realm if realm.get(key) in (None, "")]
        if missing_realm:
            return False, "PARSE_ERROR", f"Hysteria2 Realm 节点 {item.get('name', '')} 缺少字段：{', '.join(missing_realm)}"
        realm["enable"] = True
    if kind == "ssh" and not (item.get("username") or item.get("user")):
        return False, "PARSE_ERROR", f"SSH 节点 {item.get('name', '')} 缺少 username"
    if kind == "wireguard" and (not item.get("private-key") or not item.get("public-key")):
        return False, "PARSE_ERROR", f"WireGuard 节点 {item.get('name', '')} 缺少 private-key/public-key"
    return True, "", ""

class ClashMetaFetcher:
    """Single-profile HTTPX fetcher with memory and persistent cache."""

    def __init__(self, profile: dict[str, Any], report: InputReport, insecure_override: bool = False):
        self.profile = copy.deepcopy(profile or {})
        self.report = report
        self.insecure_override = insecure_override
        self.memory: dict[str, tuple[str, dict[str, Any]]] = {}
        base = os.environ.get("LOCALAPPDATA")
        if base:
            self.cache_dir = Path(base) / "Quicker" / "ActionData" / "NodeOrganizer" / "subscription_cache"
        else:
            self.cache_dir = Path(tempfile.gettempdir()) / "Quicker" / "ActionData" / "NodeOrganizer" / "subscription_cache"

    def _paths(self, url: str) -> tuple[Path, Path]:
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{key}.txt", self.cache_dir / f"{key}.json"

    def _read_cache(self, url: str) -> tuple[str, dict[str, Any]] | None:
        content_path, metadata_path = self._paths(url)
        if not content_path.is_file() or not metadata_path.is_file():
            return None
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
            return content_path.read_text(encoding="utf-8-sig"), metadata
        except (OSError, json.JSONDecodeError):
            return None

    def _write_cache(self, url: str, text: str, metadata: dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        content_path, metadata_path = self._paths(url)
        temporary_content = content_path.with_suffix(".txt.tmp")
        temporary_metadata = metadata_path.with_suffix(".json.tmp")
        temporary_content.write_text(text, encoding="utf-8", newline="\n")
        temporary_metadata.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        os.replace(temporary_content, content_path)
        os.replace(temporary_metadata, metadata_path)

    def _delete_cache(self, url: str) -> None:
        for path in self._paths(url):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _cleanup_expired_cache(self, ttl: int) -> None:
        if ttl <= 0 or not self.cache_dir.is_dir():
            return
        now = time.time()
        for metadata_path in self.cache_dir.glob("*.json"):
            try:
                metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
                fetched_at = float(metadata.get("fetched_at", 0))
                if fetched_at <= 0 or now - fetched_at > ttl:
                    stem = metadata_path.stem
                    metadata_path.unlink(missing_ok=True)
                    (self.cache_dir / f"{stem}.txt").unlink(missing_ok=True)
            except Exception:
                try:
                    stem = metadata_path.stem
                    metadata_path.unlink(missing_ok=True)
                    (self.cache_dir / f"{stem}.txt").unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _merge_headers(base: dict[str, Any], override: dict[str, Any] | None) -> dict[str, str]:
        result: dict[str, str] = {}
        for source in (base or {}, override or {}):
            for key, value in source.items():
                if isinstance(value, list):
                    if value:
                        result[str(key)] = str(value[0])
                elif value is not None:
                    result[str(key)] = str(value)
        return result

    def fetch(self, url: str, extra_headers: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
        if url in self.memory:
            return self.memory[url]
        ttl = max(0, int(self.profile.get("cache_ttl_seconds", 840)))
        self._cleanup_expired_cache(ttl)
        cache = self._read_cache(url)
        now = time.time()
        if cache:
            age = now - float(cache[1].get("fetched_at", 0))
            if age <= ttl:
                metadata = copy.deepcopy(cache[1])
                metadata["cache"] = "fresh"
                self.memory[url] = (cache[0], metadata)
                return self.memory[url]
            self._delete_cache(url)
            cache = None

        try:
            import httpx
        except ImportError as exc:
            raise RuntimeError("SOURCE_FETCH_ERROR：缺少 httpx；请让 Quicker 安装 httpx 与 h2。") from exc

        headers = self._merge_headers(self.profile.get("headers", {}), extra_headers)
        if cache:
            if cache[1].get("etag"):
                headers.setdefault("If-None-Match", str(cache[1]["etag"]))
            if cache[1].get("last_modified"):
                headers.setdefault("If-Modified-Since", str(cache[1]["last_modified"]))
        timeout = float(self.profile.get("timeout", 15.0))
        verify = False if self.insecure_override else bool(self.profile.get("verify", True))
        max_bytes = int(self.profile.get("max_response_bytes", 10 * 1024 * 1024))
        max_retries = min(1, max(0, int(self.profile.get("max_retries", 0))))
        last_error: Exception | None = None

        for attempt in range(max_retries + 1):
            try:
                with httpx.Client(
                    headers=headers,
                    http2=bool(self.profile.get("http2", True)),
                    follow_redirects=bool(self.profile.get("follow_redirects", True)),
                    timeout=timeout,
                    verify=verify,
                ) as client:
                    response = client.get(url)
                if response.status_code in {401, 403}:
                    raise RuntimeError(f"SOURCE_BLOCKED：订阅服务返回 HTTP {response.status_code}，未进行 UA 轮询。")
                if response.status_code == 304 and cache:
                    metadata = copy.deepcopy(cache[1])
                    metadata["fetched_at"] = now
                    metadata["cache"] = "revalidated"
                    self._write_cache(url, cache[0], metadata)
                    self.memory[url] = (cache[0], metadata)
                    return self.memory[url]
                if response.status_code >= 500 and attempt < max_retries:
                    time.sleep(0.5)
                    continue
                response.raise_for_status()
                if len(response.content) > max_bytes:
                    raise RuntimeError(f"SOURCE_FETCH_ERROR：订阅响应超过 {max_bytes} 字节上限。")
                text = _normalized_text(response.text)
                self._guard(text, response.headers.get("content-type", ""))
                metadata = {
                    "fetched_at": now,
                    "status": response.status_code,
                    "http_version": response.http_version,
                    "final_url": _safe_url(str(response.url)),
                    "content_type": response.headers.get("content-type", ""),
                    "etag": response.headers.get("etag"),
                    "last_modified": response.headers.get("last-modified"),
                    "cache": "network",
                }
                self._write_cache(url, text, metadata)
                self.memory[url] = (text, metadata)
                return self.memory[url]
            except RuntimeError:
                raise
            except Exception as exc:
                last_error = exc
                if attempt < max_retries:
                    time.sleep(0.5)
                    continue

        raise RuntimeError(f"SOURCE_FETCH_ERROR：{_redact_urls(str(last_error))}")

    @staticmethod
    def _guard(text: str, content_type: str = "") -> None:
        if not text:
            raise RuntimeError("SOURCE_EMPTY：订阅返回空内容。")
        prefix = text[:1000].lower()
        if "text/html" in content_type.lower() or "<!doctype html" in prefix or "<html" in prefix:
            raise RuntimeError("SOURCE_BLOCKED：订阅返回 HTML、登录页或保护页。")
        if text.lstrip().startswith("{"):
            try:
                value = json.loads(text)
            except json.JSONDecodeError:
                return
            if isinstance(value, dict) and not any(key in value for key in ("proxies", "outbounds", "servers", "proxy-providers")):
                if any(key in value for key in ("error", "message", "code")):
                    raise RuntimeError("SOURCE_ERROR_JSON：订阅返回错误对象而不是节点配置。")

class InputResolver:
    MAX_DEPTH = 4

    def __init__(self, profile: dict[str, Any] | None = None, insecure: bool = False):
        self.report = InputReport()
        self.profile = profile or {}
        self.fetcher = ClashMetaFetcher(self.profile, self.report, insecure_override=insecure)
        self.visited: set[str] = set()
        self.candidates: list[dict[str, Any]] = []

    def resolve(self, raw_input: str, origin: str = "selected_text") -> InputReport:
        self.report.source_kind = origin
        self._resolve_source(_normalized_text(raw_input), origin, 0, None)
        self._normalize_validate_dedupe()
        if not self.report.valid and not self.report.issues:
            self.report.add_issue("NO_VALID_PROXY", "没有识别到有效节点。", severity="error")
        return self.report

    def _visit(self, text: str, depth: int) -> bool:
        if depth > self.MAX_DEPTH:
            self.report.add_issue("RECURSION_LIMIT", f"输入递归超过 {self.MAX_DEPTH} 层。", severity="error")
            return False
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest in self.visited:
            self.report.add_issue("RECURSION_LOOP", "检测到重复或循环包装内容，已停止递归。")
            return False
        self.visited.add(digest)
        return True

    def _resolve_source(
        self,
        text: str,
        origin: str,
        depth: int,
        provider_headers: dict[str, Any] | None,
    ) -> None:
        text = _normalized_text(text)
        if not text:
            self.report.add_issue("EMPTY_INPUT", "没有输入节点、订阅链接或配置内容。", severity="error")
            return
        if not self._visit(text, depth):
            return

        lower = text.lower()
        if lower.startswith("hiddify://import/") or lower.startswith("hiddify://install-"):
            inner = self._unwrap_hiddify(text)
            if not inner:
                self.report.add_issue("DECODE_ERROR", "Hiddify 包装 URI 中没有可用 sublink。", severity="error")
                return
            self.report.source_kind = "wrapper"
            self._resolve_source(inner, "hiddify_wrapper", depth + 1, provider_headers)
            return
        if lower.startswith("ssconf://"):
            inner = unquote(text[len("ssconf://"):].split("#", 1)[0]).lstrip("/")
            if inner and not inner.lower().startswith(("http://", "https://")):
                inner = "https://" + inner
            self.report.source_kind = "wrapper"
            self._resolve_source(inner, "ssconf_wrapper", depth + 1, provider_headers)
            return
        if self._is_http_url(text):
            try:
                fetched, metadata = self.fetcher.fetch(text, provider_headers)
            except RuntimeError as exc:
                message = str(exc)
                code = message.split("：", 1)[0] if "：" in message else "SOURCE_FETCH_ERROR"
                self.report.add_issue(code, message, severity="error")
                return
            self.report.source_kind = "subscription"
            self.report.http_status = metadata.get("status")
            self.report.http_version = metadata.get("http_version")
            self.report.final_url = metadata.get("final_url") or _safe_url(text)
            self._resolve_format(fetched, depth + 1, self.report.final_url or "remote_subscription")
            return
        if "\n" not in text:
            possible = Path(text.strip().strip('"'))
            try:
                if possible.is_file():
                    self.report.source_kind = "file"
                    content = possible.read_text(encoding="utf-8-sig")
                    self._resolve_format(content, depth + 1, str(possible))
                    return
            except OSError:
                pass
        self._resolve_format(text, depth, origin)

    @staticmethod
    def _is_http_url(text: str) -> bool:
        if not text or any(character.isspace() for character in text):
            return False
        try:
            parsed = urlsplit(text)
        except ValueError:
            return False
        return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)

    @staticmethod
    def _unwrap_hiddify(uri: str) -> str:
        lower = uri.lower()
        if lower.startswith("hiddify://import/"):
            body = uri[len("hiddify://import/"):].split("#", 1)[0]
            return unquote(body).strip()
        parsed = urlsplit(uri)
        query = parse_qs(parsed.query, keep_blank_values=True)
        return unquote(_first(query, "url")).strip()

    def _resolve_format(self, text: str, depth: int, source_name: str) -> None:
        text = _normalized_text(text)
        if not text:
            self.report.add_issue("SOURCE_EMPTY", f"{source_name} 内容为空。", severity="error")
            return
        try:
            ClashMetaFetcher._guard(text)
        except RuntimeError as exc:
            message = str(exc)
            self.report.add_issue(message.split("：", 1)[0], message, severity="error")
            return

        if text[:1] in {"{", "["}:
            try:
                value = json.loads(text)
            except json.JSONDecodeError:
                value = None
            if value is not None and self._parse_structured(value, "json", depth, source_name):
                return

        yaml_error: yaml.YAMLError | None = None
        try:
            yaml_value = yaml.load(text, Loader=StrictBoolLoader)
        except yaml.YAMLError as exc:
            yaml_error = exc
            yaml_value = None
        if yaml_value is not None and not isinstance(yaml_value, str):
            if self._parse_structured(yaml_value, "yaml", depth, source_name):
                return

        if self._parse_raw_yaml_node_lines(text, depth, source_name):
            return

        if re.search(r"(?m)^\s*-\s*(?:\{|[^#\r\n]+\b(?:type|protocol)\s*:)", text):
            try:
                wrapped = yaml.load(
                    "proxies:\n" + "\n".join("  " + line for line in text.splitlines()),
                    Loader=StrictBoolLoader,
                )
            except yaml.YAMLError:
                wrapped = None
            if wrapped is not None and self._parse_structured(wrapped, "raw_yaml_node_lines", depth, source_name):
                return

        decoded = _b64_decode_text(text)
        if decoded:
            self.report.add_format("base64")
            self._resolve_source(decoded, "decoded", depth + 1, None)
            return

        if self._parse_uri_lines(text, depth):
            return
        self.report.add_issue("FORMAT_UNKNOWN", "无法识别输入为 YAML、JSON、Base64 或节点 URI。", severity="error")

    def _parse_structured(self, value: Any, kind: str, depth: int, source_name: str) -> bool:
        handled = False
        if isinstance(value, list):
            if all(isinstance(item, dict) for item in value) and value:
                self.report.add_format(f"{kind}_list")
                self.candidates.extend(normalize_proxy_dict(item, index, kind) for index, item in enumerate(value, 1))
                return True
            return False
        if not isinstance(value, dict):
            return False

        for key in ("proxies", "Proxy", "proxy", "nodes"):
            proxies = value.get(key)
            if isinstance(proxies, list):
                self.report.add_format("clash_mihomo" if key == "proxies" else f"{kind}_proxies")
                for index, item in enumerate(proxies, 1):
                    if isinstance(item, dict):
                        self.candidates.append(normalize_proxy_dict(item, index, f"{kind}:{key}"))
                    else:
                        self.report.add_issue("PARSE_ERROR", f"{key} 第 {index} 项不是节点对象。", index)
                handled = True
                break

        outbounds = value.get("outbounds")
        endpoints = value.get("endpoints")
        if isinstance(outbounds, list) or isinstance(endpoints, list):
            self.report.add_format("singbox_hiddify_json")
            combined = (outbounds if isinstance(outbounds, list) else []) + (endpoints if isinstance(endpoints, list) else [])
            for index, item in enumerate(combined, 1):
                if not isinstance(item, dict):
                    self.report.add_issue("PARSE_ERROR", f"outbounds/endpoints 第 {index} 项不是对象。", index)
                    continue
                item_type = str(item.get("type") or "").lower()
                if item_type in SINGBOX_NON_PROXY_TYPES:
                    continue
                if not _looks_like_proxy_dict(item):
                    self.report.add_issue("PARSE_ERROR", f"outbounds/endpoints 第 {index} 项缺少该类型所需字段。", index)
                    continue
                self.candidates.append(normalize_proxy_dict(item, index, "singbox"))
            handled = True

        servers = value.get("servers")
        if isinstance(servers, list):
            self.report.add_format("sip008")
            for index, server in enumerate(servers, 1):
                if not isinstance(server, dict):
                    self.report.add_issue("PARSE_ERROR", f"SIP008 servers 第 {index} 项不是对象。", index)
                    continue
                proxy = copy.deepcopy(server)
                proxy["name"] = proxy.get("remarks") or proxy.get("id") or f"ss-{index}"
                proxy["type"] = "ss"
                proxy["port"] = proxy.get("server_port") or proxy.get("port")
                proxy["cipher"] = proxy.get("method") or proxy.get("cipher")
                if proxy.get("plugin_opts") and not proxy.get("plugin-opts"):
                    proxy["plugin-opts"] = proxy["plugin_opts"]
                self.candidates.append(normalize_proxy_dict(proxy, index, "sip008"))
            handled = True

        providers = value.get("proxy-providers") or value.get("proxy_providers")
        if isinstance(providers, dict):
            self.report.add_format("clash_proxy_providers")
            for provider_name, provider in providers.items():
                if not isinstance(provider, dict):
                    self.report.add_issue("PARSE_ERROR", f"Provider {provider_name} 不是对象。")
                    continue
                provider_type = str(provider.get("type") or "inline").lower()
                inline = provider.get("payload") or provider.get("proxies")
                if inline is not None:
                    if isinstance(inline, str):
                        self._resolve_format(inline, depth + 1, f"provider:{provider_name}")
                    else:
                        self._parse_structured(inline, f"provider_{provider_type}", depth + 1, f"provider:{provider_name}")
                    continue
                if provider_type == "http" and provider.get("url"):
                    headers = provider.get("header") or provider.get("headers") or {}
                    self._resolve_source(str(provider["url"]), f"provider:{provider_name}", depth + 1, headers)
                elif provider_type == "file" and provider.get("path"):
                    path = Path(str(provider["path"]))
                    if not path.is_absolute() and source_name and not source_name.startswith(("http://", "https://")):
                        path = Path(source_name).parent / path
                    if path.is_file():
                        self._resolve_format(path.read_text(encoding="utf-8-sig"), depth + 1, str(path))
                    else:
                        self.report.add_issue("PROVIDER_FILE_UNAVAILABLE", f"Provider {provider_name} 的本地文件不可用：{path}")
                else:
                    self.report.add_issue("PARSE_ERROR", f"Provider {provider_name} 缺少 inline payload 或可用 url/path。")
            handled = True
        return handled

    def _parse_raw_yaml_node_lines(self, text: str, depth: int, source_name: str) -> bool:
        parsed_items: list[tuple[int, dict[str, Any]]] = []
        yaml_like_lines = 0
        failed_lines: list[tuple[int, str]] = []

        for index, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith(("#", "//", ";")):
                continue
            if not line.startswith("-"):
                continue
            yaml_like_lines += 1
            try:
                value = yaml.load(line, Loader=StrictBoolLoader)
            except yaml.YAMLError as exc:
                failed_lines.append((index, str(exc).splitlines()[0][:120]))
                continue

            item: Any = None
            if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
                item = value[0]
            elif isinstance(value, dict):
                item = value

            if not isinstance(item, dict):
                failed_lines.append((index, "该行没有解析为节点对象"))
                continue

            if not _looks_like_proxy_dict(item):

                try:
                    probe = normalize_proxy_dict(item, index, "raw_yaml_node_lines")
                except Exception:
                    probe = None
                if not isinstance(probe, dict) or not _looks_like_proxy_dict(probe):
                    failed_lines.append((index, "缺少 type/server/port 等节点关键字段"))
                    continue

            candidate = copy.deepcopy(item)
            candidate["_input_format"] = "raw_yaml_node_lines"
            parsed_items.append((index, candidate))

        if not parsed_items:
            return False

        self.report.add_format("raw_yaml_node_lines")
        for _source_index, item in parsed_items:
            self.candidates.append(item)

        for source_index, reason in failed_lines:
            self.report.add_issue(
                "YAML_NODE_LINE_PARSE_ERROR",
                f"第 {source_index} 行 YAML 节点解析失败：{reason}",
                source_index,
            )
        return True

    def _parse_uri_lines(self, text: str, depth: int) -> bool:
        meaningful = 0
        recognized = 0
        for index, raw_line in enumerate(text.splitlines(), 1):
            line = _strip_wrapping_quotes(raw_line)
            if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
                continue
            meaningful += 1
            match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", line)
            if not match:
                self.report.add_issue("FORMAT_LINE_UNKNOWN", f"第 {index} 行不是可识别节点 URI：{line[:80]}", index)
                continue
            scheme = match.group(1).lower()
            if scheme == "hiddify":
                recognized += 1
                self._resolve_source(line, "hiddify_wrapper", depth + 1, None)
                continue
            parser = URI_PARSERS.get(scheme)
            if parser is None:
                self.report.add_issue("UNSUPPORTED_URI_SCHEME", f"第 {index} 行协议未注册：{scheme}://", index)
                continue
            recognized += 1
            try:
                proxy = parser(line, index)
                if scheme == "hysteria2+realm+http":
                    self.report.add_issue("PLAINTEXT_RENDEZVOUS", f"第 {index} 行 Realm 使用明文 HTTP rendezvous。", index)
                proxy["_source_scheme"] = scheme
                self.candidates.append(proxy)
            except Exception as exc:
                self.report.add_issue("PARSE_ERROR", f"第 {index} 行 {scheme}:// 解析失败：{exc}", index)
        if recognized:
            self.report.add_format("uri_list")
            return True
        return meaningful > 0 and any(issue.source_index is not None for issue in self.report.issues)

    def _normalize_validate_dedupe(self) -> None:
        valid: list[dict[str, Any]] = []
        seen: dict[str, dict[str, Any]] = {}
        self.report.candidate_count = len(self.candidates)

        def reject(code: str) -> None:
            key = str(code or "PARSE_ERROR").upper()
            self.report.rejected_count += 1
            self.report.rejected_by_code[key] = self.report.rejected_by_code.get(key, 0) + 1

        for index, candidate in enumerate(self.candidates, 1):
            try:
                item = normalize_proxy_dict(candidate, index, str(candidate.get("_input_format") or "uri"))
            except (TypeError, ValueError) as exc:
                self.report.add_issue("PARSE_ERROR", f"第 {index} 个节点规范化失败：{exc}", index)
                reject("PARSE_ERROR")
                continue

            ok, code, message = validate_proxy(item)
            if not ok:
                self.report.add_issue(code, message, index)
                reject(code)
                continue

            item.pop("_input_format", None)
            item.pop("_source_scheme", None)

            # 此处只“检测重复”，不删除。
            # 原因：名称过滤发生在后续节点整理阶段。若先去重，机场的“剩余流量/到期提示”
            # 与真实节点使用同一连接参数时，提示项可能先占位，随后又被名称过滤，造成真实节点丢失。
            identity = copy.deepcopy(item)
            identity.pop("name", None)
            digest = hashlib.sha256(
                json.dumps(identity, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()

            if digest in seen:
                kept = seen[digest]
                self.report.duplicate_candidate_count += 1
                self.report.duplicates.append(
                    {
                        "duplicate_source_index": index,
                        "duplicate_name": str(item.get("name") or f"node-{index}"),
                        "first_source_index": kept["source_index"],
                        "first_name": kept["name"],
                        "type": str(item.get("type") or ""),
                        "server": str(item.get("server") or ""),
                        "port": item.get("port"),
                    }
                )
            else:
                seen[digest] = {
                    "source_index": index,
                    "name": str(item.get("name") or f"node-{index}"),
                }

            # 无论是否重复，都保留到后续“名称过滤 → 最终去重”阶段。
            valid.append(item)

        # 同名节点仍做显示名防冲突处理；这不会影响最终按连接参数去重。
        counts: dict[str, int] = {}
        for item in valid:
            base_name = str(item.get("name") or "node").strip() or "node"
            counts[base_name] = counts.get(base_name, 0) + 1
            if counts[base_name] > 1:
                item["name"] = f"{base_name} #{counts[base_name]}"
        self.report.valid = valid



# =========================================================
# SourceAwareNodeResolver｜节点整理唯一输入前置
# =========================================================

DEFAULT_PROFILE = {
    "schema_version": 1,
    "profile_name": "NodeOrganizerSourceResolver",
    "headers": {
        "User-Agent": "NodeOrganizerSourceResolver/1.0",
        "Accept": "*/*",
    },
    "http2": True,
    "follow_redirects": True,
    "timeout": 15.0,
    "verify": True,
    "max_retries": 0,
    "cache_ttl_seconds": 840,
    "max_response_bytes": 10 * 1024 * 1024,
}

def _sha256_json(value: Any) -> str:
    payload=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def _proxy_fingerprint(proxy: dict[str, Any]) -> str:
    value=copy.deepcopy(proxy)
    value.pop("name",None)
    for key in list(value):
        if str(key).startswith("_qpc_"):
            value.pop(key,None)
    return _sha256_json(value)

def _safe_source_label(value: str) -> str:
    text=re.sub(r"\s+"," ",str(value or "")).strip()
    return text[:120] if text else "未命名来源"

def _guess_inline_label(text: str,index: int) -> str:
    head="\n".join(str(text or "").splitlines()[:16])
    patterns=[
        r"(?mi)^\s*##+\s*([^#\r\n]{2,60}?(?:Clash|Mihomo|配置文件|订阅))\s*$",
        r"(?mi)^\s*#\s*([^#\r\n]{2,60}?(?:Clash|Mihomo|配置文件|订阅))\s*$",
    ]
    for pattern in patterns:
        m=re.search(pattern,head)
        if m:
            return _safe_source_label(m.group(1))
    return f"内联输入 {index}"

def _parse_labeled_source_line(line: str):
    text=str(line or "").strip()
    for sep in ("|","=>","→","\t"):
        if sep in text:
            left,right=text.split(sep,1)
            right=right.strip()
            if InputResolver._is_http_url(right) or right.lower().startswith(("hiddify://","ssconf://")):
                return _safe_source_label(left),right
            p=Path(right.strip().strip('"'))
            try:
                if p.is_file():
                    return _safe_source_label(left),right
            except OSError:
                pass
    return "",text

def _is_standalone_source_ref(text: str) -> bool:
    label,value=_parse_labeled_source_line(text)
    v=value.strip()
    if InputResolver._is_http_url(v) or v.lower().startswith(("hiddify://","ssconf://")):
        return True
    try:
        return Path(v.strip('"')).is_file()
    except OSError:
        return False

def _split_top_level_sources(raw: str):
    text=_normalized_text(raw)
    if not text:
        return []
    # 多个 YAML 文档是天然多来源。
    docs=re.split(r"(?m)^\s*---\s*$",text)
    docs=[d.strip() for d in docs if d.strip()]
    if len(docs)>1 and all(("proxies:" in d or "proxy-providers:" in d or "outbounds" in d) for d in docs):
        return [("",d) for d in docs]

    lines=[ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#","//",";"))]
    if len(lines)>1 and all(_is_standalone_source_ref(ln) for ln in lines):
        return [_parse_labeled_source_line(ln) for ln in lines]
    return [("",text)]

def _unwrap_source_reference(text: str):
    value=_normalized_text(text)
    lower=value.lower()
    if lower.startswith("hiddify://import/"):
        body=value[len("hiddify://import/"):].split("#",1)[0]
        return unquote(body).strip()
    if lower.startswith("hiddify://install-"):
        parsed=urlsplit(value)
        query=parse_qs(parsed.query,keep_blank_values=True)
        return unquote(_first(query,"url")).strip()
    if lower.startswith("ssconf://"):
        inner=unquote(value[len("ssconf://"):].split("#",1)[0]).lstrip("/")
        if inner and not inner.lower().startswith(("http://","https://")):
            inner="https://"+inner
        return inner
    return value

def _materialize_source(raw: str,fetcher: ClashMetaFetcher):
    value=_normalized_text(raw)
    meta={"kind":"inline","source_ref":"","http_status":None,"http_version":None,"final_url":None}
    for _ in range(4):
        unwrapped=_unwrap_source_reference(value)
        if unwrapped!=value:
            meta["kind"]="wrapper"
            value=unwrapped
            continue
        break
    if InputResolver._is_http_url(value):
        text,info=fetcher.fetch(value,None)
        meta.update({
            "kind":"subscription",
            "source_ref":_safe_url(value),
            "http_status":info.get("status"),
            "http_version":info.get("http_version"),
            "final_url":info.get("final_url") or _safe_url(value),
        })
        return _normalized_text(text),meta
    if "\n" not in value:
        p=Path(value.strip().strip('"'))
        try:
            if p.is_file():
                meta.update({"kind":"file","source_ref":str(p),"final_url":None})
                return _normalized_text(p.read_text(encoding="utf-8-sig")),meta
        except OSError:
            pass
    return value,meta

def _decode_for_context(text: str):
    current=_normalized_text(text)
    for _ in range(4):
        decoded=_b64_decode_text(current)
        if not decoded:
            break
        current=_normalized_text(decoded)
    return current

def _extract_top_level_block(text: str,key: str) -> str:
    lines=str(text or "").splitlines()
    start=None
    base=0
    pat=re.compile(r"^\s*"+re.escape(key)+r"\s*:\s*(?:#.*)?$")
    for i,line in enumerate(lines):
        if pat.match(line):
            start=i
            base=len(line)-len(line.lstrip(" "))
            break
    if start is None:
        return ""
    out=[lines[start]]
    for line in lines[start+1:]:
        stripped=line.strip()
        if not stripped:
            out.append(line); continue
        indent=len(line)-len(line.lstrip(" "))
        if indent<=base and re.match(r"^[A-Za-z0-9_.\"'+-][^:]*\s*:",line):
            break
        out.append(line)
    return "\n".join(out)

def _structured_value_for_context(text: str):
    candidate=_decode_for_context(text)
    if candidate[:1] in {"{","["}:
        try:
            value=json.loads(candidate)
            if isinstance(value,dict):
                return value
        except Exception:
            pass
    try:
        value=yaml.load(candidate,Loader=StrictBoolLoader)
        if isinstance(value,dict):
            return value
    except Exception:
        pass

    # 混杂说明文字时，只抢救与节点连接相关的顶层块。
    merged={}
    for key in ("dns","hosts"):
        block=_extract_top_level_block(candidate,key)
        if not block:
            continue
        try:
            part=yaml.load(block,Loader=StrictBoolLoader)
            if isinstance(part,dict) and key in part:
                merged[key]=part[key]
        except Exception:
            pass
    return merged if merged else None

def _domain_match(pattern: str,host: str) -> bool:
    p=str(pattern or "").strip().lower().rstrip(".")
    h=str(host or "").strip().lower().rstrip(".")
    if not p or not h:
        return False
    if p.startswith("+."):
        suffix=p[2:]
        return h==suffix or h.endswith("."+suffix)
    if p.startswith("*."):
        suffix=p[2:]
        return h.endswith("."+suffix) and h!=suffix
    if p.startswith("."):
        suffix=p[1:]
        return h==suffix or h.endswith("."+suffix)
    return p==h

def _clean_resolver_value(value):
    if isinstance(value,str):
        s=value.strip()
        return s if s else None
    if isinstance(value,list):
        out=[]
        for item in value:
            if isinstance(item,str) and item.strip():
                out.append(item.strip())
        return out or None
    return None

def _is_plain_hostname(value: str) -> bool:
    h = str(value or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or "." not in h:
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in h.split("."))

def _is_opaque_server(value: str) -> bool:
    raw = str(value or "").strip()
    if len(raw) < 24 or re.fullmatch(r"\[?[0-9a-fA-F:.]+\]?", raw):
        return False
    return not _is_plain_hostname(raw)

def _is_domain_policy_key(key: str) -> bool:
    p = str(key or "").strip().lower()
    if not p or ":" in p or "," in p or any(ch.isspace() for ch in p):
        return False
    if p.startswith(("+.", "*.")):
        p = p[2:]
    elif p.startswith("."):
        p = p[1:]
    return _is_plain_hostname(p)

def _extract_resolver_contract(text: str,nodes: list[dict[str,Any]]):
    obj=_structured_value_for_context(text)
    if not isinstance(obj,dict):
        return {"special":False}
    dns=obj.get("dns") if isinstance(obj.get("dns"),dict) else {}
    servers=sorted({
        str(n.get("server") or "").strip()
        for n in nodes
        if str(n.get("server") or "").strip()
    })
    domain_servers=[s for s in servers if not re.fullmatch(r"\[?[0-9a-fA-F:.]+\]?",s)]
    opaque_servers=[s for s in domain_servers if _is_opaque_server(s)]
    contract={
        "special":False,
        "proxy-server-nameserver":_clean_resolver_value(dns.get("proxy-server-nameserver")),
        "proxy-server-nameserver-policy":{},
        "default-nameserver":_clean_resolver_value(dns.get("default-nameserver")),
        "respect-rules":bool(dns.get("respect-rules")) if "respect-rules" in dns else None,
        "ipv6":bool(dns.get("ipv6")) if "ipv6" in dns else None,
        "hosts":{},
        "node-servers":domain_servers,
    }
    policy=dns.get("proxy-server-nameserver-policy")
    if isinstance(policy,dict):
        for key,value in policy.items():
            key_str=str(key)
            matched = any(_domain_match(key_str,host) for host in domain_servers)
            if not matched and opaque_servers and _is_domain_policy_key(key_str):
                matched = True
            if matched:
                cleaned=_clean_resolver_value(value)
                if cleaned:
                    contract["proxy-server-nameserver-policy"][key_str]=cleaned

    hosts=obj.get("hosts") if isinstance(obj.get("hosts"),dict) else {}
    for key,value in hosts.items():
        if any(_domain_match(str(key),host) for host in domain_servers):
            if isinstance(value,(str,list)):
                contract["hosts"][str(key)]=copy.deepcopy(value)

    contract["special"]=bool(
        contract["proxy-server-nameserver"]
        or contract["proxy-server-nameserver-policy"]
        or contract["hosts"]
    )
    return contract

def _source_id(index:int,label:str,meta:dict,content:str):
    seed="|".join([
        str(index),str(label or ""),str(meta.get("kind") or ""),
        str(meta.get("source_ref") or meta.get("final_url") or ""),
        hashlib.sha256(content.encode("utf-8")).hexdigest()[:16],
    ])
    return "src_"+hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]

def _resolver_for_host(contract:dict,host:str):
    policy=contract.get("proxy-server-nameserver-policy") or {}
    for pattern,value in policy.items():
        if _domain_match(pattern,host):
            return copy.deepcopy(value),"policy:"+str(pattern)
    value=contract.get("proxy-server-nameserver")
    if value:
        return copy.deepcopy(value),"source-global"
    return None,""

def _compile_policy_preview(sources:dict,proxies:list,bindings:dict):
    domain_candidates={}
    for proxy in proxies:
        host=str(proxy.get("server") or "").strip()
        if not host or re.fullmatch(r"\[?[0-9a-fA-F:.]+\]?",host):
            continue
        fp=_proxy_fingerprint(proxy)
        for sid in bindings.get(fp,[]):
            source=sources.get(sid) or {}
            contract=source.get("resolver_contract") or {}
            resolvers,mode=_resolver_for_host(contract,host)
            if not resolvers:
                continue
            domain_candidates.setdefault(host,[]).append({
                "source_id":sid,
                "resolvers":resolvers,
                "mode":mode,
            })
    policy={}
    conflicts=[]
    for host,cands in sorted(domain_candidates.items()):
        normalized={}
        for cand in cands:
            key=json.dumps(cand["resolvers"],ensure_ascii=False,sort_keys=True)
            normalized.setdefault(key,{"resolvers":cand["resolvers"],"source_ids":[],"modes":[]})
            normalized[key]["source_ids"].append(cand["source_id"])
            normalized[key]["modes"].append(cand["mode"])
        if len(normalized)==1:
            item=next(iter(normalized.values()))
            policy[host]=item["resolvers"]
        else:
            conflicts.append({
                "server":host,
                "contracts":[
                    {"resolvers":v["resolvers"],"source_ids":sorted(set(v["source_ids"]))}
                    for v in normalized.values()
                ],
                "message":"同一节点域名来自多个来源，但声明了不同节点 DNS；不能静默合并。",
            })
    return policy,conflicts

QPC_HANDOFF_MARKER = "# QPC-NODE-HANDOFF:1"
QPC_HANDOFF_DATA_PREFIX = "# QPC-HANDOFF-DATA:"
QPC_HANDOFF_END_PREFIX = "# QPC-HANDOFF-END:"


def _extract_qpc_handoff(text: str):
    """Return (node_text, meta|None). Invalid/stale markers are ignored safely."""
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    if QPC_HANDOFF_MARKER not in raw:
        return raw, None
    chunks = []
    kept = []
    end_checksum = ""
    in_marker = False
    for line in raw.split("\n"):
        if line.strip() == QPC_HANDOFF_MARKER:
            in_marker = True
            continue
        if line.startswith(QPC_HANDOFF_DATA_PREFIX):
            in_marker = True
            chunks.append(line[len(QPC_HANDOFF_DATA_PREFIX):].strip())
            continue
        if line.startswith("# QPC-HANDOFF-SPECIAL:"):
            in_marker = True
            continue
        if line.startswith(QPC_HANDOFF_END_PREFIX):
            in_marker = True
            end_checksum = line[len(QPC_HANDOFF_END_PREFIX):].strip()
            continue
        if in_marker and line.startswith("# QPC-HANDOFF-"):
            continue
        kept.append(line)
    node_text = "\n".join(kept).rstrip("\n")
    if not chunks:
        return node_text, None
    try:
        token = "".join(chunks)
        token += "=" * (-len(token) % 4)
        raw_meta = zlib.decompress(base64.urlsafe_b64decode(token.encode("ascii")))
        if end_checksum and hashlib.sha256(raw_meta).hexdigest()[:16] != end_checksum:
            return node_text, None
        meta = json.loads(raw_meta.decode("utf-8"))
        if not isinstance(meta, dict) or meta.get("kind") != "qpc-node-handoff":
            return node_text, None
        expected = str(meta.get("node_text_sha256") or "")
        actual = hashlib.sha256(node_text.encode("utf-8")).hexdigest()
        if expected and expected != actual:
            return node_text, None
        return node_text, meta
    except Exception:
        return node_text, None


def _apply_existing_handoff(bundle: dict, meta: dict | None):
    if not isinstance(meta, dict) or not isinstance(bundle, dict):
        return bundle
    sources = meta.get("sources")
    bindings = meta.get("node_bindings")
    if isinstance(sources, dict):
        bundle["sources"] = copy.deepcopy(sources)
        bundle["source_count"] = len(sources)
        bundle["special_source_count"] = sum(
            1 for s in sources.values()
            if bool(((s or {}).get("resolver_contract") or {}).get("special"))
        )
    if isinstance(bindings, dict):
        bundle["node_bindings"] = copy.deepcopy(bindings)
    policy = meta.get("compiled_proxy_server_nameserver_policy")
    if isinstance(policy, dict):
        bundle["compiled_proxy_server_nameserver_policy"] = copy.deepcopy(policy)
    conflicts = meta.get("resolver_conflicts")
    if isinstance(conflicts, list):
        bundle["resolver_conflicts"] = copy.deepcopy(conflicts)
    bundle.setdefault("issues", []).append({
        "code": "QPC_HANDOFF_REUSED",
        "severity": "info",
        "message": "已识别节点整理 Handoff 标记；沿用原节点来源与连接上下文，不重复丢失 Source Context。",
    })
    return bundle


class SourceAwareNodeResolver:
    """统一输入入口：复用转Mihomo配置成熟解析能力，并额外保留每个来源的节点连接上下文。"""

    def __init__(self,profile:dict[str,Any]|None=None):
        self.profile=copy.deepcopy(profile or DEFAULT_PROFILE)
        self.aggregate_issues=[]
        self.sources={}
        self.bindings={}
        self.proxies=[]
        self.candidate_count=0
        self.rejected_count=0
        self.rejected_by_code={}
        # 保留旧字段 duplicate_count 表示“实际提前去重数量”；新版不提前删除，因此保持 0。
        self.duplicate_count=0
        self.duplicate_candidate_count=0
        self.format_kinds=[]

    def resolve(self,raw_input:str):
        units=_split_top_level_sources(raw_input)
        if not units:
            return self._bundle("FAILED")
        shared_report=InputReport()
        fetcher=ClashMetaFetcher(self.profile,shared_report,insecure_override=False)
        proxy_seen={}
        for index,(label_override,unit) in enumerate(units,1):
            try:
                content,meta=_materialize_source(unit,fetcher)
            except Exception as exc:
                self.aggregate_issues.append({
                    "code":"SOURCE_FETCH_ERROR","severity":"error",
                    "source_index":index,"message":str(exc),
                })
                continue
            label=label_override or (
                Path(meta["source_ref"]).name if meta.get("kind")=="file" and meta.get("source_ref")
                else (urlsplit(unit).hostname or "") if InputResolver._is_http_url(unit)
                else _guess_inline_label(content,index)
            )
            label=_safe_source_label(label)
            sid=_source_id(index,label,meta,content)

            resolver=InputResolver(profile=self.profile,insecure=False)
            # 已经 materialize，避免订阅二次请求；provider 内部 URL 仍由 InputResolver 按原逻辑处理。
            report=resolver.resolve(content,origin=meta.get("kind") or "inline")
            self.candidate_count += int(report.candidate_count or 0)
            self.rejected_count += int(report.rejected_count or 0)
            for code, count in (report.rejected_by_code or {}).items():
                key = str(code or "PARSE_ERROR").upper()
                self.rejected_by_code[key] = self.rejected_by_code.get(key, 0) + int(count or 0)

            for fmt in report.format_kinds:
                if fmt not in self.format_kinds:
                    self.format_kinds.append(fmt)
            for issue in report.issues:
                item=issue.as_dict()
                item["source_id"]=sid
                item["source_label"]=label
                self.aggregate_issues.append(item)

            contract=_extract_resolver_contract(content,report.valid)
            source_record={
                "id":sid,
                "label":label,
                "kind":meta.get("kind") or "inline",
                "source_ref":meta.get("source_ref") or meta.get("final_url") or "",
                "http_status":meta.get("http_status"),
                "http_version":meta.get("http_version"),
                "format_kinds":list(report.format_kinds),
                "candidate_count":int(report.candidate_count or 0),
                "valid_count":len(report.valid),
                "rejected_count":int(report.rejected_count or 0),
                "duplicate_candidate_count":int(report.duplicate_candidate_count or 0),
                "resolver_contract":contract,
            }
            self.sources[sid]=source_record

            for proxy in report.valid:
                clean=copy.deepcopy(proxy)
                fp=_proxy_fingerprint(clean)
                self.bindings.setdefault(fp,[])
                if sid not in self.bindings[fp]:
                    self.bindings[fp].append(sid)
                if fp in proxy_seen:
                    self.duplicate_candidate_count+=1
                else:
                    proxy_seen[fp]=True
                # 不在这里删除重复。最终去重必须发生在名称过滤之后。
                self.proxies.append(clean)

        policy_preview,conflicts=_compile_policy_preview(self.sources,self.proxies,self.bindings)
        for conflict in conflicts:
            self.aggregate_issues.append({
                "code":"SOURCE_RESOLVER_CONFLICT",
                "severity":"warning",
                "message":conflict["message"]+" server="+conflict["server"],
                "server":conflict["server"],
            })
        has_loss = self.rejected_count > 0 or any(x.get("severity")=="error" for x in self.aggregate_issues)
        status="SUCCESS" if self.proxies and not has_loss else ("PARTIAL" if self.proxies else "FAILED")
        bundle=self._bundle(status)
        bundle["compiled_proxy_server_nameserver_policy"]=policy_preview
        bundle["resolver_conflicts"]=conflicts
        return bundle

    def _bundle(self,status:str):
        special=sum(1 for s in self.sources.values() if (s.get("resolver_contract") or {}).get("special"))
        return {
            "schema_version":1,
            "kind":"qpc-source-aware-node-bundle",
            "status":status,
            "candidate_count":self.candidate_count,
            "proxy_count":len(self.proxies),
            "rejected_count":self.rejected_count,
            "rejected_by_code":copy.deepcopy(self.rejected_by_code),
            "source_count":len(self.sources),
            "special_source_count":special,
            "duplicate_count":self.duplicate_count,
            "duplicate_candidate_count":self.duplicate_candidate_count,
            "format_kinds":list(self.format_kinds),
            "sources":copy.deepcopy(self.sources),
            "node_bindings":copy.deepcopy(self.bindings),
            "proxies":copy.deepcopy(self.proxies),
            "issues":copy.deepcopy(self.aggregate_issues),
        }

def _write_atomic(path:Path,text:str):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+".tmp")
    tmp.write_text(text,encoding="utf-8",newline="\n")
    tmp.replace(path)

def _proxies_as_flow_yaml(proxies:list[dict[str,Any]]) -> str:
    lines=["proxies:"]
    for proxy in proxies:
        lines.append("  - "+json.dumps(proxy,ensure_ascii=False,separators=(",",":"),default=str))
    return "\n".join(lines)+"\n"

def _summary(bundle:dict) -> str:
    issues=bundle.get("issues") or []
    errors=sum(1 for x in issues if x.get("severity")=="error")
    warnings=len(issues)-errors
    return (
        f"统一输入完成｜候选 {bundle.get('candidate_count',0)}｜可整理 {bundle.get('proxy_count',0)}"
        f"｜来源 {bundle.get('source_count',0)}｜特殊上下文 {bundle.get('special_source_count',0)}"
        f"｜候选重复 {bundle.get('duplicate_candidate_count',0)}｜结构未采用 {bundle.get('rejected_count',0)}"
        f"｜警告 {warnings}｜错误 {errors}"
    )

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--input-file",type=Path,required=True)
    parser.add_argument("--bundle-file",type=Path,required=True)
    parser.add_argument("--proxies-file",type=Path,required=True)
    parser.add_argument("--report-file",type=Path,required=True)
    args=parser.parse_args()

    raw=args.input_file.read_text(encoding="utf-8-sig") if args.input_file.is_file() else ""
    clean_raw, existing_handoff = _extract_qpc_handoff(raw)
    resolver=SourceAwareNodeResolver()
    bundle=resolver.resolve(clean_raw)
    bundle=_apply_existing_handoff(bundle, existing_handoff)
    _write_atomic(args.bundle_file,json.dumps(bundle,ensure_ascii=False,indent=2)+"\n")
    _write_atomic(args.proxies_file,_proxies_as_flow_yaml(bundle.get("proxies") or []))
    report={
        "status":bundle.get("status"),
        "summary":_summary(bundle),
        "candidate_count":bundle.get("candidate_count"),
        "proxy_count":bundle.get("proxy_count"),
        "rejected_count":bundle.get("rejected_count"),
        "rejected_by_code":bundle.get("rejected_by_code") or {},
        "source_count":bundle.get("source_count"),
        "special_source_count":bundle.get("special_source_count"),
        "duplicate_count":bundle.get("duplicate_count"),
        "duplicate_candidate_count":bundle.get("duplicate_candidate_count"),
        "format_kinds":bundle.get("format_kinds"),
        "resolver_policy_count":len(bundle.get("compiled_proxy_server_nameserver_policy") or {}),
        "resolver_conflict_count":len(bundle.get("resolver_conflicts") or []),
        "issues":bundle.get("issues") or [],
    }
    _write_atomic(args.report_file,json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print(report["summary"])
    if bundle.get("status")=="FAILED":
        for issue in (bundle.get("issues") or [])[:6]:
            print("• ["+str(issue.get("code") or "ERROR")+"] "+str(issue.get("message") or ""))
        return 2
    return 0

if __name__=="__main__":
    raise SystemExit(main())
