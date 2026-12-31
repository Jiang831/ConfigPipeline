#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compile modular proxy configuration components for Mihomo targets.

The runtime source of truth is the components/ tree. No complete legacy
template is read or embedded by this compiler.
"""

from __future__ import annotations

import argparse
import csv
import copy
import json
import re
import os
import time
import base64
import hashlib
import zlib
import ipaddress
import sys
import textwrap
import tempfile
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError as exc:  
    raise SystemExit("缺少依赖 PyYAML，请先执行：python -m pip install -r requirements.txt") from exc

ROOT = Path(__file__).resolve().parent
DEFAULT_COMPONENTS = ROOT / "components"
DEFAULT_NODES = DEFAULT_COMPONENTS / "common" / "nodes.yaml"
DEFAULT_OUTPUT_DIR = ROOT / "dist"
DASHBOARD_TOPOLOGY_FILE = Path(os.environ.get("CP_DASHBOARD_TOPOLOGY_FILE") or str(Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "Quicker" / "NodeQuality" / "dashboard-topology.json"))
DASHBOARD_CONTRACT_ID = "qpc-node-quality-v4"
DASHBOARD_TOPOLOGY_SCHEMA = 2
DASHBOARD_QUALITY_SCHEMA = 5

TARGETS = ("openclash_router", "clash_meta_mobile")
ENDPOINT_TARGETS = ("clash_meta_mobile", "clash_meta_mobile_tailscale", "clash_meta_mobile_tailscale_plus")
OUTPUT_TARGETS = ("openclash_router",) + ENDPOINT_TARGETS
OUTPUT_NAMES = {
    "openclash_router": "gateway.yaml",
    "clash_meta_mobile": "endpoint.yaml",
    "clash_meta_mobile_tailscale": "endpoint-tailscale.yaml",
    "clash_meta_mobile_tailscale_plus": "endpoint-tailscale-plus.yaml",
}
LATEST_OUTPUT_NAMES = {
    "openclash_router": "latest_openclash_router.yaml",
    "clash_meta_mobile": "latest_clash_meta_mobile.yaml",
    "clash_meta_mobile_tailscale": "latest_clash_meta_mobile_tailscale.yaml",
    "clash_meta_mobile_tailscale_plus": "latest_clash_meta_mobile_tailscale_plus.yaml",
}
TARGET_DISPLAY_NAMES = {
    "openclash_router": "网关配置（OpenClash）",
    "clash_meta_mobile": "常规通用配置",
    "clash_meta_mobile_tailscale": "Tailscale 组网配置",
    "clash_meta_mobile_tailscale_plus": "Tailscale 组网加强配置",
}

REGION_TIER_USABLE_MIN = 2

class StrictBoolLoader(yaml.SafeLoader):
    """YAML 1.1 loader that does not turn `off` into False."""

StrictBoolLoader.yaml_implicit_resolvers = copy.deepcopy(
    yaml.SafeLoader.yaml_implicit_resolvers
)
for first, mappings in list(StrictBoolLoader.yaml_implicit_resolvers.items()):
    StrictBoolLoader.yaml_implicit_resolvers[first] = [
        (tag, regexp)
        for tag, regexp in mappings
        if tag != "tag:yaml.org,2002:bool"
    ]
STRICT_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
for first in "tTfF":
    StrictBoolLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", STRICT_BOOL_RE, [first]
    )

class ConfigError(RuntimeError):
    pass

def unique(items: Iterable[str]) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()
    for value in items:
        if value not in seen:
            seen.add(value)
            output.append(value)
    return output

def load_yaml(path: Path) -> Any:
    if not path.is_file():
        raise ConfigError(f"缺少组件文件：{path}")
    return yaml.load(path.read_text(encoding="utf-8-sig"), Loader=StrictBoolLoader)

def load_json(path: Path) -> Any:
    if not path.is_file():
        raise ConfigError(f"缺少组件文件：{path}")
    return json.loads(path.read_text(encoding="utf-8-sig"))

def require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{label} 必须是映射对象。")
    return value

def require_schema(
    value: dict[str, Any], label: str, allowed_versions: Iterable[int] = (1,)
) -> dict[str, Any]:
    allowed = tuple(int(item) for item in allowed_versions)
    version = value.get("schema_version")
    if version not in allowed:
        allowed_text = ", ".join(str(item) for item in allowed)
        raise ConfigError(
            f"{label} 的 schema_version={version!r}，"
            f"当前编译器仅支持版本：{allowed_text}。"
        )
    return value

def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)

def normalize_nodes(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        if "schema_version" in raw and raw.get("schema_version") != 1:
            raise ConfigError(
                f"节点源 schema_version={raw.get('schema_version')!r}，当前只支持版本 1。"
            )
        raw = raw.get("proxies", raw.get("nodes", []))
    if not isinstance(raw, list):
        raise ConfigError("节点源必须是列表，或包含 proxies 列表的 YAML/JSON。")
    nodes: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for index, value in enumerate(raw, 1):
        if not isinstance(value, dict):
            raise ConfigError(f"第 {index} 个节点不是映射对象。")
        node = copy.deepcopy(value)
        for key in list(node):
            if node[key] is None or node[key] == "":
                del node[key]
        missing = [key for key in ("name", "type") if key not in node]
        if missing:
            raise ConfigError(f"第 {index} 个节点缺少字段：{', '.join(missing)}")
        node["name"] = str(node["name"]).strip()
        node["type"] = str(node["type"]).strip().lower()
        if node["type"] == "zerotier":
            if not str(node.get("network") or "").strip():
                raise ConfigError(f"ZeroTier 节点 {node['name']} 缺少 network。")
        elif node["type"] != "tailscale":
            missing = [key for key in ("server",) if key not in node]
            if missing:
                raise ConfigError(f"节点 {node['name']} 缺少字段：{', '.join(missing)}")
            node["server"] = str(node["server"]).strip()
            alternate_port = (
                node["type"] == "mieru" and node.get("port-range") not in (None, "")
            ) or (
                node["type"] in {"hysteria2", "hy2"} and node.get("ports") not in (None, "")
            )
            if node.get("port") in (None, ""):
                if not alternate_port:
                    raise ConfigError(f"节点 {node['name']} 缺少字段：port")
            else:
                try:
                    node["port"] = int(node["port"])
                except (TypeError, ValueError) as exc:
                    raise ConfigError(f"节点 {node['name']} 的 port 不是整数。") from exc
                if not 1 <= node["port"] <= 65535:
                    raise ConfigError(f"节点 {node['name']} 的 port 超出 1..65535。")
            if node["type"] == "mieru" and node.get("port") is not None and node.get("port-range"):
                raise ConfigError(f"Mieru 节点 {node['name']} 的 port 与 port-range 不能同时设置。")
        if node["name"] in seen_names:
            raise ConfigError(f"节点名称重复：{node['name']}")
        seen_names.add(node["name"])
        nodes.append(node)
    if not nodes:
        raise ConfigError(
            "公共节点源为空。请把节点写入 components/common/nodes.yaml，"
            "或通过 --nodes-file 指定一份含 proxies 的文件。"
        )
    return nodes

def load_nodes(path: Path) -> list[dict[str, Any]]:
    try:
        data = load_json(path) if path.suffix.lower() == ".json" else load_yaml(path)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"无法解析节点文件 {path}：{exc}") from exc
    return normalize_nodes(data)

def normalize_text(value: str) -> str:
    value = (value or "").strip().lower()
    value = re.sub(r"[_\-.|/]+", " ", value)
    return re.sub(r"\s+", " ", value)

def normalize_ascii(value: str) -> str:
    folded = unicodedata.normalize("NFKD", value or "")
    folded = "".join(ch for ch in folded if not unicodedata.combining(ch))
    return normalize_text(folded)

def strip_flags(value: str) -> str:
    return re.sub(r"[🇦-🇿]{2}", " ", value or "")

def ascii_tokens(value: str) -> list[str]:
    return re.findall(r"[a-z]+", normalize_ascii(strip_flags(value)))

def detect_region(name: str, server: str, regions: dict[str, Any]) -> str:
    for item in regions.get("regions", []):
        group = str(item.get("group", ""))
        flag = group.split()[0] if " " in group else ""
        if flag and flag in name:
            return group

    name_clean = strip_flags(name)
    name_norm = normalize_text(name_clean)
    server_norm = normalize_text(server)
    name_ascii = normalize_ascii(name_clean)
    server_ascii = normalize_ascii(server)
    tokens = set(ascii_tokens(name_clean) + ascii_tokens(server))

    server_hints = {
        "hkg": "🇭🇰 香港节点",
        "hk": "🇭🇰 香港节点",
        "jpv": "🇯🇵 日本节点",
        "jp": "🇯🇵 日本节点",
        "sgv": "🇸🇬 新加坡节点",
        "sg": "🇸🇬 新加坡节点",
        "usv": "🇺🇸 美国节点",
        "us": "🇺🇸 美国节点",
        "twv": "🇹🇼 台湾节点",
        "tw": "🇹🇼 台湾节点",
        "krv": "🇰🇷 韩国节点",
        "kr": "🇰🇷 韩国节点",
    }
    for token in re.findall(r"(?<![a-z])([a-z]{2,3})(?![a-z])", server_ascii):
        if token in server_hints:
            return server_hints[token]

    for item in regions.get("regions", []):
        group = str(item.get("group", ""))
        for alias in item.get("aliases", []):
            alias_raw = str(alias).strip()
            alias_norm = normalize_text(alias_raw)
            alias_ascii = normalize_ascii(alias_raw)
            if not alias_norm:
                continue
            if re.search(r"[\u4e00-\u9fff]", alias_raw):
                if alias_norm in name_norm or alias_norm in server_norm:
                    return group
            elif re.fullmatch(r"[a-z]{2}", alias_ascii):
                if alias_ascii in tokens:
                    return group
            elif alias_ascii in name_ascii or alias_ascii in server_ascii:
                return group
    return "❓ 未知地区"

def classify_nodes(nodes: list[dict[str, Any]], regions: dict[str, Any]) -> dict[str, Any]:
    # 同时保留“精确国家/地区索引”和“现有宏观策略组索引”。
    # 这样法国/德国等仍可归入“欧洲地区”供普通策略组使用，同时业务组又能精准提取 FR/DE 的具体节点。
    raw: dict[str, list[str]] = defaultdict(list)
    for node in nodes:
        endpoint_hint = node.get("server") or node.get("hostname") or node.get("network") or ""
        region = detect_region(str(node["name"]), str(endpoint_hint), regions)
        raw[region].append(str(node["name"]))

    region_code_map = {
        str(item.get("group", "")): str(item.get("code", "")).strip().upper()
        for item in regions.get("regions", [])
        if isinstance(item, dict) and item.get("group") and item.get("code")
    }
    raw_by_region = {key: unique(value) for key, value in raw.items()}
    raw_by_code: dict[str, list[str]] = defaultdict(list)
    for region, names in raw_by_region.items():
        code = region_code_map.get(region, "")
        if code:
            raw_by_code[code].extend(names)

    core = set(regions.get("core_region_groups", []))
    macro_map = regions.get("region_to_macro_group", {})
    grouped: dict[str, list[str]] = defaultdict(list)
    for region, names in raw_by_region.items():
        if region in core or region == "❓ 未知地区":
            grouped[region].extend(names)
        elif region in macro_map:
            grouped[str(macro_map[region])].extend(names)
        else:
            grouped["❓ 未知地区"].extend(names)

    order = list(regions.get("core_region_order", []))
    for name in grouped:
        if name not in order:
            order.append(name)
    existing = [name for name in order if grouped.get(name)]
    return {
        "all_names": [str(node["name"]) for node in nodes],
        "by_region": {key: unique(value) for key, value in grouped.items()},
        "raw_by_region": raw_by_region,
        "raw_by_code": {key: unique(value) for key, value in raw_by_code.items()},
        "existing_regions": existing,
        "counts": {key: len(unique(value)) for key, value in grouped.items()},
    }


def validate_service_region_policy(
    policy: dict[str, Any], blueprint: dict[str, Any], regions: dict[str, Any]
) -> None:
    services = policy.get("services", {}) or {}
    if not isinstance(services, dict):
        raise ConfigError("service_region_policy.yaml 的 services 必须是映射对象。")
    known_groups = {
        str(group.get("name"))
        for group in blueprint.get("groups", [])
        if isinstance(group, dict) and group.get("name")
    }
    known_codes = {
        str(item.get("code", "")).strip().upper()
        for item in regions.get("regions", [])
        if isinstance(item, dict) and item.get("code")
    }
    for service_name, entry in services.items():
        if str(service_name) not in known_groups:
            raise ConfigError(f"service_region_policy.yaml 引用了不存在的策略组：{service_name}")
        if not isinstance(entry, dict):
            raise ConfigError(f"service_region_policy.yaml 的 {service_name} 必须是映射对象。")
        codes = entry.get("direct_node_regions", []) or []
        if not isinstance(codes, list):
            raise ConfigError(f"service_region_policy.yaml 的 {service_name}.direct_node_regions 必须是列表。")
        for code in codes:
            normalized = str(code).strip().upper()
            if normalized not in known_codes:
                raise ConfigError(f"service_region_policy.yaml 的 {service_name} 含未知地区代码：{code}")


def service_direct_node_candidates(
    group_name: str, policy: dict[str, Any], raw_by_code: dict[str, list[str]]
) -> list[str]:
    entry = (policy.get("services", {}) or {}).get(group_name, {}) or {}
    if not isinstance(entry, dict):
        return []
    result: list[str] = []
    for code in entry.get("direct_node_regions", []) or []:
        result.extend(raw_by_code.get(str(code).strip().upper(), []))
    return unique(result)

def automatic_group_name(region: str) -> str:
    return region.replace("节点", "自动") if "节点" in region else f"{region}自动"

def _version_tuple(value: Any) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", str(value or ""))
    return tuple(int(part) for part in numbers[:4]) if numbers else (0,)

def capability_enabled(capabilities: dict[str, Any], version_contract: dict[str, Any], name: str) -> bool:
    feature = require_mapping((capabilities.get("features") or {}).get(name, {}), f"capability:{name}")
    if not truthy(feature.get("enabled", False)):
        return False
    baseline = _version_tuple(version_contract.get("mihomo_baseline_version"))
    minimum = _version_tuple(feature.get("min_version"))
    return baseline >= minimum

def compile_mihomo_groups(
    groups: list[dict[str, Any]], capabilities: dict[str, Any], version_contract: dict[str, Any]
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    allow_default = capability_enabled(capabilities, version_contract, "default_selected")
    for group in groups:
        compiled = {key: copy.deepcopy(value) for key, value in group.items() if not key.startswith("x-")}
        if allow_default and str(group.get("type") or "") == "select":
            default = group.get("x-default")
            if default in group.get("proxies", []):
                compiled["default-selected"] = default
        output.append(compiled)
    return output

def build_proxy_groups(
    nodes: list[dict[str, Any]], blueprint: dict[str, Any], regions: dict[str, Any],
    service_region_policy: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    service_region_policy = service_region_policy or {"schema_version": 1, "services": {}}
    validate_service_region_policy(service_region_policy, blueprint, regions)
    classified = classify_nodes(nodes, regions)
    all_names = classified["all_names"]
    existing_regions = classified["existing_regions"]
    by_region = classified["by_region"]
    raw_by_code = classified["raw_by_code"]
    health = blueprint.get("health_check", {})

    dynamic_regions: list[dict[str, Any]] = []
    auto_candidates: list[str] = []
    for region in existing_regions:
        names = by_region.get(region, [])
        if len(names) >= REGION_TIER_USABLE_MIN:
            auto = automatic_group_name(region)
            dynamic_regions.append(
                {
                    "name": auto,
                    "type": "url-test",
                    "url": health.get("url", "https://www.gstatic.com/generate_204"),
                    "interval": int(health.get("interval_seconds", 300)),
                    "tolerance": int(health.get("tolerance_ms", 50)),
                    "lazy": bool(health.get("lazy", True)),
                    "timeout": int(health.get("timeout_ms", 5000)),
                    "max-failed-times": int(health.get("max_failed_times", 2)),
                    "expected-status": health.get("expected_status", 204),
                    "proxies": names,
                    "x-role": "region-auto",
                    "x-region": region,
                    "x-default": names[0],
                }
            )
            dynamic_regions.append(
                {
                    "name": region,
                    "type": "select",
                    "proxies": [auto] + names,
                    "x-role": "region",
                    "x-region": region,
                    "x-default": auto,
                }
            )
            auto_candidates.append(auto)
        else:
            dynamic_regions.append(
                {
                    "name": region,
                    "type": "select",
                    "proxies": names,
                    "x-role": "region",
                    "x-region": region,
                    "x-default": names[0],
                }
            )
    if not auto_candidates:
        auto_candidates = all_names[:]

    source_groups = blueprint.get("groups", [])
    if not isinstance(source_groups, list):
        raise ConfigError("proxy_groups.yaml 的 groups 必须是列表。")
    service_names = {
        str(group.get("name"))
        for group in source_groups
        if isinstance(group, dict) and group.get("x-role") != "region-placeholder"
    }
    available = set(all_names) | set(existing_regions) | {
        automatic_group_name(region)
        for region in existing_regions
        if len(by_region.get(region, [])) >= REGION_TIER_USABLE_MIN
    }
    available |= service_names | {"DIRECT", "REJECT", "REJECT-DROP"}

    result: list[dict[str, Any]] = []
    inserted_regions = False
    for raw_group in source_groups:
        if not isinstance(raw_group, dict):
            raise ConfigError("proxy_groups.yaml 中存在非映射策略组。")
        role = raw_group.get("x-role")
        if role == "region-placeholder":
            continue
        group = copy.deepcopy(raw_group)
        name = str(group.get("name", ""))
        if not name:
            raise ConfigError("公共策略组缺少 name。")

        if role == "manual":
            candidates = all_names[:]
            group["x-default"] = candidates[0]
        elif role == "auto":
            candidates = auto_candidates[:]
            group["x-default"] = candidates[0]
        elif role == "stable":
            preferred = [
                str(item)
                for item in (group.get("proxies") or [])
                if isinstance(item, str) and item in available
            ]
            candidates = preferred or auto_candidates[:]
            group["x-default"] = candidates[0]
            group["url"] = health.get("url", "https://www.gstatic.com/generate_204")
            group["interval"] = int(health.get("interval_seconds", 300))
            group["lazy"] = bool(health.get("lazy", True))
            group["timeout"] = int(health.get("timeout_ms", 5000))
            group["max-failed-times"] = int(health.get("max_failed_times", 2))
            group["expected-status"] = health.get("expected_status", 204)
        elif role == "root":
            candidates = unique(
                ["🛡️ 稳定优先", "♻️ 自动选择"] + existing_regions + ["🚀 手动切换", "DIRECT"]
            )
            group["x-default"] = "🛡️ 稳定优先"
        else:
            source_candidates = group.get("proxies") or []
            candidates = [
                str(item)
                for item in source_candidates
                if isinstance(item, str)
                and not item.startswith("__")
                and item in available
            ]
            # 业务组只注入注册表指定国家/地区的“具体节点”，不是把所有节点加入所有业务组。
            # 排序固定为：模板显式业务/地区组 → 推荐地区具体节点 → 其余地区组 → 通用回退。
            direct_nodes = service_direct_node_candidates(name, service_region_policy, raw_by_code)
            remaining_regions = []
            if group.get("x-include-all-regions"):
                remaining_regions = [
                    region
                    for region in existing_regions
                    if region != name and region not in candidates
                ]
            if direct_nodes or remaining_regions:
                region_positions = [
                    index
                    for index, item in enumerate(candidates)
                    if item in existing_regions
                ]
                if region_positions:
                    insert_at = region_positions[-1] + 1
                else:
                    generic_fallbacks = {"🚀 手动切换", "🚀 节点选择", "DIRECT", "REJECT", "REJECT-DROP"}
                    insert_at = next(
                        (index for index, item in enumerate(candidates) if item in generic_fallbacks),
                        len(candidates),
                    )
                candidates = unique(
                    candidates[:insert_at]
                    + direct_nodes
                    + remaining_regions
                    + candidates[insert_at:]
                )
        group["proxies"] = unique(candidates)
        if not group["proxies"]:
            raise ConfigError(f"策略组 {name} 在节点过滤后为空。")
        if group.get("x-default") not in group["proxies"]:
            group["x-default"] = group["proxies"][0]
        result.append(group)
        if role == "manual" and not inserted_regions:
            result.extend(copy.deepcopy(dynamic_regions))
            inserted_regions = True
    if not inserted_regions:
        result.extend(copy.deepcopy(dynamic_regions))
    names = [str(group["name"]) for group in result]
    if len(names) != len(set(names)):
        duplicate = next(name for name in names if names.count(name) > 1)
        raise ConfigError(f"生成的策略组名称重复：{duplicate}")
    return result


# --------------------------- Dashboard topology contract ---------------------------
# 这份拓扑文件只给 Dashboard 使用；x-* 元数据仍不会进入 Mihomo YAML。
# 目标：明确区分“真实节点 / 地区组 / 业务组 / 根策略”，并给统计范围标记 primary/fallback/linked。
SERVICE_GROUP_IDS = {
    "🤖 OpenAI": "service.openai",
    "🤖 Claude": "service.claude",
    "🤖 AI聚合": "service.ai.aggregate",
    "📮 Google服务": "service.google",
    "📺 YouTube": "service.youtube",
    "🅰️ Amazon": "service.amazon",
    "🛍️ 海外电商": "service.commerce",
    "☁️ 海外云盘": "service.cloud",
    "📈 海外证券": "service.finance",
    "🧑‍💻 开发服务": "service.development",
    "🎬 奈飞节点": "service.netflix",
    "📺 Disney+": "service.disney",
    "🎥 流媒体": "service.media",
    "📺 B站HMT&巴哈": "service.bilibili_hmt_bahamut",
    "🎵 TikTok": "service.tiktok",
    "🎵 Spotify": "service.spotify",
    "📲 Telegram": "service.telegram",
    "💬 社交通讯": "service.social",
    "🍎 Apple海外": "service.apple_overseas",
    "🪟 微软海外": "service.microsoft_overseas",
    "🎮 游戏海外": "service.game_overseas",
    "🌍 海外网站": "service.overseas_web",
}

ROOT_GROUP_IDS = {
    "🚀 节点选择": "root.selector",
    "🛡️ 稳定优先": "root.stable",
    "♻️ 自动选择": "root.auto",
    "🚀 手动切换": "helper.manual",
}

REGION_CODE_FALLBACK = {
    "香港":"HK","日本":"JP","新加坡":"SG","美国":"US","台湾":"TW","韩国":"KR","英国":"GB",
    "亚洲地区":"ASIA","美洲地区":"AMERICAS","欧洲地区":"EUROPE","中东地区":"MIDEAST","非洲地区":"AFRICA","大洋洲地区":"OCEANIA",
}

def dashboard_node_fingerprint(node: dict[str, Any]) -> str:
    """与节点质量诊断 history_fingerprint 保持同一身份口径，不包含凭据。"""
    src=copy.deepcopy(node or {})
    sensitive={"uuid","password","passwd","psk","private-key","private_key","token","auth","username","user","secret","client-secret","client_secret"}
    def clean(v):
        if isinstance(v,dict):
            out={}
            for k,val in v.items():
                ks=str(k).lower()
                if ks.startswith("_qpc_") or ks=="name" or ks in sensitive: continue
                if any(x in ks for x in ("password","passwd","private","token","secret","uuid")): continue
                out[str(k)]=clean(val)
            return out
        if isinstance(v,list): return [clean(x) for x in v]
        return v
    x=clean(src)
    keep={}
    for k in ("type","server","port","network","tls","sni","servername","flow","udp","alpn",
              "fingerprint","client-fingerprint","skip-cert-verify","ws-opts","grpc-opts","h2-opts",
              "http-opts","reality-opts","obfs","obfs-opts","plugin","plugin-opts"):
        if k in x: keep[k]=x[k]
    if not keep: keep=x
    return hashlib.sha256(json.dumps(keep,ensure_ascii=False,sort_keys=True,separators=(",",":"),default=str).encode()).hexdigest()

def _group_slug(text: str) -> str:
    raw=re.sub(r"[^a-z0-9]+",".",str(text or "").lower()).strip(".")
    return raw or hashlib.sha1(str(text or "").encode("utf-8")).hexdigest()[:10]

def _region_code_for_group(name: str, regions: dict[str,Any]) -> str:
    n=str(name or "")
    # 自动组先还原到节点组名，再查 regions.yaml 中的稳定 code。
    base=n.replace("自动","节点") if "自动" in n else n
    for item in regions.get("regions",[]) or []:
        if not isinstance(item,dict): continue
        if str(item.get("group") or "") in {n,base}:
            c=str(item.get("code") or "").strip().upper()
            if c: return c
    for key,code in REGION_CODE_FALLBACK.items():
        if key in n: return code
    return ""

def _canonical_group_meta(group: dict[str,Any], regions: dict[str,Any]) -> dict[str,Any]:
    name=str(group.get("name") or "")
    role=str(group.get("x-role") or "")
    region=str(group.get("x-region") or "")
    if not role:
        if name in ROOT_GROUP_IDS:
            role={"root.selector":"root","root.stable":"stable","root.auto":"auto","helper.manual":"manual"}[ROOT_GROUP_IDS[name]]
        elif str(group.get("type") or "").lower()=="url-test" and _region_code_for_group(name,regions): role="region-auto"
        elif _region_code_for_group(name,regions): role="region"
        elif name in SERVICE_GROUP_IDS: role="service"
        else: role="group"
    code=_region_code_for_group(region or name,regions)
    if name in ROOT_GROUP_IDS: gid=ROOT_GROUP_IDS[name]
    elif name in SERVICE_GROUP_IDS: gid=SERVICE_GROUP_IDS[name]
    elif role in {"region","region-auto"}:
        suffix="auto" if role=="region-auto" else "select"
        gid=f"region.{(code or _group_slug(name)).lower()}.{suffix}"
    else: gid=f"group.{_group_slug(name)}"
    profile=SERVICE_GROUP_IDS.get(name,"") if role=="service" else ""
    return {"id":gid,"name":name,"role":role,"profile":profile,"region":code,"type":str(group.get("type") or "")}

def build_dashboard_topology(nodes: list[dict[str,Any]], groups: list[dict[str,Any]], regions: dict[str,Any], target_name: str) -> dict[str,Any]:
    node_by_name={str(n.get("name") or ""):n for n in nodes if str(n.get("name") or "").strip()}
    node_records={}
    sig_rows=[]
    # 真实节点身份唯一化；Dashboard 全局统计永远按 node_id 去重。
    for name,node in node_by_name.items():
        fp=dashboard_node_fingerprint(node); nid=fp[:24]
        region_name=detect_region(name,str(node.get("server") or node.get("hostname") or ""),regions)
        code=_region_code_for_group(region_name,regions)
        node_records[nid]={"node_id":nid,"name":name,"region":code,"region_group":region_name}
        sig_rows.append((fp,name))
    node_name_to_id={v["name"]:k for k,v in node_records.items()}
    metas={}
    name_to_gid={}
    for g in groups:
        if not isinstance(g,dict) or not g.get("name"): continue
        meta=_canonical_group_meta(g,regions); metas[meta["id"]]={**meta,"default":str(g.get("x-default") or ""),"members":[]}
        name_to_gid[meta["name"]]=meta["id"]
    # 成员关系：primary 参与组质量统计；fallback/linked 只负责真实运行回退，不扩大统计范围。
    generic_fallbacks={"🚀 手动切换","🚀 节点选择","DIRECT","REJECT","REJECT-DROP"}
    for g in groups:
        if not isinstance(g,dict) or not g.get("name"): continue
        gid=name_to_gid.get(str(g.get("name") or "")); parent=metas.get(gid or "")
        if not parent: continue
        for member in g.get("proxies") or []:
            m=str(member)
            if m in name_to_gid:
                child=metas[name_to_gid[m]]; kind="group"; ref=child["id"]
                if m in generic_fallbacks or child.get("role") in {"manual"}: relation="fallback"
                elif parent.get("role")=="service" and child.get("role")=="service": relation="linked"
                elif parent.get("role")=="service" and child.get("role") in {"root","stable","auto"}: relation="fallback"
                else: relation="primary"
            elif m in node_name_to_id:
                kind="node"; ref=node_name_to_id[m]; relation="primary"
            else:
                kind="system"; ref=m; relation="fallback" if m in generic_fallbacks else "system"
            parent["members"].append({"name":m,"kind":kind,"ref":ref,"relation":relation})
        parent["stat_exclude"]=bool(parent.get("role") in {"manual"})
    signature_raw=json.dumps(sorted(sig_rows),ensure_ascii=False,separators=(",",":"))
    return {
        "schema":DASHBOARD_TOPOLOGY_SCHEMA,"kind":"qpc-dashboard-topology","generated_at":time.strftime("%Y-%m-%d %H:%M:%S"),
        "generated_ts":int(time.time()),"target":target_name,
        "node_signature":hashlib.sha256(signature_raw.encode("utf-8")).hexdigest()[:20],
        "node_count":len(node_records),"nodes":node_records,"groups":metas,"group_name_index":name_to_gid,
        "contract":{"id":DASHBOARD_CONTRACT_ID,"quality_schema":DASHBOARD_QUALITY_SCHEMA,"topology_schema":DASHBOARD_TOPOLOGY_SCHEMA,"scope":"primary-only","fallback_relations":["fallback","linked"],"identity":"node_id","group_profile":"canonical-id"}
    }

def persist_dashboard_topology(payload: dict[str,Any]) -> tuple[str,str]:
    try:
        DASHBOARD_TOPOLOGY_FILE.parent.mkdir(parents=True,exist_ok=True)
        tmp=DASHBOARD_TOPOLOGY_FILE.with_name(DASHBOARD_TOPOLOGY_FILE.name+".tmp")
        tmp.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")
        os.replace(str(tmp),str(DASHBOARD_TOPOLOGY_FILE))
        return str(DASHBOARD_TOPOLOGY_FILE),""
    except Exception as exc:
        return "",str(exc)

def parse_flat_rule_lines(text: str, label: str = "routing_rules.list") -> list[dict[str, Any]]:
    """Parse the user-facing one-rule-per-line representation used by Quicker.

    The action intentionally exposes rules as ordinary Clash rule lines instead
    of the compiler's grouped YAML model.  Adjacent lines with identical
    type/policy/options are grouped internally only for stable rule patching.
    The visible assignment remains the single source of truth.
    """

    rows: list[tuple[str, str | None, str, tuple[str, ...], int]] = []
    seen_exact: set[tuple[str, str, str, tuple[str, ...]]] = set()
    for line_no, raw_line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        if line.startswith("-"):
            line = line[1:].strip()
        if not line:
            continue
        try:
            parts = next(csv.reader([line], skipinitialspace=True))
        except (csv.Error, StopIteration) as exc:
            raise ConfigError(f"{label} 第 {line_no} 行不是有效规则：{exc}") from exc
        parts = [part.strip() for part in parts]
        kind = parts[0].upper() if parts else ""
        if kind == "MATCH":
            if len(parts) != 2 or not parts[1]:
                raise ConfigError(f"{label} 第 {line_no} 行 MATCH 格式应为 MATCH,策略。")
            rows.append((kind, None, parts[1], (), line_no))
            continue
        if len(parts) < 3 or not kind or not parts[1] or not parts[2]:
            raise ConfigError(
                f"{label} 第 {line_no} 行格式应为 类型,值,策略[,选项]。"
            )
        options = tuple(part for part in parts[3:] if part)
        exact_key = (kind, parts[1].casefold(), parts[2], options)
        if exact_key in seen_exact:
            continue
        seen_exact.add(exact_key)
        rows.append((kind, parts[1], parts[2], options, line_no))

    if not rows:
        raise ConfigError(f"{label} 没有可用规则。")
    match_positions = [index for index, row in enumerate(rows) if row[0] == "MATCH"]
    if match_positions != [len(rows) - 1]:
        raise ConfigError(f"{label} 必须且只能以一条 MATCH 规则收尾。")

    blocks: list[dict[str, Any]] = []
    for kind, value, policy, options, _line_no in rows:
        if kind == "MATCH":
            blocks.append(
                {
                    "id": f"r{len(blocks) + 1:03d}-match",
                    "type": "MATCH",
                    "policy": policy,
                }
            )
            continue
        signature = (kind, policy, options)
        if blocks:
            previous = blocks[-1]
            previous_signature = (
                str(previous.get("type", "")),
                str(previous.get("policy", "")),
                tuple(str(item) for item in previous.get("options", [])),
            )
        else:
            previous_signature = None
        if previous_signature == signature and previous.get("type") != "MATCH":
            previous.setdefault("values", []).append(value)
            continue
        block: dict[str, Any] = {
            "id": f"r{len(blocks) + 1:03d}-{kind.lower()}",
            "type": kind,
            "policy": policy,
            "values": [value],
        }
        if options:
            block["options"] = list(options)
        blocks.append(block)
    validate_rule_block_ids(blocks)
    return blocks

def load_rule_blocks(common: Path) -> list[dict[str, Any]]:

    for file_name in ("local_overlay.list", "routing_rules.list"):
        flat_path = common / file_name
        if flat_path.is_file():
            return parse_flat_rule_lines(flat_path.read_text(encoding="utf-8-sig"), flat_path.name)

    source = require_schema(
        require_mapping(load_yaml(common / "routing_rules.yaml"), "routing_rules.yaml"),
        "routing_rules.yaml",
    )
    blocks = copy.deepcopy(source.get("rules", []))
    if not isinstance(blocks, list):
        raise ConfigError("routing_rules.yaml 的 rules 必须是列表。")
    blocks = [block for block in blocks if block.get("enabled", True)]
    validate_rule_block_ids(blocks)
    return blocks

def validate_rule_block_ids(blocks: list[dict[str, Any]]) -> None:
    ids = [str(block.get("id", "")) for block in blocks]
    if any(not value for value in ids):
        raise ConfigError("规则块缺少 id。")
    if len(ids) != len(set(ids)):
        duplicate = next(value for value in ids if ids.count(value) > 1)
        raise ConfigError(f"规则块 id 重复：{duplicate}")

def apply_rule_patch(blocks: list[dict[str, Any]], patch: dict[str, Any]) -> list[dict[str, Any]]:
    result = copy.deepcopy(blocks)
    remove_ids = [str(value) for value in patch.get("remove_ids", [])]

    result = [block for block in result if str(block["id"]) not in set(remove_ids)]

    remove_types = {str(value).upper() for value in patch.get("remove_types", [])}
    if remove_types:
        result = [
            block for block in result
            if str(block.get("type", "")).upper() not in remove_types
        ]

    replacements = patch.get("replace", [])
    if not isinstance(replacements, list):
        raise ConfigError("rules_patch replace 必须是列表。")
    for replacement in replacements:
        if not isinstance(replacement, dict) or not replacement.get("id"):
            raise ConfigError("rules_patch replace 项必须包含 id。")
        target_id = str(replacement["id"])
        index = next((i for i, block in enumerate(result) if block["id"] == target_id), None)
        if index is None:
            raise ConfigError(f"rules_patch replace id 不存在：{target_id}")
        result[index] = copy.deepcopy(replacement)

    prepend = patch.get("prepend", [])
    append = patch.get("append", [])
    if not isinstance(prepend, list) or not isinstance(append, list):
        raise ConfigError("rules_patch prepend/append 必须是列表。")
    result = copy.deepcopy(prepend) + result + copy.deepcopy(append)
    validate_rule_block_ids(result)
    return result

def block_atomic_count(blocks: list[dict[str, Any]]) -> int:
    count = 0
    for block in blocks:
        count += 1 if block.get("type") == "MATCH" else len(block.get("values", []))
    return count

def _local_overlay_file(common: Path) -> Path:
    for name in ("local_overlay.list", "routing_rules.list"):
        path = common / name
        if path.is_file():
            return path
    raise ConfigError("缺少 Local Overlay：common/local_overlay.list")

def _raw_overlay_stats(common: Path) -> dict[str, Any]:
    path = _local_overlay_file(common)
    normalized: list[str] = []
    source_text = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    for raw in source_text.split("\n"):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        if line.startswith("-"):
            line = line[1:].strip()
        if line:
            normalized.append(line)
    seen: set[str] = set()
    duplicates: list[str] = []
    for line in normalized:
        key = line.casefold()
        if key in seen and line not in duplicates:
            duplicates.append(line)
        seen.add(key)
    return {"path": str(path), "raw_rules": len(normalized), "raw_duplicate_rules": duplicates}

def _overlay_entries_for_audit(common: Path) -> list[dict[str, Any]]:
    path = _local_overlay_file(common)
    entries: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    for line_no, raw_line in enumerate(text.split("\n"), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        if line.startswith("-"):
            line = line[1:].strip()
        try:
            parts = [part.strip() for part in next(csv.reader([line], skipinitialspace=True))]
        except (csv.Error, StopIteration):
            continue
        if len(parts) < 3 or parts[0].upper() == "MATCH":
            continue
        entries.append({
            "line": line_no,
            "kind": parts[0].upper(),
            "value": parts[1],
            "policy": parts[2],
            "options": parts[3:],
            "raw": line,
        })
    return entries

def _provider_policy_map(flattened: list[str]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = defaultdict(set)
    for rule in flattened:
        parts = str(rule).split(",")
        if len(parts) >= 3 and parts[0] == "RULE-SET":
            result[parts[1]].add(parts[2])
    return result

def _audit_fetch_text(url: str, timeout: float = 8.0) -> str:
    try:
        import httpx
    except ImportError as exc:
        raise RuntimeError("缺少 httpx，无法执行在线 Provider 覆盖审计。") from exc
    candidates = [url]
    match = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    if match:
        owner, repo, ref, path = match.groups()
        candidates.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{path}")
    headers = {"User-Agent": "ProxyConfigBuilderMihomo-RuleAudit/9.3.8", "Accept": "*/*"}
    errors: list[str] = []
    for candidate in unique(candidates):
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers) as client:
                response = client.get(candidate)
                response.raise_for_status()
                return response.text
        except Exception as exc:
            errors.append(f"{candidate} -> {exc}")
    raise RuntimeError("；".join(errors[-2:]))

def _parse_clash_provider_payload(text: str) -> list[tuple[str, str]]:
    rules: list[str] = []
    try:
        loaded = yaml.load(text, Loader=StrictBoolLoader)
    except Exception:
        loaded = None
    if isinstance(loaded, dict) and isinstance(loaded.get("payload"), list):
        rules = [str(item).strip() for item in loaded["payload"] if str(item).strip()]
    else:
        for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("payload:"):
                continue
            if line.startswith("-"):
                line = line[1:].strip()
            if line:
                rules.append(line)
    parsed: list[tuple[str, str]] = []
    for line in rules:
        parts = [part.strip() for part in line.split(",")]
        if len(parts) >= 2 and parts[0].upper() in {"DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"}:
            parsed.append((parts[0].upper(), parts[1]))
        elif len(parts) == 1 and parts[0]:
            value = parts[0]
            if value.startswith("+."):
                parsed.append(("DOMAIN-SUFFIX", value[2:]))
            elif "/" in value:
                try:
                    network = ipaddress.ip_network(value, strict=False)
                    parsed.append(("IP-CIDR6" if network.version == 6 else "IP-CIDR", value))
                except ValueError:
                    parsed.append(("DOMAIN-SUFFIX", value))
            else:
                parsed.append(("DOMAIN-SUFFIX", value))
    return parsed

def _parse_v2fly_geosite_source(
    source_name: str,
    cache: dict[str, list[tuple[str, str]]],
    visiting: set[str] | None = None,
) -> list[tuple[str, str]]:
    key = str(source_name).strip()
    if key in cache:
        return cache[key]
    visiting = set(visiting or set())
    if key in visiting:
        return []
    visiting.add(key)
    url = f"https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{key}"
    text = _audit_fetch_text(url)
    result: list[tuple[str, str]] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        token = fields[0]
        attrs = set(fields[1:])
        if "@!cn" in attrs:
            continue
        if token.startswith("include:"):
            include_name = token.split(":", 1)[1].strip()
            result.extend(_parse_v2fly_geosite_source(include_name, cache, visiting))
        elif token.startswith("full:"):
            result.append(("DOMAIN", token[5:]))
        elif token.startswith("domain:"):
            result.append(("DOMAIN-SUFFIX", token[7:]))
        elif token.startswith("keyword:") or token.startswith("regexp:"):
            continue
        else:
            result.append(("DOMAIN-SUFFIX", token))
    deduped = list(dict.fromkeys(result))
    cache[key] = deduped
    return deduped

def _audit_rule_covered(entry: dict[str, Any], provider_rules: list[tuple[str, str]]) -> bool:
    kind = str(entry.get("kind") or "").upper()
    value = str(entry.get("value") or "").strip()
    if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        host = value.casefold().rstrip(".")
        for provider_kind, provider_value in provider_rules:
            p_kind = provider_kind.upper()
            p_value = str(provider_value).casefold().rstrip(".")
            if p_kind == "DOMAIN" and kind == "DOMAIN" and host == p_value:
                return True
            if p_kind == "DOMAIN-SUFFIX" and (host == p_value or host.endswith("." + p_value)):
                return True
        return False
    if kind in {"IP-CIDR", "IP-CIDR6"}:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        for provider_kind, provider_value in provider_rules:
            if provider_kind.upper() not in {"IP-CIDR", "IP-CIDR6"}:
                continue
            try:
                provider_network = ipaddress.ip_network(str(provider_value), strict=False)
            except ValueError:
                continue
            if network.version == provider_network.version and network.subnet_of(provider_network):
                return True
    return False

def _online_provider_coverage(
    common: Path,
    providers: dict[str, Any],
    flattened: list[str],
) -> dict[str, Any]:
    entries = _overlay_entries_for_audit(common)
    policy_map = _provider_policy_map(flattened)
    geosite_cache: dict[str, list[tuple[str, str]]] = {}
    candidates: list[dict[str, Any]] = []
    source_status: dict[str, str] = {}
    for provider_name, raw in providers.items():
        if not isinstance(raw, dict) or not bool(raw.get("audit_remote")):
            continue
        policies = policy_map.get(str(provider_name), set())
        if not policies:
            source_status[str(provider_name)] = "未在最终 rules 中引用"
            continue
        try:
            source_geosite = str(raw.get("source_geosite") or "").strip()
            if source_geosite:
                provider_rules = _parse_v2fly_geosite_source(source_geosite, geosite_cache)
            else:
                url = str(raw.get("url") or "").strip()
                if not url:
                    raise RuntimeError("缺少可审计 URL")
                provider_rules = _parse_clash_provider_payload(_audit_fetch_text(url))
            source_status[str(provider_name)] = f"OK｜{len(provider_rules)} 条可比规则"
            for entry in entries:
                if entry.get("policy") not in policies:
                    continue
                if _audit_rule_covered(entry, provider_rules):
                    candidates.append({
                        "provider": str(provider_name),
                        "line": int(entry.get("line") or 0),
                        "rule": str(entry.get("raw") or ""),
                        "policy": str(entry.get("policy") or ""),
                    })
        except Exception as exc:
            source_status[str(provider_name)] = f"不可用｜{exc}"
    unique_candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in candidates:
        key = (str(item.get("provider")), str(item.get("rule")).casefold())
        if key in seen:
            continue
        seen.add(key)
        unique_candidates.append(item)
    by_provider: dict[str, int] = defaultdict(int)
    for item in unique_candidates:
        by_provider[str(item["provider"])] += 1
    return {
        "candidate_count": len(unique_candidates),
        "candidates": unique_candidates[:200],
        "by_provider": dict(sorted(by_provider.items())),
        "source_status": source_status,
    }

def audit_rule_system(components: Path, online: bool = False) -> dict[str, Any]:
    common = components / "common"
    version_contract, capabilities = load_mihomo_contract(components)
    base_blocks = load_rule_blocks(common)
    rule_sources = require_schema(
        require_mapping(load_yaml(common / "rule_sources.yaml"), "rule_sources.yaml"),
        "rule_sources.yaml",
        (1, 2, 3),
    )
    dns_component = require_schema(
        require_mapping(load_yaml(common / "dns_policy.yaml"), "dns_policy.yaml"),
        "dns_policy.yaml",
        (1, 2, 3),
    )
    personal_contract = load_personal_provider_contract(common)
    rule_sources, dns_component = apply_personal_provider_contract(
        rule_sources, dns_component, personal_contract
    )
    semantic_registry = load_semantic_registry(common)
    base_params_for_semantic = require_mapping(load_yaml(common / "common_parameters.yaml") or {}, "common_parameters.yaml")
    base_fake_for_semantic = load_line_list(common / "fake_ip_exceptions.list", "fake_ip_exceptions.list")
    validate_semantic_registry_ownership(
        semantic_registry, base_blocks, dns_component, base_params_for_semantic, base_fake_for_semantic
    )
    blocks = apply_semantic_routing(base_blocks, semantic_registry)
    raw = _raw_overlay_stats(common)
    flattened = flatten_clash_rules(blocks, rule_sources)
    rule_sources, flattened, rule_profile = apply_optional_rule_profile(
        components, rule_sources, flattened
    )
    providers = require_mapping(rule_sources.get("clash_providers", {}), "clash_providers")
    validate_rule_provider_contract(rule_sources, capabilities, version_contract)
    group_component = require_schema(
        require_mapping(load_yaml(common / "proxy_groups.yaml"), "proxy_groups.yaml"),
        "proxy_groups.yaml",
    )
    validate_rule_provider_proxy_targets(rule_sources, group_component)

    seen: set[str] = set()
    effective_duplicates: list[str] = []
    for rule in flattened:
        key = rule.casefold()
        if key in seen and rule not in effective_duplicates:
            effective_duplicates.append(rule)
        seen.add(key)

    rule_set_refs = sorted({
        parts[1]
        for parts in (str(rule).split(",") for rule in flattened)
        if len(parts) >= 3 and parts[0] == "RULE-SET"
    })
    missing_refs = [name for name in rule_set_refs if name not in providers]
    if missing_refs:
        raise ConfigError("规则引用不存在的 Provider：" + ", ".join(missing_refs))

    mrs_names = [
        str(name) for name, item in providers.items()
        if isinstance(item, dict) and str(item.get("format") or "yaml").lower() == "mrs"
    ]
    classical_names = [
        str(name) for name, item in providers.items()
        if isinstance(item, dict) and str(item.get("behavior") or "").lower() == "classical"
    ]
    bundle_names = [
        str(name) for name, item in providers.items()
        if isinstance(item, dict) and str(item.get("path-in-bundle") or "").strip()
    ]
    alias_map = _mihomo_geosite_provider_aliases(rule_sources)
    provider_backed_rules = sum(
        1
        for block in blocks
        if str(block.get("type") or "").upper() == "GEOSITE"
        for value in block.get("values", [])
        if str(value).casefold() in alias_map
    )

    warnings: list[str] = []
    suggestions: list[str] = []
    if raw["raw_duplicate_rules"]:
        warnings.append(
            f"Local Overlay 原始文本存在 {len(raw['raw_duplicate_rules'])} 条完全重复规则；编译器会去重，但建议清理维护源。"
        )
    if effective_duplicates:
        warnings.append(f"Provider 映射后产生 {len(effective_duplicates)} 条等效重复规则。")
    required_modern = {
        "private", "lancidr", "cncidr", "telegramcidr", "cn-domain",
        "geolocation-not-cn", "netdisk-cn", "xiaomi-iot", "games-cn", "games", "youtube",
        "financial-bank-cn", "financial-securities-cn", "hk-broker",
        "pikpak", "pikpak-ads",
    }
    missing_modern = sorted(required_modern - set(providers))
    if missing_modern:
        warnings.append("推荐 Provider 缺失：" + ", ".join(missing_modern))
    if raw["raw_rules"] > 300:
        suggestions.append(
            "Local Overlay 仍较大；这是保守迁移结果。后续只在确认社区 Provider 对具体域名语义等价时再删除本地规则，避免一次性激进精简。"
        )
    legacy_count = len(providers) - len(mrs_names)
    if legacy_count:
        suggestions.append(
            f"当前保留 {legacy_count} 个 Legacy Provider；其中 classical/语义不完全等价集合属于有意保留，不应为了 MRS 化而强制迁移。"
        )

    dns_rule_sets: set[str] = set()
    for block in dns_component.get("blocks", []):
        if isinstance(block, dict) and block.get("match") == "rule_set":
            dns_rule_sets.update(str(v) for v in block.get("values", []))
    bad_dns_refs = sorted(dns_rule_sets - set(providers))
    if bad_dns_refs:
        raise ConfigError("DNS Policy 引用不存在的 Provider：" + ", ".join(bad_dns_refs))
    classical_dns_refs = sorted(set(classical_names) & dns_rule_sets)
    if classical_dns_refs:
        warnings.append(
            "DNS nameserver-policy 仍引用 Classical Provider：" + ", ".join(classical_dns_refs)
            + "；这会触发 Mihomo/OpenClash domain-only 警告。"
        )

    fake_ip_target_modes: dict[str, str] = {}
    for target_name in TARGETS:
        target_path = components / "targets" / target_name / "target.yaml"
        target_component = require_mapping(load_yaml(target_path), f"{target_name}/target.yaml")
        fake_policy = target_component.get("fake_ip_policy", {}) or {}
        mode = str(fake_policy.get("mode") or "blacklist").strip().lower() if isinstance(fake_policy, dict) else "invalid"
        fake_ip_target_modes[target_name] = mode
    if fake_ip_target_modes.get("openclash_router") != "blacklist":
        warnings.append("OpenClash 当前建议继续使用 Fake-IP blacklist；检测到目标模式不是 blacklist。")
    if fake_ip_target_modes.get("clash_meta_mobile") != "rule":
        suggestions.append("Clash Meta for Android 尚未启用按目标 Fake-IP rule 模式。")

    fake_ip_rule_sets: set[str] = set()
    sniffer_skip_counts: dict[str, int] = {}
    for target_name in TARGETS:
        target_path = components / "targets" / target_name / "target.yaml"
        target_component = require_mapping(load_yaml(target_path), f"{target_name}/target.yaml")
        fake_policy = target_component.get("fake_ip_policy", {}) or {}
        if isinstance(fake_policy, dict):
            fake_ip_rule_sets.update(str(v) for v in fake_policy.get("real_ip_rule_sets", []) if str(v).strip())
        
        params_name = str(target_component.get("parameter_file", "parameters.yaml"))
        target_dir = components / "targets" / target_name
        target_params = load_json(target_dir / params_name) if params_name.endswith(".json") else load_yaml(target_dir / params_name)
        common_params = load_yaml(common / "common_parameters.yaml") if (common / "common_parameters.yaml").is_file() else {}
        merged_params = deep_merge_mapping(require_mapping(common_params or {}, "common_parameters.yaml"), require_mapping(target_params or {}, params_name))
        merged_params = apply_semantic_parameters(merged_params, semantic_registry)
        skip = ((merged_params.get("sniffer") or {}).get("skip-domain") or []) if isinstance(merged_params.get("sniffer") or {}, dict) else []
        sniffer_skip_counts[target_name] = len(skip) if isinstance(skip, list) else 0

    classical_fake_refs = sorted(set(classical_names) & fake_ip_rule_sets)
    if classical_fake_refs:
        warnings.append(
            "Fake-IP real-ip 仍引用 Classical Provider：" + ", ".join(classical_fake_refs)
            + "；建议改为 domain/ipcidr Provider 或明确例外。"
        )

    provider_usage = set(rule_set_refs) | set(dns_rule_sets) | set(fake_ip_rule_sets)
    orphan_providers = sorted(set(providers) - provider_usage)
    
    if orphan_providers:
        suggestions.append("发现未被 Routing / DNS / Fake-IP 引用的 Provider：" + ", ".join(orphan_providers))

    dns_manual_selectors = 0
    dns_provider_selectors = 0
    dns_resolvers = dns_component.get("resolvers", {}) or {}
    for block in dns_component.get("blocks", []):
        if not isinstance(block, dict):
            continue
        values = block.get("values", []) if isinstance(block.get("values", []), list) else []
        if str(block.get("match") or "").lower() == "rule_set":
            dns_provider_selectors += len(values)
        else:
            dns_manual_selectors += len(values)
        resolver_name = str(block.get("resolver") or "").strip()
        if resolver_name and resolver_name not in dns_resolvers:
            warnings.append(f"DNS block {block.get('id')} 引用不存在的 resolver：{resolver_name}")
        if str(block.get("match") or "").lower() == "geosite" and str(block.get("action") or "").lower() == "reject" and "category-ads-all" in values:
            warnings.append("DNS 仍硬拦截 category-ads-all，会使“🛑 广告拦截”切到 DIRECT 失效。")

    def _idx(prefix: str) -> int:
        return next((i for i, r in enumerate(flattened) if str(r).startswith(prefix)), 10**9)
    personal_idx = min(_idx("RULE-SET,personal-reject,"), _idx("RULE-SET,personal-direct,"), _idx("RULE-SET,personal-proxy,"))
    service_idx = min(_idx("RULE-SET,ai-global,"), _idx("GEOSITE,openai,"), _idx("RULE-SET,hk-broker,"), _idx("RULE-SET,games,"))
    private_idx = min(_idx("RULE-SET,private,"), _idx("RULE-SET,lancidr,"))
    if not (private_idx < personal_idx < service_idx):
        warnings.append("规则优先级异常：应保持 系统 private/LAN < 私人 Provider < 普通专项规则。")

    online_coverage = _online_provider_coverage(common, providers, flattened) if online else {
        "candidate_count": 0, "candidates": [], "by_provider": {}, "source_status": {}
    }
    if online and online_coverage.get("candidate_count"):
        suggestions.append(
            f"在线 Provider 覆盖审计发现 {online_coverage['candidate_count']} 条 Local Overlay 候选重复；仅建议人工确认后删除，不自动改写规则。"
        )

    return {
        "local_overlay_file": raw["path"],
        "local_overlay_rules": block_atomic_count(blocks),
        "semantic_groups": len(_semantic_groups(semantic_registry)),
        "semantic_domains": len(_semantic_domains(semantic_registry)),
        "raw_overlay_rules": raw["raw_rules"],
        "raw_duplicate_rules": raw["raw_duplicate_rules"],
        "effective_duplicate_rules": effective_duplicates,
        "provider_count": len(providers),
        "mrs_provider_count": len(mrs_names),
        "rule_profile": copy.deepcopy(rule_profile),
        "legacy_provider_count": legacy_count,
        "classical_provider_count": len(classical_names),
        "bundle_provider_count": len(bundle_names),
        "provider_backed_overlay_rules": provider_backed_rules,
        "rule_set_refs": rule_set_refs,
        "dns_rule_set_refs": sorted(dns_rule_sets),
        "dns_manual_selectors": dns_manual_selectors,
        "dns_provider_selectors": dns_provider_selectors,
        "fake_ip_rule_set_refs": sorted(fake_ip_rule_sets),
        "orphan_providers": orphan_providers,
        "sniffer_skip_counts": sniffer_skip_counts,
        "fake_ip_target_modes": fake_ip_target_modes,
        "online_coverage": online_coverage,
        "warnings": warnings,
        "suggestions": suggestions,
        "minimum_required_version": version_contract.get("minimum_required_version")
        or version_contract.get("mihomo_baseline_version"),
        "tested_stable_version": version_contract.get("tested_stable_version"),
    }

def _rule_audit_text(audit: dict[str, Any]) -> str:
    lines = [
        "Mihomo｜Rule Audit 全链路规则审计报告",
        "=" * 72,
        f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Stable Contract：最低 v{audit.get('minimum_required_version')}｜已核对稳定版 v{audit.get('tested_stable_version')}",
        f"Local Overlay：{audit.get('local_overlay_rules')} 条有效规则",
        f"Rule Provider：{audit.get('provider_count')} 个｜MRS {audit.get('mrs_provider_count')}｜Legacy {audit.get('legacy_provider_count')}｜Bundle {audit.get('bundle_provider_count')}",
        f"Provider 化 Overlay 语义：{audit.get('provider_backed_overlay_rules')} 条",
        f"Semantic Registry：{audit.get('semantic_groups', 0)} 组｜{audit.get('semantic_domains', 0)} 个唯一域名",
        f"DNS：Provider selector {audit.get('dns_provider_selectors', 0)}｜手工 selector {audit.get('dns_manual_selectors', 0)}",
        f"Fake-IP real-ip Provider：{len(audit.get('fake_ip_rule_set_refs') or [])} 个",
        "Sniffer skip-domain：" + "｜".join(f"{k} {v}" for k, v in (audit.get("sniffer_skip_counts") or {}).items()),
        f"孤立 Provider：{len(audit.get('orphan_providers') or [])}",
        "Fake-IP：OpenClash " + str((audit.get("fake_ip_target_modes") or {}).get("openclash_router", "?"))
        + "｜手机 " + str((audit.get("fake_ip_target_modes") or {}).get("clash_meta_mobile", "?")),
        "",
    ]
    profile = audit.get("rule_profile") or {}
    if profile.get("enabled"):
        lines.extend([
            f"可选规则集：{profile.get('display_name')}｜Provider +{len(profile.get('providers_added') or [])}｜规则 +{len(profile.get('rules_added') or [])}",
            "",
        ])
    if audit.get("online_audit_status"):
        lines.extend([str(audit["online_audit_status"]), ""])
    coverage = audit.get("online_coverage") or {}
    if coverage.get("source_status"):
        lines.append(f"【在线 Provider 覆盖分析｜候选 {coverage.get('candidate_count', 0)} 条】")
        for provider_name, status in coverage.get("source_status", {}).items():
            lines.append(f"- {provider_name}：{status}")
        for provider_name, count in coverage.get("by_provider", {}).items():
            lines.append(f"  ↳ {provider_name} 可替代候选：{count} 条")
        samples = coverage.get("candidates") or []
        if samples:
            lines.append("  示例：")
            for item in samples[:20]:
                lines.append(f"  - L{item.get('line')}｜{item.get('provider')}｜{item.get('rule')}")
        lines.append("")
    warnings = audit.get("warnings") or []
    suggestions = audit.get("suggestions") or []
    lines.append(f"【结构问题｜{len(warnings)} 项】")
    lines.extend(f"- {item}" for item in warnings)
    if not warnings:
        lines.append("- 未发现阻断性结构问题。")
    lines.extend(["", f"【维护建议｜{len(suggestions)} 项】"])
    lines.extend(f"- {item}" for item in suggestions)
    if not suggestions:
        lines.append("- 当前无需额外维护。")
    lines.extend([
        "",
        "说明：正常生成时仅做离线结构审计；右键“规则审计报告”会额外在线读取标记为 audit_remote 的人类可读上游源，",
        "分析 Local Overlay 是否已被社区 Provider 覆盖。覆盖结果只作为候选建议，绝不会自动删除本地规则。",
    ])
    return "\n".join(lines).rstrip()

def _mihomo_geosite_provider_aliases(rule_sources: dict[str, Any]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for provider_name, raw in rule_sources.get("clash_providers", {}).items():
        source_geosite = str(raw.get("source_geosite") or "").strip()
        if source_geosite:
            aliases[source_geosite.casefold()] = str(provider_name)
    return aliases

def flatten_clash_rules(
    blocks: list[dict[str, Any]], rule_sources: dict[str, Any] | None = None
) -> list[str]:
    rules: list[str] = []
    provider_aliases = _mihomo_geosite_provider_aliases(rule_sources or {})
    for block in blocks:
        kind = str(block.get("type", ""))
        policy = str(block.get("policy", ""))
        options = [str(value) for value in block.get("options", [])]
        if kind == "MATCH":
            rules.append(f"MATCH,{policy}")
            continue
        values = block.get("values", [])
        if not isinstance(values, list) or not values:
            raise ConfigError(f"规则块 {block.get('id')} 没有 values。")
        for value in values:
            value_text = str(value)
            provider_name = (
                provider_aliases.get(value_text.casefold()) if kind == "GEOSITE" else None
            )
            output_kind = "RULE-SET" if provider_name else kind
            output_value = provider_name or value_text
            parts = [output_kind, output_value, policy] + options
            rules.append(",".join(parts))
    if not rules or not rules[-1].startswith("MATCH,"):
        raise ConfigError("Clash 规则必须以 MATCH 收尾。")
    if any(rule.startswith("MATCH,") for rule in rules[:-1]):
        raise ConfigError("MATCH 只能是最后一条规则。")
    return rules

def build_clash_dns_policy(
    component: dict[str, Any],
    target: dict[str, Any],
    rule_sources: dict[str, Any] | None = None,
    semantic_registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build nameserver-policy preserving block order.

    DNS Policy supports named resolver profiles. A block-level `resolver` is now
    authoritative; when omitted, the target's action resolver remains the fallback.
    """
    output: dict[str, Any] = {}
    targets = target.get("dns_targets", {})
    resolvers = component.get("resolvers", {}) or {}
    if not isinstance(resolvers, dict):
        raise ConfigError("dns_policy.yaml/resolvers 必须是映射对象。")
    provider_defs = (rule_sources or {}).get("clash_providers", {}) or {}
    if not isinstance(provider_defs, dict):
        raise ConfigError("rule_sources/clash_providers 必须是映射对象。")
    provider_names = set(provider_defs.keys())

    for selector, resolver_value in _semantic_dns_entries(semantic_registry or {}, target, resolvers):
        if selector in output:
            raise ConfigError(f"DNS semantic selector 重复：{selector}")
        output[selector] = resolver_value
    for block in component.get("blocks", []):
        if not isinstance(block, dict):
            raise ConfigError("dns_policy.yaml/blocks 存在非映射项。")
        match = str(block.get("match") or "").strip().lower()
        action = str(block.get("action") or "").strip().lower()
        resolver_name = str(block.get("resolver") or "").strip()
        if resolver_name:
            if resolver_name not in resolvers:
                raise ConfigError(f"DNS block {block.get('id')} 引用不存在的 resolver：{resolver_name}")
            resolver_value = copy.deepcopy(resolvers[resolver_name])
        else:
            if action not in targets:
                raise ConfigError(f"目标未定义 DNS 动作 {action} 的解析器。")
            resolver_value = copy.deepcopy(targets[action])

        if resolver_value in (None, "", [], {}):
            continue
        for value in block.get("values", []):
            if match == "domain_suffix":
                selector = f"+.{value}"
            elif match == "domain_wildcard":
                selector = str(value)
            elif match == "geosite":
                selector = f"geosite:{value}"
            elif match == "rule_set":
                provider_name = str(value)
                if provider_names and provider_name not in provider_names:
                    raise ConfigError(f"DNS rule-set 引用不存在的 Provider：{provider_name}")
                provider_raw = provider_defs.get(provider_name, {})
                behavior = str(provider_raw.get("behavior") or "").strip().lower() if isinstance(provider_raw, dict) else ""
                if behavior == "classical":
                    raise ConfigError(
                        f"DNS nameserver-policy 不应直接引用 Classical Provider：{provider_name}。"
                        "请改用 domain Provider / GEOSITE，Classical 仅保留在 Routing。"
                    )
                selector = f"rule-set:{provider_name}"
            elif match == "domain":
                selector = str(value)
            else:
                raise ConfigError(f"Clash DNS 不支持公共匹配类型：{match}")
            if selector in output:
                raise ConfigError(f"DNS selector 重复：{selector}")
            output[selector] = resolver_value
    return output

PERSONAL_PROVIDER_IDS = ("personal-proxy", "personal-direct", "personal-reject")

def load_personal_provider_contract(common: Path) -> dict[str, Any]:
    path = common / "personal_provider_contract.json"
    if not path.exists():
        raise ConfigError(
            "缺少私人 Rule Provider Contract。请先完成“配置发布中心”的服务器设置后重新生成。"
        )
    contract = require_mapping(load_json(path), "personal_provider_contract.json")
    if not bool(contract.get("configured")) or not bool(contract.get("ready")):
        message = str(contract.get("message") or "私人 Rule Provider 尚未准备完成。").strip()
        raise ConfigError(message)
    providers = require_mapping(contract.get("providers", {}), "personal_provider_contract/providers")
    missing = [name for name in PERSONAL_PROVIDER_IDS if name not in providers]
    if missing:
        raise ConfigError("私人 Rule Provider Contract 缺少：" + ", ".join(missing))
    for name in PERSONAL_PROVIDER_IDS:
        item = require_mapping(providers[name], f"personal_provider_contract/providers/{name}")
        url = str(item.get("url") or "").strip()
        if not re.match(r"^https?://", url, re.I):
            raise ConfigError(f"私人 Rule Provider {name} 的 HTTP(S) 地址无效：{url}")
    return contract

def apply_personal_provider_contract(
    rule_sources: dict[str, Any],
    dns_component: dict[str, Any],
    contract: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    sources = copy.deepcopy(rule_sources)
    dns = copy.deepcopy(dns_component)
    providers = require_mapping(sources.setdefault("clash_providers", {}), "clash_providers")
    contract_providers = require_mapping(contract.get("providers", {}), "personal_provider_contract/providers")
    download_proxy = str(
        contract.get("download_proxy")
        or (sources.get("provider_defaults", {}) or {}).get("proxy")
        or "🛡️ 稳定优先"
    ).strip()

    for name in PERSONAL_PROVIDER_IDS:
        info = require_mapping(contract_providers[name], f"personal_provider_contract/providers/{name}")
        providers[name] = {
            "type": "http",
            "behavior": "classical",
            "format": "yaml",
            "url": str(info.get("url") or "").strip(),
            "proxy": download_proxy,
            "interval": 86400,
            "file_name": str(info.get("file_name") or f"{name}.yaml"),
            "audit_category": "personal",
        }

    return sources, dns

def validate_rule_provider_contract(
    component: dict[str, Any],
    capabilities: dict[str, Any],
    version_contract: dict[str, Any],
) -> None:
    defaults = component.get("provider_defaults", {}) or {}
    if not isinstance(defaults, dict):
        raise ConfigError("rule_sources.yaml 的 provider_defaults 必须是映射对象。")
    providers = component.get("clash_providers", {})
    if not isinstance(providers, dict) or not providers:
        raise ConfigError("rule_sources.yaml 的 clash_providers 必须是非空映射对象。")

    for name, raw in providers.items():
        if not isinstance(raw, dict):
            raise ConfigError(f"Rule Provider {name} 不是映射对象。")
        source = copy.deepcopy(raw)
        if str(source.get("type", "http")).lower() == "http":
            merged = copy.deepcopy(defaults)
            merged.update(source)
            source = merged
            if not str(source.get("url") or "").strip():
                raise ConfigError(f"HTTP Rule Provider {name} 缺少 url。")
            if not str(source.get("proxy") or "").strip():
                raise ConfigError(f"HTTP Rule Provider {name} 缺少下载代理 proxy。")

        bundle_path = str(source.get("path-in-bundle") or "").strip()
        if bundle_path:
            if not capability_enabled(
                capabilities, version_contract, "rule_provider_path_in_bundle"
            ):
                raise ConfigError(
                    f"Rule Provider {name} 使用 path-in-bundle，但当前 Mihomo 基线未启用该能力。"
                )
            if str(source.get("format") or "").lower() != "mrs":
                raise ConfigError(f"Rule Provider {name} 使用 path-in-bundle 时 format 必须为 mrs。")
            if str(source.get("behavior") or "").lower() not in {"domain", "ipcidr"}:
                raise ConfigError(
                    f"Rule Provider {name} 使用 MRS 时 behavior 只能是 domain/ipcidr。"
                )
            file_name = str(source.get("file_name") or "")
            if file_name and not file_name.lower().endswith(".mrs"):
                raise ConfigError(f"Rule Provider {name} 的 file_name 必须以 .mrs 结尾。")
            if not bundle_path.lower().endswith(".mrs"):
                raise ConfigError(f"Rule Provider {name} 的 path-in-bundle 必须指向 .mrs。")

RULE_PROVIDER_FIELD_ORDER = (
    "type",
    "behavior",
    "format",
    "url",
    "proxy",
    "interval",
    "path-in-bundle",
    "path",
    "size-limit",
    "header",
    "payload",
)

def _ordered_rule_provider(source: dict[str, Any]) -> dict[str, Any]:
    ordered: dict[str, Any] = {}
    for key in RULE_PROVIDER_FIELD_ORDER:
        if key in source:
            ordered[key] = source[key]
    for key, value in source.items():
        if key not in ordered:
            ordered[key] = value
    return ordered

def validate_rule_provider_proxy_targets(
    component: dict[str, Any], group_component: dict[str, Any]
) -> None:
    declared_groups = {
        str(item.get("name"))
        for item in group_component.get("groups", [])
        if isinstance(item, dict) and item.get("name")
    }
    defaults = component.get("provider_defaults", {}) or {}
    for name, raw in component.get("clash_providers", {}).items():
        if not isinstance(raw, dict):
            continue
        source = copy.deepcopy(raw)
        if str(source.get("type", "http")).lower() == "http":
            merged = copy.deepcopy(defaults)
            merged.update(source)
            source = merged
        proxy = str(source.get("proxy") or "").strip()
        if proxy and proxy not in declared_groups and proxy not in {"DIRECT", "REJECT", "REJECT-DROP"}:
            raise ConfigError(
                f"Rule Provider {name} 的 proxy 未在公共策略组模板中声明：{proxy}"
            )

def build_clash_providers(
    component: dict[str, Any],
    target: dict[str, Any],
    capabilities: dict[str, Any],
    version_contract: dict[str, Any],
) -> dict[str, Any]:
    validate_rule_provider_contract(component, capabilities, version_contract)
    directory = str(target.get("rule_provider_directory", "./ruleset")).rstrip("/")
    defaults = require_mapping(component.get("provider_defaults", {}) or {}, "provider_defaults")
    providers: dict[str, Any] = {}
    for name, raw in component.get("clash_providers", {}).items():
        source = copy.deepcopy(raw)
        if str(source.get("type", "http")).lower() == "http":
            merged = copy.deepcopy(defaults)
            merged.update(source)
            source = merged
        provider_type = str(source.get("type", "http")).lower()
        file_name = str(source.pop("file_name", f"{name}.yaml"))
        source.pop("source_geosite", None)
        source.pop("source_geoip", None)
        source.pop("audit_category", None)
        source.pop("audit_remote", None)
        
        if provider_type != "inline":
            source["path"] = f"{directory}/{file_name}"
        providers[str(name)] = _ordered_rule_provider(source)
    return providers

class NoAliasSafeDumper(yaml.SafeDumper):

    def ignore_aliases(self, data: Any) -> bool:
        return True

def yaml_dump(value: Any) -> str:
    return yaml.dump(
        value,
        Dumper=NoAliasSafeDumper,
        allow_unicode=True,
        sort_keys=False,
        width=4096,
        default_flow_style=False,
    )

def render_flow_mapping(value: dict[str, Any]) -> str:
    text = yaml.dump(
        [value],
        Dumper=NoAliasSafeDumper,
        allow_unicode=True,
        sort_keys=False,
        width=10**6,
        default_flow_style=True,
    ).strip()
    return text[1:-1].strip() if text.startswith("[") and text.endswith("]") else text

def indent(text: str, spaces: int) -> str:
    return textwrap.indent(text, " " * spaces, lambda _: True)

MIHOMO_HEADER_ORDER = (
    "mixed-port",
    "allow-lan",
    "bind-address",
    "mode",
    "log-level",
    "ipv6",
    "external-controller",
    "secret",
    "unified-delay",
    "tcp-concurrent",
    "find-process-mode",
    "profile",
    "tun",
    "sniffer",
    "dns",
    "geodata-mode",
    "geo-auto-update",
    "geo-update-interval",
    "geodata-loader",
    "geox-url",
)

MIHOMO_DNS_ORDER = (
    "enable",
    "listen",
    "ipv6",
    "prefer-h3",
    "use-hosts",
    "use-system-hosts",
    "cache-algorithm",
    "respect-rules",
    "enhanced-mode",
    "fake-ip-range",
    "fake-ip-filter-mode",
    "fake-ip-filter",
    "default-nameserver",
    "nameserver",
    "proxy-server-nameserver",
    "direct-nameserver",
    "direct-nameserver-follow-policy",
    "fallback",
    "fallback-lazy-query",
    "fallback-filter",
    "nameserver-policy",
)

def _ordered_mapping(value: dict[str, Any], preferred_order: tuple[str, ...]) -> dict[str, Any]:
    """Keep Mihomo YAML layout stable without dropping future/unknown fields."""
    ordered: dict[str, Any] = {}
    for key in preferred_order:
        if key in value:
            ordered[key] = value[key]
    for key, item in value.items():
        if key not in ordered:
            ordered[key] = item
    return ordered

def normalize_mihomo_output_order(config: dict[str, Any]) -> dict[str, Any]:
    """Freeze human-facing header/DNS placement; sequence order remains untouched."""
    ordered = copy.deepcopy(config)
    dns = ordered.get("dns")
    if isinstance(dns, dict):
        ordered["dns"] = _ordered_mapping(dns, MIHOMO_DNS_ORDER)
    return _ordered_mapping(ordered, MIHOMO_HEADER_ORDER)

def render_clash(config: dict[str, Any]) -> str:

    ordered_config = normalize_mihomo_output_order(config)
    special = {"proxies", "proxy-groups", "rule-providers", "rules"}
    header = {key: value for key, value in ordered_config.items() if key not in special}
    chunks = [yaml_dump(header).rstrip(), "", "proxies:"]
    chunks.extend(f"  - {render_flow_mapping(node)}" for node in ordered_config.get("proxies", []))
    chunks.extend(["", "proxy-groups:"])
    groups = copy.deepcopy(ordered_config.get("proxy-groups", []))
    chunks.append(indent(yaml_dump(groups).rstrip(), 2))
    chunks.extend(["", "rule-providers:"])
    chunks.append(indent(yaml_dump(ordered_config.get("rule-providers", {})).rstrip(), 2))
    chunks.extend(["", "rules:"])
    chunks.extend(f"  - {rule}" for rule in ordered_config.get("rules", []))
    chunks.append("")
    return "\n".join(chunks)

def validate_cross_layer_semantics(
    config: dict[str, Any], target_name: str, semantic_registry: dict[str, Any]
) -> None:

    rules = [str(v) for v in config.get("rules", [])]
    providers = config.get("rule-providers", {}) or {}
    dns_policy = ((config.get("dns") or {}).get("nameserver-policy") or {})
    sniffer_skip = [str(v) for v in ((config.get("sniffer") or {}).get("skip-domain") or [])]

    runtime = (config.get("tun") or {})
    if target_name == "openclash_router" and runtime:
        raise ConfigError("OpenClash 输出检查失败：生成配置不应包含 tun 字段。")
    if target_name == "openclash_router":
        if "applications" in providers or any(rule.startswith("RULE-SET,applications,") for rule in rules):
            raise ConfigError("OpenClash 输出检查失败：软路由输出不应包含 applications 进程规则。")
    if target_name == "clash_meta_mobile":
        required_tun = {"enable", "stack", "auto-route", "auto-detect-interface", "strict-route", "dns-hijack"}
        if not required_tun.issubset(set(runtime)):
            raise ConfigError("Clash Meta for Android 输出检查失败：TUN 参数不完整。")

    for group in _semantic_groups(semantic_registry):
        domains = [str(v).strip().lower() for v in group.get("domains", []) if str(v).strip()]
        if str(group.get("sniffer") or "").lower() == "skip":
            skip_norm = {_normalize_domain_token(v) for v in sniffer_skip}
            missing = [d for d in domains if d not in skip_norm]
            if missing:
                raise ConfigError(f"Semantic Registry Sniffer 检查失败：{missing[:5]}")
        if str(group.get("fake_ip") or "").lower() == "real-ip":
            fake_mode = str(((config.get("dns") or {}).get("fake-ip-filter-mode") or "blacklist")).strip().lower()
            fake_values = {str(v).strip().casefold() for v in ((config.get("dns") or {}).get("fake-ip-filter") or [])}
            missing: list[str] = []
            for d in domains:
                selector = _semantic_selector(group, d)
                expected = _fake_ip_rule_line(selector) if fake_mode == "rule" else selector
                if expected.casefold() not in fake_values:
                    missing.append(d)
            if missing:
                raise ConfigError(f"Semantic Registry Fake-IP 检查失败：{missing[:5]}")
        dns_cfg = group.get("dns", {}) or {}
        if isinstance(dns_cfg, dict) and dns_cfg:

            dns_action = str(dns_cfg.get("action") or "").strip().lower()
            dns_resolver = str(dns_cfg.get("resolver") or "").strip()
            external_local_dns = (
                target_name == "openclash_router"
                and dns_action == "local"
                and not dns_resolver
            )
            if not external_local_dns:
                expected_dns = {
                    d: _semantic_selector(group, d)
                    for d in domains
                }
                missing = [d for d, selector in expected_dns.items() if selector not in dns_policy]
                if missing:
                    raise ConfigError(f"Semantic Registry DNS 检查失败：{missing[:5]}")
        route_cfg = group.get("route", {}) or {}
        if isinstance(route_cfg, dict) and route_cfg:
            policy = str(route_cfg.get("policy") or "DIRECT")
            route_type = str(route_cfg.get("type") or "DOMAIN-SUFFIX").strip().upper()
            missing = [d for d in domains if f"{route_type},{d},{policy}" not in rules]
            if missing:
                raise ConfigError(f"Semantic Registry Routing 检查失败：{missing[:5]}")

def validate_clash(config: dict[str, Any], target_name: str) -> None:
    node_names = [str(node["name"]) for node in config.get("proxies", [])]
    group_names = [str(group["name"]) for group in config.get("proxy-groups", [])]
    if len(node_names) != len(set(node_names)):
        raise ConfigError("Clash 输出含重复节点名。")
    if len(group_names) != len(set(group_names)):
        raise ConfigError("Clash 输出含重复策略组名。")
    valid_refs = set(node_names) | set(group_names) | {"DIRECT", "REJECT", "REJECT-DROP"}
    for group in config.get("proxy-groups", []):
        missing = [value for value in group.get("proxies", []) if value not in valid_refs]
        if missing:
            raise ConfigError(f"策略组 {group['name']} 引用不存在项：{missing}")
        default_selected = group.get("default-selected")
        if default_selected not in (None, "") and default_selected not in group.get("proxies", []):
            raise ConfigError(f"策略组 {group['name']} 的 default-selected 不在 proxies 中：{default_selected}")

    provider_map = config.get("rule-providers", {})
    providers = set(provider_map)
    for provider_name, provider in provider_map.items():
        if not isinstance(provider, dict):
            raise ConfigError(f"Rule Provider {provider_name} 不是映射对象。")
        provider_proxy = str(provider.get("proxy") or "").strip()
        if provider_proxy and provider_proxy not in valid_refs:
            raise ConfigError(
                f"Rule Provider {provider_name} 的 proxy 引用不存在：{provider_proxy}"
            )
    rules = config.get("rules", [])
    if not rules or not str(rules[-1]).startswith("MATCH,"):
        raise ConfigError("Clash 输出没有以 MATCH 收尾。")
    for rule in rules:
        parts = str(rule).split(",")
        policy = parts[-2] if parts[-1] == "no-resolve" else parts[-1]
        if policy not in valid_refs:
            raise ConfigError(f"规则引用不存在的策略：{rule}")
        if parts[0] == "RULE-SET" and parts[1] not in providers:
            raise ConfigError(f"规则引用不存在的 provider：{rule}")

    if target_name == "openclash_router":
        invariants = {
            "allow-lan": True,
            "bind-address": "*",
            "external-controller": "0.0.0.0:9090",
        }
        for key, expected in invariants.items():
            if config.get(key) != expected:
                raise ConfigError(f"OpenClash 管理参数 {key} 被改动。")
        if "tun" in config:
            raise ConfigError("OpenClash 订阅模板不应包含 tun：TUN/路由/防火墙由 OpenClash 运行环境管理。")
        secret = str(config.get("secret") or "").strip()
        if len(secret) < 8 or secret == "123456":
            raise ConfigError("OpenClash API Secret 为空、过短或仍使用默认弱口令；请维护 MihomoApiSecret。")

def load_line_list(path: Path, label: str) -> list[str]:
    if not path.is_file():
        raise ConfigError(f"缺少组件文件：{path}")
    values: list[str] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and not line.startswith("//"):
            values.append(line)
    if not values:
        raise ConfigError(f"{label} 没有可用内容。")
    return unique(values)

def _fake_ip_rule_line(value: str) -> str:
    item = str(value).strip()
    if item.startswith("+.") or item.startswith("*."):
        return f"DOMAIN-SUFFIX,{item[2:]},real-ip"
    if "*" in item or "?" in item:
        return f"DOMAIN-WILDCARD,{item},real-ip"
    return f"DOMAIN,{item},real-ip"

def apply_fake_ip_policy(
    config: dict[str, Any],
    exceptions: list[str],
    capabilities: dict[str, Any],
    version_contract: dict[str, Any],
    target: dict[str, Any],
    rule_sources: dict[str, Any],
) -> str:
    dns = config.setdefault("dns", {})
    policy = target.get("fake_ip_policy", {}) or {}
    if not isinstance(policy, dict):
        raise ConfigError("target.yaml 的 fake_ip_policy 必须是映射对象。")
    mode = str(policy.get("mode") or "blacklist").strip().lower()
    if mode == "rule":
        if not capability_enabled(capabilities, version_contract, "fake_ip_rule"):
            raise ConfigError("目标请求 Fake-IP rule 模式，但当前 Stable Contract 未启用 fake_ip_rule 能力。")
        provider_names = set((rule_sources.get("clash_providers", {}) or {}).keys())
        real_ip_rule_sets = unique(
            [str(value).strip() for value in policy.get("real_ip_rule_sets", []) if str(value).strip()]
        )
        missing = [name for name in real_ip_rule_sets if name not in provider_names]
        if missing:
            raise ConfigError("Fake-IP rule 引用不存在的 Provider：" + ", ".join(missing))
        provider_defs = rule_sources.get("clash_providers", {}) or {}
        classical = [
            name for name in real_ip_rule_sets
            if isinstance(provider_defs.get(name), dict)
            and str(provider_defs[name].get("behavior") or "").strip().lower() == "classical"
        ]
        if classical:
            raise ConfigError(
                "Fake-IP real-ip 不应直接引用 Classical Provider：" + ", ".join(classical)
                + "。请改用 domain/ipcidr Provider 或明确兼容例外。"
            )
        dns["fake-ip-filter-mode"] = "rule"
        dns["fake-ip-filter"] = (
            [f"RULE-SET,{name},real-ip" for name in real_ip_rule_sets]
            + [_fake_ip_rule_line(value) for value in exceptions]
            + ["MATCH,fake-ip"]
        )
        return "rule"
    if mode != "blacklist":
        raise ConfigError(f"不支持的 fake_ip_policy.mode：{mode}")
    provider_names = set((rule_sources.get("clash_providers", {}) or {}).keys())
    real_ip_rule_sets = unique(
        [str(value).strip() for value in policy.get("real_ip_rule_sets", []) if str(value).strip()]
    )
    missing = [name for name in real_ip_rule_sets if name not in provider_names]
    if missing:
        raise ConfigError("Fake-IP blacklist 引用不存在的 Provider：" + ", ".join(missing))
    provider_defs = rule_sources.get("clash_providers", {}) or {}
    classical = [
        name for name in real_ip_rule_sets
        if isinstance(provider_defs.get(name), dict)
        and str(provider_defs[name].get("behavior") or "").strip().lower() == "classical"
    ]
    if classical:
        raise ConfigError(
            "Fake-IP real-ip 不应直接引用 Classical Provider：" + ", ".join(classical)
            + "。请改用 domain/ipcidr Provider 或明确兼容例外。"
        )
    dns["fake-ip-filter-mode"] = "blacklist"
    dns["fake-ip-filter"] = [f"rule-set:{name}" for name in real_ip_rule_sets] + copy.deepcopy(exceptions)
    return "blacklist"

def load_mihomo_contract(components: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    common = components / "common"
    version_contract = require_schema(
        require_mapping(load_yaml(common / "version_contract.yaml"), "version_contract.yaml"),
        "version_contract.yaml",
        (1, 2),
    )
    capabilities = require_schema(
        require_mapping(load_yaml(common / "mihomo_capabilities.yaml"), "mihomo_capabilities.yaml"),
        "mihomo_capabilities.yaml",
    )
    return version_contract, capabilities

def load_rule_profile_component(components: Path) -> tuple[str, str, dict[str, Any]]:
    """Load the currently selected optional rule profile.

    The file is generated by Quicker from a persistent right-click selection.
    `none` is intentionally a true no-op so existing output stays unchanged.
    """
    path = components / "common" / "rule_profiles.yaml"
    if not path.is_file():
        return "none", "不启用（保持当前配置）", {"enabled": False}
    component = require_schema(
        require_mapping(load_yaml(path), "rule_profiles.yaml"),
        "rule_profiles.yaml",
    )
    profiles = require_mapping(component.get("profiles", {}), "rule_profiles.yaml/profiles")
    active = str(component.get("active_profile") or "none").strip() or "none"
    if active not in profiles:
        raise ConfigError(f"rule_profiles.yaml 未定义 active_profile：{active}")
    profile = require_mapping(copy.deepcopy(profiles[active]), f"rule profile {active}")
    display_name = str(profile.get("display_name") or active).strip() or active
    return active, display_name, profile

def apply_optional_rule_profile(
    components: Path,
    rule_sources: dict[str, Any],
    rules: list[str],
) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """Inject one selected profile without mutating the base component tree.

    Profiles may contribute multiple Rule Providers and multiple rules.  Rules can
    declare `insert_before_rule` or `insert_before_policy`; otherwise they are
    inserted immediately before MATCH.  This keeps the entry generic for future
    ad/privacy/security/custom rule sets instead of hard-coding AWAvenue in the
    compiler flow.
    """
    profile_id, display_name, profile = load_rule_profile_component(components)
    enabled = truthy(profile.get("enabled", profile_id != "none"))
    info: dict[str, Any] = {
        "id": profile_id,
        "display_name": display_name,
        "enabled": enabled,
        "providers_added": [],
        "rules_added": [],
    }
    if not enabled:
        return copy.deepcopy(rule_sources), list(rules), info

    merged_sources = copy.deepcopy(rule_sources)
    base_providers = require_mapping(
        merged_sources.setdefault("clash_providers", {}), "rule_sources.yaml/clash_providers"
    )
    profile_providers = require_mapping(profile.get("providers", {}) or {}, "rule profile/providers")
    for name, raw in profile_providers.items():
        provider_name = str(name).strip()
        if not provider_name:
            raise ConfigError(f"规则集 Profile {profile_id} 存在空 Provider 名称。")
        provider = require_mapping(copy.deepcopy(raw), f"rule profile provider {provider_name}")
        if provider_name in base_providers and base_providers[provider_name] != provider:
            raise ConfigError(f"规则集 Profile {profile_id} 与现有 Provider 重名：{provider_name}")
        if provider_name not in base_providers:
            base_providers[provider_name] = provider
            info["providers_added"].append(provider_name)

    output_rules = list(rules)
    entries = profile.get("rules", []) or []
    if not isinstance(entries, list):
        raise ConfigError(f"规则集 Profile {profile_id} 的 rules 必须是列表。")
    anchor_cursors: dict[str, int] = {}
    for entry in entries:
        if isinstance(entry, str):
            rule = entry.strip()
            insert_before_rule = ""
            insert_before_policy = ""
        elif isinstance(entry, dict):
            rule = str(entry.get("rule") or "").strip()
            insert_before_rule = str(entry.get("insert_before_rule") or "").strip()
            insert_before_policy = str(entry.get("insert_before_policy") or "").strip()
        else:
            raise ConfigError(f"规则集 Profile {profile_id} 的 rules 项类型无效。")
        if not rule:
            raise ConfigError(f"规则集 Profile {profile_id} 存在空 rule。")
        if rule in output_rules:
            continue

        insert_at: int | None = None
        cursor_key = ""
        if insert_before_rule:
            cursor_key = "rule:" + insert_before_rule
            if cursor_key in anchor_cursors:
                insert_at = anchor_cursors[cursor_key]
            elif insert_before_rule in output_rules:
                insert_at = output_rules.index(insert_before_rule)
        if insert_at is None and insert_before_policy:
            cursor_key = "policy:" + insert_before_policy
            if cursor_key in anchor_cursors:
                insert_at = anchor_cursors[cursor_key]
            else:
                for index, existing in enumerate(output_rules):
                    parts = str(existing).split(",")
                    if len(parts) >= 3 and parts[2] == insert_before_policy:
                        insert_at = index
                        break
        if insert_at is None:
            cursor_key = "match"
            if cursor_key in anchor_cursors:
                insert_at = anchor_cursors[cursor_key]
            else:
                insert_at = next(
                    (index for index, existing in enumerate(output_rules) if str(existing).startswith("MATCH,")),
                    len(output_rules),
                )
        output_rules.insert(insert_at, rule)
        anchor_cursors[cursor_key] = insert_at + 1
        info["rules_added"].append(rule)

    return merged_sources, output_rules, info

def deep_merge_mapping(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge_mapping(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def load_semantic_registry(common: Path) -> dict[str, Any]:
    path = common / "semantic_registry.yaml"
    if not path.is_file():
        return {"schema_version": 1, "groups": []}
    registry = require_schema(
        require_mapping(load_yaml(path), "semantic_registry.yaml"),
        "semantic_registry.yaml",
    )
    groups = registry.get("groups", [])
    if not isinstance(groups, list):
        raise ConfigError("semantic_registry.yaml/groups 必须是列表。")
    ids: set[str] = set()
    for raw in groups:
        if not isinstance(raw, dict):
            raise ConfigError("semantic_registry.yaml/groups 存在非映射项。")
        gid = str(raw.get("id") or "").strip()
        if not gid:
            raise ConfigError("semantic_registry group 缺少 id。")
        if gid in ids:
            raise ConfigError(f"semantic_registry group id 重复：{gid}")
        ids.add(gid)
        domains = [str(v).strip().lower() for v in raw.get("domains", []) if str(v).strip()]
        if not domains:
            raise ConfigError(f"semantic_registry group {gid} 没有 domains。")
        if len(domains) != len(set(domains)):
            raise ConfigError(f"semantic_registry group {gid} 存在重复 domain。")
    return registry

def _semantic_groups(registry: dict[str, Any]) -> list[dict[str, Any]]:
    return [g for g in registry.get("groups", []) if isinstance(g, dict)]

def _semantic_domains(registry: dict[str, Any]) -> set[str]:
    return {
        str(domain).strip().lower()
        for group in _semantic_groups(registry)
        for domain in group.get("domains", [])
        if str(domain).strip()
    }

def _normalize_domain_token(value: str) -> str:
    item = str(value).strip().lower()
    while item.startswith("+.") or item.startswith("*."):
        item = item[2:]
    return item

def _semantic_match_type(group: dict[str, Any]) -> str:
    route = group.get("route", {}) or {}
    kind = str(route.get("type") or "DOMAIN-SUFFIX").strip().upper()
    if kind not in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}:
        raise ConfigError(f"Semantic Registry {group.get('id')} 不支持的域名匹配类型：{kind}")
    return kind

def _semantic_selector(group: dict[str, Any], domain: str) -> str:
    """Render one domain selector for DNS/Fake-IP/Sniffer without widening exact matches."""
    item = str(domain).strip()
    kind = _semantic_match_type(group)
    if kind == "DOMAIN":
        return item
    if kind == "DOMAIN-SUFFIX":
        return f"+.{item}"
    return item

def _manual_match_type(value: str, declared_type: str | None = None) -> str:
    if declared_type:
        kind = str(declared_type).strip().upper().replace("DOMAIN_SUFFIX", "DOMAIN-SUFFIX")
        if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}:
            return kind
    item = str(value).strip()
    if item.startswith("+.") or item.startswith("*."):
        return "DOMAIN-SUFFIX"
    if "*" in item or "?" in item:
        return "DOMAIN-WILDCARD"
    return "DOMAIN"

def _semantic_overlaps_manual(
    group: dict[str, Any],
    semantic_domain: str,
    manual_value: str,
    manual_type: str | None = None,
) -> bool:
    """Detect ownership overlap, including child domains covered by suffix declarations."""
    sem = _normalize_domain_token(semantic_domain)
    man = _normalize_domain_token(manual_value)
    sem_kind = _semantic_match_type(group)
    man_kind = _manual_match_type(manual_value, manual_type)

    if sem_kind == "DOMAIN":
        if man_kind == "DOMAIN":
            return man == sem
        if man_kind == "DOMAIN-SUFFIX":
            return sem == man or sem.endswith("." + man)
        return man == sem

    if sem_kind == "DOMAIN-SUFFIX":
        if man_kind == "DOMAIN":
            return man == sem or man.endswith("." + sem)
        if man_kind == "DOMAIN-SUFFIX":
            return (
                man == sem
                or man.endswith("." + sem)
                or sem.endswith("." + man)
            )
        return man == sem or man.endswith("." + sem)

    return man == sem

def _semantic_owns_manual(
    registry: dict[str, Any], value: str, declared_type: str | None = None
) -> bool:
    for group in _semantic_groups(registry):
        for domain in group.get("domains", []):
            if _semantic_overlaps_manual(group, str(domain), value, declared_type):
                return True
    return False

def validate_semantic_registry_ownership(
    registry: dict[str, Any],
    base_blocks: list[dict[str, Any]],
    dns_component: dict[str, Any],
    base_parameters: dict[str, Any],
    base_fake_exceptions: list[str],
) -> None:
    if not _semantic_domains(registry):
        return
    duplicated: dict[str, list[str]] = defaultdict(list)

    for block in base_blocks:
        block_type = str(block.get("type") or "").upper()
        if block_type not in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}:
            continue
        for value in block.get("values", []):
            if _semantic_owns_manual(registry, str(value), block_type):
                duplicated["Routing"].append(str(value))

    for block in dns_component.get("blocks", []):
        if not isinstance(block, dict):
            continue
        match = str(block.get("match") or "").lower()
        if match not in {"domain", "domain_suffix"}:
            continue
        declared = "DOMAIN" if match == "domain" else "DOMAIN-SUFFIX"
        for value in block.get("values", []):
            if _semantic_owns_manual(registry, str(value), declared):
                duplicated["DNS"].append(str(value))

    sniffer = base_parameters.get("sniffer", {}) or {}
    if isinstance(sniffer, dict):
        for value in sniffer.get("skip-domain", []) or []:
            if _semantic_owns_manual(registry, str(value)):
                duplicated["Sniffer"].append(str(value))

    for value in base_fake_exceptions:
        if _semantic_owns_manual(registry, str(value)):
            duplicated["Fake-IP"].append(str(value))

    if duplicated:
        details = "；".join(
            f"{layer}={unique(values)[:8]}" for layer, values in duplicated.items()
        )
        raise ConfigError(
            "Semantic Registry 所有权冲突：同一域名或其父/子域又被手工维护到消费层。"
            + details
        )

def apply_semantic_parameters(parameters: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(parameters)
    sniffer = result.setdefault("sniffer", {})
    if not isinstance(sniffer, dict):
        raise ConfigError("sniffer 必须是映射对象。")
    skip = list(sniffer.get("skip-domain", []) or [])
    for group in _semantic_groups(registry):
        if str(group.get("sniffer") or "").strip().lower() != "skip":
            continue
        skip.extend(
            _semantic_selector(group, str(domain))
            for domain in group.get("domains", [])
            if str(domain).strip()
        )
    sniffer["skip-domain"] = unique(skip)
    return result

def apply_semantic_fake_exceptions(exceptions: list[str], registry: dict[str, Any]) -> list[str]:
    result = list(exceptions)
    for group in _semantic_groups(registry):
        if str(group.get("fake_ip") or "").strip().lower() != "real-ip":
            continue
        result.extend(
            _semantic_selector(group, str(domain))
            for domain in group.get("domains", [])
            if str(domain).strip()
        )
    return unique(result)

def apply_semantic_routing(blocks: list[dict[str, Any]], registry: dict[str, Any]) -> list[dict[str, Any]]:
    result = copy.deepcopy(blocks)
    for group in _semantic_groups(registry):
        route = group.get("route", {}) or {}
        if not isinstance(route, dict) or not route:
            continue
        gid = str(group.get("id") or "semantic").strip()
        kind = str(route.get("type") or "DOMAIN-SUFFIX").strip().upper()
        policy = str(route.get("policy") or "DIRECT").strip()
        values = [str(v).strip() for v in group.get("domains", []) if str(v).strip()]
        block = {"id": f"semantic-{gid}", "type": kind, "policy": policy, "values": values}
        anchor = route.get("anchor", {}) or {}
        insert_at = len(result) - 1 if result and str(result[-1].get("type")) == "MATCH" else len(result)
        if isinstance(anchor, dict) and anchor:
            a_type = str(anchor.get("type") or "").strip().upper()
            a_value = str(anchor.get("value") or "").strip().casefold()
            a_policy = str(anchor.get("policy") or "").strip()
            found = None
            for index, existing in enumerate(result):
                if a_type and str(existing.get("type") or "").upper() != a_type:
                    continue
                if a_policy and str(existing.get("policy") or "") != a_policy:
                    continue
                if a_value and not any(str(v).casefold() == a_value for v in existing.get("values", [])):
                    continue
                found = index
                break
            if found is None:
                raise ConfigError(f"Semantic Registry {gid} 的 routing anchor 未找到：{anchor}")
            insert_at = found + 1
        result.insert(insert_at, block)
    validate_rule_block_ids(result)
    return result

def _semantic_dns_entries(
    registry: dict[str, Any],
    target: dict[str, Any],
    resolvers: dict[str, Any],
) -> list[tuple[str, Any]]:
    entries: list[tuple[str, Any]] = []
    targets = target.get("dns_targets", {}) or {}
    for group in _semantic_groups(registry):
        dns = group.get("dns", {}) or {}
        if not isinstance(dns, dict) or not dns:
            continue
        action = str(dns.get("action") or "").strip().lower()
        resolver_name = str(dns.get("resolver") or "").strip()
        if resolver_name:
            if resolver_name not in resolvers:
                raise ConfigError(f"Semantic Registry {group.get('id')} DNS resolver 不存在：{resolver_name}")
            resolver_value = copy.deepcopy(resolvers[resolver_name])
        else:
            if action not in targets:
                raise ConfigError(f"Semantic Registry {group.get('id')} DNS action 未定义：{action}")
            resolver_value = copy.deepcopy(targets[action])
        if resolver_value in (None, "", [], {}):
            continue
        for domain in group.get("domains", []):
            selector = _semantic_selector(group, str(domain))
            entries.append((selector, copy.deepcopy(resolver_value)))
    return entries

def load_components(components: Path, target_name: str) -> dict[str, Any]:
    common = components / "common"
    target_dir = components / "targets" / target_name
    target = require_schema(
        require_mapping(load_yaml(target_dir / "target.yaml"), "target.yaml"),
        "target.yaml",
    )
    patch = require_schema(
        require_mapping(load_yaml(target_dir / "rules_patch.yaml"), "rules_patch.yaml"),
        "rules_patch.yaml",
    )
    params_name = str(target.get("parameter_file", "parameters.yaml"))
    target_parameters = (
        load_json(target_dir / params_name)
        if params_name.endswith(".json")
        else load_yaml(target_dir / params_name)
    )
    common_parameters_path = common / "common_parameters.yaml"
    common_parameters = load_yaml(common_parameters_path) if common_parameters_path.is_file() else {}
    parameters = deep_merge_mapping(
        require_mapping(common_parameters or {}, "common_parameters.yaml"),
        require_mapping(target_parameters or {}, params_name),
    )

    groups = require_schema(
        require_mapping(load_yaml(common / "proxy_groups.yaml"), "proxy_groups.yaml"),
        "proxy_groups.yaml",
    )
    regions = require_schema(
        require_mapping(load_yaml(common / "regions.yaml"), "regions.yaml"),
        "regions.yaml",
    )
    service_policy_path = common / "service_region_policy.yaml"
    service_region_policy = (
        require_schema(
            require_mapping(load_yaml(service_policy_path), "service_region_policy.yaml"),
            "service_region_policy.yaml",
        )
        if service_policy_path.is_file()
        else {"schema_version": 1, "services": {}}
    )
    validate_service_region_policy(service_region_policy, groups, regions)
    dns_component = require_schema(
        require_mapping(load_yaml(common / "dns_policy.yaml"), "dns_policy.yaml"),
        "dns_policy.yaml",
        (1, 2, 3),
    )
    rule_sources = require_schema(
        require_mapping(load_yaml(common / "rule_sources.yaml"), "rule_sources.yaml"),
        "rule_sources.yaml",
        (1, 2, 3),
    )
    personal_contract = load_personal_provider_contract(common)
    rule_sources, dns_component = apply_personal_provider_contract(
        rule_sources, dns_component, personal_contract
    )
    semantic_registry = load_semantic_registry(common)
    base_blocks = load_rule_blocks(common)
    base_fake_exceptions = load_line_list(common / "fake_ip_exceptions.list", "fake_ip_exceptions.list")
    validate_semantic_registry_ownership(
        semantic_registry,
        base_blocks,
        dns_component,
        require_mapping(parameters, "common_parameters + target patch"),
        base_fake_exceptions,
    )
    parameters = apply_semantic_parameters(
        require_mapping(parameters, "common_parameters + target patch"), semantic_registry
    )

    return {
        "target": target,
        "patch": patch,
        "parameters": parameters,
        "groups": groups,
        "regions": regions,
        "service_region_policy": service_region_policy,
        "dns": dns_component,
        "rule_sources": rule_sources,
        "personal_provider_contract": personal_contract,
        "semantic_registry": semantic_registry,
        "rule_blocks": apply_semantic_routing(base_blocks, semantic_registry),
        "fake_ip_exceptions": apply_semantic_fake_exceptions(base_fake_exceptions, semantic_registry),
        "version_contract": require_schema(
            require_mapping(load_yaml(common / "version_contract.yaml"), "version_contract.yaml"),
            "version_contract.yaml",
            (1, 2),
        ),
        "capabilities": require_schema(
            require_mapping(load_yaml(common / "mihomo_capabilities.yaml"), "mihomo_capabilities.yaml"),
            "mihomo_capabilities.yaml",
        ),
        "api_secret": (common / "api_secret.txt").read_text(encoding="utf-8-sig").strip(),
    }

JZH_SHARED_TAILNET_SOURCE = '"""Build a Mihomo Tailscale overlay from a shared policy and local options."""\n\nimport argparse\nimport ipaddress\nimport json\nimport os\nfrom pathlib import Path\nimport re\nimport socket\nimport subprocess\nimport sys\nimport tempfile\n\nimport yaml\n\n\nNODE = "JZH-Tailnet"\nLISTENER = "JZH-Tailnet-Services"\nV4 = "100.64.0.0/10"\nV6 = "fd7a:115c:a1e0::/48"\nDNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"\nPRESETS = (\n    ("SSH", 22, "tcp"), ("Termux SSH", 8022, "tcp"), ("ADB", 5555, "tcp"),\n    ("HTTP", 8080, "tcp"), ("HTTPS", 8443, "tcp"), ("开发 API", 3000, "tcp"),\n)\n\n\nclass PolicyError(ValueError):\n    pass\n\n\nclass PolicyLoader(yaml.SafeLoader):\n    def construct_mapping(self, node, deep=False):\n        keys = set()\n        for key, _ in node.value:\n            if key.tag == "tag:yaml.org,2002:merge":\n                continue\n            value = self.construct_object(key, deep=deep)\n            if not isinstance(value, (str, int, float, bool, type(None))) or value in keys:\n                raise PolicyError("YAML 包含无效或重复的键")\n            keys.add(value)\n        return super().construct_mapping(node, deep=deep)\n\n\ndef mapping(value, label):\n    if not isinstance(value, dict):\n        raise PolicyError(f"{label} 必须是映射")\n    return value\n\n\ndef items(value, label):\n    if not isinstance(value, list):\n        raise PolicyError(f"{label} 必须是列表")\n    return value\n\n\ndef read_yaml(path):\n    try:\n        return mapping(yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=PolicyLoader), "YAML")\n    except yaml.YAMLError:\n        raise PolicyError("YAML 解析失败，请检查缩进和字段格式") from None\n\n\ndef cidrs(values):\n    networks = []\n    for text in items(values, "网段"):\n        if not isinstance(text, str) or "/" not in text:\n            raise PolicyError("网段须带前缀长度")\n        try:\n            net = ipaddress.ip_network(text, strict=True)\n        except ValueError:\n            raise PolicyError("请使用规范网段地址，如 192.168.50.0/24") from None\n        if net.prefixlen == 0 or net.network_address.is_loopback or net.is_multicast:\n            raise PolicyError("组网网段不能包含默认路由、回环网段或组播网段")\n        if str(net) not in networks:\n            networks.append(str(net))\n    return networks\n\n\ndef service_catalog(rows):\n    result = {}\n    ports = set()\n    for row in items(rows, "服务"):\n        service = mapping(row, "服务")\n        name = service.get("name")\n        port = service.get("port")\n        protocol = service.get("protocol", "tcp")\n        if not isinstance(name, str) or not name.strip() or "," in name:\n            raise PolicyError("服务名称不能为空或含逗号")\n        name = name.strip()\n        if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("tcp", "udp"):\n            raise PolicyError(f"{name} 的端口或协议无效")\n        if name.casefold() in (key.casefold() for key in result) or (protocol, port) in ports:\n            raise PolicyError(f"服务名称或协议端口重复：{name} ({protocol}/{port})")\n        result[name] = (protocol, port)\n        ports.add((protocol, port))\n    return result\n\n\ndef make_plan(shared, local):\n    if type(shared.get("version")) is not int or type(local.get("version")) is not int or shared["version"] != 1 or local["version"] != 1:\n        raise PolicyError("策略版本须为 1")\n    if shared.keys() - {"version", "tailnet", "subnets", "magicdns", "services"}:\n        raise PolicyError("共用策略仅允许版本、网段、MagicDNS 后缀和服务表")\n    if local.keys() - {"version", "hostname", "state-dir", "enable", "shared-file"}:\n        raise PolicyError("设备策略仅允许版本、设备名称、状态目录、启用清单和共用策略路径")\n    hostname = local.get("hostname")\n    state = local.get("state-dir", "tailscale")\n    if not isinstance(hostname, str) or not re.fullmatch(DNS_LABEL, hostname, re.I):\n        raise PolicyError("设备名称须为 1–63 个字母、数字或内部连字符")\n    if not isinstance(state, str) or not state.strip() or any(ord(ch) < 32 for ch in state):\n        raise PolicyError("设备状态目录无效")\n    domain = shared.get("magicdns", "")\n    if not isinstance(domain, str):\n        raise PolicyError("MagicDNS 后缀须为文本")\n    domain = domain.rstrip(".").lower()\n    if domain and (not domain.endswith(".ts.net") or not all(re.fullmatch(DNS_LABEL, part) for part in domain.split("."))):\n        raise PolicyError("MagicDNS 请填写该 Tailnet 的完整 .ts.net 后缀")\n    catalog = service_catalog(shared.get("services", []))\n    selected = items(local.get("enable", []), "启用服务")\n    if any(not isinstance(name, str) or not name.strip() for name in selected):\n        raise PolicyError("启用服务须填写共用表中的服务名")\n    # Removing a template also removes its effective exposure. Reused stale names\n    # require the caller to clear local selections when repurposing a service.\n    missing_services = sorted(set(selected) - catalog.keys())\n    forwards = [\n        {"listen": port, "target": f"127.0.0.1:{port}", "network": protocol, "proxy": "DIRECT"}\n        for name, (protocol, port) in catalog.items() if name in selected\n    ]\n    tailnet = cidrs(shared.get("tailnet", [V4, V6]))\n    subnets = cidrs(shared.get("subnets", []))\n    return {\n        "hostname": hostname, "stateDir": state.strip(), "domain": domain,\n        "tailnet": tailnet, "subnets": subnets,\n        "networks": list(dict.fromkeys(tailnet + subnets)), "acceptRoutes": bool(subnets),\n        "forwards": forwards, "removedServices": missing_services,\n    }\n\n\ndef shared_file(default, device_path, device):\n    location = device.get("shared-file")\n    if location is None:\n        return default\n    if not isinstance(location, str) or not location.strip() or any(ord(ch) < 32 for ch in location):\n        raise PolicyError("shared-file 须为本地同步目录中的路径")\n    path = Path(location).expanduser()\n    return path if path.is_absolute() else device_path.parent / path\n\n\ndef normalize_state(value, windows):\n    import ntpath\n    import posixpath\n\n    impl = ntpath if windows else posixpath\n    return impl.normcase(impl.normpath(value or "tailscale"))\n\n\ndef merge_magicdns(config, domain, name):\n    dns = mapping(config.setdefault("dns", {}), "dns")\n    dns["enable"] = True\n    policies = mapping(dns.setdefault("nameserver-policy", {}), "nameserver-policy")\n    policies["+." + domain] = "ts://" + name\n    if dns.get("enhanced-mode") == "fake-ip":\n        if dns.get("fake-ip-filter-mode", "blacklist") != "blacklist":\n            raise PolicyError("MagicDNS 需要可合并的 fake-ip blacklist")\n        filters = items(dns.setdefault("fake-ip-filter", []), "fake-ip-filter")\n        dns["fake-ip-filter"] = list(dict.fromkeys(["+." + domain, *filters]))\n\n\ndef compose(config, plan, *, windows=False):\n    """Compose in memory. Callers write only if all checks succeed."""\n    import copy\n\n    output = copy.deepcopy(config)\n    proxies = items(output.setdefault("proxies", []), "proxies")\n    state_key = normalize_state(plan["stateDir"], windows)\n    owners = [\n        proxy for proxy in proxies if isinstance(proxy, dict) and proxy.get("type") == "tailscale"\n        and normalize_state(proxy.get("state-dir"), windows) == state_key\n    ]\n    if len(owners) > 1:\n        raise PolicyError("同一个 Tailscale 状态目录有多条出站")\n    if owners:\n        node = owners[0]\n        if node.get("hostname") != plan["hostname"]:\n            raise PolicyError("设备名称与该状态目录的已有出站不同，请沿用已认证身份")\n    else:\n        if any(isinstance(p, dict) and p.get("name") == NODE for p in proxies):\n            raise PolicyError("出站名称 JZH-Tailnet 已被占用")\n        node = {"name": NODE, "type": "tailscale", "hostname": plan["hostname"],\n                "state-dir": plan["stateDir"], "udp": True, "ephemeral": False,\n                "accept-routes": plan["acceptRoutes"]}\n        proxies.append(node)\n    if plan["acceptRoutes"]:\n        node["accept-routes"] = True\n    name = node.get("name")\n    if not isinstance(name, str) or not name or set(name) & set(",/#?\\\\"):\n        raise PolicyError("已有 Tailscale 节点名无法用于路由或 DNS")\n    if sum(isinstance(p, dict) and p.get("name") == name for p in proxies) != 1:\n        raise PolicyError("已有 Tailscale 节点名重复")\n    if any(isinstance(g, dict) and g.get("name") == name for g in items(output.get("proxy-groups", []), "proxy-groups")):\n        raise PolicyError("Tailscale 节点名与策略组冲突")\n    incoming = items(output.get("listeners", []), "listeners")\n    listening = {(f["network"], f["listen"]) for f in plan["forwards"]}\n    remaining = []\n    for entry in incoming:\n        listener = mapping(entry, "listener")\n        same_state = normalize_state(listener.get("state-dir"), windows) == state_key\n        same_owner = listener.get("type") == "tailscale" and same_state and listener.get("hostname") == plan["hostname"]\n        if listener.get("name") == LISTENER:\n            if not same_owner or set(listener) - {"name", "type", "hostname", "state-dir", "forwards"}:\n                raise PolicyError("已有监听器占用了 JZH-Tailnet-Services")\n            continue\n        if listener.get("type") == "tailscale" and same_state:\n            for record in items(listener.get("forwards", []), "forwards"):\n                f = mapping(record, "forward")\n                protocols = (f["network"],) if f.get("network") in ("tcp", "udp") else ("tcp", "udp")\n                if any((protocol, f.get("listen")) in listening for protocol in protocols):\n                    raise PolicyError(f"与已有 Tailscale 入站端口冲突：{f.get(\'listen\')}")\n        remaining.append(listener)\n    if plan["forwards"]:\n        remaining.append({"name": LISTENER, "type": "tailscale", "hostname": plan["hostname"],\n                          "state-dir": node.get("state-dir", "tailscale"), "forwards": plan["forwards"]})\n    if remaining or "listeners" in output:\n        output["listeners"] = remaining\n\n    ipv6 = output.get("ipv6") is True\n    rules = [\n        f"{\'IP-CIDR6\' if \':\' in net else \'IP-CIDR\'},{net},{name},no-resolve"\n        for net in plan["networks"] if ipv6 or ":" not in net\n    ]\n    domain = plan["domain"]\n    if domain:\n        rules.insert(0, f"DOMAIN-SUFFIX,{domain},{name}")\n        merge_magicdns(output, domain, name)\n    prior = items(output.get("rules", []), "rules")\n    output["rules"] = rules + [rule for rule in prior if rule not in rules]\n    return output\n\n\ndef recommendations():\n    if os.name == "nt":\n        script = \'\'\'\n$ErrorActionPreference = \'Stop\'\ntry {\n    $inventory = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()\n    foreach ($ep in $inventory.GetActiveTcpListeners()) {\n        if ($ep.Address.ToString() -in \'127.0.0.1\',\'0.0.0.0\') { \'tcp \' + $ep.Port }\n    }\n    foreach ($ep in $inventory.GetActiveUdpListeners()) {\n        if ($ep.Address.ToString() -in \'127.0.0.1\',\'0.0.0.0\') { \'udp \' + $ep.Port }\n    }\n} catch { exit 3 }\n\'\'\'\n        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],\n                                capture_output=True, text=True, errors="replace", timeout=12)\n        if result.returncode:\n            raise PolicyError("Windows 未授权读取本机监听表，仍可手动填写端口")\n        active = set()\n        for line in result.stdout.splitlines():\n            fields = line.split()\n            if len(fields) == 2 and fields[0] in ("tcp", "udp") and fields[1].isdecimal():\n                active.add((fields[0], int(fields[1])))\n    elif os.name == "posix":\n        listing = subprocess.run(["ss", "-Hltun4"], check=True, capture_output=True,\n                                 text=True, timeout=8).stdout\n        active = set()\n        for line in listing.splitlines():\n            cols = line.split()\n            if len(cols) < 5:\n                continue\n            address, _, port = cols[4].rpartition(":")\n            if address in ("127.0.0.1", "0.0.0.0", "*") and port.isdecimal():\n                active.add((cols[0], int(port)))\n    else:\n        raise PolicyError("当前平台没有本机监听枚举后端")\n    return active\n\n\ndef tcp_reachable(port):\n    try:\n        with socket.create_connection(("127.0.0.1", port), timeout=0.35):\n            return True\n    except OSError:\n        return False\n\n\ndef recommend_services(catalog, active):\n    choices = [(name, port, proto) for name, (proto, port) in catalog.items()]\n    known = set(catalog.values())\n    choices.extend((name, port, proto) for name, port, proto in PRESETS if (proto, port) not in known)\n    verified = []\n    for name, port, proto in choices:\n        if (proto, port) in active or (proto == "tcp" and tcp_reachable(port)):\n            verified.append({"name": name, "port": port, "protocol": proto})\n    return verified\n\n\ndef check_services(plan, active):\n    results = []\n    for forward in plan["forwards"]:\n        key = forward["network"], forward["listen"]\n        if key[0] == "tcp":\n            # Check only the explicitly enabled loopback target.\n            status = "TCP 回环可连接" if tcp_reachable(key[1]) else "TCP 回环未连通"\n        else:\n            if active is None:\n                status = "监听表不可用，UDP 待协议验证"\n            else:\n                status = "发现 UDP 绑定，需协议实际收发验证" if key in active else "未发现 UDP 回环绑定"\n        results.append({"protocol": key[0], "port": key[1], "status": status})\n    return results\n\n\ndef atomic_write(path, data):\n    path = path.resolve()\n    fd, stage = tempfile.mkstemp(prefix=".jzh-", dir=path.parent)\n    try:\n        with os.fdopen(fd, "w", encoding="utf-8", newline="\\n") as stream:\n            stream.write(data)\n        os.replace(stage, path)\n    finally:\n        Path(stage).unlink(missing_ok=True)\n\n\ndef main():\n    parser = argparse.ArgumentParser(description="一次维护 Tailnet 网段和服务模板，各设备独立启用")\n    parser.add_argument("--shared", type=Path, default=Path("shared.yaml"))\n    parser.add_argument("--device", type=Path)\n    parser.add_argument("--platform", choices=("windows", "android", "linux"), default="windows")\n    cmds = parser.add_subparsers(dest="command", required=True)\n    cmds.add_parser("recommend")\n    cmds.add_parser("check-services")\n    compile_cmd = cmds.add_parser("generate")\n    compile_cmd.add_argument("base", type=Path)\n    compile_cmd.add_argument("output", type=Path)\n    compile_cmd.add_argument("--core", type=Path, help="用指定核心 -t 检查临时配置后再生成")\n    verge_cmd = cmds.add_parser("verge-script")\n    verge_cmd.add_argument("output", type=Path)\n    args = parser.parse_args()\n    if args.device is None:\n        args.device = Path(args.platform + ".local.yaml")\n    try:\n        if args.command == "recommend":\n            try:\n                active = recommendations()\n            except (PolicyError, subprocess.SubprocessError, OSError) as exc:\n                print(f"{exc}。仅检查已知模板的 TCP 回环。", file=sys.stderr)\n                active = set()\n            device = read_yaml(args.device) if args.device.is_file() else {}\n            source = shared_file(args.shared, args.device, device)\n            catalog = service_catalog(read_yaml(source).get("services", [])) if source.is_file() else {}\n            print(json.dumps(recommend_services(catalog, active), ensure_ascii=False))\n            return\n        device = read_yaml(args.device)\n        source = shared_file(args.shared, args.device, device)\n        plan = make_plan(read_yaml(source), device)\n        if plan["removedServices"]:\n            print("共用模板已删除，当前配置忽略这些旧选择：" + "、".join(plan["removedServices"]))\n        if args.command == "check-services":\n            try:\n                active = recommendations()\n            except (PolicyError, subprocess.SubprocessError, OSError) as exc:\n                print(str(exc), file=sys.stderr)\n                active = None\n            print(json.dumps(check_services(plan, active), ensure_ascii=False))\n            return\n        output = args.output.resolve()\n        sources = [source, args.device]\n        if args.command == "generate":\n            sources.append(args.base)\n        if output in (path.resolve() for path in sources):\n            raise PolicyError("输出须与输入使用不同文件")\n        if args.command == "verge-script":\n            suffix = Path(__file__).with_name("verge-overlay.js").read_text(encoding="utf-8")\n            data = "const JZH_TAILNET_PLAN = " + json.dumps(plan, ensure_ascii=True) + ";\\n" + suffix\n        else:\n            cfg = compose(read_yaml(args.base), plan, windows=args.platform == "windows")\n            data = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)\n            if args.core:\n                with tempfile.TemporaryDirectory(prefix="jzh-tailnet-") as directory:\n                    pending = Path(directory) / "config.yaml"\n                    pending.write_text(data, encoding="utf-8")\n                    result = subprocess.run([str(args.core.resolve()), "-t", "-d", directory, "-f", str(pending)],\n                                            capture_output=True, timeout=30)\n                    if result.returncode:\n                        raise PolicyError(f"核心配置检查退出码 {result.returncode}，原输出未被替换")\n        atomic_write(output, data)\n        print(str(output))\n    except (PolicyError, OSError, subprocess.SubprocessError) as exc:\n        parser.exit(2, f"{exc}\\n")\n\n\nif __name__ == "__main__":\n    main()\n'


def load_jzh_shared_tailnet(raw: dict) -> tuple[dict, Any]:
    ns = {"__name__": "jzh_tailnet_policy"}
    exec(compile(JZH_SHARED_TAILNET_SOURCE, "<jzh-tailnet-policy>", "exec"), ns)
    folder = Path(raw["policy_dir"])
    try:
        device_path = folder / "android.local.yaml"
        local = ns["read_yaml"](device_path)
        if not raw.get("shared_inbound"):
            local["enable"] = []
        source = ns["shared_file"](folder / "shared.yaml", device_path, local)
        plan = ns["make_plan"](ns["read_yaml"](source), local)
        return plan, ns["merge_magicdns"]
    except (ValueError, OSError) as exc:
        raise ConfigError("共用 Tailscale 配置：" + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__)) from None


def apply_mobile_tailscale_integration(
    config: dict[str, Any],
    target_name: str,
    target: dict[str, Any],
    capabilities: dict[str, Any],
    version_contract: dict[str, Any],
) -> dict[str, Any]:
    """Inject CMFA-only Tailscale outbound, policy group and high-priority routes.

    The Android app-level "bypass private network" switch remains authoritative:
    when it is ON, RFC1918 traffic never reaches Mihomo and the physical LAN /
    site-to-site router handles it; when OFF, configured remote_subnets reach
    Mihomo and are routed through the embedded Tailscale outbound.
    """
    info: dict[str, Any] = {
        "enabled": False,
        "node_name": "",
        "group_name": "",
        "tailnet_cidrs": [],
        "remote_subnets": [],
        "auth_mode": "none",
    }
    if target_name != "clash_meta_mobile":
        return info

    raw = target.get("tailscale_integration") or {}
    if not isinstance(raw, dict):
        raise ConfigError("target.yaml 的 tailscale_integration 必须是映射对象。")
    if not bool(raw.get("enabled", False)):
        return info

    domain = ""
    if raw.get("policy_dir"):
        plan, merge_magicdns = load_jzh_shared_tailnet(raw)
        ipv6 = config.get("ipv6") is True
        raw = dict(raw, hostname=plan["hostname"], state_dir=plan["stateDir"],
                   tailnet_cidrs=[net for net in plan["tailnet"] if ipv6 or ":" not in net],
                   remote_subnets=[net for net in plan["subnets"] if ipv6 or ":" not in net],
                   accept_routes=plan["acceptRoutes"], inbound_forwards=plan["forwards"])
        domain = plan["domain"]
        info["shared_policy"] = True
        info["removed_services"] = plan["removedServices"]

    if not capability_enabled(capabilities, version_contract, "tailscale_outbound"):
        raise ConfigError("CMFA 请求 Mihomo Tailscale 出站，但 Stable Contract 未启用 tailscale_outbound 能力。")

    node_name = str(raw.get("node_name") or "🔗 Tailscale内置").strip()
    group_name = str(raw.get("group_name") or "🔗 Tailscale").strip()
    if not node_name or not group_name:
        raise ConfigError("Tailscale node_name / group_name 不能为空。")

    proxies = config.setdefault("proxies", [])
    groups = config.setdefault("proxy-groups", [])

    def _cidr_list(key: str) -> list[str]:
        values = raw.get(key) or []
        if not isinstance(values, list):
            raise ConfigError(f"tailscale_integration.{key} 必须是列表。")
        result: list[str] = []
        for value in values:
            text = str(value or "").strip()
            if not text:
                continue
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError as exc:
                raise ConfigError(f"Tailscale 网段格式错误：{text}") from exc
            normalized = str(network)
            if normalized not in result:
                result.append(normalized)
        return result

    tailnet_cidrs = _cidr_list("tailnet_cidrs")
    remote_subnets = _cidr_list("remote_subnets")
    if not tailnet_cidrs:
        raise ConfigError("tailscale_integration.tailnet_cidrs 至少需要一个 Tailnet CIDR。")

    node: dict[str, Any] = {
        "name": node_name,
        "type": "tailscale",
        "hostname": str(raw.get("hostname") or "cmfa-mihomo").strip() or "cmfa-mihomo",
        "state-dir": str(raw.get("state_dir") or "./tailscale/cmfa-mihomo").strip()
                     or "./tailscale/cmfa-mihomo",
        "ephemeral": bool(raw.get("ephemeral", False)),
        "udp": bool(raw.get("udp", True)),
        "accept-routes": bool(raw.get("accept_routes", True)),
        "ip-version": str(raw.get("ip_version") or "ipv4-prefer").strip() or "ipv4-prefer",
    }
    import posixpath

    # Android resolves relative state directories on the device, under its Mihomo home.
    def state_key(record: dict) -> str:
        return posixpath.normpath(str(record.get("state-dir") or "tailscale"))

    def merge_group(expected: dict) -> None:
        name = expected["name"]
        matches = [group for group in groups if isinstance(group, dict) and group.get("name") == name]
        if not matches:
            groups.append(expected)
        elif matches != [expected]:
            raise ConfigError(f"Tailscale 策略组名与现有配置冲突：{name}")

    hostname, directory = node["hostname"], state_key(node)
    owners = [
        item for item in proxies if isinstance(item, dict) and item.get("type") == "tailscale"
        and state_key(item) == directory
    ]
    if len(owners) > 1:
        raise ConfigError("同一个 Tailscale state-dir 已有多条出站，请先保留要使用的原节点。")
    if owners and owners[0].get("hostname") != hostname:
        raise ConfigError("Tailscale state-dir 已由其他 hostname 使用，请检查设备身份。")

    control_url = str(raw.get("control_url") or "").strip()
    dialer_proxy = str(raw.get("dialer_proxy") or "").strip()
    if owners:
        node = owners[0]
        node_name = node.get("name")
        if control_url and control_url.rstrip("/") != str(node.get("control-url") or "").rstrip("/"):
            raise ConfigError("已有 Tailscale 节点的 control-url 不同，请检查设备身份。")
    else:
        if control_url:
            node["control-url"] = control_url
        if dialer_proxy:
            node["dialer-proxy"] = dialer_proxy

    if not isinstance(node_name, str) or not node_name.strip() or node_name == group_name:
        raise ConfigError("Tailscale 节点名称无效或与策略组冲突。")
    duplicates = [item for item in proxies if isinstance(item, dict) and item.get("name") == node_name and item is not node]
    if duplicates or any(isinstance(group, dict) and group.get("name") == node_name for group in groups):
        raise ConfigError(f"Tailscale 节点名与现有配置冲突：{node_name}")

    auth_key = str(raw.get("auth_key") or "").strip()
    if "auth_key" in raw:
        if auth_key:
            node["auth-key"] = auth_key
        else:
            node.pop("auth-key", None)
    auth_mode = "auth-key" if node.get("auth-key") else "interactive-login"
    if not owners:
        proxies.append(node)
    # R4：通用 Tailscale 服务入站。没有勾选任何端口时，不生成 listeners。
    # 沿用出站的 hostname/state-dir，认证信息只放在出站节点中。
    # 向后兼容早期 target.yaml：缺少 inbound_forwards 时 adb_inbound=true 仍生成旧 5555。
    if "inbound_forwards" in raw:
        requested = raw["inbound_forwards"]
    elif bool(raw.get("adb_inbound", False)):
        requested = [{"listen": 5555, "target": "127.0.0.1:5555", "network": "tcp", "proxy": "DIRECT"}]
    else:
        requested = []
    if not isinstance(requested, list):
        raise ConfigError("Tailscale inbound_forwards 必须是列表。")
    validated_forwards: list[dict[str, Any]] = []
    used_ports: set[tuple[str, int]] = set()
    for idx, item in enumerate(requested, 1):
        if not isinstance(item, dict):
            raise ConfigError(f"Tailscale 第 {idx} 条端口转发必须是映射对象。")
        try:
            listen = int(item.get("listen"))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Tailscale 第 {idx} 条监听端口不是整数。") from exc
        network = str(item.get("network") or "tcp").strip().lower()
        target = str(item.get("target") or "").strip()
        proxy = str(item.get("proxy") or "DIRECT").strip()
        if not (1 <= listen <= 65535) or network not in ("tcp", "udp"):
            raise ConfigError(f"Tailscale 第 {idx} 条端口/协议无效：{network}:{listen}")
        match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", target)
        if match is None or not (1 <= int(match.group(1)) <= 65535):
            raise ConfigError(f"Tailscale 第 {idx} 条目标只允许 127.0.0.1:有效端口。")
        if proxy != "DIRECT":
            raise ConfigError(f"Tailscale 第 {idx} 条转发必须使用 DIRECT。")
        ident = (network, listen)
        if ident in used_ports:
            raise ConfigError(f"Tailscale 入站端口重复：{network}:{listen}")
        used_ports.add(ident)
        validated_forwards.append({"listen": listen, "target": target, "network": network, "proxy": "DIRECT"})
    listener_name = "tailscale-services"
    listeners = config.get("listeners", [])
    if not isinstance(listeners, list):
        raise ConfigError("CMFA listeners 必须是列表，无法注入 Tailscale 服务入站。")
    reserved = [entry for entry in listeners if isinstance(entry, dict) and entry.get("name") == listener_name]
    managed_keys = {"name", "type", "hostname", "state-dir", "forwards"}
    managed = (
        len(reserved) == 1 and set(reserved[0]) == managed_keys and reserved[0]["type"] == "tailscale"
        and reserved[0]["hostname"] == hostname and state_key(reserved[0]) == directory
    )
    if validated_forwards:
        if reserved and not managed:
            raise ConfigError("Tailscale 服务入站名称与现有 listener 冲突。")
        if not node.get("state-dir"):
            node["state-dir"] = "tailscale"
        inbound = {
            "name": listener_name,
            "type": "tailscale",
            "hostname": hostname,
            "state-dir": node["state-dir"],
            "forwards": validated_forwards,
        }
        if managed:
            reserved[0].update(inbound)
        else:
            config.setdefault("listeners", []).append(inbound)
        info["inbound_enabled"] = True
        info["inbound_listener"] = listener_name
        info["inbound_ports"] = [f"{f['network']}:{f['listen']}" for f in validated_forwards]
        info["adb_inbound"] = any(
            f["network"] == "tcp" and f["listen"] == 5555 and f["target"] == "127.0.0.1:5555"
            for f in validated_forwards
        )
    else:
        if managed:
            listeners.remove(reserved[0])
        info["inbound_enabled"] = False
        info["adb_inbound"] = False
        info["inbound_ports"] = []

    # Tailscale 是 CMFA 后台基础设施组：本地 LAN 是否绕过由 App/VPNService 的
    # “绕过私人局域网”决定；这里不要再加入 DIRECT，也不要创建 Home/Office 探测组。
    merge_group(
        {
            "name": group_name,
            "type": "select",
            "proxies": [node_name],
            "default-selected": node_name,
            "hidden": True,
        }
    )

    personal_provider_ids = ("personal-direct", "personal-proxy", "personal-reject")
    provider_map = config.get("rule-providers") or {}
    if not isinstance(provider_map, dict):
        raise ConfigError("CMFA 私人 Rule Provider 自动更新要求 rule-providers 为映射对象。")
    missing_personal = [name for name in personal_provider_ids if name not in provider_map]
    if missing_personal:
        raise ConfigError("CMFA 私人 Rule Provider 缺失：" + ", ".join(missing_personal))

    health_provider = provider_map.get("personal-direct") or provider_map.get("personal-proxy")
    health_url = str((health_provider or {}).get("url") or "").strip() if isinstance(health_provider, dict) else ""
    if not re.match(r"^https?://", health_url, re.I):
        raise ConfigError("CMFA 私人 Rule Provider 自动更新缺少可用的 HTTP(S) 健康检查地址。")

    personal_update_group = "🔄 私人规则更新"
    merge_group(
        {
            "name": personal_update_group,
            "type": "fallback",
            "proxies": ["DIRECT", group_name],
            "url": health_url,
            "interval": 300,
            "lazy": True,
            "hidden": True,
        }
    )
    for provider_name in personal_provider_ids:
        provider = provider_map.get(provider_name)
        if isinstance(provider, dict):
            provider["proxy"] = personal_update_group

    priority_rules: list[str] = []
    for cidr in tailnet_cidrs + remote_subnets:
        rule_type = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        priority_rules.append(f"{rule_type},{cidr},{group_name},no-resolve")
    if domain:
        try:
            merge_magicdns(config, domain, node_name)
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        priority_rules.insert(0, f"DOMAIN-SUFFIX,{domain},{group_name}")
    config["rules"] = priority_rules + [rule for rule in (config.get("rules") or []) if rule not in priority_rules]

    info.update(
        {
            "enabled": True,
            "node_name": node_name,
            "group_name": group_name,
            "tailnet_cidrs": tailnet_cidrs,
            "remote_subnets": remote_subnets,
            "auth_mode": auth_mode,
        }
    )
    return info


def _qpc_proxy_fingerprint(node: dict[str, Any]) -> str:
    value=copy.deepcopy(node or {})
    value.pop("name",None)
    for key in list(value):
        if str(key).startswith("_qpc_"):
            value.pop(key,None)
    payload=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _qpc_domain_match(pattern: str, host: str) -> bool:
    key=str(pattern or "").strip().lower()
    host=str(host or "").strip().lower().rstrip(".")
    if not key or not host:
        return False
    if key.startswith(("+.","*.")):
        suffix=key[2:].lstrip(".")
        return host==suffix or host.endswith("."+suffix)
    if key.startswith("."):
        suffix=key[1:]
        return host==suffix or host.endswith("."+suffix)
    return host==key.rstrip(".")


def apply_qpc_source_context(config: dict[str,Any], nodes: list[dict[str,Any]], qpc_context: dict[str,Any] | None) -> dict[str,Any]:
    """Consume Node Organizer Handoff metadata.

    Only connection context that is safe and relevant to the final nodes is applied:
    proxy-server-nameserver-policy and matching hosts. Global business DNS/rules are
    never imported from the source subscription.
    """
    meta=qpc_context or {}
    info={
        "handoff":bool(meta),
        "schema":meta.get("schema"),
        "handoff_count":int(meta.get("handoff_count") or 1),
        "source_count":int(meta.get("source_count") or 0),
        "special_source_count":int(meta.get("special_source_count") or 0),
        "resolver_policy_count":0,
        "hosts_count":0,
        "resolver_conflicts":0,
    }
    if not meta:
        return info

    node_servers={str(n.get("server") or "").strip() for n in nodes if str(n.get("server") or "").strip()}
    conflicts=[
        c for c in (meta.get("resolver_conflicts") or [])
        if isinstance(c,dict) and str(c.get("server") or "") in node_servers
    ]
    info["resolver_conflicts"]=len(conflicts)
    if conflicts:
        names=", ".join(str(c.get("server") or "") for c in conflicts[:6])
        raise ConfigError(
            "QPC Handoff 检测到节点 Resolver Contract 冲突，拒绝静默合并："
            +names+(" …" if len(conflicts)>6 else "")
        )

    dns=config.setdefault("dns",{})
    incoming=meta.get("compiled_proxy_server_nameserver_policy") or {}
    if not isinstance(incoming,dict):
        incoming={}
    incoming={str(k):copy.deepcopy(v) for k,v in incoming.items() if str(k) in node_servers and v not in (None,"",[],{})}
    chosen={}
    for node in nodes:
        raw=str(node.get("server") or "").strip()
        fp=_qpc_proxy_fingerprint(node)
        ids=(meta.get("node_bindings") or {}).get(fp) or []
        for sid in ([ids] if isinstance(ids,str) else ids):
            source=(meta.get("sources") or {}).get(str(sid)) or {}
            contract=source.get("resolver_contract") or {}
            key=(contract.get("node-policy-selectors") or {}).get(raw)
            if not key: continue
            val=(contract.get("proxy-server-nameserver-policy") or {}).get(key)
            if not val or (raw in incoming and incoming[raw]!=val):
                raise ConfigError("节点 DNS 接力数据冲突，请核对来源。")
            if raw in chosen and chosen[raw]!=(key,val):
                raise ConfigError("不同来源对同一节点指定了不同 DNS。")
            chosen[raw]=(key,val)
    for raw,(key,val) in chosen.items():
        if raw!=key: incoming.pop(raw,None)
        if key in incoming and incoming[key]!=val:
            raise ConfigError("不同来源的节点 DNS 策略冲突："+key)
        incoming[key]=copy.deepcopy(val)

    if incoming:
        # Mihomo 要求 proxy-server-nameserver 非空时节点专用 policy 才有意义。
        if not dns.get("proxy-server-nameserver"):
            fallback=copy.deepcopy(dns.get("nameserver") or ["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"])
            dns["proxy-server-nameserver"]=fallback
        existing=dns.get("proxy-server-nameserver-policy")
        if existing is None:
            existing={}
        if not isinstance(existing,dict):
            raise ConfigError("dns/proxy-server-nameserver-policy 必须是映射对象。")
        merged=copy.deepcopy(existing)
        for host,resolvers in incoming.items():
            if host in merged and merged[host] != resolvers:
                raise ConfigError(f"节点 DNS Policy 与模板冲突：{host}")
            merged[host]=copy.deepcopy(resolvers)
        dns["proxy-server-nameserver-policy"]=merged
        info["resolver_policy_count"]=len(incoming)

    # Matching hosts only. Handoff source metadata intentionally excludes unrelated source config.
    bindings=meta.get("node_bindings") or {}
    sources=meta.get("sources") or {}
    if isinstance(bindings,dict) and isinstance(sources,dict):
        current_fps={_qpc_proxy_fingerprint(n):n for n in nodes}
        host_updates={}
        for fp,node in current_fps.items():
            sids=bindings.get(fp) or []
            if isinstance(sids,str):
                sids=[sids]
            server=str(node.get("server") or "").strip()
            for sid in sids:
                src=sources.get(str(sid))
                if not isinstance(src,dict):
                    continue
                contract=src.get("resolver_contract") or {}
                hosts=contract.get("hosts") or {}
                if not isinstance(hosts,dict):
                    continue
                for pattern,value in hosts.items():
                    if not _qpc_domain_match(str(pattern),server):
                        continue
                    if pattern in host_updates and host_updates[pattern] != value:
                        raise ConfigError(f"来源 hosts 冲突：{pattern}")
                    host_updates[pattern]=copy.deepcopy(value)
        if host_updates:
            existing_hosts=config.get("hosts") or {}
            if not isinstance(existing_hosts,dict):
                raise ConfigError("hosts 必须是映射对象。")
            merged_hosts=copy.deepcopy(existing_hosts)
            for host,value in host_updates.items():
                if host in merged_hosts and merged_hosts[host] != value:
                    raise ConfigError(f"来源 hosts 与模板冲突：{host}")
                merged_hosts[host]=value
            config["hosts"]=merged_hosts
            info["hosts_count"]=len(host_updates)
    return info


_PLAIN_PUBLIC_CN_DNS = {
    "223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28",
    "1.12.12.12", "120.53.53.53", "114.114.114.114", "114.114.115.115",
    "180.76.76.76",
}
_ENDPOINT_SAFE_DOH_NO_V6 = [
    "https://223.5.5.5/dns-query#disable-ipv6=true",
    "https://1.12.12.12/dns-query#disable-ipv6=true",
]
_GATEWAY_DOH_DIRECT_DOMAINS = (
    "dns.alidns.com",
    "doh.pub",
)
_GATEWAY_DOH_DIRECT_IPS = (
    "223.5.5.5/32",
    "223.6.6.6/32",
    "1.12.12.12/32",
    "120.53.53.53/32",
)
_OVERSEAS_DNS_HOSTS = {
    "dns.google",
    "cloudflare-dns.com",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
}


def _is_plain_public_cn_dns_entry(value: Any) -> bool:
    items = [value] if isinstance(value, str) else (list(value) if isinstance(value, list) else [])
    if not items:
        return False
    seen = 0
    for raw in items:
        text = str(raw or "").strip().lower()
        if not text:
            continue
        seen += 1
        if text.startswith(("https://", "tls://", "quic://", "h3://", "dhcp://", "system", "rcode://")):
            return False
        host = text
        if host.startswith(("udp://", "tcp://")):
            host = host.split("://", 1)[1]
        host = host.split("#", 1)[0].split("/", 1)[0]
        if host.endswith(":53"):
            host = host[:-3]
        if host not in _PLAIN_PUBLIC_CN_DNS:
            return False
    return seen > 0


def _extract_proxy_server_endpoints(nodes: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    seen_domains: set[str] = set()
    seen_ips: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if str(node.get("type") or "").strip().lower() == "tailscale":
            continue
        srv = str(node.get("server") or "").strip()
        if not srv:
            continue
        try:
            addr = ipaddress.ip_address(srv)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
                continue
            cidr = f"{addr}/128" if addr.version == 6 else f"{addr}/32"
            if cidr not in seen_ips:
                seen_ips.add(cidr)
                ips.append(cidr)
        except ValueError:
            dom = srv.lower().rstrip(".")
            if dom and "." in dom and dom not in seen_domains:
                seen_domains.add(dom)
                domains.append(dom)
    return domains, ips


def _extract_psnp_direct_endpoints(psnp: Any) -> tuple[list[str], list[str], list[str], list[str]]:
    extra_domains: list[str] = []
    extra_suffixes: list[str] = []
    doh_domains: list[str] = []
    doh_ips: list[str] = []
    if not isinstance(psnp, dict):
        return extra_domains, extra_suffixes, doh_domains, doh_ips
    seen_extra: set[str] = set()
    seen_suffix: set[str] = set()
    seen_dom: set[str] = set()
    seen_ip: set[str] = set()
    for key, resolvers in psnp.items():
        k = str(key or "").strip().lower().rstrip(".")
        if k.startswith(("+.", "*.")):
            suffix = k[2:].lstrip(".")
            if (
                suffix
                and "." in suffix
                and "*" not in suffix
                and "?" not in suffix
                and ":" not in suffix
                and suffix not in seen_suffix
            ):
                seen_suffix.add(suffix)
                extra_suffixes.append(suffix)
        elif (
            k
            and "." in k
            and not k.startswith(("rule-set:", "geosite:"))
            and "*" not in k
            and "?" not in k
        ):
            try:
                ipaddress.ip_address(k)
            except ValueError:
                if k not in seen_extra:
                    seen_extra.add(k)
                    extra_domains.append(k)
        items = [resolvers] if isinstance(resolvers, str) else (list(resolvers) if isinstance(resolvers, list) else [])
        for raw in items:
            text = str(raw or "").strip()
            low = text.lower()
            if not low.startswith(("https://", "tls://", "quic://", "h3://")):
                continue
            if "#" in text:
                frag = text.split("#", 1)[1].strip()
                parts = [p.strip() for p in frag.split("&") if p.strip()]
                if any("=" not in p and p.upper() != "DIRECT" for p in parts):
                    continue
            authority = text.split("://", 1)[1].split("#", 1)[0].split("/", 1)[0].strip()
            if authority.startswith("["):
                host = authority[1:].split("]", 1)[0].strip().lower()
            elif authority.count(":") == 1:
                host = authority.split(":", 1)[0].strip().lower()
            else:
                host = authority.lower()
            host = host.rstrip(".")
            if not host or host in _OVERSEAS_DNS_HOSTS:
                continue
            try:
                addr = ipaddress.ip_address(host)
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
                    continue
                cidr = f"{addr}/128" if addr.version == 6 else f"{addr}/32"
                if cidr not in seen_ip:
                    seen_ip.add(cidr)
                    doh_ips.append(cidr)
            except ValueError:
                if "." in host and host not in seen_dom:
                    seen_dom.add(host)
                    doh_domains.append(host)
    return extra_domains, extra_suffixes, doh_domains, doh_ips


def apply_dual_layer_compat(
    config: dict[str, Any], target_name: str, nodes: list[dict[str, Any]]
) -> dict[str, Any]:
    """Ensure LAN endpoint + OpenClash side-router dual-proxy coexistence without DNS/Fake-IP/SNI loops."""
    info: dict[str, Any] = {
        "endpoint_plain_policy_upgraded": 0,
        "gateway_proxy_domains_whitelisted": 0,
        "gateway_proxy_suffixes_whitelisted": 0,
        "gateway_proxy_ips_whitelisted": 0,
        "gateway_doh_domains_whitelisted": 0,
        "gateway_doh_ips_whitelisted": 0,
    }
    dns = config.setdefault("dns", {})
    if target_name == "clash_meta_mobile":
        psnp = dns.get("proxy-server-nameserver-policy")
        if isinstance(psnp, dict) and psnp:
            upgraded = 0
            for host, resolvers in list(psnp.items()):
                if _is_plain_public_cn_dns_entry(resolvers):
                    psnp[host] = copy.deepcopy(_ENDPOINT_SAFE_DOH_NO_V6)
                    upgraded += 1
            info["endpoint_plain_policy_upgraded"] = upgraded
        return info

    if target_name == "openclash_router":
        proxy_domains, proxy_ips = _extract_proxy_server_endpoints(nodes)
        extra_psnp_domains, extra_psnp_suffixes, custom_doh_domains, custom_doh_ips = _extract_psnp_direct_endpoints(
            dns.get("proxy-server-nameserver-policy")
        )
        all_proxy_domains = unique(proxy_domains + extra_psnp_domains)
        all_doh_domains = unique(list(_GATEWAY_DOH_DIRECT_DOMAINS) + custom_doh_domains)
        all_doh_ips = unique(list(_GATEWAY_DOH_DIRECT_IPS) + custom_doh_ips)
        all_direct_domains = unique(all_doh_domains + all_proxy_domains)
        all_direct_ips = unique(all_doh_ips + proxy_ips)

        fake_mode = str(dns.get("fake-ip-filter-mode") or "blacklist").strip().lower()
        fif = list(dns.get("fake-ip-filter") or [])
        fif_seen = {str(x).strip().casefold() for x in fif}
        if fake_mode == "rule":
            new_fif: list[str] = []
            for dom in all_direct_domains:
                line = f"DOMAIN,{dom},real-ip"
                if line.casefold() not in fif_seen:
                    new_fif.append(line)
                    fif_seen.add(line.casefold())
            for suffix in extra_psnp_suffixes:
                line = f"DOMAIN-SUFFIX,{suffix},real-ip"
                if line.casefold() not in fif_seen:
                    new_fif.append(line)
                    fif_seen.add(line.casefold())
            if new_fif:
                if fif and str(fif[-1]).strip().casefold() == "match,fake-ip":
                    fif = fif[:-1] + new_fif + [fif[-1]]
                else:
                    fif.extend(new_fif)
        else:
            for dom in all_direct_domains:
                if dom.casefold() not in fif_seen:
                    fif.append(dom)
                    fif_seen.add(dom.casefold())
            for suffix in extra_psnp_suffixes:
                pat = f"+.{suffix}"
                if pat.casefold() not in fif_seen:
                    fif.append(pat)
                    fif_seen.add(pat.casefold())
        dns["fake-ip-filter"] = fif

        sniffer = config.get("sniffer")
        if isinstance(sniffer, dict):
            skips = list(sniffer.get("skip-domain") or [])
            skip_seen = {str(x).strip().casefold() for x in skips}
            for dom in all_direct_domains:
                if dom.casefold() not in skip_seen:
                    skips.append(dom)
                    skip_seen.add(dom.casefold())
            for suffix in extra_psnp_suffixes:
                pat = f"+.{suffix}"
                if pat.casefold() not in skip_seen:
                    skips.append(pat)
                    skip_seen.add(pat.casefold())
            sniffer["skip-domain"] = skips

        existing_rules = list(config.get("rules") or [])
        existing_set = set(existing_rules)
        insert_rules: list[str] = []
        for dom in all_direct_domains:
            rule = f"DOMAIN,{dom},DIRECT"
            if rule not in existing_set:
                insert_rules.append(rule)
                existing_set.add(rule)
        for suffix in extra_psnp_suffixes:
            rule = f"DOMAIN-SUFFIX,{suffix},DIRECT"
            if rule not in existing_set:
                insert_rules.append(rule)
                existing_set.add(rule)
        for cidr in all_direct_ips:
            rtype = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
            rule = f"{rtype},{cidr},DIRECT,no-resolve"
            if rule not in existing_set:
                insert_rules.append(rule)
                existing_set.add(rule)

        if insert_rules:
            insert_at = 0
            for idx, rule_line in enumerate(existing_rules):
                if (
                    rule_line.startswith((
                        "AND,((NETWORK,UDP),(DST-PORT,123))",
                        "IP-CIDR,",
                        "IP-CIDR6,",
                        "RULE-SET,private,",
                        "RULE-SET,lan-private,",
                    ))
                    and rule_line.endswith((",DIRECT", ",DIRECT,no-resolve"))
                ):
                    insert_at = idx + 1
                else:
                    break
            config["rules"] = existing_rules[:insert_at] + insert_rules + existing_rules[insert_at:]

        info["gateway_proxy_domains_whitelisted"] = len(all_proxy_domains)
        info["gateway_proxy_suffixes_whitelisted"] = len(extra_psnp_suffixes)
        info["gateway_proxy_ips_whitelisted"] = len(proxy_ips)
        info["gateway_doh_domains_whitelisted"] = len(all_doh_domains)
        info["gateway_doh_ips_whitelisted"] = len(all_doh_ips)
    return info


def compile_target(
    target_name: str, nodes: list[dict[str, Any]], components: Path, qpc_context: dict[str,Any] | None = None
) -> tuple[str, dict[str, Any]]:
    if target_name not in OUTPUT_TARGETS:
        raise ConfigError(f"未知 Mihomo 目标：{target_name}")
    output_target = target_name
    if output_target in ENDPOINT_TARGETS:
        target_name = "clash_meta_mobile"
    loaded = load_components(components, target_name)
    if output_target in ENDPOINT_TARGETS:
        loaded["target"] = copy.deepcopy(loaded["target"])
        raw_ts = loaded["target"].get("tailscale_integration") or {}
        if output_target == "clash_meta_mobile":
            raw_ts = {"enabled": False}
        else:
            raw_ts = copy.deepcopy(raw_ts)
            raw_ts["enabled"] = True
            if output_target == "clash_meta_mobile_tailscale":
                raw_ts.update(adb_inbound=False, inbound_forwards=[], shared_inbound=False)
        loaded["target"]["tailscale_integration"] = raw_ts
    if loaded["target"].get("format") != "mihomo_yaml":
        raise ConfigError(f"目标 {target_name} 不是 Mihomo YAML 输出定义。")

    groups = build_proxy_groups(nodes, loaded["groups"], loaded["regions"], loaded["service_region_policy"])
    dashboard_topology = build_dashboard_topology(nodes, groups, loaded["regions"], target_name) if target_name == "openclash_router" else None
    blocks = apply_rule_patch(loaded["rule_blocks"], loaded["patch"])
    atomic_rules = block_atomic_count(blocks)
    base_rules = flatten_clash_rules(blocks, loaded["rule_sources"])
    active_rule_sources, active_rules, rule_profile = apply_optional_rule_profile(
        components, loaded["rule_sources"], base_rules
    )

    config = copy.deepcopy(loaded["parameters"])
    dns = config.setdefault("dns", {})
    dns["nameserver-policy"] = build_clash_dns_policy(
        loaded["dns"], loaded["target"], active_rule_sources, loaded["semantic_registry"]
    )
    qpc_info=apply_qpc_source_context(config,nodes,qpc_context)
    fake_ip_mode = apply_fake_ip_policy(
        config,
        loaded["fake_ip_exceptions"],
        loaded["capabilities"],
        loaded["version_contract"],
        loaded["target"],
        active_rule_sources,
    )
    api_secret = str(loaded.get("api_secret") or "").strip()
    if not api_secret:
        raise ConfigError("common/api_secret.txt 为空；请维护 MihomoApiSecret。")
    config["secret"] = api_secret
    config["proxies"] = copy.deepcopy(nodes)
    config["proxy-groups"] = compile_mihomo_groups(
        groups, loaded["capabilities"], loaded["version_contract"]
    )
    config["rule-providers"] = build_clash_providers(
        active_rule_sources,
        loaded["target"],
        loaded["capabilities"],
        loaded["version_contract"],
    )
    config["rules"] = active_rules
    dual_layer_compat = apply_dual_layer_compat(config, target_name, nodes)
    tailscale_info = apply_mobile_tailscale_integration(
        config,
        target_name,
        loaded["target"],
        loaded["capabilities"],
        loaded["version_contract"],
    )
    # CMFA Tailscale 闭环硬校验：target 明确启用时，最终对象必须真实存在 tailscale 节点与策略组。
    if target_name == "clash_meta_mobile":
        raw_ts = loaded["target"].get("tailscale_integration") or {}
        expected_ts = isinstance(raw_ts, dict) and bool(raw_ts.get("enabled", False))
        if expected_ts:
            if not tailscale_info.get("enabled"):
                raise ConfigError("Tailscale 已设置为启用，但编译器未完成注入，已阻止生成无 Tailscale 的 endpoint.yaml。")
            ts_node = str(tailscale_info.get("node_name") or "")
            ts_group = str(tailscale_info.get("group_name") or "")
            if not any(isinstance(x, dict) and str(x.get("type") or "").lower() == "tailscale" and str(x.get("name") or "") == ts_node for x in (config.get("proxies") or [])):
                raise ConfigError("Tailscale 已设置为启用，但最终 proxies 中缺少 type: tailscale 节点。")
            if not any(isinstance(x, dict) and str(x.get("name") or "") == ts_group for x in (config.get("proxy-groups") or [])):
                raise ConfigError("Tailscale 已设置为启用，但最终 proxy-groups 中缺少 Tailscale 策略组。")
            active_forwards = raw_ts.get("inbound_forwards") if "inbound_forwards" in raw_ts else (
                [{"listen": 5555, "target": "127.0.0.1:5555", "network": "tcp", "proxy": "DIRECT"}]
                if bool(raw_ts.get("adb_inbound", False)) else []
            )
            if tailscale_info.get("shared_policy"):
                active_forwards = tailscale_info.get("inbound_ports", [])
            if active_forwards:
                expected = [x for x in (config.get("listeners") or [])
                            if isinstance(x, dict) and x.get("name") == "tailscale-services"]
                if len(expected) != 1 or expected[0].get("type") != "tailscale":
                    raise ConfigError("Tailscale 多端口入站没有正确生成。")
                ts_out = next(x for x in config["proxies"] if isinstance(x, dict) and x.get("name") == ts_node)
                ts_in = expected[0]
                if any(ts_in.get(k) != ts_out.get(k) for k in ("hostname", "state-dir")):
                    raise ConfigError("Tailscale 入站与出站身份配置不一致。")
                if len(ts_in.get("forwards") or []) != len(active_forwards):
                    raise ConfigError("Tailscale 入站端口条数与用户选项不符。")
    validate_cross_layer_semantics(config, target_name, loaded["semantic_registry"])
    validate_clash(config, target_name)
    minimum = str(
        loaded["version_contract"].get("minimum_required_version")
        or loaded["version_contract"].get("mihomo_baseline_version")
        or "1.19.28"
    ).strip()
    tested_stable = str(loaded["version_contract"].get("tested_stable_version") or "").strip()
    compatibility_header = (
        f"# ⚠️ Mihomo 最低内核要求：v{minimum} 或更高版本\n"
        + (f"# ✅ 本动作维护时已核对稳定版：v{tested_stable}\n" if tested_stable else "")
        + "# Stable Contract 不追 Alpha/Prerelease；低于最低版本时可能无法识别 default-selected/path-in-bundle 等字段。\n"
    )
    if tailscale_info.get("enabled"):
        ts_auth = "Auth Key 自动加入" if tailscale_info.get("auth_mode") == "auth-key" else "网页登录授权"
        compatibility_header += (
            "# 📱 CMFA Tailscale：已注入 Mihomo 内置 Tailscale｜认证：" + ts_auth + "。\n"
            "# 📱 局域网建议开启“绕过私人局域网”；外出需直接访问远端私网时临时关闭。Tailnet 100.x 由内置 Tailscale 接管。\n"
            "# 🔄 私人 Rule Provider：后台优先 DIRECT，DIRECT 不可达时自动回退 Tailscale。\n"
        )
        if tailscale_info.get("inbound_enabled"):
            compatibility_header += (
                "# 🔐 CM-TFA 通用入站：仅向已获授权的 Tailnet 设备开放选中的本机服务端口。\n"
                "# ⛔ 官方 CMFA 或仅支持 ADB 5555 的旧定制内核不能加载通用多端口入站。\n"
                "# 🔒 已开启端口：" + ", ".join(tailscale_info.get("inbound_ports") or []) + "；请限制 Tailscale ACL/grants。\n"
            )
    text = compatibility_header + render_clash(config)
    if tailscale_info.get("enabled") and "type: tailscale" not in text.lower():
        raise ConfigError("Tailscale 已启用，但最终 YAML 文本未发现 type: tailscale，已停止输出。")
    topology_path=""; topology_error=""
    if dashboard_topology is not None:
        topology_path,topology_error=persist_dashboard_topology(dashboard_topology)
    summary = {
        "target": output_target,
        "format": "YAML",
        "nodes": len(nodes),
        "groups": len(groups),
        "atomic_rules": atomic_rules,
        "dns_selectors": len(dns["nameserver-policy"]),
        "rule_providers": len(config["rule-providers"]),
        "rule_profile": copy.deepcopy(rule_profile),
        "fake_ip_mode": fake_ip_mode,
        "action_version": loaded["version_contract"].get("action_version"),
        "mihomo_baseline": loaded["version_contract"].get("mihomo_baseline_version"),
        "minimum_required": loaded["version_contract"].get("minimum_required_version"),
        "tested_stable": loaded["version_contract"].get("tested_stable_version"),
        "tailscale": copy.deepcopy(tailscale_info),
        "dashboard_topology": {"path":topology_path,"error":topology_error,"node_signature":(dashboard_topology or {}).get("node_signature","")},
        "qpc_source_context": copy.deepcopy(qpc_info),
        "dual_layer_compat": copy.deepcopy(dual_layer_compat),
    }
    return text, summary

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="从公共节点/规则和目标私有组件生成 OpenClash 软路由与手机 Mihomo 配置。"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--target", choices=OUTPUT_TARGETS, help="生成单个目标")
    mode.add_argument("--all", action="store_true", help="一次生成两个目标")
    parser.add_argument(
        "--nodes-file",
        type=Path,
        default=DEFAULT_NODES,
        help="公共节点文件；默认 components/common/nodes.yaml",
    )
    parser.add_argument(
        "--components-dir",
        type=Path,
        default=DEFAULT_COMPONENTS,
        help="组件根目录",
    )
    parser.add_argument("--output", type=Path, help="单目标输出路径")
    parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="--all 输出目录"
    )
    parser.add_argument("--print-summary", action="store_true", help="打印 JSON 摘要")
    return parser.parse_args()

def main() -> int:
    args = parse_args()
    try:
        if args.all and args.output is not None:
            raise ConfigError("--output 仅用于单目标；--all 请使用 --output-dir。")
        nodes_path = args.nodes_file.resolve()
        components_path = args.components_dir.resolve()
        nodes = load_nodes(nodes_path)
        targets = list(OUTPUT_TARGETS) if args.all else [args.target]
        summaries: list[dict[str, Any]] = []
        compiled_outputs: list[tuple[Path, str, str, dict[str, Any]]] = []
        for target_name in targets:
            assert target_name is not None
            text, summary = compile_target(target_name, nodes, components_path)
            if args.all:
                output = args.output_dir.resolve() / OUTPUT_NAMES[target_name]
            else:
                output = (args.output or (DEFAULT_OUTPUT_DIR / OUTPUT_NAMES[target_name])).resolve()
            if output == nodes_path or output.is_relative_to(components_path):
                raise ConfigError(f"拒绝用派生输出覆盖组件源文件：{output}")
            yaml.load(text, Loader=StrictBoolLoader)
            summary["output"] = str(output)
            summaries.append(summary)
            compiled_outputs.append((output, text, target_name, summary))

        output_paths = [item[0] for item in compiled_outputs]
        if len(output_paths) != len(set(output_paths)):
            raise ConfigError("多个目标解析到了同一个输出路径。")
        for output, text, target_name, _summary in compiled_outputs:
            output.parent.mkdir(parents=True, exist_ok=True)
            temporary = output.with_name(output.name + ".tmp")
            temporary.write_text(text, encoding="utf-8", newline="\n")
            temporary.replace(output)
            print(f"已生成：{output}")
        if args.print_summary:
            print(json.dumps(summaries, ensure_ascii=False, indent=2))
        return 0
    except (ConfigError, OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        print(f"生成失败：{exc}", file=sys.stderr)
        return 2

MIHOMO_PROXY_TYPES = {
    "http", "socks", "socks5", "ss", "shadowsocks", "ssr", "snell",
    "nexo", "vmess", "vless", "trojan", "anytls", "mieru", "sudoku",
    "hysteria", "hysteria2", "hy2", "tuic", "shadowquic", "wireguard",
    "tailscale", "ssh", "masque", "trusttunnel", "zerotier", "openvpn",
}

QPC_HANDOFF_MARKER="# QPC-NODE-HANDOFF:1"
QPC_HANDOFF_DATA_PREFIX="# QPC-HANDOFF-DATA:"
QPC_HANDOFF_END_PREFIX="# QPC-HANDOFF-END:"


class InputIssue:
    def __init__(self,code:str,message:str,source_index:int|None=None,severity:str="warning"):
        self.code=code
        self.message=message
        self.source_index=source_index
        self.severity=severity
    def as_dict(self):
        value={"code":self.code,"message":self.message,"severity":self.severity}
        if self.source_index is not None:
            value["source_index"]=self.source_index
        return value


class QpcInputReport:
    def __init__(self,valid:list[dict[str,Any]],meta:dict[str,Any],issues:list[InputIssue]|None=None):
        self.valid=valid
        self.meta=meta
        self.issues=list(issues or [])
        self.source_kind="qpc_handoff"
        self.format_kinds=["QPC Handoff"]
        self.duplicate_count=0
        self.duplicates=[]
    def as_dict(self):
        return {
            "valid_count":len(self.valid),
            "issues":[x.as_dict() for x in self.issues],
            "source_kind":self.source_kind,
            "format_kinds":list(self.format_kinds),
            "duplicate_count":0,
            "duplicates":[],
            "qpc_handoff":{
                "schema":self.meta.get("schema"),
                "handoff_count":int(self.meta.get("handoff_count") or 1),
                "source_count":int(self.meta.get("source_count") or 0),
                "special_source_count":int(self.meta.get("special_source_count") or 0),
                "resolver_policy_count":len(self.meta.get("compiled_proxy_server_nameserver_policy") or {}),
                "resolver_conflict_count":len(self.meta.get("resolver_conflicts") or []),
            },
        }


def _qpc_decode_handoff_meta(chunks:list[str],checksum:str,index:int)->dict[str,Any]:
    if not chunks:
        raise ConfigError(f"第 {index} 段 QPC Handoff 缺少元数据。")
    try:
        token="".join(chunks)
        token += "="*(-len(token)%4)
        raw_meta=zlib.decompress(base64.urlsafe_b64decode(token.encode("ascii")))
        if checksum and hashlib.sha256(raw_meta).hexdigest()[:16] != checksum:
            raise ConfigError(f"第 {index} 段 QPC Handoff 校验失败。")
        meta=json.loads(raw_meta.decode("utf-8"))
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"第 {index} 段 QPC Handoff 解码失败："+str(exc)) from exc
    if not isinstance(meta,dict) or meta.get("kind")!="qpc-node-handoff":
        raise ConfigError(f"第 {index} 段 QPC Handoff 类型无效。")
    if int(meta.get("schema") or 0) != 3 or str(meta.get("contract_version") or "") != "source-aware-v3":
        raise ConfigError(f"第 {index} 段不是当前 QPC Handoff V3；请先由最新“节点整理”处理。")
    for key in ("sources","node_bindings","compiled_proxy_server_nameserver_policy"):
        if not isinstance(meta.get(key),dict):
            raise ConfigError(f"第 {index} 段 QPC Handoff V3 结构无效：{key}")
    if not isinstance(meta.get("resolver_conflicts") or [],list):
        raise ConfigError(f"第 {index} 段 QPC Handoff V3 结构无效：resolver_conflicts")
    return meta


def _qpc_validate_node_payload(node_text:str,meta:dict[str,Any],index:int)->str:
    expected=str(meta.get("node_text_sha256") or "")
    # 允许手工拼接时仅多出的段边界空行；正文内容仍必须完整匹配 SHA-256。
    for candidate in dict.fromkeys((node_text.rstrip("\n"),node_text.strip("\n"))):
        if not expected or hashlib.sha256(candidate.encode("utf-8")).hexdigest()==expected:
            return candidate
    raise ConfigError(f"第 {index} 段节点正文已变化，QPC Handoff 与当前节点不匹配。")


def _qpc_merge_handoff_meta(parts:list[tuple[str,dict[str,Any]]])->dict[str,Any]:
    if len(parts)==1:
        meta=copy.deepcopy(parts[0][1])
        meta["handoff_count"]=1
        return meta

    sources={}
    bindings={}
    node_servers={}
    policy={}
    conflicts=[]
    conflict_keys=set()

    def add_conflict(item:dict[str,Any]):
        key=json.dumps(item,ensure_ascii=False,sort_keys=True,default=str)
        if key not in conflict_keys:
            conflict_keys.add(key)
            conflicts.append(copy.deepcopy(item))

    for part_index,(_node_text,meta) in enumerate(parts,1):
        part_sources=meta.get("sources") or {}
        if isinstance(part_sources,dict):
            for sid,source in part_sources.items():
                sid=str(sid)
                if sid in sources and sources[sid] != source:
                    raise ConfigError(f"第 {part_index} 段 Handoff 来源 ID 冲突：{sid}")
                sources[sid]=copy.deepcopy(source)

        part_bindings=meta.get("node_bindings") or {}
        if isinstance(part_bindings,dict):
            for fp,raw_sids in part_bindings.items():
                bucket=bindings.setdefault(str(fp),[])
                sids=[raw_sids] if isinstance(raw_sids,str) else list(raw_sids or [])
                for sid in map(str,sids):
                    if sid and sid not in bucket:
                        bucket.append(sid)

        part_servers=meta.get("node_servers") or {}
        if isinstance(part_servers,dict):
            for fp,server in part_servers.items():
                fp=str(fp); server=str(server or "")
                if fp in node_servers and node_servers[fp] != server:
                    raise ConfigError(f"第 {part_index} 段 Handoff 节点指纹冲突：{fp[:12]}")
                node_servers[fp]=server

        part_policy=meta.get("compiled_proxy_server_nameserver_policy") or {}
        if isinstance(part_policy,dict):
            for host,resolvers in part_policy.items():
                host=str(host); value=copy.deepcopy(resolvers)
                if host in policy and policy[host] != value:
                    add_conflict({
                        "server":host,
                        "contracts":[
                            {"resolvers":copy.deepcopy(policy[host]),"source_ids":[]},
                            {"resolvers":value,"source_ids":[]},
                        ],
                        "message":"不同 Handoff 对同一节点域名声明了不同节点 DNS；不能静默合并。",
                    })
                else:
                    policy[host]=value

        part_conflicts=meta.get("resolver_conflicts") or []
        if isinstance(part_conflicts,list):
            for item in part_conflicts:
                if isinstance(item,dict):
                    add_conflict(item)

    combined="\n".join(node_text for node_text,_meta in parts if node_text)
    return {
        "schema":3,
        "contract_version":"source-aware-v3",
        "kind":"qpc-node-handoff",
        "processed_by":"节点整理",
        "handoff_count":len(parts),
        "node_count":sum(int(meta.get("node_count") or 0) for _node_text,meta in parts),
        "node_text_sha256":hashlib.sha256(combined.encode("utf-8")).hexdigest(),
        "source_count":len(sources),
        "special_source_count":sum(
            1 for source in sources.values()
            if bool(
                (((source or {}).get("resolver_contract") or {}).get("special"))
                or (((source or {}).get("resolver_contract") or {}).get("proxy-server-nameserver"))
                or (((source or {}).get("resolver_contract") or {}).get("proxy-server-nameserver-policy"))
                or (((source or {}).get("resolver_contract") or {}).get("hosts"))
            )
        ),
        "sources":sources,
        "node_bindings":bindings,
        "node_servers":node_servers,
        "compiled_proxy_server_nameserver_policy":policy,
        "resolver_conflicts":conflicts,
    }


def _qpc_extract_handoff(text:str)->tuple[str,dict[str,Any]]:
    raw=str(text or "").replace("\r\n","\n").replace("\r","\n").lstrip("\ufeff").rstrip("\n")
    if QPC_HANDOFF_MARKER not in raw:
        raise ConfigError("输入没有 QPC-NODE-HANDOFF 标记；请先由“节点整理”统一处理。")

    lines=raw.split("\n")
    parts=[]
    pending=[]
    i=0
    while i < len(lines):
        if lines[i].strip()!=QPC_HANDOFF_MARKER:
            pending.append(lines[i]); i+=1; continue

        index=len(parts)+1
        node_text="\n".join(pending)
        pending=[]
        chunks=[]
        checksum=""
        i+=1
        while i < len(lines) and not lines[i].startswith(QPC_HANDOFF_END_PREFIX):
            line=lines[i]
            if line.strip()==QPC_HANDOFF_MARKER:
                raise ConfigError(f"第 {index} 段 QPC Handoff 缺少结束校验信息。")
            if line.startswith(QPC_HANDOFF_DATA_PREFIX):
                chunks.append(line[len(QPC_HANDOFF_DATA_PREFIX):].strip())
            elif line.startswith("# QPC-HANDOFF-") or not line.strip():
                pass
            else:
                raise ConfigError(f"第 {index} 段 QPC Handoff 元数据区包含异常内容。")
            i+=1
        if i >= len(lines):
            raise ConfigError(f"第 {index} 段 QPC Handoff 缺少结束校验信息。")
        checksum=lines[i][len(QPC_HANDOFF_END_PREFIX):].strip()
        i+=1

        meta=_qpc_decode_handoff_meta(chunks,checksum,index)
        parts.append((_qpc_validate_node_payload(node_text,meta,index),meta))

    if "\n".join(pending).strip():
        raise ConfigError("最后一个 QPC Handoff 之后存在未校验的节点内容。")
    if not parts:
        raise ConfigError("QPC Handoff 缺少元数据。")

    node_text="\n".join(part_text for part_text,_meta in parts if part_text)
    return node_text,_qpc_merge_handoff_meta(parts)


def _qpc_read_input(path:Path|None)->QpcInputReport:
    if path is None or not path.is_file():
        raise ConfigError("没有收到节点整理 Handoff 输入。")
    raw=path.read_text(encoding="utf-8-sig")
    node_text,meta=_qpc_extract_handoff(raw)
    try:
        if re.match(r"(?m)^\s*proxies\s*:",node_text):
            obj=yaml.safe_load(node_text)
        else:
            obj=yaml.safe_load("proxies:\n"+node_text)
    except yaml.YAMLError as exc:
        raise ConfigError("QPC Handoff 节点 YAML 无法读取："+str(exc)) from exc
    nodes=normalize_nodes(obj)
    # 先完成原文校验，再按同序节点迁移绑定。规范化会清除空 flow、转换端口等。
    original = obj.get("proxies", obj.get("nodes", [])) if isinstance(obj, dict) else obj
    if len(original) != len(nodes):
        raise ConfigError("规范化节点数量变化，无法安全关联来源。")
    bindings = meta.get("node_bindings") or {}
    updated = {}
    for raw, node in zip(original, nodes):
        ids = bindings.get(_qpc_proxy_fingerprint(raw)) or bindings.get(_qpc_proxy_fingerprint(node)) or []
        if not ids:
            continue
        fp = _qpc_proxy_fingerprint(node)
        target = updated.setdefault(fp, [])
        for sid in ([ids] if isinstance(ids, str) else ids):
            if sid not in target:
                target.append(sid)
    meta["node_bindings"] = updated
    issues=[]
    conflicts=meta.get("resolver_conflicts") or []
    if conflicts:
        issues.append(InputIssue(
            "SOURCE_RESOLVER_CONFLICT",
            f"节点整理记录了 {len(conflicts)} 个 Resolver Contract 冲突；生成阶段不会静默猜测。",
            severity="warning",
        ))
    return QpcInputReport(nodes,meta,issues)


def target_capability_gate(
    nodes: list[dict[str, Any]], target: str, capabilities: dict[str, Any], version_contract: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[InputIssue]]:
    supported: list[dict[str, Any]] = []
    issues: list[InputIssue] = []
    if target not in OUTPUT_TARGETS:
        return [], [InputIssue("TARGET_UNSUPPORTED", f"未知 Mihomo 目标：{target}")]
    realm_allowed = capability_enabled(capabilities, version_contract, "hysteria2_realm")
    for index, node in enumerate(nodes, 1):
        kind = str(node.get("type") or "").lower()
        reason = ""
        if kind not in MIHOMO_PROXY_TYPES:
            reason = f"当前 Mihomo 目标不支持类型 {kind}。"
        elif kind == "nexo" and not str(node.get("password") or "").strip():
            reason = "Nexo 节点缺少 password。"
        elif node.get("realm-opts") and not realm_allowed:
            reason = "当前动作维护的 Mihomo 兼容基线未启用 Hysteria2 Realm。"
        if reason:
            issues.append(InputIssue("TARGET_UNSUPPORTED", f"节点 {node.get('name', index)}：{reason}", index))
        else:
            supported.append(copy.deepcopy(node))
    return supported, issues

def input_status(report: InputReport, target_issues: list[InputIssue], output_count: int) -> str:
    if output_count > 0:
        return "PARTIAL_SUCCESS" if report.issues or target_issues else "SUCCESS"
    if report.valid and target_issues:
        return "TARGET_UNSUPPORTED"
    if report.issues:
        return report.issues[0].code
    return "NO_VALID_PROXY"


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)

def _write_status(args: argparse.Namespace, state: str, message: str, details: dict[str, Any]) -> None:
    if args.status_file:
        _atomic_text(args.status_file, state.strip())
    if args.message_file:
        
        _atomic_text(args.message_file, message.strip())
    if args.report_file:
        _atomic_text(args.report_file, json.dumps(details, ensure_ascii=False, indent=2))
    print("STATUS=" + state.strip())
    print("REPORT_JSON=" + json.dumps(details, ensure_ascii=False, separators=(",", ":")))

def _processing_log_text(state: str, message: str, details: dict[str, Any]) -> str:
    lines = [
        "节点转配置｜处理日志",
        "=" * 72,
        f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"状态：{state}",
    ]
    input_detail = details.get("input") if isinstance(details, dict) else None
    if isinstance(input_detail, dict):
        formats = input_detail.get("format_kinds") or []
        duplicate_rows = input_detail.get("duplicates") or []
        valid_count = int(input_detail.get("valid_count") or 0)
        duplicate_count = int(input_detail.get("duplicate_count") or 0)
        lines.extend(
            [
                f"输入来源：{input_detail.get('source_kind') or '未知'}",
                f"输入格式：{', '.join(map(str, formats)) if formats else '未知'}",
                f"去重前有效节点：{valid_count + duplicate_count}",
                f"最终有效节点：{valid_count}",
                f"去重节点：{duplicate_count}",
            ]
        )
        if duplicate_rows:
            lines.extend(["", f"【去重明细｜{len(duplicate_rows)} 项】"])
            for number, row in enumerate(duplicate_rows, 1):
                
                endpoint = ""
                server = str(row.get("server") or "")
                port = row.get("port")
                if server:
                    endpoint = f"｜{server}{':' + str(port) if port not in (None, '') else ''}"
                lines.append(
                    f"{number}. 移除：{row.get('removed_name') or '未命名'}"
                    f"（输入 #{row.get('removed_source_index')}）"
                    f" → 保留：{row.get('kept_name') or '未命名'}"
                    f"（输入 #{row.get('kept_source_index')}）"
                    f"｜{row.get('type') or 'unknown'}{endpoint}"
                )
        issues = input_detail.get("issues") or []
        if issues:
            lines.extend(["", f"【输入诊断｜{len(issues)} 项】"])
            for number, issue in enumerate(issues, 1):
                lines.append(
                    f"{number}. [{issue.get('code', 'UNKNOWN')}] {issue.get('message', '')}"
                )

    targets = details.get("targets") if isinstance(details, dict) else None
    if isinstance(targets, list) and targets:
        lines.extend(["", "【目标生成】"])
        for target in targets:
            target_key = str(target.get("target") or "unknown")
            target_name = TARGET_DISPLAY_NAMES.get(target_key, target_key)
            input_valid = int(target.get("input_valid") or 0)
            supported = int(target.get("supported") or 0)
            filtered = int(target.get("filtered") if target.get("filtered") is not None else max(0, input_valid - supported))
            latest_output = target.get("latest_output")
            output = target.get("output")
            text = (
                f"- {target_name}：{target.get('status_code', 'UNKNOWN')}"
                f"｜目标可用 {supported}/{input_valid}｜过滤 {filtered}"
            )
            if latest_output:
                text += f"｜最近输出：{latest_output}"
            elif output:
                text += f"｜输出：{output}"
            lines.append(text)

        for target in targets:
            issues = target.get("issues") or []
            if not issues:
                continue
            target_key = str(target.get("target") or "unknown")
            target_name = TARGET_DISPLAY_NAMES.get(target_key, target_key)
            lines.extend(["", f"【目标诊断｜{target_name}｜{len(issues)} 项】"])
            for number, issue in enumerate(issues, 1):
                lines.append(
                    f"{number}. [{issue.get('code', 'UNKNOWN')}] {issue.get('message', '')}"
                )

    latest_outputs = details.get("latest_outputs") if isinstance(details, dict) else None
    if isinstance(latest_outputs, list) and latest_outputs:
        lines.extend(["", "【分目标最近输出】"])
        lines.extend(f"- {output}" for output in latest_outputs)

    outputs = details.get("outputs") if isinstance(details, dict) else None
    if isinstance(outputs, list) and outputs:
        latest_set = set(latest_outputs or []) if isinstance(latest_outputs, list) else set()
        unique_outputs = [output for output in outputs if output not in latest_set]
        if unique_outputs:
            lines.extend(["", "【本次输出】"])
            lines.extend(f"- {output}" for output in unique_outputs)

    audit = details.get("rule_audit") if isinstance(details, dict) else None
    if isinstance(audit, dict):
        lines.extend([
            "",
            "【Rule Audit】",
            f"- Local Overlay：{audit.get('local_overlay_rules', 0)} 条",
            f"- Provider：{audit.get('provider_count', 0)}｜MRS：{audit.get('mrs_provider_count', 0)}｜Legacy：{audit.get('legacy_provider_count', 0)}｜Bundle：{audit.get('bundle_provider_count', 0)}",
            f"- 结构问题：{len(audit.get('warnings') or [])}｜维护建议：{len(audit.get('suggestions') or [])}",
        ])
        for item in audit.get("warnings") or []:
            lines.append(f"  ⚠ {item}")
        for item in audit.get("suggestions") or []:
            lines.append(f"  • {item}")

    lines.extend(
        [
            "",
            "【Quicker 提示摘要】",
            message.strip(),
            "",
            "说明：去重按节点连接参数判定，节点名称本身不参与重复身份计算。",
            "说明：目标过滤表示该节点无法在当前目标模板中可靠、无损输出，不会静默猜测转换。",
        ]
    )
    return "\n".join(lines).rstrip()

def _write_processing_log(path: Path | None, state: str, message: str, details: dict[str, Any]) -> None:
    if path is None:
        return
    _atomic_text(path, _processing_log_text(state, message, details))

def _issue_lines(issues: list[InputIssue], limit: int = 4) -> list[str]:
    lines = []
    for issue in issues[:limit]:
        lines.append(f"• [{issue.code}] {issue.message}")
    if len(issues) > limit:
        lines.append(f"• 另有 {len(issues) - limit} 项，详见运行报告。")
    return lines

def _compile_requested(args: argparse.Namespace, components: Path) -> tuple[str, str, dict[str, Any]]:
    try:
        report=_qpc_read_input(args.inline_file)
    except Exception as exc:
        return "FAILED", "❌ 统一输入接力失败\n"+str(exc), {
            "status_code":"QPC_HANDOFF_REQUIRED",
            "input":{"valid_count":0,"source_kind":"qpc_handoff","issues":[{"code":"QPC_HANDOFF_REQUIRED","message":str(exc),"severity":"error"}]},
            "targets":[],
        }

    meta=report.meta
    batch_mode = args.all or args.endpoints
    targets=list(OUTPUT_TARGETS) if args.all else (list(ENDPOINT_TARGETS) if args.endpoints else [str(args.target)])
    if batch_mode:
        if args.relay_publish:
            output_dir=args.output_dir or args.latest_output_dir or DEFAULT_OUTPUT_DIR
        else:
            output_dir=args.output_dir
        if output_dir is None:
            return "CANCELLED","已取消 Mihomo 多版本配置导出。",{"status_code":"CANCELLED","input":report.as_dict(),"targets":[]}
        output_dir.mkdir(parents=True,exist_ok=True)
    else:
        if args.output is None:
            raise ConfigError("单目标生成必须指定 --output。")
        output_dir=None

    latest_output_dir=args.latest_output_dir
    if latest_output_dir is not None:
        latest_output_dir.mkdir(parents=True,exist_ok=True)

    version_contract,capabilities=load_mihomo_contract(components)
    rule_audit=audit_rule_system(components)
    target_reports=[]
    all_target_issues=[]
    outputs=[]
    latest_outputs=[]

    for target in targets:
        supported,target_issues=target_capability_gate(report.valid,target,capabilities,version_contract)
        all_target_issues.extend(target_issues)
        target_detail={
            "target":target,
            "input_valid":len(report.valid),
            "supported":len(supported),
            "filtered":max(0,len(report.valid)-len(supported)),
            "issues":[issue.as_dict() for issue in target_issues],
        }
        if not supported:
            target_detail["status_code"]="TARGET_UNSUPPORTED"
            target_reports.append(target_detail)
            continue
        try:
            normalized=normalize_nodes({"proxies":supported})
            text,summary=compile_target(target,normalized,components,meta)
            if args.relay_publish:
                if target == "openclash_router":
                    topo = summary.get("dashboard_topology") or {}
                    if topo.get("error") or not topo.get("path") or not Path(topo["path"]).is_file():
                        raise ConfigError("Dashboard 拓扑未成功生成，禁止发布。")
                    target_detail["topology_sha256"] = hashlib.sha256(Path(topo["path"]).read_bytes()).hexdigest()
            output=(output_dir/OUTPUT_NAMES[target]) if output_dir else args.output
            assert output is not None
            _atomic_text(output,text)
            target_detail.update(summary)
            target_detail["output"]=str(output)
            outputs.append(str(output))

            if latest_output_dir is not None:
                latest_output=latest_output_dir/LATEST_OUTPUT_NAMES[target]
                if latest_output.resolve()!=output.resolve():
                    _atomic_text(latest_output,text)
                target_detail["latest_output"]=str(latest_output)
                target_detail["latest_sha256"]=hashlib.sha256(latest_output.read_bytes()).hexdigest()
                if str(latest_output) not in latest_outputs:
                    latest_outputs.append(str(latest_output))
            target_detail["status_code"]=input_status(report,target_issues,len(supported))
        except Exception as exc:
            issue=InputIssue("TARGET_COMPILE_ERROR",f"{target}：{exc}")
            all_target_issues.append(issue)
            target_detail["issues"].append(issue.as_dict())
            target_detail["status_code"]="TARGET_COMPILE_ERROR"
        target_reports.append(target_detail)

    details={
        "version_contract":copy.deepcopy(version_contract),
        "rule_audit":copy.deepcopy(rule_audit),
        "input":report.as_dict(),
        "targets":target_reports,
        "outputs":outputs,
        "latest_outputs":latest_outputs,
        "relay_publish":bool(args.relay_publish),
        "qpc_handoff":{
            "schema":meta.get("schema"),
            "source_count":int(meta.get("source_count") or 0),
            "special_source_count":int(meta.get("special_source_count") or 0),
            "resolver_policy_count":len(meta.get("compiled_proxy_server_nameserver_policy") or {}),
            "resolver_conflict_count":len(meta.get("resolver_conflicts") or []),
        },
    }

    if not outputs:
        message=[
            "❌ 没有任何目标成功生成。",
            f"📥 节点整理有效节点：{len(report.valid)}",
            f"🧩 特殊来源：{int(meta.get('special_source_count') or 0)} ｜ 节点专用 DNS Policy：{len(meta.get('compiled_proxy_server_nameserver_policy') or {})}",
        ]
        message.extend(_issue_lines(report.issues+all_target_issues))
        details["status_code"]="TARGET_UNSUPPORTED"
        return "FAILED","\n".join(message),details

    partial=bool(report.issues or all_target_issues or len(outputs)!=len(targets))
    state="PARTIAL" if partial else "SUCCESS"
    icon="⚠️" if partial else "✅"
    handoff_count=int(meta.get("handoff_count") or 1)
    handoff_prefix=f"🧩 Handoff：{handoff_count} 段 ｜ " if handoff_count > 1 else "🧩 Handoff："
    handoff_line=(
        handoff_prefix
        +f"来源 {int(meta.get('source_count') or 0)}"
        f" ｜ 特殊来源 {int(meta.get('special_source_count') or 0)}"
        f" ｜ 节点专用 DNS Policy {len(meta.get('compiled_proxy_server_nameserver_policy') or {})}"
    )

    if not batch_mode and target_reports:
        td=target_reports[0]
        target_key=str(td.get("target") or args.target or "")
        target_name=TARGET_DISPLAY_NAMES.get(target_key,target_key)
        message=[
            f"{icon} {target_name} 配置{'部分完成' if partial else '生成完成'}",
            f"📥 节点整理输入：{int(td.get('input_valid') or len(report.valid))} ｜ 🎯 目标可用：{int(td.get('supported') or 0)}",
            handoff_line,
            f"🔧 内核要求：Mihomo ≥ v{version_contract.get('minimum_required_version',version_contract.get('mihomo_baseline_version','1.19.28'))}",
            f"🧭 规则审计：Overlay {rule_audit.get('local_overlay_rules',0)}｜MRS {rule_audit.get('mrs_provider_count',0)}/{rule_audit.get('provider_count',0)}｜建议 {len(rule_audit.get('warnings') or [])+len(rule_audit.get('suggestions') or [])}",
        ]
        qpc_info=td.get("qpc_source_context") or {}
        if qpc_info.get("resolver_policy_count"):
            message.append(f"🧠 来源 DNS：已按节点域名写入 {qpc_info.get('resolver_policy_count')} 条 proxy-server-nameserver-policy")
        if qpc_info.get("hosts_count"):
            message.append(f"🧷 来源 hosts：已安全合并 {qpc_info.get('hosts_count')} 条")
        tailscale_info=td.get("tailscale") or {}
        if tailscale_info.get("enabled"):
            remote_text=" / ".join(tailscale_info.get("remote_subnets") or [])
            auth_text="Auth Key 自动加入" if tailscale_info.get("auth_mode") == "auth-key" else "网页登录授权"
            message.append("🔗 Tailscale：已注入 ｜ "+auth_text+(f" ｜ 远端私网 {remote_text}" if remote_text else ""))
    else:
        message=[
            f"{icon} {'Mihomo 多版本配置部分完成' if partial else 'Mihomo 多版本配置生成完成'}",
            f"📥 节点整理输入：{len(report.valid)}",
            handoff_line,
            f"🎯 成功目标：{len(outputs)}/{len(targets)}",
            f"🔧 内核要求：Mihomo ≥ v{version_contract.get('minimum_required_version',version_contract.get('mihomo_baseline_version','1.19.28'))}",
        ]
        for td in target_reports:
            target_key=str(td.get("target") or "")
            target_name=TARGET_DISPLAY_NAMES.get(target_key,target_key)
            qpc_info=td.get("qpc_source_context") or {}
            message.append(
                f"• {target_name}：{int(td.get('supported') or 0)}/{int(td.get('input_valid') or 0)}"
                f" ｜ 来源DNS Policy {int(qpc_info.get('resolver_policy_count') or 0)}"
            )
        if output_dir is not None and not args.relay_publish:
            message.append(f"📁 输出目录：{output_dir}")
            try:
                os.startfile(str(output_dir))
            except Exception:
                pass

    diagnosis_count=len(report.issues)+sum(len(item.get("issues") or []) for item in target_reports)
    if diagnosis_count:
        message.append(f"📝 处理明细：右键“查看最近处理日志”（{diagnosis_count} 项）")
    details["status_code"]="PARTIAL_SUCCESS" if partial else "SUCCESS"
    return state,"\n".join(message),details


def parse_quicker_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Quicker Mihomo OpenClash + CMFA 配置生成器")
    parser.add_argument("--components-dir", type=Path, required=True)
    parser.add_argument("--target", choices=OUTPUT_TARGETS)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--endpoints", action="store_true")
    parser.add_argument("--inline-file", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--latest-output-dir", type=Path)
    parser.add_argument("--status-file", type=Path)
    parser.add_argument("--message-file", type=Path)
    parser.add_argument("--report-file", type=Path)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--show-log", action="store_true")
    parser.add_argument("--url-timeout", type=float)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--no-prompt", action="store_true")
    parser.add_argument("--rule-audit", action="store_true")
    parser.add_argument("--rule-audit-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--rule-audit-file", type=Path)
    parser.add_argument("--relay-publish", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--self-check", action="store_true")
    return parser.parse_args()

def quicker_main() -> int:
    args = parse_quicker_args()
    try:
        components = args.components_dir.resolve()
        if not components.is_dir():
            raise ConfigError(f"组件目录不存在：{components}")
        if args.show_log:
            if args.log_file and args.log_file.is_file():
                try:
                    os.startfile(str(args.log_file))
                except AttributeError:
                    pass
                state, message, details = "SUCCESS", "📋 已打开最近一次节点处理日志。", {"command": "show_log", "log_file": str(args.log_file)}
            else:
                state, message, details = "CANCELLED", "ℹ️ 暂无处理日志，请先生成一次配置。", {"command": "show_log"}
        elif args.rule_audit_worker:
            print(json.dumps(audit_rule_system(components, online=True), ensure_ascii=True))
            return 0
        elif args.rule_audit:
            import subprocess
            audit = audit_rule_system(components, online=False)
            online_note = ""
            try:
                result = subprocess.run(
                    [sys.executable, "-X", "utf8", str(Path(__file__).resolve()),
                     "--components-dir", str(components), "--rule-audit-worker"],
                    capture_output=True, encoding="utf-8", timeout=25,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    check=True,
                )
                audit = json.loads(result.stdout)
                unavailable = [name for name, status in (audit.get("online_coverage", {}).get("source_status", {}) or {}).items()
                               if str(status).startswith("不可用")]
                online_note = (f"在线审计部分完成：{len(unavailable)} 个规则源不可用。" if unavailable else "在线审计完成。")
            except subprocess.TimeoutExpired:
                online_note = "在线规则源检查超过 25 秒，已停止联网检查；以下为本地结构审计结果。"
            except (OSError, subprocess.SubprocessError, ValueError):
                online_note = "在线规则源检查失败；以下为本地结构审计结果。"
            audit["online_audit_status"] = online_note
            audit_text = _rule_audit_text(audit)
            audit_path = args.rule_audit_file or (Path(os.environ.get("TEMP") or str(Path.home())) / "proxy_config_builder_mihomo_rule_audit.txt")
            _atomic_text(audit_path, audit_text)
            try:
                os.startfile(str(audit_path))
            except (AttributeError, OSError):
                pass
            state, message, details = (
                "SUCCESS",
                f"✅ 规则审计完成\n📋 Local Overlay：{audit.get('local_overlay_rules', 0)} 条 ｜ MRS：{audit.get('mrs_provider_count', 0)}/{audit.get('provider_count', 0)}\n🧭 结构问题：{len(audit.get('warnings') or [])} ｜ 维护建议：{len(audit.get('suggestions') or [])}" + "\n" + online_note,
                {"command": "rule_audit", "rule_audit": audit, "output": str(audit_path)},
            )
        elif args.self_check:
            common_dir = components / "common"
            base_blocks = load_rule_blocks(common_dir)
            version_contract, capabilities = load_mihomo_contract(components)
            fake_ip_exceptions = load_line_list(common_dir / "fake_ip_exceptions.list", "fake_ip_exceptions.list")
            rule_sources = require_schema(
                require_mapping(load_yaml(common_dir / "rule_sources.yaml"), "rule_sources.yaml"),
                "rule_sources.yaml",
                (1, 2, 3),
            )
            dns_component = require_schema(
                require_mapping(load_yaml(common_dir / "dns_policy.yaml"), "dns_policy.yaml"),
                "dns_policy.yaml",
                (1, 2, 3),
            )
            semantic_registry = load_semantic_registry(common_dir)
            base_parameters = require_mapping(
                load_yaml(common_dir / "common_parameters.yaml") or {},
                "common_parameters.yaml",
            )
            validate_semantic_registry_ownership(
                semantic_registry,
                base_blocks,
                dns_component,
                base_parameters,
                fake_ip_exceptions,
            )
            blocks = apply_semantic_routing(base_blocks, semantic_registry)
            semantic_fake = apply_semantic_fake_exceptions(fake_ip_exceptions, semantic_registry)
            semantic_parameters = apply_semantic_parameters(base_parameters, semantic_registry)

            personal_contract = load_personal_provider_contract(common_dir)
            rule_sources, dns_component = apply_personal_provider_contract(
                rule_sources, dns_component, personal_contract
            )
            self_check_rules = flatten_clash_rules(blocks, rule_sources)
            rule_sources, self_check_rules, rule_profile = apply_optional_rule_profile(
                components, rule_sources, self_check_rules
            )
            validate_rule_provider_contract(rule_sources, capabilities, version_contract)
            group_component = require_schema(
                require_mapping(load_yaml(common_dir / "proxy_groups.yaml"), "proxy_groups.yaml"),
                "proxy_groups.yaml",
            )
            validate_rule_provider_proxy_targets(rule_sources, group_component)
            for _target_name in TARGETS:
                _target_component = require_mapping(
                    load_yaml(components / "targets" / _target_name / "target.yaml"),
                    f"{_target_name}/target.yaml",
                )
                build_clash_dns_policy(
                    dns_component,
                    _target_component,
                    rule_sources,
                    semantic_registry,
                )

            provider_count = len(rule_sources.get("clash_providers", {}))
            semantic_count = len(_semantic_groups(semantic_registry))
            semantic_domain_count = sum(
                len(group.get("domains", []))
                for group in _semantic_groups(semantic_registry)
            )
            rule_audit = audit_rule_system(components)
            bundle_count = sum(
                1
                for item in rule_sources.get("clash_providers", {}).values()
                if isinstance(item, dict) and item.get("path-in-bundle")
            )
            state, message, details = (
                "SUCCESS",
                f"组件自检通过：最低 Mihomo {version_contract.get('minimum_required_version') or version_contract.get('mihomo_baseline_version')}｜"
                f"Local Overlay {block_atomic_count(base_blocks)} 条｜Semantic {semantic_count} 组/{semantic_domain_count} 域｜"
                f"Rule Provider {provider_count} 个（MRS {rule_audit.get('mrs_provider_count')}）｜Bundle {bundle_count} 个｜"
                f"Fake-IP 基础例外 {len(fake_ip_exceptions)} 条 / 派生后 {len(semantic_fake)} 条｜"
                f"Sniffer Skip 派生后 {len((semantic_parameters.get('sniffer') or {}).get('skip-domain') or [])} 条。",
                {
                    "command": "self_check",
                    "rules": block_atomic_count(base_blocks),
                    "semantic_groups": semantic_count,
                    "semantic_domains": semantic_domain_count,
                    "rule_providers": provider_count,
                    "bundle_providers": bundle_count,
                    "fake_ip_exceptions": len(fake_ip_exceptions),
                    "fake_ip_after_semantic": len(semantic_fake),
                    "sniffer_skip_after_semantic": len((semantic_parameters.get("sniffer") or {}).get("skip-domain") or []),
                    "version_contract": version_contract,
                    "capabilities": capabilities,
                    "rule_audit": rule_audit,
                    "rule_profile": copy.deepcopy(rule_profile),
                },
            )
        elif args.target or args.all or args.endpoints:
            state, message, details = _compile_requested(args, components)
            _write_processing_log(args.log_file, state, message, details)
        else:
            raise ConfigError("必须指定目标或管理命令。")
        _write_status(args, state, message, details)
        return 0
    except Exception as exc:
        details = {"status_code": "RUNTIME_ERROR", "error": str(exc)}
        message = f"❌ 动作运行失败\n{exc}"
        if args.rule_audit_worker:
            print(message, file=sys.stderr)
            return 2
        if not args.rule_audit and not args.show_log:
            _write_processing_log(args.log_file, "FAILED", message, details)
        else:
            print(message, file=sys.stderr)
        _write_status(args, "FAILED", message, details)
        return 0 if args.status_file else 2

if __name__ == "__main__":
    raise SystemExit(quicker_main())
