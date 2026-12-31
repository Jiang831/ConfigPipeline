"""Pre-publish verification gates: mihomo -t, NodeQuality topology parity, and Sniffer diff."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

TOPOLOGY_CONTRACT = "qpc-node-quality-v4"
TOPOLOGY_SCHEMA = 2


def _history_fingerprint(node: dict[str, Any]) -> str:
    """Bit-for-bit aligned with NodeQuality bridge.history_fingerprint()."""
    src = copy.deepcopy(node or {})
    sensitive = {
        "uuid", "password", "passwd", "psk", "private-key", "private_key",
        "token", "auth", "username", "user", "secret", "client-secret", "client_secret",
    }

    def clean(v: Any) -> Any:
        if isinstance(v, dict):
            out = {}
            for k, val in v.items():
                ks = str(k).lower()
                if ks.startswith("_qpc_") or ks == "name" or ks in sensitive:
                    continue
                if any(x in ks for x in ("password", "passwd", "private", "token", "secret", "uuid")):
                    continue
                out[str(k)] = clean(val)
            return out
        if isinstance(v, list):
            return [clean(x) for x in v]
        return v

    x = clean(src)
    keep = {}
    for k in (
        "type", "server", "port", "network", "tls", "sni", "servername", "flow",
        "udp", "alpn", "fingerprint", "client-fingerprint", "skip-cert-verify",
        "ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts",
        "obfs", "obfs-opts", "plugin", "plugin-opts",
    ):
        if k in x:
            keep[k] = x[k]
    if not keep:
        keep = x
    return hashlib.sha256(
        json.dumps(keep, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def verify_topology_parity(gateway_yaml: str, topology_json: str) -> dict[str, Any]:
    gw = yaml.safe_load(gateway_yaml)
    topo = json.loads(topology_json)
    if not isinstance(gw, dict) or not isinstance(topo, dict):
        raise ValueError("gateway.yaml 或 dashboard-topology.json 格式无效")
    c = topo.get("contract") or {}
    if topo.get("kind") != "qpc-dashboard-topology" or topo.get("schema") != TOPOLOGY_SCHEMA or c.get("id") != TOPOLOGY_CONTRACT:
        raise ValueError("topology Contract/Schema 不符合 qpc-node-quality-v4 / Schema 2")

    proxies = [p for p in (gw.get("proxies") or []) if isinstance(p, dict)]
    rows = []
    ids = []
    for p in proxies:
        name = str(p.get("name") or "").strip()
        fp = _history_fingerprint(p)
        rows.append((fp, name))
        ids.append(fp[:24])
    if len(set(ids)) != len(ids):
        raise ValueError("存在相同历史身份 node_id 的多个节点，禁止发布")
    sig = hashlib.sha256(json.dumps(sorted(rows), ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()[:20]

    if int(topo.get("node_count", -1)) != len(proxies):
        raise ValueError(f"拓扑节点数不一致: gateway={len(proxies)}, topology={topo.get('node_count')}")
    if str(topo.get("node_signature") or "").lower() != sig.lower():
        raise ValueError(f"拓扑签名不一致: gateway={sig}, topology={topo.get('node_signature')}")
    if isinstance(topo.get("node_ids"), list):
        topo_ids = sorted(str(x) for x in topo["node_ids"])
        if topo_ids != sorted(ids):
            raise ValueError("拓扑 node_ids 与 gateway.yaml 节点身份不一致")
    return {"node_count": len(proxies), "node_signature": sig}


def run_mihomo_test(mihomo_bin: Path, outputs: dict[str, str], *, work_dir: Path | None = None) -> list[dict[str, Any]]:
    if not mihomo_bin.is_file():
        raise RuntimeError(f"校验核心不存在: {mihomo_bin}")
    results: list[dict[str, Any]] = []
    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        for fname, text in outputs.items():
            cfg_path = work_dir / f".check_{fname}"
            cfg_path.write_text(text, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [str(mihomo_bin), "-d", str(work_dir), "-t", "-f", str(cfg_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            finally:
                cfg_path.unlink(missing_ok=True)
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if proc.returncode != 0:
                raise RuntimeError(f"mihomo -t 校验失败 [{fname}] (rc={proc.returncode}): {combined[-400:]}")
            results.append({"filename": fname, "ok": True, "detail": combined.splitlines()[-1] if combined else "ok"})
        return results

    with tempfile.TemporaryDirectory(prefix="cp-mihomo-t-") as tmp:
        tmp_dir = Path(tmp)
        for fname, text in outputs.items():
            cfg_path = tmp_dir / fname
            cfg_path.write_text(text, encoding="utf-8")
            proc = subprocess.run(
                [str(mihomo_bin), "-d", str(tmp_dir), "-t", "-f", str(cfg_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if proc.returncode != 0:
                raise RuntimeError(f"mihomo -t 校验失败 [{fname}] (rc={proc.returncode}): {combined[-400:]}")
            results.append({"filename": fname, "ok": True, "detail": combined.splitlines()[-1] if combined else "ok"})
    return results


def compute_sniffer_diff(new_gateway_yaml: str, existing_gateway_path: Path) -> dict[str, Any]:
    new_obj = yaml.safe_load(new_gateway_yaml) or {}
    new_list = [str(x).strip() for x in ((new_obj.get("sniffer") or {}).get("skip-domain") or []) if str(x).strip()]
    old_list: list[str] = []
    if existing_gateway_path.is_file():
        try:
            old_obj = yaml.safe_load(existing_gateway_path.read_text(encoding="utf-8")) or {}
            old_list = [str(x).strip() for x in ((old_obj.get("sniffer") or {}).get("skip-domain") or []) if str(x).strip()]
        except Exception:
            old_list = []

    old_set = set(old_list)
    new_set = set(new_list)
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    changed = bool(added or removed)
    sync_cmd = (
        "python3 -c \"import yaml, pathlib; g=yaml.safe_load(open('/etc/openclash/config/gateway.yaml')); "
        "s=g.get('sniffer',{}); s['override-destination']=False; "
        "pathlib.Path('/etc/openclash/custom/openclash_custom_sniffer.yaml').write_text("
        "yaml.safe_dump({'sniffer': s}, allow_unicode=True, sort_keys=False))\" "
        "&& /etc/init.d/openclash restart"
    )
    return {
        "changed": changed,
        "old_count": len(old_set),
        "new_count": len(new_set),
        "added": added[:50],
        "added_total": len(added),
        "removed": removed[:50],
        "removed_total": len(removed),
        "sync_command": sync_cmd if changed else "",
    }
