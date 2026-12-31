"""Mihomo configuration compiler wrapping Quicker 0o0m logic + personal rules contract."""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

import yaml

from app.pipeline import compiler_impl

PERSONAL_PROVIDERS = (
    ("personal-proxy", "私人代理规则", "personal-proxy.yaml", "🧩 私人规则"),
    ("personal-direct", "私人直连规则", "personal-direct.yaml", "DIRECT"),
    ("personal-reject", "私人拦截规则", "personal-reject.yaml", "REJECT"),
)

ALL_TARGETS = (
    "openclash_router",
    "clash_meta_mobile",
    "clash_meta_mobile_tailscale",
    "clash_meta_mobile_tailscale_plus",
)

TARGET_TO_FILENAME = dict(compiler_impl.OUTPUT_NAMES)


def inspect_personal_rules(publish_dir: Path, public_base_url: str, *, init_missing: bool = False) -> dict[str, Any]:
    rules_dir = Path(publish_dir) / "rules"
    base = (public_base_url or "http://127.0.0.1/").rstrip("/") + "/"
    providers: dict[str, Any] = {}
    all_ready = True
    details: list[str] = []

    if init_missing:
        rules_dir.mkdir(parents=True, exist_ok=True)

    for pid, disp, fname, policy in PERSONAL_PROVIDERS:
        fpath = rules_dir / fname
        if init_missing and not fpath.exists():
            fpath.write_text(
                f"# 私人 Rule Provider｜{disp}\n# 这里只保存匹配条件，实际策略：{policy}\npayload: []\n",
                encoding="utf-8",
            )
        rule_count = 0
        exists = fpath.is_file()
        if exists:
            try:
                obj = yaml.safe_load(fpath.read_text(encoding="utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("payload"), list):
                    rule_count = len(obj["payload"])
            except Exception as exc:
                all_ready = False
                details.append(f"{fname}: {exc}")
        providers[pid] = {
            "id": pid,
            "display_name": disp,
            "file_name": fname,
            "file_path": str(fpath),
            "url": f"{base}rules/{fname}",
            "policy": policy,
            "rule_count": rule_count,
            "exists": exists,
        }

    return {
        "schema_version": 1,
        "configured": True,
        "ready": all_ready,
        "address_changed": False,
        "rules_directory": str(rules_dir),
        "public_base_url": base,
        "download_proxy_mode": "auto",
        "download_proxy": "DIRECT",
        "download_proxy_reason": "ConfigPipeline 本地/局域网模式默认使用 DIRECT",
        "fingerprint": hashlib.sha256(f"{base}|{rules_dir}".encode("utf-8")).hexdigest(),
        "message": "私人规则已就绪 (3/3)" if all_ready else "; ".join(details),
        "providers": providers,
    }


def _verify_dual_layer_pillars(outputs: dict[str, str]) -> None:
    if "gateway.yaml" in outputs:
        gw = yaml.safe_load(outputs["gateway.yaml"])
        if not isinstance(gw, dict):
            raise ValueError("gateway.yaml 解析失败")
        sniffer = gw.get("sniffer") or {}
        if sniffer.get("override-destination") is not False:
            raise ValueError("双端并开支柱违规: gateway.yaml sniffer.override-destination 必须为 false")
        dns = gw.get("dns") or {}
        if str(dns.get("fake-ip-range") or "198.18.0.1/16") != "198.18.0.1/16":
            raise ValueError("双端并开支柱违规: gateway.yaml fake-ip-range 必须保持 198.18.0.1/16")

    for ep_name in ("endpoint.yaml", "endpoint-tailscale.yaml", "endpoint-tailscale-plus.yaml"):
        if ep_name not in outputs:
            continue
        ep = yaml.safe_load(outputs[ep_name])
        if not isinstance(ep, dict):
            raise ValueError(f"{ep_name} 解析失败")
        dns = ep.get("dns") or {}
        if str(dns.get("fake-ip-range") or "") != "198.19.0.1/16":
            raise ValueError(f"双端并开支柱违规: {ep_name} fake-ip-range 必须为 198.19.0.1/16")
        for key in ("default-nameserver", "nameserver", "direct-nameserver"):
            vals = [str(x) for x in (dns.get(key) or [])]
            if not any("223.5.5.5" in v or "1.12.12.12" in v for v in vals):
                raise ValueError(f"双端并开支柱违规: {ep_name} dns.{key} 必须包含 IP-DoH")


def compile_configs(
    handoff_text: str,
    *,
    templates_dir: Path,
    publish_dir: Path,
    public_base_url: str,
    api_secret: str = "",
    private_dir: Path | None = None,
    selected_targets: list[str] | None = None,
    rule_set_profile: str = "none",
    tailscale_hostname: str = "",
    tailscale_remote_subnets: list[str] | None = None,
    tailscale_auth_key: str = "",
) -> dict[str, Any]:
    targets = [t for t in (selected_targets or list(ALL_TARGETS)) if t in TARGET_TO_FILENAME]
    if not targets:
        raise ValueError("请至少选择一个发布目标")

    with tempfile.TemporaryDirectory(prefix="cp-compile-") as tmp:
        tmp_dir = Path(tmp)
        comp_dir = tmp_dir / "components"
        shutil.copytree(Path(templates_dir) / "components", comp_dir)

        secret_val = (api_secret or "").strip() or "cp-local-secret"
        (comp_dir / "common" / "api_secret.txt").write_text(secret_val + "\n", encoding="utf-8")

        if private_dir:
            ts_cfg_path = Path(private_dir) / "tailscale.json"
            if ts_cfg_path.is_file():
                import json as _json
                ts_cfg = _json.loads(ts_cfg_path.read_text(encoding="utf-8"))
                tgt_file = comp_dir / "targets" / "clash_meta_mobile" / "target.yaml"
                tgt_obj = yaml.safe_load(tgt_file.read_text(encoding="utf-8")) or {}
                ti = tgt_obj.setdefault("tailscale_integration", {})
                if ts_cfg.get("hostname"):
                    ti["hostname"] = str(ts_cfg["hostname"])
                if isinstance(ts_cfg.get("remote_subnets"), list):
                    ti["remote_subnets"] = list(ts_cfg["remote_subnets"])
                if ts_cfg.get("auth_key"):
                    ti["auth_key"] = str(ts_cfg["auth_key"])
                tgt_file.write_text(yaml.safe_dump(tgt_obj, allow_unicode=True, sort_keys=False), encoding="utf-8")

        # Apply UI / persisted Tailscale overrides if provided
        if tailscale_hostname or tailscale_remote_subnets is not None or tailscale_auth_key:
            tgt_file = comp_dir / "targets" / "clash_meta_mobile" / "target.yaml"
            tgt_obj = yaml.safe_load(tgt_file.read_text(encoding="utf-8")) or {}
            ti = tgt_obj.setdefault("tailscale_integration", {})
            if tailscale_hostname.strip():
                ti["hostname"] = tailscale_hostname.strip()
            if tailscale_remote_subnets is not None:
                ti["remote_subnets"] = [str(x).strip() for x in tailscale_remote_subnets if str(x).strip()]
            if tailscale_auth_key.strip():
                ti["auth_key"] = tailscale_auth_key.strip()
            tgt_file.write_text(yaml.safe_dump(tgt_obj, allow_unicode=True, sort_keys=False), encoding="utf-8")

        # Apply rule_set_profile override
        rp_file = comp_dir / "common" / "rule_profiles.yaml"
        if rp_file.is_file() and rule_set_profile:
            rp_obj = yaml.safe_load(rp_file.read_text(encoding="utf-8")) or {}
            profiles = rp_obj.get("profiles") or {}
            if rule_set_profile in profiles:
                rp_obj["active_profile"] = rule_set_profile
                rp_file.write_text(yaml.safe_dump(rp_obj, allow_unicode=True, sort_keys=False), encoding="utf-8")

        contract = inspect_personal_rules(publish_dir, public_base_url, init_missing=False)
        import json
        (comp_dir / "common" / "personal_provider_contract.json").write_text(
            json.dumps(contract, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        handoff_file = tmp_dir / "handoff.yaml"
        handoff_file.write_text(handoff_text, encoding="utf-8")
        topo_file = tmp_dir / "dashboard-topology.json"

        old_env = os.environ.get("CP_DASHBOARD_TOPOLOGY_FILE")
        old_topo = compiler_impl.DASHBOARD_TOPOLOGY_FILE
        os.environ["CP_DASHBOARD_TOPOLOGY_FILE"] = str(topo_file)
        compiler_impl.DASHBOARD_TOPOLOGY_FILE = topo_file
        try:
            report = compiler_impl._qpc_read_input(handoff_file)
            meta = report.meta
            version_contract, capabilities = compiler_impl.load_mihomo_contract(comp_dir)

            outputs: dict[str, str] = {}
            target_summaries: list[dict[str, Any]] = []

            for target in targets:
                supported, target_issues = compiler_impl.target_capability_gate(
                    report.valid, target, capabilities, version_contract
                )
                if not supported:
                    raise ValueError(f"目标 {target} 没有可用节点")
                normalized = compiler_impl.normalize_nodes({"proxies": supported})
                text, summary = compiler_impl.compile_target(target, normalized, comp_dir, meta)
                fname = TARGET_TO_FILENAME[target]
                outputs[fname] = text
                target_summaries.append({
                    "target": target,
                    "filename": fname,
                    "node_count": len(supported),
                    "filtered": max(0, len(report.valid) - len(supported)),
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    "issues": [i.as_dict() for i in target_issues],
                    "summary": summary,
                })

            topology_text = ""
            if "gateway.yaml" in outputs:
                if not topo_file.is_file():
                    raise ValueError("编译器未生成 dashboard-topology.json")
                topology_text = topo_file.read_text(encoding="utf-8")
        finally:
            compiler_impl.DASHBOARD_TOPOLOGY_FILE = old_topo
            if old_env is None:
                os.environ.pop("CP_DASHBOARD_TOPOLOGY_FILE", None)
            else:
                os.environ["CP_DASHBOARD_TOPOLOGY_FILE"] = old_env

    _verify_dual_layer_pillars(outputs)

    return {
        "outputs": outputs,
        "topology_text": topology_text,
        "targets": target_summaries,
        "personal_rules": contract,
    }
