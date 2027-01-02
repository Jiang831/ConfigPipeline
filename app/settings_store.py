"""Persistent pipeline and UI settings store with secret masking."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from app.config import Settings

DEFAULT_PIPELINE_SETTINGS: dict[str, Any] = {
    "add_prefix": True,
    "filter_info_nodes": True,
    "emoji_replace": True,
    "extra_filter_keywords": [],
    "custom_prefix_rules": [],
    "deep_rename": True,
    "enable_region_recognition": True,
    "enable_server_assist": True,
    "name_template": "地区优先",
    "keep_protocol_tag": True,
    "dedup_mode": "自动追加序号",
    "targets": [
        "openclash_router",
        "clash_meta_mobile",
        "clash_meta_mobile_tailscale",
        "clash_meta_mobile_tailscale_plus",
    ],
    "rule_set_profile": "none",
    "tailscale_hostname": "cmfa-mihomo",
    "tailscale_remote_subnets": [],
    "tailscale_auth_key": "",
    "api_secret": "",
    "nodequality_url": "",
    "router_url": "",
    "extra_routers": "",
}

DEFAULT_UI_SETTINGS: dict[str, Any] = {
    "style": "antigravity",
    "skin": "ag-nebula",
}


class PipelineSettingsStore:
    """Stores pipeline & UI settings in /data/pipeline_settings.json."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.path = Path(settings.data_dir) / "pipeline_settings.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _private_tailscale_defaults(self) -> dict[str, Any]:
        ts_file = Path(self.settings.private_dir) / "tailscale.json"
        if ts_file.is_file():
            try:
                obj = json.loads(ts_file.read_text(encoding="utf-8"))
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
        return {}

    def _raw_load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {}
        try:
            obj = json.loads(self.path.read_text(encoding="utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _save_raw(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def get_pipeline_effective(self) -> dict[str, Any]:
        """Full settings including secrets for internal pipeline execution only."""
        raw = self._raw_load().get("pipeline") or {}
        ts_def = self._private_tailscale_defaults()
        out = dict(DEFAULT_PIPELINE_SETTINGS)
        out["add_prefix"] = self.settings.default_add_prefix
        out["deep_rename"] = self.settings.default_deep_rename
        out["tailscale_hostname"] = str(ts_def.get("hostname") or "cmfa-mihomo")
        out["tailscale_remote_subnets"] = list(ts_def.get("remote_subnets") or [])
        out["tailscale_auth_key"] = str(ts_def.get("auth_key") or "")
        out["api_secret"] = self.settings.api_secret
        out["nodequality_url"] = self.settings.nodequality_url
        out["router_url"] = self.settings.router_url
        out["extra_routers"] = self.settings.extra_routers

        for key in DEFAULT_PIPELINE_SETTINGS:
            if key in raw and raw[key] is not None:
                if key in ("tailscale_auth_key", "api_secret") and not str(raw[key]).strip():
                    continue
                out[key] = raw[key]
        return out

    def get_pipeline_public(self) -> dict[str, Any]:
        """Masked settings safe to return to the Web UI."""
        eff = self.get_pipeline_effective()
        has_ts_key = bool(str(eff.get("tailscale_auth_key") or "").strip())
        has_api_secret = bool(str(eff.get("api_secret") or "").strip())
        eff["tailscale_auth_key"] = ""
        eff["api_secret"] = ""
        eff["has_tailscale_auth_key"] = has_ts_key
        eff["has_api_secret"] = has_api_secret
        return eff

    def update_pipeline(self, patch: dict[str, Any]) -> dict[str, Any]:
        data = self._raw_load()
        cur = dict(data.get("pipeline") or {})
        for key in DEFAULT_PIPELINE_SETTINGS:
            if key not in patch or patch[key] is None:
                continue
            val = patch[key]
            if key in ("tailscale_auth_key", "api_secret"):
                s = str(val).strip()
                if s:
                    cur[key] = s
                continue
            if key in ("extra_filter_keywords", "tailscale_remote_subnets", "targets"):
                if isinstance(val, str):
                    val = [x.strip() for x in val.replace(",", "\n").splitlines() if x.strip()]
                elif isinstance(val, list):
                    val = [str(x).strip() for x in val if str(x).strip()]
            cur[key] = val
        if patch.get("clear_tailscale_auth_key"):
            cur.pop("tailscale_auth_key", None)
        if patch.get("clear_api_secret"):
            cur.pop("api_secret", None)
        data["pipeline"] = cur
        self._save_raw(data)
        return self.get_pipeline_public()

    def get_ui(self) -> dict[str, Any]:
        raw = self._raw_load().get("ui") or {}
        return {
            "style": str(raw.get("style") or DEFAULT_UI_SETTINGS["style"]),
            "skin": str(raw.get("skin") or DEFAULT_UI_SETTINGS["skin"]),
        }

    def update_ui(self, style: str, skin: str) -> dict[str, Any]:
        data = self._raw_load()
        data["ui"] = {"style": str(style or DEFAULT_UI_SETTINGS["style"]), "skin": str(skin or DEFAULT_UI_SETTINGS["skin"])}
        self._save_raw(data)
        return data["ui"]
