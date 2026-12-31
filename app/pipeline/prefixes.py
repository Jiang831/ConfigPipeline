"""Airport prefix registry loader (reads private overrides at runtime if mounted)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_OPTIONS = ["自动识别"]


def load_prefix_config(private_dir: Path | None) -> dict[str, Any]:
    if private_dir:
        cand = Path(private_dir) / "prefixes.json"
        if cand.is_file():
            try:
                obj = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("options"), list):
                    opts = [str(x).strip() for x in obj["options"] if str(x).strip()]
                    if "自动识别" not in opts:
                        opts.insert(0, "自动识别")
                    rules = obj.get("rules") if isinstance(obj.get("rules"), list) else []
                    return {"options": opts, "rules": rules}
            except Exception:
                pass
    return {"options": list(DEFAULT_OPTIONS), "rules": []}


def detect_prefix(filename: str, raw_text: str, prefix_cfg: dict[str, Any]) -> str:
    haystack = f"{filename}\n{raw_text[:2000]}".lower()
    for rule in prefix_cfg.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        pref = str(rule.get("prefix") or "").strip()
        kws = rule.get("keywords") or []
        if pref and any(str(k).lower() in haystack for k in kws if str(k).strip()):
            return pref
    return "自动识别"
