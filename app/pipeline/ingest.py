"""Safe ingestion of .zip / .yaml / .yml / .txt airport subscriptions and inbox scan."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import time
import zipfile
from pathlib import Path
from typing import Any

import yaml

from app.pipeline.prefixes import detect_prefix, load_prefix_config

MAX_UPLOAD_BYTES = 20_000_000
MAX_ZIP_FILES = 50
MAX_ZIP_UNCOMPRESSED = 50_000_000
ALLOWED_EXTS = {".yaml", ".yml", ".txt"}

EXCLUDED_BASENAMES = {
    "gateway.yaml",
    "endpoint.yaml",
    "endpoint-tailscale.yaml",
    "endpoint-tailscale-plus.yaml",
    "dashboard-topology.json",
    "dashboard-quality.json",
    "dashboard-quality-docker.json",
    "latest_openclash_router.yaml",
    "latest_clash_meta_mobile.yaml",
    "latest_clash_meta_mobile_tailscale.yaml",
    "latest_clash_meta_mobile_tailscale_plus.yaml",
}


def _safe_filename(name: str) -> str:
    base = Path(name.replace("\\", "/")).name
    base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" .")
    return base or "subscription.yaml"


def _is_excluded(name: str) -> bool:
    low = name.lower()
    if low in EXCLUDED_BASENAMES:
        return True
    if low.startswith("endpoint-") and low.endswith(".yaml"):
        return True
    if low.startswith("personal-") and low.endswith(".yaml"):
        return True
    return False


def _quick_preview(raw_text: str) -> dict[str, Any]:
    node_count = 0
    has_private_dns = False
    try:
        obj = yaml.safe_load(raw_text)
        if isinstance(obj, dict):
            proxies = obj.get("proxies")
            if isinstance(proxies, list):
                node_count = sum(1 for x in proxies if isinstance(x, dict))
            dns = obj.get("dns")
            if isinstance(dns, dict) and (dns.get("proxy-server-nameserver-policy") or dns.get("proxy-server-nameserver")):
                has_private_dns = True
    except Exception:
        pass
    if node_count == 0:
        for line in raw_text.splitlines():
            if re.match(r"^(?:ss|vmess|trojan|vless|hysteria2|hy2|tuic)://", line.strip(), re.I):
                node_count += 1
    return {"node_count": node_count, "has_private_dns": has_private_dns}


class IngestStore:
    def __init__(self, data_dir: Path, inbox_dir: Path, private_dir: Path | None = None):
        self.sources_dir = Path(data_dir) / "workspace" / "sources"
        self.meta_file = Path(data_dir) / "workspace" / "sources.json"
        self.inbox_dir = Path(inbox_dir)
        self.private_dir = private_dir
        self.sources_dir.mkdir(parents=True, exist_ok=True)

    def _load_meta(self) -> list[dict[str, Any]]:
        if not self.meta_file.is_file():
            return []
        try:
            obj = json.loads(self.meta_file.read_text(encoding="utf-8"))
            return obj if isinstance(obj, list) else []
        except Exception:
            return []

    def _save_meta(self, items: list[dict[str, Any]]) -> None:
        self.meta_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.meta_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.meta_file)

    def list_sources(self) -> list[dict[str, Any]]:
        items = self._load_meta()
        valid = []
        for item in items:
            p = self.sources_dir / str(item.get("stored_name") or "")
            if p.is_file():
                valid.append(item)
        if len(valid) != len(items):
            self._save_meta(valid)
        return valid

    def add_bytes(self, filename: str, data: bytes, *, source_kind: str = "upload") -> dict[str, Any]:
        if len(data) > MAX_UPLOAD_BYTES:
            raise ValueError(f"文件 {filename} 超过 20MB 限制")
        prefix_cfg = load_prefix_config(self.private_dir)
        added: list[dict[str, Any]] = []
        skipped: list[str] = []

        if filename.lower().endswith(".zip"):
            try:
                zf = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile as exc:
                raise ValueError(f"ZIP 文件损坏: {filename}") from exc
            total_uncompressed = 0
            count = 0
            with zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    # Reject symlinks (unix external_attr mode 0o120000) and traversal
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        raise ValueError(f"ZIP 包含不安全的符号链接: {info.filename}")
                    parts = Path(info.filename.replace("\\", "/")).parts
                    if info.filename.startswith(("/", "\\")) or ".." in parts:
                        raise ValueError(f"ZIP 包含不安全路径: {info.filename}")
                    count += 1
                    if count > MAX_ZIP_FILES:
                        raise ValueError(f"ZIP 内文件数超过 {MAX_ZIP_FILES} 上限")
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_ZIP_UNCOMPRESSED:
                        raise ValueError("ZIP 解压总大小超过 50MB 限制")
                    ext = Path(info.filename).suffix.lower()
                    if ext not in ALLOWED_EXTS:
                        skipped.append(info.filename)
                        continue
                    base = _safe_filename(info.filename)
                    if _is_excluded(base):
                        skipped.append(f"{base} (成品配置已排除)")
                        continue
                    raw = zf.read(info)
                    added.append(self._store_one(base, raw, source_kind=f"{source_kind}:zip", prefix_cfg=prefix_cfg))
        else:
            ext = Path(filename).suffix.lower()
            if ext not in ALLOWED_EXTS:
                raise ValueError(f"不支持的文件类型: {filename}（仅支持 .zip / .yaml / .yml / .txt）")
            base = _safe_filename(filename)
            if _is_excluded(base):
                skipped.append(f"{base} (成品配置已排除)")
            else:
                added.append(self._store_one(base, data, source_kind=source_kind, prefix_cfg=prefix_cfg))
        return {"added": added, "skipped": skipped}

    def _store_one(self, filename: str, raw: bytes, *, source_kind: str, prefix_cfg: dict[str, Any]) -> dict[str, Any]:
        text = raw.decode("utf-8-sig", errors="replace")
        sha = hashlib.sha256(raw).hexdigest()
        source_id = sha[:12]
        stored_name = f"{source_id}_{filename}"
        dest = self.sources_dir / stored_name
        dest.write_text(text, encoding="utf-8")
        preview = _quick_preview(text)
        detected = detect_prefix(filename, text, prefix_cfg)

        items = self._load_meta()
        existing = next((x for x in items if x.get("id") == source_id), None)
        entry = {
            "id": source_id,
            "filename": filename,
            "stored_name": stored_name,
            "sha256": sha,
            "size": len(raw),
            "enabled": existing.get("enabled", True) if existing else True,
            "prefix": existing.get("prefix", detected) if existing else detected,
            "detected_prefix": detected,
            "node_count": preview["node_count"],
            "has_private_dns": preview["has_private_dns"],
            "source_kind": source_kind,
            "updated_at": int(time.time()),
        }
        items = [x for x in items if x.get("id") != source_id]
        items.append(entry)
        self._save_meta(items)
        return entry

    def scan_inbox(self) -> dict[str, Any]:
        if not self.inbox_dir.is_dir():
            return {"added": [], "skipped": [], "message": "收件箱目录不存在"}
        added: list[dict[str, Any]] = []
        skipped: list[str] = []
        for p in sorted(self.inbox_dir.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            ext = p.suffix.lower()
            if ext not in ALLOWED_EXTS and ext != ".zip":
                continue
            res = self.add_bytes(p.name, p.read_bytes(), source_kind="inbox")
            added.extend(res["added"])
            skipped.extend(res["skipped"])
        return {"added": added, "skipped": skipped}

    def update_source(self, source_id: str, *, enabled: bool | None = None, prefix: str | None = None) -> dict[str, Any]:
        items = self._load_meta()
        for item in items:
            if item.get("id") == source_id:
                if enabled is not None:
                    item["enabled"] = bool(enabled)
                if prefix is not None:
                    item["prefix"] = str(prefix).strip() or "自动识别"
                self._save_meta(items)
                return item
        raise KeyError(f"未找到订阅源: {source_id}")

    def remove_source(self, source_id: str) -> None:
        items = self._load_meta()
        kept = []
        for item in items:
            if item.get("id") == source_id:
                p = self.sources_dir / str(item.get("stored_name") or "")
                p.unlink(missing_ok=True)
            else:
                kept.append(item)
        self._save_meta(kept)

    def clear_sources(self) -> None:
        for item in self._load_meta():
            p = self.sources_dir / str(item.get("stored_name") or "")
            p.unlink(missing_ok=True)
        self._save_meta([])

    def read_source_text(self, source_id: str) -> str:
        for item in self.list_sources():
            if item.get("id") == source_id:
                return (self.sources_dir / item["stored_name"]).read_text(encoding="utf-8")
        raise KeyError(f"未找到订阅源: {source_id}")
