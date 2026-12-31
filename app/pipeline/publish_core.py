"""Atomic allowlisted publisher, 30-snapshot rollback, and optional HTTP readback."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ALLOWED_PUBLISH_RELPATHS = {
    "gateway.yaml",
    "endpoint.yaml",
    "endpoint-tailscale.yaml",
    "endpoint-tailscale-plus.yaml",
    "node-quality/dashboard-topology.json",
}


def _safe_target_path(publish_dir: Path, rel_path: str) -> Path:
    norm = rel_path.replace("\\", "/").lstrip("/")
    if norm not in ALLOWED_PUBLISH_RELPATHS:
        raise PermissionError(f"禁止写入未授权路径: {rel_path}")
    root = publish_dir.resolve()
    target = (publish_dir / norm)
    for parent in [target, *target.parents]:
        if parent == publish_dir:
            break
        if parent.is_symlink():
            raise PermissionError(f"禁止写入符号链接路径: {parent}")
    if not target.resolve().is_relative_to(root):
        raise PermissionError(f"路径逃逸被阻止: {rel_path}")
    return target


def _atomic_write_text(dest: Path, content: str) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(raw).hexdigest()


def _verify_http_readback(public_base_url: str, rel_path: str, expected_sha: str) -> dict[str, Any]:
    base = (public_base_url or "").strip().rstrip("/")
    if not base or not base.startswith(("http://", "https://")):
        return {"checked": False}
    url = f"{base}/{rel_path.lstrip('/')}"
    req = urllib.request.Request(f"{url}?t={int(time.time())}", headers={"User-Agent": "ConfigPipeline-Verify/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=8) as resp:
        status = getattr(resp, "status", 200)
        body = resp.read(20_000_000)
    actual_sha = hashlib.sha256(body).hexdigest()
    if status < 200 or status >= 300 or actual_sha != expected_sha:
        raise RuntimeError(f"HTTP 回读校验失败 [{rel_path}]: status={status}, sha={actual_sha[:12]}")
    return {"checked": True, "url": url, "status": status}


def list_snapshots(data_dir: Path) -> list[dict[str, Any]]:
    snap_root = Path(data_dir) / "snapshots"
    if not snap_root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for d in sorted(snap_root.iterdir(), reverse=True):
        if not d.is_dir():
            continue
        meta_file = d / "meta.json"
        if meta_file.is_file():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                out.append(meta)
            except Exception:
                pass
    return out


def publish_outputs(
    *,
    publish_dir: Path,
    data_dir: Path,
    outputs: dict[str, str],
    topology_text: str,
    public_base_url: str = "",
    snapshot_keep: int = 30,
    snapshot_max_days: int = 30,
    summary_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Snapshot previous targets, atomically write new outputs (topology strictly after gateway)."""
    if not publish_dir.is_dir() or publish_dir.is_symlink():
        raise RuntimeError(f"发布目录不存在或是符号链接: {publish_dir}")

    # 1. Snapshot existing targets before any write
    snap_id = time.strftime("%Y%m%d-%H%M%S")
    snap_dir = Path(data_dir) / "snapshots" / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)
    saved_files: dict[str, str] = {}
    for rel in sorted(ALLOWED_PUBLISH_RELPATHS):
        existing = _safe_target_path(publish_dir, rel)
        if existing.is_file():
            snap_target = snap_dir / rel
            snap_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(existing, snap_target)
            saved_files[rel] = hashlib.sha256(existing.read_bytes()).hexdigest()

    snap_meta = {
        "id": snap_id,
        "created_at": int(time.time()),
        "files": saved_files,
        "summary": summary_meta or {},
    }
    (snap_dir / "meta.json").write_text(json.dumps(snap_meta, ensure_ascii=False, indent=2), encoding="utf-8")

    # Prune old snapshots beyond snapshot_keep OR older than snapshot_max_days (always keep >= 3 newest)
    snap_root = Path(data_dir) / "snapshots"
    all_snaps = sorted([d for d in snap_root.iterdir() if d.is_dir()])
    min_floor = 3
    keep_by_count = set(all_snaps[-max(min_floor, snapshot_keep):])
    cutoff = time.time() - (max(1, snapshot_max_days) * 86400)
    newest_floor = set(all_snaps[-min_floor:])
    for d in all_snaps:
        if d in newest_floor:
            continue
        expired = d.stat().st_mtime < cutoff
        if (d not in keep_by_count) or expired:
            shutil.rmtree(d, ignore_errors=True)

    # 2. Publish YAMLs first; topology strictly after gateway.yaml succeeds
    published: list[dict[str, Any]] = []
    ordered_keys = [k for k in ("gateway.yaml", "endpoint.yaml", "endpoint-tailscale.yaml", "endpoint-tailscale-plus.yaml") if k in outputs]
    for rel in ordered_keys:
        dest = _safe_target_path(publish_dir, rel)
        sha = _atomic_write_text(dest, outputs[rel])
        http_check = {"checked": False}
        try:
            http_check = _verify_http_readback(public_base_url, rel, sha)
        except Exception as exc:
            http_check = {"checked": False, "warning": str(exc)}
        published.append({"rel_path": rel, "sha256": sha, "size": len(outputs[rel].encode("utf-8")), "http": http_check})

    if "gateway.yaml" in outputs and topology_text:
        topo_rel = "node-quality/dashboard-topology.json"
        dest = _safe_target_path(publish_dir, topo_rel)
        sha = _atomic_write_text(dest, topology_text)
        published.append({"rel_path": topo_rel, "sha256": sha, "size": len(topology_text.encode("utf-8")), "http": {"checked": False}})

    return {"snapshot_id": snap_id, "published": published}


def rollback_snapshot(*, publish_dir: Path, data_dir: Path, snapshot_id: str | None = None) -> dict[str, Any]:
    snaps = list_snapshots(data_dir)
    if not snaps:
        raise RuntimeError("没有可回退的发布快照")
    chosen = None
    if snapshot_id:
        chosen = next((s for s in snaps if s.get("id") == snapshot_id), None)
        if not chosen:
            raise KeyError(f"未找到快照: {snapshot_id}")
    else:
        chosen = next((s for s in snaps if s.get("files")), None)
        if not chosen:
            raise RuntimeError("最近快照中没有可恢复的旧文件")

    snap_dir = Path(data_dir) / "snapshots" / str(chosen["id"])
    restored: list[dict[str, Any]] = []
    # Restore gateway.yaml before topology
    ordered = [r for r in ("gateway.yaml", "endpoint.yaml", "endpoint-tailscale.yaml", "endpoint-tailscale-plus.yaml", "node-quality/dashboard-topology.json") if r in (chosen.get("files") or {})]
    for rel in ordered:
        src = snap_dir / rel
        if not src.is_file():
            raise RuntimeError(f"快照文件缺失: {rel}")
        raw = src.read_bytes()
        expected_sha = chosen["files"][rel]
        if hashlib.sha256(raw).hexdigest() != expected_sha:
            raise RuntimeError(f"快照文件校验失败: {rel}")
        dest = _safe_target_path(publish_dir, rel)
        _atomic_write_text(dest, raw.decode("utf-8"))
        restored.append({"rel_path": rel, "sha256": expected_sha})

    return {"snapshot_id": chosen["id"], "restored": restored}


def current_published_status(publish_dir: Path, public_base_url: str = "") -> list[dict[str, Any]]:
    base = (public_base_url or "").strip().rstrip("/")
    order = (
        "gateway.yaml",
        "node-quality/dashboard-topology.json",
        "endpoint.yaml",
        "endpoint-tailscale.yaml",
        "endpoint-tailscale-plus.yaml",
    )
    items: list[dict[str, Any]] = []
    for rel in order:
        p = _safe_target_path(publish_dir, rel)
        if p.is_file():
            raw = p.read_bytes()
            items.append({
                "rel_path": rel,
                "exists": True,
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "mtime": int(p.stat().st_mtime),
                "url": f"{base}/{rel}" if base else "",
            })
        else:
            items.append({"rel_path": rel, "exists": False, "size": 0, "sha256": "", "mtime": 0, "url": f"{base}/{rel}" if base else ""})
    return items
