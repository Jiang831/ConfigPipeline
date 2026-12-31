"""Runtime enhanced Mihomo core manager with RSA-SHA256 verified hot-sync."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from vendor_assets.vendor_mihomo import extract_binary, verify_elf_binary

MAX_MANIFEST_AGE_SECONDS = 30 * 86400
MAX_FUTURE_SKEW_SECONDS = 300
MAX_ARCHIVE_BYTES = 200_000_000


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _probe_version(binary: Path) -> str:
    if not binary.is_file():
        return ""
    proc = subprocess.run(
        [str(binary), "-v"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode != 0 or not out:
        raise RuntimeError(f"核心自检失败 (rc={proc.returncode}): {out[:200]}")
    return out.splitlines()[0][:200]


def _verify_rsa_openssl(manifest_bytes: bytes, sig_bytes: bytes, pubkey_path: Path) -> None:
    if not pubkey_path.is_file():
        raise RuntimeError(f"缺少验签公钥文件: {pubkey_path}")
    openssl_bin = os.environ.get("CP_OPENSSL_BIN") or shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("系统缺少 openssl，无法校验核心签名")
    with tempfile.TemporaryDirectory(prefix="cp-sig-") as tmp:
        tmp_dir = Path(tmp)
        mf = tmp_dir / "latest.json"
        sf = tmp_dir / "latest.sig"
        mf.write_bytes(manifest_bytes)
        sf.write_bytes(sig_bytes)
        proc = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", str(sf), str(mf)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"RSA 签名校验失败: {detail[:200]}")


class CoreManager:
    def __init__(
        self,
        *,
        data_dir: Path,
        baked_bin: Path,
        feed_dir: Path,
        feed_url: str,
        pubkey_path: Path,
        verifier: Callable[[bytes, bytes, Path], None] | None = None,
        elf_checker: Callable[[bytes, str], str] | None = None,
        exec_checker: Callable[[Path], str] | None = None,
    ):
        self.data_dir = Path(data_dir)
        self.core_dir = self.data_dir / "core"
        self.tmp_core_dir = Path(tempfile.gettempdir()) / "cp-core"
        self.baked_bin = Path(baked_bin)
        self.feed_dir = Path(feed_dir)
        self.feed_url = (feed_url or "").strip().rstrip("/")
        self.pubkey_path = Path(pubkey_path)
        self._verify_sig = verifier or _verify_rsa_openssl
        self._verify_elf = elf_checker or (lambda b, h: verify_elf_binary(b, expected_bin_sha256=h))
        self._probe_exec = exec_checker or _probe_version

    @property
    def state_file(self) -> Path:
        return self.core_dir / "state.json"

    def _read_state(self) -> dict[str, Any]:
        if not self.state_file.is_file():
            return {}
        try:
            obj = json.loads(self.state_file.read_text(encoding="utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _write_state(self, state: dict[str, Any]) -> None:
        self.core_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.core_dir / "state.json.tmp"
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_file)

    def _runtime_candidates(self) -> list[Path]:
        suffix = ".exe" if os.name == "nt" and self.baked_bin.suffix.lower() == ".exe" else ""
        return [self.core_dir / f"mihomo{suffix}", self.tmp_core_dir / f"mihomo{suffix}"]

    def get_active_binary(self) -> tuple[Path, str]:
        for cand in self._runtime_candidates():
            if cand.is_file():
                try:
                    self._probe_exec(cand)
                    return cand, "runtime-synced"
                except Exception:
                    continue
        return self.baked_bin, "image-baked"

    def _read_feed_bytes(self, rel_path: str) -> bytes:
        local = self.feed_dir / rel_path
        if local.is_file():
            return local.read_bytes()
        if self.feed_url:
            url = f"{self.feed_url}/{rel_path.lstrip('/')}"
            req = urllib.request.Request(url, headers={"User-Agent": "ConfigPipeline-CoreSync/1.0"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=15) as resp:
                data = resp.read(MAX_ARCHIVE_BYTES + 1)
            if len(data) > MAX_ARCHIVE_BYTES:
                raise RuntimeError("核心归档超过大小限制")
            return data
        raise FileNotFoundError(f"未找到更新源资源: {rel_path}")

    def _fetch_verified_manifest(self) -> dict[str, Any]:
        raw = self._read_feed_bytes("latest.json")
        manifest_sha = hashlib.sha256(raw).hexdigest()
        sig = self._read_feed_bytes(f"{manifest_sha}.sig")
        self._verify_sig(raw, sig, self.pubkey_path)
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict) or obj.get("schema") != 2:
            raise RuntimeError("更新清单 schema 必须为 2")
        published = int(obj.get("published") or 0)
        now = int(time.time())
        if published <= 0 or published > now + MAX_FUTURE_SKEW_SECONDS:
            raise RuntimeError("更新清单发布时间异常")
        if now - published > MAX_MANIFEST_AGE_SECONDS:
            raise RuntimeError("更新清单已超过 30 天有效期，已拒绝")
        router = obj.get("router")
        if not isinstance(router, dict):
            raise RuntimeError("更新清单缺少 router 核心字段")
        for key in ("name", "sha256", "core_sha256", "version"):
            if not str(router.get(key) or "").strip():
                raise RuntimeError(f"更新清单 router.{key} 缺失")
        if not re.fullmatch(r"[0-9a-f]{64}", str(router["sha256"]).lower()):
            raise RuntimeError("router.sha256 格式非法")
        if not re.fullmatch(r"[0-9a-f]{64}", str(router["core_sha256"]).lower()):
            raise RuntimeError("router.core_sha256 格式非法")
        return obj

    def inspect_status(self) -> dict[str, Any]:
        active_path, source = self.get_active_binary()
        state = self._read_state()
        active_sha = _sha256_file(active_path) if active_path.is_file() else ""
        active_ver = ""
        active_error = ""
        if active_path.is_file():
            try:
                active_ver = self._probe_exec(active_path)
            except Exception as exc:
                active_error = str(exc)

        feed_info: dict[str, Any] = {"available": False}
        update_available = False
        try:
            manifest = self._fetch_verified_manifest()
            router = manifest["router"]
            feed_sha = str(router["core_sha256"]).lower()
            feed_info = {
                "available": True,
                "tag": str(manifest.get("tag") or ""),
                "version": str(router.get("version") or ""),
                "core_sha256": feed_sha,
                "archive_sha256": str(router["sha256"]).lower(),
                "published": int(manifest.get("published") or 0),
            }
            if active_sha and feed_sha != active_sha.lower():
                update_available = True
        except Exception as exc:
            feed_info = {"available": False, "error": str(exc)}

        prev_path = self._find_prev_binary()
        return {
            "active_path": str(active_path),
            "source": source,
            "active_sha256": active_sha,
            "active_version": active_ver,
            "active_tag": state.get("tag", "") if source == "runtime-synced" else "",
            "active_error": active_error,
            "update_available": update_available,
            "has_rollback": prev_path is not None,
            "feed": feed_info,
            "last_sync": state.get("last_sync"),
            "last_error": state.get("last_error", ""),
        }

    def _find_prev_binary(self) -> Path | None:
        suffix = ".exe" if os.name == "nt" and self.baked_bin.suffix.lower() == ".exe" else ""
        for base in (self.core_dir, self.tmp_core_dir):
            cand = base / f"mihomo{suffix}.prev"
            if cand.is_file():
                return cand
        return None

    def sync_from_feed(self, *, force: bool = False) -> dict[str, Any]:
        state = self._read_state()
        try:
            manifest = self._fetch_verified_manifest()
            router = manifest["router"]
            want_core_sha = str(router["core_sha256"]).lower()
            want_arch_sha = str(router["sha256"]).lower()
            want_size = int(router.get("size") or 0)
            name = str(router["name"])
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
                raise RuntimeError("router.name 包含非法字符")

            active_path, _ = self.get_active_binary()
            active_sha = _sha256_file(active_path) if active_path.is_file() else ""
            if active_sha.lower() == want_core_sha and not force:
                state["last_sync"] = int(time.time())
                state["last_error"] = ""
                self._write_state(state)
                return {"status": "up_to_date", "tag": manifest.get("tag", ""), "version": router["version"], "core_sha256": want_core_sha}

            archive_bytes = self._read_feed_bytes(f"{want_arch_sha}/{name}")
            if want_size > 0 and len(archive_bytes) != want_size:
                raise RuntimeError(f"核心归档大小不符: expected={want_size}, got={len(archive_bytes)}")
            actual_arch_sha = hashlib.sha256(archive_bytes).hexdigest()
            if actual_arch_sha != want_arch_sha:
                raise RuntimeError(f"核心归档 SHA-256 不符: expected={want_arch_sha}, got={actual_arch_sha}")

            binary = extract_binary(archive_bytes, name)
            bin_sha = self._verify_elf(binary, want_core_sha)
            if bin_sha.lower() != want_core_sha:
                raise RuntimeError(f"解压核心 SHA-256 不符: expected={want_core_sha}, got={bin_sha}")

            suffix = ".exe" if os.name == "nt" and self.baked_bin.suffix.lower() == ".exe" else ""
            target_dir = self.core_dir
            target_bin = target_dir / f"mihomo{suffix}"
            ver_out = ""
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                stage = target_dir / f"mihomo{suffix}.stage"
                stage.write_bytes(binary)
                os.chmod(stage, 0o755)
                ver_out = self._probe_exec(stage)
            except (PermissionError, OSError):
                # Fallback to /tmp/cp-core if /data is mounted noexec
                target_dir = self.tmp_core_dir
                target_dir.mkdir(parents=True, exist_ok=True)
                target_bin = target_dir / f"mihomo{suffix}"
                stage = target_dir / f"mihomo{suffix}.stage"
                stage.write_bytes(binary)
                os.chmod(stage, 0o755)
                ver_out = self._probe_exec(stage)

            prev_bin = target_dir / f"mihomo{suffix}.prev"
            if target_bin.is_file():
                tmp_prev = target_dir / f"mihomo{suffix}.prev.tmp"
                shutil.copy2(target_bin, tmp_prev)
                os.replace(tmp_prev, prev_bin)
            os.replace(stage, target_bin)

            state = {
                "tag": str(manifest.get("tag") or ""),
                "version": str(router["version"]),
                "core_sha256": want_core_sha,
                "archive_sha256": want_arch_sha,
                "binary_path": str(target_bin),
                "probed_version": ver_out,
                "last_sync": int(time.time()),
                "last_error": "",
            }
            self._write_state(state)
            return {"status": "updated", **state}
        except Exception as exc:
            state["last_error"] = str(exc)
            self._write_state(state)
            raise

    def rollback_core(self) -> dict[str, Any]:
        prev = self._find_prev_binary()
        if not prev:
            raise RuntimeError("没有可回退的旧版核心")
        ver_out = self._probe_exec(prev)
        target_bin = prev.with_name(prev.name[:-5])  # strip .prev
        stage = prev.with_name(prev.name + ".rollback")
        shutil.copy2(prev, stage)
        os.chmod(stage, 0o755)
        os.replace(stage, target_bin)
        sha = _sha256_file(target_bin)
        state = self._read_state()
        state["core_sha256"] = sha
        state["probed_version"] = ver_out
        state["last_sync"] = int(time.time())
        state["last_error"] = ""
        self._write_state(state)
        return {"status": "rolled_back", "binary_path": str(target_bin), "core_sha256": sha, "probed_version": ver_out}
