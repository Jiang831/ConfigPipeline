#!/usr/bin/env python3
"""Optional build-time installer for a verified custom/enhanced Mihomo Linux binary.

When --url (and --fallback-url) are empty, the official image binary at --target is
kept untouched and verified with `-v`. When a custom URL is configured, SHA-256
verification is mandatory and any download, hash, archive, architecture, or startup
failure aborts the Docker build (fail-closed; never silently downgrade).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import ipaddress
import os
import pathlib
import platform
import re
import subprocess
import tarfile
import urllib.parse
import urllib.request

MAX_ARCHIVE_BYTES = 200_000_000
MAX_BINARY_BYTES = 200_000_000
ELF_MAGIC = b"\x7fELF"
ELF_MACHINE_BY_ARCH = {
    "x86_64": 62,   # EM_X86_64
    "amd64": 62,
    "aarch64": 183, # EM_AARCH64
    "arm64": 183,
}
PREFERRED_NAMES = {"clash", "clash_meta", "mihomo"}


def _validate_sha256(value: str, label: str) -> str:
    digest = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"{label} must be a 64-char hex SHA-256 digest")
    return digest


def _is_private_or_local_host(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").strip().lower()
    if not host or host in {"localhost"} or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def download_archive(urls: list[str], expected_sha256: str) -> tuple[bytes, str]:
    errors: list[str] = []
    for url in urls:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            errors.append(f"{url}: unsupported URL scheme")
            continue
        is_local = _is_private_or_local_host(url)
        timeout = 12 if is_local else 60
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if is_local
            else urllib.request.build_opener()
        )
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "NodeQuality-Mihomo-Vendor/1.0"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(MAX_ARCHIVE_BYTES + 1)
            if len(data) > MAX_ARCHIVE_BYTES:
                raise ValueError(f"download exceeded {MAX_ARCHIVE_BYTES} bytes")
            if len(data) < 500_000:
                raise ValueError(f"downloaded payload unexpectedly small ({len(data)} bytes)")
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected_sha256:
                raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual}")
            return data, url
        except Exception as exc:
            errors.append(f"{url}: {type(exc).__name__}: {exc}")
    raise RuntimeError("Failed to fetch verified Mihomo core: " + "; ".join(errors))


def _safe_member_name(name: str) -> str:
    if not name or name.startswith(("/", "\\")) or "\\" in name:
        raise ValueError(f"unsafe archive member path: {name!r}")
    raw_parts = [p for p in name.split("/") if p != ""]
    if not raw_parts or any(p == ".." for p in raw_parts):
        raise ValueError(f"unsafe archive member path: {name!r}")
    cleaned = name[2:] if name.startswith("./") else name
    parts = pathlib.PurePosixPath(cleaned).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"unsafe archive member path: {name!r}")
    return cleaned


def extract_binary(payload: bytes, source_hint: str = "") -> bytes:
    if payload[:4] == ELF_MAGIC:
        return payload

    lower_hint = source_hint.lower().split("?", 1)[0]
    is_tar_gz = lower_hint.endswith((".tar.gz", ".tgz"))
    if not is_tar_gz and payload[:2] == b"\x1f\x8b":
        try:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as probe:
                probe.getmembers()
            is_tar_gz = True
        except tarfile.TarError:
            is_tar_gz = False

    if is_tar_gz:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            regular = []
            for member in tar.getmembers():
                if member.isdir():
                    continue
                if member.issym() or member.islnk() or not member.isfile():
                    raise ValueError(f"archive contains unsupported entry type: {member.name!r}")
                clean = _safe_member_name(member.name)
                if member.size > MAX_BINARY_BYTES:
                    raise ValueError(f"archive member exceeds size limit: {clean}")
                regular.append((clean, member))
            if not regular:
                raise ValueError("tar.gz archive contains no regular files")
            preferred = [
                (clean, m)
                for clean, m in regular
                if pathlib.PurePosixPath(clean).name.lower() in PREFERRED_NAMES
            ]
            if len(preferred) == 1:
                chosen_name, chosen = preferred[0]
            elif len(regular) == 1:
                chosen_name, chosen = regular[0]
            else:
                names = [c for c, _ in regular[:6]]
                raise ValueError(f"ambiguous tar.gz archive members: {names}")
            extracted = tar.extractfile(chosen)
            if extracted is None:
                raise ValueError(f"unable to read archive member: {chosen_name}")
            data = extracted.read(MAX_BINARY_BYTES + 1)
            if len(data) > MAX_BINARY_BYTES:
                raise ValueError("extracted binary exceeds size limit")
            return data

    if payload[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(payload), mode="rb") as gz:
            data = gz.read(MAX_BINARY_BYTES + 1)
        if len(data) > MAX_BINARY_BYTES:
            raise ValueError("decompressed binary exceeds size limit")
        return data

    raise ValueError("unsupported Mihomo package format (expected ELF, .gz, or .tar.gz)")


def verify_elf_binary(
    binary: bytes,
    *,
    expected_bin_sha256: str = "",
    target_arch: str | None = None,
) -> str:
    if len(binary) < 500_000:
        raise ValueError(f"Mihomo binary unexpectedly small ({len(binary)} bytes)")
    if binary[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Mihomo binary is not a 64-bit little-endian Linux ELF")
    arch_name = (target_arch or platform.machine() or "").strip().lower()
    expected_machine = ELF_MACHINE_BY_ARCH.get(arch_name)
    actual_machine = int.from_bytes(binary[18:20], "little")
    if expected_machine is not None and actual_machine != expected_machine:
        raise ValueError(
            f"ELF architecture mismatch: container is {arch_name} (e_machine={expected_machine}), "
            f"binary has e_machine={actual_machine}"
        )
    digest = hashlib.sha256(binary).hexdigest()
    if expected_bin_sha256:
        want = _validate_sha256(expected_bin_sha256, "MIHOMO_CORE_BIN_SHA256")
        if digest != want:
            raise ValueError(f"extracted binary SHA-256 mismatch: expected {want}, got {digest}")
    return digest


def verify_executable(target: pathlib.Path) -> str:
    proc = subprocess.run(
        [str(target), "-v"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode != 0 or not output:
        raise RuntimeError(f"Mihomo self-check (-v) failed (rc={proc.returncode}): {output[:240]}")
    return output.splitlines()[0][:240]


def install_binary(binary: bytes, target: pathlib.Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_bytes(binary)
    os.chmod(tmp, 0o755)
    os.replace(tmp, target)


def main() -> int:
    parser = argparse.ArgumentParser(description="Install verified custom Mihomo Linux binary")
    parser.add_argument("--target", default="/usr/local/bin/mihomo")
    parser.add_argument("--url", default="")
    parser.add_argument("--fallback-url", default="")
    parser.add_argument("--sha256", default="")
    parser.add_argument("--bin-sha256", default="")
    args = parser.parse_args()

    target = pathlib.Path(args.target)
    urls = [u.strip() for u in (args.url, args.fallback_url) if str(u or "").strip()]
    if not urls:
        ver = verify_executable(target)
        print(f"MIHOMO_CORE_URL not set; using official image core: {ver}")
        return 0

    archive_sha = _validate_sha256(args.sha256, "MIHOMO_CORE_SHA256")
    payload, used_url = download_archive(urls, archive_sha)
    binary = extract_binary(payload, used_url)
    bin_sha = verify_elf_binary(binary, expected_bin_sha256=args.bin_sha256)
    install_binary(binary, target)
    ver = verify_executable(target)
    print(f"Custom Mihomo core installed from {urllib.parse.urlsplit(used_url).hostname}:")
    print(f"  archive sha256={archive_sha}")
    print(f"  binary  sha256={bin_sha}")
    print(f"  version       ={ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
