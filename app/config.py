"""Environment-backed runtime configuration for ConfigPipeline."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(key: str, default: bool) -> bool:
    raw = os.environ.get(key)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(key: str, default: int, *, minimum: int = 1, maximum: int = 500) -> int:
    raw = os.environ.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, val))


@dataclass(frozen=True)
class Settings:
    publish_dir: Path
    data_dir: Path
    inbox_dir: Path
    private_dir: Path
    templates_dir: Path
    username: str
    password: str
    public_base_url: str
    auto_sync_core: bool
    core_feed_dir: Path
    core_feed_url: str
    core_pubkey_path: Path
    mihomo_baked_bin: Path
    match_bin: Path
    api_secret: str
    nodequality_url: str
    router_url: str
    snapshot_keep: int
    snapshot_max_days: int
    log_max_mb: int
    log_backups: int
    log_max_days: int
    default_add_prefix: bool
    default_deep_rename: bool
    extra_routers: str = ""


def load_settings() -> Settings:
    srv_root = Path(__file__).resolve().parent.parent
    private_dir = Path(os.environ.get("CP_PRIVATE_DIR", "/private"))
    api_secret = os.environ.get("CP_API_SECRET", "").strip()
    if not api_secret:
        secret_file = private_dir / "api_secret.txt"
        if secret_file.is_file():
            api_secret = secret_file.read_text(encoding="utf-8").strip()
    return Settings(
        publish_dir=Path(os.environ.get("CP_PUBLISH_DIR", "/publish")),
        data_dir=Path(os.environ.get("CP_DATA_DIR", "/data")),
        inbox_dir=Path(os.environ.get("CP_INBOX_DIR", "/inbox")),
        private_dir=private_dir,
        templates_dir=Path(os.environ.get("CP_TEMPLATES_DIR", str(srv_root / "templates"))),
        username=os.environ.get("CP_USERNAME", "root").strip() or "root",
        password=os.environ.get("CP_PASSWORD", ""),
        public_base_url=os.environ.get("CP_PUBLIC_BASE_URL", "").strip(),
        auto_sync_core=_env_bool("CP_AUTO_SYNC_CORE", True),
        core_feed_dir=Path(os.environ.get("CP_CORE_FEED_DIR", "/publish/updates/openclash")),
        core_feed_url=os.environ.get("CP_CORE_FEED_URL", "").strip(),
        core_pubkey_path=Path(os.environ.get("CP_CORE_PUBKEY_PATH", str(private_dir / "publisher.pub"))),
        mihomo_baked_bin=Path(os.environ.get("CP_MIHOMO_BAKED_BIN", "/usr/local/bin/mihomo")),
        match_bin=Path(os.environ.get("CP_MATCH_BIN", str(private_dir / "match-linux-amd64"))),
        api_secret=api_secret,
        nodequality_url=os.environ.get("CP_NODEQUALITY_URL", "").strip(),
        router_url=os.environ.get("CP_ROUTER_URL", "").strip(),
        snapshot_keep=_env_int("CP_SNAPSHOT_KEEP", 30, minimum=5, maximum=200),
        snapshot_max_days=_env_int("CP_SNAPSHOT_MAX_DAYS", 30, minimum=1, maximum=365),
        log_max_mb=_env_int("CP_LOG_MAX_MB", 2, minimum=1, maximum=20),
        log_backups=_env_int("CP_LOG_BACKUPS", 3, minimum=1, maximum=10),
        log_max_days=_env_int("CP_LOG_MAX_DAYS", 30, minimum=1, maximum=365),
        default_add_prefix=_env_bool("CP_DEFAULT_ADD_PREFIX", True),
        default_deep_rename=_env_bool("CP_DEFAULT_DEEP_RENAME", True),
        extra_routers=os.environ.get("CP_EXTRA_ROUTERS", "").strip(),
    )
