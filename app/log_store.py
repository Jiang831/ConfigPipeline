"""Persistent rotating JSONL application log store with age-based expiry."""
from __future__ import annotations

import json
import logging
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


class PipelineLogStore:
    """Thread-safe ring buffer backed by size-rotating + age-pruned log files."""

    def __init__(
        self,
        data_dir: Path,
        *,
        max_mb: int = 2,
        backup_count: int = 3,
        max_days: int = 30,
        memory_cap: int = 300,
    ):
        self.log_dir = Path(data_dir) / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.log_dir / "pipeline.log"
        self.max_bytes = max(65536, int(max_mb) * 1024 * 1024)
        self.backup_count = max(1, int(backup_count))
        self.max_days = max(1, int(max_days))
        self.memory_cap = max(50, int(memory_cap))
        self._lock = threading.Lock()
        self._entries: list[dict[str, Any]] = []

        self._handler = RotatingFileHandler(
            str(self.log_file),
            maxBytes=self.max_bytes,
            backupCount=self.backup_count,
            encoding="utf-8",
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger = logging.getLogger(f"configpipeline.store.{id(self)}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        self._logger.handlers.clear()
        self._logger.addHandler(self._handler)

        self.prune_expired()
        self._load_recent()

    def _load_recent(self) -> None:
        if not self.log_file.is_file():
            return
        try:
            lines = self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            loaded: list[dict[str, Any]] = []
            for raw in lines[-self.memory_cap :]:
                s = raw.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict) and "msg" in obj:
                        loaded.append(obj)
                except Exception:
                    continue
            self._entries = loaded[-self.memory_cap :]
        except Exception:
            self._entries = []

    def prune_expired(self) -> int:
        cutoff = time.time() - (self.max_days * 86400)
        removed = 0
        for p in self.log_dir.glob("pipeline.log.*"):
            if not p.is_file():
                continue
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink(missing_ok=True)
                    removed += 1
            except Exception:
                pass
        return removed

    def append(self, level: str, stage: str, msg: str) -> dict[str, Any]:
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "level": str(level or "INFO"),
            "stage": str(stage or "app"),
            "msg": str(msg or ""),
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.memory_cap:
                del self._entries[: -self.memory_cap]
            self._logger.info(line)
            self._handler.flush()
            self.prune_expired()
        return entry

    def recent(self, limit: int = 120) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._entries[-limit:])

    def close(self) -> None:
        with self._lock:
            for h in list(self._logger.handlers):
                try:
                    h.flush()
                    h.close()
                except Exception:
                    pass
                self._logger.removeHandler(h)
