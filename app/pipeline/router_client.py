"""Phase-2 reserved single-router LAN client interface (targets 44.252 primary router only)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class RouterCapabilities:
    enabled: bool = False
    router_url: str = ""
    phase: str = "phase2_reserved"


class SingleRouterClient:
    """Stub client for Phase-2 LAN-only integration with the primary OpenClash router."""

    def __init__(self, router_url: str = "", bearer_token: str = ""):
        self.router_url = (router_url or "").strip().rstrip("/")
        self.bearer_token = (bearer_token or "").strip()

    def status(self) -> dict[str, Any]:
        return {
            "enabled": False,
            "router_url": self.router_url,
            "note": "阶段 2 预留：单主力旁路由订阅拉取/更新与 Sniffer 一键同步接口（仅面向主力旁路由）",
        }
