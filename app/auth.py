"""Cookie session authentication and credential management for ConfigPipeline."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from fastapi import HTTPException, Request

SESSION_COOKIE = "cp_session"
PERSIST_SESSION_SECONDS = 365 * 24 * 60 * 60
CSRF_HEADER = "X-CSRF-Token"
BOOT_ID = secrets.token_urlsafe(18)

_attempt_lock = threading.Lock()
_attempts: dict[str, list[float]] = {}


def init_auth_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS auth_sessions (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        csrf_token TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        boot_id TEXT NOT NULL DEFAULT ''
    )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS auth_users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cp_sessions_exp ON auth_sessions(expires_at)")
    conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (int(time.time()),))
    conn.execute("DELETE FROM auth_sessions WHERE boot_id <> ?", (BOOT_ID,))


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt_val}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    parts = (stored_hash or "").split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    expected = hash_password(password, parts[1])
    return hmac.compare_digest(expected, stored_hash)


def ensure_initial_credentials(conn: sqlite3.Connection, data_dir: Path, username: str, env_password: str) -> None:
    row = conn.execute("SELECT password_hash FROM auth_users WHERE username = ?", (username,)).fetchone()
    if env_password:
        if not row or not verify_password(env_password, row[0]):
            conn.execute(
                "INSERT OR REPLACE INTO auth_users(username, password_hash, updated_at) VALUES (?, ?, ?)",
                (username, hash_password(env_password), int(time.time())),
            )
        return
    if row:
        return
    generated = secrets.token_urlsafe(12)
    conn.execute(
        "INSERT INTO auth_users(username, password_hash, updated_at) VALUES (?, ?, ?)",
        (username, hash_password(generated), int(time.time())),
    )
    info_path = data_dir / "管理员初始登录信息.txt"
    info_path.write_text(
        f"ConfigPipeline 初始管理员登录信息\n用户名: {username}\n初始密码: {generated}\n"
        f"提示: 登录后可在右上角/高级设置中修改密码；本文件仅在首次生成时写入。\n",
        encoding="utf-8",
    )


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _clear_old_attempts(key: str, now: float) -> None:
    values = [t for t in _attempts.get(key, []) if now - t < 600]
    if values:
        _attempts[key] = values
    else:
        _attempts.pop(key, None)


def rate_limited(request: Request) -> bool:
    key = _client_key(request)
    with _attempt_lock:
        _clear_old_attempts(key, time.monotonic())
        return len(_attempts.get(key, [])) >= 8


def failed_login(request: Request) -> None:
    key = _client_key(request)
    now = time.monotonic()
    with _attempt_lock:
        _clear_old_attempts(key, now)
        _attempts.setdefault(key, []).append(now)


def successful_login(request: Request) -> None:
    with _attempt_lock:
        _attempts.pop(_client_key(request), None)


def check_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        return
    from urllib.parse import urlsplit
    try:
        o = urlsplit(origin)
        target = urlsplit(str(request.base_url))
        if o.scheme not in ("http", "https") or o.netloc.lower() != target.netloc.lower():
            raise ValueError("origin mismatch")
    except (ValueError, TypeError):
        raise HTTPException(403, "跨站请求被阻止，请从当前管理页面操作")


@dataclass(frozen=True)
class Session:
    username: str
    csrf: str
    token_hash: str
    expires_at: int


class SessionAuth:
    def __init__(self, connect: Callable[[], sqlite3.Connection]):
        self.connect = connect

    def authenticate_user(self, username: str, password: str) -> bool:
        with self.connect() as conn:
            row = conn.execute("SELECT password_hash FROM auth_users WHERE username = ?", (username,)).fetchone()
            if not row:
                return False
            return verify_password(password, row[0])

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        if len(new_password) < 6:
            raise HTTPException(400, "新密码长度不能少于 6 位")
        with self.connect() as conn:
            row = conn.execute("SELECT password_hash FROM auth_users WHERE username = ?", (username,)).fetchone()
            if not row or not verify_password(old_password, row[0]):
                raise HTTPException(400, "当前密码不正确")
            conn.execute(
                "UPDATE auth_users SET password_hash = ?, updated_at = ? WHERE username = ?",
                (hash_password(new_password), int(time.time()), username),
            )

    def create(self, username: str) -> tuple[str, Session]:
        token = secrets.token_urlsafe(48)
        csrf = secrets.token_urlsafe(32)
        now = int(time.time())
        expires_at = now + PERSIST_SESSION_SECONDS
        th = _hash_token(token)
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO auth_sessions(token_hash, username, csrf_token, expires_at, created_at, boot_id) VALUES (?, ?, ?, ?, ?, ?)",
                (th, username, csrf, expires_at, now, BOOT_ID),
            )
        return token, Session(username=username, csrf=csrf, token_hash=th, expires_at=expires_at)

    def get(self, request: Request) -> Session | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None
        th = _hash_token(token)
        now = int(time.time())
        with self.connect() as conn:
            row = conn.execute(
                "SELECT username, csrf_token, expires_at, boot_id FROM auth_sessions WHERE token_hash = ?",
                (th,),
            ).fetchone()
            if not row or row[2] <= now or row[3] != BOOT_ID:
                conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (th,))
                return None
            return Session(username=row[0], csrf=row[1], token_hash=th, expires_at=row[2])

    def revoke(self, request: Request) -> None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return
        with self.connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_hash_token(token),))

    def require(self, request: Request) -> Session:
        sess = self.get(request)
        if not sess:
            raise HTTPException(401, "请先登录")
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            check_same_origin(request)
            csrf = request.headers.get(CSRF_HEADER) or ""
            if not hmac.compare_digest(csrf, sess.csrf):
                raise HTTPException(403, "CSRF 校验失败，请刷新页面重试")
        return sess
