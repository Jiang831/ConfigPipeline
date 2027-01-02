"""ConfigPipeline FastAPI application."""
from __future__ import annotations

import io
import json
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

try:
    import segno
except ImportError:
    segno = None
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.auth import (
    CSRF_HEADER,
    SESSION_COOKIE,
    Session,
    SessionAuth,
    check_same_origin,
    ensure_initial_credentials,
    failed_login,
    init_auth_db,
    rate_limited,
    successful_login,
)
from app.config import Settings, load_settings
from app.core_manager import CoreManager
from app.log_store import PipelineLogStore
from app.settings_store import PipelineSettingsStore
from app.pipeline.compile_core import ALL_TARGETS, compile_configs, inspect_personal_rules
from app.pipeline.gate import compute_sniffer_diff, run_mihomo_test, verify_topology_parity
from app.pipeline.ingest import IngestStore
from app.pipeline.prefixes import load_prefix_config
from app.pipeline.publish_core import current_published_status, list_snapshots, publish_outputs, rollback_snapshot
from app.pipeline.router_client import SingleRouterClient
from app.pipeline.sort_core import organize_sources
from app.version import REVISION, VERSION

STATIC_DIR = Path(__file__).resolve().parent / "static"


class LoginReq(BaseModel):
    username: str
    password: str


class PasswordChangeReq(BaseModel):
    old_password: str
    new_password: str


class SourcePatchReq(BaseModel):
    enabled: bool | None = None
    prefix: str | None = None


class PipelineRunReq(BaseModel):
    add_prefix: bool | None = None
    deep_rename: bool | None = None
    targets: list[str] | None = None
    dry_run: bool = False
    overrides: dict[str, Any] | None = None


class UiSettingsReq(BaseModel):
    style: str
    skin: str


class RollbackReq(BaseModel):
    snapshot_id: str | None = None


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or load_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db_path = settings.data_dir / "configpipeline.db"
    db_lock = threading.Lock()
    run_lock = threading.Lock()
    log_store = PipelineLogStore(
        settings.data_dir,
        max_mb=settings.log_max_mb,
        backup_count=settings.log_backups,
        max_days=settings.log_max_days,
    )

    def connect() -> sqlite3.Connection:
        conn = sqlite3.connect(str(db_path), timeout=15, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def append_log(level: str, stage: str, msg: str) -> None:
        log_store.append(level, stage, msg)

    with db_lock:
        with connect() as conn:
            init_auth_db(conn)
            ensure_initial_credentials(conn, settings.data_dir, settings.username, settings.password)

    auth = SessionAuth(connect)
    settings_store = PipelineSettingsStore(settings)
    ingest = IngestStore(settings.data_dir, settings.inbox_dir, settings.private_dir)
    core_mgr = CoreManager(
        data_dir=settings.data_dir,
        baked_bin=settings.mihomo_baked_bin,
        feed_dir=settings.core_feed_dir,
        feed_url=settings.core_feed_url,
        pubkey_path=settings.core_pubkey_path,
    )
    router_client = SingleRouterClient(settings.router_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if settings.auto_sync_core:
            try:
                res = core_mgr.sync_from_feed(force=False)
                append_log("INFO", "core-sync", f"启动核对增强核心: {res.get('status')} ({res.get('version', '')})")
            except Exception as exc:
                append_log("WARN", "core-sync", f"启动核心自动核对跳过: {exc}")
        yield

    app = FastAPI(title="ConfigPipeline", version=VERSION, lifespan=lifespan)
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def require_session(request: Request) -> Session:
        return auth.require(request)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": VERSION, "revision": REVISION}

    @app.get("/", response_class=HTMLResponse)
    def index_page(request: Request):
        if not auth.get(request):
            return RedirectResponse(url="/login", status_code=302)
        return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        if auth.get(request):
            return RedirectResponse(url="/", status_code=302)
        return HTMLResponse((STATIC_DIR / "login.html").read_text(encoding="utf-8"))

    @app.post("/api/auth/login")
    def api_login(body: LoginReq, request: Request):
        check_same_origin(request)
        if rate_limited(request):
            raise HTTPException(429, "登录失败次数过多，请 10 分钟后再试")
        if not auth.authenticate_user(body.username.strip(), body.password):
            failed_login(request)
            raise HTTPException(401, "用户名或密码错误")
        successful_login(request)
        token, sess = auth.create(body.username.strip())
        resp = JSONResponse({"ok": True, "username": sess.username, "csrf_token": sess.csrf})
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", path="/")
        return resp

    @app.post("/api/auth/logout")
    def api_logout(request: Request, _sess: Session = Depends(require_session)):
        auth.revoke(request)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.post("/api/auth/password")
    def api_change_password(body: PasswordChangeReq, sess: Session = Depends(require_session)):
        auth.change_password(sess.username, body.old_password, body.new_password)
        return {"ok": True, "message": "密码已更新"}

    def _parse_routers(raw_extra: str, raw_single: str) -> list[dict[str, Any]]:
        from urllib.parse import urlsplit

        items: list[dict[str, Any]] = []
        seen_origins: set[str] = set()
        raw_text = raw_extra.strip()
        chunks: list[str] = []
        if raw_text:
            for part in raw_text.replace(";", "\n").splitlines():
                s = part.strip()
                if s:
                    chunks.append(s)
        elif raw_single.strip():
            chunks.append(raw_single.strip())

        for chunk in chunks:
            segs = [x.strip() for x in chunk.split("|")]
            name = ""
            url_part = ""
            cn_port = 9090
            if len(segs) == 1:
                url_part = segs[0]
            else:
                if "://" in segs[0]:
                    url_part = segs[0]
                else:
                    name = segs[0]
                    url_part = segs[1] if len(segs) >= 2 else ""
                for extra in segs[2:]:
                    if extra.isdigit():
                        p = int(extra)
                        if 1 <= p <= 65535:
                            cn_port = p
            if not url_part:
                continue
            if "://" not in url_part:
                url_part = f"http://{url_part}"
            try:
                sp = urlsplit(url_part)
            except ValueError:
                continue
            if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
                continue
            origin = f"{sp.scheme.lower()}://{sp.netloc}"
            if origin in seen_origins:
                continue
            seen_origins.add(origin)
            host = sp.hostname
            ui_base = f"http://{host}:{cn_port}"
            items.append({
                "name": name or host,
                "host": host,
                "origin": origin,
                "cn_port": cn_port,
                "openclash_url": url_part if "/admin/services/openclash" in url_part else f"{origin}/cgi-bin/luci/admin/services/openclash",
                "mt_openclash_url": f"{origin}/cgi-bin/luci/admin/services/mt_openclash",
                "dashboard_url": f"{ui_base}/ui/dashboard/",
                "zashboard_url": f"{ui_base}/ui/zashboard/",
                "metacubexd_url": f"{ui_base}/ui/metacubexd/",
            })
        return items

    def _derive_links(pipe_cfg: dict[str, Any]) -> dict[str, Any]:
        nq = str(pipe_cfg.get("nodequality_url") or settings.nodequality_url or "").strip()
        raw_rt = str(pipe_cfg.get("router_url") or settings.router_url or "").strip()
        raw_extra = str(pipe_cfg.get("extra_routers") or settings.extra_routers or "").strip()
        routers = _parse_routers(raw_extra, raw_rt)
        first = routers[0] if routers else None
        return {
            "nodequality_url": nq,
            "router_url": first["openclash_url"] if first else "",
            "router_mt_url": first["mt_openclash_url"] if first else "",
            "routers": routers,
        }

    @app.get("/api/bootstrap")
    def api_bootstrap(sess: Session = Depends(require_session)):
        prefix_cfg = load_prefix_config(settings.private_dir)
        pipe_pub = settings_store.get_pipeline_public()
        return {
            "version": VERSION,
            "revision": REVISION,
            "username": sess.username,
            "csrf_token": sess.csrf,
            "defaults": {
                "add_prefix": pipe_pub["add_prefix"],
                "deep_rename": pipe_pub["deep_rename"],
                "targets": pipe_pub["targets"],
            },
            "pipeline_settings": pipe_pub,
            "ui_settings": settings_store.get_ui(),
            "links": _derive_links(pipe_pub),
            "public_base_url": settings.public_base_url,
            "prefix_options": prefix_cfg["options"],
            "sources": ingest.list_sources(),
            "published": current_published_status(settings.publish_dir, settings.public_base_url),
            "snapshots": list_snapshots(settings.data_dir)[:15],
            "personal_rules": inspect_personal_rules(settings.publish_dir, settings.public_base_url, init_missing=False),
            "core": core_mgr.inspect_status(),
            "router_phase2": router_client.status(),
            "logs": log_store.recent(120),
        }

    @app.get("/api/settings/pipeline")
    def api_get_pipeline_settings(_sess: Session = Depends(require_session)):
        return {"ok": True, "pipeline_settings": settings_store.get_pipeline_public()}

    @app.put("/api/settings/pipeline")
    def api_put_pipeline_settings(body: dict[str, Any], _sess: Session = Depends(require_session)):
        updated = settings_store.update_pipeline(body or {})
        append_log("INFO", "settings", "已保存流水线自定义参数")
        return {"ok": True, "pipeline_settings": updated, "links": _derive_links(updated)}

    @app.get("/api/settings/ui")
    def api_get_ui_settings(_sess: Session = Depends(require_session)):
        return {"ok": True, "ui_settings": settings_store.get_ui()}

    @app.put("/api/settings/ui")
    def api_put_ui_settings(body: UiSettingsReq, _sess: Session = Depends(require_session)):
        ui = settings_store.update_ui(body.style, body.skin)
        return {"ok": True, "ui_settings": ui}

    @app.post("/api/sources/upload")
    async def api_upload(files: list[UploadFile] = File(...), _sess: Session = Depends(require_session)):
        added_all: list[dict[str, Any]] = []
        skipped_all: list[str] = []
        for uf in files:
            data = await uf.read()
            res = ingest.add_bytes(uf.filename or "sub.yaml", data, source_kind="upload")
            added_all.extend(res["added"])
            skipped_all.extend(res["skipped"])
        append_log("INFO", "ingest", f"上传解析完成：新增/更新 {len(added_all)} 份，跳过 {len(skipped_all)} 项")
        return {"ok": True, "added": added_all, "skipped": skipped_all, "sources": ingest.list_sources()}

    @app.post("/api/sources/scan-inbox")
    def api_scan_inbox(_sess: Session = Depends(require_session)):
        res = ingest.scan_inbox()
        append_log("INFO", "inbox", f"扫描收件箱：新增/更新 {len(res['added'])} 份，跳过 {len(res['skipped'])} 项")
        return {"ok": True, **res, "sources": ingest.list_sources()}

    @app.patch("/api/sources/{source_id}")
    def api_patch_source(source_id: str, body: SourcePatchReq, _sess: Session = Depends(require_session)):
        try:
            item = ingest.update_source(source_id, enabled=body.enabled, prefix=body.prefix)
            return {"ok": True, "item": item, "sources": ingest.list_sources()}
        except KeyError as exc:
            raise HTTPException(404, str(exc))

    @app.delete("/api/sources/{source_id}")
    def api_delete_source(source_id: str, _sess: Session = Depends(require_session)):
        ingest.remove_source(source_id)
        return {"ok": True, "sources": ingest.list_sources()}

    @app.post("/api/sources/clear")
    def api_clear_sources(_sess: Session = Depends(require_session)):
        ingest.clear_sources()
        append_log("INFO", "ingest", "已清空工作区订阅源列表")
        return {"ok": True, "sources": []}

    @app.post("/api/core/sync")
    def api_core_sync(_sess: Session = Depends(require_session)):
        try:
            res = core_mgr.sync_from_feed(force=False)
            append_log("INFO", "core-sync", f"核心同步结果: {res.get('status')} ({res.get('version', '')})")
            return {"ok": True, "result": res, "core": core_mgr.inspect_status()}
        except Exception as exc:
            append_log("ERROR", "core-sync", str(exc))
            raise HTTPException(400, str(exc))

    @app.post("/api/core/rollback")
    def api_core_rollback(_sess: Session = Depends(require_session)):
        try:
            res = core_mgr.rollback_core()
            append_log("INFO", "core-rollback", f"核心已回退: {res.get('probed_version', '')}")
            return {"ok": True, "result": res, "core": core_mgr.inspect_status()}
        except Exception as exc:
            append_log("ERROR", "core-rollback", str(exc))
            raise HTTPException(400, str(exc))

    @app.post("/api/pipeline/run")
    def api_pipeline_run(body: PipelineRunReq, _sess: Session = Depends(require_session)):
        if not run_lock.acquire(blocking=False):
            raise HTTPException(409, "已有流水线任务正在执行，请稍候")
        try:
            eff = settings_store.get_pipeline_effective()
            if body.overrides:
                for k, v in body.overrides.items():
                    if k in eff and v is not None:
                        if k in ("tailscale_auth_key", "api_secret") and not str(v).strip():
                            continue
                        eff[k] = v
            add_prefix = bool(eff["add_prefix"]) if body.add_prefix is None else bool(body.add_prefix)
            deep_rename = bool(eff["deep_rename"]) if body.deep_rename is None else bool(body.deep_rename)
            selected_targets = body.targets or list(eff.get("targets") or ALL_TARGETS)

            if settings.auto_sync_core:
                try:
                    sync_res = core_mgr.sync_from_feed(force=False)
                    if sync_res.get("status") == "updated":
                        append_log("INFO", "core-sync", f"编译前自动同步最新增强核心: {sync_res.get('version')}")
                except Exception as exc:
                    append_log("WARN", "core-sync", f"编译前核心检查跳过（继续使用当前核心）: {exc}")

            all_sources = ingest.list_sources()
            enabled_sources = [s for s in all_sources if s.get("enabled", True)]
            if not enabled_sources:
                raise HTTPException(400, "请先上传或勾选至少一个机场订阅源")

            inputs = []
            for s in enabled_sources:
                inputs.append({
                    "id": s["id"],
                    "filename": s["filename"],
                    "prefix": s.get("prefix", "自动识别"),
                    "raw_text": ingest.read_source_text(s["id"]),
                })

            append_log("INFO", "sort", f"开始整理 {len(inputs)} 个机场（前缀={'开' if add_prefix else '关'}，深度优化={'开' if deep_rename else '关'}）")
            sort_res = organize_sources(
                inputs,
                templates_dir=settings.templates_dir,
                private_dir=settings.private_dir,
                add_prefix=add_prefix,
                deep_rename=deep_rename,
                filter_info_nodes=bool(eff.get("filter_info_nodes", True)),
                emoji_replace=bool(eff.get("emoji_replace", True)),
                extra_filter_keywords=list(eff.get("extra_filter_keywords") or []),
                custom_prefix_rules=list(eff.get("custom_prefix_rules") or []),
                rename_options={
                    "enable_region_recognition": bool(eff.get("enable_region_recognition", True)),
                    "enable_server_assist": bool(eff.get("enable_server_assist", True)),
                    "name_template": str(eff.get("name_template") or "地区优先"),
                    "keep_protocol_tag": bool(eff.get("keep_protocol_tag", True)),
                    "dedup_mode": str(eff.get("dedup_mode") or "自动追加序号"),
                },
            )
            append_log(
                "INFO",
                "sort",
                f"节点整理完成：共 {sort_res['node_count']} 节点，保留特殊 DNS {sort_res['psnp_count']} 条",
            )

            compile_res = compile_configs(
                sort_res["handoff_text"],
                templates_dir=settings.templates_dir,
                publish_dir=settings.publish_dir,
                public_base_url=settings.public_base_url,
                api_secret=str(eff.get("api_secret") or settings.api_secret),
                private_dir=settings.private_dir,
                selected_targets=selected_targets,
                rule_set_profile=str(eff.get("rule_set_profile") or "none"),
                tailscale_hostname=str(eff.get("tailscale_hostname") or ""),
                tailscale_remote_subnets=list(eff.get("tailscale_remote_subnets") or []),
                tailscale_auth_key=str(eff.get("tailscale_auth_key") or ""),
            )
            append_log("INFO", "compile", f"配置编译完成：{', '.join(compile_res['outputs'].keys())}")

            active_bin, bin_src = core_mgr.get_active_binary()
            mihomo_checks = run_mihomo_test(active_bin, compile_res["outputs"], work_dir=settings.data_dir / "mihomo_cache")
            append_log("INFO", "gate-mihomo", f"mihomo -t 全部通过 ({len(mihomo_checks)}/{len(mihomo_checks)} · {bin_src})")

            topo_check = None
            sniffer_diff = {"changed": False}
            if "gateway.yaml" in compile_res["outputs"]:
                topo_check = verify_topology_parity(compile_res["outputs"]["gateway.yaml"], compile_res["topology_text"])
                append_log("INFO", "gate-topology", f"NodeQuality 拓扑一致性通过 (sig={topo_check['node_signature']})")
                sniffer_diff = compute_sniffer_diff(
                    compile_res["outputs"]["gateway.yaml"],
                    settings.publish_dir / "gateway.yaml",
                )

            pub_res = None
            if not body.dry_run:
                pub_res = publish_outputs(
                    publish_dir=settings.publish_dir,
                    data_dir=settings.data_dir,
                    outputs=compile_res["outputs"],
                    topology_text=compile_res["topology_text"],
                    public_base_url=settings.public_base_url,
                    snapshot_keep=settings.snapshot_keep,
                    snapshot_max_days=settings.snapshot_max_days,
                    summary_meta={
                        "node_count": sort_res["node_count"],
                        "airports": [s["prefix"] for s in sort_res["sources_stats"]],
                        "add_prefix": add_prefix,
                        "deep_rename": deep_rename,
                    },
                )
                append_log("INFO", "publish", f"已原子发布至发布目录（快照 {pub_res['snapshot_id']}）")
                if sniffer_diff.get("changed"):
                    append_log(
                        "WARN",
                        "sniffer-diff",
                        f"gateway.yaml sniffer.skip-domain 有变动 (+{sniffer_diff['added_total']} / -{sniffer_diff['removed_total']})，请同步刷新 44.252 与 88.252",
                    )
            else:
                append_log("INFO", "preview", "试跑预览通过（未写入发布目录）")

            return {
                "ok": True,
                "dry_run": body.dry_run,
                "sort": {k: v for k, v in sort_res.items() if k != "handoff_text"},
                "mihomo_checks": mihomo_checks,
                "topology_check": topo_check,
                "sniffer_diff": sniffer_diff,
                "publish": pub_res,
                "published": current_published_status(settings.publish_dir, settings.public_base_url),
                "snapshots": list_snapshots(settings.data_dir)[:15],
                "logs": log_store.recent(120),
            }
        except HTTPException:
            raise
        except Exception as exc:
            append_log("ERROR", "pipeline", str(exc))
            raise HTTPException(400, str(exc))
        finally:
            run_lock.release()

    @app.post("/api/publish/rollback")
    def api_rollback(body: RollbackReq, _sess: Session = Depends(require_session)):
        try:
            res = rollback_snapshot(
                publish_dir=settings.publish_dir,
                data_dir=settings.data_dir,
                snapshot_id=body.snapshot_id,
            )
            append_log("INFO", "rollback", f"已回退至快照 {res['snapshot_id']}（恢复 {len(res['restored'])} 个文件）")
            return {
                "ok": True,
                "result": res,
                "published": current_published_status(settings.publish_dir, settings.public_base_url),
                "logs": log_store.recent(120),
            }
        except Exception as exc:
            append_log("ERROR", "rollback", str(exc))
            raise HTTPException(400, str(exc))

    @app.get("/api/qr/{rel_name}")
    def api_qr(rel_name: str, _sess: Session = Depends(require_session)):
        allowed = {"endpoint.yaml", "endpoint-tailscale.yaml", "endpoint-tailscale-plus.yaml", "gateway.yaml"}
        if rel_name not in allowed:
            raise HTTPException(400, "不支持的文件名")
        base = (settings.public_base_url or "http://127.0.0.1/").rstrip("/")
        url = f"{base}/{rel_name}"
        if segno is None:
            raise HTTPException(501, "QR 生成模块未安装")
        qr = segno.make(url)
        svg_text = qr.svg_inline(scale=5, dark="#111827", light="#ffffff", border=2)
        return Response(content=svg_text, media_type="image/svg+xml")

    return app


app = create_app()
