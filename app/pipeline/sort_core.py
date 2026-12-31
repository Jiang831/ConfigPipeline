"""Multi-source node organizer, prefixer, optional renamer, and Handoff V3 emitter."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import zlib
from pathlib import Path
from typing import Any

import yaml

from app.pipeline.prefixes import detect_prefix, load_prefix_config
from app.pipeline.rename_core import optimize_proxy_names
from app.pipeline.source_aware import SourceAwareNodeResolver, _proxy_fingerprint


def _load_filter_keywords(tables_dir: Path) -> list[str]:
    p = tables_dir / "filter_keywords.txt"
    if not p.is_file():
        return []
    return [line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")]


def _load_emoji_map(tables_dir: Path) -> list[tuple[list[str], str]]:
    p = tables_dir / "emoji_map.txt"
    if not p.is_file():
        return []
    rules: list[tuple[list[str], str]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or ":" not in s:
            continue
        left, emoji = s.rsplit(":", 1)
        keys = [k.strip() for k in left.split(",") if k.strip()]
        if keys and emoji.strip():
            rules.append((keys, emoji.strip()))
    return rules


def _apply_emoji(name: str, rules: list[tuple[list[str], str]]) -> str:
    out = name
    for keys, emoji in rules:
        for k in keys:
            if k in out and emoji not in out:
                out = out.replace(k, f"{emoji}{k.lstrip('-')}", 1)
                break
    return out


def _is_filtered_node(name: str, keywords: list[str]) -> bool:
    low = (name or "").lower()
    return any(kw.lower() in low for kw in keywords)


def _strip_existing_prefix(name: str, known_prefixes: list[str]) -> str:
    s = (name or "").strip()
    for pref in known_prefixes:
        if pref and pref != "自动识别" and s.startswith(pref):
            return s[len(pref):].lstrip(" -|｜")
    return s


def organize_sources(
    sources_input: list[dict[str, Any]],
    *,
    templates_dir: Path,
    private_dir: Path | None = None,
    add_prefix: bool = True,
    deep_rename: bool = True,
    filter_info_nodes: bool = True,
    emoji_replace: bool = True,
    extra_filter_keywords: list[str] | None = None,
    custom_prefix_rules: list[dict[str, Any]] | None = None,
    rename_options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve, filter, optionally optimize names, prefix, and emit QPC-NODE-HANDOFF:1."""
    if not sources_input:
        raise ValueError("请至少勾选一个机场订阅源")

    tables_dir = Path(templates_dir) / "tables"
    filter_kws = _load_filter_keywords(tables_dir) if filter_info_nodes else []
    if filter_info_nodes and extra_filter_keywords:
        for kw in extra_filter_keywords:
            s = str(kw).strip()
            if s and s not in filter_kws:
                filter_kws.append(s)
    emoji_rules = _load_emoji_map(tables_dir) if emoji_replace else []
    prefix_cfg = load_prefix_config(private_dir)
    if custom_prefix_rules:
        merged_rules = list(prefix_cfg.get("rules") or [])
        for r in custom_prefix_rules:
            if isinstance(r, dict) and r.get("prefix") and r.get("keywords"):
                merged_rules.append(r)
                pref = str(r["prefix"]).strip()
                if pref and pref not in prefix_cfg["options"]:
                    prefix_cfg["options"].append(pref)
        prefix_cfg["rules"] = merged_rules
    known_prefixes = list(prefix_cfg.get("options") or [])

    merged_proxies: list[dict[str, Any]] = []
    merged_sources: dict[str, Any] = {}
    merged_bindings: dict[str, list[str]] = {}
    compiled_psnp: dict[str, Any] = {}
    resolver_conflicts: list[Any] = []
    seen_fp: set[str] = set()
    used_final_names: dict[str, int] = {}
    per_source_stats: list[dict[str, Any]] = []
    all_rename_previews: list[dict[str, str]] = []
    all_issues: list[dict[str, Any]] = []

    for idx, src in enumerate(sources_input, 1):
        src_id_tag = str(src.get("id") or f"src{idx}")
        filename = str(src.get("filename") or f"source_{idx}.yaml")
        raw_text = str(src.get("raw_text") or "")
        selected_prefix = str(src.get("prefix") or "自动识别").strip()
        if selected_prefix == "自动识别":
            effective_prefix = detect_prefix(filename, raw_text, prefix_cfg)
            if effective_prefix == "自动识别":
                effective_prefix = ""
        else:
            effective_prefix = selected_prefix

        bundle = SourceAwareNodeResolver().resolve(raw_text)
        if bundle.get("status") != "SUCCESS":
            issues = bundle.get("issues") or []
            all_issues.extend(issues)
            msg = "; ".join(str(x.get("message") or x.get("code") or "") for x in issues[:3])
            raise ValueError(f"机场 [{filename}] 解析失败: {msg or '未知格式错误'}")

        raw_proxies = bundle.get("proxies") or []
        orig_bindings = bundle.get("node_bindings") or {}
        orig_sources = bundle.get("sources") or {}

        # Remap source IDs with idx prefix so multi-airport merges never collide
        sid_map: dict[str, str] = {}
        for old_sid, sinfo in orig_sources.items():
            new_sid = f"{src_id_tag}:{old_sid}"
            sid_map[str(old_sid)] = new_sid
            c = sinfo.get("resolver_contract") or {}
            merged_sources[new_sid] = {
                "label": str(sinfo.get("label") or filename)[:120],
                "kind": sinfo.get("kind", ""),
                "format_kinds": list(sinfo.get("format_kinds") or []),
                "resolver_contract": {
                    "special": bool(c.get("special")),
                    "proxy-server-nameserver": c.get("proxy-server-nameserver"),
                    "proxy-server-nameserver-policy": c.get("proxy-server-nameserver-policy") or {},
                    "default-nameserver": c.get("default-nameserver"),
                    "respect-rules": c.get("respect-rules"),
                    "ipv6": c.get("ipv6"),
                    "hosts": c.get("hosts") or {},
                    "node-servers": list(c.get("node-servers") or []),
                },
            }

        for k, v in (bundle.get("compiled_proxy_server_nameserver_policy") or {}).items():
            compiled_psnp[k] = v
        resolver_conflicts.extend(bundle.get("resolver_conflicts") or [])

        # Filter info nodes & keep valid proxies
        kept: list[dict[str, Any]] = []
        filtered_out = 0
        for p in raw_proxies:
            if not isinstance(p, dict):
                continue
            pname = str(p.get("name") or "").strip()
            if filter_kws and _is_filtered_node(pname, filter_kws):
                filtered_out += 1
                continue
            p_copy = copy.deepcopy(p)
            p_copy["name"] = _strip_existing_prefix(pname, known_prefixes)
            kept.append(p_copy)

        if deep_rename and kept:
            ropts = rename_options or {}
            kept, previews, _ = optimize_proxy_names(
                kept,
                enable_region_recognition=bool(ropts.get("enable_region_recognition", True)),
                enable_server_assist=bool(ropts.get("enable_server_assist", True)),
                name_template=str(ropts.get("name_template") or "地区优先"),
                keep_protocol_tag=bool(ropts.get("keep_protocol_tag", True)),
                dedup_mode=str(ropts.get("dedup_mode") or "自动追加序号"),
            )
            all_rename_previews.extend(previews)

        added_count = 0
        dup_skipped = 0
        for p in kept:
            fp = _proxy_fingerprint(p)
            if fp in seen_fp:
                dup_skipped += 1
                continue
            seen_fp.add(fp)

            base_name = _apply_emoji(str(p.get("name") or "").strip(), emoji_rules)
            if add_prefix and effective_prefix:
                candidate_name = f"{effective_prefix} {base_name}".strip()
            else:
                candidate_name = base_name or f"Node-{len(merged_proxies)+1}"

            cnt = used_final_names.get(candidate_name, 0) + 1
            used_final_names[candidate_name] = cnt
            final_name = candidate_name if cnt == 1 else f"{candidate_name} #{cnt}"
            p["name"] = final_name

            old_sids = orig_bindings.get(fp) or []
            if isinstance(old_sids, str):
                old_sids = [old_sids]
            merged_bindings[fp] = [sid_map.get(str(s), f"{src_id_tag}:{s}") for s in old_sids]
            merged_proxies.append(p)
            added_count += 1

        per_source_stats.append({
            "id": src_id_tag,
            "filename": filename,
            "prefix": effective_prefix or "无前缀",
            "raw_count": len(raw_proxies),
            "filtered_out": filtered_out,
            "dup_skipped": dup_skipped,
            "kept_count": added_count,
            "special_dns": sum(1 for v in orig_sources.values() if (v.get("resolver_contract") or {}).get("special")),
        })

    if not merged_proxies:
        raise ValueError("所有勾选的机场均未产出有效代理节点")

    # Clean up unused sources
    used_sids = {sid for sids in merged_bindings.values() for sid in sids}
    merged_sources = {k: v for k, v in merged_sources.items() if k in used_sids}

    text = yaml.safe_dump(
        {"proxies": merged_proxies},
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=10000,
    ).rstrip("\n")

    meta = {
        "schema": 3,
        "contract_version": "source-aware-v3",
        "kind": "qpc-node-handoff",
        "processed_by": "ConfigPipeline · Docker Sort+Rename",
        "node_count": len(merged_proxies),
        "node_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "source_count": len(merged_sources),
        "special_source_count": sum(1 for v in merged_sources.values() if v["resolver_contract"].get("special")),
        "sources": merged_sources,
        "node_bindings": merged_bindings,
        "compiled_proxy_server_nameserver_policy": compiled_psnp,
        "resolver_conflicts": resolver_conflicts,
    }
    rawmeta = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    token = base64.urlsafe_b64encode(zlib.compress(rawmeta, 9)).decode("ascii").rstrip("=")
    footer = (
        ["# QPC-NODE-HANDOFF:1"]
        + [f"# QPC-HANDOFF-DATA:{token[i:i+180]}" for i in range(0, len(token), 180)]
        + [f"# QPC-HANDOFF-END:{hashlib.sha256(rawmeta).hexdigest()[:16]}"]
    )
    handoff_text = text + "\n" + "\n".join(footer) + "\n"

    return {
        "handoff_text": handoff_text,
        "node_count": len(merged_proxies),
        "source_count": len(per_source_stats),
        "special_source_count": meta["special_source_count"],
        "psnp_count": len(compiled_psnp),
        "sources_stats": per_source_stats,
        "rename_preview": all_rename_previews[:60],
        "issues": all_issues,
    }
