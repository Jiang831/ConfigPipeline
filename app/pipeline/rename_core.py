"""Deterministic node-name optimizer wrapping Quicker rInU logic."""
from __future__ import annotations

import copy
from typing import Any

from app.pipeline import rename_impl


def optimize_proxy_names(
    proxies: list[dict[str, Any]],
    *,
    enable_region_recognition: bool = True,
    enable_server_assist: bool = True,
    name_template: str = "地区优先",
    keep_protocol_tag: bool = True,
    dedup_mode: str = "自动追加序号",
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, int]]:
    """Optimize proxy names deterministically without external network lookups."""
    out: list[dict[str, Any]] = []
    previews: list[dict[str, str]] = []
    used_names: dict[str, int] = {}
    stats = {
        "total": len(proxies),
        "renamed": 0,
        "region_from_name": 0,
        "region_from_server": 0,
        "region_unknown": 0,
        "deduped": 0,
    }

    for node in proxies:
        item = copy.deepcopy(node)
        raw_name = str(item.get("name") or "").strip()
        tp = str(item.get("type") or "").strip()
        server = str(item.get("server") or "").strip()

        original_name = rename_impl.clean_original_name(raw_name)
        protocol = rename_impl.norm_protocol(tp)

        region, region_source = rename_impl.infer_region(
            original_name,
            server,
            enable_region_recognition,
            enable_region_recognition and enable_server_assist,
        )
        if region_source == "name":
            stats["region_from_name"] += 1
        elif region_source == "server":
            stats["region_from_server"] += 1
        else:
            stats["region_unknown"] += 1

        source_prefix, group_name, index_name = rename_impl.infer_source_and_index_from_name_and_server(
            original_name,
            server,
        )

        new_name = rename_impl.build_name(
            region=region,
            source_prefix=source_prefix,
            group_name=group_name,
            index_name=index_name,
            protocol=protocol,
            template_name=name_template,
            keep_protocol_tag=keep_protocol_tag,
        )

        fallback_base = "节点｜" + protocol if protocol else "节点"
        if new_name in {"节点", fallback_base} and original_name:
            fallback = rename_impl.sanitize_name_output(original_name)
            if keep_protocol_tag and protocol and protocol not in fallback:
                fallback = rename_impl.sanitize_name_output(f"{fallback}｜{protocol}")
            new_name = fallback

        final_name, was_deduped = rename_impl.dedup_name(
            base_name=new_name,
            protocol=protocol,
            server=server,
            dedup_mode=dedup_mode,
            used_counter=used_names,
        )
        if was_deduped:
            stats["deduped"] += 1
        if final_name != raw_name:
            stats["renamed"] += 1

        item["name"] = final_name
        out.append(item)
        previews.append({"old": raw_name, "new": final_name})

    return out, previews, stats
