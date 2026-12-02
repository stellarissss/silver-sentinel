"""证据与资产的自动生命周期：让已失效的目标及其证据自动消失。

为什么需要
----------
长期运行后库里堆满「站点已关停 / 永久取不到证 / 早该归档」的资产和证据。
它们既占磁盘（ evidencedir 常年只增不减），又占取证队列和内存。用户的要求
很明确：**已经无效的目标（如站点关停）连同信息一起消失，但已定性为团伙的
永久保留**。

安全口径（默认宁可少删不可误删）
--------------------------------
可清理的资产必须**同时**满足：
- capture_state 为 dead 或 failed（站点关停 / 永久失败）
- 且 last_capture_at（没有就用 last_seen）距今超过 retain_days 天
- 且 verdict 不是 high_risk（高危/已定性目标保留）
- 且 tier 不在 watch / confirmed（在监控、已确认的保留）
- 且没有团伙归属：campaign_id 为空、group_key 为空（团伙折叠组保留）
- 且没有被人工审阅（reviewed_by 为空）
- 且没有举报包 ReportBundle

动作（apply=True 时）：
1. 逐个资产把未删除的证据 soft_delete（文件移 trash、链上留 tombstone，verify 仍通过）
2. purge_trash 物理清掉超过 7 天的 trash 文件，真正释放磁盘
3. 用 prune.prune 把资产归档为 JSONL 后删除（可恢复、有 DiscoveryEvent 留痕）

默认 dry-run，必须显式 apply=True 才写。可配置保留天数（runtime_settings
EVIDENCE_RETAIN_DAYS），0 表示关闭自动清理。housekeeping 定期调用。
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import exists, or_, select

from . import runtime_settings
from .db import session_scope
from .domain import utcnow
from .evidence import purge_trash, soft_delete
from .models import Asset, Evidence, ReportBundle

log = logging.getLogger(__name__)

# 清理时保留的档位与结论——这些是「已经有用/还在用」的，绝不能删。
_KEEP_TIERS = ("watch", "confirmed")
_KEEP_VERDICTS = ("high_risk",)


def select_stale(session: Any, *, retain_days: int) -> list[Asset]:
    """按安全口径挑出可清理的失效资产。只查不改。"""
    cutoff = utcnow() - timedelta(days=retain_days)
    # 年龄基准必须用 first_seen（首次发现），绝不能用 last_seen / last_capture_at：
    # 线上 3311 条 failed 资产 last_capture_at 为 NULL，而 last_seen 被反复发现
    # 每天刷新，用它们当基准会让这批最该清理的垃圾永远达不到保留期。
    # first_seen 不被任何后续动作刷新——一个目标折腾了 retain_days 天仍失败/关停，
    # 才算真正失效。这也让「刚发现、还没来得及取证」的新目标不会被误清。
    stmt = (
        select(Asset)
        .where(
            Asset.capture_state.in_(("dead", "failed")),
            Asset.first_seen < cutoff,
            Asset.verdict.notin_(_KEEP_VERDICTS),
            Asset.tier.notin_(_KEEP_TIERS),
            Asset.campaign_id.is_(None),
            or_(Asset.group_key.is_(None), Asset.group_key == ""),
            or_(Asset.reviewed_by.is_(None), Asset.reviewed_by == ""),
            ~exists(select(ReportBundle.id).where(ReportBundle.asset_id == Asset.id)),
        )
        .order_by(Asset.id)
    )
    return list(session.scalars(stmt))


def reap_evidence(
    *,
    apply: bool = False,
    retain_days: int | None = None,
    purge_days: int = 7,
) -> dict[str, Any]:
    """失效资产证据自动清理。默认 dry-run。

    retain_days=None 时从 runtime_settings 读取；0 表示关闭（直接返回）。
    """
    if retain_days is None:
        retain_days = runtime_settings.get_int(runtime_settings.EVIDENCE_RETAIN_DAYS, 30)
    if retain_days <= 0:
        return {"dry_run": not apply, "disabled": True, "reason": "retain_days<=0，自动清理关闭"}

    with session_scope() as s:
        stale = select_stale(s, retain_days=retain_days)
        snapped = [
            {
                "id": a.id,
                "value": (a.value or "")[:200],
                "state": a.capture_state,
                "tier": a.tier,
                "verdict": a.verdict,
                "evidence": list(
                    s.scalars(
                        select(Evidence.id).where(
                            Evidence.asset_id == a.id, Evidence.deleted_at.is_(None)
                        )
                    )
                ),
            }
            for a in stale
        ]

    total_evidence = sum(len(x["evidence"]) for x in snapped)
    result: dict[str, Any] = {
        "dry_run": not apply,
        "retain_days": retain_days,
        "stale_assets": len(snapped),
        "evidence_to_delete": total_evidence,
        "samples": [x["value"] for x in snapped[:8]],
    }
    if not apply:
        result["hint"] = "这是 dry-run，未写任何数据；确认后传 apply=True"
        return result

    deleted_evidence = 0
    for item in snapped:
        for eid in item["evidence"]:
            try:
                with session_scope() as s:
                    out = soft_delete(s, eid, by="lifecycle", reason="资产已失效，超保留期自动清理")
                if out.get("ok"):
                    deleted_evidence += 1
            except Exception as exc:  # noqa: BLE001 单条失败不阻断整体
                log.debug("清理证据 %s 失败：%s", eid, exc)

    # 物理清掉回收站里过期的文件，真正释放磁盘（tombstone 记录永久保留）。
    trash = {"removed": 0, "freed_bytes": 0}
    try:
        trash = purge_trash(older_than_days=purge_days)
    except Exception as exc:  # noqa: BLE001
        log.debug("purge trash 失败：%s", exc)

    # 证据已软删，资产本身交给 prune 归档+删除（它有自己的安全口径与留痕）。
    # 关键：必须把 Archive 范围限定在 select_stale 按 first_seen 保留期筛出的
    # 那批 id。否则 prune 的全库口径（只看 capture_state=dead/failed）会把
    # 未满保留期、只是暂时失败的资产一并归档——「保留 30 天」的承诺就被
    # 悄悄绕过了。团伙/高危/在监控的那批 select_stale 已排除，不会进来。
    pruned: dict[str, Any] = {}
    if snapped:
        try:
            from .prune import prune as run_prune

            pruned = run_prune(
                apply=True,
                include_observed=False,
                include_high_risk=False,
                only_ids={int(x["id"]) for x in snapped},
                reason="资产已失效且证据已清理，自动归档释放空间",
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("归档失效资产失败：%s", exc)

    result.update(
        {
            "evidence_deleted": deleted_evidence,
            "trash_removed": trash.get("removed", 0),
            "freed_bytes": trash.get("freed_bytes", 0),
            "assets_pruned": pruned.get("deleted", 0),
        }
    )
    log.info(
        "证据生命周期清理：失效资产 %d、删除证据 %d、清回收站 %d 文件(%.1fMB)、归档资产 %d",
        len(snapped),
        deleted_evidence,
        trash.get("removed", 0),
        trash.get("freed_bytes", 0) / 1024 / 1024,
        pruned.get("deleted", 0),
    )
    return result
