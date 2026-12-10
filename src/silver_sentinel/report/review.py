"""人工审查池：把「机器发现的候选」变成「人确认可举报」的工单流。

为什么单独做一层
----------------
举报的前提是「这条确实该举报」。机器评分只能回答「像不像」，误报由人兜底；
但直接让人在几万条线索库里翻，既不人性化也不可持续。审查池把这件事变成
一条明确的流水线：

    线索库挑选 → 入队(pending) → 人打开(reviewing) → 判定
                                        ├─ 真恶意 → approved → 生成材料 → reported
                                        └─ 误报   → rejected（回填资产 dismissed）

设计约束：
* 一条资产同时只有一个工单（asset_id 唯一），重复入队幂等。
* 指纹快照：入队时记下「分/判定/证据数/最近发现」，审查时若变了就提示重看，
  避免人照着过期证据下结论。
* 审查结论落到 ReviewItem，通过后回填 Asset.tier=confirmed + reviewed_by/at，
  让线索库、统计、监控复用既有口径，不必另起一套。
* 生成材料直接复用 report.service.build，人工归类 harm 作为 override 传入。
"""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ..domain import utcnow
from ..models import (
    REVIEW_APPROVED,
    REVIEW_PENDING,
    REVIEW_REJECTED,
    REVIEW_REPORTED,
    REVIEW_REVIEWING,
    REVIEW_STATES,
    TIER_CONFIRMED,
    TIER_DISMISSED,
    Asset,
    ReviewItem,
)
from . import service as report_service
from .channels import HARM_TYPES

_VALID_HARM = tuple(HARM_TYPES)


def fingerprint(asset: Asset, evidence_count: int) -> str:
    """证据指纹：审查时判断是否「证据已变，请重看」。"""
    raw = "|".join(
        [
            str(round(float(asset.score or 0), 1)),
            str(asset.verdict or ""),
            str(int(evidence_count or 0)),
            asset.last_seen.isoformat() if asset.last_seen else "",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _evidence_count(session: Session, asset_id: int) -> int:
    return int(
        session.execute(
            text("SELECT COUNT(*) FROM evidence WHERE asset_id = :aid AND deleted_at IS NULL"),
            {"aid": asset_id},
        ).scalar()
        or 0
    )


def _item_row(item: ReviewItem, *, asset: Asset | None = None, evidence_count: int | None = None) -> dict[str, Any]:
    a = asset or item.asset
    return {
        "id": item.id,
        "asset_id": item.asset_id,
        "state": item.state,
        "value": a.value,
        "kind": a.kind,
        "score": round(float(a.score or 0), 1),
        "confidence": round(float(a.confidence or 0), 3),
        "verdict": a.verdict,
        "tier": a.tier,
        "harm": item.harm,
        "harm_label": item.harm_label,
        "note": item.note,
        "reviewer": item.reviewer,
        "bundle_code": item.bundle_code,
        "receipt": item.receipt,
        "fingerprint": item.fingerprint,
        "current_fingerprint": (
            fingerprint(a, evidence_count) if evidence_count is not None else None
        ),
        "page_title": ((a.meta or {}).get("title") or (a.meta or {}).get("page_title") or ""),
        "created_at": item.created_at.isoformat(),
        "reviewed_at": item.reviewed_at.isoformat() if item.reviewed_at else None,
        "reported_at": item.reported_at.isoformat() if item.reported_at else None,
        "icp_status": a.icp_status,
    }


def enqueue(session: Session, asset_id: int, reviewer: str = "") -> dict[str, Any]:
    """入队（幂等）。已存在且不处于终态时返回现有工单。"""
    asset = session.get(Asset, asset_id)
    if asset is None:
        raise LookupError(f"资产不存在：{asset_id}")
    existing = session.scalar(select(ReviewItem).where(ReviewItem.asset_id == asset_id))
    if existing is not None:
        return {"item": _item_row(existing), "created": False}
    ec = _evidence_count(session, asset_id)
    item = ReviewItem(
        asset_id=asset_id,
        state=REVIEW_PENDING,
        fingerprint=fingerprint(asset, ec),
        reviewer=reviewer or "",
    )
    session.add(item)
    session.flush()
    return {"item": _item_row(item, asset=asset, evidence_count=ec), "created": True}


def batch_enqueue(session: Session, asset_ids: list[int], reviewer: str = "") -> dict[str, Any]:
    """批量入队。跳过不存在的，返回成功/跳过清单。"""
    created, skipped = [], []
    for aid in dict.fromkeys(int(x) for x in asset_ids):  # 去重且保序
        try:
            r = enqueue(session, aid, reviewer=reviewer)
            (created if r["created"] else skipped).append(aid)
        except LookupError:
            skipped.append(aid)
    return {"created": created, "skipped": skipped, "count": len(created)}


def claim(session: Session, item_id: int, reviewer: str = "") -> dict[str, Any]:
    """领取审查：pending → reviewing。重复领取幂等。"""
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    if item.state == REVIEW_PENDING:
        item.state = REVIEW_REVIEWING
        if reviewer:
            item.reviewer = reviewer
    return {"item": _item_row(item)}


def decide(
    session: Session,
    item_id: int,
    *,
    approve: bool,
    harm: str = "",
    note: str = "",
    reviewer: str = "",
) -> dict[str, Any]:
    """提交判定：approve=True → approved；False → rejected。

    harm 只能是 HARM_TYPES 里的 key，留空表示沿用机器分类。
    """
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    if item.state in (REVIEW_REPORTED,):
        raise ValueError("已举报的工单不能改判")
    if harm and harm not in _VALID_HARM:
        raise ValueError(f"归类必须是 {list(_VALID_HARM)} 之一或留空")

    asset = session.get(Asset, item.asset_id)
    if asset is None:
        raise LookupError("关联资产不存在")

    item.harm = harm
    item.harm_label = HARM_TYPES.get(harm, "") if harm else ""
    item.note = (note or "").strip()
    if reviewer:
        item.reviewer = reviewer
    item.reviewed_at = utcnow()

    if approve:
        item.state = REVIEW_APPROVED
        # 回填资产口径：让线索库/统计看到「人已确认」
        asset.tier = TIER_CONFIRMED
        asset.reviewed_by = reviewer or item.reviewer or "reviewer"
        asset.reviewed_at = item.reviewed_at
        asset.dismiss_reason = ""
        # 立即生成可编辑草稿（只落库、零外部副作用），不必等后台线程。
        # 这样审查人点完「确认恶意」切到草稿工作台就能马上编辑。
        try:
            from . import drafts as drafts_mod

            drafts_mod.ensure_drafts(
                session, asset.id, review_item_id=item.id, harm_override=item.harm or ""
            )
        except Exception:  # noqa: BLE001 备料失败不能让审查判定回滚
            pass
    else:
        item.state = REVIEW_REJECTED
        asset.tier = TIER_DISMISSED
        asset.dismiss_reason = item.note or "人工审查排除"
        asset.reviewed_by = reviewer or item.reviewer or "reviewer"
        asset.reviewed_at = item.reviewed_at

    return {"item": _item_row(item, asset=asset), "asset_id": asset.id}


def reset(session: Session, item_id: int) -> dict[str, Any]:
    """退回待审（人工改主意时用）。"""
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    item.state = REVIEW_PENDING
    item.reviewed_at = None
    ec = _evidence_count(session, item.asset_id)
    item.fingerprint = fingerprint(item.asset, ec)
    return {"item": _item_row(item, evidence_count=ec)}


def build_bundle(
    session: Session,
    item_id: int,
    *,
    channel: str = "",
    reporter: str = "",
    api_base: str = "",
) -> dict[str, Any]:
    """为已通过工单生成举报材料，复用 report.service.build。

    人工归类优先：item.harm 作为 harm_override 传入；未归类则沿用机器分类。
    """
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    if item.state not in (REVIEW_APPROVED, REVIEW_REPORTED):
        raise ValueError("只有已通过的工单才能生成举报材料")

    row = report_service.build(
        session,
        item.asset_id,
        channel,
        harm_override=item.harm or "",
        reporter=reporter or item.reviewer or "",
        api_base=api_base,
    )
    item.bundle_code = row.code
    item.state = REVIEW_REPORTED
    item.reported_at = utcnow()
    return report_service.as_dict(row, full=True)


def mark_reported(
    session: Session, item_id: int, *, receipt: str = "", note: str = ""
) -> dict[str, Any]:
    """登记外部提交回执（提交动作在人自己的浏览器里完成）。"""
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    item.state = REVIEW_REPORTED
    item.reported_at = item.reported_at or utcnow()
    if receipt:
        item.receipt = receipt
    if note:
        item.note = (item.note + "\n" + note).strip()
    return {"ok": True}


def remove(session: Session, item_id: int) -> dict[str, Any]:
    """移出审查池。注意：级联只删工单，不删资产本身。"""
    item = session.get(ReviewItem, item_id)
    if item is None:
        raise LookupError("工单不存在")
    session.delete(item)
    return {"ok": True, "asset_id": item.asset_id}


def stats(session: Session) -> dict[str, Any]:
    rows = session.execute(
        select(ReviewItem.state, func.count(ReviewItem.id)).group_by(ReviewItem.state)
    ).all()
    by_state = {r[0]: int(r[1]) for r in rows}
    return {
        "by_state": {s: by_state.get(s, 0) for s in REVIEW_STATES},
        "total": sum(by_state.values()),
        "pending": by_state.get(REVIEW_PENDING, 0) + by_state.get(REVIEW_REVIEWING, 0),
        "approved": by_state.get(REVIEW_APPROVED, 0),
        "reported": by_state.get(REVIEW_REPORTED, 0),
        "rejected": by_state.get(REVIEW_REJECTED, 0),
    }


def list_items(
    session: Session,
    *,
    state: str = "",
    limit: int = 40,
    offset: int = 0,
) -> dict[str, Any]:
    stmt = select(ReviewItem)
    count_stmt = select(func.count(ReviewItem.id))
    if state and state in REVIEW_STATES:
        stmt = stmt.where(ReviewItem.state == state)
        count_stmt = count_stmt.where(ReviewItem.state == state)
    total = int(session.scalar(count_stmt) or 0)
    rows = list(
        session.scalars(
            stmt.order_by(
                # 待审优先，其次按入队时间
                ReviewItem.state == REVIEW_APPROVED,
                ReviewItem.created_at.desc(),
            ).offset(offset).limit(limit)
        )
    )
    items = []
    for it in rows:
        ec = _evidence_count(session, it.asset_id)
        row = _item_row(it, evidence_count=ec)
        row["evidence_count"] = ec
        row["stale"] = bool(it.fingerprint and it.fingerprint != fingerprint(it.asset, ec))
        items.append(row)
    return {"items": items, "total": total, "limit": limit, "offset": offset}
