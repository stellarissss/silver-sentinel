"""P2 回流验证：查外部渠道是否真的收录/拦截了已发送的资产，并对未拦截的生成二次提醒。

官方事实（2026-12 一手文档核实，见 docs/54 与 docs/57）
--------------------------------------------------------
* ThreatFox：POST {"query":"search_ioc","search_term":"<ioc>","exact_match":true}
  命中返回 query_status=ok + data[]；未命中 query_status=no_results。
* MalwareBazaar：POST query=get_info&hash=<sha256>；
  query_status=hash_not_found 表示未收录。
* Spamhaus TIC：dashboard 有提交历史与「入集数」（2h 更新），但官方未公开
  单 IOC 的查询 API —— 本模块诚实降级为 manual（给人 dashboard 链接去核对），
  绝不假装能自动判定。
* Google Safe Browsing / Transparency Report：无可用的公开单 URL 查询 API，
  降级为 manual，给 Transparency Report 链接。

安全：本模块只发**只读查询**请求，不提交任何举报。dry_run 时不发网络，只返回
结构与人工引导。所有凭据只从运行时配置读，不落库。
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..domain import utcnow
from ..models import (
    VERIFY_ERROR,
    VERIFY_LISTED,
    VERIFY_MANUAL,
    VERIFY_NOT_LISTED,
    VERIFY_PENDING,
    Asset,
    VerificationRecord,
)
from . import drafts as drafts_mod

log = logging.getLogger(__name__)

MANUAL_REFERENCES = {
    "spamhaus": "https://submit.spamhaus.org/",
    "google_safebrowsing": "https://transparencyreport.google.com/safe-browsing/search",
    "apwg": "",
}


def _dc() -> dict[str, Any]:
    from .. import runtime_settings

    return runtime_settings.disclose_config()


def _ioc_for(channel: str, payload: dict[str, Any], asset: Asset | None) -> str:
    if channel == "spamhaus":
        src = payload.get("source") or {}
        return str(src.get("object", "")) if isinstance(src, dict) else ""
    if channel == "threatfox":
        iocs = payload.get("iocs") or []
        return str(iocs[0]) if iocs else ""
    if channel == "malwarebazaar":
        # 样本哈希：从资产 meta 或证据推断，查 get_info 用
        meta = (asset.meta or {}) if asset else {}
        return str(meta.get("file_sha256") or meta.get("sha256") or "")
    if channel in ("google_safebrowsing", "apwg"):
        return str(payload.get("url", ""))
    return ""


def _check_threatfox(ioc: str, key: str) -> tuple[str, str, str]:
    import requests

    try:
        resp = requests.post(
            settings.threatfox_api,
            headers={"Auth-Key": key, "Content-Type": "application/json"},
            data=json.dumps({"query": "search_ioc", "search_term": ioc, "exact_match": True}),
            timeout=20,
        )
        d = resp.json()
        status = d.get("query_status", "")
        data = d.get("data") or []
        if status == "ok" and data:
            return VERIFY_LISTED, f"命中 {len(data)} 条 IOC 记录", f"https://threatfox.abuse.ch/ioc/{data[0].get('id', '')}/"
        if status in ("no_results", "not_found", "ok"):
            return VERIFY_NOT_LISTED, "查询成功但未收录该 IOC", ""
        return VERIFY_ERROR, f"query_status={status}", ""
    except Exception as exc:  # noqa: BLE001
        return VERIFY_ERROR, f"{type(exc).__name__}: {exc}", ""


def _check_malwarebazaar(sha256: str, key: str) -> tuple[str, str, str]:
    import requests

    if not sha256:
        return VERIFY_MANUAL, "无样本 SHA-256，无法按哈希查询", ""
    try:
        resp = requests.post(
            settings.malwarebazaar_api,
            headers={"Auth-Key": key, "Content-Type": "application/json"},
            data=json.dumps({"query": "get_info", "hash": sha256}),
            timeout=20,
        )
        d = resp.json()
        status = d.get("query_status", "")
        if status == "ok":
            return VERIFY_LISTED, "样本已在 MalwareBazaar 收录", f"https://bazaar.abuse.ch/sample/{sha256}/"
        if status == "hash_not_found":
            return VERIFY_NOT_LISTED, "查询成功，样本未收录", ""
        return VERIFY_ERROR, f"query_status={status}", ""
    except Exception as exc:  # noqa: BLE001
        return VERIFY_ERROR, f"{type(exc).__name__}: {exc}", ""


def verify_one(
    session: Session,
    code: str,
    channel: str,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """核验一条已发送草稿在某渠道的收录状态（只读）。dry_run 不查网络。"""
    row = session.scalar(select(VerificationRecord).where(
        VerificationRecord.draft_code == code, VerificationRecord.channel == channel
    ))
    draft = drafts_mod.get_draft(session, code)  # 抛 LookupError 由 API 处理
    payload = draft.get("payload") or {}
    asset = session.get(Asset, draft["asset_id"])
    ioc = _ioc_for(channel, payload, asset)

    if row is None:
        row = VerificationRecord(
            draft_code=code, asset_id=draft["asset_id"], channel=channel,
            state=VERIFY_PENDING, ioc=ioc,
        )
        session.add(row)
    row.ioc = ioc
    row.checked_at = utcnow()

    # dry-run 或人工渠道：不发网络，给结构与引导
    if dry_run or channel in ("spamhaus", "google_safebrowsing", "apwg"):
        if channel in MANUAL_REFERENCES:
            row.state = VERIFY_MANUAL
            row.detail = "dry-run" if dry_run and channel not in MANUAL_REFERENCES else \
                "官方未公开单 IOC 查询 API，请到 dashboard/transparency 页人工核对"
            row.reference = MANUAL_REFERENCES[channel]
        else:
            row.state = VERIFY_PENDING
            row.detail = "dry-run：未发查询请求"
            row.reference = ""
        row.needs_followup = False
        session.flush()
        return _as_dict(row)

    cfg = _dc()
    key = cfg["abusech_key"] if channel in ("threatfox", "malwarebazaar") else cfg["spamhaus_key"]
    if channel == "threatfox":
        state, detail, ref = _check_threatfox(ioc, key)
    elif channel == "malwarebazaar":
        state, detail, ref = _check_malwarebazaar(ioc, key)
    else:
        state, detail, ref = VERIFY_MANUAL, "无自动查询通道", MANUAL_REFERENCES.get(channel, "")

    row.state = state
    row.detail = detail[:500]
    row.reference = ref
    row.needs_followup = (state == VERIFY_NOT_LISTED)
    if row.needs_followup:
        row.followup_note = (
            f"[{channel}] {ioc or '(无IOC)'} 查询未收录（{detail}）。"
            "建议核对载荷是否为最新、或换个渠道补充举报。"
        )[:2000]
    session.flush()
    return _as_dict(row)


def run_verification(
    session: Session,
    *,
    code: str = "",
    dry_run: bool = True,
) -> dict[str, Any]:
    """跑一轮回流核验。指定 code 则只核验该草稿的已发送渠道；否则全部已发送草稿。

    默认 dry_run=True，开发/首次举报阶段不发任何网络请求。
    """
    from ..models import DRAFT_SENT, ReportWorkDraft

    stmt = select(ReportWorkDraft).where(ReportWorkDraft.state == DRAFT_SENT)
    if code:
        stmt = stmt.where(ReportWorkDraft.code == code)
    drafts_rows = list(session.scalars(stmt).all())
    results: list[dict[str, Any]] = []
    for d in drafts_rows:
        # 只对 intel/semi 渠道核验；domestic 无 API，跳过
        if d.channel_group not in ("intel", "semi"):
            continue
        results.append(verify_one(session, d.code, d.channel, dry_run=dry_run))
    by_state: dict[str, int] = {}
    for r in results:
        by_state[r["state"]] = by_state.get(r["state"], 0) + 1
    followups = sum(1 for r in results if r["needs_followup"])
    return {"checked": len(results), "by_state": by_state, "followups": followups, "results": results}


def list_records(session: Session, *, needs_followup: bool | None = None, limit: int = 100) -> list[dict[str, Any]]:
    stmt = select(VerificationRecord)
    if needs_followup is not None:
        stmt = stmt.where(VerificationRecord.needs_followup.is_(needs_followup))
    rows = session.scalars(stmt.order_by(VerificationRecord.checked_at.desc()).limit(limit)).all()
    return [_as_dict(r) for r in rows]


def _as_dict(r: VerificationRecord) -> dict[str, Any]:
    return {
        "draft_code": r.draft_code,
        "asset_id": r.asset_id,
        "channel": r.channel,
        "state": r.state,
        "ioc": r.ioc,
        "detail": r.detail,
        "reference": r.reference,
        "needs_followup": bool(r.needs_followup),
        "followup_note": r.followup_note,
        "checked_at": r.checked_at.isoformat() if r.checked_at else None,
    }
