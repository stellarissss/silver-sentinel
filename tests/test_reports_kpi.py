"""reports / verified KPI 口径回归（GAP-A-03）。

reports 统计当前工作台真实表 ReportWorkDraft(state IN sent/reported)，
verified 独立统计 VerificationRecord 中已回流核验的记录，两者不混加。
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from silver_sentinel.api import app
from silver_sentinel.db import session_scope
from silver_sentinel.domain import utcnow
from silver_sentinel.models import Asset, ReportWorkDraft, VerificationRecord


def _seed(s):
    a = Asset(
        kind="domain", value="kpi-scam.cn", normalized="kpi-scam.cn",
        tier="confirmed", verdict="confirmed", score=0.9,
    )
    s.add(a)
    s.flush()
    s.add(ReportWorkDraft(
        code="KPI-0001", asset_id=a.id, channel="12321", channel_group="domestic",
        state="sent", dry_run=True,
    ))
    s.add(ReportWorkDraft(
        code="KPI-0002", asset_id=a.id, channel="abusech", channel_group="intel",
        state="draft", dry_run=True,
    ))
    s.add(VerificationRecord(
        draft_code="KPI-0001", asset_id=a.id, channel="abusech",
        state="listed", checked_at=utcnow(),
    ))
    s.add(VerificationRecord(
        draft_code="KPI-0003", asset_id=a.id, channel="spamhaus",
        state="pending", checked_at=None,
    ))


def test_reports_kpi_counts_real_workbench_and_verified_separately(fresh_db):
    with session_scope() as s:
        _seed(s)
    with TestClient(app) as c:
        data = c.get("/api/stats").json()

    assert data["reports"] == 1          # 仅 state=sent 的草稿，draft 不计
    assert data["verified"] == 1         # 仅 checked_at 非空的核验记录
