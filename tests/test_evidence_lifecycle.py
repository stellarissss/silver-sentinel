"""证据生命周期：失效资产自动清理，团伙/高危/在监控的永久保留。"""

from __future__ import annotations

from datetime import timedelta

from silver_sentinel import runtime_settings
from silver_sentinel.db import session_scope
from silver_sentinel.domain import utcnow
from silver_sentinel.evidence_lifecycle import reap_evidence, select_stale
from silver_sentinel.models import Asset, Campaign, Evidence, ReportBundle


def _add(session, value: str, **kw) -> Asset:
    asset = Asset(kind="domain", value=value, normalized=value, **kw)
    session.add(asset)
    session.flush()
    return asset


def _seed(session):
    old = utcnow() - timedelta(days=60)
    campaign = Campaign(key="c-gang", name="测试团伙")
    session.add(campaign)
    session.flush()

    # 应清理：关停、超期、无团伙非高危
    stale = _add(
        session, "stale.example", capture_state="dead", tier="cold",
        last_capture_at=old,
    )
    # 保留：高危
    high = _add(
        session, "high.example", capture_state="dead", tier="cold",
        verdict="high_risk", last_capture_at=old,
    )
    # 保留：在监控
    watched = _add(
        session, "watch.example", capture_state="failed", tier="watch",
        last_capture_at=old,
    )
    # 保留：有团伙归属
    gang = _add(
        session, "gang.example", capture_state="dead", tier="cold",
        campaign_id=campaign.id, last_capture_at=old,
    )
    # 保留：有折叠组（团伙线索）
    grouped = _add(
        session, "grouped.example", capture_state="dead", tier="cold",
        group_key="cert-same", last_capture_at=old,
    )
    # 保留：有举报包
    reported = _add(
        session, "reported.example", capture_state="dead", tier="cold",
        last_capture_at=old,
    )
    session.add(ReportBundle(code="RB-TEST-001", asset_id=reported.id, channel="test", body=""))
    # 保留：最近取证（未超期）
    fresh = _add(
        session, "fresh.example", capture_state="dead", tier="cold",
        last_capture_at=utcnow(),
    )
    return {
        "stale": stale.id, "high": high.id, "watch": watched.id,
        "gang": gang.id, "grouped": grouped.id, "reported": reported.id,
        "fresh": fresh.id,
    }


def test_select_stale_only_picks_expired_non_gang(fresh_db):
    with session_scope() as s:
        ids = _seed(s)
        stale = select_stale(s, retain_days=30)
        picked = {a.id for a in stale}
    assert ids["stale"] in picked
    assert ids["high"] not in picked
    assert ids["watch"] not in picked
    assert ids["gang"] not in picked
    assert ids["grouped"] not in picked
    assert ids["reported"] not in picked
    assert ids["fresh"] not in picked


def test_dry_run_writes_nothing(fresh_db):
    with session_scope() as s:
        ids = _seed(s)
        s.add(Evidence(asset_id=ids["stale"], kind="page_text", sha256="b" * 64))
    result = reap_evidence(apply=False, retain_days=30)
    assert result["dry_run"] is True
    assert result["stale_assets"] == 1
    assert result["evidence_to_delete"] == 1
    with session_scope() as s:
        row = s.get(Evidence, 1)
        assert row.deleted_at is None


def test_retain_days_zero_disables(fresh_db):
    result = reap_evidence(apply=False, retain_days=0)
    assert result["disabled"] is True


def test_permanent_markers_are_specific(fresh_db, monkeypatch):
    """修复建议文本不能触发降级，真正的 import 错误必须触发。"""
    from silver_sentinel import capture as cap

    assert cap._is_permanent_browser_error(
        "浏览器不可用：RuntimeError: 检查 PLAYWRIGHT_BROWSERS_PATH 与 `playwright install chromium`"
    ) is False
    assert cap._is_permanent_browser_error(
        "浏览器不可用：ModuleNotFoundError: No module named 'playwright'"
    ) is True


def test_config_exposes_new_keys(fresh_db):
    pub = runtime_settings.llm_public()["capture"]
    assert "browser_dispose" in pub
    assert "heap_trim" in pub
    assert "evidence_retain_days" in pub
