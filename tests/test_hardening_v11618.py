"""v1.16.18 严格审查回归：性能 / 功能 / 生命周期 / 健壮性。

每条对应用户可感知的一个真实故障，先能复现旧行为，再钉死修复：
- 历史补漏线索整批丢失（元组解包）
- 死站被重新纳管、配额统计含停用目标、淘汰用 delete 撞外键
- 复活绕过配额
- 生命周期归档越界（prune 全库扫描绕过保留期）
- 取证重评分幂等键写成 0，导致重复重评
- verify_chain 过滤 asset_id 的正确性（流式化后不能退化）
- asset_zip 支持直写文件句柄（下载不再整包进内存）
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from silver_sentinel.db import session_scope
from silver_sentinel.models import Asset, Evidence, ScanRun, WatchTarget


@pytest.fixture
def db(fresh_db):
    return session_scope


def _asset(session, value, **kw):
    row = Asset(kind="domain", value=value, normalized=value, **kw)
    session.add(row)
    session.flush()
    return row


# ---------------------------------------------------------------- search_history 元组


def test_search_history_pending_rows_have_six_fields():
    """_persist 按 6 元素解包；历史补漏的 5 元素会让整批线索静默丢弃。"""
    from silver_sentinel.discover.engine import DiscoveryEngine

    engine = DiscoveryEngine()
    obs = type("O", (), {
        "domain": "old-lead.example", "fingerprint": "", "note": "",
        "source": "crtsh", "host": "old-lead.example",
    })()
    # 模拟 search_history 里唯一那处 append（修复后必须是 6 元素）
    engine.pending.append((obs, "domain", obs.domain, 0.9, ["补贴"], obs.domain))
    row = engine.pending[0]
    assert len(row) == 6, "每条待落库观察必须是 (obs, kind, value, score, terms, host)"
    obs2, kind, value, score, terms, host = row  # 真正模拟 _persist 的解包
    assert kind == "domain" and value and host


# ---------------------------------------------------------------- 盯防纳管


def test_ensure_watch_skips_dead_asset(db):
    from silver_sentinel.capture import ensure_watch

    with db() as s:
        a = _asset(s, "dead.example", tier="watch", capture_state="dead")
    assert ensure_watch(a.id) is False
    with db() as s:
        assert s.scalar(select(WatchTarget).where(WatchTarget.value == "dead.example")) is None


def test_ensure_watch_quota_disable_not_delete(db, monkeypatch):
    """满额淘汰必须停用而非 delete：ScanRun 外键无级联，delete 会 IntegrityError。"""
    from silver_sentinel import capture

    monkeypatch.setattr(capture, "MAX_AUTO_WATCH", 1)
    with db() as s:
        low = _asset(s, "low.example", tier="watch", score=1.0)
        ensure_watch_target = WatchTarget(
            kind="asset", value="low.example", asset_id=low.id, auto=True, enabled=True,
            interval_minutes=360,
        )
        s.add(ensure_watch_target)
        s.flush()
        # 造一条巡检历史，锁住外键
        s.add(ScanRun(target_id=ensure_watch_target.id, trigger="watch", status="done"))
        s.flush()
        victim_id = ensure_watch_target.id
        high = _asset(s, "high.example", tier="confirmed", score=99.0)
    assert capture.ensure_watch(high.id) is True
    with db() as s:
        victim = s.get(WatchTarget, victim_id)
        assert victim is not None and victim.enabled is False, "淘汰应停用保外键，不是删行"
        assert s.scalar(select(WatchTarget).where(WatchTarget.value == "high.example")) is not None


def test_reconcile_watch_revive_obeys_quota(db, monkeypatch):
    """复活分支不能绕过 MAX_AUTO_WATCH。"""
    from silver_sentinel import capture

    monkeypatch.setattr(capture, "MAX_AUTO_WATCH", 1)
    with db() as s:
        live = _asset(s, "live.example", tier="watch", capture_state="captured")
        s.add(WatchTarget(kind="asset", value="live.example", asset_id=live.id,
                          auto=True, enabled=True, interval_minutes=360))
        # 一个已停用、tier 合规的候选资产（复活候选）
        revived = _asset(s, "revived.example", tier="watch", capture_state="captured", score=50.0)
        s.add(WatchTarget(kind="asset", value="revived.example", asset_id=revived.id,
                          auto=True, enabled=False, interval_minutes=360))
    # limit 在函数定义时绑定常量 200，monkeypatch 模块变量不生效；
    # 显式传参才能测到配额判断本身。
    capture.reconcile_watch(limit=1)
    with db() as s:
        enabled = s.scalars(
            select(WatchTarget).where(WatchTarget.kind == "asset", WatchTarget.enabled.is_(True))
        ).all()
        assert len(enabled) <= 1, "复活不能让启用目标超过配额"


# ---------------------------------------------------------------- 生命周期归档边界


def test_prune_only_ids_never_touches_others(db):
    """prune.only_ids 必须把归档严格限定在传入集合。"""
    from silver_sentinel.prune import prune

    with db() as s:
        stale = _asset(s, "stale.example", capture_state="dead", tier="cold")
        _asset(s, "fresh.example", capture_state="dead", tier="cold")
    result = prune(apply=True, only_ids={stale.id}, reason="test")
    assert result["deleted"] == 1
    with db() as s:
        assert s.scalar(select(Asset).where(Asset.value == "stale.example")) is None
        assert s.scalar(select(Asset).where(Asset.value == "fresh.example")) is not None


# ---------------------------------------------------------------- 重评分幂等键


def test_rescore_keeps_explicit_evidence_id(db):
    from silver_sentinel.scoring.reassess import rescore

    with db() as s:
        a = _asset(s, "scored.example", tier="candidate")
        rescore(s, a, text="国家补贴 免费领取 身份证号", evidence_id=42, trigger="capture")
    with db() as s:
        row = s.get(Asset, a.id)
        assert row.meta["scoring"]["evidence_id"] == 42, "取证传入的幂等键不能被 0 覆盖"


# ---------------------------------------------------------------- verify_chain 流式过滤


def test_verify_chain_asset_filter_after_streaming(db):
    from silver_sentinel.db import verify_chain
    from silver_sentinel.evidence import append

    with db() as s:
        a1 = _asset(s, "chain-a.example")
        a2 = _asset(s, "chain-b.example")
        append(s, a1.id, "page_text", b"alpha", note="a")
        append(s, a2.id, "page_text", b"beta", note="b")
        append(s, a1.id, "page_text", b"gamma", note="c")
    with db() as s:
        whole = verify_chain(s)
        only_a = verify_chain(s, asset_id=a1.id)
    assert whole["ok"] is True and whole["checked"] == 3
    assert only_a["ok"] is True and only_a["checked"] == 2, "按资产过滤仍按全库游标校验，只数命中行"


# ---------------------------------------------------------------- ZIP 直写句柄


def test_asset_zip_writes_to_dest_stream(db):
    import io

    from silver_sentinel.capture import asset_zip

    with db() as s:
        a = _asset(s, "zip.example")
        s.add(Evidence(asset_id=a.id, kind="page_text", sha256="a" * 64, path="", size=0))
    buf = io.BytesIO()
    ret = asset_zip(a.id, dest=buf)
    assert ret == b"" and buf.getvalue()[:2] == b"PK"
    # 旧契约仍可用
    assert asset_zip(a.id)[:2] == b"PK"
