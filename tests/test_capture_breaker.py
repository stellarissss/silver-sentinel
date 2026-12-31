"""取证主线程死锁止血与执行器故障分型回归（GAP-C-01 / GAP-C-02）。

- 10 分钟内重建线程池达 5 次即熔断，暂停新取证 30 分钟后半开试探；
- 执行器卡死（executor_stall）不得按目标站故障冷藏 48 小时。
"""

from __future__ import annotations

from silver_sentinel import capture as cap
from silver_sentinel.capture import enqueue, run_batch
from silver_sentinel.db import init_db, session_scope
from silver_sentinel.domain import utcnow
from silver_sentinel.models import TIER_CANDIDATE, Asset, CaptureTask


def test_pool_reset_breaker_opens_and_half_opens(fresh_db, monkeypatch):
    init_db()
    clock = [1000.0]
    monkeypatch.setattr(cap.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(cap, "_POOL_RESET_TIMES", [])
    monkeypatch.setattr(cap, "_CAPTURE_BREAKER_UNTIL", 0.0)
    monkeypatch.setattr(cap, "_CAPTURE_HALF_OPEN", False)
    events = []
    monkeypatch.setattr(cap, "emit", lambda kind, **kw: events.append((kind, kw)))

    for _ in range(cap._POOL_RESET_LIMIT):
        cap._record_pool_reset()
    assert any(k == "capture.pool_reset_circuit_open" for k, _ in events)

    spawned = []
    monkeypatch.setattr(cap, "_build_capture_spec", lambda aid: {
        "asset_id": aid, "kind": "domain", "value": "x.cn", "tier": "watch", "meta": {},
    })
    monkeypatch.setattr(cap.subprocess, "Popen", lambda *a, **kw: spawned.append(1))
    result = cap.capture_asset(1)
    assert result["ok"] is False
    assert not spawned, "熔断期间不得再拉起取证子进程"

    clock[0] += cap._CAPTURE_BREAKER_COOLDOWN + 1
    monkeypatch.setattr(cap.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should spawn")))
    try:
        cap.capture_asset(1)
    except AssertionError:
        pass  # 半开已放行到启动子进程
    else:
        raise AssertionError("半开未放行试探")


def test_executor_stall_is_not_target_dead_48h(fresh_db, monkeypatch):
    init_db()
    with session_scope() as s:
        a = Asset(kind="domain", value="stall-target.cn", normalized="stall-target.cn",
                  tier=TIER_CANDIDATE, capture_state="pending")
        s.add(a)
        s.flush()
        aid = a.id
    assert enqueue(aid, reason="manual") is True

    monkeypatch.setattr(
        cap, "capture_asset",
        lambda _aid: {"ok": False, "executor_stall": True, "reason": "取证超时，已重建执行线程"},
    )
    run_batch(limit=1)

    with session_scope() as s:
        asset = s.get(Asset, aid)
        task = s.scalars(__import__("sqlalchemy").select(CaptureTask).where(CaptureTask.asset_id == aid)).first()
    assert asset.capture_state != "dead"
    assert asset.capture_retry_at is None or asset.capture_retry_at <= utcnow() + __import__("datetime").timedelta(minutes=15)
    assert task.state != "done"
