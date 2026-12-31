"""ARC-01 独立发现源进程 + SQLite 持久化队列 + 故障注入回归。

钉死五件事：
1. 8 源统一 Source 契约并全部在注册表；新增插件源无需改 engine 主流程；
2. SQLite 队列持久化、租约领取/确认、观测流游标订阅、心跳与清理；
3. 主进程 supervisor 拉起 8 个独立进程，看门狗在进程退出后重启；
4. 杀源进程注入后，主服务与其余源持续产出，被杀源获得新 pid；
5. DiscoverEngine 对外契约与漏斗口径保持，主进程唯一写业务库。
"""

from __future__ import annotations

import os
import threading
import time

import pytest

from silver_sentinel.discover import engine as de
from silver_sentinel.discover import supervisor as sup
from silver_sentinel.discover.queue import (
    OBS_CONSUMERS,
    QUEUE_KIND_CERT_OBS,
    QUEUE_KIND_SHAPE_OFFER,
    DiscoveryQueue,
)
from silver_sentinel.discover.sources import Source, SourceContext, register_builtin_sources, registry


def _wait_until(predicate, timeout=12.0, interval=0.15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def test_registry_has_eight_sources_and_plugin_extension(fresh_db):
    register_builtin_sources()
    assert set(registry.names()) == set(de.SOURCE_NAMES)

    @registry.register
    class CustomProbeSource(Source):
        name = "custom_probe"
        description = "插件源测试"

        def run(self) -> None:
            self.heartbeat(started=True)
            self.emit({"op": "candidate", "value": "plugin.cn", "dedupe_key": "plugin:cn"})

    try:
        assert registry.get("custom_probe") is CustomProbeSource
        q = DiscoveryQueue()
        ctx = SourceContext(name="custom_probe", queue=q)
        src = registry.create("custom_probe", ctx)
        assert src.health()["name"] == "custom_probe"
        assert issubclass(CustomProbeSource, Source)
        # payload.kind 是资产类型，队列 kind 必须是 candidate，否则主进程漏领
        src.emit({"op": "candidate", "kind": "domain", "value": "plugin.cn"})
        claimed = q.claim(consumer="main", limit=10)
        assert len(claimed) == 1 and claimed[0]["payload"]["kind"] == "domain"
        q.ack([claimed[0]["id"]])
    finally:
        registry._factories.pop("custom_probe", None)


def test_sqlite_queue_persistence_lease_and_cursors(fresh_db):
    q = DiscoveryQueue()
    qid = q.enqueue(source="ct", payload={"op": "candidate", "value": "a.cn", "dedupe_key": "k1"})
    assert q.stats()["candidates"]["pending"] == 1

    claimed = q.claim(consumer="main", limit=10)
    assert [c["id"] for c in claimed] == [qid]
    # 租约未超时前不重复领取
    assert q.claim(consumer="main", limit=10) == []
    # 模拟主进程崩溃：租约过期后线索回到 pending，不丢
    from datetime import timedelta

    from silver_sentinel.db import session_scope
    from silver_sentinel.domain import utcnow
    from silver_sentinel.models import DiscoverQueueItem

    with session_scope() as s:
        row = s.get(DiscoverQueueItem, qid)
        row.claimed_at = utcnow() - timedelta(seconds=300)
    assert [c["id"] for c in q.claim(consumer="main", limit=10)] == [qid]
    q.ack([qid])
    assert q.stats()["candidates"]["done"] == 1

    obs1 = q.enqueue(kind=QUEUE_KIND_CERT_OBS, source="ct", consumer="", payload={"domain": "x.cn"})
    obs2 = q.enqueue(kind=QUEUE_KIND_CERT_OBS, source="ct", consumer="", payload={"domain": "y.cn"})
    assert [i for i, _ in q.observations_after(consumer="keywords", last_id=0)] == [obs1, obs2]
    q.advance_cursor("keywords", obs1)
    q.advance_cursor("burst", obs1)
    q.advance_cursor("morph", obs1)
    assert [i for i, _ in q.observations_after(consumer="keywords", last_id=obs1)] == [obs2]

    offer_id = q.enqueue(kind=QUEUE_KIND_SHAPE_OFFER, source="keywords", consumer="morph", payload={"host": "z.cn"})
    offers = q.claim(consumer="morph", kinds=(QUEUE_KIND_SHAPE_OFFER,))
    assert [o["id"] for o in offers] == [offer_id]
    q.ack([offer_id])

    q.heartbeat("ct", pid=1234, contributions=7, started=True)
    st = q.source_state("ct")
    assert st["alive"] and st["pid"] == 1234 and st["contributions"] == 7
    q.note_restart("ct")
    assert q.source_state("ct")["restarts"] == 1
    q.mark_dead("ct", "测试停止")
    assert not q.source_state("ct")["alive"]
    q.advance_cursor("keywords", obs2)
    q.advance_cursor("burst", obs2)
    q.advance_cursor("morph", obs2)
    pruned = q.prune(done_age_hours=0.0)
    assert pruned["candidates"] >= 1
    assert pruned["observations"] == 2


def test_supervisor_kill_source_injection_and_watchdog_restart(fresh_db, monkeypatch):
    monkeypatch.setattr(sup, "WATCHDOG_INTERVAL", 0.4)
    q = DiscoveryQueue()
    supv = sup.SourceSupervisor(
        sources=de.SOURCE_NAMES,
        worker_module="tests.source_probe_worker",
        queue=q,
    )
    try:
        supv.start()
        assert _wait_until(lambda: all(s["alive"] for s in supv.status().values()), timeout=10)
        pids = {name: st["pid"] for name, st in supv.status().items()}
        assert len(pids) == 8 and len(set(pids.values())) == 8
        assert all(pid > 0 for pid in pids.values())

        # 等所有源至少产出一条候选，验证主进程可持续消费
        assert _wait_until(lambda: q.stats()["candidates"]["pending"] >= 8, timeout=10)
        before = q.stats()["candidates"]["pending"]

        # 故障注入：按进程组杀掉 ct，其余 7 源与主进程队列不受影响
        killed = supv.inject_kill("ct")
        assert killed == pids["ct"]
        assert _wait_until(lambda: q.stats()["candidates"]["pending"] > before, timeout=8)
        assert all(supv.status()[n]["alive"] for n in de.SOURCE_NAMES if n != "ct")

        # 看门狗为被杀源拉起新进程（pid 变化，重启计数 +1）
        assert _wait_until(lambda: supv.status()["ct"]["alive"], timeout=10)
        new_pid = supv.status()["ct"]["pid"]
        assert new_pid != pids["ct"]
        assert supv.status()["ct"]["restarts"] >= 1
        assert all(supv.status()[n]["alive"] for n in de.SOURCE_NAMES)
    finally:
        supv.stop()
        # 无孤儿进程组
        for pid in pids.values():
            with pytest.raises(ProcessLookupError):
                os.killpg(pid, 0)


def test_heartbeat_thread_keeps_waiting_source_alive(fresh_db, monkeypatch):
    """长周期等待的源由独立心跳线程报活，看门狗不得误判僵死重启。"""
    q = DiscoveryQueue()
    stop = threading.Event()
    ctx = SourceContext(name="harvest", queue=q, stop=stop, heartbeat_interval=0.15)

    original = registry.get("harvest")

    @registry.register
    class WaitingSource(Source):
        name = "harvest"

        def run(self) -> None:
            self.heartbeat(started=True)
            self.ctx.wait(60)

    try:
        src = registry.create("harvest", ctx)
        ctx.start_heartbeat(src)
        src.heartbeat(started=True)
        first = q.source_state("harvest")["heartbeat_epoch"]
        assert _wait_until(lambda: q.source_state("harvest")["heartbeat_epoch"] > first, timeout=3)
        assert q.source_state("harvest")["alive"]

        supv = sup.SourceSupervisor(sources=("harvest",), queue=q)
        supv._procs["harvest"] = type("P", (), {"poll": lambda self: None, "pid": 99999})()
        supv._tick()
        assert supv.status()["harvest"]["restarts"] == 0
    finally:
        stop.set()
        if original is not None:
            registry._factories["harvest"] = original


def test_low_frequency_source_sleeps_and_reschedules(fresh_db, monkeypatch):
    """低频源正常退出按周期休眠调度，不判故障重启，控制常驻内存。"""
    from silver_sentinel.discover import source_impls

    assert source_impls.MorphSource.cycle_seconds > 0
    assert source_impls.HarvestSource.cycle_seconds > 0
    assert source_impls.IPPoolSource.cycle_seconds > 0
    assert source_impls.PivotSource.cycle_seconds > 0
    assert "morph" not in OBS_CONSUMERS

    q = DiscoveryQueue()
    supv = sup.SourceSupervisor(sources=("harvest",), queue=q)

    class DoneProc:
        returncode = 0

        def __init__(self, pid: int) -> None:
            self.pid = pid

        def poll(self) -> int:
            return 0

    supv._procs["harvest"] = DoneProc(12345)
    supv._tick()
    assert "harvest" in supv._next_start
    assert supv.status()["harvest"]["sleeping"]
    assert supv.status()["harvest"]["restarts"] == 0

    spawned: list[str] = []
    monkeypatch.setattr(supv, "_spawn", lambda name: spawned.append(name))
    supv._next_start["harvest"] -= 10000.0
    supv._tick()
    assert spawned == ["harvest"]


def test_dns_cache_sqlite_backend_and_streaming_migration(fresh_db):
    """DNS 缓存 SQLite 化：点查/反查正确，旧 json 一次性流式迁移。"""
    import json
    import time

    from silver_sentinel.discover.dnsprobe import DNSCache, ProbeResult

    legacy = fresh_db / "dns_cache.json"
    legacy.write_text(
        json.dumps(
            {
                "a.cn": {"exists": True, "a": ["1.2.3.4"], "ns": [], "cname": "", "error": "", "ts": time.time()},
                "b.cn": {"exists": True, "a": ["5.6.7.8"], "ns": [], "cname": "", "error": "", "ts": time.time()},
            }
        ),
        encoding="utf-8",
    )
    cache = DNSCache(legacy)
    assert cache.db_path.suffix == ".sqlite3"
    assert len(cache) == 2
    assert cache.get("a.cn").a_records == ["1.2.3.4"]
    assert cache.reverse("1.2.3.4") == ["a.cn"]

    cache.put(ProbeResult("a.cn", True, ["9.9.9.9"], [], "", ""))
    assert cache.reverse("1.2.3.4") == []
    assert cache.reverse("9.9.9.9") == ["a.cn"]

    # 再实例化一次不再重复迁移，且读取到最新状态
    cache2 = DNSCache(legacy)
    assert cache2.get("a.cn").a_records == ["9.9.9.9"]
    assert len(cache2) == 2


def test_engine_consumes_queue_with_funnel_accounting(fresh_db):
    """主进程消费队列时保持 matched/duplicated/domain_admitted 同源口径。"""
    e = de.get_engine()
    q = e._queue
    q.enqueue(source="ct", payload={"op": "metric", "metrics": {"seen": 10, "matched": 3}, "source": "ct"})
    q.enqueue(
        source="keywords",
        payload={
            "op": "candidate", "obs": None, "kind": "domain", "value": "fast.cn",
            "score": 0.8, "terms": ["养老"], "host": "fast.cn", "fast_screen": True,
            "dedupe_key": "fast.cn", "source": "ct_poll",
        },
    )
    q.enqueue(
        source="keywords",
        payload={
            "op": "candidate", "obs": None, "kind": "domain", "value": "fast.cn",
            "score": 0.8, "terms": ["养老"], "host": "fast.cn", "fast_screen": True,
            "dedupe_key": "fast.cn", "source": "ct_poll",
        },
    )
    q.enqueue(
        source="harvest",
        payload={
            "op": "candidate", "obs": None, "kind": "domain", "value": "external.cn",
            "score": 0.7, "terms": ["urlscan"], "host": "external.cn", "fast_screen": False,
            "dedupe_key": "external.cn", "source": "harvest",
        },
    )
    items = q.claim(consumer="main", limit=10)
    for it in items:
        e._consume_queue_item(it["source"], it["payload"])
    q.ack([it["id"] for it in items])
    e._flush(force=True)
    assert e.stats.seen == 10
    assert e.stats.matched == 3
    assert e.stats.duplicated == 1
    assert e.stats.domain_admitted == 1
    assert e.stats.queued == 2
    st = e.status()
    assert "supervisor" in st and "queue" in st and "sources" in st
    assert set(st["sources"]) == set(de.SOURCE_NAMES)
