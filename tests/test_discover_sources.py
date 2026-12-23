"""发现源健康面板八源埋点与冻结告警回归（RD-05 / RD-14）。

钉死三件事：
1. 8 个源全部输出贡献计数、最后成功、失败原因；
2. 冻结 follower 剔除时发出告警事件，且 followers_frozen 不计已 retired 的源；
3. 成功会清空该源上次的错误，失败不会抹掉累计贡献。
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from silver_sentinel.api import app
from silver_sentinel.discover import engine as de


def test_ops_status_exposes_eight_source_health(fresh_db):
    e = de.get_engine()
    e._source_ok("ct", 12)
    e._source_ok("keywords", 5)
    e._source_fail("harvest", "urlscan 超时")
    e._source_ok("harvest", 2)

    with TestClient(app) as c:
        data = c.get("/api/ops/status").json()

    sources = data["discover"]["sources"]
    assert set(sources) == set(de.SOURCE_NAMES)
    assert sources["ct"]["contributions"] == 12
    assert sources["ct"]["last_success"]
    assert sources["harvest"]["contributions"] == 2
    assert sources["harvest"]["last_error"] == ""  # 成功清空上次错误
    assert sources["harvest"]["failures"] == 1
    assert sources["pivot"]["contributions"] == 0


def test_frozen_followers_exclude_retired(fresh_db, monkeypatch):
    e = de.get_engine()
    old = list(e._followers)

    class _F:
        def __init__(self, url, frozen, retired=False):
            self.url = url
            self.frozen = frozen
            self.retired = retired

        def status(self):
            return {"url": self.url, "frozen": self.frozen, "retired": self.retired}

    e._followers = [
        _F("ct.cloudflare.com/logs/nimbus2026", frozen=True, retired=True),
        _F("ct.cloudflare.com/logs/active", frozen=False),
    ]
    try:
        assert e.status()["followers_frozen"] == 0
        e._followers[1].frozen = True
        assert e.status()["followers_frozen"] == 1
    finally:
        e._followers = old


def test_frozen_follower_emits_alert(fresh_db, monkeypatch):
    e = de.get_engine()
    old = list(e._followers)
    events = []
    monkeypatch.setattr(de, "emit", lambda kind, **kw: events.append((kind, kw)))

    class _F:
        def __init__(self, url):
            self.url = url
            self.frozen = True
            self.retired = False

    e._followers = [_F("ct.cloudflare.com/logs/nimbus2026")]
    logs = iter([[], ["https://ct.cloudflare.com/logs/nimbus2027"]])
    monkeypatch.setattr(e, "_resolve_logs", lambda: next(logs, []))
    waits = iter([False, True])  # 进入一轮冻结检查，随后退出
    monkeypatch.setattr(e._stop, "wait", lambda _s: next(waits))
    try:
        e._ct_manager()
    finally:
        e._followers = old

    assert e._source_health["ct"]["failures"] >= 1
    assert any(k == "discover.follower_frozen" and kw.get("replaced") for k, kw in events)
