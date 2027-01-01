"""五段漏斗口径回归（GAP-A-01/02）。

钉死三件事：
1. cold 与 matched 互斥，不得在 screened 里重复扣减；
2. admitted 必须与 matched/duplicated 同源，不能拿多源汇总的 queued 冒充；
3. 多源入池总数仍在 engine.stats.queued 单列，不因修漏斗而丢失。
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from silver_sentinel.api import app
from silver_sentinel.discover import engine as discover_engine


def _stats(**overrides):
    e = discover_engine.get_engine()
    defaults = {
        "seen": 1000,
        "matched": 100,
        "duplicated": 60,
        "cold": 40,
        "queued": 85,          # 含 burst/harvest 等其他源，天然大于主路径
        "domain_admitted": 40, # CT/DNS 主路径同源实际入池
    }
    defaults.update(overrides)
    for k, v in defaults.items():
        setattr(e.stats, k, v)
    return e


def test_funnel_is_monotonic_and_cold_not_double_subtracted(fresh_db, monkeypatch):
    _stats()
    with TestClient(app) as c:
        data = c.get("/api/funnel").json()

    steps = {s["key"]: s["value"] for s in data["steps"]}
    values = [s["value"] for s in data["steps"]]
    assert values == sorted(values, reverse=True), steps
    assert steps["screened"] == steps["deduped"] == 40
    assert steps["deduped"] == steps["matched"] - data["engine"]["stats"]["duplicated"]
    assert steps["admitted"] == 40
    assert steps["admitted"] <= steps["screened"]
    assert data["cold_filtered"] == 40
    assert data["consistency"]["same_source"] is True
    assert data["consistency"]["actual_new_assets_24h"] >= 0
    # 多源入池总数仍完整保留在引擎统计里，不因漏斗同源化而丢失
    assert data["engine"]["stats"]["queued"] == 85


def test_funnel_never_uses_multisource_queued_as_admitted(fresh_db, monkeypatch):
    # 极端场景：其他源贡献大量入池，主路径入池很少
    _stats(seen=500, matched=20, duplicated=15, cold=10, queued=300, domain_admitted=5)
    with TestClient(app) as c:
        data = c.get("/api/funnel").json()

    steps = {s["key"]: s["value"] for s in data["steps"]}
    assert steps["screened"] == 5
    assert steps["admitted"] == 5
    assert steps["admitted"] <= steps["deduped"]
    assert data["engine"]["stats"]["queued"] == 300


def test_domain_admitted_counts_only_main_path_hit_rows(fresh_db, monkeypatch):
    """_persist 只对主路径词根命中分支（funnel_hit=True）的新增资产计数。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.discover.engine import CertObservation

    e = _stats(domain_admitted=0, queued=0)
    obs = CertObservation(
        domain="main-path.cn", all_domains=["main-path.cn"], issuer="",
        not_before="", fingerprint="", log_url="ct_poll", entry_index=1, source="ct_poll",
    )
    rows = [
        (obs, "domain", "main-path.cn", 0.8, ["养老"], "main-path.cn", True),
        (None, "domain", "other-source.cn", 0.5, ["外部"], "other-source.cn", False),
    ]
    with session_scope() as s:
        created = e._persist(s, rows)
    assert created == 2
    assert e.stats.domain_admitted == 1
    assert e.stats.queued == 0  # _flush 才累加 queued，_persist 不碰
