"""证据计数指纹缓存：折叠视图跳转慢的根治回归。

生产事故（v1.16.22）：/api/assets 折叠分支每次都对 5.7 万行 evidence
做 `GROUP BY asset_id` 全表聚合（实测 6.8~16.9s），而 collapse=0 仅
0.115s。线索库跳转因此卡十几秒。修复用指纹缓存，证据表没变就复用结果。

这里锁死三条不变量：
1. 同一份数据连续读取走缓存，不重复跑 GROUP BY；
2. 新增证据后指纹变化，自动重算，计数不陈旧；
3. 软删证据同样触发失效，折叠/非折叠口径一致。
"""

from __future__ import annotations

from datetime import datetime

from fastapi.testclient import TestClient

from silver_sentinel.api import app
from silver_sentinel.db import get_evidence_counts, session_scope
from silver_sentinel.models import Asset, Evidence


def _seed_asset(value: str = "solo.example", *, group: bool = False):
    with session_scope() as s:
        a = Asset(
            kind="domain", value=value, normalized=value,
            score=92.0, confidence=0.92, verdict="high_risk", tier="watch",
            capture_state="captured",
            group_key="cert:deadbeef" if group else None,
        )
        s.add(a)
        s.flush()
        return a.id


def _add_evidence(asset_id: int, tag: int, *, soft_deleted: bool = False):
    with session_scope() as s:
        s.add(Evidence(
            asset_id=asset_id, kind="page_text", sha256=f"{tag:064x}",
            deleted_at=datetime(2026, 1, 1) if soft_deleted else None,
        ))


def _count(data: dict, value: str) -> int | None:
    for item in data["items"]:
        if item["value"] == value:
            return item["evidence_count"]
    return None


def test_repeated_reads_hit_cache(fresh_db, monkeypatch):
    """数据未变时第二次读取不再触发 GROUP BY。"""
    aid = _seed_asset()
    _add_evidence(aid, 1)
    _add_evidence(aid, 2)

    with session_scope() as s:
        first = get_evidence_counts(s)
    assert first[aid] == 2

    # 把底层 GROUP BY 换成炸弹：若第二次真的重算会抛错
    import silver_sentinel.db as dbmod

    real_select = dbmod.select

    def boom(*a, **k):
        raise AssertionError("数据未变却重跑了全表 GROUP BY")

    monkeypatch.setattr(dbmod, "select", boom)

    with session_scope() as s:
        second = get_evidence_counts(s)
    assert second[aid] == 2
    monkeypatch.setattr(dbmod, "select", real_select)


def test_new_evidence_invalidates_cache(fresh_db):
    """新增证据改变指纹，计数必须跟着更新。"""
    aid = _seed_asset()
    _add_evidence(aid, 1)

    with TestClient(app) as c:
        assert _count(c.get("/api/assets", params={"collapse": "1"}).json(), "solo.example") == 1
        _add_evidence(aid, 2)
        after = _count(c.get("/api/assets", params={"collapse": "1"}).json(), "solo.example")
    assert after == 2, "新增证据后计数仍是旧值，缓存没有失效"


def test_soft_delete_invalidates_cache(fresh_db):
    """软删改变指纹第三项；折叠/非折叠口径一致。"""
    aid = _seed_asset()
    _add_evidence(aid, 1)
    _add_evidence(aid, 2, soft_deleted=True)

    with TestClient(app) as c:
        folded = c.get("/api/assets", params={"collapse": "1"}).json()
        plain = c.get("/api/assets", params={"collapse": "0"}).json()
    assert _count(folded, "solo.example") == 1
    assert _count(plain, "solo.example") == 1


def test_grouped_rows_still_counted(fresh_db):
    """折叠分组行的成员证据数走同一条缓存路径，不能丢。"""
    aid = _seed_asset(group=True)
    _add_evidence(aid, 7)
    _add_evidence(aid, 8)
    _add_evidence(aid, 9)

    with TestClient(app) as c:
        data = c.get("/api/assets", params={"collapse": "1"}).json()
    # 同证书组 3 条成员不折叠为一行，但每行的 evidence_count 都要对
    assert _count(data, "solo.example") == 3
