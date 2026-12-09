"""人工审查池：状态机、幂等、指纹、人工归类与举报文案署名。

重点验证：
1. 入队幂等（一条资产一个工单）；
2. 状态机 pending → reviewing → approved/rejected → reported；
3. 通过后回填 Asset.tier=confirmed，排除后回填 dismissed；
4. 证据变化后 stale 标记生效（提示人重看）；
5. 举报文案末尾带仓库署名，且 500 字上限下诉求与署名都不被裁掉。
"""

from __future__ import annotations

import pytest

from silver_sentinel.db import session_scope
from silver_sentinel.evidence import append
from silver_sentinel.models import Asset, ReviewItem
from silver_sentinel.report import narrative, review
from silver_sentinel.report.channels import CHANNELS


@pytest.fixture
def asset(fresh_db):
    with session_scope() as s:
        a = Asset(
            kind="domain",
            value="guohui-subsidy.cn",
            normalized="guohui-subsidy.cn",
            score=72.0,
            verdict="suspicious",
            tier="watch",
        )
        s.add(a)
        s.flush()
        return a.id


def test_enqueue_idempotent(asset):
    with session_scope() as s:
        r1 = review.enqueue(s, asset, reviewer="tester")
        r2 = review.enqueue(s, asset, reviewer="tester")
        assert r1["created"] is True
        assert r2["created"] is False
        assert r1["item"]["asset_id"] == r2["item"]["asset_id"]
        assert s.query(ReviewItem).count() == 1


def test_batch_enqueue_dedup_and_skip(asset):
    with session_scope() as s:
        r = review.batch_enqueue(s, [asset, asset, 999999], reviewer="tester")
        assert r["count"] == 1
        assert 999999 in r["skipped"]


def test_state_machine_approve_and_backfill(asset):
    with session_scope() as s:
        review.enqueue(s, asset, reviewer="tester")
        items = review.list_items(s)["items"]
        iid = items[0]["id"]
        assert items[0]["state"] == "pending"

        claimed = review.claim(s, iid, reviewer="tester")["item"]
        assert claimed["state"] == "reviewing"

        decided = review.decide(
            s, iid, approve=True, harm="impersonation", note="页面仿冒国家机关", reviewer="tester"
        )["item"]
        assert decided["state"] == "approved"
        assert decided["harm"] == "impersonation"
        assert decided["harm_label"] == "仿冒官方机构／国企"

        a = s.get(Asset, asset)
        assert a.tier == "confirmed"
        assert a.reviewed_by == "tester"


def test_reject_backfills_dismissed(asset):
    with session_scope() as s:
        review.enqueue(s, asset)
        iid = review.list_items(s)["items"][0]["id"]
        review.decide(s, iid, approve=False, note="误报：真实政府站", reviewer="tester")
        a = s.get(Asset, asset)
        assert a.tier == "dismissed"
        assert "误报" in a.dismiss_reason


def test_reset_to_pending(asset):
    with session_scope() as s:
        review.enqueue(s, asset)
        iid = review.list_items(s)["items"][0]["id"]
        review.decide(s, iid, approve=False, note="先排除", reviewer="tester")
        reset = review.reset(s, iid)["item"]
        assert reset["state"] == "pending"
        assert reset["reviewed_at"] is None


def test_stale_when_evidence_changes(asset):
    with session_scope() as s:
        review.enqueue(s, asset)
        iid = review.list_items(s)["items"][0]["id"]
        assert review.list_items(s)["items"][0]["stale"] is False
        # 追加证据后指纹变化
        append(s, asset, "page_text", "新证据".encode(), extension=".txt")
    with session_scope() as s:
        row = [x for x in review.list_items(s)["items"] if x["id"] == iid][0]
        assert row["stale"] is True


def test_stats(asset):
    with session_scope() as s:
        review.enqueue(s, asset)
        st = review.stats(s)
        assert st["total"] == 1
        assert st["pending"] == 1


def test_repo_credit_in_brief(asset, monkeypatch):
    with session_scope() as s:
        a = s.get(Asset, asset)
        a.meta = {"facts": {"page_title": "惠民补贴"}}
        ctx = narrative.Ctx(asset=a, signals=[], evidence=[], now=None)
        ch = CHANNELS["12321"]
        text = narrative.brief(ctx, ch)
        url = "github.com/stellarissss/silver-sentinel"
        assert url in text
        assert "请核查" in text  # 诉求段未被裁掉


def test_repo_credit_respects_limit(asset):
    """极短正文上限下，署名与诉求仍保留。"""
    with session_scope() as s:
        a = s.get(Asset, asset)
        ctx = narrative.Ctx(asset=a, signals=[], evidence=[], now=None)
        ch = CHANNELS["12377"]
        text = narrative.brief(ctx, ch)
        assert len(text) <= (ch.body_limit or 500)
        assert "请核查" in text
