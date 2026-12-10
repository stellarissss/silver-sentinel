"""举报草稿工作台（P1/P2）：先生成、人工可编辑、亲自确认发送。

覆盖红线：
1. approved 工单生成全渠道草稿（国内+情报+半自动），零外部副作用；
2. 生成/编辑只落库，绝不发 HTTP；
3. 人工编辑的正文被保留，重新生成不覆盖；恢复默认才回滚；
4. confirm 锁定编辑；undo 才能再改；
5. send 三重门禁：非 ready 拒发、dry-run 不发 HTTP、domestic/semi 永不 POST；
6. force_dry_run 为真时即便配置 live 也不发；
7. 回执登记、P2 只读核验（dry-run 不联网）。
"""

from __future__ import annotations

import json

import pytest

from silver_sentinel.config import settings
from silver_sentinel.db import session_scope
from silver_sentinel.evidence import append
from silver_sentinel.models import (
    Asset,
    DRAFT_DRAFT,
    DRAFT_READY,
    DRAFT_REJECTED,
    DRAFT_SENT,
    GROUP_DOMESTIC,
    GROUP_INTEL,
    GROUP_SEMI,
    ReportWorkDraft,
    ReviewItem,
)
from silver_sentinel.report import drafts, reflow, review


@pytest.fixture
def asset(fresh_db):
    with session_scope() as s:
        a = Asset(
            kind="domain",
            value="https://fake-subsidy.example.cn/claim",
            normalized="fake-subsidy.example.cn",
            score=88.0, verdict="malicious", tier="watch",
            meta={"domain": "fake-subsidy.example.cn", "title": "国家养老补贴申领中心"},
        )
        s.add(a); s.flush()
        aid = a.id
        append(s, aid, "page_text", "点击申领国家养老补贴，填写银行卡和短信验证码".encode(), extension=".txt")
        return aid


@pytest.fixture
def approved_item(asset):
    with session_scope() as s:
        review.enqueue(s, asset, reviewer="tester")
        iid = review.list_items(s)["items"][0]["id"]
        review.claim(s, iid, reviewer="tester")
        # decide 会即时生成草稿
        review.decide(s, iid, approve=True, harm="impersonation", note="仿冒国家补贴", reviewer="tester")
        return iid


def _no_http(monkeypatch):
    """任何试图发 HTTP 的行为都让测试失败。"""
    import requests
    def boom(*a, **k):
        raise AssertionError("此操作不应触发真实 HTTP")
    monkeypatch.setattr(requests, "post", boom)
    monkeypatch.setattr(requests, "get", boom)


def test_approve_generates_all_channel_drafts_no_http(approved_item, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = s.query(ReportWorkDraft).all()
        groups = {r.channel_group for r in rows}
        assert GROUP_DOMESTIC in groups
        assert GROUP_INTEL in groups
        assert GROUP_SEMI in groups
        # 全渠道草稿都从 dry_run 起步
        assert all(r.dry_run for r in rows)
        assert all(r.state == DRAFT_DRAFT for r in rows)


def test_ensure_idempotent_preserves_human_edit(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        code = next(r.code for r in rows if r.channel == "12377")
        drafts.update_draft(s, code, body="我亲手起草的举报正文")
        drafts.ensure_drafts(s, asset, harm_override="impersonation")
        row = s.query(ReportWorkDraft).filter_by(code=code).one()
        assert row.body == "我亲手起草的举报正文"
        # origin 被刷新为机器稿
        assert row.origin_body != row.body


def test_reset_restores_origin(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        code = next(r.code for r in rows if r.channel == "12377")
        origin = next(r.origin_body for r in rows if r.code == code)
        drafts.update_draft(s, code, body="临时修改")
        drafts.reset_draft(s, code)
        row = s.query(ReportWorkDraft).filter_by(code=code).one()
        assert row.body == origin


def test_confirm_locks_edit_and_undo(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        code = rows[0].code
        drafts.confirm_draft(s, code, editor="tester")
        with pytest.raises(ValueError):
            drafts.update_draft(s, code, body="不该改")
        drafts.confirm_draft(s, code, editor="tester", undo=True)
        drafts.update_draft(s, code, body="撤回后可以改")
        assert s.query(ReportWorkDraft).filter_by(code=code).one().body == "撤回后可以改"


def test_send_requires_ready(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        code = rows[0].code
        with pytest.raises(ValueError):
            drafts.send_draft(s, code, force_dry_run=True)


def test_domestic_and_semi_never_post(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        for grp in (GROUP_DOMESTIC, GROUP_SEMI):
            row = next(r for r in rows if r.channel_group == grp)
            drafts.confirm_draft(s, row.code, editor="tester")
            res = drafts.send_draft(s, row.code, force_dry_run=False)
            assert res["mode"] == "manual"
            assert res["state"] == DRAFT_SENT
            assert "entry_url" in res


def test_force_dry_run_never_posts_even_if_live(asset, monkeypatch):
    _no_http(monkeypatch)
    from silver_sentinel import runtime_settings
    # 伪造配置为 live + 凭据齐备
    monkeypatch.setattr(
        runtime_settings, "disclose_config",
        lambda: {"dry_run": False, "mode": "live", "abuse_ready": True,
                 "spam_ready": True, "abusech_key": "k", "spamhaus_key": "k"},
    )
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        # 造一条能通过的 intel 草稿（配家族标签）
        row = next(r for r in rows if r.channel == "threatfox")
        p = json.loads(row.payload)
        p.pop("_skip_reason", None)
        p["malware"] = "apk.fake_family"
        drafts.update_draft(s, row.code, payload=json.dumps(p))
        drafts.confirm_draft(s, row.code, editor="tester")
        res = drafts.send_draft(s, row.code, force_dry_run=True)
        assert res["mode"] == "dry-run"
        assert res["dry_run"] is True


def test_receipt_and_verify_readonly(asset, monkeypatch):
    _no_http(monkeypatch)
    with session_scope() as s:
        rows = drafts.ensure_drafts(s, asset, harm_override="impersonation")
        row = next(r for r in rows if r.channel_group == GROUP_DOMESTIC)
        drafts.confirm_draft(s, row.code, editor="tester")
        drafts.send_draft(s, row.code, force_dry_run=True)
        drafts.register_receipt(s, row.code, receipt="R123")
        assert s.query(ReportWorkDraft).filter_by(code=row.code).one().receipt == "R123"
        # P2 核验 dry-run 不联网
        res = reflow.run_verification(s, code=row.code, dry_run=True)
        assert res["checked"] == 0  # domestic 组不核验
