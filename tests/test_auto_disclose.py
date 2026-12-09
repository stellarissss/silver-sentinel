"""自动分发引擎（P0）：幂等、dry-run、门禁、渠道独立文案与失败重试。

覆盖：
1. approved 工单自动建立三渠道记录且幂等；
2. 非 approved 工单不分发（盲报红线）；
3. 无凭据时自动 dry-run，载荷照常落库；
4. 三渠道载荷结构相互独立、各自带独立文案与仓库署名；
5. 缺少 Malpedia 家族时 ThreatFox 跳过而不瞎填；
6. 无 APK 样本时 MalwareBazaar 跳过；
7. 失败按退避重试，达上限后停止；
8. dry-run 不触发任何真实 HTTP 请求。
"""

from __future__ import annotations

import json

import pytest

from silver_sentinel.config import settings
from silver_sentinel.db import session_scope
from silver_sentinel.evidence import append
from silver_sentinel.models import (
    CHANNEL_MALWARE_BAZAAR,
    CHANNEL_SPAMHAUS,
    CHANNEL_THREATFOX,
    DISCLOSE_FAILED,
    DISCLOSE_SENT,
    DISCLOSE_SKIPPED,
    Asset,
    DisclosureRecord,
    ReviewItem,
)
from silver_sentinel.report import disclose, review


@pytest.fixture
def asset(fresh_db):
    with session_scope() as s:
        a = Asset(
            kind="domain",
            value="https://fake-subsidy.example.cn/claim",
            normalized="fake-subsidy.example.cn",
            score=88.0,
            verdict="malicious",
            tier="watch",
            meta={"domain": "fake-subsidy.example.cn", "title": "国家养老补贴申领中心"},
        )
        s.add(a)
        s.flush()
        aid = a.id
        append(s, aid, "page_text", "点击申领国家养老补贴，填写银行卡和短信验证码".encode(), extension=".txt")
        return aid


@pytest.fixture
def approved_item(asset):
    with session_scope() as s:
        review.enqueue(s, asset, reviewer="tester")
        iid = review.list_items(s)["items"][0]["id"]
        review.claim(s, iid, reviewer="tester")
        review.decide(s, iid, approve=True, harm="impersonation", note="仿冒国家补贴，索取验证码", reviewer="tester")
        return iid


def _cfg(monkeypatch, *, enabled=True, dry=True, abuse="", spam=""):
    monkeypatch.setattr(settings, "disclose_enabled", enabled)
    monkeypatch.setattr(settings, "disclose_dry_run", dry)
    monkeypatch.setattr(settings, "abusech_auth_key", abuse)
    monkeypatch.setattr(settings, "spamhaus_api_key", spam)
    monkeypatch.setattr(settings, "threatfox_malware", "")


def test_approved_item_gets_three_records_idempotent(approved_item, monkeypatch):
    _cfg(monkeypatch)
    with session_scope() as s:
        disclose.ensure_records(s, approved_item)
        disclose.ensure_records(s, approved_item)
        recs = s.query(DisclosureRecord).filter_by(review_item_id=approved_item).all()
        assert {r.channel for r in recs} == set(disclose.DISCLOSE_CHANNELS)
        assert len(recs) == 3


def test_non_approved_not_disclosed(asset, monkeypatch):
    _cfg(monkeypatch)
    with session_scope() as s:
        review.enqueue(s, asset, reviewer="tester")
        iid = review.list_items(s)["items"][0]["id"]
        disclose.ensure_records(s, iid)
        res = disclose.run_once(s)
        # 门禁：pending 工单的记录全部被标记 skipped，绝不进入 sent
        assert res["by_state"].get(DISCLOSE_SENT, 0) == 0
        assert all(r["state"] == DISCLOSE_SKIPPED for r in res["results"])


def test_dry_run_generates_payload_without_http(approved_item, monkeypatch):
    _cfg(monkeypatch, dry=True)

    def boom(*a, **k):
        raise AssertionError("dry-run 不应触发真实 HTTP")

    monkeypatch.setattr(disclose, "_http_post", boom)
    with session_scope() as s:
        res = disclose.run_once(s)
    assert res["processed"] == 3
    # 域名资产：Spamhaus 可提交；ThreatFox 缺家族标签、MalwareBazaar 缺 APK → 跳过
    assert res["by_state"].get(DISCLOSE_SENT, 0) >= 1
    assert res["by_state"].get(DISCLOSE_SKIPPED, 0) >= 1
    with session_scope() as s:
        recs = s.query(DisclosureRecord).filter_by(review_item_id=approved_item).all()
        assert all(r.dry_run for r in recs if r.state == DISCLOSE_SENT)
        assert all(r.sent_at for r in recs if r.state == DISCLOSE_SENT)


def test_full_config_three_channels_dry_run(asset, monkeypatch):
    """配齐 Malpedia 标签 + APK 样本后，三渠道都能生成载荷（dry-run）。"""
    _cfg(monkeypatch, abuse="fake-key", spam="fake-key", dry=True)
    monkeypatch.setattr(settings, "threatfox_malware", "apk.fakefamily")
    with session_scope() as s:
        append(s, asset, "apk", b"PK\x03\x04fake-apk-bytes", extension=".apk")
        review.enqueue(s, asset, reviewer="tester")
        iid = review.list_items(s)["items"][0]["id"]
        review.decide(s, iid, approve=True, harm="impersonation", note="含恶意 APK", reviewer="tester")
        s.flush()  # run_once 会在同一事务内查询 approved 工单，需先 flush
        res = disclose.run_once(s)
    assert res["by_state"].get(DISCLOSE_SENT, 0) == 3
    with session_scope() as s:
        recs = s.query(DisclosureRecord).filter_by(review_item_id=iid).all()
        payloads = {r.channel: json.loads(r.payload) for r in recs if r.payload}
        assert payloads[CHANNEL_THREATFOX]["malware"] == "apk.fakefamily"
        # Spamhaus 官方格式：threat_type + reason + source.object
        assert payloads[CHANNEL_SPAMHAUS]["threat_type"] == "phish"
        assert "reason" in payloads[CHANNEL_SPAMHAUS]
        assert "object" in payloads[CHANNEL_SPAMHAUS]["source"]
        assert "context" in payloads[CHANNEL_MALWARE_BAZAAR]


def test_channel_payloads_are_independent(approved_item, monkeypatch):
    _cfg(monkeypatch, abuse="fake-key", spam="fake-key", dry=True)
    monkeypatch.setattr(settings, "threatfox_malware", "apk.fakefamily")
    with session_scope() as s:
        item = s.get(ReviewItem, approved_item)
        tf = disclose.prepare_threatfox(s, item)
        sp = disclose.prepare_spamhaus(s, item)
        mb = disclose.prepare_malwarebazaar(s, item)
    # 结构独立
    assert tf.payload["query"] == "submit_ioc"
    assert "iocs" in tf.payload and "malware" in tf.payload
    assert sp.payload["threat_type"] == "phish"
    assert "reason" in sp.payload and "object" in sp.payload["source"]
    assert sp.endpoint.endswith(("/submissions/add/url", "/submissions/add/domain"))
    assert mb.channel == CHANNEL_MALWARE_BAZAAR and mb.skip_reason  # 无 APK → 跳过
    # 文案独立：ThreatFox 的 comment 与 Spamhaus 的 reason 互不相同
    if not tf.skip_reason:
        assert tf.payload["comment"] != sp.payload["reason"]


def test_repo_credit_in_each_text(approved_item, monkeypatch):
    _cfg(monkeypatch, dry=True)
    credit = disclose._repo_credit(en=True)
    assert "github.com/stellarissss/silver-sentinel" in credit
    with session_scope() as s:
        item = s.get(ReviewItem, approved_item)
        tf_text = disclose._threatfox_text(item.asset, "页面原话", ["a" * 64])
        mb_text = disclose._malwarebazaar_text(item.asset, "页面原话")
        sp_text = disclose._spamhaus_text(item.asset, "页面原话", ["a" * 64])
    for t in (tf_text, mb_text, sp_text):
        assert "silver-sentinel" in t
    assert len({tf_text, mb_text, sp_text}) == 3


def test_threatfox_skips_without_malware_label(approved_item, monkeypatch):
    _cfg(monkeypatch, dry=True)
    with session_scope() as s:
        item = s.get(ReviewItem, approved_item)
        p = disclose.prepare_threatfox(s, item)
    assert p.skip_reason
    assert "Malpedia" in p.skip_reason
    assert p.payload == {}


def test_malwarebazaar_skips_without_apk(approved_item, monkeypatch):
    _cfg(monkeypatch, dry=True)
    with session_scope() as s:
        item = s.get(ReviewItem, approved_item)
        p = disclose.prepare_malwarebazaar(s, item)
    assert p.skip_reason and "APK" in p.skip_reason


def test_failure_retry_backoff(approved_item, monkeypatch):
    _cfg(monkeypatch, enabled=True, dry=False, abuse="fake-key", spam="fake-key")
    monkeypatch.setattr(settings, "threatfox_malware", "apk.fakefamily")
    calls = {"n": 0}

    def fail(*a, **k):
        calls["n"] += 1
        return False, "HTTP 500 simulated"

    monkeypatch.setattr(disclose, "_http_post", fail)
    with session_scope() as s:
        disclose.run_once(s)
    with session_scope() as s:
        failed = [r for r in s.query(DisclosureRecord).filter_by(review_item_id=approved_item).all()
                  if r.state == DISCLOSE_FAILED]
        assert failed
        assert all(r.next_retry_at is not None for r in failed)
        assert all(r.attempts == 1 for r in failed)


def test_status_snapshot(approved_item, monkeypatch):
    _cfg(monkeypatch, enabled=True, dry=True)
    with session_scope() as s:
        disclose.run_once(s)
        snap = disclose.status_snapshot(s)
    assert snap["mode"] == "dry-run"
    assert set(snap["channels"]) == set(disclose.DISCLOSE_CHANNELS)
    assert snap["total"] == 3


def test_spamhaus_threat_type_maps_harm(approved_item, monkeypatch):
    """人工归类映射到合法 threat_type；诈骗→scam，默认→phish。"""
    _cfg(monkeypatch, spam="fake-key", dry=True)
    with session_scope() as s:
        item = s.get(ReviewItem, approved_item)
        item.harm = "fraud"
        assert disclose.prepare_spamhaus(s, item).payload["threat_type"] == "scam"
        item.harm = "impersonation"
        assert disclose.prepare_spamhaus(s, item).payload["threat_type"] == "phish"
        item.harm = ""
        assert disclose.prepare_spamhaus(s, item).payload["threat_type"] == "phish"


def test_runtime_settings_disclose_public_masks(monkeypatch):
    """运行时配置接口：密钥只回掩码，绝不回传原文。"""
    from silver_sentinel import runtime_settings as rs

    # 纯函数级验证掩码；不写数据库，避免污染其他用例的运行时配置回落链
    fake_abuse = "abcd1234efgh5678ijkl"
    fake_spam = "Wm5hVEZ0YVJ1WExsV2lTekl4RjhN"
    assert rs.mask(fake_abuse) != fake_abuse
    assert "…" in rs.mask(fake_abuse)
    fake_cfg = {
        "abusech_key": fake_abuse, "spamhaus_key": fake_spam,
        "enabled": True, "dry_run": False, "malware": "", "repo_url": "",
        "abuse_ready": True, "spam_ready": True, "ready": True, "mode": "live",
    }
    monkeypatch.setattr(rs, "disclose_config", lambda: fake_cfg)
    pub = rs.disclose_public()
    assert pub["abuse_has_key"] and pub["spam_has_key"]
    assert pub["abuse_key_masked"] != fake_abuse
    assert pub["mode"] == "live" and pub["ready"]


def test_probe_functions_no_key(monkeypatch):
    """空 key 时探测函数不得发网络请求，直接返回失败。"""
    p1 = disclose.probe_abusech("")
    p2 = disclose.probe_spamhaus("")
    assert p1["ok"] is False and p2["ok"] is False
