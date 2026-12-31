"""分层质量门禁回归（RD-20 / RD-41，G1 出口）。

钉死四件事：
1. 200 条标注集结构与基线哈希锁定，三层指标可复现；
2. 人为劣化规则/分级/证据时，对应层确实失败（不是摆设）；
3. 基线缺失或标注集被篡改时明确报错，不静默跳过；
4. 人工抽检分歧率如实记录，未抽检时显式 pending。
"""

from __future__ import annotations

import json
import shutil
import types
from pathlib import Path

import pytest

from silver_sentinel import quality_gate as qg
from silver_sentinel.scoring import engine as scoring_engine

REAL_QUALITY_DIR = Path(__file__).resolve().parents[1] / "data" / "quality"


@pytest.fixture
def quality_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SILVER_QUALITY_DIR", str(tmp_path))
    shutil.copy2(REAL_QUALITY_DIR / "labeled_200.jsonl", tmp_path / "labeled_200.jsonl")
    shutil.copy2(REAL_QUALITY_DIR / "baseline.json", tmp_path / "baseline.json")
    return tmp_path


def _subset(rows, n=40):
    return rows[: n // 2] + rows[-n // 2 :]


def test_labeled_set_and_baseline_are_locked(quality_env):
    rows = qg.load_samples()
    assert len(rows) == 200
    assert sum(1 for r in rows if r["label"] == "positive") == 100
    baseline = qg.load_baseline()
    assert baseline is not None
    assert baseline["labeled_sha256"] == qg.sha256_file(quality_env / "labeled_200.jsonl")
    report = qg.check(rows)
    assert report["ok"], report["failures"]
    for layer in ("discovery", "scoring", "disposition"):
        assert layer in report["layers"]
    assert report["layers"]["discovery"]["recall"] >= baseline["layers"]["discovery"]["recall"] - 1e-9
    assert report["layers"]["scoring"]["auc"] >= baseline["layers"]["scoring"]["auc"] - 1e-9


def test_degrading_scoring_rules_fails_scoring_layer(quality_env):
    rows = qg.load_samples()
    metrics = qg.compute_metrics(rows)
    assert metrics["layers"]["scoring"]["verdict_agreement"] > 0.8

    def broken_assess(facts, text=""):  # noqa: ARG001 模拟规则被清空
        return types.SimpleNamespace(score=0.0, verdict="low", signals=[])

    degraded = qg.compute_metrics(rows, assess_fn=broken_assess)
    assert degraded["layers"]["scoring"]["verdict_agreement"] == 0.0
    assert degraded["layers"]["scoring"]["auc"] == 0.5
    assert degraded["layers"]["scoring"]["verdict_agreement"] < metrics["layers"]["scoring"]["verdict_agreement"]

    # 抬高 high_risk 阈值会把 high_risk 悄悄降成 suspicious；
    # 若只判「可疑及以上」，这类劣化会被漏检，必须按分数应得档位精确检出。
    from dataclasses import replace

    rs = replace(
        scoring_engine.get_ruleset(),
        thresholds={**scoring_engine.get_ruleset().thresholds, "high_risk": 99.0},
    )
    raised = qg.compute_metrics(
        rows, assess_fn=lambda facts, text="": scoring_engine.assess(facts, text, ruleset=rs)
    )
    assert raised["layers"]["scoring"]["verdict_agreement"] < metrics["layers"]["scoring"]["verdict_agreement"]


def test_degrading_discovery_tiers_fails_discovery_layer(quality_env):
    rows = _subset(qg.load_samples())
    metrics = qg.compute_metrics(rows)
    assert metrics["layers"]["discovery"]["recall"] > 0.9

    def broken_decide(asset, *, facts=None, verdict=None):  # noqa: ARG001 模拟全部降冷存
        return types.SimpleNamespace(tier="cold", reasons=[], urgent=False)

    degraded = qg.compute_metrics(rows, decide_fn=broken_decide)
    assert degraded["layers"]["discovery"]["recall"] == 0.0
    assert degraded["layers"]["discovery"]["category_coverage"] == 0.0
    assert degraded["layers"]["discovery"]["recall"] < metrics["layers"]["discovery"]["recall"]


def test_degrading_evidence_or_confirm_gate_hits_redlines(quality_env):
    rows = _subset(qg.load_samples())
    rows = [dict(r, evidence_sha256="") for r in rows]
    degraded = qg.compute_metrics(rows)
    assert "硬红线 evidence_rate" in "；".join(degraded["redline_failures"])

    def machine_confirmed(facts, text=""):  # noqa: ARG001 模拟评分器自行授予 confirmed
        return types.SimpleNamespace(
            score=95.0, verdict="confirmed",
            signals=[types.SimpleNamespace(rule_id="X")],
        )

    overreached = qg.compute_metrics(rows, assess_fn=machine_confirmed)
    assert overreached["redlines"]["machine_confirmed_rate"] > 0.0
    assert any("machine_confirmed_rate" in f for f in overreached["redline_failures"])


def test_missing_baseline_or_tampered_labeled_set_fails_explicitly(quality_env):
    (quality_env / "baseline.json").unlink()
    report = qg.check()
    assert not report["ok"]
    assert any("基线缺失" in f for f in report["failures"])

    qg.init_baseline()
    rows = qg.load_samples()
    rows[0] = dict(rows[0], category="tampered")
    with (quality_env / "labeled_200.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({**rows[0], "id": "Q999"}, ensure_ascii=False) + "\n")
    with pytest.raises(ValueError, match="200 条"):
        qg.load_samples()


def test_review_disagreement_is_recorded_and_pending_by_default(quality_env):
    assert qg.review_status()["status"] == "pending"
    assert qg.review_status()["disagreement_rate"] is None
    entry = qg.record_review(["Q001", "Q002", "Q003"], ["Q002"])
    assert entry["disagreement_rate"] == pytest.approx(0.3333)
    assert qg.review_status()["status"] == "recorded"
    assert qg.review_status()["checked_count"] == 3
    assert qg.review_status()["disagreement_rate"] == pytest.approx(0.3333)


def test_audit_detects_contradiction_and_template_overflow(quality_env):
    rows = qg.load_samples()
    clean = qg.audit_samples(rows)
    assert clean["ok"], clean["findings"]

    bad = [dict(r) for r in rows]
    bad[0] = dict(bad[0], label="negative",
                  facts={**bad[0]["facts"], "claim": {"verdict": "fake_site_id"}})
    bad[1] = dict(bad[1], evidence_sha256="")
    bad[2] = dict(bad[2], value="not a host")
    for i in range(3, 8):
        bad[i] = dict(bad[i], text="重复模板内容 " * 5)
    result = qg.audit_samples(bad, max_template_repeats=3)
    assert not result["ok"]
    rules = {f["rule"] for f in result["findings"]}
    assert {"claim_contradiction", "missing_evidence", "invalid_value", "template_overflow"} <= rules


def test_checklist_marks_40_priority_samples(quality_env):
    path = qg.build_checklist()
    text = path.read_text(encoding="utf-8")
    assert text.count("| ★ |") == 40
    assert "Q001" in text and "Q200" in text
    assert "不提供可点链接" in text


def test_gate_carriers_exist_and_call_gate_script():
    root = REAL_QUALITY_DIR.parents[1]
    check_sh = root / "gates" / "check_gates.sh"
    install_sh = root / "tools" / "install-gates.sh"
    push_sh = root / "deploy" / "push.sh"
    install_remote = root / "deploy" / "install.sh"
    assert "gates/check_gates.sh" in check_sh.read_text(encoding="utf-8")
    assert "quality-gate check" in check_sh.read_text(encoding="utf-8")
    assert "gates/check_gates.sh" in install_sh.read_text(encoding="utf-8")
    assert "gates/check_gates.sh" in push_sh.read_text(encoding="utf-8")
    assert "quality-gate check" in install_remote.read_text(encoding="utf-8")
