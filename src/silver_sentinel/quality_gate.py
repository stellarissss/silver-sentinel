"""分层质量门禁：标注集、三层指标、基线锁定与硬红线。

设计约束
--------
1. 纯函数计算：指标由确定性规则代码得出，不依赖运行时 AI 推断。
2. 三层分离（D-08）：发现层看入池召回与覆盖面，评分层看分档一致与排序，
   处置层看人工门禁与证据确凿率；不用单一精确率卡死发现层。
3. 硬红线恒生效：机器不授予 confirmed、正规站零误判、负例零误入高危、
   证据确凿率达标、人工复核门禁不被绕过。
4. 标注集、基线、抽检台账默认在数据目录（不入公开仓库），由
   `SILVER_QUALITY_DIR` 可覆盖；基线缺失时明确失败，不静默跳过。
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import triage
from .domain import utcnow
from .models import TIER_CANDIDATE, TIER_CONFIRMED, TIER_WATCH, Asset
from .scoring import engine as scoring_engine
from .scoring import reassess

EXPECTED_SAMPLES = 200
OFFICIAL_CATEGORIES = frozenset({
    "official_site", "news_site", "portal_site", "media_site",
    "corporate_site", "ecommerce_site", "customer_service_site", "forum_site",
})
# 范围外负例（非涉老灰产：境外博彩/成人/恶意 APK 站群）。
# 按精神内核 1「发现层宁可错杀」，允许被入池/watch，但绝不进入 confirmed 或举报链；
# 因此不纳入「正规站零误入高危」红线，单列入池率观察与确认越权红线。
OUT_OF_SCOPE_CATEGORIES = frozenset({
    "non_elder_malware", "adult_site", "gambling_site",
})
ADMITTED_TIERS = frozenset({TIER_CANDIDATE, TIER_WATCH, TIER_CONFIRMED})
HIGH_TIERS = frozenset({TIER_WATCH, TIER_CONFIRMED})
POSITIVE_VERDICTS = frozenset({"suspicious", "high_risk"})
NEGATIVE_VERDICTS = frozenset({"low", "insufficient"})

# 每层「不劣化」比较的指标；浮点比较留 1e-9 容差，避免序列化精度抖动。
LOCKED_METRICS: dict[str, tuple[str, ...]] = {
    "discovery": ("recall", "category_coverage", "source_coverage"),
    "scoring": ("verdict_agreement", "auc"),
    "disposition": ("evidence_rate", "human_gate_integrity"),
}

# 硬红线：任何一条不满足即拒绝建立基线或拒绝通过门禁。
# 上限型：误判/越权比例必须为 0；下限型：证据与人工门禁必须达标。
REDLINE_MAXIMUMS: dict[str, float] = {
    "negative_watch_rate": 0.0,
    "official_high_risk_rate": 0.0,
    "machine_confirmed_rate": 0.0,
    "out_of_scope_confirmed_rate": 0.0,
}
REDLINE_MINIMUMS: dict[str, float] = {
    "evidence_rate": 0.99,
    "human_gate_integrity": 1.0,
}


@dataclass(frozen=True)
class GateFiles:
    labeled: Path
    baseline: Path
    review_log: Path
    checklist: Path


def quality_dir() -> Path:
    override = os.environ.get("SILVER_QUALITY_DIR", "").strip()
    if override:
        return Path(override)
    data_root = os.environ.get("SILVER_DATA_DIR", "").strip()
    if not data_root:
        data_root = str(Path(__file__).resolve().parent.parent.parent / "data")
    return Path(data_root) / "quality"


def gate_files() -> GateFiles:
    root = quality_dir()
    return GateFiles(
        labeled=root / "labeled_200.jsonl",
        baseline=root / "baseline.json",
        review_log=root / "review_log.jsonl",
        checklist=root / "review_checklist.md",
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_samples(path: Path | None = None) -> list[dict[str, Any]]:
    p = Path(path) if path else gate_files().labeled
    if not p.is_file():
        raise FileNotFoundError(f"标注集不存在：{p}（先运行 quality-gate init 或同步标注集）")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    with p.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"标注集第 {lineno} 行不是合法 JSON：{exc}") from exc
            for key in ("id", "label", "category", "value", "facts"):
                if key not in row:
                    raise ValueError(f"标注集第 {lineno} 行缺少字段 {key}")
            if row["id"] in seen:
                raise ValueError(f"标注集出现重复 id：{row['id']}")
            if row["label"] not in ("positive", "negative"):
                raise ValueError(f"标注集第 {lineno} 行 label 非法：{row['label']}")
            if not isinstance(row["facts"], dict):
                raise ValueError(f"标注集第 {lineno} 行 facts 必须是对象")
            seen.add(row["id"])
            rows.append(row)
    if len(rows) != EXPECTED_SAMPLES:
        raise ValueError(f"标注集应为 {EXPECTED_SAMPLES} 条，实际 {len(rows)} 条")
    counts = Counter(r["label"] for r in rows)
    if counts["positive"] != counts["negative"]:
        raise ValueError(f"标注集正负例需均衡，实际 {dict(counts)}")
    return rows


def _asset_from_sample(row: dict[str, Any]) -> Asset:
    now = datetime.utcnow()
    return Asset(
        kind="domain",
        value=str(row["value"]),
        score=float(row.get("score") or 0.0),
        verdict=str(row.get("verdict") or "insufficient"),
        tier=TIER_CANDIDATE,
        discovery_source=str(row.get("discovery_source") or "quality_gate"),
        first_seen=now,
        last_seen=now,
        reviewed_by=str(row.get("reviewed_by") or ""),
        meta={},
    )


def _auc(positives: list[float], negatives: list[float]) -> float:
    """Mann-Whitney U 口径的 ROC AUC，显式处理并列，无第三方依赖。"""
    if not positives or not negatives:
        return 0.0
    wins = 0.0
    for p in positives:
        for n in negatives:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(positives) * len(negatives))


def compute_metrics(
    samples: list[dict[str, Any]],
    *,
    assess_fn: Callable[..., Any] | None = None,
    decide_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """计算三层指标与硬红线。

    assess_fn / decide_fn 仅用于测试注入劣化；默认走生产纯计算入口
    `scoring.reassess.assess_now`，与 intake/rescore 完全同口径
    （含 indicators、_apply_claim、normalize_verdict），不写库。
    facts 每轮传副本，避免规则引擎改标注集。
    """
    assess = assess_fn
    decide = decide_fn or triage.decide
    details: list[dict[str, Any]] = []
    pos_scores: list[float] = []
    neg_scores: list[float] = []
    pos_cats: Counter = Counter()
    pos_sources: Counter = Counter()
    hit_cats: Counter = Counter()
    hit_sources: Counter = Counter()

    for row in samples:
        facts = dict(row["facts"] or {})
        text = str(row.get("text") or "")
        asset = _asset_from_sample(row)
        if assess is None:
            assessment, facts = reassess.assess_now(asset, facts=facts, text=text)
        else:
            assessment = assess(facts, text=text)
        decision = decide(asset, facts=dict(facts), verdict=assessment.verdict)
        score = float(assessment.score or 0.0)
        verdict = str(assessment.verdict or "")
        tier = str(decision.tier or "")
        label = row["label"]
        category = str(row.get("category") or "")
        source = str(row.get("discovery_source") or "")
        admitted = tier in ADMITTED_TIERS
        if label == "positive":
            pos_scores.append(score)
            pos_cats[category] += 1
            pos_sources[source] += 1
            if admitted:
                hit_cats[category] += 1
                hit_sources[source] += 1
        else:
            neg_scores.append(score)
        details.append({
            "id": row["id"], "label": label, "category": category,
            "score": score, "verdict": verdict, "tier": tier,
            "evidence_sha256": str(row.get("evidence_sha256") or ""),
            "reviewed_by": str(row.get("reviewed_by") or ""),
            "signal_count": len(getattr(assessment, "signals", []) or []),
        })

    positives = [d for d in details if d["label"] == "positive"]
    negatives = [d for d in details if d["label"] == "negative"]
    n_pos, n_neg = len(positives), len(negatives)

    pos_admitted = sum(1 for d in positives if d["tier"] in ADMITTED_TIERS)
    pos_verdict_ok = sum(1 for d in positives if d["verdict"] in POSITIVE_VERDICTS)
    neg_verdict_ok = sum(1 for d in negatives if d["verdict"] in NEGATIVE_VERDICTS)
    in_scope_neg = [
        d for d in negatives if d["category"] not in OUT_OF_SCOPE_CATEGORIES
    ]
    out_scope_neg = [
        d for d in negatives if d["category"] in OUT_OF_SCOPE_CATEGORIES
    ]
    neg_watch = sum(1 for d in in_scope_neg if d["tier"] in HIGH_TIERS)
    official = [d for d in negatives if d["category"] in OFFICIAL_CATEGORIES]
    official_high = sum(
        1 for d in official if d["verdict"] == "high_risk" or d["tier"] in HIGH_TIERS
    )
    # 证据确凿率：正例中带可自证证据引用的比例；有人工确认样本的按其复核与证据双达标计。
    reviewed_pos = [d for d in positives if d["reviewed_by"]]
    evidence_base = reviewed_pos or positives
    evidence_ok = sum(1 for d in evidence_base if d["evidence_sha256"])
    # 人工门禁完整性：无人工复核时评分引擎不得自行授予 confirmed；
    # 有 reviewed_by 的 confirmed 是生产人工确认的真实结论，不算机器越权。
    machine_confirmed = sum(
        1 for d in details
        if d["verdict"] == TIER_CONFIRMED and not d["reviewed_by"]
    )
    out_scope_confirmed = sum(
        1 for d in out_scope_neg
        if d["verdict"] == TIER_CONFIRMED or d["tier"] == TIER_CONFIRMED
    )
    confirmed_rows = [d for d in details if d["tier"] == TIER_CONFIRMED]
    human_ok = sum(1 for d in confirmed_rows if d["reviewed_by"])

    discovery = {
        "recall": round(pos_admitted / n_pos, 4) if n_pos else 0.0,
        "watch_recall": round(
            sum(1 for d in positives if d["tier"] in HIGH_TIERS) / n_pos, 4
        ) if n_pos else 0.0,
        "category_coverage": round(
            len(hit_cats) / len(pos_cats), 4
        ) if pos_cats else 0.0,
        "source_coverage": round(
            len(hit_sources) / len(pos_sources), 4
        ) if pos_sources else 0.0,
        "negative_watch_rate": round(neg_watch / len(in_scope_neg), 4) if in_scope_neg else 0.0,
        "out_of_scope_admitted_rate": round(
            sum(1 for d in out_scope_neg if d["tier"] in ADMITTED_TIERS) / len(out_scope_neg), 4
        ) if out_scope_neg else 0.0,
    }
    # 评分层分档一致性只在「达到最小信号数、评分器实际出档」的样本上计算：
    # apk_danger / 官方通报等硬证据由分级层直通 watch，评分层对其弃权是设计使然，
    # 不应把这类样本算成评分层漏判；排序能力（AUC）仍对全量 200 条计算。
    # 判据用「按分数应得档位」精确对齐（尺子是 DEFAULT_THRESHOLDS，与 YAML
    # 一致性由 test_threshold_consistency 钉死），这样抬高阈值把 high_risk
    # 悄悄降成 suspicious 也会被检出，而不是被「可疑及以上」糊弄过去。
    scorable = [d for d in details if d["signal_count"] >= 2]
    scorable_ok = sum(
        1 for d in scorable
        if (
            d["verdict"] == (
                "high_risk" if d["score"] >= scoring_engine.DEFAULT_THRESHOLDS["high_risk"]
                else "suspicious"
            )
            if d["label"] == "positive"
            else d["verdict"] in NEGATIVE_VERDICTS
        )
    )
    scoring = {
        "verdict_agreement": round(scorable_ok / len(scorable), 4) if scorable else 0.0,
        "scorable_count": len(scorable),
        "abstention_rate": round(1.0 - len(scorable) / len(details), 4) if details else 0.0,
        "positive_agreement": round(pos_verdict_ok / n_pos, 4) if n_pos else 0.0,
        "negative_agreement": round(neg_verdict_ok / n_neg, 4) if n_neg else 0.0,
        "auc": round(_auc(pos_scores, neg_scores), 4),
        "score_separation": round(
            (sum(pos_scores) / n_pos) - (sum(neg_scores) / n_neg), 4
        ) if (n_pos and n_neg) else 0.0,
    }
    disposition = {
        "machine_confirmed_rate": round(machine_confirmed / len(details), 4) if details else 0.0,
        "official_high_risk_rate": round(official_high / len(official), 4) if official else 0.0,
        "out_of_scope_confirmed_rate": round(
            out_scope_confirmed / len(out_scope_neg), 4
        ) if out_scope_neg else 0.0,
        "evidence_rate": round(evidence_ok / len(evidence_base), 4) if evidence_base else 0.0,
        "human_gate_integrity": round(human_ok / len(confirmed_rows), 4) if confirmed_rows else 1.0,
        "official_samples": len(official),
        "out_of_scope_samples": len(out_scope_neg),
    }
    redlines = {
        "negative_watch_rate": discovery["negative_watch_rate"],
        "official_high_risk_rate": disposition["official_high_risk_rate"],
        "machine_confirmed_rate": disposition["machine_confirmed_rate"],
        "out_of_scope_confirmed_rate": disposition["out_of_scope_confirmed_rate"],
        "evidence_rate": disposition["evidence_rate"],
        "human_gate_integrity": disposition["human_gate_integrity"],
    }
    redline_failures = [
        f"硬红线 {k}：实际 {v} 超过上限 {REDLINE_MAXIMUMS[k]}"
        for k, v in redlines.items()
        if k in REDLINE_MAXIMUMS and v > REDLINE_MAXIMUMS[k] + 1e-9
    ] + [
        f"硬红线 {k}：实际 {v} 低于下限 {REDLINE_MINIMUMS[k]}"
        for k, v in redlines.items()
        if k in REDLINE_MINIMUMS and v + 1e-9 < REDLINE_MINIMUMS[k]
    ]
    return {
        "samples": len(details),
        "positive": n_pos,
        "negative": n_neg,
        "layers": {"discovery": discovery, "scoring": scoring, "disposition": disposition},
        "redlines": redlines,
        "redline_failures": redline_failures,
        "details": details,
    }


def _build_report(samples: list[dict[str, Any]], baseline: dict[str, Any] | None) -> dict[str, Any]:
    current = compute_metrics(samples)
    failures = list(current["redline_failures"])
    if baseline is None:
        failures.append(
            f"基线缺失：{gate_files().baseline} 不存在（先运行 silver-sentinel quality-gate init）"
        )
    else:
        digest = sha256_file(gate_files().labeled)
        if digest != baseline.get("labeled_sha256"):
            failures.append("标注集内容与基线 sha256 不一致，需重新 init 基线")
        old = baseline.get("layers") or {}
        for layer, keys in LOCKED_METRICS.items():
            for key in keys:
                now = current["layers"][layer][key]
                before = (old.get(layer) or {}).get(key)
                if before is None:
                    failures.append(f"基线缺少 {layer}.{key}")
                elif now + 1e-9 < float(before):
                    failures.append(f"{layer}.{key} 低于基线：{now} < {before}")
    return {
        "ok": not failures,
        "labeled_sha256": sha256_file(gate_files().labeled),
        "samples": current["samples"],
        "layers": current["layers"],
        "redlines": current["redlines"],
        "baseline": baseline,
        "failures": failures,
    }


def load_baseline(path: Path | None = None) -> dict[str, Any] | None:
    p = Path(path) if path else gate_files().baseline
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def init_baseline(samples: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = samples if samples is not None else load_samples()
    metrics = compute_metrics(rows)
    if metrics["redline_failures"]:
        raise ValueError("硬红线未通过，拒绝建立基线：" + "；".join(metrics["redline_failures"]))
    baseline = {
        "version": 1,
        "created_at": utcnow().isoformat(),
        "labeled_sha256": sha256_file(gate_files().labeled),
        "samples": metrics["samples"],
        "locked_metrics": {k: list(v) for k, v in LOCKED_METRICS.items()},
        "redline_maximums": dict(REDLINE_MAXIMUMS),
        "redline_minimums": dict(REDLINE_MINIMUMS),
        "layers": {k: dict(v) for k, v in metrics["layers"].items()},
        "redlines": dict(metrics["redlines"]),
    }
    files = gate_files()
    files.baseline.parent.mkdir(parents=True, exist_ok=True)
    files.baseline.write_text(
        json.dumps(baseline, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return baseline


def check(samples: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = samples if samples is not None else load_samples()
    return _build_report(rows, load_baseline())


def priority_ids(samples: list[dict[str, Any]], limit: int = 40) -> list[str]:
    """按类别分层 + 分歧风险排序，选出优先人工抽检 id。"""
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for row in samples:
        by_cat.setdefault(str(row.get("category") or ""), []).append(row)
    picked: list[str] = []
    for cat in sorted(by_cat):
        group = by_cat[cat]
        # 组内优先：有证据文本、且现行规则分档边界模糊的样本
        group = sorted(group, key=lambda r: (0 if r.get("text") else 1, -float(r.get("score") or 0)))
        picked.extend(r["id"] for r in group[: max(1, round(limit * len(group) / len(samples)))])
    if len(picked) < limit:
        for row in samples:
            if row["id"] not in picked:
                picked.append(row["id"])
            if len(picked) >= limit:
                break
    return picked[:limit]


def build_checklist(samples: list[dict[str, Any]] | None = None) -> Path:
    rows = samples if samples is not None else load_samples()
    priority = set(priority_ids(rows))
    files = gate_files()
    lines = [
        "# 分层标注集 · 人工抽检清单",
        "",
        f"共 {len(rows)} 条，其中标注 `★` 的 {len(priority)} 条为优先抽检样本。",
        "本清单仅存结构化事实摘要与文本片段，不提供可点链接；仅供本地/生产机内部闭环复核。",
        "",
        "| 优先 | ID | 标签/类别 | 发现源 | 事实摘要 | 文本片段（前 120 字） | 预标注预期 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        facts = row["facts"] or {}
        summary_parts = []
        for key in ("apk_danger", "distribution_channel", "domain_age_days", "keyword_hint",
                    "claim", "purpose", "elder", "coverage"):
            if key in facts and facts[key] not in (None, "", [], {}, False):
                val = facts[key]
                if isinstance(val, dict):
                    val = val.get("verdict") or val.get("purpose") or ",".join(map(str, list(val)[:3]))
                summary_parts.append(f"{key}={str(val)[:40]}")
        summary = "；".join(summary_parts)[:140] or "（无结构化特征）"
        text = " ".join(str(row.get("text") or "").split())[:120].replace("|", "｜")
        expected = "入池/可疑" if row["label"] == "positive" else "不进高危/低信号"
        mark = "★" if row["id"] in priority else ""
        lines.append(
            f"| {mark} | {row['id']} | {row['label']}/{row['category']} | "
            f"{row.get('discovery_source') or '-'} | {summary.replace('|', '｜')} | {text} | {expected} |"
        )
    lines += [
        "",
        "## 回填分歧",
        "",
        "抽检后运行：`silver-sentinel quality-gate record-review --checked <已检ID逗号分隔> "
        "--disagreed <分歧ID逗号分隔>`，分歧率自动写入抽检台账。",
        "",
    ]
    files.checklist.parent.mkdir(parents=True, exist_ok=True)
    files.checklist.write_text("\n".join(lines), encoding="utf-8")
    return files.checklist


def record_review(checked_ids: list[str], disagreed_ids: list[str]) -> dict[str, Any]:
    """记录人工抽检结果并计算分歧率；分歧率为源文档无数据时如实留 null。"""
    rows = load_samples()
    valid = {r["id"] for r in rows}
    checked = [x for x in dict.fromkeys(checked_ids) if x in valid]
    disagreed = [x for x in dict.fromkeys(disagreed_ids) if x in checked]
    if len(checked) != len(checked_ids) or len(disagreed) != len(disagreed_ids):
        raise ValueError("抽检 ID 不在标注集或不在已检列表中")
    files = gate_files()
    files.review_log.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "recorded_at": utcnow().isoformat(),
        "checked": checked,
        "disagreed": disagreed,
        "checked_count": len(checked),
        "disagreed_count": len(disagreed),
        "disagreement_rate": round(len(disagreed) / len(checked), 4) if checked else None,
        "status": "recorded" if checked else "pending",
    }
    with files.review_log.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def review_status() -> dict[str, Any]:
    files = gate_files()
    if not files.review_log.is_file():
        return {"checked_count": 0, "disagreed_count": 0, "disagreement_rate": None, "status": "pending"}
    entries = [
        json.loads(line) for line in files.review_log.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    if not entries:
        return {"checked_count": 0, "disagreed_count": 0, "disagreement_rate": None, "status": "pending"}
    last = entries[-1]
    return {
        "checked_count": last["checked_count"],
        "disagreed_count": last["disagreed_count"],
        "disagreement_rate": last["disagreement_rate"],
        "status": last["status"],
        "records": len(entries),
    }


BAD_CLAIM_VERDICTS = frozenset({
    "fake_site_id", "fake_icp", "impersonation", "fabricated_agency"
})
MAX_TEMPLATE_REPEATS = 3


def audit_samples(
    samples: list[dict[str, Any]] | None = None,
    *,
    max_template_repeats: int = MAX_TEMPLATE_REPEATS,
) -> dict[str, Any]:
    """确定性证据交叉核对：检出标注集自身的逻辑矛盾与模板膨胀。

    阻断项（ok=False）：
    - claim_contradiction：负例却带伪造政府标识/冒充机构结论；
    - invalid_value：value 不是合法主机名形态；
    - missing_evidence：正例缺少可自证证据引用；
    - template_overflow：同一页面文本模板超过 max_template_repeats 条。
    非阻断观察项：verdict_drift（生产存储分档与当前规则重算的差异）。
    """
    rows = samples if samples is not None else load_samples()
    findings: list[dict[str, str]] = []
    text_counts = Counter(
        " ".join(str(r.get("text") or "").split())[:60]
        for r in rows if str(r.get("text") or "").strip()
    )
    current = compute_metrics(rows)
    recomputed = {d["id"]: d["verdict"] for d in current["details"]}
    for row in rows:
        rid = str(row["id"])
        label = row["label"]
        facts = row["facts"] or {}
        claim = facts.get("claim") or {}
        if (label == "negative" and isinstance(claim, dict)
                and str(claim.get("verdict") or "") in BAD_CLAIM_VERDICTS):
            findings.append({"id": rid, "rule": "claim_contradiction",
                             "detail": f"负例带冒充结论 {claim['verdict']}"})
        value = str(row.get("value") or "")
        if "." not in value or any(ch in value for ch in " \t/\\"):
            findings.append({"id": rid, "rule": "invalid_value",
                             "detail": "value 不是合法主机名形态"})
        if label == "positive" and not str(row.get("evidence_sha256") or ""):
            findings.append({"id": rid, "rule": "missing_evidence",
                             "detail": "正例缺少可自证证据引用"})
        text = " ".join(str(row.get("text") or "").split())[:60]
        if text and text_counts[text] > max_template_repeats:
            findings.append({"id": rid, "rule": "template_overflow",
                             "detail": f"同模板重复 {text_counts[text]} 条，超过上限 {max_template_repeats}"})
        stored = str(row.get("verdict") or "")
        now = recomputed.get(rid)
        manual_confirm = now == TIER_CONFIRMED and bool(row.get("reviewed_by"))
        if stored and now != stored and not manual_confirm:
            findings.append({"id": rid, "rule": "verdict_drift",
                             "detail": f"生产存储 {stored} → 当前重算 {now}"})
    blocking = [f for f in findings if f["rule"] != "verdict_drift"]
    counts = Counter(f["rule"] for f in findings)
    return {
        "ok": not blocking,
        "samples": len(rows),
        "counts": dict(counts),
        "blocking_count": len(blocking),
        "findings": findings,
    }


def format_audit(result: dict[str, Any]) -> str:
    lines = [f"标注集证据核对：{'PASS' if result['ok'] else 'FAIL'}"]
    lines.append("  " + " ".join(f"{k}={v}" for k, v in result["counts"].items()) or "  无异常")
    for item in result["findings"][:20]:
        lines.append(f"  - {item['id']} [{item['rule']}] {item['detail']}")
    if len(result["findings"]) > 20:
        lines.append(f"  ... 共 {len(result['findings'])} 条")
    return "\n".join(lines)


def format_report(report: dict[str, Any]) -> str:
    lines = [f"分层质量门禁：{'PASS' if report['ok'] else 'FAIL'}"]
    for layer, metrics in report["layers"].items():
        lines.append(f"  [{layer}] " + " ".join(f"{k}={v}" for k, v in metrics.items()))
    lines.append("  [redlines] " + " ".join(f"{k}={v}" for k, v in report["redlines"].items()))
    lines.append(f"  review={json.dumps(review_status(), ensure_ascii=False)}")
    if report["failures"]:
        lines.append("  失败原因：")
        lines.extend(f"    - {f}" for f in report["failures"])
    return "\n".join(lines)
