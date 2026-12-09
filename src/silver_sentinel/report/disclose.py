"""自动分发引擎：把审查通过的资产投递到外部威胁情报渠道，实现间接拦截。

设计约束（改动前务必读懂）
--------------------------------
1. **只消费 approved 工单。** 各渠道都明文禁止盲报、违规封号，因此输入严格
   限定为人工审查池里 approve 过的 ReviewItem。机器评分再高也不会自动进这里。
2. **每个渠道相互独立。** 载荷、文案、认证、数据适配各不相同，绝不共用同一段话：
   - ThreatFox：提交 IOC（url / domain），机器可读，要求 Malpedia 家族标签；
   - MalwareBazaar：提交 APK 样本本体（multipart），要求确认恶意、<10 天、非 adware；
   - Spamhaus TIC：提交 domain / url，JSON API，Beta 平台。
3. **幂等。** (review_item_id, channel) 唯一；成功过就不再提交，失败按退避重试。
4. **无凭据自动 dry-run。** 凭据没配时照样生成完整载荷落库（payload 字段），
   UI 可预览「将提交什么」，等 key 到位一键转 live——这样本轮就能验证全流程。
5. **凭据绝不落库、不进日志。** payload/response 里只有公开载荷与脱敏响应摘要。
6. **网络随时会挂。** 任何异常只影响单条单渠道记录，不拖垮后台线程。

文案三原则继承自 narrative.py：只陈述可核查事实、不做定性、附仓库署名提升可核查性。
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..domain import utcnow
from ..evidence import read_bytes
from ..models import (
    CHANNEL_MALWARE_BAZAAR,
    CHANNEL_SPAMHAUS,
    CHANNEL_THREATFOX,
    DISCLOSE_CHANNELS,
    DISCLOSE_FAILED,
    DISCLOSE_PENDING,
    DISCLOSE_SENT,
    DISCLOSE_SKIPPED,
    Asset,
    DisclosureRecord,
    Evidence,
    ReviewItem,
)

log = logging.getLogger(__name__)


# ---------------------------------------------------------------- 工具


def _repo_credit(*, en: bool = True) -> str:
    """复用举报文案的仓库署名，保持各渠道口径一致的可核查背书。"""
    from .narrative import repo_credit

    return repo_credit(en=en)


def _clip(s: str, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def _assoc_url(asset: Asset) -> str:
    """取最完整的 URL：优先 meta.url，再 value，最后 normalized。"""
    meta = asset.meta or {}
    for key in ("url", "landing_url", "full_url"):
        v = meta.get(key)
        if isinstance(v, str) and v.startswith(("http://", "https://")):
            return v
    for cand in (asset.value, asset.normalized):
        if isinstance(cand, str) and cand.startswith(("http://", "https://")):
            return cand
    return ""


def _domain(asset: Asset) -> str:
    """取裸域名：domain 类直接用 normalized，url 类从 meta.domain 取。"""
    meta = asset.meta or {}
    v = meta.get("domain") or meta.get("host")
    if isinstance(v, str) and v:
        return v.strip().lower()
    normalized = (asset.normalized or asset.value or "").strip().lower()
    return normalized.split("/")[0].split(":")[0]


def _page_quote(session: Session, asset_id: int, limit: int = 160) -> str:
    """取最近一页正文的一句事实摘引；读不到返回空串。"""
    row = session.scalar(
        select(Evidence)
        .where(
            Evidence.asset_id == asset_id,
            Evidence.kind == "page_text",
            Evidence.deleted_at.is_(None),
        )
        .order_by(Evidence.id.desc())
    )
    if row is None:
        return ""
    try:
        text = read_bytes(row).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""
    # 取第一行非空文本即可，避免把整页塞进 IOC 备注
    for line in text.splitlines():
        line = line.strip()
        if len(line) >= 8:
            return _clip(line, limit)
    return ""


def _evidence_hashes(session: Session, asset_id: int) -> list[str]:
    rows = session.scalars(
        select(Evidence.sha256)
        .where(Evidence.asset_id == asset_id, Evidence.deleted_at.is_(None))
        .order_by(Evidence.id.desc())
        .limit(3)
    ).all()
    return [str(r) for r in rows if r]


def _apk_sample(session: Session, asset_id: int) -> Evidence | None:
    """找一条可提交的 APK 样本证据（kind=apk，10 天内）。"""
    cutoff = utcnow() - timedelta(days=10)
    rows = session.scalars(
        select(Evidence)
        .where(
            Evidence.asset_id == asset_id,
            Evidence.kind == "apk",
            Evidence.deleted_at.is_(None),
        )
        .order_by(Evidence.id.desc())
    ).all()
    for row in rows:
        created = getattr(row, "created_at", None)
        if created is not None:
            try:
                if created.replace(tzinfo=None) < cutoff.replace(tzinfo=None):
                    continue
            except Exception:  # noqa: BLE001
                pass
        return row
    return None


def _is_apk_asset(asset: Asset, session: Session) -> bool:
    if asset.kind == "apk" or str(asset.value or "").lower().endswith(".apk"):
        return True
    return _apk_sample(session, asset.id) is not None


# ---------------------------------------------------------------- 文案（各渠道独立）

# ThreatFox 的 malware 字段必须是 Malpedia 家族名。宁可跳过也不瞎填——
# 填一个不存在的家族名会被拒，反复提交会封号。可从资产 meta 或环境配置提供。
def _threatfox_malware(asset: Asset) -> str:
    meta = asset.meta or {}
    for key in ("malware_family", "signature", "malware", "family"):
        v = meta.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return _dc()["malware"]


def _threatfox_text(asset: Asset, quote: str, hashes: list[str]) -> str:
    """ThreatFox 备注：面向威胁情报分析师，英文、事实、机器友好。"""
    parts = ["Observed suspected malicious indicator during anti-fraud research."]
    if quote:
        parts.append(f"Page text: {_clip(quote, 120)}")
    if hashes:
        parts.append(f"Evidence SHA256: {hashes[0][:32]}...")
    credit = _repo_credit(en=True)
    if credit:
        parts.append(credit)
    return " ".join(parts)


def _malwarebazaar_text(asset: Asset, quote: str) -> str:
    """MalwareBazaar 备注：面向样本分析师，突出投递方式与上下文。"""
    parts = ["Android sample observed in the wild; submitted for analysis."]
    if quote:
        parts.append(f"Context: {_clip(quote, 120)}")
    credit = _repo_credit(en=True)
    if credit:
        parts.append(credit)
    return " ".join(parts)


def _spamhaus_text(asset: Asset, quote: str, hashes: list[str]) -> str:
    """Spamhaus 备注：面向信誉库运营方，简洁陈述可疑活动类型。"""
    parts = ["Reported for review: suspected phishing/scam activity."]
    if quote:
        parts.append(f"Observed text: {_clip(quote, 100)}")
    if hashes:
        parts.append(f"Evidence SHA256: {hashes[0][:24]}")
    credit = _repo_credit(en=False)
    if credit:
        parts.append(credit)
    return " ".join(parts)


# ---------------------------------------------------------------- 载荷构造


@dataclass
class Prepared:
    channel: str
    payload: dict[str, Any]
    files: dict[str, bytes] | None = None
    endpoint: str = ""
    headers: dict[str, str] | None = None
    skip_reason: str = ""


def prepare_threatfox(session: Session, item: ReviewItem) -> Prepared:
    asset = item.asset
    malware = _threatfox_malware(asset)
    if not malware:
        return Prepared(
            channel=CHANNEL_THREATFOX,
            payload={},
            skip_reason=(
                "缺少 Malpedia 恶意家族标签（资产 meta.malware_family 或 "
                "SILVER_THREATFOX_MALWARE 均未配置）；按渠道政策不瞎填，跳过。"
            ),
        )
    url = _assoc_url(asset)
    domain = _domain(asset)
    ioc = url or domain
    if not ioc:
        return Prepared(
            channel=CHANNEL_THREATFOX, payload={}, skip_reason="资产既无 URL 也无域名，无法构造 IOC。"
        )
    quote = _page_quote(session, asset.id)
    hashes = _evidence_hashes(session, asset.id)
    # payload_delivery 是「投递恶意载荷的 URL/域名」；无 APK 时用 phishing 类 IOC，
    # 具体 threat_type 由服务端 types 校验，异常会在 submit 阶段记录。
    threat_type = "payload_delivery" if _is_apk_asset(asset, session) else "phishing"
    ioc_type = "url" if url else "domain"
    payload = {
        "query": "submit_ioc",
        "threat_type": threat_type,
        "ioc_type": ioc_type,
        "malware": malware,
        "confidence_level": 80,
        "iocs": [ioc],
        "comment": _threatfox_text(asset, quote, hashes),
        "anonymous": 0,
        "tags": ["silver-sentinel"],
    }
    credit = _repo_credit(en=True)
    if credit:
        payload["reference"] = _repo_url()
    return Prepared(
        channel=CHANNEL_THREATFOX,
        payload=payload,
        endpoint=settings.threatfox_api,
        headers={"Auth-Key": _dc()["abusech_key"]},
    )


def prepare_malwarebazaar(session: Session, item: ReviewItem) -> Prepared:
    asset = item.asset
    sample = _apk_sample(session, asset.id)
    if sample is None:
        return Prepared(
            channel=CHANNEL_MALWARE_BAZAAR,
            payload={},
            skip_reason="无 10 天内的 APK 样本证据；MalwareBazaar 只收新鲜确认恶意样本，跳过。",
        )
    try:
        data = read_bytes(sample)
    except Exception as exc:  # noqa: BLE001
        return Prepared(
            channel=CHANNEL_MALWARE_BAZAAR,
            payload={},
            skip_reason=f"APK 样本读取失败：{type(exc).__name__}",
        )
    quote = _page_quote(session, asset.id)
    meta = {
        "anonymous": 0,
        "delivery_method": "web_download",
        "tags": ["apk", "android"],
        "context": {"comment": _malwarebazaar_text(asset, quote)},
    }
    url = _assoc_url(asset)
    if url:
        meta["references"] = {"links": [url]}
    credit = _repo_credit(en=True)
    repo = _dc()["repo_url"]
    if credit and repo:
        meta.setdefault("references", {}).setdefault("links", []).append(repo)
    # files 走 multipart；payload 里只放可 JSON 序列化的元数据快照
    return Prepared(
        channel=CHANNEL_MALWARE_BAZAAR,
        payload=meta,
        files={"file": data, "json_data": json.dumps(meta, ensure_ascii=False).encode("utf-8")},
        endpoint=settings.malwarebazaar_api,
        headers={"Auth-Key": _dc()["abusech_key"]},
    )


# 人工审查归类 → Spamhaus threat_type（代码取自官方 lookup/threats-types 实测）
# domain 与 url 两类可用代码略有差异，这里取交集里合法者；缺省 phish。
_SPAMHAUS_THREAT = {
    "impersonation": "phish",   # 仿冒官方机构 → 钓鱼
    "phishing": "phish",
    "fraud": "scam",            # 诈骗引流 → 诈骗
    "app": "scam",              # 涉诈应用（Spamhaus 不收 APK，仅按 URL/domain 归类）
    "account": "phish",
    "gambling": "scam",
    "adware": "adware",
}
_SPAMHAUS_THREAT_DOMAIN_ONLY = {"adware"}  # 这些代码仅 domain 类型支持


def _spamhaus_threat(item: ReviewItem, *, kind: str) -> str:
    harm = (item.harm or "").strip()
    code = _SPAMHAUS_THREAT.get(harm, "phish")
    if kind == "url" and code in _SPAMHAUS_THREAT_DOMAIN_ONLY:
        return "phish"
    return code


def prepare_spamhaus(session: Session, item: ReviewItem) -> Prepared:
    """Spamhaus TIC 提交：官方格式 {threat_type, reason, source:{object}}。

    endpoint 按资产类型分流到 /submissions/add/url 或 /domain；
    threat_type 由人工归类映射（缺省 phish），绝不盲填。
    """
    asset = item.asset
    url = _assoc_url(asset)
    domain = _domain(asset)
    if not url and not domain:
        return Prepared(
            channel=CHANNEL_SPAMHAUS, payload={}, skip_reason="资产既无 URL 也无域名，无法提交。"
        )
    kind = "url" if url else "domain"
    obj = url or domain
    quote = _page_quote(session, asset.id)
    hashes = _evidence_hashes(session, asset.id)
    payload = {
        "threat_type": _spamhaus_threat(item, kind=kind),
        "reason": _spamhaus_text(asset, quote, hashes)[:3999],
        "source": {"object": obj},
    }
    base = settings.spamhaus_api.rstrip("/")
    return Prepared(
        channel=CHANNEL_SPAMHAUS,
        payload=payload,
        endpoint=f"{base}/submissions/add/{kind}",
        headers={"Authorization": f"Bearer {_dc()['spamhaus_key']}", "Content-Type": "application/json"},
    )


# ---------------------------------------------------------------- 运行时配置适配

def _dc() -> dict[str, Any]:
    """自动分发生效配置：前端填入的运行时配置优先，回落服务器 .env。

    集中在这里读取，保证前端「设置」页填的凭据与开关真正驱动引擎，
    同时保留从服务器配置文件（.env）填入的回落路径。
    """
    from .. import runtime_settings

    return runtime_settings.disclose_config()


def _repo_url() -> str:
    return _dc()["repo_url"] or settings.report_repo_url


# ---------------------------------------------------------------- 凭据连通性自测（只读无害）

def probe_abusech(key: str) -> dict[str, Any]:
    """用 ThreatFox 只读 types 端点验证 Auth-Key，不提交任何情报。"""
    import requests

    key = (key or "").strip()
    if not key:
        return {"ok": False, "detail": "未填写 Auth-Key"}
    try:
        resp = requests.post(
            settings.threatfox_api,
            headers={"Auth-Key": key, "Content-Type": "application/json"},
            data='{"query": "types"}',
            timeout=20,
        )
        try:
            d = resp.json()
        except ValueError:
            return {"ok": False, "detail": f"HTTP {resp.status_code} 非 JSON 响应"}
        status = d.get("query_status", "")
        if status == "ok":
            return {"ok": True, "detail": f"Auth-Key 有效（可读 {len(d.get('data') or [])} 类 IOC 类型）"}
        return {"ok": False, "detail": f"认证未通过：{status or _clip(resp.text, 80)}"}
    except Exception as exc:
        return {"ok": False, "detail": f"请求失败：{type(exc).__name__}"}


def probe_spamhaus(key: str) -> dict[str, Any]:
    """用 Spamhaus 只读 threats-types 端点验证 token，不提交任何情报。"""
    import requests

    key = (key or "").strip()
    if not key:
        return {"ok": False, "detail": "未填写 API Key"}
    url = settings.spamhaus_api.rstrip("/") + "/lookup/threats-types"
    try:
        resp = requests.get(url, headers={"Authorization": f"Bearer {key}"}, timeout=20)
        if resp.status_code == 401:
            return {"ok": False, "detail": "API Key 无效（401 user is not authorized）"}
        try:
            d = resp.json()
        except ValueError:
            return {"ok": False, "detail": f"HTTP {resp.status_code} 非 JSON 响应"}
        if isinstance(d, list):
            return {"ok": True, "detail": f"API Key 有效（可读 {len(d)} 类威胁类型）"}
        return {"ok": False, "detail": f"认证未通过：{_clip(str(d), 80)}"}
    except Exception as exc:
        return {"ok": False, "detail": f"请求失败：{type(exc).__name__}"}


_PREPARERS = {
    CHANNEL_THREATFOX: prepare_threatfox,
    CHANNEL_MALWARE_BAZAAR: prepare_malwarebazaar,
    CHANNEL_SPAMHAUS: prepare_spamhaus,
}

# 每个渠道需要的凭据是否齐备
def _credential_ready(channel: str) -> bool:
    cfg = _dc()
    if channel in (CHANNEL_THREATFOX, CHANNEL_MALWARE_BAZAAR):
        return cfg["abuse_ready"]
    if channel == CHANNEL_SPAMHAUS:
        return cfg["spam_ready"]
    return False


# ---------------------------------------------------------------- 提交（可 mock）


def _http_post(prepared: Prepared) -> tuple[bool, str]:
    """真正发请求。抽成独立函数便于测试替换，不在此函数里记日志凭据。"""
    import requests

    files = None
    data = None
    if prepared.files:
        files = {
            "json_data": (None, prepared.files["json_data"], "application/json"),
            "file": ("sample.apk", prepared.files["file"], "application/octet-stream"),
        }
    else:
        data = json.dumps(prepared.payload, ensure_ascii=False)
    resp = requests.post(
        prepared.endpoint,
        headers={**(prepared.headers or {}), "Content-Type": "application/json"} if not files else prepared.headers,
        data=data,
        files=files,
        timeout=20,
    )
    ok = 200 <= resp.status_code < 300
    return ok, _clip(resp.text, 400)


def _fingerprint(channel: str, item_id: int) -> str:
    return hashlib.sha256(f"{item_id}:{channel}".encode()).hexdigest()[:8]


# ---------------------------------------------------------------- 落库 / 调度


def ensure_records(session: Session, item_id: int) -> list[DisclosureRecord]:
    """为一条 approved 工单建立三渠道记录（幂等）。"""
    existing = {
        r.channel: r
        for r in session.scalars(
            select(DisclosureRecord).where(DisclosureRecord.review_item_id == item_id)
        ).all()
    }
    created = []
    for channel in DISCLOSE_CHANNELS:
        if channel in existing:
            continue
        rec = DisclosureRecord(
            review_item_id=item_id,
            channel=channel,
            state=DISCLOSE_PENDING,
        )
        session.add(rec)
        created.append(rec)
    if created:
        session.flush()
    return created


def process_record(session: Session, rec: DisclosureRecord) -> dict[str, Any]:
    """处理单条分发记录。返回结果摘要，不抛异常（内部吞掉并落 failed）。"""
    item = session.get(ReviewItem, rec.review_item_id)
    if item is None:
        rec.state = DISCLOSE_SKIPPED
        rec.error = "关联审查工单不存在"
        return {"channel": rec.channel, "state": rec.state, "error": rec.error}
    if item.state != "approved":
        rec.state = DISCLOSE_SKIPPED
        rec.error = f"工单状态非 approved（当前 {item.state}），不提交"
        return {"channel": rec.channel, "state": rec.state, "error": rec.error}
    if rec.state == DISCLOSE_SENT:
        return {"channel": rec.channel, "state": rec.state, "note": "已提交过，幂等跳过"}

    prepared = _PREPARERS[rec.channel](session, item)
    rec.dry_run = bool(_dc()["dry_run"] or not _credential_ready(rec.channel))
    rec.payload = json.dumps(prepared.payload, ensure_ascii=False)[:8000]
    rec.attempts = int(rec.attempts or 0) + 1

    if prepared.skip_reason:
        rec.state = DISCLOSE_SKIPPED
        rec.error = prepared.skip_reason
        return {"channel": rec.channel, "state": rec.state, "error": prepared.skip_reason}

    if rec.dry_run:
        rec.state = DISCLOSE_SENT
        rec.sent_at = utcnow()
        rec.response = "dry-run：载荷已生成，未真正发出（凭据未配置或 dry-run 开启）"
        return {"channel": rec.channel, "state": rec.state, "dry_run": True}

    try:
        ok, text = _http_post(prepared)
    except Exception as exc:  # noqa: BLE001
        ok, text = False, f"{type(exc).__name__}: {exc}"
    if ok:
        rec.state = DISCLOSE_SENT
        rec.sent_at = utcnow()
        rec.response = text
        rec.error = ""
        rec.next_retry_at = None
    else:
        rec.state = DISCLOSE_FAILED
        rec.error = _clip(text, 500)
        if rec.attempts < settings.disclose_max_attempts:
            rec.next_retry_at = utcnow() + timedelta(minutes=settings.disclose_retry_minutes)
        else:
            rec.next_retry_at = None
    return {"channel": rec.channel, "state": rec.state, "response": _clip(text, 200)}


def run_once(session: Session, limit: int | None = None) -> dict[str, Any]:
    """跑一轮分发：为新 approved 工单补记录，再处理待提交/待重试记录。"""
    limit = limit or settings.disclose_batch
    # 同事务内状态刚变更时先 flush，避免 select 看不到最新的 approved
    session.flush()
    # 1) 给所有 approved 且尚无完整三渠道记录的工单补记录
    approved_ids = list(
        session.scalars(
            select(ReviewItem.id).where(ReviewItem.state == "approved").order_by(ReviewItem.id)
        ).all()
    )
    for iid in approved_ids:
        ensure_records(session, iid)
    session.flush()

    # 2) 取待处理记录：pending，或 failed 且到了重试时间
    now = utcnow()
    candidates = list(
        session.scalars(
            select(DisclosureRecord)
            .where(
                (DisclosureRecord.state == DISCLOSE_PENDING)
                | (
                    (DisclosureRecord.state == DISCLOSE_FAILED)
                    & (
                        DisclosureRecord.next_retry_at.is_(None)
                        | (DisclosureRecord.next_retry_at <= now)
                    )
                )
            )
            .order_by(DisclosureRecord.id)
            .limit(limit)
        ).all()
    )
    results = [process_record(session, rec) for rec in candidates]
    by_state: dict[str, int] = {}
    for r in results:
        by_state[r["state"]] = by_state.get(r["state"], 0) + 1
    return {"processed": len(results), "by_state": by_state, "results": results}


def status_snapshot(session: Session) -> dict[str, Any]:
    """给 API/UI 看的分发总览。"""
    rows = session.execute(
        select(DisclosureRecord.channel, DisclosureRecord.state, DisclosureRecord.dry_run)
    ).all()
    by_channel: dict[str, dict[str, int]] = {c: {} for c in DISCLOSE_CHANNELS}
    dry_count = 0
    for channel, state, dry in rows:
        by_channel.setdefault(channel, {})[state] = by_channel.setdefault(channel, {}).get(state, 0) + 1
        if dry:
            dry_count += 1
    cfg = _dc()
    return {
        "enabled": cfg["enabled"],
        "mode": cfg["mode"],
        "channels": list(DISCLOSE_CHANNELS),
        "by_channel": by_channel,
        "dry_run_records": dry_count,
        "total": len(rows),
    }


def records_for_item(session: Session, item_id: int) -> list[dict[str, Any]]:
    rows = session.scalars(
        select(DisclosureRecord).where(DisclosureRecord.review_item_id == item_id).order_by(DisclosureRecord.id)
    ).all()
    return [
        {
            "id": r.id,
            "channel": r.channel,
            "state": r.state,
            "dry_run": bool(r.dry_run),
            "attempts": r.attempts,
            "error": r.error or "",
            "response": r.response or "",
            "payload": r.payload or "",
            "sent_at": r.sent_at.isoformat() if r.sent_at else None,
        }
        for r in rows
    ]
