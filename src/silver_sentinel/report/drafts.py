"""统一举报草稿工作台：材料先生成、人工可编辑、由人亲自确认发送。

为什么要有这一层（改动前务必读懂）
------------------------------------
P0 的 disclose 引擎是「approved 后后台全自动提交」，人既看不到载荷也改不了文案。
这与举报的合规红线冲突：所有渠道都要求「只提交已核实、人确认过的内容」，而
「首个举报必须建立信任，由用户亲自起草」。本模块把链路改成：

    审查通过 → 生成全部渠道草稿（只落库，零外部副作用）
            → 前端逐条编辑正文/字段
            → 人工点「确认」锁定为 ready
            → 人工点「发送」
                 ├─ intel 组：关闭 dry-run + 凭据齐备才走官方 API
                 └─ domestic/semi 组：打开举报页，人自己提交后登记回执

铁律：
1. 生成/重新生成/编辑都绝不发 HTTP。只有 send 一个函数能触碰网络。
2. send 有三重门禁：state=ready、人工确认标记、非 dry-run。任一不满足只记「模拟发送」。
3. domestic/semi 组的 send 永远不 POST，只返回入口 URL 让人自己完成。
4. 人工编辑的 body/payload 是权威；重新生成只更新 origin_*，不覆盖人工稿，
   除非调用方显式传 overwrite=True。
5. 凭据只从运行时配置读，不落库、不进 payload/response。
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..domain import utcnow
from ..evidence import read_bytes
from ..models import (
    DRAFT_DRAFT,
    DRAFT_GROUP_LABELS,
    DRAFT_READY,
    DRAFT_REJECTED,
    DRAFT_SENT,
    DRAFT_STATES,
    GROUP_DOMESTIC,
    GROUP_INTEL,
    GROUP_SEMI,
    Asset,
    ReportWorkDraft,
    ReviewItem,
)
from .channels import for_harm, get
from .harmtype import classify
from .service import _abuse_addr, _evidence_paths, _page_text

log = logging.getLogger(__name__)

# 渠道 → 分组。国内渠道取 channels.CHANNELS 的键；情报/半自动为本模块扩展。
INTEL_CHANNELS = {
    "threatfox": "ThreatFox",
    "malwarebazaar": "MalwareBazaar",
    "spamhaus": "Spamhaus TIC",
}
SEMI_CHANNELS = {
    "google_safebrowsing": "Google 安全浏览举报",
    "apwg": "APWG 钓鱼举报",
}


def _code() -> str:
    return "dr" + secrets.token_hex(5)


def _channel_group(channel: str) -> str:
    if channel in INTEL_CHANNELS:
        return GROUP_INTEL
    if channel in SEMI_CHANNELS:
        return GROUP_SEMI
    return GROUP_DOMESTIC


def _channel_name(channel: str) -> str:
    if channel in INTEL_CHANNELS:
        return INTEL_CHANNELS[channel]
    if channel in SEMI_CHANNELS:
        return SEMI_CHANNELS[channel]
    ch = get(channel)
    return ch.short or ch.name


def _entry_url(channel: str) -> str:
    if channel in INTEL_CHANNELS:
        return ""  # 情报渠道走 API，无需举报页
    if channel in SEMI_CHANNELS:
        return {
            "google_safebrowsing": "https://safebrowsing.google.com/safebrowsing/report_phish/",
            "apwg": "https://apwg.org/submissions/report-phishing",
        }.get(channel, "")
    return get(channel).entry_url


def _body_limit(channel: str) -> int:
    if channel in INTEL_CHANNELS or channel in SEMI_CHANNELS:
        return 0
    return get(channel).body_limit or 0


# ---------------------------------------------------------------- 文案：半自动渠道（独立）
# Google / APWG 面向审核员与机构，字段化、英文、只陈述事实，不与国内文案复用。
def _google_text(asset: Asset, quote: str, hashes: list[str]) -> str:
    from .narrative import repo_credit

    url = (asset.meta or {}).get("url") or asset.value
    if isinstance(url, str) and not url.startswith(("http://", "https://")):
        url = "http://" + url
    parts = [
        "Threat type: Phishing",
        f"URL: {url}",
    ]
    if quote:
        parts.append(f"Details: Page impersonates a brand and prompts for credentials. Observed text: {quote}")
    if hashes:
        parts.append(f"Evidence SHA256: {hashes[0][:32]}")
    credit = repo_credit(en=True)
    if credit:
        parts.append(credit)
    return "\n".join(parts)


def _apwg_text(asset: Asset, quote: str) -> str:
    url = (asset.meta or {}).get("url") or asset.value
    if isinstance(url, str) and not url.startswith(("http://", "https://")):
        url = "http://" + url
    # Message Contents 放诱饵原文，机构受众无需仓库署名
    return f"URL: {url}\nImpersonated brand: (see page)\nMessage contents:\n{quote or '(see evidence)'}"


def _semi_payload(channel: str, asset: Asset, quote: str, hashes: list[str], harm_label: str) -> dict[str, Any]:
    """半自动表单的结构化字段，前端按此渲染可编辑输入。"""
    url = (asset.meta or {}).get("url") or asset.value
    if isinstance(url, str) and not url.startswith(("http://", "https://")):
        url = "http://" + url
    if channel == "google_safebrowsing":
        return {
            "url": url,
            "threat_type": "PHISHING",
            "details": _google_text(asset, quote, hashes),
        }
    return {
        "report_type": "Phishing",
        "url": url,
        "brand": "",
        "date_received": "",
        "message_contents": quote,
        "receipt_email": "",
        "harm_label": harm_label,
    }


# ---------------------------------------------------------------- 生成
def _build_one(
    session: Session,
    asset: Asset,
    channel: str,
    *,
    harm: Any,
    body_override: str = "",
) -> dict[str, Any]:
    """为一渠道构造草稿内容（纯计算，无网络、无落库）。"""
    from . import narrative as nar

    evidence, ev_paths = _evidence_paths(session, asset.id)
    page_text = _page_text(evidence, ev_paths)
    quote = nar.pick_quotes(page_text, limit=1, width=120)
    quote_text = quote[0] if quote else ""
    # 证据清单哈希（Intel/半自动文案用）
    hashes = [e.sha256 for e in evidence if getattr(e, "sha256", "")][:3]

    group = _channel_group(channel)
    payload: dict[str, Any] = {}
    subject = ""
    body = ""

    if group == GROUP_INTEL:
        # 复用 P0 的 prepare_* 生成载荷；跳过原因写进 note，草稿仍可见。
        from .disclose import prepare_malwarebazaar, prepare_spamhaus, prepare_threatfox

        item = session.scalar(select(ReviewItem).where(ReviewItem.asset_id == asset.id))
        prepared = None
        if item is not None:
            prep_fn = {
                "threatfox": prepare_threatfox,
                "malwarebazaar": prepare_malwarebazaar,
                "spamhaus": prepare_spamhaus,
            }[channel]
            prepared = prep_fn(session, item)
        if prepared is None or prepared.skip_reason:
            payload = {"_skip_reason": (prepared.skip_reason if prepared else "无关联审查工单")}
        else:
            payload = dict(prepared.payload)
        body = json.dumps(payload, ensure_ascii=False, indent=2)
    elif group == GROUP_SEMI:
        payload = _semi_payload(channel, asset, quote_text, hashes, harm.label if harm else "")
        body = payload["details"] if channel == "google_safebrowsing" else _apwg_text(asset, quote_text)
    else:
        # 国内渠道：复用现有 narrative 生成正文，body_override 允许人工起草覆盖

        ch = get(channel)
        ctx = nar.Ctx(
            asset=asset, signals=[], evidence=evidence, harm=harm,
            now=utcnow(), page_text=page_text,
        )
        if body_override.strip():
            body = body_override.strip()
        elif ch.fill == "mailto":
            subject, body = nar.mail(ctx, ch, _abuse_addr(asset), asset.normalized or asset.value)
            body = f"主题：{subject}\n\n{body}"
        elif ch.body_limit and ch.body_limit <= 800:
            body = nar.brief(ctx, ch)
        else:
            body = nar.detail(ctx, ch)
        limit = ch.body_limit or 0
        if limit and len(body) > limit:
            body = body[:limit]
        payload = {}

    if body_override.strip() and group != GROUP_DOMESTIC:
        body = body_override.strip()

    return {
        "channel": channel,
        "channel_group": group,
        "channel_name": _channel_name(channel),
        "entry_url": _entry_url(channel),
        "subject": subject,
        "body": body,
        "payload": json.dumps(payload, ensure_ascii=False),
        "body_limit": _body_limit(channel),
        "evidence_count": len(evidence),
        "guide": _guide_for(channel, group, payload),
        "file_refs": {},  # 证据包按需生成，见 attach_bundle
    }


def _guide_for(channel: str, group: str, payload: dict[str, Any]) -> list[str]:
    if group == GROUP_INTEL:
        if payload.get("_skip_reason"):
            return ["该渠道缺少必要条件（见载荷说明），发送时会跳过。", "补齐家族标签或 APK 样本后可重新生成。"]
        return [
            "这是官方 API 提交，人工确认后会按 dry-run 设置决定是否真正发出。",
            "首个举报建议保持 dry-run，亲自核对载荷后再转正式。",
        ]
    if channel == "google_safebrowsing":
        return [
            "入口：https://safebrowsing.google.com/safebrowsing/report_phish/",
            "在表单中粘贴完整 URL（含路径），选 Phishing，填说明。",
            "本系统不自动提交，请你在浏览器里亲自完成。",
        ]
    if channel == "apwg":
        return [
            "入口：https://apwg.org/submissions/report-phishing",
            "类型选 Phishing；URL、Brand、Date Received、Message Contents 按草稿填写。",
            "回执邮箱可选；本系统不自动提交。",
        ]
    ch = get(channel)
    tips = [
        f"入口：{ch.entry_url or '见渠道说明'}",
        f"被举报对象填：{payload.get('value', '见正文')}",
    ]
    if ch.body_limit:
        tips.append(f"正文上限 {ch.body_limit} 字，直接用下面这段")
    if ch.captcha != "none":
        tips.append("验证码/滑块需要你手动完成")
    return tips


def draft_channels(harm: str = "") -> list[str]:
    """按 harm 给出应生成的渠道全集：国内推荐渠道 + 3 情报 + 2 半自动。"""
    domestic = [c.id for c in for_harm(harm)] if harm else [c.id for c in for_harm("phishing")]
    # 去重保序
    out = list(dict.fromkeys(domestic + list(INTEL_CHANNELS) + list(SEMI_CHANNELS)))
    return out


def ensure_drafts(
    session: Session,
    asset_id: int,
    *,
    review_item_id: int | None = None,
    channels: list[str] | None = None,
    harm_override: str = "",
    overwrite: bool = False,
) -> list[ReportWorkDraft]:
    """为资产生成草稿（幂等）。只落库，零外部副作用。

    默认不覆盖人工已改的 body/payload：重新生成只刷新 origin_* 与 guide，
    保留人工稿。overwrite=True 才用机器稿覆盖（前端「恢复默认」走另一条路）。
    """
    asset = session.get(Asset, asset_id)
    if asset is None:
        raise LookupError(f"资产不存在：{asset_id}")

    # 归类：人工 override > 审查工单归类 > 机器分类
    harm = ""
    signals = []
    if harm_override:
        harm = harm_override
    elif review_item_id:
        item = session.get(ReviewItem, review_item_id)
        if item and item.harm:
            harm = item.harm
    from sqlalchemy import select as _select

    from ..models import SignalRow

    signals = list(session.scalars(_select(SignalRow).where(SignalRow.asset_id == asset_id)))
    harm_obj = classify(asset, signals, override=harm)

    chans = channels or draft_channels(harm_obj.harm)
    existing = {
        r.channel: r
        for r in session.scalars(select(ReportWorkDraft).where(ReportWorkDraft.asset_id == asset_id)).all()
    }
    out: list[ReportWorkDraft] = []
    for ch in chans:
        content = _build_one(session, asset, ch, harm=harm_obj)
        row = existing.get(ch)
        if row is None:
            row = ReportWorkDraft(
                code=_code(),
                asset_id=asset_id,
                review_item_id=review_item_id,
                channel=ch,
                channel_group=content["channel_group"],
                channel_name=content["channel_name"],
                entry_url=content["entry_url"],
                state=DRAFT_DRAFT,
                harm_type=harm_obj.harm,
                harm_label=harm_obj.label,
                subject=content["subject"],
                body=content["body"],
                origin_body=content["body"],
                payload=content["payload"],
                origin_payload=content["payload"],
                body_limit=content["body_limit"],
                evidence_count=content["evidence_count"],
                file_refs=content["file_refs"],
                guide=content["guide"],
                dry_run=True,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
            session.add(row)
            out.append(row)
        else:
            # 刷新机器原文与元信息；人工稿保留
            row.origin_body = content["body"]
            row.origin_payload = content["payload"]
            row.harm_type = harm_obj.harm
            row.harm_label = harm_obj.label
            row.entry_url = content["entry_url"]
            row.evidence_count = content["evidence_count"]
            row.guide = content["guide"]
            row.body_limit = content["body_limit"]
            if overwrite or not (row.body or "").strip():
                row.body = content["body"]
            if overwrite or not (row.payload or "").strip():
                row.payload = content["payload"]
            row.updated_at = utcnow()
            out.append(row)
    session.flush()
    return out


# ---------------------------------------------------------------- 编辑 / 确认
def update_draft(
    session: Session,
    code: str,
    *,
    subject: str | None = None,
    body: str | None = None,
    payload: str | None = None,
    note: str | None = None,
    editor: str = "",
) -> ReportWorkDraft:
    """人工编辑。只有 draft 状态可改；ready/sent 需先撤回。"""
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if row.state != DRAFT_DRAFT:
        raise ValueError(f"只有草稿状态可编辑（当前 {row.state}），请先撤回确认")
    if subject is not None:
        row.subject = subject[:2000]
    if body is not None:
        row.body = body
    if payload is not None:
        # 校验是合法 JSON，避免前端存进坏数据后发送时解析失败
        try:
            json.loads(payload)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"字段不是合法 JSON：{exc}") from exc
        row.payload = payload
    if note is not None:
        row.note = note[:4000]
    if editor:
        row.note = ((row.note or "") + f"\n[{editor}] 编辑").strip()[:4000]
    row.updated_at = utcnow()
    session.flush()
    return row


def reset_draft(session: Session, code: str) -> ReportWorkDraft:
    """恢复机器生成的原始正文/字段（人工「恢复默认」）。"""
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if row.state != DRAFT_DRAFT:
        raise ValueError("只有草稿状态可恢复默认")
    row.body = row.origin_body
    row.payload = row.origin_payload
    row.subject = ""
    row.updated_at = utcnow()
    session.flush()
    return row


def confirm_draft(session: Session, code: str, *, editor: str, undo: bool = False) -> ReportWorkDraft:
    """人工确认（draft→ready）或撤回（ready→draft）。确认即锁定不可编辑。"""
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if undo:
        if row.state != DRAFT_READY:
            raise ValueError("只有已确认的草稿可撤回")
        row.state = DRAFT_DRAFT
        row.confirmed_at = None
        row.confirmed_by = ""
    else:
        if row.state != DRAFT_DRAFT:
            raise ValueError("只有草稿状态可确认")
        if not (row.body or "").strip():
            raise ValueError("正文为空，不能确认")
        row.state = DRAFT_READY
        row.confirmed_at = utcnow()
        row.confirmed_by = editor or "operator"
    row.updated_at = utcnow()
    session.flush()
    return row


def reject_draft(session: Session, code: str) -> ReportWorkDraft:
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if row.state == DRAFT_SENT:
        raise ValueError("已发送的草稿不能弃用")
    row.state = DRAFT_REJECTED
    row.updated_at = utcnow()
    session.flush()
    return row


def create_blank(
    session: Session,
    asset_id: int,
    channel: str,
    *,
    review_item_id: int | None = None,
    body: str = "",
) -> ReportWorkDraft:
    """从零起草一份（用户「亲自起草」入口），不套机器文案。"""
    asset = session.get(Asset, asset_id)
    if asset is None:
        raise LookupError(f"资产不存在：{asset_id}")
    group = _channel_group(channel)
    row = ReportWorkDraft(
        code=_code(), asset_id=asset_id, review_item_id=review_item_id,
        channel=channel, channel_group=group, channel_name=_channel_name(channel),
        entry_url=_entry_url(channel), state=DRAFT_DRAFT,
        subject="", body=body, origin_body=body,
        payload="{}", origin_payload="{}",
        body_limit=_body_limit(channel), guide=_guide_for(channel, group, {}),
        dry_run=True, created_at=utcnow(), updated_at=utcnow(),
    )
    session.add(row)
    session.flush()
    return row


# ---------------------------------------------------------------- 发送（唯一的外部副作用入口）
def _dc() -> dict[str, Any]:
    from .. import runtime_settings

    return runtime_settings.disclose_config()


def _credential_ready(channel: str, cfg: dict[str, Any]) -> bool:
    if channel in ("threatfox", "malwarebazaar"):
        return bool(cfg.get("abuse_ready"))
    if channel == "spamhaus":
        return bool(cfg.get("spam_ready"))
    return False


def _payload_obj(row: ReportWorkDraft) -> dict[str, Any]:
    try:
        d = json.loads(row.payload or "{}")
        return d if isinstance(d, dict) else {}
    except (ValueError, TypeError):
        return {}


def send_draft(session: Session, code: str, *, force_dry_run: bool = False) -> dict[str, Any]:
    """发送一条草稿。这是全模块唯一触碰外部网络的函数，三重门禁：

    1. state 必须是 ready（人工确认过）；
    2. 运行时 dry_run 必须关闭且凭据齐备，否则只记「模拟发送」；
    3. domestic/semi 组永不 POST，只返回举报页入口，由人亲自提交。

    force_dry_run=True 用于在开发/首次举报阶段强制dry-run，即便配置是 live。
    """
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if row.state != DRAFT_READY:
        raise ValueError(f"只有已确认的草稿可发送（当前 {row.state}）")

    cfg = _dc()
    dry = force_dry_run or bool(cfg.get("dry_run", True)) or not _credential_ready(row.channel, cfg)
    row.dry_run = dry
    row.attempts = int(row.attempts or 0) + 1

    # 国内 / 半自动：永不自动提交，返回入口让人亲自完成
    if row.channel_group in (GROUP_DOMESTIC, GROUP_SEMI):
        row.state = DRAFT_SENT
        row.sent_at = utcnow()
        row.response = "已生成举报入口，请在浏览器亲自提交后登记回执（本系统不自动 POST）"
        row.error = ""
        session.flush()
        return {
            "code": row.code, "channel": row.channel, "group": row.channel_group,
            "mode": "manual", "entry_url": row.entry_url,
            "body": row.body, "payload": _payload_obj(row), "guide": row.guide,
            "state": row.state, "dry_run": True,
        }

    # 情报渠道：dry-run 只记载荷，不发 HTTP
    payload = _payload_obj(row)
    if payload.get("_skip_reason"):
        row.state = DRAFT_SENT
        row.response = "skip：" + str(payload["_skip_reason"])
        row.sent_at = utcnow()
        session.flush()
        return {"code": row.code, "channel": row.channel, "group": GROUP_INTEL,
                "mode": "skipped", "state": row.state, "dry_run": dry,
                "reason": payload["_skip_reason"]}

    if dry:
        row.state = DRAFT_SENT
        row.sent_at = utcnow()
        row.response = f"dry-run：载荷已生成，未真正发出（force={force_dry_run}, cfg_dry={cfg.get('dry_run')}）"
        row.error = ""
        session.flush()
        return {
            "code": row.code, "channel": row.channel, "group": GROUP_INTEL,
            "mode": "dry-run", "state": row.state, "dry_run": True,
            "payload": payload,
        }

    # 真正提交：复用 disclose 的 _http_post，端点/凭据按渠道构造。
    # payload 是人工编辑后的权威内容；_http_post 会自动 JSON 序列化，
    # 唯 MalwareBazaar 需 multipart（APK 样本），这里补上 files。
    try:
        from .disclose import Prepared, _apk_sample, _http_post

        files: dict[str, bytes] | None = None
        if row.channel == "threatfox":
            endpoint = settings.threatfox_api
            headers = {"Auth-Key": cfg["abusech_key"]}
        elif row.channel == "malwarebazaar":
            endpoint = settings.malwarebazaar_api
            headers = {"Auth-Key": cfg["abusech_key"]}
            sample = _apk_sample(session, row.asset_id)
            if sample is None:
                row.state = DRAFT_READY
                row.error = "无新鲜 APK 样本，MalwareBazaar 需 multipart 提交样本本体"
                session.flush()
                return {"code": row.code, "channel": row.channel, "group": GROUP_INTEL,
                        "mode": "live", "state": row.state, "dry_run": False,
                        "ok": False, "response": row.error}
            files = {
                "json_data": json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                "file": read_bytes(sample),
            }
        elif row.channel == "spamhaus":
            kind = "url" if _is_url_payload(payload) else "domain"
            endpoint = settings.spamhaus_api.rstrip("/") + f"/submissions/add/{kind}"
            headers = {"Authorization": f"Bearer {cfg['spamhaus_key']}", "Content-Type": "application/json"}
        else:
            raise ValueError(f"未知情报渠道：{row.channel}")
        prepared = Prepared(
            channel=row.channel, payload=payload, files=files, endpoint=endpoint, headers=headers
        )
        ok, text = _http_post(prepared)
    except Exception as exc:  # noqa: BLE001
        ok, text = False, f"{type(exc).__name__}: {exc}"

    if ok:
        row.state = DRAFT_SENT
        row.sent_at = utcnow()
        row.response = text[:500]
        row.error = ""
    else:
        row.state = DRAFT_READY  # 失败退回已确认，允许人工重试
        row.error = text[:500]
    session.flush()
    return {
        "code": row.code, "channel": row.channel, "group": GROUP_INTEL,
        "mode": "live", "state": row.state, "dry_run": False,
        "ok": ok, "response": text[:200],
    }


def _is_url_payload(payload: dict[str, Any]) -> bool:
    obj = (payload.get("source") or {}).get("object", "") if isinstance(payload.get("source"), dict) else ""
    return isinstance(obj, str) and obj.startswith(("http://", "https://"))


def register_receipt(session: Session, code: str, *, receipt: str, note: str = "") -> ReportWorkDraft:
    """人工在举报页提交后登记回执。"""
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    if row.state != DRAFT_SENT:
        raise ValueError("只有已发送的草稿可登记回执")
    row.receipt = receipt[:1000]
    if note:
        row.note = ((row.note or "") + "\n" + note).strip()[:4000]
    row.updated_at = utcnow()
    session.flush()
    return row


# ---------------------------------------------------------------- 查询
def as_dict(row: ReportWorkDraft) -> dict[str, Any]:
    payload = _payload_obj(row)
    return {
        "code": row.code,
        "asset_id": row.asset_id,
        "review_item_id": row.review_item_id,
        "channel": row.channel,
        "channel_group": row.channel_group,
        "channel_group_label": DRAFT_GROUP_LABELS.get(row.channel_group, ""),
        "channel_name": row.channel_name,
        "entry_url": row.entry_url,
        "state": row.state,
        "harm_type": row.harm_type,
        "harm_label": row.harm_label,
        "subject": row.subject,
        "body": row.body,
        "origin_body": row.origin_body,
        "payload": payload,
        "payload_text": row.payload,
        "origin_payload": row.origin_payload,
        "body_limit": row.body_limit,
        "body_length": len(row.body or ""),
        "evidence_count": row.evidence_count,
        "file_refs": row.file_refs or {},
        "guide": row.guide or [],
        "dry_run": bool(row.dry_run),
        "confirmed_by": row.confirmed_by,
        "confirmed_at": row.confirmed_at.isoformat() if row.confirmed_at else None,
        "sent_at": row.sent_at.isoformat() if row.sent_at else None,
        "receipt": row.receipt,
        "response": row.response,
        "error": row.error,
        "attempts": row.attempts,
        "note": row.note,
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
        "editable": row.state == DRAFT_DRAFT,
    }


def list_drafts(
    session: Session,
    *,
    state: str = "",
    group: str = "",
    channel: str = "",
    limit: int = 60,
    offset: int = 0,
) -> dict[str, Any]:
    from sqlalchemy import func

    stmt = select(ReportWorkDraft)
    count_stmt = select(func.count(ReportWorkDraft.id))
    if state and state in DRAFT_STATES:
        stmt = stmt.where(ReportWorkDraft.state == state)
        count_stmt = count_stmt.where(ReportWorkDraft.state == state)
    if group:
        stmt = stmt.where(ReportWorkDraft.channel_group == group)
        count_stmt = count_stmt.where(ReportWorkDraft.channel_group == group)
    if channel:
        stmt = stmt.where(ReportWorkDraft.channel == channel)
        count_stmt = count_stmt.where(ReportWorkDraft.channel == channel)
    total = int(session.scalar(count_stmt) or 0)
    rows = list(
        session.scalars(
            stmt.order_by(ReportWorkDraft.state == DRAFT_SENT, ReportWorkDraft.updated_at.desc())
            .offset(offset).limit(limit)
        ).all()
    )
    return {
        "items": [as_dict(r) for r in rows],
        "total": total, "limit": limit, "offset": offset,
    }


def get_draft(session: Session, code: str) -> dict[str, Any]:
    row = session.scalar(select(ReportWorkDraft).where(ReportWorkDraft.code == code))
    if row is None:
        raise LookupError(f"草稿不存在：{code}")
    return as_dict(row)


def stats(session: Session) -> dict[str, Any]:
    from sqlalchemy import func

    by_state_rows = session.execute(
        select(ReportWorkDraft.state, func.count(ReportWorkDraft.id)).group_by(ReportWorkDraft.state)
    ).all()
    by_state = {r[0]: int(r[1]) for r in by_state_rows}
    by_group_rows = session.execute(
        select(ReportWorkDraft.channel_group, func.count(ReportWorkDraft.id)).group_by(ReportWorkDraft.channel_group)
    ).all()
    by_group = {r[0]: int(r[1]) for r in by_group_rows}
    cfg = _dc()
    return {
        "by_state": {s: by_state.get(s, 0) for s in DRAFT_STATES},
        "by_group": {g: by_group.get(g, 0) for g in (GROUP_DOMESTIC, GROUP_INTEL, GROUP_SEMI)},
        "total": sum(by_state.values()),
        "pending_confirm": by_state.get(DRAFT_DRAFT, 0),
        "ready": by_state.get(DRAFT_READY, 0),
        "sent": by_state.get(DRAFT_SENT, 0),
        "global_dry_run": bool(cfg.get("dry_run", True)),
        "mode": cfg.get("mode", "dry-run"),
    }
