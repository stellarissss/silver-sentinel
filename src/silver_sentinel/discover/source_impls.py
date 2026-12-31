"""八个内置发现源实现（ARC-01）。

每个源在独立子进程中运行，只写持久化队列与自身状态文件，不写主业务库。
逻辑从 engine.py 按单一职责拆出，保持与原有发现判据、去重键与统计口径一致。
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import replace
from typing import Any

from sqlalchemy import select

from ..config import settings
from ..db import session_scope
from ..models import TIER_CONFIRMED, TIER_WATCH, Asset
from ..normalize import collapse_host, is_pivot_noise
from .burst import BurstDetector, family_key
from .ct import CertObservation, CertStreamClient, CTLogFollower, fetch_usable_logs
from .dnsprobe import DNSProbe, SeedGenerator
from .engine import (
    BULK_CERT_DAILY,
    BULK_CERT_HINT,
    BULK_CERT_LIMIT,
    BULK_SCAN_DAILY,
    BULK_SCAN_HINT,
    BULK_SCAN_LIMIT,
    BURST_DAILY,
    BURST_SCORE_HINT,
    CERT_SIBLING_CLUSTERS,
    CERT_SIBLING_HINT,
    CERT_SIBLING_LIMIT,
    CERT_SIBLING_MIN_SCORE,
    COLD_THRESHOLD,
    CT_MANAGER_INTERVAL,
    IP_HIT_SCORE,
    IP_POOL_INTERVAL,
    PIVOT_BUDGET,
    PIVOT_HIT_SCORE,
    SHAPE_BATCH,
    SHAPE_INTERVAL,
    SHAPE_MIN_SCORE,
    SHAPE_POOL_LIMIT,
)
from .harvest import Harvester
from .ippool import BadIPPool
from .keywords import get_library
from .morph import BULK_MIN_DOMAINS, is_bulk_batch
from .morph import assess as morph_assess
from .pivot import PivotEngine
from .queue import QUEUE_KIND_CERT_OBS, QUEUE_KIND_SHAPE_OFFER
from .sources import Source, registry

log = logging.getLogger(__name__)


# ---------------------------------------------------------------- 公共构造
def _candidate(
    obs: CertObservation | None,
    *,
    kind: str,
    value: str,
    score: float,
    terms: list[str],
    host: str,
    fast_screen: bool,
    dedupe_key: str,
    source: str,
) -> dict[str, Any]:
    return {
        "op": "candidate",
        "obs": obs.as_dict() if obs is not None else None,
        "kind": kind,
        "value": value,
        "score": round(float(score), 3),
        "terms": list(terms)[:12],
        "host": host,
        "fast_screen": bool(fast_screen),
        "dedupe_key": dedupe_key,
        "source": source,
    }


def _metric(metrics: dict[str, int], *, source: str) -> dict[str, Any]:
    return {"op": "metric", "metrics": metrics, "source": source}


def _obs_from_dict(data: dict[str, Any]) -> CertObservation:
    return CertObservation(
        domain=str(data.get("domain") or ""),
        all_domains=list(data.get("all_domains") or []),
        issuer=str(data.get("issuer") or ""),
        not_before=str(data.get("not_before") or ""),
        fingerprint=str(data.get("fingerprint") or ""),
        log_url=str(data.get("log_url") or ""),
        entry_index=int(data.get("entry_index") or 0),
        source=str(data.get("source") or "ct_poll"),
        note=str(data.get("note") or ""),
    )


def _looks_like_bulk_batch(domains: list[str]) -> bool:
    try:
        return is_bulk_batch(domains)
    except Exception:  # noqa: BLE001 形态模块故障不该影响采纳
        return False


def _daily_budget(state: dict[str, Any], key: str, limit: int) -> bool:
    today = time.strftime("%Y-%m-%d")
    if state.get("day") != today:
        state["day"] = today
        state["used"] = 0
    if state["used"] >= limit:
        return False
    state["used"] += 1
    return True


# ---------------------------------------------------------------- 1. CT
@registry.register
class CTSource(Source):
    name = "ct"
    description = "CT 日志跟随与批量证书采纳；产出原始观测流供下游订阅"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._stop = threading.Event()
        self._followers: list[CTLogFollower] = []
        self._stream: CertStreamClient | None = None
        self._bulk_state: dict[str, Any] = {}
        self._bulk_seen: set[str] = set()

    def _resolve_logs(self) -> list[str]:
        configured = [u.strip() for u in settings.ct_poll_logs.split(",") if u.strip()]
        if configured:
            return configured
        return fetch_usable_logs(limit=settings.ct_poll_logs_limit)

    def _spawn_follower(self, url: str) -> None:
        slug = url.rstrip("/").rsplit("/", 1)[-1][:24] or "log"
        if slug == "log":
            parts = [p for p in url.rstrip("/").split("/") if p]
            slug = (parts[-1] if parts else "log")[:24]
        follower = CTLogFollower(
            url,
            settings.data_dir / "ct_state" / f"{slug}.json",
            batch=max(64, settings.ct_poll_batch),
        )
        self._followers.append(follower)
        threading.Thread(
            target=self._ct_loop, args=(follower,), name=f"src-ct-{slug}", daemon=True
        ).start()

    def _ct_loop(self, follower: CTLogFollower) -> None:
        while not self._stop.is_set() and not self.ctx.should_stop() and not getattr(follower, "retired", False):
            started = time.monotonic()
            try:
                follower.catch_up(
                    self._on_ct_batch,
                    max_batches=80,
                    budget=max(6.0, settings.ct_poll_interval * 0.8),
                )
            except Exception as exc:  # noqa: BLE001
                log.debug("CT 轮询异常 %s：%s", follower.url, exc)
                self.heartbeat(failures=1, error=str(exc)[:200])
            elapsed = time.monotonic() - started
            self._stop.wait(max(2.0, settings.ct_poll_interval - elapsed))

    def _on_ct_batch(self, observations: list[CertObservation]) -> None:
        if not observations:
            return
        self.ctx.queue.enqueue_many(
            [
                {
                    "kind": QUEUE_KIND_CERT_OBS,
                    "source": "ct",
                    "consumer": "",
                    "payload": obs.as_dict(),
                }
                for obs in observations
            ]
        )
        batch: list[dict[str, Any]] = [_metric({"seen": len(observations)}, source="ct")]
        for obs in observations:
            if len(obs.all_domains) >= BULK_MIN_DOMAINS:
                batch.extend(self._adopt_bulk_cert(obs))
        self.emit_many(batch, source="ct")
        self.contributions += len(observations)

        self.heartbeat()

    def _adopt_bulk_cert(self, obs: CertObservation) -> list[dict[str, Any]]:
        fp = obs.fingerprint or ""
        if not fp or fp in self._bulk_seen:
            return []
        self._bulk_seen.add(fp)
        if len(self._bulk_seen) > 200_000:
            self._bulk_seen.clear()
        if not _looks_like_bulk_batch(obs.all_domains) or not _daily_budget(
            self._bulk_state, "bulk_scan", BULK_SCAN_DAILY
        ):
            return []
        lib = get_library()
        roots: dict[str, float] = {}
        for raw in obs.all_domains:
            host = str(raw).lower().strip(".")
            if not host or "." not in host:
                continue
            root = collapse_host(host) if settings.discover_collapse_subdomains else host
            if not root or root in roots or lib.is_whitelisted(root) or is_pivot_noise(root):
                continue
            try:
                roots[root] = morph_assess(root).score
            except Exception:  # noqa: BLE001
                roots[root] = 0.0
        if len(roots) < BULK_MIN_DOMAINS:
            return []
        picked = sorted(roots.items(), key=lambda kv: -kv[1])[:BULK_SCAN_LIMIT]
        reason = f"批量签发：同证书 {len(roots)} 个域名，{obs.issuer[:48] or '未知签发者'}"
        base = replace(obs, source="ct_bulk", note=reason)
        out: list[dict[str, Any]] = []
        for root, _score in picked:
            row_obs = replace(base, domain=root, all_domains=[root])
            out.append(
                _candidate(
                    row_obs, kind="domain", value=root, score=BULK_SCAN_HINT,
                    terms=["bulk_cert_scan"], host=root, fast_screen=False,
                    dedupe_key="bulk:" + root, source="ct_bulk",
                )
            )
        if out:
            out.append(_metric({"bulk_scanned": 1, "bulk_adopted": len(out)}, source="ct"))
            log.info("批量证书：%s（%d 域名）采纳 %d 个候选", obs.domain, len(roots), len(out))
        return out

    def run(self) -> None:
        (settings.data_dir / "ct_state").mkdir(parents=True, exist_ok=True)
        self.heartbeat(started=True)
        try:
            urls = self._resolve_logs()
        except Exception as exc:  # noqa: BLE001
            log.warning("CT 日志清单解析失败：%s", exc)
            urls = []
            self.heartbeat(failures=1, error=str(exc)[:200])
        for url in urls:
            if self.ctx.should_stop():
                return
            self._spawn_follower(url)
        if settings.ct_stream_enabled and settings.ct_stream_url:
            self._stream = CertStreamClient(settings.ct_stream_url, self._on_ct_batch)
            self._stream.start()
        while not self.ctx.should_stop():
            if self._stop.wait(min(30.0, CT_MANAGER_INTERVAL)):
                return
            frozen = [f for f in list(self._followers) if f.frozen and not getattr(f, "retired", False)]
            detail = json.dumps(
                [f.status() for f in self._followers if not getattr(f, "retired", False)],
                ensure_ascii=False,
            )
            self.heartbeat(detail=detail)
            if not frozen:
                continue
            try:
                candidates = self._resolve_logs()
            except Exception:  # noqa: BLE001
                continue
            used = {f.url.rstrip("/") for f in self._followers}
            for dead in frozen:
                dead.retired = True
                spare = [u for u in candidates if u.rstrip("/") not in used]
                if not spare:
                    self.heartbeat(failures=1, error=f"follower 冻结且无替换：{dead.url}")
                    continue
                used.add(spare[0].rstrip("/"))
                self.heartbeat(failures=1, error=f"follower 冻结 {dead.url}，已改跟 {spare[0]}")
                self._spawn_follower(spare[0])
        self._stop.set()
        if self._stream:
            self._stream.stop()


# ---------------------------------------------------------------- 2. Keywords
@registry.register
class KeywordsSource(Source):
    name = "keywords"
    description = "订阅 CT 观测流，词库快筛、证书兄弟扩散与形态池供给"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self.lib = get_library()
        self._shape_seen: set[str] = set()
        self._bulk_state: dict[str, Any] = {}

    def _spread_cert_siblings(self, obs: CertObservation, origin: str) -> list[dict[str, Any]]:
        siblings: list[str] = []
        for raw in obs.all_domains:
            host = str(raw).lower().strip(".")
            if not host or "." not in host:
                continue
            root = collapse_host(host) if settings.discover_collapse_subdomains else host
            if not root or root == origin or root in siblings:
                continue
            if self.lib.is_whitelisted(root) or is_pivot_noise(root):
                continue
            siblings.append(root)
        if not siblings:
            return []
        bulk = _looks_like_bulk_batch(siblings) and _daily_budget(
            self._bulk_state, "bulk_certs", BULK_CERT_DAILY
        )
        limit = BULK_CERT_LIMIT if bulk else CERT_SIBLING_LIMIT
        hint = BULK_CERT_HINT if bulk else CERT_SIBLING_HINT
        sib_obs = replace(obs, source="ct_san")
        out = [
            _candidate(
                sib_obs, kind="domain", value=root, score=hint,
                terms=["bulk_cert" if bulk else "cert_sibling"], host=root,
                fast_screen=False, dedupe_key="san:" + root, source="ct_san",
            )
            for root in siblings[:limit]
        ]
        metrics = {"cert_siblings": len(out)}
        if bulk:
            metrics["bulk_certs"] = 1
        if out:
            out.append(_metric(metrics, source="keywords"))
        return out

    def _handle(self, obs: CertObservation) -> list[dict[str, Any]]:
        metrics: dict[str, int] = {}
        host = obs.domain.lower().strip(".")
        if not host or "." not in host:
            return []
        if self.lib.is_whitelisted(host):
            return [_metric({"whitelisted": 1}, source="keywords")]
        domain = collapse_host(host) if settings.discover_collapse_subdomains else host
        if not domain:
            return []
        result = self.lib.match_domain(host)
        if not result.hits and result.score < COLD_THRESHOLD:
            # 形态候选交给 morph 源做 DNS 校验，不在此落库
            try:
                verdict = morph_assess(host)
            except Exception:  # noqa: BLE001
                verdict = None
            if verdict is not None and verdict.score >= SHAPE_MIN_SCORE:
                key = "shape:" + host
                if key not in self._shape_seen:
                    self._shape_seen.add(key)
                    if len(self._shape_seen) > SHAPE_POOL_LIMIT * 2:
                        self._shape_seen.clear()
                    self.ctx.queue.enqueue(
                        kind=QUEUE_KIND_SHAPE_OFFER,
                        source="keywords",
                        consumer="morph",
                        payload={"host": host, "score": round(verdict.score, 3)},
                    )
                    metrics["shape_seen"] = 1
            metrics["cold"] = 1
            return [_metric(metrics, source="keywords")]
        if result.score < COLD_THRESHOLD:
            return [_metric({"cold": 1}, source="keywords")]

        metrics["matched"] = 1
        out: list[dict[str, Any]] = [
            _metric(metrics, source="keywords"),
            _candidate(
                obs, kind="domain", value=domain, score=result.score,
                terms=result.terms, host=host, fast_screen=True,
                dedupe_key=domain, source=obs.source,
            ),
        ]
        if result.score >= CERT_SIBLING_MIN_SCORE and any(
            getattr(hit, "cluster", "") in CERT_SIBLING_CLUSTERS for hit in result.hits
        ):
            out.extend(self._spread_cert_siblings(obs, domain))
        return out

    def run(self) -> None:
        self.heartbeat(started=True)
        cursor = self.ctx.queue.cursor(self.name)
        idle = 0
        while not self.ctx.should_stop():
            try:
                rows = self.ctx.queue.observations_after(
                    consumer=self.name, last_id=cursor, limit=200
                )
                if rows:
                    idle = 0
                    batch: list[dict[str, Any]] = []
                    for qid, data in rows:
                        batch.extend(self._handle(_obs_from_dict(data)))
                        cursor = qid
                    if batch:
                        self.emit_many(batch, source="keywords")
                    self.ctx.queue.advance_cursor(self.name, cursor)
                    self.heartbeat()
                else:
                    idle += 1
                    if idle % 20 == 0:
                        self.heartbeat()
                    self.ctx.wait(1.5)
            except Exception as exc:  # noqa: BLE001
                log.warning("关键词源异常：%s", exc, exc_info=True)
                self.heartbeat(failures=1, error=str(exc)[:200])
                self.ctx.wait(1.0)


# ---------------------------------------------------------------- 3. Burst
@registry.register
class BurstSource(Source):
    name = "burst"
    description = "订阅 CT 观测流，按前缀族/签发者聚合批量单域名站群"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._burst = BurstDetector()
        self._day = ""
        self._today = 0

    def _budget_available(self) -> bool:
        today = time.strftime("%Y-%m-%d")
        if self._day != today:
            self._day = today
            self._today = 0
        return self._today < BURST_DAILY

    def _handle(self, obs: CertObservation) -> list[dict[str, Any]]:
        picked = self._burst.observe(
            obs,
            allowed=lambda root: not get_library().is_whitelisted(root),
            limit=BULK_SCAN_LIMIT,
            adoptable=self._budget_available(),
        )
        if not picked:
            return []
        fams = {family_key(root) for root, _ in picked}
        family = next(iter(fams)) if len(fams) == 1 else None
        issuer = obs.issuer[:48] or "未知签发者"
        reason = (
            f"站群前缀族 {family}：累计 {len(picked)} 个同族域名（固定字母前缀+变数字），{issuer}"
            if family
            else f"批量单域名证书：同签发者同时段 {len(picked)} 个同形态域名，{issuer}"
        )
        base = replace(obs, source="ct_burst", note=reason)
        out: list[dict[str, Any]] = []
        for root, _score in picked:
            row_obs = replace(base, domain=root, all_domains=[root], fingerprint="")
            out.append(
                _candidate(
                    row_obs, kind="domain", value=root, score=BURST_SCORE_HINT,
                    terms=["burst_cert"], host=root, fast_screen=False,
                    dedupe_key="burst:" + root, source="ct_burst",
                )
            )
        self._today += 1
        out.append(_metric({"burst_batches": 1, "burst_adopted": len(out)}, source="burst"))
        log.info("单域名证书站群：%s 触发一批，采纳 %d 个候选", obs.domain, len(out))
        return out

    def run(self) -> None:
        self.heartbeat(started=True)
        cursor = self.ctx.queue.cursor(self.name)
        idle = 0
        while not self.ctx.should_stop():
            try:
                rows = self.ctx.queue.observations_after(
                    consumer=self.name, last_id=cursor, limit=200
                )
                if rows:
                    idle = 0
                    batch: list[dict[str, Any]] = []
                    for qid, data in rows:
                        batch.extend(self._handle(_obs_from_dict(data)))
                        cursor = qid
                    if batch:
                        self.emit_many(batch, source="burst")
                    self.ctx.queue.advance_cursor(self.name, cursor)
                    self.heartbeat()
                else:
                    idle += 1
                    if idle % 20 == 0:
                        self.heartbeat()
                    self.ctx.wait(1.5)
            except Exception as exc:  # noqa: BLE001
                log.warning("站群聚合源异常：%s", exc, exc_info=True)
                self.heartbeat(failures=1, error=str(exc)[:200])
                self.ctx.wait(1.0)


# ---------------------------------------------------------------- 4. Morph
@registry.register
class MorphSource(Source):
    name = "morph"
    description = "消费形态池，用 DNS 与已知涉老 IP 池交叉确认"
    cycle_seconds = SHAPE_INTERVAL

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._dns = DNSProbe(settings.data_dir / "dns_cache.json")
        self._ippool = BadIPPool(settings.data_dir / "bad_ips.json")

    def run(self) -> None:
        """一轮处理一批 shape_offer；形态池完全由队列承载，进程可随时退出。"""
        self.heartbeat(started=True)
        try:
            offers = self.ctx.queue.claim(
                consumer=self.name, limit=SHAPE_BATCH, kinds=(QUEUE_KIND_SHAPE_OFFER,)
            )
            batch: list[str] = []
            ids: list[int] = []
            for item in offers:
                ids.append(item["id"])
                host = str(item["payload"].get("host") or "").lower().strip(".")
                if host:
                    batch.append(host)
            hits = 0
            if batch:
                self._ippool = BadIPPool(settings.data_dir / "bad_ips.json")
                for res in self._dns.probe_many(batch):
                    if not res.a_records:
                        continue
                    for ip in res.a_records:
                        entry = self._ippool.lookup(ip)
                        if entry is None:
                            continue
                        self._ippool.note_hit(ip, res.domain)
                        note = f"与已确认涉老站共用服务器 {ip}"
                        if entry.assets:
                            note += f"（同机：{entry.assets[0]}）"
                        obs = CertObservation(
                            domain=res.domain, all_domains=[res.domain], issuer="",
                            not_before="", fingerprint="", log_url="", entry_index=0,
                            source="ip_pool", note=note,
                        )
                        self.emit(
                            _candidate(
                                obs, kind="domain", value=res.domain, score=IP_HIT_SCORE,
                                terms=["ip_pool"], host=res.domain, fast_screen=False,
                                dedupe_key="ip_pool:" + res.domain, source="ip_pool",
                            )
                        )
                        hits += 1
                        break
            if ids:
                self.ctx.queue.ack(ids)
            metrics = {"shape_resolved": len(batch), "ip_hits": hits, "ip_pool": len(self._ippool)}
            if hits:
                self.emit(_metric(metrics, source="morph"))
                log.info("形态预筛：%d 个候选命中已知涉老 IP", hits)
            self.contributions += hits
            self.heartbeat()
        except Exception as exc:  # noqa: BLE001
            log.warning("形态预筛源异常：%s", exc, exc_info=True)
            self.heartbeat(failures=1, error=str(exc)[:200])
            raise


# ---------------------------------------------------------------- 5. DNSProbe
@registry.register
class DNSSource(Source):
    name = "dnsprobe"
    description = "种子词根派生 + DNS 存在性探测"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._seeds = SeedGenerator()
        self._dns = DNSProbe(settings.data_dir / "dns_cache.json")
        self._offset = 0

    def run(self) -> None:
        self.heartbeat(started=True)
        if self.ctx.wait(20):
            return
        while not self.ctx.should_stop():
            try:
                batch = self._seeds.candidates(self._offset, 300)
                self._offset = (self._offset + 300) % max(1, len(self._seeds.seeds))
                found = self._dns.probe_many(d for d, _ in batch)
                origin_map = dict(batch)
                lib = get_library()
                out: list[dict[str, Any]] = []
                for res in found:
                    domain = res.domain
                    if lib.is_whitelisted(domain):
                        out.append(_metric({"whitelisted": 1}, source="dnsprobe"))
                        continue
                    match = lib.match_domain(domain)
                    score = max(match.score, 0.45)
                    obs = CertObservation(
                        domain=domain, all_domains=[domain], issuer="", not_before="",
                        fingerprint="", log_url="dns_probe", entry_index=0, source="dns_probe",
                    )
                    out.extend([
                        _metric({"seen": 1, "matched": 1}, source="dnsprobe"),
                        _candidate(
                            obs, kind="domain", value=domain, score=score,
                            terms=match.terms or [origin_map.get(domain, "")],
                            host=domain, fast_screen=True, dedupe_key=domain,
                            source="dns_probe",
                        ),
                    ])
                if out:
                    self.emit_many(out, source="dnsprobe")
                self.contributions += len(found)

                self.heartbeat()
                log.info("DNS 探测：%d 个候选，%d 个已注册", len(batch), len(found))
            except Exception as exc:  # noqa: BLE001
                log.warning("DNS 探测源异常：%s", exc, exc_info=True)
                self.heartbeat(failures=1, error=str(exc)[:200])
            if self.ctx.wait(45):
                return


# ---------------------------------------------------------------- 6. Harvest
@registry.register
class HarvestSource(Source):
    name = "harvest"
    description = "按话术检索外部索引（urlscan 标题）"
    cycle_seconds = max(300, settings.harvest_interval_seconds)

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._harvester: Harvester | None = None

    def run(self) -> None:
        try:
            self._harvester = Harvester(
                per_round=settings.harvest_queries_per_round,
                state_path=settings.data_dir / "harvest_state.json",
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("外部线索源初始化失败：%s", exc)
            self.heartbeat(failures=1, error=str(exc)[:200])
            raise
        self.heartbeat(started=True)
        try:
            hits = self._harvester.run_round()
            lib = get_library()
            out: list[dict[str, Any]] = []
            queued = 0
            for hit in hits or []:
                host = (hit.host or "").lower().strip(".")
                if host.startswith("www."):
                    host = host[4:]
                if not host or "." not in host:
                    continue
                if lib.is_whitelisted(host):
                    out.append(_metric({"whitelisted": 1}, source="harvest"))
                    continue
                out.append(
                    _candidate(
                        hit.observation(), kind="domain", value=host, score=hit.score,
                        terms=[hit.query], host=host, fast_screen=False,
                        dedupe_key=host, source="harvest",
                    )
                )
                queued += 1
            if out:
                self.emit_many(out, source="harvest")
            if queued:
                log.info("外部线索：%d 条命中，%d 条入池", len(hits), queued)
            self.contributions += queued
            self.heartbeat()
        except Exception as exc:  # noqa: BLE001
            log.warning("外部线索源异常：%s", exc, exc_info=True)
            self.heartbeat(failures=1, error=str(exc)[:200])
            raise


# ---------------------------------------------------------------- 7. IPPool
@registry.register
class IPPoolSource(Source):
    name = "ippool"
    description = "从高置信资产重建涉老 IP 池并反查同机域名"
    cycle_seconds = IP_POOL_INTERVAL

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._ippool = BadIPPool(settings.data_dir / "bad_ips.json")
        self._dns = DNSProbe(settings.data_dir / "dns_cache.json")
        self._lib = get_library()

    def run(self) -> None:
        self.heartbeat(started=True)
        try:
            self._ippool = BadIPPool(settings.data_dir / "bad_ips.json")
            added = 0
            out: list[dict[str, Any]] = []
            with session_scope() as s:
                rows = s.execute(
                    select(Asset.value, Asset.tier, Asset.meta).where(
                        Asset.tier.in_((TIER_WATCH, TIER_CONFIRMED)),
                        Asset.kind == "domain",
                    )
                ).all()
            for value, tier, meta in rows:
                facts = (meta or {}).get("facts") or {}
                elder = facts.get("elder") or {}
                priority = elder.get("priority") if isinstance(elder, dict) else ""
                if not (tier == TIER_CONFIRMED or priority == "P0" or facts.get("apk_danger")):
                    continue
                reason = "涉老 P0" if priority == "P0" else ("安装包高危" if facts.get("apk_danger") else "已确认")
                for ip in facts.get("ips") or []:
                    if self._ippool.observe(
                        str(ip), asset=value, reason=reason, asn=str(facts.get("asn") or "")
                    ):
                        added += 1
                    for sibling in self._dns.cache.reverse(str(ip)):
                        if sibling == value or self._lib.is_whitelisted(sibling):
                            continue
                        self._ippool.observe(str(ip), asset=value, reason=reason + "（同机反查）")
                        note = f"与已确认涉老站共用服务器 {ip}（同机：{value}）"
                        obs = CertObservation(
                            domain=sibling, all_domains=[sibling], issuer="", not_before="",
                            fingerprint="", log_url="", entry_index=0,
                            source="ip_pool", note=note,
                        )
                        out.append(
                            _candidate(
                                obs, kind="domain", value=sibling, score=IP_HIT_SCORE,
                                terms=["ip_pool"], host=sibling, fast_screen=False,
                                dedupe_key="ip_pool:" + sibling, source="ip_pool",
                            )
                        )
            if added:
                self._ippool.prune_dirty()
                log.info("IP 池更新：%d 个新 IP，池内 %d 条", added, len(self._ippool))
            out.append(_metric({"ip_pool": len(self._ippool), "ip_hits": max(0, len(out) - 1)}, source="ippool"))
            self.emit_many(out, source="ippool")
            self.contributions += added
            self.heartbeat()
        except Exception as exc:  # noqa: BLE001
            log.warning("IP 池源异常：%s", exc, exc_info=True)
            self.heartbeat(failures=1, error=str(exc)[:200])
            raise


# ---------------------------------------------------------------- 8. Pivot
@registry.register
class PivotSource(Source):
    name = "pivot"
    description = "对高置信涉老资产做证书与同 IP 扩散"
    cycle_seconds = IP_POOL_INTERVAL

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._pivoter = PivotEngine()
        self._lib = get_library()

    def run(self) -> None:
        self.heartbeat(started=True)
        try:
            todo: list[tuple[int, str, list[str]]] = []
            with session_scope() as s:
                rows = s.execute(
                    select(Asset.id, Asset.value, Asset.meta).where(
                        Asset.tier.in_((TIER_WATCH, TIER_CONFIRMED)),
                        Asset.kind == "domain",
                    )
                ).all()
            for asset_id, value, meta in rows:
                meta = meta or {}
                facts = meta.get("facts") or {}
                elder = facts.get("elder") or {}
                if not isinstance(elder, dict):
                    continue
                if not (elder.get("elder") and elder.get("priority") in ("P0", "P1")):
                    continue
                if meta.get("pivot_at"):
                    continue
                todo.append((asset_id, value, [str(ip) for ip in (facts.get("ips") or [])]))
                if len(todo) >= PIVOT_BUDGET:
                    break
            added = 0
            for asset_id, value, ips in todo:
                try:
                    hits = self._pivoter.expand(value, ips=ips)
                except Exception as exc:  # noqa: BLE001
                    log.debug("扩散失败 %s：%s", value, exc)
                    continue
                kept = 0
                out: list[dict[str, Any]] = []
                for hit in hits:
                    if self._lib.is_whitelisted(hit.domain):
                        continue
                    obs = CertObservation(
                        domain=hit.domain, all_domains=[hit.domain], issuer="",
                        not_before="", fingerprint="", log_url="", entry_index=0,
                        source=hit.source, note=hit.detail,
                    )
                    out.append(
                        _candidate(
                            obs, kind="domain", value=hit.domain, score=PIVOT_HIT_SCORE,
                            terms=[hit.source], host=hit.domain, fast_screen=False,
                            dedupe_key=f"{hit.source}:" + hit.domain, source=hit.source,
                        )
                    )
                    kept += 1
                out.append(
                    {
                        "op": "pivot_done",
                        "asset_id": asset_id,
                        "pivot_hits": kept,
                        "source": "pivot",
                    }
                )
                out.append(_metric({"pivot_hits": kept}, source="pivot"))
                self.emit_many(out, source="pivot")
                added += kept
                if kept:
                    log.info("同源扩散：%s 带出 %d 个域名（共命中 %d）", value, kept, len(hits))
            self.contributions += added
            self.heartbeat()
        except Exception as exc:  # noqa: BLE001
            log.warning("同源扩散源异常：%s", exc, exc_info=True)
            self.heartbeat(failures=1, error=str(exc)[:200])
            raise
