"""发现源独立进程的持久化队列与心跳（ARC-01）。

主进程与 8 个源进程之间只通过 SQLite 通信：
- ``candidate``：源进程产出的发现候选，主进程按租约领取并唯一落库；
- ``cert_observation``：CT 源产出的原始观测流，下游源按各自游标订阅
  （发布-订阅，一条观测只写一次，不重复入队）；
- ``discover_source_state``：源进程心跳，supervisor 看门狗据此判定僵死并重启。

崩溃语义：candidate 领取时只更新租约、不删除，处理成功才 ack；
主进程被杀后租约超时，未完成候选自动回到 pending，线索不丢。
"""

from __future__ import annotations

import json
import logging
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from ..db import session_scope
from ..domain import utcnow
from ..models import (
    QUEUE_KIND_CANDIDATE,
    QUEUE_KIND_CERT_OBS,
    QUEUE_STATE_DONE,
    QUEUE_STATE_FAILED,
    QUEUE_STATE_PENDING,
    DiscoverQueueItem,
    DiscoverSourceCursor,
    DiscoverSourceState,
)

QUEUE_KIND_SHAPE_OFFER = "shape_offer"

log = logging.getLogger(__name__)

# 观测流订阅者：CT 原始观测只经 keywords/burst 两条链路产出候选；
# morph 消费的是 keywords 产出的 shape_offer，不订阅原始观测。
# 这里若列入 morph，其游标永远为 0，prune 将永远无法清理观测表。
OBS_CONSUMERS = ("keywords", "burst")


def _dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _loads(raw: str) -> dict[str, Any]:
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return {}


class DiscoveryQueue:
    """SQLite 持久化队列；所有方法都是短事务，可跨进程安全调用。"""

    def enqueue(
        self,
        *,
        kind: str = QUEUE_KIND_CANDIDATE,
        source: str,
        payload: dict[str, Any],
        consumer: str = "main",
    ) -> int:
        with session_scope() as s:
            item = DiscoverQueueItem(
                kind=kind,
                source=source,
                consumer=consumer,
                payload=_dumps(payload),
                state=QUEUE_STATE_PENDING,
            )
            s.add(item)
            s.flush()
            return int(item.id)

    def enqueue_many(self, items: list[dict[str, Any]]) -> int:
        if not items:
            return 0
        with session_scope() as s:
            s.add_all(
                DiscoverQueueItem(
                    kind=it.get("kind", QUEUE_KIND_CANDIDATE),
                    source=it["source"],
                    consumer=it.get("consumer", "main"),
                    payload=_dumps(it.get("payload", {})),
                    state=QUEUE_STATE_PENDING,
                )
                for it in items
            )
        return len(items)

    def claim(
        self,
        *,
        consumer: str = "main",
        limit: int = 100,
        lease_seconds: float = 90.0,
        kinds: tuple[str, ...] = (QUEUE_KIND_CANDIDATE, "domain"),
    ) -> list[dict[str, Any]]:
        now = utcnow()
        cutoff = now - timedelta(seconds=lease_seconds)
        with session_scope() as s:
            rows = s.execute(
                select(DiscoverQueueItem)
                .where(
                    DiscoverQueueItem.consumer == consumer,
                    DiscoverQueueItem.kind.in_(kinds),
                    DiscoverQueueItem.state == QUEUE_STATE_PENDING,
                    or_(
                        DiscoverQueueItem.claimed_at.is_(None),
                        DiscoverQueueItem.claimed_at < cutoff,
                    ),
                )
                .order_by(DiscoverQueueItem.id)
                .limit(limit)
            ).scalars().all()
            claimed: list[dict[str, Any]] = []
            for row in rows:
                row.claimed_at = now
                row.attempts = (row.attempts or 0) + 1
                claimed.append(
                    {"id": int(row.id), "source": row.source, "payload": _loads(row.payload)}
                )
        return claimed

    def ack(self, ids: list[int]) -> int:
        if not ids:
            return 0
        now = utcnow()
        with session_scope() as s:
            result = s.execute(
                select(DiscoverQueueItem).where(DiscoverQueueItem.id.in_(ids))
            ).scalars().all()
            for row in result:
                row.state = QUEUE_STATE_DONE
                row.done_at = now
                row.error = ""
                row.claimed_at = None
        return len(ids)

    def fail(self, ids: list[int], error: str) -> int:
        if not ids:
            return 0
        now = utcnow()
        with session_scope() as s:
            rows = s.execute(
                select(DiscoverQueueItem).where(DiscoverQueueItem.id.in_(ids))
            ).scalars().all()
            for row in rows:
                row.state = QUEUE_STATE_FAILED
                row.error = str(error)[:300]
                row.claimed_at = None
                row.done_at = now
        return len(rows)

    # ------------------------------------------------------------ 观测流（发布-订阅）
    def observations_after(
        self, *, consumer: str, last_id: int = 0, limit: int = 200
    ) -> list[tuple[int, dict[str, Any]]]:
        with session_scope() as s:
            rows = s.execute(
                select(DiscoverQueueItem.id, DiscoverQueueItem.payload)
                .where(
                    DiscoverQueueItem.kind == QUEUE_KIND_CERT_OBS,
                    DiscoverQueueItem.id > last_id,
                )
                .order_by(DiscoverQueueItem.id)
                .limit(limit)
            ).all()
        return [(int(qid), _loads(raw)) for qid, raw in rows]

    def cursor(self, consumer: str) -> int:
        with session_scope() as s:
            row = s.get(DiscoverSourceCursor, consumer)
            return int(row.last_id) if row else 0

    def advance_cursor(self, consumer: str, last_id: int) -> None:
        if last_id <= 0:
            return
        for attempt in range(2):
            try:
                with session_scope() as s:
                    row = s.get(DiscoverSourceCursor, consumer)
                    if row is None:
                        s.add(DiscoverSourceCursor(consumer=consumer, last_id=last_id))
                    elif last_id > row.last_id:
                        row.last_id = last_id
                        row.updated_at = utcnow()
                return
            except IntegrityError:
                if attempt:
                    raise

    # ------------------------------------------------------------ 心跳与健康
    def heartbeat(
        self,
        source: str,
        *,
        pid: int,
        contributions: int = 0,
        failures: int = 0,
        error: str = "",
        started: bool = False,
        detail: str = "",
    ) -> None:
        now = utcnow()
        # 心跳线程与源主循环可能并发首次建行，撞唯一键时重试一次更新。
        for attempt in range(2):
            try:
                with session_scope() as s:
                    row = s.get(DiscoverSourceState, source)
                    if row is None:
                        row = DiscoverSourceState(source=source, pid=pid, alive=True, started_at=now)
                        s.add(row)
                    row.pid = pid
                    row.alive = True
                    row.last_heartbeat = now
                    row.heartbeat_epoch = time.time()
                    row.contributions = (row.contributions or 0) + max(0, contributions)
                    row.failures = (row.failures or 0) + max(0, failures)
                    if error:
                        row.last_error = str(error)[:200]
                    elif started:
                        row.last_error = ""
                    if started:
                        row.started_at = now
                    if detail:
                        row.detail = str(detail)[:2000]
                return
            except IntegrityError:
                if attempt:
                    raise

    def note_restart(self, source: str) -> None:
        with session_scope() as s:
            row = s.get(DiscoverSourceState, source)
            if row is not None:
                row.restarts = (row.restarts or 0) + 1
                row.alive = True
                row.last_heartbeat = utcnow()
                row.heartbeat_epoch = time.time()

    def mark_dead(self, source: str, error: str = "") -> None:
        with session_scope() as s:
            row = s.get(DiscoverSourceState, source)
            if row is None:
                return
            row.alive = False
            row.pid = 0
            if error:
                row.last_error = str(error)[:200]

    def source_state(self, source: str) -> dict[str, Any]:
        with session_scope() as s:
            row = s.get(DiscoverSourceState, source)
            return _state_dict(row)

    def all_source_states(self) -> dict[str, dict[str, Any]]:
        with session_scope() as s:
            rows = s.execute(select(DiscoverSourceState)).scalars().all()
            return {row.source: _state_dict(row) for row in rows}

    # ------------------------------------------------------------ 统计与清理
    def stats(self) -> dict[str, Any]:
        with session_scope() as s:
            by_consumer = s.execute(
                select(DiscoverQueueItem.consumer, DiscoverQueueItem.state, func.count())
                .where(DiscoverQueueItem.kind.in_((QUEUE_KIND_CANDIDATE, "domain")))
                .group_by(DiscoverQueueItem.consumer, DiscoverQueueItem.state)
            ).all()
            obs_count = s.scalar(
                select(func.count()).where(DiscoverQueueItem.kind == QUEUE_KIND_CERT_OBS)
            ) or 0
            oldest = s.scalar(
                select(func.min(DiscoverQueueItem.id)).where(
                    DiscoverQueueItem.kind == QUEUE_KIND_CANDIDATE,
                    DiscoverQueueItem.state == QUEUE_STATE_PENDING,
                )
            )
        counts: dict[str, dict[str, int]] = {}
        for consumer, state, cnt in by_consumer:
            counts.setdefault(consumer, {"pending": 0, "done": 0, "failed": 0})
            counts[consumer][state] = int(cnt)
        return {
            "candidates": counts.get("main", {"pending": 0, "done": 0, "failed": 0}),
            "observations": int(obs_count),
            "oldest_pending_id": int(oldest) if oldest else 0,
            "consumers": counts,
        }

    def prune(self, *, done_age_hours: float = 1.0) -> dict[str, int]:
        """清理已 ack 候选与已被全部订阅者消费的观测，防止队列无限膨胀。"""
        cutoff = utcnow() - timedelta(hours=done_age_hours)
        with session_scope() as s:
            done_del = s.execute(
                delete(DiscoverQueueItem).where(
                    DiscoverQueueItem.state.in_((QUEUE_STATE_DONE, QUEUE_STATE_FAILED)),
                    DiscoverQueueItem.done_at.is_not(None),
                    DiscoverQueueItem.done_at < cutoff,
                )
            ).rowcount
            cursors = {
                row.consumer: int(row.last_id)
                for row in s.execute(select(DiscoverSourceCursor)).scalars().all()
            }
            obs_upto = min((cursors.get(c, 0) for c in OBS_CONSUMERS), default=0)
            obs_del = 0
            if obs_upto > 0:
                obs_del = s.execute(
                    delete(DiscoverQueueItem).where(
                        DiscoverQueueItem.kind == QUEUE_KIND_CERT_OBS,
                        DiscoverQueueItem.id <= obs_upto,
                    )
                ).rowcount
        if done_del or obs_del:
            log.debug("发现队列清理：候选 %d 条，观测 %d 条", done_del, obs_del)
        return {"candidates": int(done_del), "observations": int(obs_del)}


def _state_dict(row: DiscoverSourceState | None) -> dict[str, Any]:
    if row is None:
        return {
            "alive": False,
            "pid": 0,
            "last_heartbeat": "",
            "heartbeat_epoch": 0.0,
            "contributions": 0,
            "failures": 0,
            "last_error": "",
            "restarts": 0,
            "detail": "",
        }
    return {
        "alive": bool(row.alive),
        "pid": int(row.pid or 0),
        "started_at": row.started_at.isoformat() if row.started_at else "",
        "last_heartbeat": row.last_heartbeat.isoformat() if row.last_heartbeat else "",
        "heartbeat_epoch": float(row.heartbeat_epoch or 0.0),
        "contributions": int(row.contributions or 0),
        "failures": int(row.failures or 0),
        "last_error": row.last_error or "",
        "restarts": int(row.restarts or 0),
        "detail": row.detail or "",
    }
