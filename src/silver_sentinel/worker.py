"""常驻工作线程：把「取证」从主周期里拆出来，并给每条后台线装心跳。

为什么拆
--------
原来的结构是：调度线程每 60 秒跑一次 run_cycle，取证是其中第 3 步。
于是一个周期有多长，取证就有多稀疏——建图 40 秒、富化 20 秒、取证 45 秒，
一轮两分钟，实际取证速率只有设计的 1/3。更糟的是任何一步卡住，取证全停。

现在：
- 调度线程只管研判 / 富化 / 建图，绝不等 Chromium；
- 取证线程独立常驻，抓到一条就继续抓下一条，队列空了才慢下来；
- 巡检线程每 30 分钟清一次台账与临时文件，磁盘不够时主动降级；
- 看门狗每 60 秒检查上面三条线的心跳，线程死了就重拉——24/7 无人值守时，
  「线程悄悄死掉、界面还在转圈」比报错更难发现。

所有线程都用 daemon=True：主进程退出时不留孤儿进程。
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, or_, select

from . import runtime_settings
from .config import settings
from .db import session_scope
from .domain import utcnow
from .models import (
    TIER_CANDIDATE,
    TIER_CONFIRMED,
    TIER_WATCH,
    Asset,
    CaptureTask,
    TaskRun,
)

log = logging.getLogger(__name__)

# name -> {"at": monotonic, **info}
_HEARTBEATS: dict[str, dict[str, Any]] = {}
_HB_LOCK = threading.Lock()

_STOP = threading.Event()
_THREADS: dict[str, threading.Thread] = {}
_STARTED = False
_START_LOCK = threading.Lock()


def beat(name: str, **info: Any) -> None:
    with _HB_LOCK:
        entry = _HEARTBEATS.setdefault(name, {})
        entry.update(info)
        entry["at"] = time.monotonic()
        entry["iso"] = utcnow().isoformat()


def heartbeat_snapshot() -> dict[str, Any]:
    now = time.monotonic()
    with _HB_LOCK:
        return {
            name: {**info, "age_s": round(now - info.get("at", now), 1)}
            for name, info in _HEARTBEATS.items()
        }


def is_alive(name: str) -> bool:
    thread = _THREADS.get(name)
    return bool(thread and thread.is_alive())


def capture_worker_alive() -> bool:
    return is_alive("capture")


# ---------------------------------------------------------------- 取证线程


class CaptureWorker:
    """单线程取证循环。

    Chromium 在这台 2G 机器上只能开一个：并发两个必然 OOM，而 OOM 会让
    整个进程被内核杀掉，比慢一点严重得多。所以「快」靠的是不空转，不是并发。
    """

    def __init__(self) -> None:
        self.interval = max(5, settings.capture_interval_seconds)
        self.runs = 0
        self.captured = 0
        self.failed = 0
        self.idle_rounds = 0
        self.last: dict[str, Any] = {}

    def tick(self) -> int:
        """跑一批。返回实际执行条数。

        每轮先问 `capture_budget()`：按实时内存 + swap 压力决定这一轮能拉几条
        Chromium（0/1/max_batch）。标准从"固定内存阈值"改成"尽量不碰 swap"：
        内存宽裕且 swap 空闲就多取，swap 增长就降速，swap 吃紧就停一轮。
        停一轮时任务留在队列里，压力缓解后下一轮接着跑，不会丢线索。
        """
        from .capture import backfill, capture_budget, queue_summary, run_batch

        t0 = time.monotonic()
        budget = capture_budget()
        if budget.slots <= 0:
            self.idle_rounds += 1
            log.warning(
                "取证降速：%s（可用内存 %.0fMB，swap %.0fMB），暂停本轮等待内存恢复",
                budget.reason, budget.avail_mb, budget.swap_used_mb,
            )
            beat(
                "capture",
                throttled=True,
                reason=budget.reason,
                avail_mb=round(budget.avail_mb),
                swap_mb=round(budget.swap_used_mb),
            )
            return 0
        added = backfill(limit=settings.capture_backfill_limit)
        result = run_batch(limit=budget.slots)
        spent = time.monotonic() - t0
        ran = int(result.get("ran") or 0)
        ok = int(result.get("ok") or 0)
        self.runs += 1
        self.captured += ok
        self.failed += max(0, ran - ok)
        self.last = {
            "at": utcnow().isoformat(),
            "added": added,
            "ran": ran,
            "ok": ok,
            "elapsed": round(spent, 1),
            "budget": budget.slots,
            "avail_mb": round(budget.avail_mb),
            "swap_mb": round(budget.swap_used_mb),
            "queue": queue_summary(),
        }
        # 一轮耗时异常要留痕。线上踩过：某个站把 Playwright 卡住，整个
        # 取证队列 12 分钟没动静，而日志里一个字都没有——只能靠人工上去
        # ps 线程才看得出来。
        if spent > 90:
            log.warning(
                "取证一轮耗时 %.0fs（added=%s ran=%s ok=%s），可能是目标把浏览器卡住了",
                spent, added, ran, ok,
            )
        beat("capture", runs=self.runs, ok=self.captured, failed=self.failed,
             ran=ran, elapsed=round(spent, 1))
        return ran

    def run_forever(self) -> None:
        log.info("取证线程已启动，基础间隔 %ss", self.interval)
        # 启动先跑一轮：进程重启后积压的任务不该再等一个 tick
        while not _STOP.is_set():
            ran = 0
            try:
                if settings.capture_enabled:
                    ran = self.tick()
            except Exception as exc:  # noqa: BLE001 一条失败不能杀掉整条线
                self.failed += 1
                beat("capture", error=f"{type(exc).__name__}: {exc}"[:200])
                log.warning("取证线程异常：%s", exc, exc_info=True)
            if ran:
                # 有活就立刻接上：这里的 1 秒只是让调度线程透口气，
                # 不是节拍。原来用 `interval - elapsed`，一条取证 5 秒就要
                # 白等 10 秒，等于自废三分之二吞吐。
                self.idle_rounds = 0
                pause = 1.0
            else:
                self.idle_rounds += 1
                # 队列空时逐步退避到 4 倍间隔，减少 SQLite 轮询与日志噪声
                pause = min(self.interval * 4, self.interval * (1 + self.idle_rounds * 0.5))
            _STOP.wait(max(0.5, pause))


# ---------------------------------------------------------------- 自动分发线程


class DiscloseWorker:
    """单线程分发循环：把 approved 工单投到外部情报渠道。

    为什么要独立常驻而不是塞进监控周期：分发是「低频、网络 IO、可失败重试」的活，
    跟取证抢 Chromium 没关系，但也不该拖住主周期。失败由 DisclosureRecord 的
    next_retry_at 驱动，线程只需按固定节拍扫描待办即可。
    """

    def __init__(self) -> None:
        self.interval = max(30, settings.disclose_interval)
        self.runs = 0
        self.processed = 0
        self.sent = 0
        self.failed = 0
        self.last: dict[str, Any] = {}

    def tick(self) -> int:
        """v1.17 起：只生成草稿，绝不自动提交。

        P0 的 disclose.run_once 会直接 POST 到外部渠道，与「材料先生成、由人亲自
        确认发送」冲突。这里改为给 approved 工单补齐可编辑草稿；真正的提交只在
        前端点「确认发送」时由 drafts.send_draft 触发，且默认 dry-run。
        """
        from .report import drafts

        t0 = time.monotonic()
        with session_scope() as s:
            # 所有 approved 且尚无草稿的工单，补齐草稿（幂等，不覆盖人工稿）
            from sqlalchemy import select

            from .models import REVIEW_APPROVED, ReviewItem

            ids = list(s.scalars(
                select(ReviewItem.id).where(ReviewItem.state == REVIEW_APPROVED).order_by(ReviewItem.id)
            ).all())
            made = 0
            for iid in ids:
                item = s.get(ReviewItem, iid)
                if item is None:
                    continue
                drafts.ensure_drafts(
                    s, item.asset_id, review_item_id=iid, harm_override=item.harm or ""
                )
                made += 1
        n = int(made)
        self.runs += 1
        self.processed += n
        self.last = {"prepared": n, "elapsed": round(time.monotonic() - t0, 2), "mode": "drafts-only"}
        beat("disclose", runs=self.runs, processed=self.processed, sent=self.sent,
             failed=self.failed, prepared=n, mode="drafts-only")
        return n

    def run_forever(self) -> None:
        log.info("举报备料线程已启动（只生成草稿、不自动提交），间隔 %ss", self.interval)
        while not _STOP.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 一条失败不能杀掉整条线
                self.failed += 1
                beat("disclose", error=f"{type(exc).__name__}: {exc}"[:200])
                log.warning("自动分发线程异常：%s", exc, exc_info=True)
            _STOP.wait(self.interval)


# ---------------------------------------------------------------- 巡检线程


def housekeeping() -> dict[str, Any]:
    """台账、临时文件、回收站的定期清理。长期跑不清理，磁盘一定会满。"""
    from .evidence import cleanup_tmp, purge_trash

    removed_runs = 0
    try:
        with session_scope() as s:
            max_id = s.scalar(select(func.max(TaskRun.id))) or 0
            if max_id > 3000:
                res = s.execute(delete(TaskRun).where(TaskRun.id <= max_id - 3000, TaskRun.status != "running"))
                removed_runs = res.rowcount or 0
    except Exception as exc:  # noqa: BLE001
        log.debug("清理任务台账失败：%s", exc)

    tmp = cleanup_tmp(3600)
    trash = {"removed": 0}
    try:
        trash = purge_trash(7)
    except Exception as exc:  # noqa: BLE001
        log.debug("清理回收站失败：%s", exc)

    # 证据生命周期：失效资产（站点关停/永久失败、超保留期、非团伙非高危）
    # 的证据自动软删→清回收站→归档资产，释放磁盘。默认每 30 分钟巡检一次，
    # 保留天数由界面配置；retain_days=0 关闭。异常只告警，不影响其它巡检。
    lifecycle = {"disabled": True}
    try:
        from .evidence_lifecycle import reap_evidence

        lifecycle = reap_evidence(apply=True)
    except Exception as exc:  # noqa: BLE001
        log.debug("证据生命周期清理失败：%s", exc)

    # 盯防对账：watch/confirmed 必须有对应的 WatchTarget，否则只剩低频复访。
    # 纳管调用点分散，靠对账兜底比在每个调用点加分支可靠。
    watch = {"added": 0}
    try:
        from .capture import reconcile_watch

        watch = reconcile_watch()
    except Exception as exc:  # noqa: BLE001
        log.debug("盯防对账失败：%s", exc)

    usage = shutil.disk_usage(settings.data_dir)
    free_gb = usage.free / 1024**3
    out = {
        "task_runs_removed": removed_runs,
        "tmp_removed": tmp,
        "trash_removed": trash.get("removed", 0),
        "evidence_reaped": lifecycle.get("evidence_deleted", 0),
        "assets_pruned": lifecycle.get("assets_pruned", 0),
        "watch_reconciled": watch.get("added", 0),
        "disk_free_gb": round(free_gb, 2),
        "disk_used_pct": round(usage.used / usage.total * 100, 1),
    }
    if free_gb < 2:
        log.warning("磁盘剩余 %.1fGB，已进入低空间模式（暂停 APK 下载）", free_gb)
    beat("housekeeping", **out)
    return out


def low_disk(threshold_gb: float = 1.5) -> bool:
    try:
        return shutil.disk_usage(settings.data_dir).free / 1024**3 < threshold_gb
    except OSError:
        return False


# ---------------------------------------------------------------- 看门狗

_FACTORIES: dict[str, Callable[[], None]] = {}


def register(name: str, factory: Callable[[], None]) -> None:
    """登记一条后台线。factory 负责跑循环，通常是某个对象的 run_forever。"""
    _FACTORIES[name] = factory


def _spawn(name: str) -> None:
    factory = _FACTORIES.get(name)
    if factory is None:
        return
    thread = threading.Thread(target=factory, name=f"ss-{name}", daemon=True)
    _THREADS[name] = thread
    thread.start()


def start_all() -> None:
    global _STARTED
    with _START_LOCK:
        if _STARTED:
            return
        _STARTED = True
    _STOP.clear()
    for name in _FACTORIES:
        _spawn(name)
    threading.Thread(target=_supervise, name="ss-supervisor", daemon=True).start()
    log.info("后台线程已启动：%s", "、".join(_FACTORIES) or "无")


def _supervise() -> None:
    """心跳看门狗：线程死了重拉，心跳停了记录告警。"""
    _write_heartbeat()
    while not _STOP.wait(60):
        for name in list(_FACTORIES):
            thread = _THREADS.get(name)
            if thread is not None and thread.is_alive():
                continue
            log.error("后台线程 %s 已停止，正在重启", name)
            beat("supervisor", restarted=name)
            _spawn(name)
        # 调度线程与发现引擎不在 _FACTORIES 里（它们有自己的生命周期管理），
        # 这里补一刀，避免「发现停了但界面一切正常」。
        try:
            from .pipeline import get_scheduler

            get_scheduler().ensure_running()
        except Exception:  # noqa: BLE001
            log.debug("调度线程检查失败", exc_info=True)
        try:
            from .discover.engine import get_engine

            get_engine().ensure_running()
        except Exception:  # noqa: BLE001
            log.debug("发现引擎检查失败", exc_info=True)
        _write_heartbeat()


def heartbeat_file() -> Path:
    return Path(settings.data_dir) / "heartbeat.json"


def _write_heartbeat() -> None:
    """把进程级体征写到磁盘，给外部看门狗用。

    HTTP 探活只能证明「Web 还能回包」：调度线程卡在一次没有超时的请求上、
    取证线程死锁时，`/api/ping` 照样 200，界面也照样转——线上最难发现的就是
    这种「活着但不动」。这个文件由 supervisor 线程每分钟重写一次，外部只要
    看 mtime 就知道进程是不是真的在跑。
    """
    import json

    from . import __version__

    beats = heartbeat_snapshot()
    try:
        queue = capture_queue_health()
    except Exception as exc:  # noqa: BLE001
        queue = {"error": str(exc)[:200]}
    # 发现侧也要进心跳：CT 日志追不上时，取证会「有活就干、没活就停」，
    # 表现成吞吐忽高忽低，而所有取证指标都正常。lag 是唯一能早看到的信号。
    try:
        from .discover.engine import get_engine

        dstat = get_engine().status()
        st = dstat.get("stats") or {}
        discover = {
            "running": dstat.get("running"),
            "lag": dstat.get("followers_total_lag"),
            "frozen": dstat.get("followers_frozen"),
            "seen": st.get("seen"),
            "queued": st.get("queued"),
            "cert_siblings": st.get("cert_siblings"),
            "cert_cluster": st.get("cert_cluster"),
            # 批量签发：一张证书带出 ≥8 个随机串域名。这个数长期为 0 说明
            # CT 里没出现过站群，或者形态判据太严。
            "bulk_certs": st.get("bulk_certs"),
            # v1.12 形态预筛与同源扩散：这三个数决定「广泛」是不是真的在工作。
            # 形态池一直是 0 = CT 里没有随机串域名（多半是 CT 断了）；
            # ip_pool 一直是 0 = 没有高置信资产被确认（扩散无从谈起）。
            "shape_seen": st.get("shape_seen"),
            "shape_resolved": st.get("shape_resolved"),
            "ip_hits": st.get("ip_hits"),
            "ip_pool": st.get("ip_pool"),
            "pivot_hits": st.get("pivot_hits"),
            "harvested": st.get("harvested"),
        }
    except Exception as exc:  # noqa: BLE001
        discover = {"error": str(exc)[:200]}
    payload = {
        "pid": os.getpid(),
        "version": __version__,
        "ts": time.time(),
        "iso": utcnow().isoformat(),
        "threads": {name: is_alive(name) for name in _FACTORIES},
        "heartbeats": {
            name: info.get("age_s") for name, info in beats.items()
        },
        "capture": {
            "heartbeat_age_s": (beats.get("capture") or {}).get("age_s"),
            "due": queue.get("queued_due"),
            "pending": queue.get("pending_assets"),
            "starved": queue.get("starved"),
        },
        "discover": discover,
    }
    path = heartbeat_file()
    tmp = path.with_suffix(".json.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        log.debug("写心跳文件失败：%s", exc)


def stop_all() -> None:
    _STOP.set()


def stats() -> dict[str, Any]:
    with _HB_LOCK:
        hb = dict(_HEARTBEATS)
    out: dict[str, Any] = {"threads": {name: is_alive(name) for name in _FACTORIES}}
    capture = hb.get("capture") or {}
    out["capture"] = {
        "runs": capture.get("runs", 0),
        "ok": capture.get("ok", 0),
        "failed": capture.get("failed", 0),
        "age_s": round(time.monotonic() - capture["at"], 1) if capture.get("at") else None,
        "last": (capture.get("ran") if capture else None),
        "error": capture.get("error", ""),
    }
    disclose = hb.get("disclose") or {}
    out["disclose"] = {
        "enabled": settings.disclose_enabled,
        "mode": "drafts-only",  # v1.17：只备料，提交完全由人工确认触发
        "runs": disclose.get("runs", 0),
        "prepared": disclose.get("prepared", 0),
        "last_processed": disclose.get("processed", 0),
        "age_s": round(time.monotonic() - disclose["at"], 1) if disclose.get("at") else None,
        "error": disclose.get("error", ""),
    }
    # L1 闭环稳态控制器状态
    stability = hb.get("stability") or {}
    try:
        from .stability import get_controller

        ctrl_snap = get_controller().snapshot()
        ctrl_snap.pop("recent", None)  # stats 里不放最近明细，心跳文件里有
    except Exception:  # noqa: BLE001
        ctrl_snap = {"enabled": False}
    out["stability"] = {
        **ctrl_snap,
        "enabled": runtime_settings.get_bool(runtime_settings.STABILITY_ENABLED, True),
        "age_s": round(time.monotonic() - stability["at"], 1) if stability.get("at") else None,
        "error": stability.get("error", ""),
    }
    return out


# ---------------------------------------------------------------- 默认装配

_capture_worker: CaptureWorker | None = None


def get_capture_worker() -> CaptureWorker:
    global _capture_worker
    if _capture_worker is None:
        _capture_worker = CaptureWorker()
    return _capture_worker


def start_background() -> None:
    """装配并启动全部后台线。重复调用无副作用。"""
    try:
        from .capture import seed_retry_state

        seeded = seed_retry_state()
        if seeded:
            log.info("已为 %s 条历史失败资产补冷却时间（按失败性质分类）", seeded)
    except Exception:  # noqa: BLE001
        log.debug("补历史失败冷却失败", exc_info=True)
    if settings.capture_enabled:
        worker = get_capture_worker()
        register("capture", worker.run_forever)

    if settings.disclose_enabled:
        register("disclose", DiscloseWorker().run_forever)

    def _housekeeping_loop() -> None:
        # 启动先跑一次，把上次进程留下的临时文件清掉
        try:
            housekeeping()
        except Exception:  # noqa: BLE001
            log.debug("首次巡检失败", exc_info=True)
        while not _STOP.wait(1800):
            try:
                housekeeping()
            except Exception:  # noqa: BLE001
                log.warning("巡检失败", exc_info=True)

    register("housekeeping", _housekeeping_loop)

    # L1 分层闭环稳态控制器：周期采样 W(t) → 决策 → 分级执行。
    # 它不直接产出业务数据，而是把「性能」当作被控对象持续调节，
    # 补上历史上一直缺失的反馈回路（见 docs/58、docs/59）。
    if runtime_settings.get_bool(runtime_settings.STABILITY_ENABLED, True):
        try:
            from .stability_runtime import stability_worker_loop

            register("stability", stability_worker_loop)
        except Exception as exc:  # noqa: BLE001
            log.warning("稳定性控制器装配失败：%s", exc)

    start_all()


def capture_queue_health() -> dict[str, Any]:
    """取证队列健康度：积压、失败率、最老任务。

    「最老任务」只统计**到期**（next_run_at <= now）的任务。退避中的任务本来
    就要等，把它算成积压会让健康检查一直报 stalled——线上就出现过 5 条退避
    任务把 oldest_queued 顶到 46 分钟，其实浏览器空闲、没有任何该跑没跑的活。
    """
    now = utcnow()
    with session_scope() as s:
        counts = dict(
            s.execute(select(CaptureTask.state, func.count(CaptureTask.id)).group_by(CaptureTask.state)).all()
        )
        oldest_due = s.scalar(
            select(func.min(CaptureTask.next_run_at)).where(
                CaptureTask.state == "queued", CaptureTask.next_run_at <= now
            )
        )
        due_count = s.scalar(
            select(func.count(CaptureTask.id)).where(
                CaptureTask.state == "queued", CaptureTask.next_run_at <= now
            )
        ) or 0
        recent = list(
            s.scalars(select(CaptureTask).where(CaptureTask.finished_at.is_not(None)).order_by(CaptureTask.id.desc()).limit(50))
        )
        pending_assets = s.scalar(
            select(func.count(Asset.id)).where(
                Asset.capture_state == "pending",
                Asset.tier.in_((TIER_CONFIRMED, TIER_WATCH, TIER_CANDIDATE)),
                Asset.kind.in_(("domain", "url")),
            )
        ) or 0
        # 冷却中的失败资产不是活。只有「已到重试时间」的才算积压，否则
        # 死域名会把 starved 长期点亮，运维看到的是永远在报警。
        retryable_assets = s.scalar(
            select(func.count(Asset.id)).where(
                Asset.capture_state.in_(("failed", "dead")),
                Asset.tier.in_((TIER_CONFIRMED, TIER_WATCH, TIER_CANDIDATE)),
                Asset.kind.in_(("domain", "url")),
                or_(Asset.capture_retry_at.is_(None), Asset.capture_retry_at <= now),
            )
        ) or 0
        backlog = pending_assets + retryable_assets
    done = sum(1 for t in recent if t.state == "done")
    rate = round(done / len(recent), 3) if recent else None
    age_min = round((now - oldest_due).total_seconds() / 60, 1) if oldest_due else 0
    # 线程心跳停了（>5 分钟）比队列数字更早说明问题：线程死掉时队列看起来
    # 一切正常，只是永远不动。
    hb = heartbeat_snapshot().get("capture") or {}
    hb_age = hb.get("age_s")
    queued = counts.get("queued", 0)
    running = counts.get("running", 0)
    # 「有活却没有到期任务」是一种独立故障：补队被退避任务挤死时，队列里
    # 全是等 10～40 分钟重试的任务，due=0、最老 due 也是 0，stalled 判不出来。
    # 线上就撞过：2.5 分钟零取证，健康检查却一路绿灯。
    starved = bool(backlog > 0 and due_count == 0 and running == 0)
    return {
        "queued": queued,
        "queued_due": due_count,
        "queued_scheduled": max(0, queued - due_count),
        "running": running,
        "pending_assets": backlog,
        "pending_new": pending_assets,
        "pending_retry": retryable_assets,
        "failed_total": counts.get("failed", 0),
        "done_total": counts.get("done", 0),
        "success_rate_recent": rate,
        "oldest_queued_minutes": age_min,
        "worker_heartbeat_age_s": hb_age,
        "starved": starved,
        "stalled": bool((age_min and age_min > 45) or (hb_age is not None and hb_age > 300) or starved),
    }


__all__ = [
    "beat",
    "heartbeat_snapshot",
    "capture_worker_alive",
    "start_background",
    "stats",
    "housekeeping",
    "low_disk",
    "capture_queue_health",
    "stop_all",
]
