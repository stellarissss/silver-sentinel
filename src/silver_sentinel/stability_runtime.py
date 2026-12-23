"""把 stability.Controller 的决策钩子绑定到本项目的真实执行器。

这一层只做「粘合」：把纯控制层（stability.py）产生的 Decision 翻译成
对 capture / cgroup / 线程 / 进程的真实动作。控制律本身不含副作用，便于单测。
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import runtime_settings
from .stability import (
    Controller,
    get_controller,
)

log = logging.getLogger("silver.stability")

# capture_budget() 读取的全局配额上限。None=不额外限制。
_capture_cap: int | None = None
_capture_cap_lock = threading.Lock()
# 进入背压前的并发原值：回落 NORMAL 时还原，避免吞吐永久锁死在 1/8（GAP-F-01）。
_saved_workers: int | None = None
_workers_lock = threading.Lock()


def capture_cap() -> int | None:
    """供 capture.budget 读取：控制器给出的本轮取证条数上限。"""
    with _capture_cap_lock:
        return _capture_cap


def _set_capture_cap(cap: int | None) -> str:
    global _capture_cap
    with _capture_cap_lock:
        old = _capture_cap
        _capture_cap = cap
    if old != cap:
        log.info("取证配额上限：%s → %s", old, cap)
    return f"cap={cap}"


def _default_workers() -> int:
    """配置声明的并发默认值；优先尊重运维显式设置的 SILVER_WORKERS。"""
    from .config import DEFAULT_WORKER_CONCURRENCY

    raw = os.environ.get("SILVER_WORKERS")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return max(1, int(DEFAULT_WORKER_CONCURRENCY))


def _set_workers(limit: int | None) -> str:
    """把发现/采集线程池并发压到 limit；压力解除时还原进入前的值。

    只保存第一次进入限流前的原值，避免连续 PRESSURE tick 把已压低的 1 当原值。
    进程重启后无备份但并发仍锁死在 1 时，还原到配置默认值（历史背压自愈）。
    """
    global _saved_workers
    from .config import settings

    with _workers_lock:
        if limit is None:
            if _saved_workers is not None:
                target, reason = _saved_workers, "restored"
                _saved_workers = None
            elif settings.worker_concurrency <= 1:
                target, reason = _default_workers(), "restored-default"
            else:
                return "workers=default(no-change)"
            old = settings.worker_concurrency
            if old != target:
                settings.worker_concurrency = target
                log.info("线程池并发：%s → %s（%s）", old, target, reason)
            return f"workers={settings.worker_concurrency}({reason})"

        old = settings.worker_concurrency
        if _saved_workers is None and old > 1:
            _saved_workers = old
        target = max(1, min(old, limit))
        if old != target:
            settings.worker_concurrency = target
            log.info("线程池并发：%s → %s", old, target)
        return f"workers={settings.worker_concurrency}"


def _trim(aggressive: bool) -> str:
    """尽力回收 glibc 堆。注意：malloc_trim(0) 只 trim 主 arena，
    这是『尽力而为』而非闭环支点——真正的支点是把 W 挡在预算下。"""
    if not aggressive:
        return "trim=skip"
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6")
        n = libc.malloc_trim(0)
        return f"trim=malloc_trim(0)={n}"
    except Exception as exc:  # noqa: BLE001
        return f"trim=error:{type(exc).__name__}"


def _suspend_expansion(suspend: bool) -> str:
    """暂停发现层扩量/冷档填谷，减少新工作集注入。用运行时开关实现，可逆。"""
    from .config import settings

    if suspend:
        if getattr(settings, "capture_cold_fill_seconds", 0) != 0:
            settings._stability_cold_fill_backup = settings.capture_cold_fill_seconds
            settings.capture_cold_fill_seconds = 0
        return "expansion=suspended"
    backup = getattr(settings, "_stability_cold_fill_backup", None)
    if backup is not None:
        settings.capture_cold_fill_seconds = backup
        delattr(settings, "_stability_cold_fill_backup")
    return "expansion=resumed"


def _request_path() -> Path:
    """硬执行请求文件：应用（sentinel 用户）写，root 看门狗读。

    服务单元开了 NoNewPrivileges=true 且 sentinel 无 sudo 权限，
    进程内无法提权做 MemoryHigh / systemctl restart。所以把「需要 root 的动作」
    以请求形式落到数据目录，由 root 看门狗执行——这是真闭环，不是假闭环。
    """
    from .config import settings

    return Path(settings.data_dir) / "stability-request.json"


def _write_request(**fields: Any) -> None:
    """合并写入请求字段（保留未提及的键），原子替换。"""
    p = _request_path()
    try:
        data: dict[str, Any] = {}
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                data = {}
        data.update(fields)
        data["ts"] = time.time()
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)  # 原子替换，避免看门狗读到半截 JSON
    except OSError as exc:  # noqa: BLE001
        log.debug("写稳定性请求失败：%s", exc)


def _cgroup_backpressure(on: bool) -> str:
    """critical 时请求 root 看门狗用 MemoryHigh 施加背压（throttle，不 OOM）。"""
    if not runtime_settings.get_bool(runtime_settings.STABILITY_BACKPRESSURE, True):
        return "backpressure=disabled-by-config"
    if on:
        mb = runtime_settings.get_int(runtime_settings.STABILITY_MEMORY_HIGH_MB, 0)
        request: dict[str, Any] = {"backpressure": True}
        if mb > 0:
            request["memory_high_mb"] = mb
        _write_request(**request)
        return "backpressure=requested"
    _write_request(backpressure=False)
    return "backpressure=released"


def _controlled_restart() -> str:
    """最后手段：连续 critical 后请求 root 看门狗重启释放 swap。默认关闭。"""
    if not runtime_settings.get_bool(runtime_settings.STABILITY_RESTART, False):
        return "restart=disabled-by-config"
    log.warning("工作集持续越界，请求看门狗受控重启以释放 swap")
    _write_request(restart=True)
    return "restart=requested"


def bind_controller(controller: Controller | None = None) -> Controller:
    """给控制器装上全部真实钩子。"""
    c = controller or get_controller()
    c.on_capture_cap = _set_capture_cap
    c.on_workers = _set_workers
    c.on_trim = _trim
    c.on_expansion = _suspend_expansion
    c.on_backpressure = _cgroup_backpressure
    c.on_restart = _controlled_restart
    return c


def stability_worker_loop() -> None:
    """后台线程入口：周期 tick，把状态写入 worker 心跳。"""
    from . import worker

    c = bind_controller()
    while not worker._STOP.wait(max(1, runtime_settings.get_int(runtime_settings.STABILITY_INTERVAL, 5))):
        if not runtime_settings.get_bool(runtime_settings.STABILITY_ENABLED, True):
            continue
        try:
            dec = c.tick()
            worker.beat(
                "stability",
                state=dec.state,
                ratio=dec.ratio,
                trend=dec.trend,
                reasons=" | ".join(dec.reasons)[:300],
                consecutive_critical=c.consecutive_critical,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("稳定性控制器 tick 失败：%s", exc)
            worker.beat("stability", error=f"{type(exc).__name__}: {exc}"[:200])
