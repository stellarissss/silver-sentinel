"""主进程发现源 supervisor 与看门狗（ARC-01）。

每个源由独立子进程承载（start_new_session=True），看门狗周期性检查进程
存活与队列心跳：退出或心跳超时的源按进程组强杀后在退避窗口内重启，
其余源与主进程不受影响。主进程仍为业务库唯一写者。
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from ..config import settings
from ..core.eventlog import emit
from .queue import DiscoveryQueue
from .sources import register_builtin_sources, registry

log = logging.getLogger(__name__)

WATCHDOG_INTERVAL = 5.0
HEARTBEAT_TIMEOUT = 120.0
STARTUP_GRACE = 30.0
RESTART_BACKOFF = 10.0
DEFAULT_WORKER_MODULE = "silver_sentinel.discover.source_worker"


class SourceSupervisor:
    """拉起、监控、重启 8 个独立发现源进程。"""

    def __init__(
        self,
        *,
        sources: list[str] | tuple[str, ...] | None = None,
        worker_module: str = DEFAULT_WORKER_MODULE,
        queue: DiscoveryQueue | None = None,
        engine: Any = None,
    ) -> None:
        register_builtin_sources()
        self._names = tuple(sources) if sources is not None else registry.names()
        unknown = [n for n in self._names if registry.get(n) is None]
        if unknown:
            raise KeyError(f"未注册的发现源：{unknown}")
        self._worker_module = worker_module
        self._queue = queue or DiscoveryQueue()
        self._engine = engine
        self._procs: dict[str, subprocess.Popen] = {}
        self._last_restart: dict[str, float] = {}
        self._next_start: dict[str, float] = {}
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._watchdog: threading.Thread | None = None
        self._running = False

    @property
    def names(self) -> tuple[str, ...]:
        return self._names

    def _worker_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["SILVER_DATA_DIR"] = str(settings.data_dir)
        env["SILVER_DB_URL"] = settings.db_url
        # 子进程需要能找到项目源码：优先包所在目录的上一级
        root = Path(__file__).resolve().parents[3]
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(root) + (os.pathsep + existing if existing else "")
        return env

    def _spawn(self, name: str) -> subprocess.Popen:
        env = self._worker_env()
        root = Path(__file__).resolve().parents[3]
        proc = subprocess.Popen(
            [sys.executable, "-m", self._worker_module, "--source", name],
            cwd=str(root),
            env=env,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with self._lock:
            self._procs[name] = proc
            self._next_start.pop(name, None)
        self._queue.note_restart(name)
        log.info("发现源进程已拉起：%s pid=%d", name, proc.pid)
        return proc

    @staticmethod
    def _kill_group(proc: subprocess.Popen, sig: int = signal.SIGKILL) -> None:
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._stop.clear()
        for name in self._names:
            self._spawn(name)
        self._watchdog = threading.Thread(
            target=self._watchdog_loop, name="discover-supervisor", daemon=True
        )
        self._watchdog.start()

    def stop(self) -> None:
        self._stop.set()
        self._running = False
        with self._lock:
            procs = list(self._procs.items())
            self._procs.clear()
        for name, proc in procs:
            self._kill_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._kill_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    log.debug("发现源 %s 停止超时", name)
        if self._watchdog is not None and self._watchdog.is_alive():
            self._watchdog.join(timeout=2)

    def _watchdog_loop(self) -> None:
        while not self._stop.wait(WATCHDOG_INTERVAL):
            try:
                self._tick()
            except Exception as exc:  # noqa: BLE001 看门狗自身不能退出
                log.warning("发现源看门狗异常：%s", exc, exc_info=True)

    def _tick(self) -> None:
        now = time.monotonic()
        wall = time.time()
        states = self._queue.all_source_states()
        with self._lock:
            procs = dict(self._procs)
        for name in self._names:
            proc = procs.get(name)
            st = states.get(name, {})
            hb = float(st.get("heartbeat_epoch") or 0.0)
            exited = proc is None or proc.poll() is not None
            cls = registry.get(name)
            cycle = float(getattr(cls, "cycle_seconds", 0.0) or 0.0)
            # 低频源跑完一轮正常退出（exit 0）：按周期休眠，不判故障，
            # 避免常驻进程把 1.9Gi 生产机推入 swap 颠簸。
            if exited and cycle > 0 and proc is not None and getattr(proc, "returncode", -1) == 0:
                if name not in self._next_start:
                    self._next_start[name] = now + cycle
                    self._queue.mark_dead(name, "本轮完成，休眠等待下轮")
                if now >= self._next_start[name]:
                    self._spawn(name)
                continue
            stale = (
                proc is not None
                and proc.poll() is None
                and hb > 0
                and wall - hb > HEARTBEAT_TIMEOUT
                and (st.get("started_at") or "")
            )
            # 刚启动尚未写心跳的进程给启动宽限期，避免误杀
            if (
                proc is not None
                and proc.poll() is None
                and hb == 0
                and now - self._last_restart.get(name, now) < STARTUP_GRACE
            ):
                stale = False
            if not exited and not stale:
                continue
            reason = "进程退出" if exited else "心跳超时"
            if proc is not None and stale:
                self._kill_group(proc, signal.SIGKILL)
            if now - self._last_restart.get(name, 0.0) < RESTART_BACKOFF:
                continue
            self._last_restart[name] = now
            self._queue.mark_dead(name, f"看门狗重启：{reason}")
            self._queue.note_restart(name)
            if self._engine is not None:
                self._engine._source_fail(name, reason)
            emit("discover.source_restarted", source=name, reason=reason)
            self._spawn(name)
            log.warning("发现源 %s %s，看门狗已重启", name, reason)

    def inject_kill(self, name: str, *, sig: int = signal.SIGKILL) -> int:
        """故障注入：按进程组杀掉指定源，返回被杀 pid（0 表示未运行）。"""
        if name not in self._names:
            raise KeyError(f"未注册的发现源：{name}")
        with self._lock:
            proc = self._procs.get(name)
        if proc is None or proc.poll() is not None:
            return 0
        pid = int(proc.pid)
        self._kill_group(proc, sig)
        return pid

    def status(self) -> dict[str, Any]:
        states = self._queue.all_source_states()
        with self._lock:
            procs = dict(self._procs)
        out: dict[str, Any] = {}
        for name in self._names:
            proc = procs.get(name)
            alive = bool(proc is not None and proc.poll() is None)
            st = states.get(name, {})
            cls = registry.get(name)
            out[name] = {
                "enabled": True,
                "alive": alive,
                "sleeping": name in self._next_start,
                "cycle_seconds": float(getattr(cls, "cycle_seconds", 0.0) or 0.0),
                "pid": int(proc.pid) if alive else 0,
                "restarts": int(st.get("restarts") or 0),
                "contributions": int(st.get("contributions") or 0),
                "failures": int(st.get("failures") or 0),
                "last_heartbeat": st.get("last_heartbeat") or "",
                "last_error": st.get("last_error") or "",
            }
        return out

    def alive(self) -> bool:
        return bool(self._running and self._watchdog is not None and self._watchdog.is_alive())
