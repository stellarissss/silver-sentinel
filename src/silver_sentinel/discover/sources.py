"""发现源基类与注册表（ARC-01）。

每个源在同一个 ``Source`` 契约下实现：``enabled()`` / ``run()`` / ``health()``。
注册表是唯一的源清单来源，supervisor 与状态面板都从它读取，新增插件源
无需修改 engine 主流程。

源进程通过 ``SourceContext`` 拿到持久化队列与停止信号，不直接写主库。
"""

from __future__ import annotations

import logging
import os
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .queue import QUEUE_KIND_CANDIDATE, DiscoveryQueue

log = logging.getLogger(__name__)


@dataclass
class SourceContext:
    """注入给每个源子进程的运行上下文。"""

    name: str
    queue: DiscoveryQueue = field(default_factory=DiscoveryQueue)
    stop: threading.Event = field(default_factory=threading.Event)
    worker_pid: int = field(default_factory=os.getpid)
    heartbeat_interval: float = 15.0

    def should_stop(self) -> bool:
        return self.stop.is_set()

    def wait(self, seconds: float) -> bool:
        """可被停止信号打断的等待；返回 True 表示收到停止信号。"""
        return self.stop.wait(seconds)

    def start_heartbeat(self, source: Source) -> None:
        """独立心跳线程：源在长周期等待中仍向看门狗报活，避免被误判僵死。"""
        threading.Thread(
            target=self._heartbeat_loop, args=(source,), name=f"src-hb-{self.name}", daemon=True
        ).start()

    def _heartbeat_loop(self, source: Source) -> None:
        last_contrib = 0
        while not self.stop.wait(self.heartbeat_interval):
            delta = max(0, source.contributions - last_contrib)
            last_contrib = source.contributions
            self.queue.heartbeat(
                self.name,
                pid=os.getpid(),
                contributions=delta,
                failures=0,
                error="",
                detail=source.detail,
            )


class Source(ABC):
    """独立发现源契约。"""

    name: str = ""
    description: str = ""
    # >0 表示源跑完一轮即正常退出（exit 0），由 supervisor 按此秒数调度下一轮；
    # 0 表示常驻循环。低频源用轮转休眠控制常驻进程数与内存占用。
    cycle_seconds: float = 0.0

    def __init__(self, ctx: SourceContext) -> None:
        self.ctx = ctx
        self.contributions = 0
        self.failures = 0
        self.last_error = ""
        self.detail = ""

    def enabled(self) -> bool:
        return True

    def heartbeat(
        self,
        *,
        contributions: int = 0,
        failures: int = 0,
        error: str = "",
        started: bool = False,
        detail: str = "",
    ) -> None:
        """上报一次心跳；业务贡献由 emit/emit_many 或业务代码自行累加。"""
        self.failures += max(0, failures)
        if detail:
            self.detail = detail
        if error:
            self.last_error = str(error)[:200]
        else:
            self.last_error = ""
        try:
            self.ctx.queue.heartbeat(
                self.ctx.name,
                pid=os.getpid(),
                contributions=contributions,
                failures=failures,
                error=error,
                started=started,
                detail=detail or self.detail,
            )
        except Exception as exc:  # noqa: BLE001 心跳失败不能杀掉源进程
            log.debug("源 %s 心跳写入失败：%s", self.ctx.name, exc)

    def emit(self, payload: dict[str, Any], *, source: str = "") -> None:
        """产出一条发现候选（或统计消息），落到持久化队列。

        payload 中的 ``kind`` 是资产类型（如 domain），队列自身的 kind 固定为
        ``candidate``，两者不可混用，否则候选会被主进程消费者漏领。
        """
        self.ctx.queue.enqueue(
            kind=QUEUE_KIND_CANDIDATE,
            source=source or payload.get("source") or self.ctx.name,
            payload=payload,
            consumer="main",
        )
        self.contributions += 1

    def emit_many(self, items: list[dict[str, Any]], *, source: str = "") -> None:
        if not items:
            return
        self.ctx.queue.enqueue_many(
            [
                {
                    "kind": QUEUE_KIND_CANDIDATE,
                    "source": source or it.get("source") or self.ctx.name,
                    "consumer": "main",
                    "payload": it,
                }
                for it in items
            ]
        )
        self.contributions += len(items)

    def health(self) -> dict[str, Any]:
        return {
            "name": self.ctx.name,
            "description": self.description,
            "enabled": self.enabled(),
            "pid": os.getpid(),
            "contributions": self.contributions,
            "failures": self.failures,
            "last_error": self.last_error,
        }

    @abstractmethod
    def run(self) -> None:
        """源进程主循环；收到 ctx.should_stop() 后应尽快返回。"""


class SourceRegistry:
    """源实现注册表：注册、查询、实例化。"""

    def __init__(self) -> None:
        self._factories: dict[str, type[Source]] = {}

    def register(self, cls: type[Source]) -> type[Source]:
        name = cls.name
        if not name:
            raise ValueError("Source 子类必须声明 name")
        self._factories[name] = cls
        return cls

    def get(self, name: str) -> type[Source] | None:
        return self._factories.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(self._factories)

    def all(self) -> dict[str, type[Source]]:
        return dict(self._factories)

    def create(self, name: str, ctx: SourceContext) -> Source:
        cls = self._factories.get(name)
        if cls is None:
            raise KeyError(f"未注册的发现源：{name}")
        source = cls(ctx)
        if ctx.name != name:
            ctx.name = name
        return source


registry = SourceRegistry()


def register_builtin_sources() -> SourceRegistry:
    """注册八个内置源；重复调用幂等。"""
    from . import source_impls  # noqa: F401  注册副作用

    return registry
