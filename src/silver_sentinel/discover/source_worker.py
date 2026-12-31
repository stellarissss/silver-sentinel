"""发现源独立子进程入口（ARC-01）。

    python -m silver_sentinel.discover.source_worker --source <name>

子进程从环境变量继承配置，只通过 SQLite 持久化队列与主进程通信，
不写 Asset / DiscoveryEvent / Evidence 等主业务表。
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading

from .queue import DiscoveryQueue
from .sources import SourceContext, register_builtin_sources, registry

log = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="银发哨兵发现源子进程")
    parser.add_argument("--source", required=True, help="发现源名称")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    register_builtin_sources()
    stop = threading.Event()

    def _handle_signal(_signum, _frame) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    ctx = SourceContext(name=args.source, queue=DiscoveryQueue(), stop=stop)
    src = registry.create(args.source, ctx)
    ctx.start_heartbeat(src)
    src.heartbeat(started=True)
    log.info("发现源子进程启动：%s pid=%d", args.source, os.getpid())
    try:
        src.run()
    except Exception as exc:  # noqa: BLE001 崩溃前尽量留下原因，供看门狗自陈
        log.exception("发现源 %s 崩溃", args.source)
        src.heartbeat(failures=1, error=f"{type(exc).__name__}: {exc}"[:200])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
