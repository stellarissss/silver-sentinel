"""ARC-01 故障注入测试用的轻量发现源子进程。

与真实的 source_worker 走完全相同的 supervisor / SQLite 队列通道，
只把外部网络采集替换为每 0.3 秒产出一条确定性候选，以便确定性验证：
杀死任一源进程后其余源持续产出、看门狗按进程组重启被杀源。
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

from silver_sentinel.discover.queue import DiscoveryQueue


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    args = parser.parse_args(argv)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    queue = DiscoveryQueue()
    queue.heartbeat(args.source, pid=os.getpid(), started=True)
    tick = 0
    while not stop.wait(0.3):
        tick += 1
        queue.enqueue(
            source=args.source,
            payload={
                "op": "candidate",
                "obs": None,
                "kind": "domain",
                "value": f"probe-{args.source}-{tick}.cn",
                "score": 0.6,
                "terms": ["probe"],
                "host": f"probe-{args.source}-{tick}.cn",
                "fast_screen": False,
                "dedupe_key": f"probe:{args.source}:{tick}",
                "source": args.source,
            },
        )
        queue.heartbeat(args.source, pid=os.getpid(), contributions=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
