"""取证独立子进程入口（ARC-02）。

主进程只负责队列消费与落库；本模块在独立进程里执行 Playwright 取证、
证据文件写入证据仓与事实抽取，结果以结构化 JSON 落到临时文件。
主进程 wait(timeout) 超时后按进程组强杀，彻底回收卡死的 Chromium 进程树。

命令行：
    python -m silver_sentinel.capture_worker --input <spec.json> --result <result.json>

子进程不写数据库：证据链与资产状态的唯一写者仍是主进程。
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from .capture import observe_asset

log = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="银发哨兵取证子进程")
    parser.add_argument("--input", required=True, help="主进程生成的取证输入 JSON")
    parser.add_argument("--result", required=True, help="取证结果 JSON 输出路径")
    args = parser.parse_args(argv)

    spec: dict[str, Any] = json.loads(Path(args.input).read_text(encoding="utf-8"))
    result_path = Path(args.result)
    result_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        payload = observe_asset(spec)
    except Exception as exc:  # noqa: BLE001 子进程异常也要回传，避免主进程只看到退出码
        log.exception("取证子进程异常 asset=%s", spec.get("asset_id"))
        payload = {
            "ok": False,
            "asset_id": spec.get("asset_id"),
            "executor_error": f"{type(exc).__name__}: {exc}"[:400],
            "evidence": [],
            "facts": {},
            "obs": {},
        }
    result_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    # 业务失败（目标站不可达、WAF 拦截等）已写入 payload，进程本身正常退出；
    # 只有子进程崩溃/超时才会出现「无结果文件」，由主进程归为 executor_stall。
    return 0


if __name__ == "__main__":
    sys.exit(main())
