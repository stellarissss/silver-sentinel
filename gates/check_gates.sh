#!/usr/bin/env bash
# 银发哨兵 · 质量门禁唯一入口（本地 pre-push + 部署前置共用）
#
#   bash gates/check_gates.sh          # 全量：pytest + ruff + py_compile + 三层指标
#   bash gates/check_gates.sh quick    # 轻量：py_compile + ruff + 三层指标（不跑 pytest）
#
# 无静默绕过：任一环节失败即退出码 1 并输出原因。
# 标注集/基线/抽检台账在数据目录（不入仓库），基线缺失时明确失败并提示 init。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-full}"
PY="${PYTHON:-python3}"

log()  { printf '\033[2m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
die()  { printf '\033[31m  xx\033[0m %s\n' "$*" >&2; exit 1; }

cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

log "门禁模式：$MODE"

TOTAL=4
if [ "$MODE" = "full" ]; then
  TOTAL=5
  log "1/$TOTAL 单元与回归测试（pytest）"
  "$PY" -m pytest -q -p no:pylama || die "pytest 失败，禁止推送/部署"
fi

STEP=1
if [ "$MODE" = "full" ]; then STEP=2; fi

log "$STEP/$TOTAL 代码风格（ruff）"
"$PY" -m ruff check src tests || die "ruff 检查失败，禁止推送/部署"

STEP=$((STEP + 1))
log "$STEP/$TOTAL 语法编译（py_compile）"
"$PY" - <<'PYEOF' || die "py_compile 失败，禁止推送/部署"
import pathlib, py_compile
files = list(pathlib.Path("src").rglob("*.py"))
for p in files:
    py_compile.compile(str(p), doraise=True)
print(f"  ok {len(files)} 个源码文件")
PYEOF

STEP=$((STEP + 1))
log "$STEP/$TOTAL 分层质量门禁（标注集/基线/硬红线）"
"$PY" -m silver_sentinel.cli quality-gate check || die "分层质量门禁失败，禁止推送/部署"

STEP=$((STEP + 1))
log "$STEP/$TOTAL 标注集证据核对（确定性交叉校验）"
"$PY" -m silver_sentinel.cli quality-gate audit || die "标注集证据核对失败，禁止推送/部署"

log "全部门禁通过"
