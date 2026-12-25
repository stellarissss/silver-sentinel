#!/usr/bin/env bash
# 银发哨兵 · 安装本地 pre-push 质量门禁（幂等，不覆盖已有自定义钩子）
#
#   bash tools/install-gates.sh
#
# 本地 pre-push 调用 gates/check_gates.sh（全量）。
# 仓库不建 GitHub Actions（D-09）；部署前置在 deploy/push.sh 与 install.sh 执行。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOOK="$ROOT/.git/hooks/pre-push"

if [ ! -d "$ROOT/.git" ]; then
  echo "不是 git 工作区：$ROOT" >&2
  exit 1
fi

if [ -f "$HOOK" ] && ! grep -q 'gates/check_gates.sh' "$HOOK"; then
  BACKUP="$HOOK.bak.$(date +%Y%m%d-%H%M%S)"
  cp -p "$HOOK" "$BACKUP"
  echo "已备份原有 pre-push 钩子：$BACKUP"
fi

cat > "$HOOK" <<'EOF'
#!/usr/bin/env bash
# 银发哨兵 · 本地推送前质量门禁（由 tools/install-gates.sh 安装）
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
exec bash "$ROOT/gates/check_gates.sh" full
EOF
chmod 0755 "$HOOK"

echo "已安装本地 pre-push 门禁：$HOOK"
echo "首次在新 checkout 上需先同步标注集与基线，再运行：silver-sentinel quality-gate init"
