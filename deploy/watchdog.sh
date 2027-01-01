#!/usr/bin/env bash
# 银发哨兵 · 进程级看门狗
#
# systemd 的 Restart=always 只能救「进程退出」。真正难发现的是另一种：
# 进程还在、Web 还能回包、界面照常转圈，但调度线程卡在一次没有超时的请求上，
# 或者取证线程死锁——services 显示 active，实际已经几个小时没干活。
#
# 这条脚本由 systemd timer 每 2 分钟拉起一次，读服务自己写的 heartbeat.json：
# 5 分钟没更新就地重启。重启有频率上限，避免「起不来 → 无限重启」把日志刷爆。
#
# 退出码：0 = 健康或有活干；1 = 已重启；2 = 判定异常但拒绝再重启（熔断）。

set -uo pipefail

APP_DIR="${APP_DIR:-/opt/silver-sentinel}"
VENV="${VENV:-$APP_DIR/venv}"
SERVICE="${SERVICE:-silver-sentinel}"
DATA_DIR="${DATA_DIR:-/var/lib/silver-sentinel/data}"
MAX_AGE="${MAX_AGE:-300}"
MAX_RESTARTS="${MAX_RESTARTS:-3}"
WINDOW=$((60 * 60))                     # 一小时内最多重启 3 次
COOLDOWN="${COOLDOWN:-600}"             # 两次重启之间至少 10 分钟
FUSE_THRESHOLD="${FUSE_THRESHOLD:-3}"   # 连续 N 次重启后自检仍失败即熔断
STATE="${STATE:-/var/lib/silver-sentinel/watchdog.state}"
FUSE_FILE="${FUSE_FILE:-$DATA_DIR/watchdog.fuse}"
LOG_FILE="${LOG_FILE:-$DATA_DIR/logs/watchdog.log}"
CHECK_FILE="${CHECK_FILE:-$DATA_DIR/watchdog.json}"

log() {
  local line
  line="$(date -Iseconds) $*"
  printf '%s\n' "$line"
  mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null
  printf '%s\n' "$line" >>"$LOG_FILE" 2>/dev/null || true
}

# 每次检查都留一条记录（含健康时）。控制台据此判断「看门狗本身还活着吗」——
# timer 悄悄停了的话，服务再怎么坏也没人重启，而界面上一切正常。
stamp() {
  local ok="$1" action="$2"
  printf '{"ts": %s, "ok": %s, "action": "%s", "service": "%s"}\n' \
    "$(date +%s)" "$ok" "$action" "$SERVICE" >"$CHECK_FILE" 2>/dev/null || true
  chmod 0644 "$CHECK_FILE" 2>/dev/null || true
}

# ---- 0. 计算重启宽限期：服务刚起不久时心跳还没落盘，别急着「重启」。
# 注意：宽限期只拦「重启」这一类动作，绝不拦 L1 内存背压——刚重启后若工作集
# 立刻又越界（本就如此），正需要背压，早年的 grace-exit 把背压一起跳过了。
START_US="$(systemctl show -p ActiveEnterTimestampMonotonic --value "$SERVICE" 2>/dev/null || echo "")"
IN_GRACE=0
if [ -n "$START_US" ] && [ "$START_US" != "0" ]; then
  NOW_US="$(awk '{printf "%.0f", $1 * 1000000}' /proc/uptime)"
  UP_S=$(( (NOW_US - START_US) / 1000000 ))
  [ "$UP_S" -lt 300 ] && IN_GRACE=1
fi

# ---- 0.5 L1 闭环硬执行器（root 权限）：
# 服务进程以 sentinel 用户运行且 NoNewPrivileges=true，无法自己提权做
# cgroup MemoryHigh / systemctl restart。应用内控制器（stability.py）把需要
# root 的动作写成 stability-request.json，由这条 root 看门狗执行并清除。
REQ_FILE="${REQ_FILE:-$DATA_DIR/stability-request.json}"
if [ -f "$REQ_FILE" ]; then
  REQ="$(cat "$REQ_FILE" 2>/dev/null || echo '')"
  if [ -n "$REQ" ]; then
    # 背压：设置/释放 MemoryHigh（throttle，不 OOM）。值由应用按预算算好，
    # 缺省取物理内存 85%。不受宽限期限制。失败不影响其它动作，记录日志即可。
    BP="$(printf '%s' "$REQ" | "$VENV/bin/python" -c 'import json,sys; d=json.load(sys.stdin); print(d.get("backpressure",""))' 2>/dev/null || echo '')"
    if [ "$BP" = "True" ] || [ "$BP" = "true" ] || [ "$BP" = "1" ]; then
      MH="$(printf '%s' "$REQ" | "$VENV/bin/python" -c 'import json,sys; d=json.load(sys.stdin); print(d.get("memory_high_mb",0))' 2>/dev/null || echo 0)"
      if [ -z "$MH" ] || [ "$MH" = "0" ] || [ "$MH" = "None" ]; then
        MEM_KB="$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
        MH=$(( MEM_KB * 85 / 100 / 1024 ))
      fi
      systemctl set-property "$SERVICE" "MemoryHigh=${MH}M" >/dev/null 2>&1 \
        && log "L1 背压启用：MemoryHigh=${MH}M" \
        || log "L1 背压设置失败（保持原状）"
    elif [ "$BP" = "False" ] || [ "$BP" = "false" ] || [ "$BP" = "0" ]; then
      systemctl set-property "$SERVICE" MemoryHigh=infinity >/dev/null 2>&1 \
        && log "L1 背压解除" \
        || true
    fi
    # 受控重启：工作集持续越界，释放 swap。宽限期内忽略（刚重启过）。
    RST="$(printf '%s' "$REQ" | "$VENV/bin/python" -c 'import json,sys; d=json.load(sys.stdin); print(d.get("restart",False))' 2>/dev/null || echo '')"
    if [ "$RST" = "True" ] || [ "$RST" = "true" ] || [ "$RST" = "1" ]; then
      if [ "$IN_GRACE" -eq 1 ]; then
        log "L1 受控重启请求被宽限期忽略（服务启动不足 5 分钟）"
        rm -f "$REQ_FILE" 2>/dev/null || true
      else
        log "L1 请求受控重启（工作集持续越界）"
        rm -f "$REQ_FILE" 2>/dev/null || true
        # 重启交给下面的频率熔断统一处理，避免绕过 MAX_RESTARTS
        OUT="L1 controlled restart requested by stability controller"
        RC=1
      fi
    else
      # 请求已处理，清除（背压状态由应用下次 tick 重写）
      rm -f "$REQ_FILE" 2>/dev/null || true
    fi
  fi
fi

# 宽限期内：背压已处理完，跳过基于心跳的重启判定
if [ "$IN_GRACE" -eq 1 ]; then
  stamp true "grace"
  exit 0
fi

# ---- 1. 自检。doctor 自己会判断心跳年龄与队列 starvation
if [ "${RC:-0}" -eq 0 ]; then
  OUT="$("$VENV/bin/silver-sentinel" doctor --max-age "$MAX_AGE" 2>&1)"
  RC=$?
fi
if [ $RC -eq 0 ]; then
  # 真正通过自检才清零「连续无效重启」计数；宽限期不计入，避免永远不熔断
  printf '0\n' >"$FUSE_FILE" 2>/dev/null || true
  stamp true "ok"
  exit 0
fi

# 数据/配置类问题由 doctor 分类进 data_issues，退出码仍为 0；
# 这里再兜一层：若自检报告明确不可重启修复，只告警不重启。
if printf '%s' "$OUT" | grep -q '"restartable": false'; then
  log "自检报告判定不可通过重启修复，只告警不重启"
  printf '%s\n' "$OUT" | tail -20 | while IFS= read -r l; do log "  $l"; done
  stamp false "data-issue"
  exit 2
fi

# ---- 2. 重启冷却 + 频率熔断 + 连续无效熔断
mkdir -p "$(dirname "$STATE")" 2>/dev/null
touch "$STATE" 2>/dev/null || true
NOW="$(date +%s)"
LAST_TS="$(awk '{v=$1} END{print v}' "$STATE" 2>/dev/null || true)"
# 只保留窗口内的重启时间戳
RECENT="$(awk -v now="$NOW" -v win="$WINDOW" '$1 ~ /^[0-9]+$/ && now - $1 < win' "$STATE" 2>/dev/null || true)"
COUNT="$(printf '%s\n' "$RECENT" | grep -c '[0-9]' || true)"

FUSE_COUNT=0
if [ -f "$FUSE_FILE" ]; then
  FUSE_COUNT="$(tr -d '[:space:]' <"$FUSE_FILE" 2>/dev/null || echo 0)"
fi
case "$FUSE_COUNT" in
  ''|*[!0-9]*) FUSE_COUNT=0 ;;
esac

log "自检未通过（退出码 $RC），准备重启 $SERVICE；近一小时内 ${COUNT}/${MAX_RESTARTS} 次，连续无效 ${FUSE_COUNT}/${FUSE_THRESHOLD}"
printf '%s\n' "$OUT" | tail -20 | while IFS= read -r l; do log "  $l"; done

case "$LAST_TS" in
  ''|*[!0-9]*) LAST_TS=0 ;;
esac
if [ "$LAST_TS" -gt 0 ] && [ "$NOW" -lt $((LAST_TS + COOLDOWN)) ]; then
  log "重启冷却中（距上次重启 $((NOW - LAST_TS)) 秒 < ${COOLDOWN} 秒），暂不重启"
  stamp false "cooldown"
  exit 2
fi

if [ "${COUNT:-0}" -ge "$MAX_RESTARTS" ]; then
  log "已达重启上限：不再自动重启，需要人工介入（查看 journalctl -u $SERVICE）"
  stamp false "fused"
  exit 2
fi

if [ "$FUSE_COUNT" -ge "$FUSE_THRESHOLD" ]; then
  log "连续 ${FUSE_COUNT} 次重启后自检仍失败，判定为不可通过重启修复，熔断"
  stamp false "fused-invalid"
  exit 2
fi

printf '%s\n' "$RECENT" "$NOW" | grep '[0-9]' >"$STATE"
printf '%s\n' "$((FUSE_COUNT + 1))" >"$FUSE_FILE" 2>/dev/null || true

systemctl restart "$SERVICE"
log "已执行 systemctl restart $SERVICE"
stamp false "restarted"
exit 1
