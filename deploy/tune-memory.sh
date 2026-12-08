#!/usr/bin/env bash
# tune-memory.sh — silver-sentinel 宿主机内存调优（zswap + swappiness）
#
# 背景：小内存（~2GB）宿主在高内存压力下，匿名页换出到磁盘 swap 会造成
#       si/so 颠簸与高 iowait，进而拖慢所有依赖数据库的 HTTP 请求。
#       zswap 把换出页压缩后驻留内存池（后端 swap 仅在压缩池满时才写盘），
#       可显著降低磁盘 swap IO；zsmalloc 分配器 + lz4 压缩在低内存场景
#       兼顾压缩比与速度（实测依据见 docs/52）。
#
# 用法（需 root）：
#   sudo bash tune-memory.sh apply    # 应用调优（幂等，可重复执行）
#   sudo bash tune-memory.sh status   # 查看当前状态
#   sudo bash tune-memory.sh revert   # 回退到原始参数
#
# 持久化：参数写入 /etc/sysctl.d/ 与 /etc/modprobe.d/，重启后由内核加载。
# 运行时：apply 同时即时写入 sysfs，无需重启即可生效。
# DAMON：仅在内核编译了 CONFIG_DAMON 且有 sysfs 接口时才尝试启用，否则跳过。
set -euo pipefail

ZSWAP_PARAM=/sys/module/zswap/parameters
SYSCTL_CONF=/etc/sysctl.d/99-silver-sentinel-memory.conf
MODPROBE_CONF=/etc/modprobe.d/silver-sentinel-zswap.conf
BACKUP_DIR=/etc/silver-sentinel/memory-tuning
DAMON_SYSFS=/sys/kernel/mm/damon

# 目标参数（依据 docs/52 实测）
TGT_ZPOOL=zsmalloc
TGT_COMPRESSOR=lz4
TGT_MAX_POOL=40          # 压缩池上限占物理内存百分比
TGT_ACCEPT_THRESHOLD=90
TGT_SWAPPINESS=10        # 充分使用物理内存：更低阈值，配合 zswap 吸收冷页
TGT_VFS_CACHE_PRESSURE=50

log()  { echo "[tune-memory] $*"; }
warn() { echo "[tune-memory] WARN: $*" >&2; }
need_root() { [ "$(id -u)" -eq 0 ] || { warn "需要 root 权限"; exit 1; }; }

write_if_exists() {
  local file=$1 val=$2
  if [ -w "$file" ]; then echo "$val" > "$file"; log "  $file = $(cat "$file")"; else warn "不可写或不存在: $file"; fi
}

backup_once() {
  mkdir -p "$BACKUP_DIR"
  if [ ! -f "$BACKUP_DIR/baseline.txt" ]; then
    {
      echo "# silver-sentinel 内存调优前基线（生成于 $(date -Is)）"
      echo "swappiness=$(cat /proc/sys/vm/swappiness 2>/dev/null || echo 60)"
      echo "vfs_cache_pressure=$(cat /proc/sys/vm/vfs_cache_pressure 2>/dev/null || echo 100)"
      if [ -d "$ZSWAP_PARAM" ]; then
        for f in "$ZSWAP_PARAM"/*; do echo "zswap.$(basename "$f")=$(cat "$f" 2>/dev/null)"; done
      fi
    } > "$BACKUP_DIR/baseline.txt"
    log "基线已备份: $BACKUP_DIR/baseline.txt"
  else
    log "基线已存在，跳过备份"
  fi
}

apply_zswap() {
  if [ ! -d "$ZSWAP_PARAM" ]; then
    warn "内核未提供 zswap sysfs（CONFIG_ZSWAP 未编译），跳过 zswap"
    return 0
  fi
  log "启用 zswap: zpool=$TGT_ZPOOL compressor=$TGT_COMPRESSOR max_pool=$TGT_MAX_POOL%"
  # 注意：compressor/zpool 需先禁用 zswap 才能切换
  write_if_exists "$ZSWAP_PARAM/enabled" 0
  write_if_exists "$ZSWAP_PARAM/compressor" "$TGT_COMPRESSOR"
  write_if_exists "$ZSWAP_PARAM/zpool" "$TGT_ZPOOL"
  write_if_exists "$ZSWAP_PARAM/max_pool_percent" "$TGT_MAX_POOL"
  write_if_exists "$ZSWAP_PARAM/accept_threshold_percent" "$TGT_ACCEPT_THRESHOLD"
  write_if_exists "$ZSWAP_PARAM/enabled" 1
  # 持久化：内核启动参数（modprobe.d 对 built-in zswap 需在 cmdline，故两者都写）
  mkdir -p "$(dirname "$MODPROBE_CONF")"
  cat > "$MODPROBE_CONF" <<EOF
# silver-sentinel 内存调优（由 tune-memory.sh 生成）
options zswap enabled=1 compressor=$TGT_COMPRESSOR zpool=$TGT_ZPOOL max_pool_percent=$TGT_MAX_POOL
EOF
  log "zswap 持久化配置: $MODPROBE_CONF"
  # GRUB cmdline 持久化（覆盖 built-in zswap 场景）
  if [ -f /etc/default/grub ] && command -v update-grub >/dev/null 2>&1; then
    if ! grep -q 'zswap.enabled=1' /etc/default/grub; then
      cp /etc/default/grub "$BACKUP_DIR/grub.before-zswap"
      sed -i 's/GRUB_CMDLINE_LINUX_DEFAULT="/GRUB_CMDLINE_LINUX_DEFAULT="zswap.enabled=1 zswap.compressor='"${TGT_COMPRESSOR}"' zswap.zpool='"${TGT_ZPOOL}"' zswap.max_pool_percent='"${TGT_MAX_POOL}"' /' /etc/default/grub
      update-grub >/dev/null 2>&1 && log "GRUB cmdline 已加入 zswap 参数并 update-grub" || warn "update-grub 失败，运行时仍已生效"
    else
      log "GRUB cmdline 已含 zswap 参数，跳过"
    fi
  fi
}

apply_sysctl() {
  log "设置 swappiness=$TGT_SWAPPINESS vfs_cache_pressure=$TGT_VFS_CACHE_PRESSURE"
  write_if_exists /proc/sys/vm/swappiness "$TGT_SWAPPINESS"
  write_if_exists /proc/sys/vm/vfs_cache_pressure "$TGT_VFS_CACHE_PRESSURE"
  mkdir -p "$(dirname "$SYSCTL_CONF")"
  cat > "$SYSCTL_CONF" <<EOF
# silver-sentinel 内存调优（由 tune-memory.sh 生成）
vm.swappiness = $TGT_SWAPPINESS
vm.vfs_cache_pressure = $TGT_VFS_CACHE_PRESSURE
EOF
  log "sysctl 持久化配置: $SYSCTL_CONF"
  sysctl -p "$SYSCTL_CONF" >/dev/null 2>&1 || true
}

apply_damon() {
  if [ -d "$DAMON_SYSFS" ]; then
    warn "检测到 DAMON sysfs，但主动回收( DAMOS )策略需按工作负载定制，默认不自动启用（见 docs/52）"
  else
    log "内核未编译 CONFIG_DAMON（无 sysfs），跳过 DAMON"
  fi
}

do_apply() {
  need_root
  backup_once
  apply_zswap
  apply_sysctl
  apply_damon
  log "应用完成。当前状态："
  do_status
}

do_status() {
  echo "=== swappiness ==="
  echo "  current = $(cat /proc/sys/vm/swappiness 2>/dev/null)"
  echo "  vfs_cache_pressure = $(cat /proc/sys/vm/vfs_cache_pressure 2>/dev/null)"
  echo "=== zswap ==="
  if [ -d "$ZSWAP_PARAM" ]; then
    for f in enabled compressor zpool max_pool_percent accept_threshold_percent; do
      echo "  $f = $(cat "$ZSWAP_PARAM/$f" 2>/dev/null)"
    done
  else
    echo "  (内核无 zswap sysfs)"
  fi
  echo "=== 内存/swap ==="
  free -h | grep -E 'Mem:|Swap:'
  echo "=== 换页压力 (vmstat 1 2) ==="
  vmstat 1 2 | tail -2
}

do_revert() {
  need_root
  log "回退到基线值"
  if [ -f "$BACKUP_DIR/baseline.txt" ]; then
    local sw vfsp
    sw=$(grep '^swappiness=' "$BACKUP_DIR/baseline.txt" | cut -d= -f2)
    vfsp=$(grep '^vfs_cache_pressure=' "$BACKUP_DIR/baseline.txt" | cut -d= -f2)
    [ -n "$sw" ] && write_if_exists /proc/sys/vm/swappiness "$sw"
    [ -n "$vfsp" ] && write_if_exists /proc/sys/vm/vfs_cache_pressure "$vfsp"
  fi
  if [ -d "$ZSWAP_PARAM" ]; then
    write_if_exists "$ZSWAP_PARAM/enabled" 0
    write_if_exists "$ZSWAP_PARAM/compressor" lzo
    write_if_exists "$ZSWAP_PARAM/zpool" zbud
    write_if_exists "$ZSWAP_PARAM/max_pool_percent" 20
  fi
  rm -f "$SYSCTL_CONF" "$MODPROBE_CONF"
  sysctl --system >/dev/null 2>&1 || true
  if [ -f "$BACKUP_DIR/grub.before-zswap" ]; then
    cp "$BACKUP_DIR/grub.before-zswap" /etc/default/grub
    update-grub >/dev/null 2>&1 || true
    log "GRUB 配置已还原"
  fi
  log "回退完成（运行时参数已恢复；若曾 update-grub，重启后完全生效）"
  do_status
}

case "${1:-}" in
  apply)  do_apply ;;
  status) do_status ;;
  revert) do_revert ;;
  *) echo "用法: $0 {apply|status|revert}"; exit 2 ;;
esac
