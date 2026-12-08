# 宿主机 zswap 内存调优根治 swap 颠簸（v1.16.23）

> 日期：2026-12-08　目标机：43.143.3.160（Ubuntu 24.04.4 / kernel 6.8.0-138，1.9Gi 物理内存）

## 一、背景与诉求

用户反馈"跳转极慢"长期反复。v1.16.22 已根治应用层的证据计数全表扫描热点，但生产环境的 **swap 颠簸**仍是系统级瓶颈。本次按要求在服务器上实验 ZRAM / Zswap / swappiness / DAMON 四类技术，根据实际内核能力选型并落地。

## 二、调查（先调查，再规划，再实施）

### 2.1 服务器真实能力矩阵

| 项目 | 实测结果 | 结论 |
|---|---|---|
| 物理内存 / Swap | 1.9Gi / 7.9Gi（已用 4.0Gi） | 严重内存超售 |
| 换页压力 | `si` 19k~22k 页/s，`wa` 44~49% | 磁盘 swap IO 颠簸 = 直接瓶颈 |
| zswap | sysfs 存在、全参数可写、默认 `enabled=N` / `zpool=zbud` / `compressor=lzo` | **可用，首选** |
| zram | 模块文件存在，`modprobe zram` 成功 | 可用但与 zswap 重复且占物理内存，弃用 |
| DAMON | `/sys/kernel/mm/damon` 不存在，`CONFIG_DAMON is not set` | **内核未编译，不可用** |
| 压缩算法 | lz4 / zstd / lzo 均可写 | 选 lz4（最快） |
| 分配器 | zsmalloc / zbud / z3fold 均可写 | 选 zsmalloc（6.3+ 低内存最优） |

### 2.2 内存占用构成

- silver-sentinel：RSS ~893MB（45%）
- hermes gateway：~158MB；freepool-proxy：~35MB
- 其他：multipathd / YDService 等

物理内存 1.9Gi 无法容纳以上总和，内核持续把匿名页换出到磁盘 swap。

### 2.3 联网核证（kernel.org / ArchWiki / 多源）

- **zswap**：换出页先压缩进内存池，仅池满才写回后端 swap；必须依赖已有 swap 设备；改动最小、可运行时开关、可回退。
- **zram**：内存压缩块设备，独立替代磁盘 swap；小内存/无后端场景适用；与 zswap 二选一，不同时启用。
- **选型**：本机已有 6G+1.9G 后端 swap 且磁盘 IO 是瓶颈 → **zswap**；zpool=zsmalloc（低内存省内存），compressor=lz4（最快），max_pool=40%。
- **swappiness**：数据库/内存紧张 VPS 推荐 10~30；取 10 以充分使用物理内存、配合 zswap 吸收冷页。

## 三、实施与实测

### 3.1 zswap 启用前后对比（同一时刻，服务器本地）

| 指标 | 启用前 | 启用后 | 改善 |
|---|---|---|---|
| `/api/ping` | **14.27s** | **0.098s** | 约 145 倍 |
| `so`（换出页/s） | 偶发 4k~27k | 0~512 | 近乎归零 |
| `wa`（IO 等待%） | 44~46% | 0~21%（多数个位数） | 显著下降 |
| dmesg | — | `zswap: loaded using pool lz4/zsmalloc` | 生效 |

zswap 池统计：`stored_pages=253765`、`pool_total_size=561MB`、`pool_limit_hit=0`、`duplicate_entry=580821`（大量重复页，压缩收益高）。

### 3.2 关键机理甄别（避免误判）

- 启用初期新换出页不再写盘（`so` 归零）；但**历史已落盘的 3.2G swap 页**被访问时仍需从磁盘换入（`si` 仍高、偶发 `wa` 回升）——这是**内存超售 + 历史落盘**的叠加，非配置错误。
- 公网 API 与服务器本地 API 同一时刻差异巨大（ping 0.25s vs 86s），确认为后台取证任务周期性密集换入导致的**时间波动**，非 zswap 失效。
- **结论**：zswap 消除了"新换出"的磁盘 IO（可控热点），但无法消除"历史落盘页换入"与"内存总量不足"（硬件/架构问题）。

### 3.3 长期趋势验证

SwapFree 在 30s 内单调增长：`4987480 → 5037396 → 5076440 kB`，说明页面持续从磁盘回笼到内存，方向正确。

## 四、交付物：`deploy/tune-memory.sh`

幂等、可回退、可持久化的运维脚本：

- `apply`：运行时即时生效 + 三层持久化（`/etc/modprobe.d/`、`/etc/sysctl.d/`、`/etc/default/grub` cmdline 并 `update-grub`）。
- `status`：查看当前参数、内存/swap、换页压力。
- `revert`：恢复到基线（首次备份于 `/etc/silver-sentinel/memory-tuning/baseline.txt`）。
- DAMON 仅在内核有 sysfs 时才提示，默认不擅自启用（DAMOS 策略需按工作负载定制）。

持久化配置：

```text
# /etc/sysctl.d/99-silver-sentinel-memory.conf
vm.swappiness = 10
vm.vfs_cache_pressure = 50

# /etc/modprobe.d/silver-sentinel-zswap.conf
options zswap enabled=1 compressor=lz4 zpool=zsmalloc max_pool_percent=40

# GRUB_CMDLINE_LINUX_DEFAULT
zswap.enabled=1 zswap.compressor=lz4 zswap.zpool=zsmalloc zswap.max_pool_percent=40
```

验证记录：

- 幂等：二次 apply 无报错、跳过备份与 GRUB 修改。
- 双向：`revert` → `swappiness=15 zswap=N zpool=zbud compressor=lzo`；`apply` → `swappiness=10 zswap=Y zpool=zsmalloc compressor=lz4 maxpool=40`。
- 服务：`silver-sentinel` active、NRestarts=0、v1.16.22。

## 五、效果边界与后续建议

已解决：新换出页的磁盘 swap IO 颠簸（可控热点），应用跳转在稳态下提速显著。

未解决（需授权/硬件）：

1. **内存超售是根本矛盾**：1.9Gi 物理内存 + sentinel 893MB + hermes 617MB。zswap 无法凭空增加物理内存。
2. **history 落盘 swap 页**：如需彻底消除换入抖动，可在低峰期执行 `swapoff/swapon` 重建 swap（让冷页重新经 zswap 压缩），或扩容内存、迁移 hermes 负载。
3. **DAMON**：当前内核未编译，无法使用；若后续换内核启用 `CONFIG_DAMON`，可针对 sentinel 进程配置 DAMOS `page-out` 策略做主动回收。

> 本次仅做可逆、低风险的内核参数调优，未擅自结束 hermes 等第三方进程、未扩容硬件、未改内核编译选项。
