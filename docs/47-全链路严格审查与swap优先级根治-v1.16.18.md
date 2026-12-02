# 全链路严格审查与 swap 优先级根治（v1.16.18）

日期：2026-12-02　主题：性能/功能 bug 全量复查 + 低性能机 swap 双盘错配根治

## 一、缘起

v1.16.17 上线后服务已稳定，但用户要求「再严格检查一轮性能/功能 bug，全量修改，在现有基础上大量优化」，并单独指出 docs/46 遗留的机器层问题——swap 双盘优先级错配。本轮做两件事：

1. **代码侧**：对取证、API、数据库、生命周期、监控、发现、评分七条链路逐行复查，修复 11 处确凿 bug；
2. **运维侧**：在新机 43.143.3.160 现场根治 swap 错配，全程不中断服务。

基线：626 项测试全绿、ruff clean。新增 `tests/test_hardening_v11618.py`（8 例回归）。

## 二、代码侧：11 处确凿 bug

| # | 模块 | 问题 | 触发与影响 | 修复 |
|---|------|------|-----------|------|
| 1 | `sandbox/web.py` | 全页截图硬传 `max_height=6000`，绕过 v1.16.17 的 4000 上限 | 大图解码峰值内存翻倍，低性能机上推高 swap | 去掉覆盖值，走函数默认 4000 |
| 2 | `capture.py` | 单条手动取证 `capture_asset()` 不释放浏览器 | 监控复访/研判/手动三条路径取证后浏览器不关、堆不归还，RSS 单调涨 | 释放下沉到 `capture_asset()` 成功/失败全路径，`run_batch` 去掉重复调用 |
| 3 | `capture.py` | `asset_zip_file` 声称流式实则整包进内存 | 几十 MB 证据包一次性构造，内存尖峰 | `asset_zip(dest=...)` 支持直接写文件句柄 |
| 4 | `db.py` | `verify_chain` 全表 ORM 加载 | 线上 5.7 万条证据整表实例化，几百 MB + 长时间持 GIL，与账本全量解析同类尖峰 | 改为 `yield_per(500)` 流式，只取校验必需的 6 列；保留全库游标推进语义 |
| 5 | `api_extra.py` / `capture.py` | `r.error[:200]` 未判空 | TaskRun.error 为 None 时 500 | 加 `or ""` 保护 |
| 6 | `prune.py` / `evidence_lifecycle.py` | `reap_evidence` 调 `prune()` 是全库扫描，无保留期约束 | 会归档未满 30 天的资产，误删 | `prune(only_ids=...)` 只归档生命周期筛出的超期资产 |
| 7 | `api.py` / `monitor.py` | lifespan 只停 worker，发现引擎/调度器/副本/证据仓/监控仍在跑 | 生产靠进程退出兜底；TestClient 反复进出 lifespan 时旧线程写已关闭日志流，刷屏且跨用例污染 DB | lifespan 统一停止全部后台线；monitor 支持外部 stop_event + `stop_background()` |
| 8 | `discover/engine.py` | `search_history` 一条 `append` 是 5 元组，其余全 6 元组 | `_persist` 按 6 元素解包抛 ValueError，整批线索丢失 | 补上 `host` 字段 |
| 9 | `capture.py` | `ensure_watch` 满额用 `s.delete(victim)`，违反外键（ScanRun 无级联）；不查 dead 会复活死站；auto_rows 统计含停用目标 | 新 watch 纳管静默失败、关停站反复纳管、配额口径矛盾 | 满额改 `enabled=False` 停用；dead 站非 force 不纳管/不复活；只数 enabled |
| 10 | `capture.py` | `reconcile_watch` 复活分支在配额检查前 `current += 1` | 复活可让启用目标数超过配额 | 复活前先判配额 |
| 11 | `capture.py` / `scoring/reassess.py` | 取证路径 `rescore(text=...)` 写入 `evidence_id=0`，而同时落了 page_text 证据（id>0） | `latest_text` 判据 `current_ev > scored_ev(0)` 成立，资产被误判「有正文未重评」，多排一轮 | `rescore` 新增 `evidence_id` 参数，取证路径传实际证据 id |

### 复核后判定「非 bug」的项

- **日预算时区**：`discover/engine.py` 三处用本地日 `time.strftime("%Y-%m-%d")` 重置配额，而业务时间戳用 UTC。对部署在 GMT+8 的机器，按本地自然日重置符合运营直觉，不改。
- **release 下沉后的重复冷启动**：v1.16.17 设计即「每条取证用完即关」，批内反复关是符合预期的取舍，保留。
- 三处复查中未发现确凿问题的盲点：vault 跨节点并发写的极端时序、CT 流冻结检测在时钟回拨下的行为。

## 三、运维侧：swap 双盘优先级根治

### 症状与根因

新机 43.143.3.160（Ubuntu 24.04，1.9G 内存，还跑 Hermes 等项目）双 swap 配置：

| 设备 | 容量 | 优先级 | 修复前已用 |
|------|------|--------|-----------|
| `/swap.img`（系统盘） | 1.9G | -2 | 1.3G（打满） |
| `/swapfile`（数据盘） | 6G | -3 | 105M（闲置） |

Linux swap 规则：**优先级数值越大越优先**。小盘 -2 > 大盘 -3，内核优先把小盘写满才碰大盘 → 小盘打满、6G 大盘长期闲置，正是 docs/46 记录的错配。

### 修复过程（服务全程未中断）

关键约束：修复时 `MemAvailable` 仅 ~150MB，且仍在换页（2s 内换入 ~42MB / 换出 ~80MB）。**swapoff 小盘会把 1.4G 页换回内存 → 必然 OOM**。因此采用最小侵入方案：

1. 备份 `/etc/fstab` → `/etc/fstab.bak-swapfix-20261202`；
2. fstab 写入显式优先级：`/swapfile pri=100`（高）、`/swap.img pri=0`（低），重启后生效；
3. 运行态只动**闲置的大盘**（105M）：`swapoff /swapfile` → `swapon -p 100 /swapfile`。小盘完全不动，避免 OOM；
4. 验证：大盘 USED 归零、pri=100 待命承接后续换出；小盘存量 1.4G→1.2G 自然回落、停止增长；服务 `silver-sentinel`/`ss-webdav` 均 active，Web `/login` 200（0.21s）。

效果：后续换出优先写 6G 大盘，小盘不再被打满；系统进入平衡态（30s 观察无剧烈换页）。fstab 已保证重启后优先级不回退。

### 回滚

```bash
sudo cp -f /etc/fstab.bak-swapfix-20261202 /etc/fstab
sudo swapoff /swapfile && sudo swapon -p -3 /swapfile
```

## 四、验证与交付

- 全量测试：**626 passed**；ruff：**All checks passed**；新增 8 例回归测试全过；
- 生产 swap：错配根治，服务零中断，Web 200；
- 版本：1.16.17 → **1.16.18**；
- 数据一致性：`verify_chain` 流式化后语义与原有全量实现等价（锚点、全库游标、asset_id 过滤均保留），证据链测试全过。

## 五、已知限制

- swap 小盘的 1.2G 存量页不会瞬间迁移，随进程访问自然回流，期间大盘逐步承接新换出——以时间换稳定，不做危险的大页换入；
- 运行态小盘优先级仍为 -2（fstab 已写 0），要完全一致需重启；两者都低于大盘 100，顺序正确，不影响修复目标。
