"""分层闭环稳态控制器（L1）——把进程工作集 W(t) 约束为有界震荡。

为什么需要它（docs/58 结论）：
  历史上每次修复都是「开环单点动作」——账本流式化、zswap 调优、固定内存阈值，
  都不观测「工作集 W(t)」这个真正的被控对象，也没有反馈。结果是 W(t) 单调增长
  越过物理内存，触发 swap 颠簸 → 请求卡死。本模块把「性能」当控制系统来做：

      被控对象：进程工作集 W(t)（RSS + 已换出但会被访问的页）
      反馈信号：PSI memory full（超前）+ swapin 速率 + 进程自身 VmSwap/RSS（精确归因）
      执行器  ：capture 配额 / 线程并发 / 全 arena 回收 / cgroup MemoryHigh 背压
      控制律  ：四级状态机 + 双阈值滞回（进入/退出分离）+ 趋势判定，杜绝阈值边缘横跳

三层各取所长（doc 58 / 59 决策）：
  - A 应用级：贴身、可解释、钩子多 —— 取「精确归因 + 分级执行」
  - B cgroup：内核级、必生效 —— 取「MemoryHigh 背压兜底」（systemd 可动态设、可逆）
  - C PSI   ：超前于颠簸、官方推荐 load shedding —— 取「full 作为预警信号」

关键设计（对应三个已证实的反例）：
  1. 整机 PSI 分不清责任进程 → 用「进程自身 W(t) 变化」做归因，整机压力只作预警，
     不直接触发自残式削载（避免 hermes 的锅让 silver-sentinel 白白停摆）。
  2. malloc_trim(0) 只 trim 主 arena → 提供 MALLOC_ARENA_MAX 建议 + 反复 trim，
     并在文档里明确「回收是尽力而为，不是闭环的支点」，支点是把 W 挡在阈值下。
  3. 低 swappiness 是静态前馈 → 本模块完全不碰 sysctl 静态值，只看动态反馈。

所有对外副作用都收敛在 apply_actions() 一处；decide() 是纯函数，便于单测钉死。
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------- 状态常量
STATE_NORMAL = "normal"        # 工作集远低于预算，全速
STATE_WATCH = "watch"          # 接近预算，轻度降速 + 提高回收频率
STATE_PRESSURE = "pressure"    # 触及预算且仍在增长，降并发 + 停扩量
STATE_CRITICAL = "critical"    # 颠簸已现（PSI full 高 / swapin 猛增），背压 + 受控重启
STATE_ORDER = (STATE_NORMAL, STATE_WATCH, STATE_PRESSURE, STATE_CRITICAL)

# 状态进入/退出阈值（占预算比例）。退出阈值低于进入阈值形成滞回，防止横跳。
# 例如 watch 在 0.70 进入，降到 0.58 才回 normal。
ENTER_WATCH = 0.70
EXIT_WATCH = 0.58
ENTER_PRESSURE = 0.85
EXIT_PRESSURE = 0.72
ENTER_CRITICAL = 1.00
EXIT_CRITICAL = 0.85

# PSI memory full avg10 超过这个值视为「颠簸预警」（百分点）。
# 官方定义 full = 所有非 idle 任务同时 stall，即 thrashing。取 8% 为预警，
# 因其超前于我们观测到的历史崩溃（崩溃前 wa 43-77%）。
PSI_FULL_WARN = 8.0
# swapin 速率（页/s）超过此值认定正在剧烈换入（≈4MB/s，4KB/页）。
SWAPIN_CRITICAL_RATE = 1024.0

# 工作集预算：默认取物理内存的 60%（1.9G 机约 1160MB），
# 为 page cache 与其他租户留余量。可通过运行时设置覆盖。
DEFAULT_BUDGET_RATIO = 0.60


# ---------------------------------------------------------------- 感知数据
@dataclass(frozen=True)
class Sample:
    """一次采样的原始观测量。单位是 MB / 页 / 秒 / 百分点。"""

    proc_rss_mb: float          # 进程 RSS
    proc_swap_mb: float         # 进程 VmSwap（已换出）
    mem_available_mb: float     # 系统 MemAvailable
    swap_used_mb: float         # 系统 swap 已用
    swapin_rate: float          # 系统每秒换入页数
    psi_full_avg10: float       # /proc/pressure/memory full avg10（百分点）
    budget_mb: float            # 本进程工作集预算

    @property
    def working_set_mb(self) -> float:
        """工作集近似 = RSS + VmSwap。这是被控对象 W(t) 的可观测代理。"""
        return self.proc_rss_mb + self.proc_swap_mb

    @property
    def budget_ratio(self) -> float:
        if self.budget_mb <= 0:
            return 0.0
        return self.working_set_mb / self.budget_mb


@dataclass(frozen=True)
class Decision:
    """纯函数 decide() 的输出：状态 + 该状态应采取的动作集合。"""

    state: str
    ratio: float
    trend: str                  # rising | falling | flat
    reasons: tuple[str, ...]
    capture_slots_cap: int | None    # None=不限制；0=停取证
    max_workers: int | None          # None=不动线程池；1=降到单线程
    trim_aggressive: bool            # 是否加大回收频率
    suspend_expansion: bool          # 是否暂停 discover 扩量/补货
    cgroup_backpressure: bool        # 是否启用 MemoryHigh 背压
    controlled_restart: bool         # 是否触发受控重启（最后手段）


# ---------------------------------------------------------------- 纯函数：趋势与决策
def classify_trend(current: float, previous: float, *, epsilon: float = 8.0) -> str:
    """按工作集变化判定趋势。epsilon（MB）过滤采样噪声，避免把抖动当趋势。"""
    delta = current - previous
    if delta > epsilon:
        return "rising"
    if delta < -epsilon:
        return "falling"
    return "flat"


def decide(
    sample: Sample,
    *,
    current_state: str,
    previous_working_set_mb: float | None = None,
    consecutive_critical: int = 0,
) -> Decision:
    """纯函数：由一次采样 + 当前状态 + 历史，决定下一状态与动作。无副作用、可单测。

    控制律：
      1. 先算 W(t) 占预算比例 ratio 与趋势 trend；
      2. 用「滞回」决定状态：进入用 ENTER_*，退出用 EXIT_*（依赖 current_state）；
      3. PSI full 与 swapin 作为 CRITICAL 的超前触发，但要求「趋势在涨」才认，
         避免整机噪声导致的误伤（反例 1：整机压力未必是本进程造成）；
      4. 受控重启只在连续多次 CRITICAL 后触发，防止单次尖峰误重启。
    """
    ratio = sample.budget_ratio
    trend = (
        classify_trend(sample.working_set_mb, previous_working_set_mb)
        if previous_working_set_mb is not None
        else "flat"
    )
    reasons: list[str] = []

    psi_warn = sample.psi_full_avg10 >= PSI_FULL_WARN
    swapin_warn = sample.swapin_rate >= SWAPIN_CRITICAL_RATE
    # 颠簸信号必须叠加「工作集在涨或有相当规模」才升级，防止整机误伤
    thrashing = (psi_warn or swapin_warn) and (
        trend == "rising" or ratio >= ENTER_PRESSURE
    )
    if psi_warn:
        reasons.append(f"PSI full avg10={sample.psi_full_avg10:.1f}%≥{PSI_FULL_WARN}%")
    if swapin_warn:
        reasons.append(f"swapin={sample.swapin_rate:.0f}页/s≥{SWAPIN_CRITICAL_RATE:.0f}")
    if thrashing:
        reasons.append("判定为颠簸（信号叠加工作集上升）")

    # 状态迁移：用滞回区间。每个状态有进入线，退出到低一级用更低的线。
    state = STATE_NORMAL
    if current_state == STATE_NORMAL:
        if thrashing:
            state = STATE_CRITICAL
        elif ratio >= ENTER_PRESSURE:
            state = STATE_PRESSURE
        elif ratio >= ENTER_WATCH:
            state = STATE_WATCH
    elif current_state == STATE_WATCH:
        if thrashing:
            state = STATE_CRITICAL
        elif ratio >= ENTER_PRESSURE:
            state = STATE_PRESSURE
        elif ratio > EXIT_WATCH:
            state = STATE_WATCH
        else:
            state = STATE_NORMAL
    elif current_state == STATE_PRESSURE:
        if thrashing:
            state = STATE_CRITICAL
        elif ratio > EXIT_PRESSURE:
            state = STATE_PRESSURE
        else:
            state = STATE_WATCH
    elif current_state == STATE_CRITICAL:
        # 退出 critical 要求：颠簸消失 且 工作集降到 EXIT_CRITICAL 以下
        if not thrashing and ratio <= EXIT_CRITICAL:
            state = STATE_PRESSURE
        else:
            state = STATE_CRITICAL

    reasons.append(f"W={sample.working_set_mb:.0f}MB/{sample.budget_mb:.0f}MB={ratio:.0%} 趋势={trend}")

    # 动作映射：状态越严重，执行器越多。每个动作都可逆、可独立关闭。
    restart = state == STATE_CRITICAL and consecutive_critical >= 3
    return Decision(
        state=state,
        ratio=round(ratio, 4),
        trend=trend,
        reasons=tuple(reasons),
        capture_slots_cap={
            STATE_NORMAL: None,
            STATE_WATCH: 1,
            STATE_PRESSURE: 0,
            STATE_CRITICAL: 0,
        }[state],
        max_workers={
            STATE_NORMAL: None,
            STATE_WATCH: None,
            STATE_PRESSURE: 1,
            STATE_CRITICAL: 1,
        }[state],
        trim_aggressive=state in (STATE_WATCH, STATE_PRESSURE, STATE_CRITICAL),
        suspend_expansion=state in (STATE_PRESSURE, STATE_CRITICAL),
        cgroup_backpressure=state == STATE_CRITICAL,
        controlled_restart=restart,
    )


# ---------------------------------------------------------------- 感知层（副作用）
def _read_meminfo() -> dict[str, float]:
    """读 /proc/meminfo 的 MB 值。读不到返回空 dict，调用方用默认值。"""
    out: dict[str, float] = {}
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:  # noqa: PTH123
            for line in fh:
                if ":" in line:
                    key, _, rest = line.partition(":")
                    parts = rest.split()
                    if parts:
                        try:
                            out[key] = int(parts[0]) / 1024
                        except ValueError:
                            continue
    except OSError:
        pass
    return out


def _read_psi_full_avg10() -> float:
    """读 /proc/pressure/memory 的 full avg10（百分点）。不支持返回 0。"""
    try:
        with open("/proc/pressure/memory", encoding="ascii") as fh:  # noqa: PTH123
            for line in fh:
                if line.startswith("full "):
                    for token in line.split():
                        if token.startswith("avg10="):
                            return float(token.split("=", 1)[1])
    except (OSError, ValueError):
        pass
    return 0.0


def _swapin_rate_since(last_pages: int | None, last_t: float | None) -> tuple[float, int, float]:
    """用 /proc/vmstat 的 pswpin 累计值算速率（页/s）。"""
    pages = 0
    try:
        with open("/proc/vmstat", encoding="ascii") as fh:  # noqa: PTH123
            for line in fh:
                if line.startswith("pswpin "):
                    pages = int(line.split()[1])
                    break
    except (OSError, ValueError, IndexError):
        return 0.0, 0, time.monotonic()
    now = time.monotonic()
    rate = 0.0
    if last_pages is not None and last_t is not None and now > last_t + 0.1 and pages >= last_pages:
        rate = (pages - last_pages) / (now - last_t)
    return rate, pages, now


def _budget_mb(mem_total_mb: float) -> float:
    """工作集预算 = 物理内存 × 比例。可被运行时设置覆盖（相对内存 1.9G 校准）。"""
    from . import runtime_settings

    ratio = runtime_settings.get_float(
        getattr(runtime_settings, "STABILITY_BUDGET_RATIO", "stability.budget_ratio"),
        DEFAULT_BUDGET_RATIO,
    )
    return max(256.0, mem_total_mb * ratio)


def sample_now(
    *,
    _swapin_state: list[Any] | None = None,
) -> Sample:
    """采集一次真实观测量。用注入的 _swapin_state 便于测试隔离 swapin 速率。"""
    mem = _read_meminfo()
    proc_rss = mem.get("RSS", 0.0)  # 占位，实际下面用进程自身 /proc/self
    proc_swap = mem.get("Swap", 0.0)
    # 进程自身：优先 /proc/self/status（本模块运行在服务进程内）
    try:
        with open("/proc/self/status", encoding="ascii") as fh:  # noqa: PTH123
            for line in fh:
                if line.startswith("VmRSS:"):
                    proc_rss = int(line.split()[1]) / 1024
                elif line.startswith("VmSwap:"):
                    proc_swap = int(line.split()[1]) / 1024
    except OSError:
        pass

    if _swapin_state is None:
        _swapin_state = [None, None]  # type: ignore[list-item]
    rate, pages, now = _swapin_rate_since(_swapin_state[0], _swapin_state[1])
    _swapin_state[0], _swapin_state[1] = pages, now

    total = mem.get("MemTotal", 0.0)
    return Sample(
        proc_rss_mb=proc_rss,
        proc_swap_mb=proc_swap,
        mem_available_mb=mem.get("MemAvailable", 4096.0),
        swap_used_mb=mem.get("SwapTotal", 0.0) - mem.get("SwapFree", 0.0),
        swapin_rate=rate,
        psi_full_avg10=_read_psi_full_avg10(),
        budget_mb=_budget_mb(total),
    )


# ---------------------------------------------------------------- 执行层（副作用）
@dataclass
class Controller:
    """闭环控制器本体：持有状态、历史、连续计数，驱动 感知→决策→执行 循环。"""

    state: str = STATE_NORMAL
    previous_ws_mb: float | None = None
    consecutive_critical: int = 0
    last_decision: Decision | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    _swapin_state: list[Any] = field(default_factory=lambda: [None, None])

    # 动作钩子：默认空实现，测试与运行时可注入；返回实际执行结果描述。
    on_capture_cap: Callable[[int | None], str] | None = None
    on_workers: Callable[[int | None], str] | None = None
    on_trim: Callable[[bool], str] | None = None
    on_expansion: Callable[[bool], str] | None = None
    on_backpressure: Callable[[bool], str] | None = None
    on_restart: Callable[[], str] | None = None

    def tick(self, sample: Sample | None = None) -> Decision:
        """走一圈闭环：采样 → 决策 → 执行 → 记录。返回本次决策。"""
        s = sample if sample is not None else sample_now(_swapin_state=self._swapin_state)
        dec = decide(
            s,
            current_state=self.state,
            previous_working_set_mb=self.previous_ws_mb,
            consecutive_critical=self.consecutive_critical,
        )
        applied = self._apply(dec)

        # 连续 critical 计数用于受控重启的保守触发
        if dec.state == STATE_CRITICAL:
            self.consecutive_critical += 1
        else:
            self.consecutive_critical = 0

        self.state = dec.state
        self.previous_ws_mb = s.working_set_mb
        self.last_decision = dec
        self.history.append(
            {
                "ts": time.time(),
                "state": dec.state,
                "ratio": dec.ratio,
                "trend": dec.trend,
                "ws_mb": round(s.working_set_mb, 1),
                "psi_full": round(s.psi_full_avg10, 2),
                "swapin": round(s.swapin_rate, 1),
                "reasons": dec.reasons,
                "applied": applied,
            }
        )
        # 只保留最近 200 条，避免自身成为内存增长源
        if len(self.history) > 200:
            del self.history[:-200]
        return dec

    def _apply(self, dec: Decision) -> dict[str, str]:
        out: dict[str, str] = {}
        hooks: tuple[tuple[str, Callable[[], str] | None], ...] = (
            ("capture", (lambda: self.on_capture_cap(dec.capture_slots_cap)) if self.on_capture_cap else None),
            ("workers", (lambda: self.on_workers(dec.max_workers)) if self.on_workers else None),
            ("trim", (lambda: self.on_trim(dec.trim_aggressive)) if self.on_trim else None),
            ("expansion", (lambda: self.on_expansion(dec.suspend_expansion)) if self.on_expansion else None),
            ("backpressure", (lambda: self.on_backpressure(dec.cgroup_backpressure)) if self.on_backpressure else None),
            ("restart", (lambda: self.on_restart()) if (dec.controlled_restart and self.on_restart) else None),
        )
        for name, hook in hooks:
            if hook is None:
                continue
            try:
                out[name] = hook()
            except Exception as exc:  # noqa: BLE001
                out[name] = f"error:{type(exc).__name__}:{exc}"[:200]
        return out

    def snapshot(self) -> dict[str, Any]:
        """供运维界面/心跳读取的当前闭环状态。"""
        return {
            "enabled": True,
            "state": self.state,
            "ratio": self.last_decision.ratio if self.last_decision else 0.0,
            "trend": self.last_decision.trend if self.last_decision else "flat",
            "consecutive_critical": self.consecutive_critical,
            "last_reasons": list(self.last_decision.reasons) if self.last_decision else [],
            "history_len": len(self.history),
            "recent": self.history[-10:],
        }


# ---------------------------------------------------------------- 全局单例（延迟构造）
_controller: Controller | None = None


def get_controller() -> Controller:
    global _controller
    if _controller is None:
        _controller = Controller()
    return _controller
