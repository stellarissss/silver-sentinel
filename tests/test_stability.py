"""L1 分层闭环稳态控制器单测。

钉死控制律的确定性行为，避免运行时靠「看起来」判断：
1. 趋势分类的 epsilon 过滤（噪声不当趋势）；
2. 四级状态机的进入/退出滞回（阈值边缘不横跳）；
3. PSI/swapin 颠簸信号必须叠加「工作集上升」才升级（防整机误伤）；
4. 受控重启只在连续 critical 达阈值后触发；
5. 动作映射随状态单调加剧；
6. Controller.tick 的闭环：状态迁移 + 历史 + 连续计数重置。
"""

from __future__ import annotations

from silver_sentinel.stability import (
    EXIT_CRITICAL,
    EXIT_WATCH,
    PSI_FULL_WARN,
    STATE_CRITICAL,
    STATE_NORMAL,
    STATE_PRESSURE,
    STATE_WATCH,
    SWAPIN_CRITICAL_RATE,
    Controller,
    Sample,
    classify_trend,
    decide,
)


def s(*, rss=400.0, swap=0.0, avail=1000.0, swap_used=0.0,
      swapin=0.0, psi=0.0, budget=1000.0) -> Sample:
    return Sample(
        proc_rss_mb=rss, proc_swap_mb=swap, mem_available_mb=avail,
        swap_used_mb=swap_used, swapin_rate=swapin,
        psi_full_avg10=psi, budget_mb=budget,
    )


# ---------------------------------------------------------------- 趋势
def test_trend_epsilon_filters_noise():
    # classify_trend(current, previous)
    assert classify_trend(504, 500) == "flat"       # +4MB 在 epsilon=8 内
    assert classify_trend(515, 500) == "rising"     # 当前比上次高 15MB
    assert classify_trend(485, 500) == "falling"    # 当前比上次低 15MB
    assert classify_trend(496, 500) == "flat"


# ---------------------------------------------------------------- 状态进入
def test_normal_stays_normal_when_idle():
    d = decide(s(rss=400), current_state=STATE_NORMAL, previous_working_set_mb=400)
    assert d.state == STATE_NORMAL
    assert d.capture_slots_cap is None


def test_normal_to_watch_at_enter_threshold():
    # ratio = 0.70 进入 watch
    d = decide(s(rss=700), current_state=STATE_NORMAL, previous_working_set_mb=700)
    assert d.state == STATE_WATCH
    assert d.capture_slots_cap == 1


def test_watch_to_pressure_at_enter_threshold():
    d = decide(s(rss=850), current_state=STATE_WATCH, previous_working_set_mb=850)
    assert d.state == STATE_PRESSURE
    assert d.capture_slots_cap == 0
    assert d.suspend_expansion is True


def test_pressure_to_critical_on_thrashing_rising():
    # psi 超阈值 且 工作集上升 → critical
    d = decide(
        s(rss=880, psi=PSI_FULL_WARN + 1),
        current_state=STATE_PRESSURE,
        previous_working_set_mb=820,  # 上升 60MB
    )
    assert d.state == STATE_CRITICAL
    assert d.cgroup_backpressure is True


# ---------------------------------------------------------------- 反例：整机误伤防护
def test_psi_spike_without_rising_does_not_upgrade_from_watch():
    # PSI 高但工作集在下降 → 不是本进程造成，不升级（防 hermes 的锅）
    d = decide(
        s(rss=700, psi=20.0),
        current_state=STATE_WATCH,
        previous_working_set_mb=760,  # 下降 60MB
    )
    assert d.state == STATE_WATCH, "整机 PSI 高但自身工作集下降，不应升级"


def test_swapin_spike_flat_no_upgrade_from_normal():
    d = decide(
        s(rss=400, swapin=SWAPIN_CRITICAL_RATE * 2),
        current_state=STATE_NORMAL,
        previous_working_set_mb=400,  # flat
    )
    assert d.state == STATE_NORMAL, "swapin 高但工作集低且平，normal 不升级"


# ---------------------------------------------------------------- 滞回：退出阈值更低
def test_watch_exits_only_below_exit_threshold():
    # ratio 在 EXIT_WATCH(0.58) 与 ENTER_WATCH(0.70) 之间 → 保持 watch（滞回）
    mid = (EXIT_WATCH + 0.70) / 2
    d = decide(s(rss=mid * 1000), current_state=STATE_WATCH, previous_working_set_mb=mid * 1000)
    assert d.state == STATE_WATCH, "滞回区间内应保持原状态，防横跳"
    d2 = decide(s(rss=EXIT_WATCH * 1000 - 20), current_state=STATE_WATCH,
                previous_working_set_mb=EXIT_WATCH * 1000 - 20)
    assert d2.state == STATE_NORMAL


def test_critical_exits_only_when_thrashing_gone_and_ratio_low():
    # 仍颠簸 → 保持 critical
    d = decide(s(rss=900, psi=15), current_state=STATE_CRITICAL,
               previous_working_set_mb=900)
    assert d.state == STATE_CRITICAL
    # 颠簸消失且 ratio 低于 EXIT_CRITICAL → 退出到 pressure
    d2 = decide(s(rss=EXIT_CRITICAL * 1000 - 30, psi=0), current_state=STATE_CRITICAL,
                previous_working_set_mb=EXIT_CRITICAL * 1000 - 30)
    assert d2.state == STATE_PRESSURE


# ---------------------------------------------------------------- 受控重启保守触发
def test_restart_only_after_consecutive_critical():
    crit_sample = s(rss=1100, psi=15)
    d1 = decide(crit_sample, current_state=STATE_CRITICAL,
                previous_working_set_mb=1100, consecutive_critical=1)
    assert d1.state == STATE_CRITICAL
    assert d1.controlled_restart is False
    d3 = decide(crit_sample, current_state=STATE_CRITICAL,
                previous_working_set_mb=1100, consecutive_critical=3)
    assert d3.controlled_restart is True


# ---------------------------------------------------------------- 动作单调加剧
def test_actions_escalate_with_state():
    base = dict(previous_working_set_mb=1000)
    normal = decide(s(rss=500), current_state=STATE_NORMAL, **base)
    watch = decide(s(rss=700), current_state=STATE_WATCH, **base)
    pressure = decide(s(rss=850), current_state=STATE_PRESSURE, **base)
    critical = decide(s(rss=1200, psi=15), current_state=STATE_CRITICAL, **base)
    assert normal.trim_aggressive is False
    assert watch.trim_aggressive is True and watch.capture_slots_cap == 1
    assert pressure.max_workers == 1 and pressure.suspend_expansion
    assert critical.cgroup_backpressure is True


# ---------------------------------------------------------------- Controller 闭环
def test_controller_tick_updates_state_and_history():
    c = Controller()
    applied: list[str] = []
    c.on_trim = lambda aggressive: (applied.append("trim") or "ok")
    d = c.tick(s(rss=700))
    assert d.state == STATE_WATCH
    assert c.state == STATE_WATCH
    assert len(c.history) == 1
    assert c.history[0]["state"] == STATE_WATCH
    assert applied == ["trim"]


def test_controller_resets_consecutive_critical_on_recovery():
    c = Controller(state=STATE_CRITICAL, consecutive_critical=3)
    # 工作集骤降到正常且无颠簸 → 退出 critical，连续计数清零
    c.tick(s(rss=500, psi=0))
    assert c.consecutive_critical == 0
    assert c.state == STATE_PRESSURE  # 一次只降一级（滞回）


def test_controller_history_bounded():
    c = Controller()
    for _ in range(250):
        c.tick(s(rss=400))
    assert len(c.history) <= 200, "历史不能无限增长，否则控制器自身成内存源"


# ---------------------------------------------------------------- 硬执行请求文件（root 看门狗闭包）
def test_hard_action_request_file_merge_and_atomic(tmp_path, monkeypatch):
    """应用内无法提权，硬动作以请求文件交给 root 看门狗；验证写入与合并。"""
    import json

    from silver_sentinel import stability_runtime as sr
    from silver_sentinel.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    sr._write_request(backpressure=True, memory_high_mb=1200)
    p = tmp_path / "stability-request.json"
    data = json.loads(p.read_text())
    assert data["backpressure"] is True
    assert data["memory_high_mb"] == 1200
    assert "ts" in data
    # 第二次只改一个字段，其它键保留（看门狗能同时看到背压与重启请求）
    sr._write_request(restart=True)
    data2 = json.loads(p.read_text())
    assert data2["backpressure"] is True
    assert data2["restart"] is True
    # 无半截 tmp 残留（原子替换）
    assert not (tmp_path / "stability-request.json.tmp").exists()


def test_request_capture_cap_isolation(monkeypatch):
    """capture_cap 默认 None，设置后可被 capture_budget 读取。"""
    from silver_sentinel import stability_runtime as sr

    monkeypatch.setattr(sr, "_capture_cap", None)
    assert sr.capture_cap() is None
    assert sr._set_capture_cap(0) == "cap=0"
    assert sr.capture_cap() == 0
    sr._set_capture_cap(None)


# ---------------------------------------------------------------- 背压恢复（GAP-F-01）
def test_workers_restore_after_backpressure(monkeypatch):
    """进入背压前保存原值，回落 NORMAL 时还原，而非永久锁死 1。"""
    from silver_sentinel import stability_runtime as sr
    from silver_sentinel.config import settings

    monkeypatch.setattr(sr, "_saved_workers", None)
    monkeypatch.setattr(settings, "worker_concurrency", 6)
    assert sr._set_workers(1) == "workers=1"
    assert settings.worker_concurrency == 1
    # 持续处于背压时不得把已压低的值当原值覆盖
    assert sr._set_workers(1) == "workers=1"
    result = sr._set_workers(None)
    assert settings.worker_concurrency == 6
    assert "restored" in result


def test_workers_restore_legacy_stuck_at_one(monkeypatch):
    """进程重启后无本次备份但并发仍锁死 1：还原到配置默认，不覆盖手动设定。"""
    from silver_sentinel import stability_runtime as sr
    from silver_sentinel.config import settings

    monkeypatch.setattr(sr, "_saved_workers", None)
    monkeypatch.setattr(settings, "worker_concurrency", 1)
    monkeypatch.delenv("SILVER_WORKERS", raising=False)
    sr._set_workers(None)
    assert settings.worker_concurrency == 8
    # 若运维显式设了 SILVER_WORKERS=3，则还原到 3 而非 8
    monkeypatch.setenv("SILVER_WORKERS", "3")
    monkeypatch.setattr(settings, "worker_concurrency", 1)
    sr._set_workers(None)
    assert settings.worker_concurrency == 3


def test_controller_pressure_to_normal_roundtrip_restores_workers(monkeypatch):
    """完整闭环：PRESSURE 压到 1 → NORMAL 还原，3 次往返不累积漂移。"""
    from silver_sentinel import stability_runtime as sr
    from silver_sentinel.config import settings

    monkeypatch.setattr(sr, "_saved_workers", None)
    monkeypatch.setattr(settings, "worker_concurrency", 6)
    c = sr.bind_controller(Controller())
    for _ in range(3):
        d = c.tick(s(rss=850, budget=1000))  # ratio=0.85 → PRESSURE
        assert d.state == STATE_PRESSURE
        assert settings.worker_concurrency == 1
        d = c.tick(s(rss=300, budget=1000))  # PRESSURE → WATCH（滞回），并发已解除压制
        assert d.state == STATE_WATCH
        assert settings.worker_concurrency == 6
        d = c.tick(s(rss=300, budget=1000))  # WATCH → NORMAL
        assert d.state == STATE_NORMAL
        assert settings.worker_concurrency == 6
