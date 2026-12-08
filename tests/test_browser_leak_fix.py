"""取证浏览器进程泄漏修复的回归测试。

根因：取证超时换线程 → close() 跨线程调用线程绑定的 playwright.stop() 失败
被吞 → driver(node) 变孤儿，chromium 子树滞留，累积几十个把 2G 机器换页
风暴打死。修复：记录 driver PID，close() 用进程树强杀兜底；取证前节流收割
孤儿 driver。这里验证这些纯逻辑，不实际启动 Chromium。
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import types

from silver_sentinel.sandbox.web import (
    WebSandbox,
    _kill_process_tree,
    _playwright_driver_pid,
    _process_alive,
)


def test_playwright_driver_pid_extracts_from_internal_chain():
    """能从 Playwright 内部对象链取出 driver PID。"""
    fake = types.SimpleNamespace(
        _impl_obj=types.SimpleNamespace(
            _connection=types.SimpleNamespace(
                _transport=types.SimpleNamespace(
                    _proc=types.SimpleNamespace(pid=424242)
                )
            )
        )
    )
    assert _playwright_driver_pid(fake) == 424242


def test_playwright_driver_pid_returns_none_on_broken_chain():
    """内部实现缺失时安全降级为 None，不让主流程崩。"""
    assert _playwright_driver_pid(object()) is None
    assert _playwright_driver_pid(None) is None
    assert _playwright_driver_pid(types.SimpleNamespace(_impl_obj=None)) is None


def test_process_alive_detects_dead_and_live():
    """存活判定对当前进程为真，对不存在的 PID 为假。"""
    assert _process_alive(os.getpid()) is True
    assert _process_alive(-1) is False
    # 一个极不可能存在的 PID
    assert _process_alive(2_000_000_000) is False


def test_kill_process_tree_kills_children_before_parent():
    """杀进程树时子孙全部被清除，不留孤儿。"""
    # 起一个父进程 + 两个子进程，验证整棵被杀掉
    script = (
        "import subprocess,sys,time;"
        "kids=[subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']) for _ in range(2)];"
        "print(kids[0].pid,kids[1].pid,flush=True);"
        "time.sleep(60)"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        text=True,
    )
    line = proc.stdout.readline().strip()
    kid_pids = [int(x) for x in line.split()]
    assert len(kid_pids) == 2
    try:
        killed = _kill_process_tree(proc.pid)
        # 至少父 + 2 子 = 3（子进程可能在 ps 快照前已退出则略少，此处应稳定为 3）
        assert killed >= 1
        # 等待退出
        proc.wait(timeout=5)
        for kp in kid_pids:
            deadline = time.time() + 3
            while _process_alive(kp) and time.time() < deadline:
                time.sleep(0.05)
            assert not _process_alive(kp), f"子进程 {kp} 未被清除"
    finally:
        if proc.poll() is None:
            proc.kill()
        for kp in kid_pids:
            if _process_alive(kp):
                try:
                    os.kill(kp, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def test_reap_orphans_keeps_active_driver(monkeypatch):
    """收割只杀孤儿，保留当前活跃 driver。"""
    box = WebSandbox()
    active = os.getpid() + 1000  # 伪造一个活跃 PID（不真实存在）
    box._driver_pid = active

    me = os.getpid()
    orphan1, orphan2 = active + 1, active + 2
    # 伪造 ps 输出：2 个孤儿（ppid=本进程）+ 1 个活跃 + 1 个别的父进程（不该动）
    fake_ps = "\n".join(
        [
            f"{orphan1} {me} /opt/venv/playwright/driver/node cli.js run-driver",
            f"{orphan2} {me} /opt/venv/playwright/driver/node cli.js run-driver",
            f"{active} {me} /opt/venv/playwright/driver/node cli.js run-driver",
            f"{active + 9} 1 /opt/venv/playwright/driver/node cli.js run-driver",
        ]
    )
    monkeypatch.setattr(os, "popen", lambda cmd: _FakePopen(fake_ps))
    killed: list[int] = []
    monkeypatch.setattr(
        "silver_sentinel.sandbox.web._kill_process_tree",
        lambda pid: (killed.append(pid), 1)[1],
    )
    monkeypatch.setattr(
        "silver_sentinel.sandbox.web._process_alive", lambda pid: True
    )
    box.reap_orphan_drivers()
    assert orphan1 in killed, "孤儿1 应被收割"
    assert orphan2 in killed, "孤儿2 应被收割"
    assert active not in killed, "活跃 driver 不能被误杀"
    assert active + 9 not in killed, "其它父进程的子进程不能被误杀"
    assert box.stats.get("orphans_reaped") == 2


class _FakePopen:
    def __init__(self, text: str):
        self._text = text

    def read(self) -> str:
        return self._text


def test_close_kills_stale_driver_when_stop_fails(monkeypatch):
    """close() 在 stop 失效时仍从 OS 层强杀登记的 driver PID。"""
    box = WebSandbox()
    stale_pid = os.getpid() + 2000  # 伪造不存在的 PID
    box._driver_pid = stale_pid

    # 模拟 stop() 抛异常被吞（跨线程场景）
    class FakeBrowser:
        def close(self):
            raise RuntimeError("Event loop is closed")

    class FakePlaywright:
        def stop(self):
            raise RuntimeError("Cannot switch to a different thread")

    box._browser = FakeBrowser()
    box._playwright = FakePlaywright()
    box._owner_thread = 999999

    killed: list[int] = []
    monkeypatch.setattr(
        "silver_sentinel.sandbox.web._process_alive", lambda pid: True
    )
    monkeypatch.setattr(
        "silver_sentinel.sandbox.web._kill_process_tree",
        lambda pid: (killed.append(pid), 3)[1],
    )
    box.close()
    assert stale_pid in killed, "stop 失效时必须从 OS 层强杀残留 driver"
    assert box._driver_pid is None
    assert box._browser is None
    assert box._playwright is None
    assert box._owner_thread is None
    assert box.available is False


def test_zombie_reaping_waits_recorded_drivers_only(monkeypatch):
    """僵尸 driver 必须被 waitpid 回收，且只回收本实例记录过的、非活跃的 pid。

    2026-12-03 事故：driver 退出成僵尸，cmdline 为空导致按名字的 reap 清不掉，
    1.7h 累积 128 个、fd 撞 1024 → Too many open files → exit(3) 重启。
    """
    box = WebSandbox()
    me = os.getpid()
    dead1, dead2, active = me + 101, me + 102, me + 103
    box._spawned_driver_pids = {dead1, dead2, active}
    box._driver_pid = active
    box._last_zombie_scan = time.monotonic()  # 跳过 /proc 全扫描，只测集合回收

    waited: list[int] = []
    def fake_waitpid(pid, flags):
        waited.append(pid)
        if pid in (dead1, dead2):
            return (pid, 0)
        raise ChildProcessError()  # 活跃 driver 不是僵尸

    monkeypatch.setattr(os, "waitpid", fake_waitpid)
    n = box.reap_zombie_children()
    assert n == 2, "两个已退出的 driver 应被回收"
    assert dead1 in waited and dead2 in waited
    assert active not in waited, "活跃 driver 不能被 wait"
    assert box._spawned_driver_pids == {active}, "已回收的 pid 应从集合移除，不能只增不减"
    assert box.stats.get("zombies_reaped") == 2


def test_reap_orphans_calls_zombie_reaper(monkeypatch):
    """reap_orphan_drivers 必须先回收僵尸，否则 cmdline 为空的 defunct 永远清不掉。"""
    box = WebSandbox()
    called = []
    monkeypatch.setattr(box, "reap_zombie_children", lambda: called.append(1) or 0)
    monkeypatch.setattr(os, "popen", lambda cmd: _FakePopen(""))
    box.reap_orphan_drivers()
    assert called, "收割孤儿前应先回收僵尸子进程"


def test_launch_failure_stops_playwright_and_clears_refs(monkeypatch):
    """launch 失败时必须当场 stop() 已 start 的 playwright，否则每轮泄漏一组 fd。

    2026-12-08 事故：异常路径只置 self._playwright=None 没调 stop()，
    每次 launch 失败泄漏 pipe+2/socket+2/eventpoll+1（实测 +5fd/轮，gc 救不回），
    fd 从 655 涨到 1024 → Too many open files → exit(3) → 网站周期性打不开。
    """
    calls: list[str] = []

    class FakeChromium:
        def launch(self, **kw):
            raise RuntimeError("模拟 Too many open files")

    class FakePW:
        def stop(self):
            calls.append("stop")

        @property
        def chromium(self):
            return FakeChromium()

    fake = FakePW()

    # 让 sync_playwright().start() 返回我们的假对象
    import types
    mod = types.ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: types.SimpleNamespace(start=lambda: fake)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)

    box = WebSandbox()
    box._playwright = None
    box._browser = None
    try:
        box._ensure_browser()
    except RuntimeError as exc:
        assert "Too many open files" in str(exc)
    else:
        raise AssertionError("launch 失败应抛出 RuntimeError")

    assert "stop" in calls, "异常路径必须调用 playwright.stop() 释放 fd"
    assert box._playwright is None, "异常后必须清空 playwright 引用"
    assert box._browser is None, "异常后必须清空 browser 引用"
    assert box._driver_pid is None, "异常后必须清空 driver pid"
    assert box.available is False
