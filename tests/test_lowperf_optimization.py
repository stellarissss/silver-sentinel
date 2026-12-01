"""低性能服务器优化：浏览器用完即关 + 堆归还的开关语义。"""

from __future__ import annotations

from silver_sentinel import capture as cap
from silver_sentinel import runtime_settings as rs


class _FakeSandbox:
    def __init__(self):
        self._browser = object()
        self.closed = 0
        self.reaped = 0

    def close(self):
        self.closed += 1
        self._browser = None

    def reap_orphan_drivers(self):
        self.reaped += 1
        return 0


def test_dispose_off_does_not_touch_browser(monkeypatch, tmp_path):
    monkeypatch.setattr(rs, "CAPTURE_BROWSER_DISPOSE", "capture.test_dispose")
    monkeypatch.setattr(rs, "CAPTURE_HEAP_TRIM", "capture.test_trim")
    monkeypatch.setattr(rs, "get_bool", lambda key, default=False: False)
    fake = _FakeSandbox()
    monkeypatch.setattr("silver_sentinel.sandbox.web.get_web_sandbox", lambda: fake)

    cap.release_browser_resources()
    assert fake.closed == 0, "开关关闭时不应关闭浏览器"


def test_dispose_on_closes_browser(monkeypatch):
    monkeypatch.setattr(rs, "get_bool", lambda key, default=False: True)
    fake = _FakeSandbox()
    monkeypatch.setattr("silver_sentinel.sandbox.web.get_web_sandbox", lambda: fake)

    cap.release_browser_resources()
    assert fake.closed == 1
    assert fake._browser is None
    assert fake.reaped == 1, "close 后应当场收割残留的 driver 孤儿"


def test_release_never_raises_when_sandbox_broken(monkeypatch):
    """回收失败只能影响性能，绝不能中断取证线程。"""
    monkeypatch.setattr(rs, "get_bool", lambda key, default=False: True)

    def boom():
        raise RuntimeError("sandbox exploded")

    monkeypatch.setattr("silver_sentinel.sandbox.web.get_web_sandbox", boom)
    # 不应抛异常
    cap.release_browser_resources()
