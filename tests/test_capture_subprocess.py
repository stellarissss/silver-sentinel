"""ARC-02 取证独立子进程 + 进程组强杀回归。

钉住四件事：
1. 子进程取证 → 证据仓 + 临时 JSON → 主进程唯一落库，证据哈希链完整；
2. 无限重定向/挂起注入超时后 killpg 回收整个进程组，无孤儿进程；
3. 超时/崩溃归 executor_stall，不按目标站故障冷藏 48h，主线程继续消费；
4. 临时 IPC 文件不残留，线程与 RSS 不单调增长。
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from silver_sentinel import capture
from silver_sentinel.config import settings
from silver_sentinel.db import init_db, session_scope
from silver_sentinel.domain import utcnow
from silver_sentinel.models import TIER_CANDIDATE, Asset, CaptureTask, Evidence

PAGE = """<!doctype html><html><head><title>2026年度养老金补发申领通道</title></head><body>
<h1>国家补贴发放官方平台</h1><p>民政部 养老金补发 高龄津贴 补贴申领 身份证 银行卡 验证码</p>
</body></html>"""


class _PageHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/hang"):
            # 模拟 DNS 黑洞 / 无限重定向式挂起：接受连接后永不返回
            time.sleep(60)
            return
        body = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_page_server(monkeypatch):
    # 每个用例独立重置执行器熔断窗口，避免超时用例相互污染
    monkeypatch.setattr(capture, "_POOL_RESET_TIMES", [])
    monkeypatch.setattr(capture, "_CAPTURE_BREAKER_UNTIL", 0.0)
    monkeypatch.setattr(capture, "_CAPTURE_HALF_OPEN", False)
    """本地回环 80 端口（_tcp_alive 固定探测 80/443），被占用则跳过。"""
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", 80), _PageHandler)
    except OSError:
        pytest.skip("回环 80 端口不可用")
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setattr(settings, "allow_network", True)
    monkeypatch.setattr(settings, "sandbox_allow_private_ip", True)
    monkeypatch.setattr(settings, "sandbox_timeout", 15.0)
    monkeypatch.setenv("SILVER_ALLOW_NETWORK", "1")
    monkeypatch.setenv("SILVER_SANDBOX_ALLOW_PRIVATE", "1")
    yield srv
    srv.shutdown()
    srv.server_close()


def _make_asset(value: str = "http://127.0.0.1/") -> int:
    with session_scope() as s:
        a = Asset(kind="url", value=value, normalized=value.replace("http://", "").strip("/"),
                  tier=TIER_CANDIDATE, capture_state="pending")
        s.add(a)
        s.flush()
        return a.id


def test_subprocess_evidence_chain_and_ipc_cleanup(fresh_db, local_page_server):
    init_db()
    aid = _make_asset()
    result = capture.capture_asset(aid)
    assert result["ok"] is True, result
    assert result["status"] == 200
    with session_scope() as s:
        evs = s.query(Evidence).filter(Evidence.asset_id == aid).all()
        asset = s.get(Asset, aid)
    assert {"page_html", "page_text", "screenshot", "network"}.issubset({e.kind for e in evs})
    assert asset.capture_state == "captured"
    assert asset.tier == "watch"
    tips = [e.chain_hash for e in evs]
    assert len(set(tips)) == len(tips)
    ipc = settings.data_dir / capture._CAPTURE_TMP_DIRNAME
    assert not list(ipc.iterdir()), "IPC 临时文件应全部回收"


def test_redirect_loop_timeout_kills_process_group_and_continues(fresh_db, local_page_server, monkeypatch):
    init_db()
    aid = _make_asset("http://127.0.0.1/hang")
    monkeypatch.setattr(capture, "_CAPTURE_TIMEOUT", 3)
    before_threads = sum(1 for t in threading.enumerate() if t.name.startswith("ss-capture"))
    t0 = time.monotonic()
    result = capture.capture_asset(aid)
    elapsed = time.monotonic() - t0
    assert result["ok"] is False
    assert result.get("executor_stall") is True, result
    assert "进程组" in result["reason"]
    assert elapsed < 8, f"超时未按硬上限强杀：{elapsed:.1f}s"

    after_threads = sum(1 for t in threading.enumerate() if t.name.startswith("ss-capture"))
    assert after_threads <= before_threads

    # 进程组无残留
    with capture._CAPTURE_PROC_LOCK:
        proc = capture._ACTIVE_CAPTURE_PROC
    assert proc is None

    # 主线程继续消费：恢复正常超时后，下一条取证不受前一次强杀影响
    monkeypatch.setattr(capture, "_CAPTURE_TIMEOUT", 20)
    normal = _make_asset("http://127.0.0.1/")
    ok = capture.capture_asset(normal)
    assert ok["ok"] is True, ok


def test_executor_stall_does_not_freeze_target_48h(fresh_db, local_page_server, monkeypatch):
    init_db()
    aid = _make_asset("http://127.0.0.1/hang")
    assert capture.enqueue(aid, reason="manual") is True
    monkeypatch.setattr(capture, "_CAPTURE_TIMEOUT", 2)
    capture.run_batch(limit=1)
    with session_scope() as s:
        asset = s.get(Asset, aid)
        task = s.scalars(
            __import__("sqlalchemy").select(CaptureTask).where(CaptureTask.asset_id == aid)
        ).first()
    assert asset.capture_state != "dead"
    assert asset.capture_retry_at is None or asset.capture_retry_at <= utcnow() + __import__("datetime").timedelta(minutes=15)
    assert task.state != "done"
    assert "[executor_stall]" in (task.error or "")


def test_killpg_leaves_no_orphan_group(fresh_db, local_page_server):
    """强杀后确认进程组已消失，不留 Chromium 子进程。"""
    init_db()
    import subprocess
    import sys

    code = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); time.sleep(60)"
    proc = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
    try:
        capture._kill_process_group(proc)
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("进程组仍存活")
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass


def test_observe_asset_payload_is_json_serializable(fresh_db, local_page_server):
    """子进程结果必须能完整 JSON 序列化，供临时 JSON 回流。"""
    init_db()
    spec = {
        "asset_id": 1, "kind": "url", "value": "http://127.0.0.1/",
        "tier": TIER_CANDIDATE, "state": "pending", "meta": {},
        "apk_quota_left_bytes": 0,
    }
    payload = capture.observe_asset(spec)
    assert payload["ok"] is True
    assert isinstance(payload["evidence"], list)
    assert all("path" in e and "sha256" in e for e in payload["evidence"])
    dumped = json.dumps(payload, ensure_ascii=False)
    assert '"capture_state": "captured"' in dumped
