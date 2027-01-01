"""看门狗自检：区分「进程活着」和「进程在干活」。

HTTP 探活只能证明 Web 还能回包。调度线程卡在一次没有超时的请求上时，
`/api/ping` 依然是 200，界面依然转圈，只有心跳文件会停更。
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace


def _write_heartbeat(tmp_path, age_s: float, **extra):
    payload = {
        "pid": 1234,
        "version": "test",
        "ts": time.time() - age_s,
        "threads": {"capture": True},
        **extra,
    }
    (tmp_path / "heartbeat.json").write_text(json.dumps(payload), encoding="utf-8")


def test_doctor_ok_when_heartbeat_is_fresh(fresh_db):
    from silver_sentinel.cli import cmd_doctor

    _write_heartbeat(fresh_db, 5)
    assert cmd_doctor(SimpleNamespace(max_age=300, quiet=True)) == 0


def test_doctor_fails_when_heartbeat_is_stale(fresh_db, capsys):
    from silver_sentinel.cli import cmd_doctor

    _write_heartbeat(fresh_db, 900)
    assert cmd_doctor(SimpleNamespace(max_age=300, quiet=False)) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert any("心跳文件" in p for p in out["problems"])


def test_doctor_fails_without_heartbeat_file(fresh_db):
    from silver_sentinel.cli import cmd_doctor

    assert cmd_doctor(SimpleNamespace(max_age=300, quiet=True)) == 1


def test_health_self_flags_stale_watchdog(fresh_db):
    """看门狗自己停了，控制台要能看见。"""
    from fastapi.testclient import TestClient

    from silver_sentinel.api import app

    (fresh_db / "watchdog.json").write_text(
        json.dumps({"ts": time.time() - 3600, "ok": True, "action": "ok"}),
        encoding="utf-8",
    )
    with TestClient(app) as c:
        data = c.get("/api/health/self").json()
    assert data["watchdog"]["present"] is True
    assert any("看门狗" in p for p in data["problems"])


def test_doctor_reports_missing_evidence_as_data_issue_not_restart(fresh_db, capsys):
    """不可恢复的数据问题只告警，绝不能把看门狗拖进永久重启震荡。"""
    from silver_sentinel.cli import cmd_doctor
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, path_of
    from silver_sentinel.models import Asset, Evidence

    with session_scope() as s:
        a = Asset(kind="domain", value="gone.cn", normalized="gone.cn", tier="cold", capture_state="skipped")
        s.add(a)
        s.flush()
        row = append(s, a.id, "page_text", b"will-be-deleted", extension=".txt")
        eid = row.id
    with session_scope() as s:
        path_of(s.get(Evidence, eid)).unlink()

    _write_heartbeat(fresh_db, 5)
    assert cmd_doctor(SimpleNamespace(max_age=300, quiet=False)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["restartable"] is True
    assert out["problems"] == []
    assert out["evidence"]["missing"] == 1
    assert any("证据" in d for d in out["data_issues"])


def test_doctor_keeps_recoverable_fault_in_problems(fresh_db, capsys):
    """心跳停更仍是可恢复进程故障，必须触发重启。"""
    from silver_sentinel.cli import cmd_doctor

    _write_heartbeat(fresh_db, 900)
    assert cmd_doctor(SimpleNamespace(max_age=300, quiet=False)) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["restartable"] is False
    assert any("心跳文件" in p for p in out["problems"])
