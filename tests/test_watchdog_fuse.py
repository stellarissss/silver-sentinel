"""看门狗冷却与连续无效熔断的确定性回归。

生产曾因 doctor 把 576 条不可恢复的证据缺失当成进程故障，
每 2 分钟触发一次 systemctl restart、24h 重启 70 次，且重启不可能修好文件。
本测试钉死「冷却 + 连续无效熔断 + 不可重启修复分类」三条闸门。
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG = ROOT / "deploy" / "watchdog.sh"


def _env(tmp_path: Path, **overrides) -> dict[str, str]:
    data = tmp_path / "data"
    venv = tmp_path / "venv" / "bin"
    fakebin = tmp_path / "fakebin"
    for d in (data, venv, fakebin):
        d.mkdir(parents=True, exist_ok=True)

    systemctl_log = tmp_path / "systemctl.log"
    (fakebin / "systemctl").write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$*" >> "{systemctl_log}"\n'
        'if [ "$1" = "show" ]; then echo ""; fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    (fakebin / "systemctl").chmod(0o755)
    (venv / "silver-sentinel").write_text(
        "#!/usr/bin/env bash\n"
        'if [ -n "${FAKE_DOCTOR_OUT:-}" ]; then echo "$FAKE_DOCTOR_OUT"; else echo \'{"ok": false, "restartable": true, "problems": ["心跳停更"]}\'; fi\n'
        'exit "${FAKE_DOCTOR_RC:-1}"\n',
        encoding="utf-8",
    )
    (venv / "silver-sentinel").chmod(0o755)
    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{fakebin}:{env['PATH']}",
            "VENV": str(tmp_path / "venv"),
            "DATA_DIR": str(data),
            "STATE": str(tmp_path / "watchdog.state"),
            "FUSE_FILE": str(data / "watchdog.fuse"),
            "LOG_FILE": str(data / "logs" / "watchdog.log"),
            "CHECK_FILE": str(data / "watchdog.json"),
            "REQ_FILE": str(data / "stability-request.json"),
            "COOLDOWN": "600",
            "FUSE_THRESHOLD": "3",
            "MAX_RESTARTS": "12",
            "FAKE_SYSTEMCTL_LOG": str(systemctl_log),
        }
    )
    env.update(overrides)
    return env


def _run(env: dict[str, str]) -> tuple[int, str]:
    p = subprocess.run(["bash", str(WATCHDOG)], env=env, text=True, capture_output=True, timeout=20)
    return p.returncode, p.stdout


def _action(env: dict[str, str]) -> str:
    import json

    return json.loads(Path(env["CHECK_FILE"]).read_text(encoding="utf-8"))["action"]


def _restarts(env: dict[str, str]) -> int:
    log = Path(env["FAKE_SYSTEMCTL_LOG"])
    if not log.exists():
        return 0
    return sum(1 for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("restart "))


def _age_state(env: dict[str, str], seconds: int = 900) -> None:
    """把最近一次重启时间戳前移，脱离冷却期（仍留在 1 小时窗口内）。"""
    state = Path(env["STATE"])
    old = int(time.time()) - seconds
    state.write_text(f"{old}\n", encoding="utf-8")


def test_cooldown_and_consecutive_invalid_fuse(tmp_path):
    env = _env(tmp_path)
    assert _run(env)[0] == 1
    assert _restarts(env) == 1
    assert Path(env["FUSE_FILE"]).read_text().strip() == "1"

    # 冷却期内即使自检失败也不重启
    rc, _ = _run(env)
    assert rc == 2
    assert _restarts(env) == 1
    assert _action(env) == "cooldown"

    # 冷却过后继续重启，连续 3 次仍失败即熔断
    for expected_fuse in (2, 3):
        _age_state(env)
        assert _run(env)[0] == 1
        assert _restarts(env) == expected_fuse
        assert Path(env["FUSE_FILE"]).read_text().strip() == str(expected_fuse)

    _age_state(env)
    rc, _ = _run(env)
    assert rc == 2
    assert _restarts(env) == 3
    assert _action(env) == "fused-invalid"

    # 健康一次清零连续无效计数，之后可恢复自动重启能力
    env["FAKE_DOCTOR_RC"] = "0"
    env["FAKE_DOCTOR_OUT"] = '{"ok": true, "restartable": true, "problems": []}'
    assert _run(env)[0] == 0
    assert Path(env["FUSE_FILE"]).read_text().strip() == "0"
    env["FAKE_DOCTOR_RC"] = "1"
    assert _run(env)[0] == 1
    assert _restarts(env) == 4


def test_data_issue_never_triggers_restart(tmp_path):
    env = _env(tmp_path)
    env["FAKE_DOCTOR_RC"] = "1"
    env["FAKE_DOCTOR_OUT"] = '{"ok": false, "restartable": false, "problems": [], "data_issues": ["证据缺失"]}'
    rc, _ = _run(env)
    assert rc == 2
    assert _restarts(env) == 0
    assert _action(env) == "data-issue"
