"""出站放弃隔离的诚实自陈回归（RD-06 / D-05）。

保留 require_proxy 表达策略要求，同时在 settings / capabilities 明确输出
isolation_abandoned 与说明文案，前端标红，不再出现「声明要隔离、实际直连」的静默漂移。
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from silver_sentinel import runtime_settings as rs
from silver_sentinel.api import app
from silver_sentinel.config import settings


def test_settings_and_capabilities_disclose_abandoned_isolation(fresh_db, monkeypatch):
    monkeypatch.setattr(settings, "opsec_require_proxy_for_sandbox", True)
    monkeypatch.setattr(rs, "EGRESS_MODE", "egress.mode")
    monkeypatch.setattr(rs, "EGRESS_PROXIES", "egress.proxies")
    rs.set_many({"egress.mode": "auto", "egress.proxies": ""}, by="test")

    with TestClient(app) as c:
        st = c.get("/api/settings").json()
        ops = c.get("/api/ops/status").json()

    eg = st["egress"]
    assert eg["require_proxy"] is True
    assert eg["isolated"] is False
    assert eg["isolation_abandoned"] is True
    assert "已放弃出站隔离" in eg["abandon_notice"]
    assert ops["capabilities"]["egress"] == "direct-degraded"
    assert "已放弃出站隔离" in ops["capabilities"]["egress_notice"]


def test_front_end_marks_abandoned_isolation():
    views = (Path(__file__).resolve().parents[1] / "src/silver_sentinel/web/static/views.js").read_text()
    assert "直连（已放弃隔离）" in views
    assert "egress_notice" in views
