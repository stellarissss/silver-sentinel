"""运行时可改配置。

为什么需要这一层
----------------
密钥、代理、模型名这类东西，改一次就要登服务器改 .env、重启进程，
实际结果是「配一次就再也不动」。这里把它们放进数据库，前端改完即时生效。

安全边界
--------
- 接口只返回**掩码**（`sk-…3f2a`），永远不回传原文；
- 写入必须经过登录会话（中间件已经保证）；
- 值只落本地 SQLite，不进日志、不进证据包。

优先级：数据库 > 环境变量 > 缺省值。数据库为空时回落到 settings，
保证老部署不改任何东西也能跑。
"""

from __future__ import annotations

import threading
import time
from typing import Any

from sqlalchemy import select

from .models import AppSetting

# ---- key 常量，避免各处手写字符串
LLM_BASE_URL = "llm.base_url"
LLM_API_KEY = "llm.api_key"
LLM_MODEL = "llm.model"
LLM_ENABLED = "llm.enabled"
LLM_GRAY_LOW = "llm.gray_low"
LLM_GRAY_HIGH = "llm.gray_high"

EGRESS_PROXIES = "egress.proxies"
EGRESS_MODE = "egress.mode"          # auto | proxy | direct | off

CAPTURE_APK_MAX_MB = "capture.apk_max_mb"
CAPTURE_APK_DAILY_MB = "capture.apk_daily_mb"
CAPTURE_AUTO_APK_TIERS = "capture.apk_tiers"

# 取证强度：按实时内存 + swap 压力动态调配，每轮拉几条 Chromium。
# 小内存机器上「固定阈值 + 每轮 1 条」会两头不讨好：内存够时太慢，
# 内存紧时又卡在阈值上完全停摆。这里把标准改成「尽量不碰 swap」。
CAPTURE_ADAPTIVE = "capture.adaptive"          # 1 开启动态调配 / 0 退回固定每轮 1 条
CAPTURE_MAX_BATCH = "capture.max_batch"        # 性能充裕时每轮最多取证条数
CAPTURE_SWAP_LIMIT_MB = "capture.swap_limit_mb"  # swap 已用超过此值就降速/暂停
CAPTURE_MIN_FREE_MEM_MB = "capture.min_free_mem_mb"  # 可用内存硬下限，低于此完全停

# 低性能非专用服务器优化（时间换空间，确保进程不中断、不触底）
CAPTURE_BROWSER_DISPOSE = "capture.browser_dispose"  # 1=每条取证后立即关浏览器并归还堆；0=保留复用
CAPTURE_HEAP_TRIM = "capture.heap_trim"              # 1=每轮取证后 malloc_trim 把空闲堆还给 OS
EVIDENCE_RETAIN_DAYS = "evidence.retain_days"        # 失效资产的证据保留天数，0=关闭自动清理

# L1 分层闭环稳态控制器（stability.py）
STABILITY_ENABLED = "stability.enabled"                    # 1=开启闭环控制器 / 0=关闭
STABILITY_BUDGET_RATIO = "stability.budget_ratio"           # 工作集预算 = 物理内存 × 此比例
STABILITY_INTERVAL = "stability.interval_seconds"           # 控制器 tick 间隔（秒）
STABILITY_BACKPRESSURE = "stability.backpressure"           # 1=critical 时启用 cgroup MemoryHigh
STABILITY_RESTART = "stability.controlled_restart"          # 1=连续 critical 时受控重启（最后手段）
STABILITY_MEMORY_HIGH_MB = "stability.memory_high_mb"       # MemoryHigh 背压值（MB），0=按预算自动

# 自动分发凭据（P0）：abuse.ch Auth-Key + Spamhaus API Key。
# 与 LLM key 同策略——只落本地 SQLite，接口只回掩码，绝不进仓库/日志/证据包。
DISCLOSE_ABUSECH_KEY = "disclose.abusech_key"
DISCLOSE_SPAMHAUS_KEY = "disclose.spamhaus_key"
DISCLOSE_ENABLED = "disclose.enabled"          # 1 开 / 0 关
DISCLOSE_DRY_RUN = "disclose.dry_run"          # 1 只备料不提交 / 0 真提交
DISCLOSE_MALWARE = "disclose.malware"          # ThreatFox 家族标签，留空自动跳过
DISCLOSE_REPO_URL = "disclose.repo_url"        # 举报文案署名仓库地址

DEFAULTS: dict[str, str] = {
    DISCLOSE_ABUSECH_KEY: "",
    DISCLOSE_SPAMHAUS_KEY: "",
    DISCLOSE_ENABLED: "0",
    DISCLOSE_DRY_RUN: "1",
    DISCLOSE_MALWARE: "",
    DISCLOSE_REPO_URL: "https://github.com/stellarissss/silver-sentinel",
    LLM_BASE_URL: "",
    LLM_API_KEY: "",
    LLM_MODEL: "deepseek-v4-flash",
    LLM_ENABLED: "1",
    LLM_GRAY_LOW: "25",
    LLM_GRAY_HIGH: "70",
    EGRESS_PROXIES: "",
    EGRESS_MODE: "auto",
    CAPTURE_APK_MAX_MB: "50",
    CAPTURE_APK_DAILY_MB: "300",
    CAPTURE_AUTO_APK_TIERS: "watch,confirmed",
    CAPTURE_ADAPTIVE: "1",
    CAPTURE_MAX_BATCH: "2",
    CAPTURE_SWAP_LIMIT_MB: "256",
    CAPTURE_MIN_FREE_MEM_MB: "120",
    CAPTURE_BROWSER_DISPOSE: "1",
    CAPTURE_HEAP_TRIM: "1",
    EVIDENCE_RETAIN_DAYS: "30",
    STABILITY_ENABLED: "1",
    STABILITY_BUDGET_RATIO: "0.60",
    STABILITY_INTERVAL: "5",
    STABILITY_BACKPRESSURE: "1",
    STABILITY_RESTART: "0",          # 默认关：受控重启影响可用，需人工显式开启
    STABILITY_MEMORY_HIGH_MB: "0",   # 0=按工作集预算自动推算
}

_TTL = 5.0
_cache: dict[str, str] = {}
_cache_at = 0.0
# 哪些键是「人真的写过」的。DEFAULTS 里的值不算配置——
# 否则「出口模式默认 auto」会被当成用户选了自动，把 fail-closed 顶掉。
_explicit: set[str] = set()
_lock = threading.Lock()


def _load() -> dict[str, str]:
    global _cache, _cache_at, _explicit
    now = time.monotonic()
    if _cache and now - _cache_at < _TTL:
        return _cache
    with _lock:
        if _cache and now - _cache_at < _TTL:
            return _cache
        values = dict(DEFAULTS)
        explicit: set[str] = set()
        try:
            from .db import session_scope

            with session_scope() as s:
                for row in s.scalars(select(AppSetting)):
                    if row.value != "":
                        values[row.key] = row.value
                        explicit.add(row.key)
        except Exception:  # 数据库还没建好时不能让配置读取炸掉
            pass
        _cache = values
        _explicit = explicit
        _cache_at = now
        return values


def invalidate() -> None:
    global _cache_at
    with _lock:
        _cache_at = 0.0


def get(key: str, default: str = "") -> str:
    return _load().get(key, default)


def is_set(key: str) -> bool:
    """这个键是否被显式写过（区别于「取到了默认值」）。"""
    _load()
    return key in _explicit


def get_int(key: str, default: int) -> int:
    try:
        return int(float(_load().get(key, "") or default))
    except (TypeError, ValueError):
        return default


def get_float(key: str, default: float) -> float:
    try:
        return float(_load().get(key, "") or default)
    except (TypeError, ValueError):
        return default


def get_bool(key: str, default: bool) -> bool:
    return (_load().get(key, "1" if default else "0") or "").strip().lower() in {"1", "true", "yes", "on"}


def set_many(values: dict[str, str], *, by: str = "") -> None:
    from .db import session_scope
    from .domain import utcnow

    with session_scope() as s:
        for key, value in values.items():
            if key not in DEFAULTS:
                continue
            row = s.get(AppSetting, key)
            if row is None:
                s.add(AppSetting(key=key, value=str(value), updated_at=utcnow(), updated_by=by))
            else:
                row.value = str(value)
                row.updated_at = utcnow()
                row.updated_by = by
    invalidate()


def mask(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return "•" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


# ---------------------------------------------------------------- 组合视图


def llm_config() -> dict[str, Any]:
    """LLM 的实际生效配置：数据库优先，回落环境变量。"""
    from .config import settings

    base = (get(LLM_BASE_URL) or settings.llm_base_url or "").strip().rstrip("/")
    key = (get(LLM_API_KEY) or settings.llm_api_key or "").strip()
    model = (get(LLM_MODEL) or settings.llm_model or "deepseek-v4-flash").strip()
    enabled = get_bool(LLM_ENABLED, settings.llm_enabled)
    return {
        "base_url": base,
        "api_key": key,
        "model": model,
        "enabled": enabled,
        "ready": bool(enabled and base and key),
        "gray_low": get_float(LLM_GRAY_LOW, 25.0),
        "gray_high": get_float(LLM_GRAY_HIGH, 70.0),
    }


def egress_config() -> dict[str, Any]:
    from .config import settings

    proxies = get(EGRESS_PROXIES) or settings.opsec_proxies or ""
    proxy_list = [p.strip() for p in proxies.split(",") if p.strip()]
    raw_mode = (get(EGRESS_MODE) or "auto").strip().lower()
    if raw_mode not in {"auto", "proxy", "direct", "off"}:
        raw_mode = "auto"
    # configured=False 表示「没人在界面上选过」。这时候实例构造时的
    # fail-closed 设定必须保留，不能被这里的默认值悄悄改成直连。
    configured = is_set(EGRESS_MODE)
    mode = raw_mode
    # auto 的语义就是「有代理走代理，没有就本机直连」——这是用户拍板的降级路径
    effective = ("proxy" if proxy_list else "direct") if mode == "auto" else mode
    isolated = effective == "proxy" and bool(proxy_list)
    # 主理人已拍板放弃出站隔离（D-05）：保留 require_proxy 表达策略要求，
    # 但必须显性自陈「已放弃隔离、直连取证」，不能默默直连伪装成隔离。
    abandoned = not isolated and effective == "direct" and bool(settings.opsec_require_proxy_for_sandbox)
    return {
        "mode": mode,
        "configured": configured,
        "proxies": proxy_list,
        "effective": effective,
        "isolated": isolated,
        "require_proxy": settings.opsec_require_proxy_for_sandbox,
        "isolation_abandoned": abandoned,
        "abandon_notice": (
            "已放弃出站隔离：策略要求走代理，当前为直连取证，取证人 IP 不对抗方隐藏"
            if abandoned else ""
        ),
    }


def disclose_config() -> dict[str, Any]:
    """自动分发的实际生效配置：数据库优先，回落环境变量。

    引擎读凭据必须走这里，不能直接读 settings——否则前端填的 key 不生效。
    数据库键为空时回落到 settings（服务器 .env 的 ABUSECH_AUTH_KEY 等），
    保证「从文件填入」和「从前端填入」两条路都通。
    """
    from .config import settings

    # 只有前端/API 显式写过的键才覆盖环境变量；否则一律回落 settings（.env）。
    # 这与 egress_config 的 configured 语义一致，避免 DEFAULTS 把 .env 的显式配置顶掉。
    abuse = (get(DISCLOSE_ABUSECH_KEY) if is_set(DISCLOSE_ABUSECH_KEY) else settings.abusech_auth_key or "").strip()
    spam = (get(DISCLOSE_SPAMHAUS_KEY) if is_set(DISCLOSE_SPAMHAUS_KEY) else settings.spamhaus_api_key or "").strip()
    enabled = get_bool(DISCLOSE_ENABLED, settings.disclose_enabled) if is_set(DISCLOSE_ENABLED) else settings.disclose_enabled
    dry = get_bool(DISCLOSE_DRY_RUN, settings.disclose_dry_run) if is_set(DISCLOSE_DRY_RUN) else settings.disclose_dry_run
    malware = (get(DISCLOSE_MALWARE) if is_set(DISCLOSE_MALWARE) else settings.threatfox_malware or "").strip()
    repo = (get(DISCLOSE_REPO_URL) if is_set(DISCLOSE_REPO_URL) else settings.report_repo_url or "").strip()
    abuse_ready = bool(abuse)
    spam_ready = bool(spam)
    live_ready = enabled and not dry and (abuse_ready or spam_ready)
    return {
        "abusech_key": abuse,
        "spamhaus_key": spam,
        "enabled": enabled,
        "dry_run": dry,
        "malware": malware,
        "repo_url": repo,
        "abuse_ready": abuse_ready,
        "spam_ready": spam_ready,
        "ready": live_ready,
        "mode": "live" if live_ready else ("dry-run" if (dry or not (abuse_ready or spam_ready)) else "off"),
    }


def disclose_public() -> dict[str, Any]:
    """给前端的自动分发视图：密钥掩码。"""
    cfg = disclose_config()
    return {
        "enabled": cfg["enabled"],
        "dry_run": cfg["dry_run"],
        "mode": cfg["mode"],
        "ready": cfg["ready"],
        "abuse_has_key": cfg["abuse_ready"],
        "abuse_key_masked": mask(cfg["abusech_key"]),
        "spam_has_key": cfg["spam_ready"],
        "spam_key_masked": mask(cfg["spamhaus_key"]),
        "malware": cfg["malware"],
        "repo_url": cfg["repo_url"],
    }


def llm_public() -> dict[str, Any]:
    """给前端看的版本：密钥掩码，代理掩码。"""
    cfg = llm_config()
    eg = egress_config()

    return {
        "llm": {
            "base_url": cfg["base_url"],
            "model": cfg["model"],
            "enabled": cfg["enabled"],
            "ready": cfg["ready"],
            "api_key_masked": mask(cfg["api_key"]),
            "has_key": bool(cfg["api_key"]),
            "gray_low": cfg["gray_low"],
            "gray_high": cfg["gray_high"],
            "presets": [
                {
                    "label": "DeepSeek V4.1 Flash（推荐：快、便宜，¥ 级成本）",
                    "model": "deepseek-v4-flash",
                    "base_url": "https://api.deepseek.com",
                },
                {
                    "label": "DeepSeek V4 Pro（更强推理，成本约 3 倍）",
                    "model": "deepseek-v4-pro",
                    "base_url": "https://api.deepseek.com",
                },
            ],
        },
        "egress": {
            "mode": eg["mode"],
            "effective": eg["effective"],
            "isolated": eg["isolated"],
            "proxies_masked": [mask(p) for p in eg["proxies"]],
            "proxy_count": len(eg["proxies"]),
            "require_proxy": eg["require_proxy"],
            "isolation_abandoned": eg["isolation_abandoned"],
            "abandon_notice": eg["abandon_notice"],
        },
        "capture": {
            "apk_max_mb": get_int(CAPTURE_APK_MAX_MB, 50),
            "apk_daily_mb": get_int(CAPTURE_APK_DAILY_MB, 300),
            "apk_tiers": get(CAPTURE_AUTO_APK_TIERS, "watch,confirmed"),
            "adaptive": get_bool(CAPTURE_ADAPTIVE, True),
            "max_batch": get_int(CAPTURE_MAX_BATCH, 2),
            "swap_limit_mb": get_int(CAPTURE_SWAP_LIMIT_MB, 256),
            "min_free_mem_mb": get_int(CAPTURE_MIN_FREE_MEM_MB, 120),
            "browser_dispose": get_bool(CAPTURE_BROWSER_DISPOSE, True),
            "heap_trim": get_bool(CAPTURE_HEAP_TRIM, True),
            "evidence_retain_days": get_int(EVIDENCE_RETAIN_DAYS, 30),
        },
        "stability": {
            "enabled": get_bool(STABILITY_ENABLED, True),
            "budget_ratio": get_float(STABILITY_BUDGET_RATIO, 0.60),
            "interval_seconds": get_int(STABILITY_INTERVAL, 5),
            "backpressure": get_bool(STABILITY_BACKPRESSURE, True),
            "controlled_restart": get_bool(STABILITY_RESTART, False),
            "memory_high_mb": get_int(STABILITY_MEMORY_HIGH_MB, 0),
        },
        "disclose": disclose_public(),
    }
