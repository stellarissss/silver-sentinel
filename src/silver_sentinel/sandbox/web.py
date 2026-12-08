"""网页动态执行沙箱。

为什么必须真跑
--------------
静态抓 HTML 看不出这类站点的真面目：
- 首屏是「活动已结束」，带 User-Agent/地域/Referer 才吐真内容（cloaking）；
- 真正的下载链接由 JS 拼出来，源码里根本没有；
- 表单提交地址在运行时才注入。

真跑一遍，才能拿到重定向链、真实外传地址、最终落地页。

安全边界（重要）
----------------
1. **阻断内网**。可疑 URL 可能是精心构造的 SSRF，指向 127.0.0.1 / 192.168.x /
   169.254.x。所有请求在发出前校验目标 IP，命中内网直接 abort。
2. **只读不写**。POST/PUT 请求被拦截记录后 abort，绝不真的提交——
   否则等于帮对方完成一次「用户已报名」。
3. **不落 cookie**。每次用全新 context，不用持久化 profile。
4. **资源上限**。总时长、重定向次数、总请求数都有硬上限，防止被拖死。
5. **不主动执行下载**。发现 .apk 链接只记录 URL，不下载——
   下载由上层在明确授权时进行，避免自动把恶意样本拉进机器。
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import signal
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, urlsplit, urlunsplit

from ..config import settings
from ..opsec import EgressBlocked, get_guard

log = logging.getLogger(__name__)


def _playwright_driver_pid(playwright_obj: Any) -> int | None:
    """从 Playwright 同步对象里安全取出 driver(node) 进程 PID。

    Playwright 没有公开 API 暴露它，但 1.x 内部链是固定的：
        Playwright._impl_obj._connection._transport._proc.pid
    这是 node 驱动进程，chromium 是它的后代；杀掉它等于连根拔起整棵
    浏览器进程树。内部实现若哪天变了，getattr 链条返回 None，自动降级
    到「只靠 playwright.stop()」的旧行为，不会让主流程崩。
    """
    try:
        impl = getattr(playwright_obj, "_impl_obj", None)
        conn = getattr(impl, "_connection", None)
        transport = getattr(conn, "_transport", None)
        proc = getattr(transport, "_proc", None)
        pid = getattr(proc, "pid", None)
        return int(pid) if pid else None
    except Exception:  # noqa: BLE001 纯诊断用途，任何异常都当作取不到
        return None


def _process_alive(pid: int) -> bool:
    """PID 是否仍存活（含僵尸判定：僵尸不占资源，视作已死）。"""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
            # 第 3 个字段是进程状态；Z/X 表示已退出
            state = fh.read().split(") ", 1)[-1].split(" ", 1)[0]
        return state not in ("Z", "X", "x")
    except OSError:
        return True


def _kill_process_tree(root_pid: int) -> int:
    """杀掉 root_pid 及其所有后代（先子进程后父进程），返回实际发信号的进程数。

    chromium 是 driver(node) 的后代：driver → chrome-headless → zygote/gpu/...
    从叶到根 kill，避免父进程先死导致子进程变孤儿继续占内存。只针对明确
    由本沙箱启动、且已确认 PID 的进程，不按名字扫全系统，绝不误伤服务自身。
    """
    if root_pid <= 0 or not _process_alive(root_pid):
        return 0
    try:
        out = os.popen(f"ps -o pid= --ppid {root_pid} 2>/dev/null").read()
        children = [int(x) for x in out.split()]
    except Exception:  # noqa: BLE001
        children = []
    killed = 0
    for child in children:
        killed += _kill_process_tree(child)
    try:
        os.kill(root_pid, signal.SIGKILL)
        killed += 1
    except (ProcessLookupError, PermissionError):
        pass
    return killed


_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

_APK_LINK = re.compile(r"https?://[^\s\"'<>]+\.apk(?:\?[^\s\"'<>]*)?", re.IGNORECASE)
_INTERESTING_EXT = (".apk", ".ipa", ".exe", ".zip", ".rar", ".dmg")

# 「下载入口」路径特征：点进去才 302 到真实包，链接本身不以 .apk 结尾。
# 实测 26537.net 的按钮是 `/go/download1`、`/go/download2` 两条通道。
_DOWNLOAD_ENTRY = re.compile(
    r"/(?:go|dl|down|download|app|apk|az|anzhuo|android|xz|get)[/._-]?",
    re.IGNORECASE,
)


def _looks_like_download_entry(href: str) -> bool:
    """这条链接像不像「再跳一次才能拿到包」的入口。

    只认路径特征，不看扩展名——扩展名那一路由 _INTERESTING_EXT 负责。
    """
    if not href or not href.lower().startswith(("http://", "https://")):
        return False
    low = href.lower()
    if any(x in low for x in (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico")):
        return False
    if any(x in low for x in ("/login", "/about", "/privacy", "/terms", "/help", "/news")):
        return False
    try:
        from urllib.parse import urlsplit

        path = urlsplit(low).path or "/"
    except Exception:  # noqa: BLE001
        return False
    return bool(_DOWNLOAD_ENTRY.search(path)) and len(path) < 80


# 「继续往里走」的按钮文案。涉老诈骗的主按钮几乎不会跑出这几个词。
_CTA_WORDS = (
    "申报", "领取", "立即", "马上", "下一步", "申请", "查询", "认证",
    "激活", "核验", "验证", "进入", "开始", "确认", "去领取", "点此",
)
# 点了只会浪费预算、或者把我们导向投诉入口的文案。
_CTA_SKIP = (
    "投诉", "举报", "客服", "关闭", "返回", "登录", "注册", "首页",
    "隐私", "协议", "下载", "分享", "收藏", "关于",
)


def _follow_cta(page, obs: WebObservation, *, budget: float = 18.0) -> None:
    """点一下页面的主行动按钮，把真实落地页抓下来。

    为什么必须点：涉老诈骗的首页是一张「通告」，所有信息都在下一跳。
    实测 np4w53.cn 首页 HTML 里没有 <form>，提交地址
    `https://d7k2m.cn/submit.php` 只出现在 1.html 的 JS 里。不点这一下，
    「谁在收身份证和银行卡」这条证据链就断了——而它恰好是整个系统里
    唯一能锁定团伙（而不是某个域名）的东西。

    三种导航形态都要接住：
      - 整页跳转（location.href）
      - XHR 后跳转（POST api.php → redirectUrl → location.href）
      - 原地切 DOM（SPA 把表单 div 显示出来，URL 不变）

    硬预算 `budget`：整段最多花这么多秒。线下实测，不设预算时遇到过
    一个站把 Playwright 的 `page.content()` 卡住——default timeout 是
    首次取证的 45 秒，四次串起来 200 秒，整个取证队列停摆十几分钟。
    超预算就直接放弃第二跳，首页证据照样保留。
    """
    started = time.monotonic()

    def _left() -> float:
        return budget - (time.monotonic() - started)

    before = page.url
    picked = page.evaluate(
        """(cfg) => {
            const words = cfg.words;
            const skip = cfg.skip;
            const els = Array.from(document.querySelectorAll(
                'button, a[href], input[type=submit], [onclick]'
            ));
            for (const el of els) {
                const t = ((el.innerText || el.value || el.getAttribute('aria-label') || '') + '').trim();
                if (!t || t.length > 20) continue;
                if (skip.some(s => t.includes(s))) continue;
                if (!words.some(w => t.includes(w))) continue;
                const r = el.getBoundingClientRect();
                if (r.width < 20 || r.height < 10) continue;   // 隐藏诱饵不点
                if (el.disabled) continue;
                el.setAttribute('data-ss-cta', '1');
                return t;
            }
            return '';
        }""",
        {"words": list(_CTA_WORDS), "skip": list(_CTA_SKIP)},
    )
    if not picked:
        return

    try:
        page.locator('[data-ss-cta="1"]').first.click(timeout=5000, no_wait_after=True)
    except Exception as exc:  # noqa: BLE001 点击失败就当没有第二跳
        log.debug("CTA 点击失败（%s）：%s", picked, exc)
        return

    # 等跳转：URL 变化优先，其次等 DOM 出现输入框（SPA 原地切换）
    deadline = time.monotonic() + max(3.0, min(9.0, _left()))
    moved = False
    inputs = 0
    while time.monotonic() < deadline:
        page.wait_for_timeout(350)
        if page.url != before:
            moved = True
            break
        try:
            inputs = page.evaluate(
                "() => document.querySelectorAll('input:not([type=hidden]),textarea,select').length"
            )
        except Exception:  # noqa: BLE001
            inputs = 0
        if inputs:
            break
    # 新页可能还在渲染，再给一点时间把表单/脚本都灌进来
    try:
        page.wait_for_load_state("domcontentloaded", timeout=4000)
    except Exception:  # noqa: BLE001
        pass
    page.wait_for_timeout(700)

    if _left() < 3:
        log.debug("第二跳预算用尽（%.1fs），放弃抓取", budget)
        return
    # 把页面默认超时压到剩余预算，避免 content()/inner_text() 各等 45 秒
    try:
        page.set_default_timeout(int(max(2.0, _left())) * 1000)
    except Exception:  # noqa: BLE001
        pass
    try:
        html = page.content()
        text = page.inner_text("body")[:8000]
        title = page.title() or ""
        inputs = page.evaluate(
            "() => document.querySelectorAll('input:not([type=hidden]),textarea,select').length"
        )
    except Exception as exc:  # noqa: BLE001
        log.debug("第二跳抓取失败：%s", exc)
        return

    # 什么都没变、也没有输入框：这一跳白点了，不留记录
    if not moved and not inputs:
        return

    obs.second_hop = {
        "url": page.url,
        "from": before,
        "button": picked,
        "title": title[:200],
        "html": html[:180_000],
        "text": text,
        "navigated": moved,
        "inputs": inputs,
    }
    # 第二跳里也可能有安装包链接，补进候选
    for link in set(_APK_LINK.findall(html or "")):
        if link not in obs.apk_links:
            obs.apk_links.append(link)
    obs.apk_links = obs.apk_links[:20]


def _shrink_image(data: bytes, *, max_height: int = 4000, max_bytes: int = 1_000_000) -> bytes:
    """把全页截图裁到可接受的高度与体积。失败时原样返回，不能让截图问题拖垮取证。"""
    try:
        from io import BytesIO

        from PIL import Image

        im = Image.open(BytesIO(data))
        if im.height > max_height:
            im = im.crop((0, 0, im.width, max_height))
        if im.mode not in ("RGB", "L"):
            im = im.convert("RGB")
        for quality in (68, 55, 42):
            buf = BytesIO()
            im.save(buf, format="JPEG", quality=quality, optimize=True)
            out = buf.getvalue()
            if len(out) <= max_bytes:
                return out
        return out
    except Exception:  # noqa: BLE001
        return data


def _is_private_host(host: str) -> bool:
    if not host:
        return True
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False          # 解析不了就交给浏览器去失败，不算内网
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if any(ip in net for net in _PRIVATE_NETS):
            return True
    return False


@dataclass
class WebObservation:
    url: str
    final_url: str = ""
    status: int = 0
    title: str = ""
    text: str = ""
    # 原始快照：HTML 原文与首屏截图。它们是「当时页面长什么样」的唯一凭据，
    # 页面明天改版就再也拿不回来了，必须原样固化。
    html: str = ""
    screenshot: bytes = b""
    # 全页截图：首屏只能看到「活动已结束」之类的幌子，整页才露馅
    screenshot_full: bytes = b""
    html_len: int = 0
    tls: dict[str, Any] = field(default_factory=dict)
    redirects: list[dict[str, Any]] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    downloads: list[str] = field(default_factory=list)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    apk_links: list[str] = field(default_factory=list)
    # 下载入口：不是 .apk 结尾，需要再跟一次 302 才知道是不是包
    download_entries: list[str] = field(default_factory=list)
    # 第二跳：点「立即申报」之后到达的真实页面。
    #
    # 涉老诈骗的首页永远是诱饵（"2026 年度补贴已到账，点击申报"），真正收
    # 身份证和银行卡的是下一跳。实测 np4w53 首页 HTML 里连 <form> 都没有，
    # 提交地址 https://d7k2m.cn/submit.php 只写在 1.html 的 JS 里——
    # 不点这一下，整条「谁在收数据」的证据链就是断的。
    second_hop: dict[str, Any] = field(default_factory=dict)
    blocked: list[str] = field(default_factory=list)
    error: str = ""
    elapsed: float = 0.0
    engine: str = "playwright"
    honeypot: dict[str, Any] = field(default_factory=dict)
    egress: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "title": self.title[:200],
            "text": self.text[:20000],
            "html_len": self.html_len,
            "screenshot_bytes": len(self.screenshot),
            "screenshot_full_bytes": len(self.screenshot_full),
            "tls": self.tls,
            "redirects": self.redirects[:30],
            "requests": self.requests[:200],
            "forms": self.forms[:20],
            "downloads": self.downloads[:20],
            "apk_links": self.apk_links[:20],
            "download_entries": self.download_entries[:10],
            "second_hop": {
                k: (v[:12000] if isinstance(v, str) else v)
                for k, v in (self.second_hop or {}).items()
            },
            "blocked": self.blocked[:40],
            "cookies": self.cookies[:30],
            "error": self.error,
            "elapsed": round(self.elapsed, 2),
            "engine": self.engine,
            "honeypot": self.honeypot,
            "egress": self.egress,
        }


class WebSandbox:
    """Playwright 驱动的单例。浏览器进程复用，context 每次新建。

    复用到什么程度是个取舍：每次新建浏览器要 2～4 秒，500 个目标就白烧半小时；
    但一直不换，Chromium 的堆会随着每次页面导航慢慢涨——不崩，只是把 2G 的机器
    越挤越紧，最后取证开始超时、失败率上升，看起来像「跑着跑着就不动了」。
    所以按次数与时长双阈值定期回收：到点关掉，下一次 observe 再冷启动。
    """

    # 每 N 次取证回收一次浏览器进程。
    # 从 300 收紧到 60：Chromium 的堆会随每次导航缓慢增长，300 次才回收
    # 意味着一个浏览器进程能涨到几百 MB，在 ≤2G 的机器上足以把可用内存
    # 吃到见底、触发 swap 颠簸。60 次回收一次，单次堆增长有限，代价只是
    # 每 60 次多一次 2~4 秒冷启动——用小代价换内存稳定，很划算。
    RECYCLE_EVERY_RUNS = 60
    # 或者每 N 小时回收一次（取二者先到者）。6h→2h，进一步压缩堆增长窗口。
    RECYCLE_EVERY_SECONDS = 2 * 3600

    def __init__(self) -> None:
        self._playwright = None
        self._browser = None
        self._lock = threading.Lock()
        self.available = False
        self.last_error = ""
        self.stats = {"runs": 0, "ok": 0, "blocked_private": 0, "errors": 0, "recycles": 0}
        self._launched_at = 0.0
        self._runs_at_launch = 0
        self._owner_thread: int | None = None
        # driver(node) 进程 PID。跨线程 close() 时 Playwright 的 stop() 因
        # 线程绑定会失败被吞，driver 变孤儿；留着 PID 才能从 OS 层兜底强杀。
        self._driver_pid: int | None = None
        # 已启动过的全部 driver PID，供进程级收割做白名单（避免误杀活跃实例）。
        self._spawned_driver_pids: set[int] = set()
        # 孤儿收割节流：避免每次取证都 ps 全进程表。
        self._last_reap: float = 0.0
        self._last_zombie_scan: float = 0.0

    def _maybe_recycle(self) -> None:
        """到点就把浏览器换掉。只在单线程取证循环里调用，无并发风险。"""
        if self._browser is None:
            return
        aged = time.monotonic() - self._launched_at
        used = self.stats["runs"] - self._runs_at_launch
        if aged < self.RECYCLE_EVERY_SECONDS and used < self.RECYCLE_EVERY_RUNS:
            return
        log.info("浏览器已运行 %ds / %d 次，回收重建以释放内存", int(aged), used)
        self.close()
        self.stats["recycles"] += 1

    def _ensure_browser(self):
        ident = threading.get_ident()
        if self._browser is not None:
            if getattr(self, "_owner_thread", None) in (None, ident):
                return self._browser
            # 句柄属于上一个线程。取证超时后 `_reset_capture_pool` 会换新线程，
            # 但旧线程可能还活着、还攥着浏览器——Playwright 的同步对象与线程
            # 绑定，新线程一碰就是 `Cannot switch to a different thread`，
            # 而且每次都会失败、永远不会自愈。线上表现就是「跑一阵之后一条
            # 也取不到，重启才好」。这里直接丢弃旧句柄，在当前线程重建。
            log.warning("浏览器句柄属于已废弃的取证线程，丢弃并重建")
            self.close()
            self.stats["recycles"] = self.stats.get("recycles", 0) + 1
        with self._lock:
            if self._browser is not None and getattr(self, "_owner_thread", None) == ident:
                return self._browser
            try:
                # playwright 是可选依赖（sandbox extra）。没装时 import 就会抛
                # ModuleNotFoundError，必须进下面的 except 统一包装成可判别的
                # 错误文本——否则它绕过包装直接冒泡，取证端无法区分「没装包」
                # （重启无用，需长冷却）和「进程毒化」（重启可自愈）两种故障。
                from playwright.sync_api import sync_playwright

                self._playwright = sync_playwright().start()
                self._browser = self._playwright.chromium.launch(
                    headless=True,
                    args=[
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                        "--disable-background-networking",
                        "--disable-features=NetworkPrediction,Translate",
                        # WebRTC 是浏览器最容易漏内网/真实出口的地方：强制只走代理 UDP
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                        # 去掉 navigator.webdriver 这个最廉价的机器人标记
                        "--disable-blink-features=AutomationControlled",
                    ],
                )
            except Exception as exc:  # noqa: BLE001
                # 启动失败必须把现场擦干净：sync_playwright().start() 会在当前线程
                # 留下一个仍在跑的 event loop，如果不清掉，下一次 start() 会直接报
                # 「Sync API inside the asyncio loop」，然后永久卡死在这个线程上。
                # 线上就踩过：浏览器装在 root 的 ~/.cache，服务却以 silver 身份跑，
                # launch 失败 → 线程被毒化 → 之后每次取证都报这句看不懂的话。
                #
                # v1.16.21：原实现只置 self._playwright=None，没调 stop()——每轮
                # launch 失败泄漏 1 组 driver fd（pipe+2/socket+2/eventpoll+1，
                # 实测 +5fd/轮，gc 救不回）。fd 逼近 1024 后 launch 更容易失败，
                # 失败又泄漏更多，形成死亡螺旋，最终 Too many open files →
                # 连续3次浏览器不可用 → os._exit(3) → 网站周期性打不开。
                # 必须在置空前当场 stop()：同线程、同锁内调用才安全。
                stale = getattr(self, "_playwright", None)
                if stale is not None:
                    try:
                        stale.stop()
                    except Exception:  # noqa: BLE001 stop 自身失败也要继续清理
                        pass
                # OS 层兜底：stop() 也可能因线程绑定失败，driver 变孤儿，按 PID 强杀。
                stale_pid = getattr(self, "_driver_pid", None)
                if stale_pid and _process_alive(stale_pid):
                    try:
                        _kill_process_tree(stale_pid)
                    except Exception:  # noqa: BLE001
                        pass
                self.last_error = (
                    f"{type(exc).__name__}: {exc}"
                    "（检查 PLAYWRIGHT_BROWSERS_PATH 与 `playwright install chromium`）"
                )[:500]
                self._playwright = None
                self._browser = None
                self._driver_pid = None
                self._owner_thread = None
                self.available = False
                raise RuntimeError(self.last_error) from exc

            self.available = True
            self.last_error = ""
            self._launched_at = time.monotonic()
            self._runs_at_launch = self.stats["runs"]
            self._owner_thread = ident
            # 记录 driver PID，供跨线程 close() 从 OS 层兜底清理。
            self._driver_pid = _playwright_driver_pid(self._playwright)
            if self._driver_pid:
                self._spawned_driver_pids.add(self._driver_pid)
            return self._browser

    def observe(
        self, url: str, *, timeout: float | None = None, follow_cta: bool = True
    ) -> WebObservation:
        timeout = timeout or settings.sandbox_timeout
        started = time.monotonic()
        obs = WebObservation(url=url)

        self._maybe_recycle()
        # 每次取证前节流收割一次孤儿 driver（30s 间隔）：即便 close() 的
        # PID 兜底失效，也能在下一轮把泄漏的浏览器连根拔掉，不让它累积。
        now = time.monotonic()
        if now - self._last_reap >= 30:
            self._last_reap = now
            try:
                self.reap_orphan_drivers()
            except Exception:  # noqa: BLE001 收割失败不该阻断取证
                log.exception("收割孤儿 Playwright driver 失败")

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            obs.error = f"不支持的协议：{parsed.scheme}"
            return obs
        if not settings.sandbox_allow_private_ip and _is_private_host(parsed.hostname or ""):
            obs.error = "目标解析到内网地址，已阻断"
            self.stats["blocked_private"] += 1
            return obs

        guard = get_guard()
        try:
            kind = guard.preflight(url)
        except EgressBlocked as exc:
            obs.error = f"出站被拒：{exc.reason}"
            self.stats["blocked_egress"] = self.stats.get("blocked_egress", 0) + 1
            return obs

        proxy_url = guard.proxy_for(url)
        # 出口模式以 Guard 为准：它已经吸收了界面配置与 fail-closed 策略，
        # 这里再读一次配置容易出现「门禁说能走、Guard 说不能」的分裂。
        egress_mode = guard.mode

        if egress_mode == "off":
            obs.error = "出口模式为「关闭」，已跳过本次页面执行"
            self.stats["blocked_egress"] = self.stats.get("blocked_egress", 0) + 1
            return obs
        # 只有在「要求代理」的模式下，缺代理才拒绝。
        # auto/direct 是明确允许直连的降级路径——否则线上没有代理就永远取不到证，
        # 界面会一直显示 0 条证据，等于功能没做。
        if settings.opsec_require_proxy_for_sandbox and egress_mode == "proxy" and not proxy_url:
            obs.error = "出口模式为「仅代理」但未配置代理，已拒绝运行"
            self.stats["blocked_egress"] = self.stats.get("blocked_egress", 0) + 1
            return obs
        obs.egress = "proxy" if proxy_url else "direct"

        # 一次性探针串：只用于识别「把我们请求原样回显」的反射型蜜罐
        canary = ""
        nav_url = url
        if settings.opsec_canary and kind == "suspect":
            canary = "ssv" + uuid.uuid4().hex[:12]
            parts = urlsplit(url)
            if not parts.query:
                nav_url = urlunsplit((parts.scheme, parts.netloc, parts.path, f"_={canary}", ""))

        try:
            browser = self._ensure_browser()
        except Exception as exc:  # noqa: BLE001
            obs.error = f"浏览器不可用：{type(exc).__name__}: {exc}"[:200]
            self.stats["errors"] += 1
            return obs

        context = None
        try:
            context_kwargs: dict[str, Any] = {
                "user_agent": guard.headers_for(url, mobile=True)["User-Agent"],
                "viewport": {"width": 414, "height": 896},
                "locale": "zh-CN",
                "timezone_id": "Asia/Shanghai",
                "ignore_https_errors": True,
                "java_script_enabled": True,
                "accept_downloads": False,
                "geolocation": None,
                "permissions": [],
            }
            if proxy_url:
                # Playwright 只认 socks5://，远端解析是 Chromium 的默认行为
                context_kwargs["proxy"] = {
                    "server": proxy_url.replace("socks5h://", "socks5://", 1)
                }
            context = browser.new_context(**context_kwargs)
            context.set_default_timeout(timeout * 1000)

            page = context.new_page()
            request_log: list[dict[str, Any]] = []
            blocked: list[str] = []

            def _guard(route, request):  # noqa: ANN001
                try:
                    target = urlparse(request.url)
                    if target.scheme in ("data", "blob", "about"):
                        route.continue_()
                        return
                    if not settings.sandbox_allow_private_ip and _is_private_host(target.hostname or ""):
                        blocked.append(request.url[:300])
                        route.abort("blockedbyclient")
                        return
                    # 只读：任何写方法都记录后丢弃，绝不真的提交
                    if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                        request_log.append(
                            {
                                "method": request.method,
                                "url": request.url[:400],
                                "post_len": len(request.post_data or ""),
                                "post_sample": (request.post_data or "")[:400],
                                "blocked": True,
                            }
                        )
                        route.abort("blockedbyclient")
                        return
                    route.continue_()
                except Exception:  # noqa: BLE001
                    try:
                        route.continue_()
                    except Exception:  # noqa: BLE001
                        pass

            context.route("**/*", _guard)

            page.on(
                "requestfinished",
                lambda req: request_log.append(
                    {
                        "method": req.method,
                        "url": req.url[:400],
                        "resource": req.resource_type,
                        "blocked": False,
                    }
                )
                if req.method in ("GET", "HEAD")
                else None,
            )

            response = page.goto(nav_url, wait_until="domcontentloaded", timeout=timeout * 1000)
            page.wait_for_timeout(2500)      # 给 JS 跳转留时间

            # 很多落地页首屏是个空壳，正文由接口拉回来再渲染。只等 2.5 秒会
            # 抓到几百字节的「加载中…」，评分自然上不去。这里按需再等一会：
            # 正文短才等网络空闲，正文够长就立刻走，不为少数站点拖慢整条队列。
            try:
                if len(page.inner_text("body") or "") < 200:
                    page.wait_for_load_state("networkidle", timeout=3000)
                    for _ in range(4):
                        if len(page.inner_text("body") or "") >= 200:
                            break
                        page.wait_for_timeout(400)
            except Exception:  # noqa: BLE001 长连接站点永远不 idle，不是错误
                pass

            obs.status = response.status if response else 0
            obs.final_url = page.url
            try:
                obs.title = page.title() or ""
            except Exception:  # noqa: BLE001
                obs.title = ""
            try:
                obs.text = page.inner_text("body")[:30000]
            except Exception:  # noqa: BLE001
                obs.text = ""
            try:
                html = page.content()
                obs.html = html
                obs.html_len = len(html)
            except Exception:  # noqa: BLE001
                html = ""
            # 截图放在最后：等 JS 渲染与跳转都结束，截到的才是受害者看到的那一屏。
            # 显式 timeout：page.screenshot 是少数不受 set_default_timeout 约束、
            # 能把取证线程钉死的操作之一（超长/动画页面渲染尤其明显）。用剩余
            # 预算给一道硬闸，卡住就放弃截图而不是拖垮整个浏览器和取证队列。
            shot_timeout = max(3000, int(min(timeout, 12.0) * 1000))
            try:
                obs.screenshot = page.screenshot(
                    full_page=False, type="png", animations="disabled", timeout=shot_timeout
                )
            except Exception as exc:  # noqa: BLE001
                log.debug("截图失败：%s", exc)
            # 全页截图：首屏常被伪装成「活动已结束」，整页才看得到表单和二维码。
            # 限高 + JPEG，避免超长落地页把 2G 内存打满。同样加显式超时。
            try:
                raw = page.screenshot(
                    full_page=True, type="jpeg", quality=68,
                    animations="disabled", timeout=shot_timeout
                )
                # 不覆盖 max_height/max_bytes 默认值：默认 4000px / 1MB 是
                # v1.16.17 为低性能机器定的上限。此前这里硬传 6000，把
                # 函数默认值的收紧整个绕开——一张超长落地页解码后仍可能
                # 占几十 MB，正是 swap 颠簸的触发源。统一走默认上限。
                obs.screenshot_full = _shrink_image(raw)
            except Exception as exc:  # noqa: BLE001
                log.debug("全页截图失败：%s", exc)

            # TLS 证书：签发者与有效期是「同一团伙批量签发」的重要关联依据
            try:
                details = response.security_details() if response else None
                if details:
                    obs.tls = {
                        "subject": details.get("subjectName", ""),
                        "issuer": details.get("issuer", ""),
                        "valid_from": details.get("validFrom", ""),
                        "valid_to": details.get("validTo", ""),
                        "protocol": details.get("protocol", ""),
                    }
            except Exception:  # noqa: BLE001
                obs.tls = {}
            # 表单：只看 action 与字段名，不看用户填什么（也没有用户）
            try:
                obs.forms = page.evaluate(
                    """() => Array.from(document.forms).slice(0,10).map(f => ({
                        action: f.action || '',
                        method: (f.method || 'get').toUpperCase(),
                        inputs: Array.from(f.elements).slice(0,20)
                            .map(e => e.name || e.id || e.type).filter(Boolean)
                    }))"""
                )
            except Exception:  # noqa: BLE001
                obs.forms = []

            # 跳转链
            try:
                nav = page.evaluate("() => performance.getEntriesByType('navigation')")
                if nav:
                    obs.redirects = [{"url": n.get("name", ""), "type": "navigation"} for n in nav][:10]
            except Exception:  # noqa: BLE001
                pass
            if obs.final_url and obs.final_url != url:
                obs.redirects.insert(0, {"from": url, "to": obs.final_url, "type": "redirect"})

            obs.requests = request_log
            obs.blocked = blocked

            # 从 HTML 与运行时 DOM 里找安装包链接
            apk_candidates = set(_APK_LINK.findall(html or ""))
            # 「下载入口」：不是 .apk 结尾，点进去才 302 到真实包。
            # 实测 26537.net（暖邻）的下载按钮就是 <a href="/go/download1">，
            # 直接指向 https://xxx.zrudqa.cn/pqkfeoc.apk。只认 .apk 的规则
            # 在这里必然打空——线上「一个 APK 也没有」有一半是这么来的。
            entries: list[str] = []
            try:
                hrefs = page.evaluate(
                    "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0,400)"
                )
                for href in hrefs or []:
                    if any(ext in href.lower() for ext in _INTERESTING_EXT):
                        apk_candidates.add(href)
                    elif _looks_like_download_entry(href):
                        entries.append(href)
            except Exception:  # noqa: BLE001
                pass
            obs.apk_links = sorted(apk_candidates)[:20]
            obs.download_entries = list(dict.fromkeys(entries))[:10]

            if follow_cta:
                try:
                    # 首屏已经吃掉的时间要从总预算里扣。剩不到 14 秒就别冒险——
                    # 一次卡死会让整条取证队列停摆，比少一次第二跳严重得多。
                    left = timeout - (time.monotonic() - started)
                    if left >= 14:
                        _follow_cta(page, obs, budget=min(20.0, left - 4))
                    else:
                        log.debug("首屏耗时 %.1fs，跳过第二跳", time.monotonic() - started)
                except Exception as exc:  # noqa: BLE001 点不动不是取证失败
                    log.debug("第二跳失败：%s", exc)

            try:
                obs.cookies = [
                    {"name": c.get("name"), "domain": c.get("domain")} for c in context.cookies()
                ][:30]
            except Exception:  # noqa: BLE001
                pass

            # 蜜罐识别：页面回显了采集端 IP / 本次探针串 / 云元数据地址
            obs.honeypot = guard.honeypot_check(
                (obs.text or "") + "\n" + (html or ""), canary=canary, request_url=url
            )
            if obs.honeypot.get("suspected"):
                self.stats["honeypot"] = self.stats.get("honeypot", 0) + 1

            self.stats["ok"] += 1
        except Exception as exc:  # noqa: BLE001
            text = f"{type(exc).__name__}: {exc}"
            # 跨线程使用 Playwright 的报错必须当成「浏览器句柄失效」处理，
            # 否则会一直复用到天荒地老：每条都失败、每条都留下同一句报错。
            if "different thread" in text or "Event loop is closed" in text:
                self.close()
                self.stats["recycles"] += 1
                text += "（旧线程的浏览器句柄已丢弃，下次重建）"
            obs.error = text[:300]
            self.stats["errors"] += 1
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:  # noqa: BLE001
                    pass
            obs.elapsed = time.monotonic() - started
            self.stats["runs"] += 1

        return obs

    def reap_zombie_children(self) -> int:
        """回收本服务的僵尸子进程（defunct），返回回收数量。

        2026-12-03 生产事故根因：Playwright driver(node) 退出后变成僵尸，
        父进程没 wait()，1.7 小时累积 128 个。僵尸的 cmdline 是空的
        （`[node-MainThread] <defunct>`），下面按 cmdline 匹配活 driver 的
        逻辑一个都清不掉；内核为它们保留 pidfd/进程表项，最终 fd 撞到
        1024 上限 → `Too many open files` → 浏览器起不来 → 连续失败 exit(3)
        → systemd 重启。重启只是把僵尸交给 init 收割，症状掩盖了根因。

        waitpid(WNOHANG) 只回收已经退出的直接子进程，不阻塞、不误伤活进程。
        """
        reaped = 0
        # 只回收本实例亲自记录过的 driver pid，绝不 wait 别的模块的子进程
        # （APK 分析、bulk 下载等有自己的 wait 逻辑，抢先 wait 会让它们报错）。
        for pid in list(self._spawned_driver_pids):
            if pid == self._driver_pid:
                continue  # 当前活跃 driver，别动
            try:
                got, _status = os.waitpid(pid, os.WNOHANG)
            except (ChildProcessError, OSError):
                got = 0
            if got > 0:
                reaped += 1
                self._spawned_driver_pids.discard(pid)
            elif not _process_alive(pid):
                # 进程已死但 wait 失败（已被别的路径回收），也从集合移除，
                # 免得这个只增不减的 set 本身变成另一处泄漏
                self._spawned_driver_pids.discard(pid)
        # 兜底：集合里可能残留本进程早期版本启动、没有记录的 driver pid。
        # 通过 /proc 找出「父=本服务、comm 是 defunct 的 node」再精确 wait。
        # 全 /proc 扫描偏重，60s 节流一次；集合回收每次都做（很轻）。
        now = time.monotonic()
        if now - self._last_zombie_scan < 60:
            if reaped:
                self.stats["zombies_reaped"] = self.stats.get("zombies_reaped", 0) + reaped
            return reaped
        self._last_zombie_scan = now
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid == self._driver_pid or pid in self._spawned_driver_pids:
                    continue
                try:
                    stat = open(f"/proc/{pid}/stat", encoding="utf-8").read()
                    fields = stat.rsplit(")", 1)[1].split()
                    state, ppid = fields[0], int(fields[1])
                except (OSError, IndexError, ValueError):
                    continue
                if state != "Z" or ppid != os.getpid():
                    continue
                try:
                    comm = open(f"/proc/{pid}/comm", encoding="utf-8").read().strip()
                except OSError:
                    continue
                if comm.startswith("node"):
                    try:
                        got, _ = os.waitpid(pid, os.WNOHANG)
                        if got > 0:
                            reaped += 1
                    except (ChildProcessError, OSError):
                        pass
        except OSError:
            pass
        if reaped:
            self.stats["zombies_reaped"] = self.stats.get("zombies_reaped", 0) + reaped
        return reaped

    def reap_orphan_drivers(self) -> int:
        """收割本服务遗留的孤儿 Playwright driver，返回清理组数。

        兜底防线：即便 close() 的 PID 兜底因某些异常没生效，或进程在旧版本
        下已经泄漏了一批 driver，这里在每次取证前按「父进程=本服务、cmdline
        含 playwright/driver/node、且不是当前活跃 driver」扫描清除。

        只认本服务的直接子进程，按 PID 精确清理，不按名字扫全系统，绝不
        误伤服务自身或其它项目。频率低（每次取证一次，ps 开销可忽略）。
        """
        # 先回收僵尸：它们的 cmdline 为空，下面的字符串匹配清不掉，
        # 但正是它们占着 pidfd 把 fd 耗尽。必须在扫活孤儿之前处理。
        self.reap_zombie_children()
        keep = self._driver_pid or 0
        try:
            out = os.popen("ps -eo pid=,ppid=,args= 2>/dev/null").read()
        except Exception:  # noqa: BLE001
            return 0
        me = os.getpid()
        orphans: list[int] = []
        for line in out.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            try:
                pid, ppid = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            cmd = parts[2]
            if (
                ppid == me
                and pid != keep
                and "playwright" in cmd
                and "driver" in cmd
                and "node" in cmd
            ):
                orphans.append(pid)
        reaped = 0
        for pid in orphans:
            if _process_alive(pid):
                n = _kill_process_tree(pid)
                if n:
                    reaped += 1
                    log.warning("已收割孤儿 Playwright driver pid=%s（%d 进程）", pid, n)
        if reaped:
            self.stats["orphans_reaped"] = self.stats.get("orphans_reaped", 0) + reaped
        return reaped

    def status(self) -> dict[str, Any]:
        return {
            "enabled": settings.sandbox_enabled and settings.sandbox_browser_enabled,
            "available": self.available,
            "last_error": self.last_error,
            "stats": self.stats,
            "allow_private_ip": settings.sandbox_allow_private_ip,
            "timeout": settings.sandbox_timeout,
            "egress": "proxy" if get_guard().proxies else "direct",
            "require_proxy": settings.opsec_require_proxy_for_sandbox,
        }

    def close(self) -> None:
        # 先留住 PID：下面两个 close/stop 在「跨线程」或「event loop 已毒化」
        # 时会抛异常被吞，driver(node) 就变成没人管的孤儿，chromium 子进程
        # 跟着一起留在内存里。取证超时换线程 → 这里 stop 失败 → 每次泄漏一组，
        # 堆积几十个浏览器把 2G 机器换页风暴打死。留着 PID 才能兜底强杀。
        stale_pid = self._driver_pid
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._playwright is not None:
                self._playwright.stop()
        except Exception:  # noqa: BLE001
            pass
        # OS 层兜底：stop() 若因线程绑定失败，driver 仍活着，从进程树连根清除。
        # 只处理本实例亲自启动并记录过 PID 的进程，绝不误伤服务或其它实例。
        if stale_pid and _process_alive(stale_pid):
            n = _kill_process_tree(stale_pid)
            if n:
                log.warning("已强制清理残留的 Playwright 进程树 driver_pid=%s 进程数=%d", stale_pid, n)
        self._driver_pid = None
        self._browser = None
        self._playwright = None
        self._owner_thread = None
        self.available = False


_web: WebSandbox | None = None
_lock = threading.Lock()


def get_web_sandbox() -> WebSandbox:
    global _web
    if _web is None:
        with _lock:
            if _web is None:
                _web = WebSandbox()
    return _web
