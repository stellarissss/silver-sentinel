/* 人工审查工作台。
 *
 * 把「机器发现的候选」变成「人确认可举报」：待审列表 → 看证据 → 归类判定 → 生成材料。
 * 依赖 app.js 的全局工具：api / escapeHtml / badge / scoreColor / fmtTime / toast / openAsset。
 * 快捷键：J/K 上下切换，1 通过、2 排除、0 退回待审、B 生成举报材料、? 看帮助。
 */

const REVIEW = {
  state: "pending",     // 当前状态筛选
  items: [],
  total: 0,
  offset: 0,
  limit: 40,
  activeId: null,       // 当前展开审查的工单
  stats: {},
  harms: [],            // 归类选项
  loading: false,
};

const STATE_LABEL = {
  pending: "待审", reviewing: "审查中", approved: "已通过·待举报",
  rejected: "已排除", reported: "已举报",
};

function reviewUrl(path) {
  return path;
}

async function loadReview() {
  await Promise.all([loadReviewStats(), loadReviewHarms()]);
  await loadReviewItems();
}

async function loadReviewStats() {
  try {
    REVIEW.stats = await api("/api/review/stats");
    renderReviewStats();
  } catch (e) { /* 统计失败不影响主列表 */ }
}

async function loadReviewHarms() {
  try {
    const d = await api("/api/review/harm-types");
    REVIEW.harms = d.items || [];
  } catch (e) { REVIEW.harms = []; }
}

function renderReviewStats() {
  const box = document.querySelector("#review-stats");
  if (!box) return;
  const s = REVIEW.stats;
  const cards = [
    { lab: "待审查", num: s.pending || 0, cls: "warn", filter: "pending" },
    { lab: "已通过·待举报", num: s.approved || 0, cls: "ok", filter: "approved" },
    { lab: "已举报", num: s.reported || 0, cls: "", filter: "reported" },
    { lab: "已排除", num: s.rejected || 0, cls: "dim", filter: "rejected" },
  ];
  box.innerHTML = cards.map(c => `
    <button class="review-stat ${c.cls}${REVIEW.state === c.filter ? " active" : ""}" data-state="${c.filter}">
      <div class="rs-num">${c.num}</div><div class="rs-lab">${c.lab}</div>
    </button>`).join("");
  box.querySelectorAll("[data-state]").forEach(b => {
    b.addEventListener("click", () => {
      REVIEW.state = b.dataset.state;
      REVIEW.offset = 0;
      REVIEW.activeId = null;
      loadReviewItems();
      renderReviewStats();
    });
  });
}

async function loadReviewItems() {
  const box = document.querySelector("#review-list");
  if (!box) return;
  REVIEW.loading = true;
  const params = new URLSearchParams({ limit: String(REVIEW.limit), offset: String(REVIEW.offset) });
  if (REVIEW.state) params.set("state", REVIEW.state);
  try {
    const d = await api(`/api/review/items?${params.toString()}`);
    REVIEW.items = d.items || [];
    REVIEW.total = d.total || 0;
    renderReviewList();
    renderReviewPager();
    // 默认选中第一条，省一次点击
    if (REVIEW.items.length && !REVIEW.activeId) selectReview(REVIEW.items[0].id);
    else if (REVIEW.activeId && !REVIEW.items.some(i => i.id === REVIEW.activeId)) {
      REVIEW.activeId = null;
      renderReviewDetail();
    }
  } catch (e) {
    box.innerHTML = `<div class="empty">加载失败：${escapeHtml(e.message)}</div>`;
  } finally {
    REVIEW.loading = false;
  }
}

function renderReviewList() {
  const box = document.querySelector("#review-list");
  if (!box) return;
  if (!REVIEW.items.length) {
    box.innerHTML = `<div class="empty">这里还没有工单。<br>从线索库挑高危资产入队，或点上方“批量入队高危”。</div>`;
    return;
  }
  box.innerHTML = REVIEW.items.map(it => {
    const stale = it.stale ? `<span class="chip warn" title="入队后证据变了，请重新看一眼">证据已更新</span>` : "";
    const harm = it.harm_label ? `<span class="chip">${escapeHtml(it.harm_label)}</span>` : "";
    return `
      <div class="review-row${it.id === REVIEW.activeId ? " active" : ""}" data-review="${it.id}">
        <div class="rr-top">
          <span class="rr-score" style="color:${scoreColor(it.score)}">${it.score}</span>
          <span class="rr-value">${escapeHtml(it.value)}</span>
        </div>
        <div class="rr-meta">
          <span class="badge ${escapeHtml(it.verdict)}">${escapeHtml(it.verdict)}</span>
          <span class="dim">${escapeHtml(it.kind)}</span>
          ${harm}${stale}
        </div>
        ${it.page_title ? `<div class="rr-title">${escapeHtml(it.page_title)}</div>` : ""}
        ${it.note ? `<div class="rr-note">${escapeHtml(it.note.slice(0, 40))}</div>` : ""}
      </div>`;
  }).join("");
  box.querySelectorAll("[data-review]").forEach(el => {
    el.addEventListener("click", () => selectReview(Number(el.dataset.review)));
  });
}

function renderReviewPager() {
  const box = document.querySelector("#review-pager");
  if (!box) return;
  const from = REVIEW.total ? REVIEW.offset + 1 : 0;
  const to = Math.min(REVIEW.offset + REVIEW.limit, REVIEW.total);
  const canPrev = REVIEW.offset > 0;
  const canNext = REVIEW.offset + REVIEW.limit < REVIEW.total;
  box.innerHTML = `
    <span class="dim">${from}–${to} / ${REVIEW.total}</span>
    <button class="btn ghost sm" data-page="prev" ${canPrev ? "" : "disabled"}>上一页</button>
    <button class="btn ghost sm" data-page="next" ${canNext ? "" : "disabled"}>下一页</button>`;
  box.querySelector('[data-page="prev"]')?.addEventListener("click", () => {
    REVIEW.offset = Math.max(0, REVIEW.offset - REVIEW.limit); REVIEW.activeId = null; loadReviewItems();
  });
  box.querySelector('[data-page="next"]')?.addEventListener("click", () => {
    REVIEW.offset += REVIEW.limit; REVIEW.activeId = null; loadReviewItems();
  });
}

async function selectReview(id) {
  REVIEW.activeId = id;
  renderReviewList();
  await loadReviewDetail(id);
}

async function loadReviewDetail(id) {
  const box = document.querySelector("#review-detail");
  if (!box) return;
  box.innerHTML = `<div class="empty"><span class="spinner"></span>正在整理证据…</div>`;
  try {
    // 复用详情 API 的完整证据，避免重复造接口
    const item = REVIEW.items.find(i => i.id === id);
    if (!item) return;
    const a = await api(`/api/assets/${item.asset_id}`);
    state.currentAsset = a;
    const pageText = await fetchPageText(item.asset_id);
    const harmOptions = REVIEW.harms.map(h =>
      `<option value="${escapeHtml(h.key)}"${h.key === item.harm ? " selected" : ""}>${escapeHtml(h.label)}</option>`
    ).join("");
    const isFinal = item.state === "reported";

    box.innerHTML = `
      <div class="rd-head">
        <div>
          <div class="rd-title">${escapeHtml(a.value)}</div>
          <div class="rd-sub">${badge(a.verdict)} <span class="dim">风险 ${a.score}</span>
            <span class="badge ${item.state}">${STATE_LABEL[item.state] || item.state}</span></div>
        </div>
        <div class="rd-actions">
          <button class="btn ghost sm" data-rd="source">打开原页</button>
          <button class="btn ghost sm" data-rd="full">完整证据</button>
        </div>
      </div>

      ${item.stale ? `<div class="notice warn">这条资产在入队后有新证据/评分变化，下面的“当前”与入队时不一致，请重新研判。</div>` : ""}

      <div class="rd-facts">
        <div class="meta-grid">
          <div class="meta-cell"><div class="k">机器判定</div><div class="v">${escapeHtml(a.verdict)}</div></div>
          <div class="meta-cell"><div class="k">风险分</div><div class="v" style="color:${scoreColor(a.score)}">${a.score}</div></div>
          <div class="meta-cell"><div class="k">置信度</div><div class="v">${a.confidence}</div></div>
          <div class="meta-cell"><div class="k">ICP 备案</div><div class="v">${escapeHtml(a.icp_status || "unknown")}</div></div>
          <div class="meta-cell"><div class="k">证据数</div><div class="v">${(a.evidence || []).length}</div></div>
          <div class="meta-cell"><div class="k">首次发现</div><div class="v">${fmtTime(a.first_seen)}</div></div>
        </div>
      </div>

      ${pageText ? `
        <div class="section-title">页面原文摘录 <span class="hint">举报材料会引用这些原话</span></div>
        <blockquote class="rd-quote">${escapeHtml(pageText.slice(0, 600))}${pageText.length > 600 ? "…" : ""}</blockquote>
      ` : `<div class="notice">没有页面正文证据。判定前建议先“立即取证”。</div>`}

      <div class="section-title">命中信号（${(a.signals || []).length}）</div>
      <div class="rd-signals">
        ${(a.signals || []).slice(0, 8).map(s => `
          <div class="rd-signal">
            <b>${escapeHtml(s.title)}</b>
            <span class="dim">${escapeHtml(s.detail || "")}</span>
            <span class="w">${s.weight} · ${s.confidence}</span>
          </div>`).join("") || `<div class="dim">无信号</div>`}
      </div>

      <div class="rd-decide">
        <div class="section-title">人工判定 <span class="hint">你的结论会覆盖机器判定</span></div>
        <label class="rd-field">
          <span>归类（用于生成对应举报材料）</span>
          <select id="review-harm" ${isFinal ? "disabled" : ""}>
            <option value="">沿用机器自动分类</option>
            ${harmOptions}
          </select>
        </label>
        <label class="rd-field">
          <span>判定说明（必填：为什么真 / 为什么排除）</span>
          <textarea id="review-note" rows="3" placeholder="例：页面仿冒“国家惠民养老补贴”，索取银行卡与短信验证码，确认为涉老诈骗" ${isFinal ? "disabled" : ""}>${escapeHtml(item.note || "")}</textarea>
        </label>
        <div class="rd-btns">
          <button class="btn primary" data-rd="approve" ${isFinal ? "disabled" : ""}>✓ 确认恶意 · 投入举报池 <kbd>1</kbd></button>
          <button class="btn danger" data-rd="reject" ${isFinal ? "disabled" : ""}>✗ 排除（误报） <kbd>2</kbd></button>
          <button class="btn ghost" data-rd="reset" ${isFinal ? "disabled" : ""}>↺ 退回待审 <kbd>0</kbd></button>
        </div>
        ${(item.state === "approved" || item.state === "reported") ? `
          <div class="rd-btns">
            <button class="btn primary" data-rd="bundle">${item.bundle_code ? "重新生成举报材料" : "生成举报材料"} <kbd>B</kbd></button>
          </div>
        ` : ""}
        ${item.bundle_code ? `
          <div class="notice ok">举报材料已生成：<code>${escapeHtml(item.bundle_code)}</code>
            <button class="btn ghost sm" data-rd="openbundle">查看/下载</button></div>
        ` : ""}
        ${(item.state === "approved" || item.state === "reported") ? `
          <div class="section-title">自动分发 <span class="hint">approved 后自动投递到情报渠道</span></div>
          <div id="review-disclose" class="disclose-box"><span class="dim">正在读取分发状态…</span></div>
        ` : ""}
        <div id="review-msg"></div>
      </div>`;

    bindReviewDetail(a, item);
    if (item.state === "approved" || item.state === "reported") loadDisclose(item.id);
    box.scrollTop = 0;
  } catch (e) {
    box.innerHTML = `<div class="empty">加载证据失败：${escapeHtml(e.message)}</div>`;
  }
}

async function fetchPageText(assetId) {
  try {
    const d = await api(`/api/assets/${assetId}/page-text`);
    return d.text || "";
  } catch (e) { return ""; }
}

const DISCLOSE_LABEL = {
  threatfox: "ThreatFox",
  malwarebazaar: "MalwareBazaar",
  spamhaus: "Spamhaus TIC",
};
const DISCLOSE_STATE_LABEL = {
  pending: "待提交", sent: "已提交", failed: "失败待重试", skipped: "已跳过",
};

async function loadDisclose(itemId) {
  const box = document.querySelector("#review-disclose");
  if (!box) return;
  try {
    const d = await api(`/api/review/${itemId}/disclose`);
    const recs = d.records || [];
    if (!recs.length) {
      box.innerHTML = `<div class="notice">分发记录将在下一轮自动建立（约 5 分钟内）。</div>`;
      return;
    }
    box.innerHTML = `<div class="disclose-grid">${recs.map(r => {
      const stateCls = r.state === "sent" ? "ok" : (r.state === "failed" ? "bad" : "");
      const detail = r.dry_run ? "dry-run（载荷已生成，未真正发出）"
        : (r.error ? escapeHtml(r.error) : (r.response ? escapeHtml(r.response.slice(0, 80)) : ""));
      return `<div class="disclose-row">
        <div class="dc-head"><b>${DISCLOSE_LABEL[r.channel] || escapeHtml(r.channel)}</b>
          <span class="badge ${stateCls}">${DISCLOSE_STATE_LABEL[r.state] || escapeHtml(r.state)}</span>
          ${r.dry_run ? `<span class="badge">预览</span>` : ""}</div>
        ${detail ? `<div class="dc-detail dim">${detail}</div>` : ""}
        ${r.attempts ? `<div class="dc-attempts dim">尝试 ${r.attempts} 次${r.sent_at ? " · " + fmtTime(r.sent_at) : ""}</div>` : ""}
      </div>`;
    }).join("")}</div>`;
  } catch (e) {
    box.innerHTML = `<div class="notice warn">分发状态读取失败：${escapeHtml(e.message)}</div>`;
  }
}

function bindReviewDetail(asset, item) {
  const box = document.querySelector("#review-detail");
  const msg = html => { const el = document.querySelector("#review-msg"); if (el) el.innerHTML = html; };
  const harm = () => (document.querySelector("#review-harm") || {}).value || "";
  const note = () => (document.querySelector("#review-note") || {}).value || "";

  box.querySelector('[data-rd="source"]')?.addEventListener("click", () => {
    const href = asset.value.startsWith("http") ? asset.value : `http://${asset.value}`;
    window.open(href, "_blank", "noopener,noreferrer,nofollow");
  });
  box.querySelector('[data-rd="full"]')?.addEventListener("click", () => openAsset(asset.id));
  box.querySelector('[data-rd="openbundle"]')?.addEventListener("click", () => openAsset(asset.id));

  const act = async (kind, needsNote) => {
    const n = note().trim();
    if (needsNote && !n) { msg(`<div class="notice warn">请先填判定说明，方便日后复核。</div>`); return; }
    try {
      if (kind === "approve" || kind === "reject") {
        await api(`/api/review/${item.id}/decide`, {
          method: "POST",
          body: JSON.stringify({ approve: kind === "approve", harm: harm(), note: n, reviewer: "审查员" }),
        });
        toast(kind === "approve" ? "已确认恶意，投入举报池" : "已排除");
      } else if (kind === "reset") {
        await api(`/api/review/${item.id}/reset`, { method: "POST" });
        toast("已退回待审");
      }
      await Promise.all([loadReviewStats(), loadReviewItems()]);
      await loadReviewDetail(item.id);
    } catch (e) { msg(`<div class="notice warn">${escapeHtml(e.message)}</div>`); }
  };

  box.querySelector('[data-rd="approve"]')?.addEventListener("click", () => act("approve", true));
  box.querySelector('[data-rd="reject"]')?.addEventListener("click", () => act("reject", true));
  box.querySelector('[data-rd="reset"]')?.addEventListener("click", () => act("reset", false));
  box.querySelector('[data-rd="bundle"]')?.addEventListener("click", async () => {
    try {
      const r = await api(`/api/review/${item.id}/bundle`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      msg(`<div class="notice ok">举报材料已生成：<code>${escapeHtml(r.code)}</code>，可在抽屉里下载/填充。</div>`);
      await Promise.all([loadReviewStats(), loadReviewItems()]);
      await loadReviewDetail(item.id);
    } catch (e) { msg(`<div class="notice warn">${escapeHtml(e.message)}</div>`); }
  });
}

async function reviewBatchEnqueue() {
  // 从线索库挑高危候选入队：watch/high_risk，最多 50 条
  const btn = document.querySelector("#btn-review-enqueue");
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/assets?tier=watch&sort=score&order=desc&limit=50&collapse=0");
    const ids = (d.items || []).map(a => a.id);
    if (!ids.length) { toast("观察中没有资产可入队"); return; }
    const r = await api("/api/review/enqueue", {
      method: "POST",
      body: JSON.stringify({ asset_ids: ids, reviewer: "审查员" }),
    });
    toast(`入队 ${r.count} 条${r.skipped.length ? `，跳过 ${r.skipped.length}` : ""}`);
    REVIEW.state = "pending"; REVIEW.offset = 0; REVIEW.activeId = null;
    await Promise.all([loadReviewStats(), loadReviewItems()]);
  } catch (e) { toast(e.message); }
  finally { if (btn) btn.disabled = false; }
}

document.addEventListener("keydown", ev => {
  // 只在审查视图、且焦点不在输入框时响应快捷键
  if (typeof state === "undefined" || state.view !== "review") return;
  const tag = (ev.target && ev.target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") return;
  const idx = REVIEW.items.findIndex(i => i.id === REVIEW.activeId);
  if (ev.key === "j" && idx < REVIEW.items.length - 1) {
    ev.preventDefault(); selectReview(REVIEW.items[idx + 1].id);
  } else if (ev.key === "k" && idx > 0) {
    ev.preventDefault(); selectReview(REVIEW.items[idx - 1].id);
  } else if (ev.key === "1") {
    document.querySelector('[data-rd="approve"]')?.click();
  } else if (ev.key === "2") {
    document.querySelector('[data-rd="reject"]')?.click();
  } else if (ev.key === "0") {
    document.querySelector('[data-rd="reset"]')?.click();
  } else if (ev.key === "b" || ev.key === "B") {
    document.querySelector('[data-rd="bundle"]')?.click();
  }
});

window.loadReview = loadReview;
window.reviewBatchEnqueue = reviewBatchEnqueue;
