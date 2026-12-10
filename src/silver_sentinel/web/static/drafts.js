/* 举报工作台（P1/P2）。
 *
 * 核心原则：材料先生成、人工可编辑、由人亲自确认发送。
 * 服务端绝不自动提交；本页所有「发送」默认 dry-run，首个举报由用户亲自起草。
 * 依赖 app.js 的全局工具：api / escapeHtml / fmtTime / toast / openAsset。
 */

const DRAFTS = {
  state: "",        // 状态筛选
  group: "",        // 分组筛选
  items: [],
  total: 0,
  offset: 0,
  limit: 40,
  activeCode: "",
  stats: {},
  loading: false,
  dirty: false,     // 当前草稿是否有未保存修改
  saveTimer: null,
  seq: 0,
};

const DRAFT_STATE_LABEL = {
  draft: "草稿·可编辑", ready: "已确认·待发送", sent: "已发送", rejected: "已弃用",
};
const DRAFT_GROUP_LABEL = { domestic: "国内举报", intel: "情报渠道", semi: "半自动表单" };
const DRAFT_STATE_CLS = { draft: "", ready: "ok", sent: "ok", rejected: "dim" };

function draftUrl(p) { return p; }

async function loadDrafts() {
  await Promise.all([loadDraftStats(), loadDraftVerify()]);
  await loadDraftItems();
}

async function loadDraftStats() {
  try {
    DRAFTS.stats = await api("/api/drafts/stats");
    renderDraftStats();
    const hint = document.querySelector("#draft-mode-hint");
    if (hint) {
      const dry = DRAFTS.stats.global_dry_run;
      hint.innerHTML = dry
        ? `<span class="chip warn">试运行（dry-run）</span> 发送只记载荷、不真正提交`
        : `<span class="chip on">正式模式</span> 情报渠道确认后将真实提交，请谨慎核对`;
    }
  } catch (e) { /* 统计失败不影响列表 */ }
}

function renderDraftStats() {
  const box = document.querySelector("#draft-stats");
  if (!box) return;
  const s = DRAFTS.stats;
  const cards = [
    { lab: "待编辑草稿", num: s.pending_confirm || 0, cls: "warn", state: "draft" },
    { lab: "已确认待发送", num: s.ready || 0, cls: "ok", state: "ready" },
    { lab: "已发送", num: s.sent || 0, cls: "", state: "sent" },
    { lab: "全部草稿", num: s.total || 0, cls: "dim", state: "" },
  ];
  box.innerHTML = cards.map(c => `
    <button class="review-stat ${c.cls}${DRAFTS.state === c.state ? " active" : ""}" data-dstate="${c.state}">
      <div class="rs-num">${c.num}</div><div class="rs-lab">${c.lab}</div>
    </button>`).join("");
  box.querySelectorAll("[data-dstate]").forEach(b => {
    b.addEventListener("click", () => {
      DRAFTS.state = b.dataset.dstate;
      DRAFTS.offset = 0; DRAFTS.activeCode = ""; DRAFTS.dirty = false;
      loadDraftItems(); renderDraftStats();
    });
  });
  // 分组筛选
  const f = document.querySelector("#draft-filters");
  if (f) {
    const groups = [["", "全部渠道"], ["domestic", "国内举报"], ["intel", "情报渠道"], ["semi", "半自动表单"]];
    f.innerHTML = groups.map(([k, lab]) =>
      `<button class="chip ${DRAFTS.group === k ? "on" : ""}" data-dgroup="${k}">${lab}</button>`
    ).join("");
    f.querySelectorAll("[data-dgroup]").forEach(b => {
      b.addEventListener("click", () => {
        DRAFTS.group = b.dataset.dgroup; DRAFTS.offset = 0; DRAFTS.activeCode = ""; DRAFTS.dirty = false;
        loadDraftItems();
      });
    });
  }
}

async function loadDraftItems() {
  const box = document.querySelector("#draft-list");
  if (!box) return;
  DRAFTS.loading = true;
  const params = new URLSearchParams({ limit: String(DRAFTS.limit), offset: String(DRAFTS.offset) });
  if (DRAFTS.state) params.set("state", DRAFTS.state);
  if (DRAFTS.group) params.set("group", DRAFTS.group);
  try {
    const d = await api(`/api/drafts/items?${params.toString()}`);
    DRAFTS.items = d.items || [];
    DRAFTS.total = d.total || 0;
    renderDraftList();
    renderDraftPager();
    const cnt = document.querySelector("#draft-count");
    if (cnt) cnt.textContent = `${DRAFTS.total} 条`;
    if (DRAFTS.items.length && !DRAFTS.activeCode) selectDraft(DRAFTS.items[0].code);
    else if (DRAFTS.activeCode && !DRAFTS.items.some(i => i.code === DRAFTS.activeCode)) {
      DRAFTS.activeCode = ""; renderDraftDetail();
    }
  } catch (e) {
    box.innerHTML = `<div class="empty">加载失败：${escapeHtml(e.message)}</div>`;
  } finally { DRAFTS.loading = false; }
}

function renderDraftList() {
  const box = document.querySelector("#draft-list");
  if (!box) return;
  if (!DRAFTS.items.length) {
    box.innerHTML = `<div class="empty">这里还没有草稿。<br>在「审查池」确认恶意后会自动生成，或从已确认资产手动生成。</div>`;
    return;
  }
  box.innerHTML = DRAFTS.items.map(it => {
    const need = it.body_limit && it.body_length > it.body_limit;
    return `
      <div class="review-row${it.code === DRAFTS.activeCode ? " active" : ""}" data-dcode="${it.code}">
        <div class="rr-top">
          <span class="badge ${DRAFT_STATE_CLS[it.state] || ""}">${DRAFT_STATE_LABEL[it.state] || it.state}</span>
          <span class="rr-value">${escapeHtml(it.channel_name)}</span>
        </div>
        <div class="rr-meta">
          <span class="chip dim">${DRAFT_GROUP_LABEL[it.channel_group] || ""}</span>
          <span class="dim">${escapeHtml(it.asset_id ? "#" + it.asset_id : "")}</span>
          ${it.dry_run ? `<span class="chip">试运行</span>` : ""}
          ${need ? `<span class="chip warn">超字数</span>` : ""}
          ${it.needs_followup ? `<span class="chip warn">需复核</span>` : ""}
        </div>
        <div class="rr-title">${escapeHtml((it.body || "").slice(0, 60).replace(/\s+/g, " "))}</div>
      </div>`;
  }).join("");
  box.querySelectorAll("[data-dcode]").forEach(el => {
    el.addEventListener("click", () => {
      if (DRAFTS.dirty && !confirm("当前草稿有未保存的修改，确定切换吗？")) return;
      selectDraft(el.dataset.dcode);
    });
  });
}

function renderDraftPager() {
  const box = document.querySelector("#draft-pager");
  if (!box) return;
  const from = DRAFTS.total ? DRAFTS.offset + 1 : 0;
  const to = Math.min(DRAFTS.offset + DRAFTS.limit, DRAFTS.total);
  const canPrev = DRAFTS.offset > 0;
  const canNext = DRAFTS.offset + DRAFTS.limit < DRAFTS.total;
  box.innerHTML = `
    <span class="dim">${from}–${to} / ${DRAFTS.total}</span>
    <button class="btn ghost sm" data-dpage="prev" ${canPrev ? "" : "disabled"}>上一页</button>
    <button class="btn ghost sm" data-dpage="next" ${canNext ? "" : "disabled"}>下一页</button>`;
  box.querySelector('[data-dpage="prev"]')?.addEventListener("click", () => {
    DRAFTS.offset = Math.max(0, DRAFTS.offset - DRAFTS.limit); DRAFTS.activeCode = ""; DRAFTS.dirty = false; loadDraftItems();
  });
  box.querySelector('[data-dpage="next"]')?.addEventListener("click", () => {
    DRAFTS.offset += DRAFTS.limit; DRAFTS.activeCode = ""; DRAFTS.dirty = false; loadDraftItems();
  });
}

async function selectDraft(code) {
  DRAFTS.activeCode = code;
  DRAFTS.dirty = false;
  renderDraftList();
  await loadDraftDetail(code);
}

async function loadDraftDetail(code) {
  const box = document.querySelector("#draft-detail");
  if (!box) return;
  box.innerHTML = `<div class="empty"><span class="spinner"></span>正在读取草稿…</div>`;
  try {
    const d = await api(`/api/drafts/${encodeURIComponent(code)}`);
    DRAFTS.current = d;
    renderDraftDetail();
  } catch (e) {
    box.innerHTML = `<div class="empty">读取失败：${escapeHtml(e.message)}</div>`;
  }
}

function renderDraftDetail() {
  const box = document.querySelector("#draft-detail");
  const d = DRAFTS.current;
  if (!box || !d) return;
  const editable = d.state === "draft";
  const isIntel = d.channel_group === "intel";
  const flow = flowHtml(d);
  box.innerHTML = `
    ${flow}
    <div class="rd-head">
      <div>
        <div class="rd-title">${escapeHtml(d.channel_name)}</div>
        <div class="rd-sub">
          <span class="badge ${DRAFT_STATE_CLS[d.state] || ""}">${DRAFT_STATE_LABEL[d.state] || d.state}</span>
          <span class="chip dim">${DRAFT_GROUP_LABEL[d.channel_group] || ""}</span>
          <span class="dim mono">${escapeHtml(d.code)}</span>
        </div>
      </div>
      <div class="rd-actions">
        <button class="btn ghost sm" data-dd="asset" title="查看资产证据">查看资产</button>
      </div>
    </div>

    <div class="draft-savebar">
      <span class="hint" id="draft-save-state">${editable ? "编辑后自动保存" : "已确认，锁定不可编辑"}</span>
    </div>

    <div class="section-title">举报正文
      <span class="hint" id="draft-count">${d.body_length}${d.body_limit ? " / " + d.body_limit : ""} 字</span>
    </div>
    <textarea id="draft-body" class="report-input ${d.body_limit && d.body_length > d.body_limit ? "over" : ""}"
      rows="12" ${editable ? "" : "readonly"} ${d.body_limit ? `maxlength="${d.body_limit}"` : ""}>${escapeHtml(d.body)}</textarea>

    ${renderPayloadSection(d, editable)}

    <div class="section-title">填报指引</div>
    <div class="guide-list">${(d.guide || []).map(g => `<div>· ${escapeHtml(g)}</div>`).join("") || `<div class="dim">无</div>`}</div>

    ${d.note ? `<div class="section-title">备注</div><div class="notice">${escapeHtml(d.note)}</div>` : ""}
    ${d.error ? `<div class="notice warn">发送失败：${escapeHtml(d.error)}</div>` : ""}
    ${d.response ? `<div class="notice ok">${escapeHtml(d.response)}</div>` : ""}
    ${d.receipt ? `<div class="notice ok">回执：${escapeHtml(d.receipt)}</div>` : ""}

    <div id="draft-msg"></div>
    ${actionHtml(d)}
  `;
  bindDraftDetail(d);
}

function flowHtml(d) {
  const steps = [
    { k: "draft", lab: "1 编辑" },
    { k: "ready", lab: "2 确认" },
    { k: "sent", lab: "3 发送" },
  ];
  const order = ["draft", "ready", "sent"];
  const cur = order.indexOf(d.state === "rejected" ? "draft" : d.state);
  return `<div class="draft-flow">${steps.map((s, i) =>
    `<span class="df-step ${i < cur ? "done" : (i === cur ? "on" : "")}">${s.lab}</span>`
  ).join("")}</div>`;
}

function renderPayloadSection(d, editable) {
  const p = d.payload || {};
  const keys = Object.keys(p);
  if (!keys.length) return "";
  if (p._skip_reason) {
    return `<div class="section-title">结构化字段</div>
      <div class="notice warn">${escapeHtml(p._skip_reason)}</div>`;
  }
  const rows = keys.map(k => {
    const v = p[k];
    const id = `dpayload-${k}`;
    let ctrl;
    if (Array.isArray(v)) {
      ctrl = `<textarea id="${id}" class="report-input sm" rows="3" ${editable ? "" : "readonly"}>${escapeHtml(v.join("\n"))}</textarea>`;
    } else if (typeof v === "object" && v !== null) {
      ctrl = `<textarea id="${id}" class="report-input sm mono" rows="2" ${editable ? "" : "readonly"}>${escapeHtml(JSON.stringify(v))}</textarea>`;
    } else if (typeof v === "boolean") {
      ctrl = `<select id="${id}" ${editable ? "" : "disabled"}><option value="1" ${v ? "selected" : ""}>是</option><option value="0" ${!v ? "selected" : ""}>否</option></select>`;
    } else if (typeof v === "number") {
      ctrl = `<input id="${id}" class="inp" type="number" value="${v}" ${editable ? "" : "readonly"}>`;
    } else {
      const long = String(v).length > 80;
      ctrl = long
        ? `<textarea id="${id}" class="report-input sm" rows="2" ${editable ? "" : "readonly"}>${escapeHtml(String(v))}</textarea>`
        : `<input id="${id}" class="inp" type="text" value="${escapeHtml(String(v))}" ${editable ? "" : "readonly"}>`;
    }
    return `<div class="draft-field"><label>${escapeHtml(k)}</label>${ctrl}</div>`;
  }).join("");
  return `<div class="section-title">结构化字段 <span class="hint">按渠道不同，可修改</span></div>
    <div class="draft-fields">${rows}</div>`;
}

function collectPayload(d) {
  const p = {};
  Object.keys(d.payload || {}).forEach(k => {
    const orig = d.payload[k];
    const el = document.getElementById(`dpayload-${k}`);
    if (!el) { p[k] = orig; return; }
    const raw = el.value;
    if (Array.isArray(orig)) {
      p[k] = raw.split("\n").map(x => x.trim()).filter(Boolean);
    } else if (typeof orig === "object" && orig !== null) {
      try { p[k] = JSON.parse(raw); } catch { p[k] = orig; }
    } else if (typeof orig === "boolean") {
      p[k] = raw === "1";
    } else if (typeof orig === "number") {
      p[k] = Number(raw);
    } else {
      p[k] = raw;
    }
  });
  return JSON.stringify(p, null, 2);
}

function actionHtml(d) {
  const editable = d.state === "draft";
  const ready = d.state === "ready";
  let html = `<div class="rd-btns draft-actions">`;
  if (editable) {
    html += `<button class="btn primary" data-dd="confirm">✓ 确认草稿（锁定待发送）</button>
      <button class="btn ghost" data-dd="reset">↺ 恢复机器默认</button>
      <button class="btn ghost" data-dd="reject">弃用</button>`;
  } else if (ready) {
    html += `<button class="btn primary" data-dd="send-dry">试运行发送（不发真实请求）</button>
      <button class="btn danger" data-dd="send-live">正式发送</button>
      <button class="btn ghost" data-dd="undo">撤回确认（继续编辑）</button>`;
  } else if (d.state === "sent") {
    html += `<button class="btn ghost" data-dd="receipt">登记回执</button>`;
    if (d.entry_url) html += `<button class="btn primary" data-dd="open">打开举报页（亲自提交）</button>`;
  }
  html += `</div>`;
  return html;
}

function markDirty() {
  DRAFTS.dirty = true;
  const el = document.querySelector("#draft-save-state");
  if (el) el.innerHTML = `<span class="chip warn">未保存</span> 正在等待自动保存…`;
  clearTimeout(DRAFTS.saveTimer);
  DRAFTS.saveTimer = setTimeout(() => saveDraft(true), 900);
}

async function saveDraft(silent) {
  const d = DRAFTS.current;
  if (!d || d.state !== "draft") return;
  const bodyEl = document.querySelector("#draft-body");
  if (!bodyEl) return;
  const body = bodyEl.value;
  const payload = collectPayload(d);
  try {
    const r = await api(`/api/drafts/${encodeURIComponent(d.code)}`, {
      method: "PUT",
      body: JSON.stringify({ body, payload, editor: "operator" }),
    });
    DRAFTS.current = { ...DRAFTS.current, ...r };
    DRAFTS.dirty = false;
    const el = document.querySelector("#draft-save-state");
    if (el) el.innerHTML = `<span class="chip on">已保存</span> ${fmtTime(r.updated_at)}`;
    if (!silent) toast("草稿已保存");
    // 同步列表里的摘要
    const it = DRAFTS.items.find(x => x.code === r.code);
    if (it) { it.body = r.body; it.body_length = r.body_length; renderDraftList(); }
  } catch (e) {
    const el = document.querySelector("#draft-save-state");
    if (el) el.innerHTML = `<span class="chip warn">保存失败</span> ${escapeHtml(e.message)}`;
  }
}

function bindDraftDetail(d) {
  document.querySelector('[data-dd="asset"]')?.addEventListener("click", () => openAsset(d.asset_id));
  const bodyEl = document.querySelector("#draft-body");
  if (bodyEl) {
    bodyEl.addEventListener("input", () => {
      const cnt = document.querySelector("#draft-count");
      if (cnt) cnt.textContent = `${bodyEl.value.length}${d.body_limit ? " / " + d.body_limit : ""} 字`;
      bodyEl.classList.toggle("over", d.body_limit > 0 && bodyEl.value.length > d.body_limit);
      markDirty();
    });
  }
  document.querySelectorAll(".draft-fields input, .draft-fields textarea, .draft-fields select").forEach(el => {
    el.addEventListener("input", markDirty);
    el.addEventListener("change", markDirty);
  });

  const msg = html => { const el = document.querySelector("#draft-msg"); if (el) el.innerHTML = html; };
  const act = async (kind) => {
    try {
      if (DRAFTS.dirty && (kind === "confirm" || kind === "send-live" || kind === "send-dry")) await saveDraft(true);
      if (kind === "confirm") {
        const r = await api(`/api/drafts/${d.code}/confirm`, { method: "POST", body: JSON.stringify({ editor: "operator" }) });
        toast("草稿已确认，进入待发送"); DRAFTS.current = r;
      } else if (kind === "undo") {
        const r = await api(`/api/drafts/${d.code}/confirm`, { method: "POST", body: JSON.stringify({ undo: true, editor: "operator" }) });
        toast("已撤回确认，可继续编辑"); DRAFTS.current = r;
      } else if (kind === "reset") {
        if (!confirm("恢复机器默认会丢弃你当前的修改，确定吗？")) return;
        const r = await api(`/api/drafts/${d.code}/reset`, { method: "POST" });
        toast("已恢复默认"); DRAFTS.current = r;
      } else if (kind === "reject") {
        if (!confirm("确定弃用这份草稿吗？")) return;
        const r = await api(`/api/drafts/${d.code}/reject`, { method: "POST" });
        toast("已弃用"); DRAFTS.current = r;
      } else if (kind === "send-dry" || kind === "send-live") {
        const forceDry = kind === "send-dry";
        if (!forceDry && !confirm("正式发送会真实提交到外部渠道。确认已核对载荷、且这是你亲自起草的举报吗？")) return;
        const r = await api(`/api/drafts/${d.code}/send`, {
          method: "POST", body: JSON.stringify({ force_dry_run: forceDry }),
        });
        DRAFTS.current.state = r.state;
        if (r.mode === "manual") {
          toast("已生成举报入口，请在浏览器亲自完成提交");
          msg(`<div class="notice ok">${escapeHtml(r.response || "")}</div>`);
        } else if (r.mode === "dry-run") {
          toast("试运行完成：只记载荷，未真正发出");
          msg(`<div class="notice ok">${escapeHtml(r.response || "")}</div>`);
        } else if (r.mode === "live") {
          toast(r.ok ? "已提交到官方渠道" : "提交失败，可重试");
          msg(`<div class="notice ${r.ok ? "ok" : "warn"}">${escapeHtml(r.response || "")}</div>`);
        }
        loadDraftStats();
      } else if (kind === "receipt") {
        const receipt = prompt("输入外部渠道的回执编号或提交结果：", d.receipt || "");
        if (receipt === null) return;
        const r = await api(`/api/drafts/${d.code}/receipt`, { method: "POST", body: JSON.stringify({ receipt }) });
        toast("回执已登记"); DRAFTS.current = r;
      } else if (kind === "open") {
        if (d.entry_url) window.open(d.entry_url, "_blank", "noopener,noreferrer");
        else toast("该渠道没有可打开的举报页");
        return;
      }
      await Promise.all([loadDraftItems(), loadDraftStats()]);
      renderDraftDetail();
    } catch (e) { msg(`<div class="notice warn">${escapeHtml(e.message)}</div>`); }
  };
  document.querySelectorAll("[data-dd]").forEach(b => {
    b.addEventListener("click", () => act(b.dataset.dd));
  });
}

/* ---------------- 回流核验 ---------------- */
async function loadDraftVerify() {
  const box = document.querySelector("#verify-list");
  if (!box) return;
  try {
    const d = await api("/api/verify/records?limit=50");
    if (!d.items || !d.items.length) {
      box.innerHTML = `<div class="empty">还没有核验记录。发送草稿后可在这里查外部渠道是否收录。</div>`;
      return;
    }
    box.innerHTML = d.items.map(r => {
      const cls = r.state === "listed" ? "on" : (r.needs_followup ? "warn" : "");
      return `<div class="verify-row">
        <span class="chip ${cls}">${escapeHtml(r.channel)} · ${escapeHtml(r.state)}</span>
        <span class="dim">${escapeHtml((r.ioc || "").slice(0, 48))}</span>
        <span class="dim">${escapeHtml((r.detail || "").slice(0, 60))}</span>
        ${r.reference ? `<a class="btn ghost sm" href="${escapeHtml(r.reference)}" target="_blank" rel="noopener">查看</a>` : ""}
        ${r.needs_followup ? `<span class="chip warn">需二次提醒</span>` : ""}
      </div>`;
    }).join("");
  } catch (e) { /* 核验列表失败不影响主列表 */ }
}

async function draftsVerify(dry) {
  const btn = document.querySelector("#btn-verify-run");
  if (btn) btn.disabled = true;
  try {
    const r = await api("/api/verify/run", { method: "POST", body: JSON.stringify({ dry_run: dry }) });
    toast(`核验 ${r.checked} 条${r.followups ? `，${r.followups} 条需二次提醒` : ""}`);
    await loadDraftVerify();
  } catch (e) { toast("核验失败：" + e.message); }
  finally { if (btn) btn.disabled = false; }
}

/* 快捷键：J/K 切换草稿，Enter 确认 */
document.addEventListener("keydown", ev => {
  if (typeof state === "undefined" || state.view !== "drafts") return;
  const tag = (ev.target && ev.target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") return;
  const idx = DRAFTS.items.findIndex(i => i.code === DRAFTS.activeCode);
  if (ev.key === "j" && idx < DRAFTS.items.length - 1) {
    ev.preventDefault(); selectDraft(DRAFTS.items[idx + 1].code);
  } else if (ev.key === "k" && idx > 0) {
    ev.preventDefault(); selectDraft(DRAFTS.items[idx - 1].code);
  }
});

window.loadDrafts = loadDrafts;
window.draftsVerify = draftsVerify;
