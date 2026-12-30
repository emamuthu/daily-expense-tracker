/* Daily Expense Tracker — Standalone GitHub Pages App synced with Private GitHub Repo */

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];
const MONTHS_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const CATEGORIES = [
  "Housing", "Food & Dining", "Groceries", "Auto & Gas", "Insurance",
  "Utilities & Telecom", "Shopping", "Kids & Family", "Health & Medical",
  "Pets", "Bills & Subscriptions", "Other",
];

const CATEGORY_COLORS = {
  "Housing": "#2563eb",
  "Food & Dining": "#f97316",
  "Groceries": "#16a34a",
  "Auto & Gas": "#0891b2",
  "Insurance": "#7c3aed",
  "Utilities & Telecom": "#ca8a04",
  "Shopping": "#db2777",
  "Kids & Family": "#e11d48",
  "Health & Medical": "#0d9488",
  "Pets": "#9333ea",
  "Bills & Subscriptions": "#4f46e5",
  "Other": "#64748b",
};

const RULES = [
  ["Housing", ["mortage", "mortgage", "hov", "hoa", "homedepot", "home depot", "lowes", "home", "rent", "lawn", "plumber", "repair", "furniture", "bobs", "ikea", "tax"]],
  ["Insurance", ["life insu", "auto insur", "metlife", "insurance", "insursance", "aaa", "geico"]],
  ["Utilities & Telecom", ["pseg", "sewage", "water", "njwater", "xfinity", "comcast", "verizon", "cell", "electric", "internet", "trash"]],
  ["Groceries", ["grocery", "costco", "sams club", "indian g", "patel", "shoprite", "aldi", "trader joe", "whole foods", "wegmans", "walmart", "bjs"]],
  ["Food & Dining", ["food", "rest", "pizza", "kfc", "mcdonald", "starbucks", "coffee", "dunkin", "chipotle", "panera", "cake", "bakery", "lunch", "dinner", "burger"]],
  ["Auto & Gas", ["gas", "auto", "car", "ezpass", "toll", "tire", "teir", "oil", "dmv", "parking", "wash", "uber", "lyft", "fuel"]],
  ["Pets", ["petco", "petsmart", "pet", "coco", "vet", "dog", "cat", "chewy"]],
  ["Health & Medical", ["doc", "doctor", "cvs", "walgreen", "pharmacy", "dental", "dentist", "hospital", "clinic", "med", "eye", "optom"]],
  ["Kids & Family", ["kids", "kid", "wife", "school", "college", "karate", "singing", "math", "eng", "kumon", "tuition", "sat", "camp", "toy", "yearbook", "gift"]],
  ["Bills & Subscriptions", ["netflix", "netfilx", "disney", "hulu", "spotify", "apple", "prime", "amex", "cc", "credit", "fee", "postoffice"]],
  ["Shopping", ["amazon", "target", "dress", "macys", "kohls", "shoe", "burlington", "marshalls", "tjmaxx", "ross", "nike", "old navy", "lulu", "bath", "bestbuy", "ent"]],
];

function guessCategory(item) {
  const low = String(item || "").trim().toLowerCase();
  if (!low) return "Other";
  if (low.includes("insu") || low.includes("metlife")) return "Insurance";
  if (low.includes("coco") || low.includes("pet") || low.includes("vet")) return "Pets";
  if (low === "auto" || low === "auto loan" || low === "car loan") return "Auto & Gas";
  for (const [cat, kws] of RULES) {
    for (const kw of kws) {
      if (low.includes(kw)) return cat;
    }
  }
  return "Other";
}

const DATA_REPO = "daily-expense-data";
const APP_REPO = "daily-expense-tracker";
const DATA_PATH = "expenses_db.json";
const STORAGE_TOKEN_KEY = "det_gh_token";
const STORAGE_OWNER_KEY = "det_gh_owner";
const PBKDF2_ITERATIONS = 200000;

/* -------------------- Web Crypto Password Vault (PBKDF2 + HMAC-SHA256) -------------------- */

function b64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function deriveVaultKeys(password, salt, iterations = PBKDF2_ITERATIONS) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    512
  );
  const dk = new Uint8Array(bits);
  const encKey = await crypto.subtle.importKey(
    "raw",
    dk.slice(0, 32),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const macKey = await crypto.subtle.importKey(
    "raw",
    dk.slice(32, 64),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return { encKey, macKey };
}

async function decryptTokenVault(vault, password) {
  const salt = b64ToBytes(vault.salt);
  const iv = b64ToBytes(vault.iv);
  const ct = b64ToBytes(vault.ct);
  const expectedTag = b64ToBytes(vault.tag);
  const { encKey, macKey } = await deriveVaultKeys(password, salt, Number(vault.iter || PBKDF2_ITERATIONS));

  const tagBuf = await crypto.subtle.sign("HMAC", macKey, concatBytes(salt, iv, ct));
  const actualTag = new Uint8Array(tagBuf);
  let diff = actualTag.length ^ expectedTag.length;
  for (let i = 0; i < Math.min(actualTag.length, expectedTag.length); i++) {
    diff |= actualTag[i] ^ expectedTag[i];
  }
  if (diff !== 0) {
    throw new Error("Incorrect password. Please try again.");
  }

  const ks = new Uint8Array(Math.ceil(ct.length / 32) * 32);
  for (let blk = 0; blk * 32 < ct.length; blk++) {
    const ctr = new Uint8Array(4);
    new DataView(ctr.buffer).setUint32(0, blk, false);
    const blockBytes = new Uint8Array(await crypto.subtle.sign("HMAC", encKey, concatBytes(iv, ctr)));
    ks.set(blockBytes, blk * 32);
  }

  const pt = new Uint8Array(ct.length);
  for (let i = 0; i < ct.length; i++) pt[i] = ct[i] ^ ks[i];
  return new TextDecoder().decode(pt);
}

async function encryptTokenVault(token, password, owner = "emamuthu") {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const { encKey, macKey } = await deriveVaultKeys(password, salt, PBKDF2_ITERATIONS);
  const pt = new TextEncoder().encode(token.trim());

  const ks = new Uint8Array(Math.ceil(pt.length / 32) * 32);
  for (let blk = 0; blk * 32 < pt.length; blk++) {
    const ctr = new Uint8Array(4);
    new DataView(ctr.buffer).setUint32(0, blk, false);
    const blockBytes = new Uint8Array(await crypto.subtle.sign("HMAC", encKey, concatBytes(iv, ctr)));
    ks.set(blockBytes, blk * 32);
  }

  const ct = new Uint8Array(pt.length);
  for (let i = 0; i < pt.length; i++) ct[i] = pt[i] ^ ks[i];
  const tag = new Uint8Array(await crypto.subtle.sign("HMAC", macKey, concatBytes(salt, iv, ct)));

  return {
    v: 1,
    owner,
    iter: PBKDF2_ITERATIONS,
    salt: bytesToB64(salt),
    iv: bytesToB64(iv),
    ct: bytesToB64(ct),
    tag: bytesToB64(tag),
  };
}

async function saveEncryptedVaultToGitHub(vaultObj) {
  const url = `https://api.github.com/repos/${encodeURIComponent(state.owner)}/${APP_REPO}/contents/auth_vault.json`;
  const curRes = await fetch(url, {
    headers: { Authorization: `Bearer ${state.token}`, Accept: "application/vnd.github+json" },
  });
  let sha = null;
  if (curRes.ok) {
    const cur = await curRes.json();
    sha = cur.sha;
  }
  const body = {
    message: "Update encrypted password login vault",
    content: b64EncodeUtf8(JSON.stringify(vaultObj, null, 2)),
  };
  if (sha) body.sha = sha;
  const putRes = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${state.token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!putRes.ok) {
    const err = await putRes.json().catch(() => ({}));
    throw new Error(err.message || `Failed updating password vault (${putRes.status})`);
  }
}

const state = {
  owner: (typeof localStorage !== "undefined" && localStorage.getItem(STORAGE_OWNER_KEY)) || "emamuthu",
  token: (typeof localStorage !== "undefined" && localStorage.getItem(STORAGE_TOKEN_KEY)) || "",
  sha: null,
  db: { next_id: 1, next_template_id: 1, expenses: [], recurring_templates: [] },
  curYear: new Date().getFullYear(),
  curMonth: new Date().getMonth() + 1,
  monthItems: [],
  activeView: "add",
  saving: false,
};

const $ = (id) => document.getElementById(id);

function fmtMoney(n, decimals = 2) {
  return Number(n || 0).toLocaleString("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
}
function fmtWhole(n) { return fmtMoney(n, 0); }

function todayISO() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function esc(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

let toastTimer = null;
function showToast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 2600);
}

function setSyncBadge(text) {
  const el = $("sync-now-btn");
  if (el) el.textContent = text;
}

/* -------------------- GitHub Cloud Database Engine -------------------- */

function b64EncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function b64DecodeUtf8(b64) {
  const clean = b64.replace(/\s+/g, "");
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

async function fetchDatabaseFromGitHub() {
  setSyncBadge("Syncing...");
  const url = `https://api.github.com/repos/${encodeURIComponent(state.owner)}/${DATA_REPO}/contents/${DATA_PATH}?t=${Date.now()}`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${state.token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (res.status === 401 || res.status === 403) {
    throw new Error("Invalid or expired GitHub Token.");
  }
  if (res.status === 404) {
    throw new Error(`Private repo '${state.owner}/${DATA_REPO}' not found or token lacks 'repo' scope.`);
  }
  if (!res.ok) {
    throw new Error(`GitHub API error (${res.status})`);
  }
  const meta = await res.json();
  state.sha = meta.sha;

  let rawJson = "";
  if (meta.content) {
    rawJson = b64DecodeUtf8(meta.content);
  } else if (meta.git_url) {
    const blobRes = await fetch(meta.git_url, {
      headers: {
        Authorization: `Bearer ${state.token}`,
        Accept: "application/vnd.github+json",
      },
    });
    const blob = await blobRes.json();
    rawJson = b64DecodeUtf8(blob.content);
  }

  const parsed = JSON.parse(rawJson);
  const expenses = (parsed.expenses || []).map((r, idx) => ({
    id: Number(r.id || idx + 1),
    expense_date: String(r.expense_date),
    item: String(r.item || "Misc"),
    category: String(r.category || guessCategory(r.item)),
    amount: Number(r.amount || 0),
    is_recurring: Number(r.is_recurring ? 1 : 0),
    notes: String(r.notes || ""),
    created_at: String(r.created_at || ""),
  }));
  const templates = (parsed.recurring_templates || []).map((t, idx) => ({
    id: Number(t.id || idx + 1),
    item: String(t.item),
    category: String(t.category || guessCategory(t.item)),
    default_amount: Number(t.default_amount || 0),
    day_of_month: Number(t.day_of_month || 1),
    active: Number(t.active !== undefined ? (t.active ? 1 : 0) : 1),
  }));
  const misc_expenses = (parsed.misc_expenses || []).map((m, idx) => ({
    id: Number(m.id || idx + 1),
    year: Number(m.year || new Date().getFullYear()),
    item: String(m.item || "Misc"),
    amount: Number(m.amount || 0),
    notes: String(m.notes || ""),
  }));
  const maxId = expenses.reduce((m, r) => Math.max(m, r.id), 0);
  const maxTid = templates.reduce((m, t) => Math.max(m, t.id), 0);
  const maxMid = misc_expenses.reduce((m, x) => Math.max(m, x.id), 0);

  state.db = {
    version: 1,
    next_id: Math.max(Number(parsed.next_id || 0), maxId + 1),
    next_template_id: Math.max(Number(parsed.next_template_id || 0), maxTid + 1),
    next_misc_id: Math.max(Number(parsed.next_misc_id || 0), maxMid + 1),
    expenses,
    misc_expenses,
    recurring_templates: templates,
  };
  setSyncBadge("GitHub Synced ✓");
}

async function saveDatabaseToGitHub(commitMsg = "Update expenses") {
  setSyncBadge("Saving...");
  state.db.updated_at = new Date().toISOString();
  const raw = JSON.stringify(state.db);
  const url = `https://api.github.com/repos/${encodeURIComponent(state.owner)}/${DATA_REPO}/contents/${DATA_PATH}`;

  const body = {
    message: commitMsg,
    content: b64EncodeUtf8(raw),
  };
  if (state.sha) body.sha = state.sha;

  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${state.token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify(body),
  });

  if (res.status === 409) {
    // SHA conflict: fetch latest sha and retry once
    const latest = await fetch(url, {
      headers: { Authorization: `Bearer ${state.token}`, Accept: "application/vnd.github+json" },
    }).then((r) => r.json());
    body.sha = latest.sha;
    const retry = await fetch(url, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${state.token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!retry.ok) throw new Error(`Failed saving to GitHub (${retry.status})`);
    const rData = await retry.json();
    state.sha = rData.content.sha;
  } else if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    setSyncBadge("Save Error");
    throw new Error(err.message || `Failed saving to GitHub (${res.status})`);
  } else {
    const data = await res.json();
    state.sha = data.content.sha;
  }
  setSyncBadge("GitHub Synced ✓");
}

/* -------------------- Derived Metadata & Queries -------------------- */

function buildMeta() {
  const counts = new Map();
  const nonRecCounts = new Map();
  const yearsSet = new Set([new Date().getFullYear()]);

  for (const e of state.db.expenses) {
    const yr = Number(e.expense_date.slice(0, 4));
    if (yr) yearsSet.add(yr);
    const low = e.item.toLowerCase();
    counts.set(low, { label: counts.get(low)?.label || e.item, cnt: (counts.get(low)?.cnt || 0) + 1 });
    if (!e.is_recurring) {
      nonRecCounts.set(low, {
        label: nonRecCounts.get(low)?.label || e.item,
        cnt: (nonRecCounts.get(low)?.cnt || 0) + 1,
      });
    }
  }

  const quick_chips = [...nonRecCounts.values()]
    .sort((a, b) => b.cnt - a.cnt)
    .slice(0, 16)
    .map((x) => {
      let lbl = x.label;
      if (lbl === lbl.toLowerCase() && lbl.length > 2) {
        lbl = lbl.charAt(0).toUpperCase() + lbl.slice(1);
      }
      return { item: lbl, category: guessCategory(lbl), count: x.cnt };
    });

  const autocomplete_items = [...counts.values()]
    .sort((a, b) => b.cnt - a.cnt)
    .slice(0, 250)
    .map((x) => x.label);

  const years = [...yearsSet].sort((a, b) => b - a);
  return { categories: CATEGORIES, category_colors: CATEGORY_COLORS, quick_chips, autocomplete_items, years };
}

function queryExpenses({ year, month, q, category, is_recurring, limit = 1000 }) {
  const prefix = year && month
    ? `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-`
    : year
    ? `${String(year).padStart(4, "0")}-`
    : "";
  const qLow = (q || "").trim().toLowerCase();

  const filtered = state.db.expenses.filter((e) => {
    if (prefix && !e.expense_date.startsWith(prefix)) return false;
    if (category && category !== "ALL" && e.category !== category) return false;
    if (is_recurring !== undefined && is_recurring !== "" && String(e.is_recurring) !== String(is_recurring)) return false;
    if (qLow) {
      const hay = `${e.item} ${e.notes} ${e.category}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });

  filtered.sort((a, b) => {
    if (a.expense_date !== b.expense_date) return b.expense_date.localeCompare(a.expense_date);
    if (a.is_recurring !== b.is_recurring) return a.is_recurring - b.is_recurring;
    return b.id - a.id;
  });

  const items = filtered.slice(0, limit);
  let total = 0;
  let recTotal = 0;
  for (const i of items) {
    total += Number(i.amount);
    if (Number(i.is_recurring) === 1) recTotal += Number(i.amount);
  }
  return {
    items,
    count: items.length,
    total: Math.round(total * 100) / 100,
    recurring_total: Math.round(recTotal * 100) / 100,
    daily_total: Math.round((total - recTotal) * 100) / 100,
  };
}

/* -------------------- Navigation & Boot -------------------- */

function switchView(view) {
  state.activeView = view;
  document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
  $(`view-${view}`).classList.add("active");
  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  if (view === "month") loadMonthView();
  if (view === "trends") loadTrendsView();
  if (view === "manage") loadManageView();
  if (view === "add") loadQuickAddSnapshot();
  window.scrollTo({ top: 0, behavior: "instant" });
}

async function boot() {
  $("gh-owner").value = state.owner || "emamuthu";
  if (!state.token) {
    $("auth-overlay").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
    $("login-password").focus();
    return;
  }

  try {
    await fetchDatabaseFromGitHub();
    $("auth-overlay").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    $("repo-indicator").textContent = `${state.owner}/${DATA_REPO}`;
    initAppData();
  } catch (err) {
    $("auth-overlay").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
    $("login-error").textContent = err.message;
    $("login-error").classList.remove("hidden");
  }
}

function initAppData() {
  state.meta = buildMeta();
  populateSelectors();
  renderQuickChips();
  if (!$("add-date").value) $("add-date").value = todayISO();
  $("today-label").textContent = new Date().toLocaleDateString("en-US", {
    weekday: "short", month: "short", day: "numeric", year: "numeric",
  });
  loadQuickAddSnapshot();
}

function populateSelectors() {
  const { categories, years, autocomplete_items } = state.meta;
  const catOptions = categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  $("add-category").innerHTML = `<option value="">Auto-detect</option>` + catOptions;
  $("edit-category").innerHTML = catOptions;
  $("tpl-category").innerHTML = catOptions;
  $("m-filter-cat").innerHTML = `<option value="ALL">All Categories</option>` + catOptions;

  $("item-datalist").innerHTML = autocomplete_items.map((it) => `<option value="${esc(it)}"></option>`).join("");

  $("select-month").innerHTML = MONTHS.map((m, i) => `<option value="${i + 1}">${m}</option>`).join("");
  const yearOpts = years.map((y) => `<option value="${y}">${y}</option>`).join("");
  $("select-year").innerHTML = yearOpts;
  $("select-month").value = String(state.curMonth);
  $("select-year").value = String(state.curYear);

  $("trends-year-select").innerHTML = `<option value="all">All Years</option>` + yearOpts;
  $("trends-year-select").value = String(state.curYear);
}

function renderQuickChips() {
  const chipsEl = $("quick-chips");
  chipsEl.innerHTML = state.meta.quick_chips
    .map((c) => `<button type="button" class="chip" data-item="${esc(c.item)}" data-cat="${esc(c.category)}">${esc(c.item)}</button>`)
    .join("");

  chipsEl.querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      chipsEl.querySelectorAll(".chip").forEach((b) => b.classList.remove("selected"));
      btn.classList.add("selected");
      $("add-item").value = btn.dataset.item;
      $("add-category").value = btn.dataset.cat;
      if (!$("add-amount").value) $("add-amount").focus();
    });
  });
}

/* -------------------- View 1: Quick Add -------------------- */

function loadQuickAddSnapshot() {
  const now = new Date();
  const yr = now.getFullYear();
  const mo = now.getMonth() + 1;
  const data = queryExpenses({ year: yr, month: mo, limit: 200 });

  $("header-month-pill").textContent = `${MONTHS_SHORT[mo - 1]} ${yr}: ${fmtWhole(data.total)}`;
  $("snap-total").textContent = fmtWhole(data.total);
  $("snap-daily").textContent = fmtWhole(data.daily_total);
  $("snap-fixed").textContent = fmtWhole(data.recurring_total);

  const recent = data.items.slice(0, 12);
  const listEl = $("recent-list");
  if (!recent.length) {
    listEl.innerHTML = `<div class="empty-state">No entries yet for ${MONTHS[mo - 1]} ${yr}. Add your first expense on the left!</div>`;
    return;
  }
  listEl.innerHTML = recent.map(renderTxRow).join("");
  bindTxRowClicks(listEl, recent);
}

function renderTxRow(tx) {
  const color = CATEGORY_COLORS[tx.category] || "#64748b";
  const fixedBadge = Number(tx.is_recurring) === 1 ? `<span class="pill-fixed">Fixed</span>` : "";
  const noteBit = tx.notes ? ` &middot; ${esc(tx.notes)}` : "";
  return `
    <div class="tx-row" data-id="${tx.id}">
      <div class="tx-left">
        <span class="cat-dot" style="background:${color}"></span>
        <div>
          <div class="tx-item">${esc(tx.item)}</div>
          <div class="tx-meta">
            <span>${esc(tx.expense_date)}</span>
            <span>&middot; ${esc(tx.category)}</span>
            ${fixedBadge}
            <span>${noteBit}</span>
          </div>
        </div>
      </div>
      <div class="tx-amt">${fmtMoney(tx.amount)}</div>
    </div>
  `;
}

function bindTxRowClicks(container, items) {
  const map = new Map(items.map((x) => [String(x.id), x]));
  container.querySelectorAll(".tx-row").forEach((row) => {
    row.addEventListener("click", () => {
      const tx = map.get(row.dataset.id);
      if (tx) openEditModal(tx);
    });
  });
}

async function handleQuickAdd(e) {
  e.preventDefault();
  const amount = Math.round(parseFloat($("add-amount").value) * 100) / 100;
  const item = $("add-item").value.trim();
  const category = $("add-category").value || guessCategory(item);
  const expense_date = $("add-date").value || todayISO();
  const notes = $("add-notes").value.trim();
  const is_recurring = $("add-recurring").checked ? 1 : 0;

  if (!amount || !item) return;

  const newEntry = {
    id: state.db.next_id++,
    expense_date,
    item,
    category,
    amount,
    is_recurring,
    notes,
    created_at: new Date().toISOString().slice(0, 19),
  };
  state.db.expenses.push(newEntry);

  $("add-amount").value = "";
  $("add-item").value = "";
  $("add-category").value = "";
  $("add-notes").value = "";
  $("add-recurring").checked = false;
  document.querySelectorAll("#quick-chips .chip").forEach((b) => b.classList.remove("selected"));
  $("add-amount").focus();

  loadQuickAddSnapshot();
  try {
    await saveDatabaseToGitHub(`Add ${item} ($${amount})`);
    showToast(`Saved ${item} (${fmtMoney(amount)}) to GitHub`);
  } catch (err) {
    showToast(err.message);
  }
}

/* -------------------- View 2: Monthly Log -------------------- */

function loadMonthView() {
  const yr = state.curYear;
  const mo = state.curMonth;
  $("select-month").value = String(mo);
  $("select-year").value = String(yr);

  const q = $("m-filter-q").value.trim();
  const category = $("m-filter-cat").value;
  const is_recurring = $("m-filter-type").value;

  const data = queryExpenses({ year: yr, month: mo, q, category, is_recurring, limit: 1000 });
  const prevData = queryExpenses({ year: yr - 1, month: mo, limit: 1000 });

  state.monthItems = data.items;
  $("m-total").textContent = fmtMoney(data.total);
  $("m-count").textContent = `${data.count} entries`;
  $("m-fixed").textContent = fmtMoney(data.recurring_total);
  const pct = data.total > 0 ? Math.round((data.recurring_total / data.total) * 100) : 0;
  $("m-fixed-pct").textContent = `${pct}% of month`;
  $("m-daily").textContent = fmtMoney(data.daily_total);

  const now = new Date();
  let daysElapsed = new Date(yr, mo, 0).getDate();
  if (yr === now.getFullYear() && mo === now.getMonth() + 1) {
    daysElapsed = Math.max(1, now.getDate());
  }
  $("m-daily-avg").textContent = `${fmtMoney(data.daily_total / daysElapsed)} / day`;

  const diffEl = $("m-yoy-diff");
  diffEl.classList.remove("accent-emerald", "accent-red");
  if (prevData.total > 0) {
    const diff = data.total - prevData.total;
    const sign = diff > 0 ? "+" : "";
    diffEl.textContent = `${sign}${fmtWhole(diff)}`;
    diffEl.classList.add(diff > 0 ? "accent-red" : "accent-emerald");
    $("m-yoy-prev").textContent = `${MONTHS_SHORT[mo - 1]} ${yr - 1} was ${fmtWhole(prevData.total)}`;
  } else {
    diffEl.textContent = "—";
    $("m-yoy-prev").textContent = `No data for ${MONTHS_SHORT[mo - 1]} ${yr - 1}`;
  }

  renderMonthEntries(data.items);
}

function renderMonthEntries(items) {
  const wrap = $("month-entries");
  if (!items.length) {
    wrap.innerHTML = `<div class="empty-state">No expenses match your filter for ${MONTHS[state.curMonth - 1]} ${state.curYear}.</div>`;
    return;
  }

  const groups = new Map();
  for (const tx of items) {
    if (!groups.has(tx.expense_date)) groups.set(tx.expense_date, []);
    groups.get(tx.expense_date).push(tx);
  }

  let html = "";
  for (const [dt, list] of groups.entries()) {
    const daySum = list.reduce((a, b) => a + Number(b.amount), 0);
    const [y, m, d] = dt.split("-").map(Number);
    const label = new Date(y, m - 1, d).toLocaleDateString("en-US", {
      weekday: "short", month: "short", day: "numeric", year: "numeric",
    });
    html += `
      <div class="day-group">
        <div class="day-group-hdr">
          <span>${esc(label)}</span>
          <span>${fmtMoney(daySum)}</span>
        </div>
        <div class="tx-list">${list.map(renderTxRow).join("")}</div>
      </div>
    `;
  }
  wrap.innerHTML = html;
  bindTxRowClicks(wrap, items);
}

/* -------------------- View 3: Trends & YoY -------------------- */

function loadTrendsView() {
  const matrix = {};
  let allTotal = 0;
  let allCount = 0;

  for (const e of state.db.expenses) {
    const yr = Number(e.expense_date.slice(0, 4));
    const mo = Number(e.expense_date.slice(5, 7));
    if (!yr || !mo) continue;
    if (!matrix[yr]) {
      matrix[yr] = { year: yr, months: {}, total: 0, count: 0 };
      for (let m = 1; m <= 12; m++) matrix[yr].months[m] = 0;
    }
    matrix[yr].months[mo] += Number(e.amount);
    matrix[yr].total += Number(e.amount);
    matrix[yr].count += 1;
    allTotal += Number(e.amount);
    allCount += 1;
  }

  const years = Object.values(matrix).sort((a, b) => a.year - b.year);
  const miscByYear = {};
  for (const m of state.db.misc_expenses || []) {
    miscByYear[m.year] = (miscByYear[m.year] || 0) + Number(m.amount);
  }
  for (const y of years) {
    const active = Object.values(y.months).filter((v) => v > 0).length || 1;
    y.avg_monthly = y.total / active;
    y.extra = miscByYear[y.year] || 0;
  }

  renderYoYMatrix({ years, all_time_total: allTotal, all_time_count: allCount });
  renderMiscExpensesSection();
  renderAnnualChart(years);
  loadYearBreakdown($("trends-year-select").value);
}

function renderYoYMatrix(yoy) {
  $("yoy-alltime-kpi").innerHTML = `
    <strong>${fmtWhole(yoy.all_time_total)}</strong>
    <span>${yoy.all_time_count.toLocaleString()} entries across ${yoy.years.length} years</span>
  `;

  const years = yoy.years;
  let html = `<thead><tr><th>Month</th>${years.map((y) => `<th>${y.year}</th>`).join("")}</tr></thead><tbody>`;
  for (let m = 1; m <= 12; m++) {
    html += `<tr><td>${MONTHS_SHORT[m - 1]}</td>`;
    for (const y of years) {
      const val = y.months[m] || 0;
      html += `<td class="yoy-cell" data-year="${y.year}" data-month="${m}">${val > 0 ? fmtWhole(val) : "—"}</td>`;
    }
    html += `</tr>`;
  }
  html += `<tr class="yoy-total-row"><td>12 Months</td>${years.map((y) => `<td>${fmtWhole(y.total)}</td>`).join("")}</tr>`;
  html += `<tr class="yoy-avg-row"><td>Monthly Avg</td>${years.map((y) => `<td>${fmtWhole(y.avg_monthly)}</td>`).join("")}</tr>`;
  html += `<tr class="yoy-total-row" style="color:#b45309;background:#fffbeb;"><td>Extra / Misc</td>${years.map((y) => `<td>${y.extra > 0 ? fmtWhole(y.extra) : "—"}</td>`).join("")}</tr>`;
  html += `<tr class="yoy-total-row" style="background:#ecfdf5;color:#065f46;"><td>12Mo + Extra</td>${years.map((y) => `<td>${fmtWhole(y.total + (y.extra || 0))}</td>`).join("")}</tr>`;
  html += `</tbody>`;

  const tbl = $("yoy-table");
  tbl.innerHTML = html;
  tbl.querySelectorAll(".yoy-cell").forEach((cell) => {
    cell.addEventListener("click", () => {
      state.curYear = Number(cell.dataset.year);
      state.curMonth = Number(cell.dataset.month);
      switchView("month");
    });
  });
}

function renderMiscExpensesSection() {
  const list = state.db.misc_expenses || [];
  const totalMisc = list.reduce((a, b) => a + Number(b.amount), 0);
  if ($("misc-alltime-kpi")) {
    $("misc-alltime-kpi").innerHTML = `
      <strong>${fmtWhole(totalMisc)}</strong>
      <span>${list.length} extra items across all years</span>
    `;
  }
  if ($("misc-year") && !$("misc-year").value) {
    $("misc-year").value = String(new Date().getFullYear());
  }

  const byYear = new Map();
  for (const m of list) {
    if (!byYear.has(m.year)) byYear.set(m.year, []);
    byYear.get(m.year).push(m);
  }
  const sortedYears = [...byYear.keys()].sort((a, b) => a - b);
  const grid = $("misc-years-grid");
  if (!grid) return;

  if (!sortedYears.length) {
    grid.innerHTML = `<div class="empty-state">No yearly extra/misc expenses yet.</div>`;
    return;
  }

  const YEAR_HEADER_STYLES = {
    2016: "background:#334155;color:#fff;",
    2021: "background:#0f766e;color:#fff;",
    2022: "background:#ffff00;color:#0f172a;",
    2023: "background:#ffc000;color:#0f172a;",
    2024: "background:#2f5597;color:#fff;",
    2025: "background:#2f5597;color:#92d050;",
    2026: "background:#9e480e;color:#fff;",
    2027: "background:#e2e8f0;color:#0f172a;",
  };

  grid.innerHTML = sortedYears
    .map((yr) => {
      const items = byYear.get(yr);
      const yrSum = items.reduce((a, b) => a + Number(b.amount), 0);
      const hdrStyle = YEAR_HEADER_STYLES[yr] || "background:#1e293b;color:#fff;";
      return `
        <div style="border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;background:#fff;display:flex;flex-direction:column;">
          <div style="${hdrStyle}display:flex;justify-content:space-between;align-items:center;padding:8px 11px;font-weight:700;font-size:0.92rem;">
            <span>${yr} Expense</span>
            <span>${fmtWhole(yrSum)}</span>
          </div>
          <div style="display:flex;flex-direction:column;divide-y:1px solid #e2e8f0;flex:1;">
            ${items
              .map(
                (it) => `
                <div class="misc-item-row" data-mid="${it.id}" style="display:flex;justify-content:space-between;align-items:center;font-size:0.86rem;padding:6px 10px;border-bottom:1px solid #f1f5f9;cursor:pointer;" title="Click to edit or delete">
                  <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-right:8px;">${esc(it.item)}</span>
                  <strong>${fmtWhole(it.amount)}</strong>
                </div>`
              )
              .join("")}
          </div>
        </div>
      `;
    })
    .join("");

  grid.querySelectorAll(".misc-item-row").forEach((row) => {
    row.addEventListener("click", async () => {
      const mid = Number(row.dataset.mid);
      const itemObj = (state.db.misc_expenses || []).find((x) => Number(x.id) === mid);
      if (!itemObj) return;
      if (!confirm(`Delete extra expense "${itemObj.item}" (${fmtMoney(itemObj.amount)}) from ${itemObj.year}?`)) return;
      state.db.misc_expenses = state.db.misc_expenses.filter((x) => Number(x.id) !== mid);
      loadTrendsView();
      try {
        await saveDatabaseToGitHub(`Delete extra expense ${itemObj.item}`);
        showToast("Deleted extra expense & synced");
      } catch (err) {
        showToast(err.message);
      }
    });
  });
}

function renderAnnualChart(years) {
  const maxVal = Math.max(...years.map((y) => y.total), 1);
  const el = $("annual-chart");
  el.innerHTML = `<div class="annual-bars">
    ${years
      .map((y) => {
        const pct = Math.max(6, Math.round((y.total / maxVal) * 100));
        return `
          <div class="bar-col" data-year="${y.year}" title="${y.year}: ${fmtMoney(y.total)}">
            <div class="bar-val">$${(y.total / 1000).toFixed(1)}k</div>
            <div class="bar-fill" style="height:${pct}%"></div>
            <div class="bar-yr">${y.year}</div>
          </div>
        `;
      })
      .join("")}
  </div>`;

  el.querySelectorAll(".bar-col").forEach((col) => {
    col.addEventListener("click", () => {
      $("trends-year-select").value = col.dataset.year;
      loadYearBreakdown(col.dataset.year);
    });
  });
}

function loadYearBreakdown(year) {
  const prefix = year && year !== "all" ? `${year}-` : "";
  const catMap = new Map();
  const itemMap = new Map();
  let total = 0;

  for (const e of state.db.expenses) {
    if (prefix && !e.expense_date.startsWith(prefix)) continue;
    const amt = Number(e.amount);
    total += amt;

    const c = catMap.get(e.category) || { category: e.category, total: 0, count: 0 };
    c.total += amt;
    c.count += 1;
    catMap.set(e.category, c);

    const k = `${e.item.toLowerCase()}|${e.category}`;
    const it = itemMap.get(k) || { item: e.item, category: e.category, total: 0, count: 0 };
    it.total += amt;
    it.count += 1;
    itemMap.set(k, it);
  }

  const categories = [...catMap.values()].sort((a, b) => b.total - a.total);
  const topItems = [...itemMap.values()].sort((a, b) => b.total - a.total).slice(0, 15);
  const maxCat = Math.max(...categories.map((c) => c.total), 1);

  $("category-bars").innerHTML = categories
    .map((c) => {
      const pct = total > 0 ? ((c.total / total) * 100).toFixed(1) : "0.0";
      const barW = Math.max(3, Math.round((c.total / maxCat) * 100));
      const color = CATEGORY_COLORS[c.category] || "#64748b";
      return `
        <div class="cat-bar-row">
          <div class="cat-bar-top">
            <span>${esc(c.category)} <span class="muted-sm">(${c.count})</span></span>
            <span>${fmtWhole(c.total)} <span class="muted-sm">(${pct}%)</span></span>
          </div>
          <div class="cat-track">
            <div class="cat-fill" style="width:${barW}%;background:${color}"></div>
          </div>
        </div>
      `;
    })
    .join("") || `<div class="empty-state">No data for this period.</div>`;

  $("top-items-subtitle").textContent = year === "all" ? "All Time" : `${year} Total: ${fmtWhole(total)}`;
  $("top-items-list").innerHTML = topItems
    .map(
      (it) => `
      <div class="top-row">
        <div>
          <strong>${esc(it.item)}</strong>
          <span class="muted-sm">&middot; ${esc(it.category)} (${it.count}x)</span>
        </div>
        <strong>${fmtWhole(it.total)}</strong>
      </div>`
    )
    .join("") || `<div class="empty-state">No items yet.</div>`;
}

function handleGlobalSearch(e) {
  e.preventDefault();
  const q = $("global-search-input").value.trim().toLowerCase();
  const out = $("global-search-results");
  if (!q) { out.innerHTML = ""; return; }

  const matches = state.db.expenses
    .filter((x) => `${x.item} ${x.notes} ${x.category}`.toLowerCase().includes(q))
    .sort((a, b) => b.expense_date.localeCompare(a.expense_date));

  if (!matches.length) {
    out.innerHTML = `<div class="empty-state">No entries found matching "${esc(q)}".</div>`;
    return;
  }

  let total = 0;
  const byYr = new Map();
  for (const m of matches) {
    total += Number(m.amount);
    const yr = Number(m.expense_date.slice(0, 4));
    const yObj = byYr.get(yr) || { year: yr, total: 0, count: 0 };
    yObj.total += Number(m.amount);
    yObj.count += 1;
    byYr.set(yr, yObj);
  }
  const byYearList = [...byYr.values()].sort((a, b) => b.year - a.year);

  out.innerHTML = `
    <div style="margin-bottom:8px;">
      <strong>${matches.length.toLocaleString()} matches</strong> totaling
      <strong class="accent-emerald">${fmtMoney(total)}</strong> across ${byYearList.length} year(s)
    </div>
    <div class="search-year-pills">
      ${byYearList.map((y) => `<div class="year-pill"><span class="muted-sm">${y.year} (${y.count}x)</span><strong>${fmtWhole(y.total)}</strong></div>`).join("")}
    </div>
    <div class="tx-list" id="search-tx-list">${matches.slice(0, 60).map(renderTxRow).join("")}</div>
  `;
  bindTxRowClicks($("search-tx-list"), matches.slice(0, 60));
}

/* -------------------- View 4: Manage & Backup -------------------- */

function loadManageView() {
  const templates = [...state.db.recurring_templates].sort((a, b) => b.default_amount - a.default_amount);
  const listEl = $("recurring-list");
  if (!templates.length) {
    listEl.innerHTML = `<div class="empty-state">No recurring bills configured yet.</div>`;
    return;
  }
  const activeSum = templates.filter((t) => Number(t.active) === 1).reduce((a, b) => a + Number(b.default_amount), 0);

  listEl.innerHTML =
    `<div class="muted-sm" style="margin-bottom:8px;">Total monthly fixed bills: <strong>${fmtMoney(activeSum)}</strong></div>` +
    templates
      .map((t) => {
        const color = CATEGORY_COLORS[t.category] || "#64748b";
        return `
          <div class="tx-row" data-tid="${t.id}">
            <div class="tx-left">
              <span class="cat-dot" style="background:${color}"></span>
              <div>
                <div class="tx-item">${esc(t.item)}</div>
                <div class="tx-meta">${esc(t.category)} &middot; Day ${t.day_of_month}</div>
              </div>
            </div>
            <div class="tx-amt">${fmtMoney(t.default_amount)}</div>
          </div>
        `;
      })
      .join("");

  listEl.querySelectorAll(".tx-row").forEach((row) => {
    row.addEventListener("click", () => {
      const tpl = state.db.recurring_templates.find((x) => String(x.id) === row.dataset.tid);
      if (tpl) openTemplateModal(tpl);
    });
  });
}

/* -------------------- Modals: Edit / Delete Expense -------------------- */

function openEditModal(tx) {
  $("edit-id").value = tx.id;
  $("edit-amount").value = tx.amount;
  $("edit-date").value = tx.expense_date;
  $("edit-item").value = tx.item;
  $("edit-category").value = tx.category;
  $("edit-notes").value = tx.notes || "";
  $("edit-recurring").checked = Number(tx.is_recurring) === 1;
  $("edit-modal").classList.remove("hidden");
}

function closeEditModal() {
  $("edit-modal").classList.add("hidden");
}

async function handleSaveEdit(e) {
  e.preventDefault();
  const id = Number($("edit-id").value);
  const idx = state.db.expenses.findIndex((x) => Number(x.id) === id);
  if (idx === -1) return;

  state.db.expenses[idx] = {
    ...state.db.expenses[idx],
    amount: Math.round(parseFloat($("edit-amount").value) * 100) / 100,
    expense_date: $("edit-date").value,
    item: $("edit-item").value.trim(),
    category: $("edit-category").value,
    notes: $("edit-notes").value.trim(),
    is_recurring: $("edit-recurring").checked ? 1 : 0,
  };
  closeEditModal();
  refreshCurrentView();
  try {
    await saveDatabaseToGitHub(`Update ${state.db.expenses[idx].item}`);
    showToast("Saved changes to GitHub");
  } catch (err) {
    showToast(err.message);
  }
}

async function handleDeleteExpense() {
  const id = Number($("edit-id").value);
  if (!confirm("Delete this expense entry?")) return;
  state.db.expenses = state.db.expenses.filter((x) => Number(x.id) !== id);
  closeEditModal();
  refreshCurrentView();
  try {
    await saveDatabaseToGitHub("Delete expense entry");
    showToast("Deleted and synced to GitHub");
  } catch (err) {
    showToast(err.message);
  }
}

/* -------------------- Recurring Bill Helpers -------------------- */

function formatYearMonth(year, month) {
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}`;
}

function getPresentYearMonth(now = new Date()) {
  return formatYearMonth(now.getFullYear(), now.getMonth() + 1);
}

function normalizeItemName(name) {
  return String(name || "").trim().toLowerCase();
}

function roundCurrency(value) {
  return Math.round((Number(value) || 0) * 100) / 100;
}

function propagateRecurringBillAmount(db, { item, previousItem, category, amount, startYearMonth }) {
  const targetNames = new Set([normalizeItemName(item)]);
  if (previousItem) targetNames.add(normalizeItemName(previousItem));
  targetNames.delete("");
  if (!targetNames.size || !startYearMonth) return { updatedCount: 0, updatedMonths: [] };

  const roundedAmt = roundCurrency(amount);
  const updatedMonths = new Set();
  let updatedCount = 0;

  for (const exp of db.expenses || []) {
    if (Number(exp.is_recurring) !== 1) continue;
    const expYM = String(exp.expense_date || "").slice(0, 7);
    if (!expYM || expYM < startYearMonth) continue;
    if (!targetNames.has(normalizeItemName(exp.item))) continue;

    exp.amount = roundedAmt;
    if (item) exp.item = item;
    if (category) exp.category = category;
    updatedCount += 1;
    updatedMonths.add(expYM);
  }

  return { updatedCount, updatedMonths: [...updatedMonths].sort() };
}

function applyMonthlyBillsToDb(
  db,
  { year, month, selections, presentYearMonth = getPresentYearMonth(), nowIso = new Date().toISOString().slice(0, 19) }
) {
  const targetYM = formatYearMonth(year, month);
  const isPastMonth = targetYM < presentYearMonth;
  const effectiveStartYM = isPastMonth ? presentYearMonth : targetYM;
  const maxDay = new Date(year, month, 0).getDate();

  let inserted = 0;
  let updatedInTarget = 0;
  let updatedInOtherMonths = 0;
  let templatesUpdated = 0;
  let skippedPast = 0;

  for (const sel of selections || []) {
    if (!sel.checked) continue;
    const tpl = (db.recurring_templates || []).find((t) => Number(t.id) === Number(sel.templateId));
    if (!tpl) continue;

    const amt = roundCurrency(sel.amount);
    if (amt <= 0) continue;

    const amountChanged = amt !== roundCurrency(tpl.default_amount);
    const normName = normalizeItemName(tpl.item);
    const targetEntries = (db.expenses || []).filter(
      (e) =>
        Number(e.is_recurring) === 1 &&
        String(e.expense_date || "").slice(0, 7) === targetYM &&
        normalizeItemName(e.item) === normName
    );

    if (amountChanged) {
      tpl.default_amount = amt;
      templatesUpdated += 1;
      const prop = propagateRecurringBillAmount(db, {
        item: tpl.item,
        category: tpl.category,
        amount: amt,
        startYearMonth: effectiveStartYM,
      });
      const updatedTargetInProp = !isPastMonth ? targetEntries.length : 0;
      updatedInTarget += updatedTargetInProp;
      updatedInOtherMonths += Math.max(0, prop.updatedCount - updatedTargetInProp);
    }

    if (isPastMonth) {
      if (!amountChanged) skippedPast += 1;
      continue;
    }

    if (targetEntries.length > 0) {
      if (!amountChanged) {
        for (const entry of targetEntries) {
          entry.amount = amt;
          entry.category = tpl.category;
          updatedInTarget += 1;
        }
      }
    } else {
      const day = Math.max(1, Math.min(maxDay, Number(tpl.day_of_month || 1)));
      const dt = `${targetYM}-${String(day).padStart(2, "0")}`;
      db.expenses.push({
        id: db.next_id++,
        expense_date: dt,
        item: tpl.item,
        category: tpl.category,
        amount: amt,
        is_recurring: 1,
        notes: "",
        created_at: nowIso,
      });
      inserted += 1;
    }
  }

  return {
    inserted,
    updatedInTarget,
    updatedInOtherMonths,
    templatesUpdated,
    skippedPast,
    isPastMonth,
    totalAffected: inserted + updatedInTarget + updatedInOtherMonths + templatesUpdated,
  };
}

function saveRecurringTemplateInDb(
  db,
  { id, item, default_amount, category, day_of_month, presentYearMonth = getPresentYearMonth() }
) {
  const numId = Number(id || 0);
  const existingIdx = numId ? (db.recurring_templates || []).findIndex((t) => Number(t.id) === numId) : -1;
  const existingTpl = existingIdx !== -1 ? db.recurring_templates[existingIdx] : null;

  const entry = {
    id: numId || db.next_template_id++,
    item: String(item || "").trim(),
    default_amount: roundCurrency(default_amount),
    category: String(category || "Bills & Subscriptions"),
    day_of_month: parseInt(day_of_month, 10) || 1,
    active: existingTpl ? Number(existingTpl.active) : 1,
  };

  let updatedCount = 0;
  let updatedMonths = [];

  if (existingTpl) {
    const amountChanged = entry.default_amount !== roundCurrency(existingTpl.default_amount);
    const nameChanged = normalizeItemName(entry.item) !== normalizeItemName(existingTpl.item);
    const categoryChanged = entry.category !== existingTpl.category;
    db.recurring_templates[existingIdx] = entry;

    if (amountChanged || nameChanged || categoryChanged) {
      const prop = propagateRecurringBillAmount(db, {
        item: entry.item,
        previousItem: existingTpl.item,
        category: entry.category,
        amount: entry.default_amount,
        startYearMonth: presentYearMonth,
      });
      updatedCount = prop.updatedCount;
      updatedMonths = prop.updatedMonths;
    }
  } else {
    db.recurring_templates.push(entry);
  }

  return { entry, updatedCount, updatedMonths };
}

/* -------------------- Modals: Apply Monthly Bills -------------------- */

function openApplyBillsModal() {
  const activeTemplates = state.db.recurring_templates
    .filter((t) => Number(t.active) === 1)
    .sort((a, b) => b.default_amount - a.default_amount);
  const targetYM = formatYearMonth(state.curYear, state.curMonth);
  const isPastMonth = targetYM < getPresentYearMonth();

  const existingByName = new Map();
  for (const exp of state.db.expenses) {
    if (Number(exp.is_recurring) !== 1) continue;
    if (String(exp.expense_date || "").slice(0, 7) !== targetYM) continue;
    const key = normalizeItemName(exp.item);
    if (!existingByName.has(key)) existingByName.set(key, exp);
  }

  $("apply-bills-title").textContent = `Apply Monthly Bills — ${MONTHS[state.curMonth - 1]} ${state.curYear}`;
  const subtitleEl = $("apply-bills-subtitle");
  if (subtitleEl) {
    subtitleEl.textContent = isPastMonth
      ? "Past months are not backfilled. Editing an amount here updates the default bill and present/future months only."
      : `Editing a bill amount updates its default and applies from ${MONTHS[state.curMonth - 1]} ${state.curYear} onward without duplicates.`;
  }

  const list = $("apply-bills-list");
  list.innerHTML = activeTemplates
    .map((t, idx) => {
      const existing = existingByName.get(normalizeItemName(t.item));
      const alreadyExists = Boolean(existing);
      const initialAmt = existing ? Number(existing.amount) : Number(t.default_amount);
      const checkedAttr = !alreadyExists && !isPastMonth ? "checked" : "";
      const metaStatus = alreadyExists
        ? " &middot; Already in this month"
        : isPastMonth
          ? " &middot; Past month (not backfilled)"
          : "";
      return `
        <div class="apply-row">
          <input type="checkbox" class="ab-check" data-idx="${idx}" ${checkedAttr} />
          <div>
            <strong>${esc(t.item)}</strong>
            <div class="muted-sm">${esc(t.category)}${metaStatus}</div>
          </div>
          <input type="number" step="0.01" class="ab-amt" data-idx="${idx}" data-initial="${initialAmt}" value="${initialAmt}" />
        </div>
      `;
    })
    .join("");

  const updateTotal = () => {
    let sum = 0;
    let cnt = 0;
    list.querySelectorAll(".ab-check").forEach((chk) => {
      if (chk.checked) {
        const amt = parseFloat(list.querySelector(`.ab-amt[data-idx="${chk.dataset.idx}"]`).value) || 0;
        sum += amt;
        cnt += 1;
      }
    });
    $("apply-bills-total").textContent = `${cnt} bills selected (${fmtMoney(sum)})`;
  };
  list.oninput = (ev) => {
    if (ev.target && ev.target.classList.contains("ab-amt")) {
      const idx = ev.target.dataset.idx;
      const initial = roundCurrency(ev.target.dataset.initial);
      const current = roundCurrency(ev.target.value);
      if (current > 0 && current !== initial) {
        const chk = list.querySelector(`.ab-check[data-idx="${idx}"]`);
        if (chk) chk.checked = true;
      }
    }
    updateTotal();
  };
  list.onchange = updateTotal;
  updateTotal();
  state._activeTemplatesForApply = activeTemplates;
  $("apply-bills-modal").classList.remove("hidden");
}

async function handleConfirmApplyBills() {
  const list = $("apply-bills-list");
  const activeTemplates = state._activeTemplatesForApply || [];
  const selections = [];

  list.querySelectorAll(".ab-check").forEach((chk) => {
    const idx = Number(chk.dataset.idx);
    const tpl = activeTemplates[idx];
    if (!tpl) return;
    const amtInput = list.querySelector(`.ab-amt[data-idx="${idx}"]`);
    selections.push({
      templateId: tpl.id,
      checked: chk.checked,
      amount: parseFloat(amtInput ? amtInput.value : 0) || 0,
    });
  });

  const result = applyMonthlyBillsToDb(state.db, {
    year: state.curYear,
    month: state.curMonth,
    selections,
  });

  if (!result.totalAffected) {
    if (result.isPastMonth && result.skippedPast > 0) {
      showToast("Past months are not backfilled — edit an amount to update present & future months");
    } else {
      showToast("No bills selected");
    }
    return;
  }

  $("apply-bills-modal").classList.add("hidden");
  refreshCurrentView();
  const updatedTotal = result.updatedInTarget + result.updatedInOtherMonths;
  const parts = [];
  if (result.inserted) parts.push(`${result.inserted} added`);
  if (updatedTotal) parts.push(`${updatedTotal} updated`);
  if (!parts.length && result.templatesUpdated) parts.push(`${result.templatesUpdated} defaults updated`);
  const summary = parts.join(", ");
  try {
    await saveDatabaseToGitHub(`Apply monthly bills (${summary}) for ${formatYearMonth(state.curYear, state.curMonth)}`);
    showToast(`Bills applied (${summary}) & synced`);
  } catch (err) {
    showToast(err.message);
  }
}

/* -------------------- Modals: Recurring Template -------------------- */

function openTemplateModal(tpl = null) {
  $("tpl-id").value = tpl ? tpl.id : "";
  $("tpl-modal-title").textContent = tpl ? "Edit Recurring Bill" : "New Recurring Bill";
  $("tpl-item").value = tpl ? tpl.item : "";
  $("tpl-amount").value = tpl ? tpl.default_amount : "";
  $("tpl-category").value = tpl ? tpl.category : "Bills & Subscriptions";
  $("tpl-day").value = tpl ? tpl.day_of_month : 1;
  $("delete-tpl-btn").classList.toggle("hidden", !tpl);
  $("template-modal").classList.remove("hidden");
}

async function handleSaveTemplate(e) {
  e.preventDefault();
  const { entry, updatedCount } = saveRecurringTemplateInDb(state.db, {
    id: Number($("tpl-id").value || 0),
    item: $("tpl-item").value.trim(),
    default_amount: parseFloat($("tpl-amount").value),
    category: $("tpl-category").value,
    day_of_month: parseInt($("tpl-day").value, 10) || 1,
  });
  $("template-modal").classList.add("hidden");
  refreshCurrentView();
  try {
    const commitMsg = updatedCount
      ? `Save recurring template ${entry.item} (updated ${updatedCount} present/future entries)`
      : `Save recurring template ${entry.item}`;
    await saveDatabaseToGitHub(commitMsg);
    showToast(
      updatedCount
        ? `Recurring bill saved & updated ${updatedCount} present/future entries`
        : "Recurring bill saved to GitHub"
    );
  } catch (err) {
    showToast(err.message);
  }
}

async function handleDeleteTemplate() {
  const id = Number($("tpl-id").value || 0);
  if (!id || !confirm("Delete this recurring bill template?")) return;
  state.db.recurring_templates = state.db.recurring_templates.filter((t) => Number(t.id) !== id);
  $("template-modal").classList.add("hidden");
  refreshCurrentView();
  await saveDatabaseToGitHub("Delete recurring template");
  showToast("Template deleted");
}

/* -------------------- Export & Restore -------------------- */

function downloadBlob(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function refreshCurrentView() {
  state.meta = buildMeta();
  if (state.activeView === "add") loadQuickAddSnapshot();
  if (state.activeView === "month") loadMonthView();
  if (state.activeView === "trends") loadTrendsView();
  if (state.activeView === "manage") loadManageView();
}

if (typeof document !== "undefined") {
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").classList.add("hidden");
    const btn = $("login-submit-btn");
    const pwdInput = $("login-password").value.trim();
    const rawTokInput = ($("gh-raw-token") && $("gh-raw-token").value.trim()) || "";
    const ownerInput = ($("gh-owner") && $("gh-owner").value.trim()) || "emamuthu";

    btn.disabled = true;
    btn.textContent = "Unlocking...";
    try {
      let resolvedToken = "";
      let resolvedOwner = ownerInput;

      if (rawTokInput) {
        resolvedToken = rawTokInput;
      } else if (pwdInput.startsWith("github_pat_") || pwdInput.startsWith("ghp_")) {
        resolvedToken = pwdInput;
      } else {
        // Decrypt ./auth_vault.json using the entered App Password
        const vRes = await fetch(`./auth_vault.json?t=${Date.now()}`);
        if (!vRes.ok) {
          throw new Error("Password vault not found. Use Advanced option below to sign in with your GitHub Token.");
        }
        const vault = await vRes.json();
        resolvedOwner = vault.owner || ownerInput;
        resolvedToken = await decryptTokenVault(vault, pwdInput);
      }

      state.owner = resolvedOwner;
      state.token = resolvedToken;
      localStorage.setItem(STORAGE_OWNER_KEY, state.owner);
      localStorage.setItem(STORAGE_TOKEN_KEY, state.token);
      $("login-password").value = "";
      if ($("gh-raw-token")) $("gh-raw-token").value = "";
      await boot();
    } catch (err) {
      $("login-error").textContent = err.message;
      $("login-error").classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock Expenses";
    }
  });

  if ($("toggle-advanced-auth")) {
    $("toggle-advanced-auth").addEventListener("click", () => {
      const box = $("advanced-token-fields");
      box.classList.toggle("hidden");
      $("login-password").required = box.classList.contains("hidden");
    });
  }

  if ($("change-password-form")) {
    $("change-password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const newPwd = $("new-app-password").value.trim();
      const statusEl = $("change-password-status");
      if (newPwd.length < 4) {
        showToast("Password should be at least 4 characters");
        return;
      }
      statusEl.textContent = "Encrypting and saving new password to GitHub...";
      try {
        const vault = await encryptTokenVault(state.token, newPwd, state.owner);
        await saveEncryptedVaultToGitHub(vault);
        $("new-app-password").value = "";
        statusEl.innerHTML = `<span style="color:#047857;font-weight:700;">App password updated! You can now use this password on all your devices.</span>`;
        showToast("App password updated!");
      } catch (err) {
        statusEl.innerHTML = `<span style="color:#dc2626;font-weight:600;">Error: ${esc(err.message)}</span>`;
        showToast(err.message);
      }
    });
  }

  $("logout-btn").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_TOKEN_KEY);
    state.token = "";
    $("login-password").value = "";
    boot();
  });

  $("sync-now-btn").addEventListener("click", async () => {
    try {
      await fetchDatabaseFromGitHub();
      refreshCurrentView();
      showToast("Synced latest expenses from GitHub");
    } catch (err) {
      showToast(err.message);
    }
  });

  $("quick-add-form").addEventListener("submit", handleQuickAdd);
  $("jump-this-month").addEventListener("click", () => {
    const now = new Date();
    state.curYear = now.getFullYear();
    state.curMonth = now.getMonth() + 1;
    switchView("month");
  });

  $("prev-month-btn").addEventListener("click", () => {
    state.curMonth -= 1;
    if (state.curMonth < 1) { state.curMonth = 12; state.curYear -= 1; }
    loadMonthView();
  });
  $("next-month-btn").addEventListener("click", () => {
    state.curMonth += 1;
    if (state.curMonth > 12) { state.curMonth = 1; state.curYear += 1; }
    loadMonthView();
  });
  $("select-month").addEventListener("change", (e) => { state.curMonth = Number(e.target.value); loadMonthView(); });
  $("select-year").addEventListener("change", (e) => { state.curYear = Number(e.target.value); loadMonthView(); });
  $("m-filter-q").addEventListener("input", () => loadMonthView());
  $("m-filter-cat").addEventListener("change", () => loadMonthView());
  $("m-filter-type").addEventListener("change", () => loadMonthView());
  $("month-add-btn").addEventListener("click", () => {
    const y = state.curYear;
    const m = String(state.curMonth).padStart(2, "0");
    const today = todayISO();
    $("add-date").value = today.startsWith(`${y}-${m}`) ? today : `${y}-${m}-01`;
    switchView("add");
    $("add-amount").focus();
  });

  $("trends-year-select").addEventListener("change", (e) => loadYearBreakdown(e.target.value));
  $("global-search-form").addEventListener("submit", handleGlobalSearch);

  if ($("add-misc-form")) {
    $("add-misc-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const year = parseInt($("misc-year").value, 10) || new Date().getFullYear();
      const item = $("misc-item").value.trim();
      const amount = Math.round((parseFloat($("misc-amount").value) || 0) * 100) / 100;
      if (!item || !amount) return;
      if (!state.db.misc_expenses) state.db.misc_expenses = [];
      if (!state.db.next_misc_id) state.db.next_misc_id = state.db.misc_expenses.length + 1;
      state.db.misc_expenses.push({
        id: state.db.next_misc_id++,
        year,
        item,
        amount,
        notes: "",
      });
      $("misc-item").value = "";
      $("misc-amount").value = "";
      loadTrendsView();
      try {
        await saveDatabaseToGitHub(`Add ${year} extra expense: ${item} ($${amount})`);
        showToast(`Added ${item} (${fmtWhole(amount)}) to ${year} Extra`);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  $("edit-expense-form").addEventListener("submit", handleSaveEdit);
  $("delete-expense-btn").addEventListener("click", handleDeleteExpense);
  $("close-edit-modal").addEventListener("click", closeEditModal);
  $("cancel-edit-modal").addEventListener("click", closeEditModal);
  $("edit-modal").querySelector(".modal-backdrop").addEventListener("click", closeEditModal);

  $("open-apply-bills-btn").addEventListener("click", openApplyBillsModal);
  $("confirm-apply-bills").addEventListener("click", handleConfirmApplyBills);
  $("close-apply-modal").addEventListener("click", () => $("apply-bills-modal").classList.add("hidden"));
  $("cancel-apply-modal").addEventListener("click", () => $("apply-bills-modal").classList.add("hidden"));
  $("apply-bills-modal").querySelector(".modal-backdrop").addEventListener("click", () => $("apply-bills-modal").classList.add("hidden"));

  $("add-template-btn").addEventListener("click", () => openTemplateModal(null));
  $("template-form").addEventListener("submit", handleSaveTemplate);
  $("delete-tpl-btn").addEventListener("click", handleDeleteTemplate);
  $("close-tpl-modal").addEventListener("click", () => $("template-modal").classList.add("hidden"));
  $("cancel-tpl-modal").addEventListener("click", () => $("template-modal").classList.add("hidden"));
  $("template-modal").querySelector(".modal-backdrop").addEventListener("click", () => $("template-modal").classList.add("hidden"));

  $("download-json-btn").addEventListener("click", () => {
    downloadBlob(JSON.stringify(state.db, null, 2), `expenses_backup_${todayISO()}.json`, "application/json");
  });

  $("download-csv-btn").addEventListener("click", () => {
    const rows = [["Date", "Item", "Category", "Amount", "Type", "Notes"]];
    for (const r of state.db.expenses) {
      rows.push([
        r.expense_date,
        `"${String(r.item).replace(/"/g, '""')}"`,
        `"${String(r.category).replace(/"/g, '""')}"`,
        Number(r.amount).toFixed(2),
        Number(r.is_recurring) === 1 ? "Recurring" : "Daily",
        `"${String(r.notes || "").replace(/"/g, '""')}"`,
      ]);
    }
    downloadBlob(rows.map((r) => r.join(",")).join("\n"), `expenses_all_${todayISO()}.csv`, "text/csv");
  });

  $("import-json-btn").addEventListener("click", async () => {
    const file = $("import-json-file").files[0];
    if (!file) { showToast("Select a JSON backup file first"); return; }
    if (!confirm("Replace cloud database with this backup file?")) return;
    const text = await file.text();
    const parsed = JSON.parse(text);
    if (!Array.isArray(parsed.expenses)) { showToast("Invalid backup JSON"); return; }
    state.db.expenses = parsed.expenses.map((r, i) => ({
      id: Number(r.id || i + 1),
      expense_date: String(r.expense_date),
      item: String(r.item),
      category: String(r.category || guessCategory(r.item)),
      amount: Number(r.amount),
      is_recurring: Number(r.is_recurring ? 1 : 0),
      notes: String(r.notes || ""),
      created_at: String(r.created_at || ""),
    }));
    state.db.next_id = state.db.expenses.reduce((m, r) => Math.max(m, r.id), 0) + 1;
    await saveDatabaseToGitHub(`Restore ${state.db.expenses.length} records from backup`);
    initAppData();
    loadManageView();
    showToast(`Restored & synced ${state.db.expenses.length.toLocaleString()} records!`);
  });

  boot();
});
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    formatYearMonth,
    getPresentYearMonth,
    normalizeItemName,
    roundCurrency,
    propagateRecurringBillAmount,
    applyMonthlyBillsToDb,
    saveRecurringTemplateInDb,
  };
}
