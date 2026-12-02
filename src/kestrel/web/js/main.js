import { h, replace, debounce, icon } from "./dom.js";
import { api, setCsrf, signal } from "./api.js";
import * as theme from "./theme.js";
import { bus, startLive, stopLive } from "./live.js";
import { brandMark } from "./brand.js";
import { button } from "./parts.js";
import { actionText, errorMessage, isTyping } from "./logic.js";
import { createQueue } from "./views/queue.js";
import { createCase } from "./views/case.js";
import { createOverview } from "./views/overview.js";
import { createOps } from "./views/ops.js";
import { createLab } from "./views/lab.js";
import { createAudit } from "./views/audit.js";
import { createLogin } from "./views/login.js";

theme.init();

const PAGES = [
  { key: "queue", label: "Queue", icon: "queue", key_hint: "1" },
  { key: "overview", label: "Overview", icon: "overview", key_hint: "2" },
  { key: "ops", label: "Operations", icon: "operations", key_hint: "3" },
  { key: "lab", label: "Scenario lab", icon: "lab", key_hint: "4" },
  { key: "audit", label: "Audit log", icon: "audit", key_hint: "5" },
];

const root = document.getElementById("root");
let user = null;
let booted = false;
let stats = null;
const rules = new Map();

const toasts = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
function toast(text, { kind = "info" } = {}) {
  const node = h("div", { class: `toast toast-${kind}` }, text);
  node.addEventListener("click", () => node.remove());
  toasts.append(node);
  while (toasts.children.length > 3) toasts.firstElementChild.remove();
  setTimeout(() => node.remove(), kind === "error" ? 8000 : 5000);
}

const login = createLogin(async (me) => {
  user = me;
  login.hide();
  await boot();
});

// ---- shell ------------------------------------------------------------------------------
let ctx;
let queue, caseView, overview, ops, lab, audit;
let shell, liveLabel, liveBox, badge, navButtons;

async function refreshStats() {
  stats = await api.get("/api/stats");
  if (queue) queue.renderState();
  if (badge) {
    badge.textContent = stats.alerts.needs_decision ? String(stats.alerts.needs_decision) : "";
    badge.hidden = !stats.alerts.needs_decision;
  }
  const n = stats.alerts.needs_decision;
  if (!document.title.startsWith("(") || n) document.title = `${n ? `(${n}) ` : ""}Kestrel`;
  return stats;
}

function buildShell() {
  const dialog = h("dialog", { class: "help", "aria-labelledby": "help-title" },
    h("h2", { id: "help-title" }, "Keyboard shortcuts"),
    h("dl", { class: "keys" },
      ...[["J or K", "Next or previous alert"], ["A", "Approve the proposed response"], ["R", "Reject the proposed response"], ["Esc", "Cancel a decision, or go back"], ["/", "Search alerts"], ["1 to 5", "Switch page"], ["T", "Switch between light and dark"], ["?", "Show this list"]]
        .map(([k, v]) => h("div", null, h("dt", null, h("kbd", null, k)), h("dd", null, v)))),
    button("Close", { variant: "primary", onclick: () => dialog.close() }),
  );
  badge = h("span", { class: "nav-badge", hidden: true });
  navButtons = new Map();
  const nav = h("nav", { class: "rail", "aria-label": "Main" },
    h("a", { class: "brand", href: "#/queue", "aria-label": "Kestrel, go to the queue" }, brandMark(26), h("span", { class: "brand-word" }, "Kestrel")),
    h("ul", { class: "nav" }, PAGES.map((p) => {
      const a = h("a", { class: "nav-link", href: `#/${p.key}`, title: `${p.label} (${p.key_hint})` }, icon(p.icon), h("span", null, p.label), p.key === "queue" ? badge : null);
      navButtons.set(p.key, a);
      return h("li", null, a);
    })),
    h("div", { class: "rail-foot" },
      (liveBox = h("div", { class: "live", "data-state": "connecting", role: "status" }, h("span", { class: "hover-dot", "aria-hidden": "true" }), (liveLabel = h("span", null, "Connecting")))),
      h("button", { class: "icon-btn", type: "button", "aria-label": "Switch between light and dark", title: "Switch theme (T)", onclick: theme.toggle }, icon("sun"), icon("moon")),
      h("button", { class: "icon-btn", type: "button", "aria-label": "Keyboard shortcuts", title: "Keyboard shortcuts (?)", onclick: () => dialog.showModal() }, icon("help")),
      h("div", { class: "who" }, h("span", { class: "who-name" }, user.username), h("button", { class: "link-btn", type: "button", onclick: signOut }, "Sign out")),
    ),
  );
  const queueView = h("div", { class: "queue-view" }, queue.el, caseView.el);
  const main = h("main", { class: "main", id: "main", tabindex: -1 }, queueView, overview.el, ops.el, lab.el, audit.el);
  shell = h("div", { class: "shell", "data-route": "queue", "data-has-case": "false" }, nav, main);
  replace(root, shell, toasts, dialog);
  return { queueView };
}

function setLive(state) {
  if (!liveBox) return;
  liveBox.dataset.state = state;
  liveLabel.textContent = { live: "Live", connecting: "Connecting", offline: "Reconnecting" }[state];
}

const pages = () => ({ overview: overview.el, ops: ops.el, lab: lab.el, audit: audit.el });

function route() {
  if (!booted) return;
  const m = location.hash.match(/^#\/(queue|overview|ops|lab|audit)(?:\/(\d+))?\/?$/);
  if (!m) {
    location.replace("#/queue");
    return;
  }
  const [, name, arg] = m;
  const id = arg ? Number(arg) : null;
  shell.dataset.route = name;
  shell.dataset.hasCase = String(Boolean(id));
  for (const [key, a] of navButtons) a.setAttribute("aria-current", key === name ? "page" : "false");
  const queueView = shell.querySelector(".queue-view");
  queueView.hidden = name !== "queue";
  for (const [key, el] of Object.entries(pages())) el.hidden = key !== name;
  ops.stop();
  if (name === "queue") {
    queue.setSelected(id);
    if (id) caseView.load(id);
    else {
      caseView.reset();
      document.title = stats && stats.alerts.needs_decision ? `(${stats.alerts.needs_decision}) Kestrel` : "Kestrel";
    }
    return;
  }
  document.title = `${PAGES.find((p) => p.key === name).label} - Kestrel`;
  if (name === "overview") overview.load();
  else if (name === "ops") ops.start();
  else if (name === "lab") lab.load();
  else if (name === "audit") audit.load();
  const heading = pages()[name].querySelector("h1");
  if (heading) {
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }
}

function navigate(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

async function signOut() {
  try { await api.post("/api/auth/logout"); } catch { /* the session may already be gone */ }
  endSession();
}

function endSession(message) {
  stopLive();
  ops && ops.stop();
  booted = false;
  user = null;
  setCsrf("");
  caseView.reset();
  replace(root);
  history.replaceState(null, "", location.pathname);
  login.show(message);
  root.append(login.el);
  document.title = "Sign in - Kestrel";
}

signal.addEventListener("signed-out", () => {
  if (booted) endSession("Your session ended. Sign in again.");
});

// ---- live changes -----------------------------------------------------------------------
const refreshQueue = debounce(() => queue && queue.reload(), 300);
const refreshStatsSoon = debounce(() => refreshStats().then(() => !overview.el.hidden && overview.load()).catch(() => {}), 600);

async function announceExecuted(alertId) {
  try {
    const a = await api.get(`/api/alerts/${alertId}`);
    if (a.action_detail && a.action_detail.state === "executed") toast(`Done: ${actionText(a.action_detail.kind, a.action_detail.target)}.`, { kind: "ok" });
  } catch { /* the toast is a courtesy */ }
}

bus.addEventListener("change", (e) => {
  const c = e.detail;
  if (c.topic === "alert") {
    refreshQueue();
    refreshStatsSoon();
    if (caseView.id === c.alert_id) caseView.refresh();
    if (c.event === "executed") announceExecuted(c.alert_id);
  } else if (c.topic === "ingest" || c.topic === "rule_error") {
    refreshStatsSoon();
  }
});
bus.addEventListener("state", (e) => setLive(e.detail));
bus.addEventListener("resync", () => {
  queue.load({ reset: true });
  refreshStats().catch(() => {});
  caseView.refresh();
});
bus.addEventListener("signed-out", () => endSession("Your session ended. Sign in again."));
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && booted) {
    queue.reload();
    refreshStats().catch(() => {});
    caseView.refresh();
  }
});

// ---- keyboard ---------------------------------------------------------------------------
document.addEventListener("keydown", (e) => {
  if (!booted || e.ctrlKey || e.metaKey || e.altKey) return;
  if (isTyping(e.target)) {
    if (e.key === "Escape" && e.target.type === "search") e.target.blur();
    return;
  }
  const dialog = document.querySelector("dialog.help");
  if (dialog && dialog.open) return;
  const inQueue = shell.dataset.route === "queue";
  switch (e.key) {
    case "j": if (inQueue) queue.move(1); break;
    case "k": if (inQueue) queue.move(-1); break;
    case "a": if (inQueue) caseView.approve(); break;
    case "r": if (inQueue) caseView.reject(); break;
    case "/": if (inQueue) { e.preventDefault(); queue.focusSearch(); } break;
    case "t": theme.toggle(); break;
    case "?": dialog && dialog.showModal(); break;
    case "Escape":
      if (inQueue) {
        if (caseView.id !== null) {
          caseView.cancel();
          if (matchMedia("(max-width: 1000px)").matches) navigate("#/queue");
        }
      }
      break;
    default: {
      const page = PAGES.find((p) => p.key_hint === e.key);
      if (page) navigate(`#/${page.key}`);
    }
  }
});

// ---- boot -------------------------------------------------------------------------------
ctx = {
  rules,
  user: () => user,
  stats: () => stats,
  toast,
  navigate,
  refreshStats,
  afterDecision: async (id) => {
    const moved = await queue.advance(id);
    await refreshStats().catch(() => {});
    if (moved) toast("Opened the next alert.", { kind: "info" });
  },
};
queue = createQueue(ctx);
caseView = createCase(ctx);
overview = createOverview(ctx);
ops = createOps(ctx);
lab = createLab(ctx);
audit = createAudit(ctx);

async function boot() {
  try {
    const list = await api.get("/api/rules");
    rules.clear();
    for (const r of list.rules) rules.set(r.id, r);
    buildShell();
    booted = true;
    await Promise.all([queue.load({ reset: true }), refreshStats().catch(() => {})]);
    route();
    startLive(async () => {
      try {
        const now = await api.get("/api/auth/session");
        if (now.authenticated) return true;
      } catch { return true; }
      endSession("Your session ended. Sign in again.");
      return false;
    });
  } catch (err) {
    replace(root, h("main", { class: "login" }, h("div", { class: "login-form" }, h("p", { class: "form-error" }, errorMessage(err)), button("Try again", { variant: "primary", onclick: () => location.reload() }))));
  }
}

window.addEventListener("hashchange", route);
setInterval(() => queue && booted && queue.tick(), 30000);

(async () => {
  root.append(login.el);
  try {
    const me = await api.get("/api/auth/session");
    if (!me.authenticated) throw new Error("signed out");
    setCsrf(me.csrf);
    user = me;
    await boot();
  } catch {
    login.show();
    document.title = "Sign in - Kestrel";
  }
})();
