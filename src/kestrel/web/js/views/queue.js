import { h, replace, reconcile, debounce } from "../dom.js";
import { api } from "../api.js";
import { severityBars, verdictChip, stageChip, mono, emptyState, button } from "../parts.js";
import { actionText, ago, errorMessage, nextIndex, queueFilterQuery, stage } from "../logic.js";

const TABS = [
  { key: "needs_decision", label: "Needs decision", count: (s) => s.alerts.needs_decision },
  { key: "pending", label: "Analysing", count: (s) => s.alerts.pending },
  { key: "decided", label: "Decided", count: (s) => s.alerts.approved + s.alerts.rejected },
  { key: "all", label: "All", count: (s) => s.alerts.total },
];

export function createQueue(ctx) {
  const filters = { status: "needs_decision", severity: "", q: "" };
  let alerts = [];
  let nextBefore = null;
  let loadedOnce = false;
  let selected = null;
  let token = 0;

  const tabButtons = new Map();
  const tabs = h("div", { class: "tabs", role: "group", "aria-label": "Filter by state" }, TABS.map((t) => {
    const count = h("span", { class: "tab-count" });
    const b = h("button", { type: "button", class: "tab", "aria-pressed": String(t.key === filters.status), onclick: () => setStatus(t.key) }, t.label, count);
    tabButtons.set(t.key, { b, count, def: t });
    return b;
  }));
  const search = h("input", { class: "input", type: "search", placeholder: "Search alerts", "aria-label": "Search alerts", autocomplete: "off", spellcheck: "false" });
  const severity = h("select", { class: "input select", "aria-label": "Filter by severity" },
    h("option", { value: "" }, "Any severity"),
    ["critical", "high", "medium", "low"].map((v) => h("option", { value: v }, v.charAt(0).toUpperCase() + v.slice(1))));
  const list = h("ul", { class: "list", "aria-label": "Alerts" });
  const more = h("div", { class: "list-more" });
  const status = h("p", { class: "sr-only", role: "status", "aria-live": "polite" });
  const el = h("section", { class: "list-pane", "aria-label": "Alert queue" },
    h("div", { class: "list-head" }, tabs, h("div", { class: "filters" }, search, severity)),
    h("div", { class: "list-scroll" }, list, more),
    status,
  );

  const reloadSoon = debounce(() => load({ reset: true }), 250);
  search.addEventListener("input", () => {
    filters.q = search.value;
    reloadSoon();
  });
  severity.addEventListener("change", () => {
    filters.severity = severity.value;
    load({ reset: true });
  });

  function setStatus(key) {
    filters.status = key;
    for (const [k, t] of tabButtons) t.b.setAttribute("aria-pressed", String(k === key));
    load({ reset: true });
  }

  function createRow(alert) {
    const a = h("a", { class: "row", href: `#/queue/${alert.id}` });
    const li = h("li", { class: "row-item" }, a);
    update(li, alert);
    return li;
  }

  function update(li, alert) {
    const a = li.firstElementChild;
    const st = stage(alert);
    const sig = [alert.title, alert.severity, alert.status, alert.triage_state, alert.verdict && alert.verdict.verdict, alert.action && alert.action.state, alert.action && alert.action.kind, alert.action && alert.action.target, alert.updated_at].join("|");
    a.setAttribute("aria-current", String(alert.id === selected));
    li.dataset.stage = st.key;
    const time = li.querySelector(".row-time");
    if (time) time.textContent = ago(Date.parse(alert.last_event_ts));
    if (li.dataset.sig === sig) return;
    li.dataset.sig = sig;
    const act = alert.action;
    replace(a,
      h("div", { class: "row-top" }, severityBars(alert.severity), mono(alert.rule_id, "row-rule"), h("span", { class: "row-time" }, ago(Date.parse(alert.last_event_ts)))),
      h("div", { class: "row-title" }, alert.title),
      h("div", { class: "row-bottom" },
        alert.verdict && alert.status !== "new" ? verdictChip(alert.verdict.verdict) : null,
        stageChip(alert),
        act && alert.status === "triaged" ? h("span", { class: "row-action" }, actionText(act.kind, act.target)) : null,
      ),
    );
  }

  function renderState() {
    for (const { count, def } of tabButtons.values()) {
      const stats = ctx.stats();
      count.textContent = stats ? String(def.count(stats)) : "";
    }
    if (!alerts.length && loadedOnce) {
      const hint = {
        needs_decision: "New alerts appear here once analysis finishes.",
        pending: "Alerts being analysed show up here.",
        decided: "Approved and rejected alerts collect here.",
        all: "No alert has been raised yet. Send logs to the ingest endpoint or run a scenario in the lab.",
      }[filters.status];
      const searching = filters.q.trim() || filters.severity;
      replace(more, emptyState(searching ? "No alerts match these filters" : filters.status === "needs_decision" ? "Nothing is waiting for you" : "Nothing to show", searching ? "Clear the search or the severity filter." : hint));
      return;
    }
    replace(more, nextBefore ? button("Show older alerts", { onclick: () => load({ older: true }) }) : null);
  }

  async function load({ reset = false, older = false } = {}) {
    const mine = ++token;
    const limit = older ? 50 : Math.min(100, Math.max(50, alerts.length));
    const query = queueFilterQuery({ ...filters, before: older ? nextBefore : null, limit });
    try {
      const data = await api.get(`/api/alerts?${query}`);
      if (mine !== token) return;
      const previous = new Set(alerts.map((a) => a.id));
      alerts = older ? [...alerts, ...data.alerts] : data.alerts;
      nextBefore = data.next_before;
      const created = reconcile(list, alerts, (a) => a.id, createRow, update);
      if (loadedOnce) for (const node of created) {
        if (!previous.has(Number(node.dataset.key))) {
          node.classList.add("fresh");
          setTimeout(() => node.classList.remove("fresh"), 2800);
        }
      }
      loadedOnce = true;
      renderState();
      status.textContent = `${alerts.length} alerts shown`;
      el.dataset.error = "false";
    } catch (err) {
      if (mine !== token) return;
      el.dataset.error = "true";
      replace(more, emptyState("Could not load alerts", errorMessage(err), button("Try again", { onclick: () => load({ reset: true }) })));
    }
    if (reset) list.parentElement.scrollTop = 0;
  }

  return {
    el,
    load,
    reload: () => load({}),
    setSelected(id) {
      selected = id;
      for (const li of list.children) li.firstElementChild.setAttribute("aria-current", String(Number(li.dataset.key) === id));
      const current = list.querySelector('[aria-current="true"]');
      if (current) current.scrollIntoView({ block: "nearest" });
    },
    focusSearch() {
      search.focus();
      search.select();
    },
    move(delta) {
      const idx = alerts.findIndex((a) => a.id === selected);
      const next = nextIndex(idx, alerts.length, delta);
      if (next >= 0) ctx.navigate(`#/queue/${alerts[next].id}`);
    },
    // After a decision, open the alert that took the decided one's place.
    advance(decidedId) {
      const idx = alerts.findIndex((a) => a.id === decidedId);
      return load({}).then(() => {
        if (filters.status !== "needs_decision" || !alerts.length) return false;
        if (alerts.some((a) => a.id === decidedId)) return false;
        const pick = alerts[Math.min(Math.max(idx, 0), alerts.length - 1)];
        ctx.navigate(`#/queue/${pick.id}`);
        return true;
      });
    },
    renderState,
    ids: () => alerts.map((a) => a.id),
    tick() {
      for (const li of list.children) {
        const alert = alerts.find((a) => a.id === Number(li.dataset.key));
        const time = li.querySelector(".row-time");
        if (alert && time) time.textContent = ago(Date.parse(alert.last_event_ts));
      }
    },
  };
}
