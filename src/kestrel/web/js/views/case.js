import { h, replace } from "../dom.js";
import { api } from "../api.js";
import { createTimeline } from "../timeline.js";
import { severityBars, verdictChip, stageChip, mono, emptyState, button } from "../parts.js";
import {
  ACTION_EFFECT, AUDIT_LABEL, ENTITY_LABEL, actionText, ago, clock, contextValue, dateTime, duration,
  errorMessage, eventDetail, eventWho, humanKey, span, stage,
} from "../logic.js";

export function createCase(ctx) {
  const timeline = createTimeline({ onSelect: (id) => selectEvent(id, true) });
  const head = h("header", { class: "case-head" });
  const whenSection = h("section", { class: "block", "aria-labelledby": "h-when" }, h("h2", { id: "h-when" }, "What happened"), timeline.el);
  const analysis = h("section", { class: "block", "aria-labelledby": "h-analysis" });
  const evidence = h("section", { class: "block", "aria-labelledby": "h-evidence" });
  const details = h("section", { class: "block", "aria-labelledby": "h-details" });
  const related = h("section", { class: "block", "aria-labelledby": "h-related" });
  const history = h("section", { class: "block", "aria-labelledby": "h-history" });
  const body = h("div", { class: "case-body" }, head, whenSection, analysis, evidence, details, related, history);
  const scroll = h("div", { class: "case-scroll", tabindex: -1 }, body);
  const bar = h("div", { class: "decision-bar", role: "region", "aria-label": "Decision" });
  const emptyPane = h("div", { class: "case-empty" }, emptyState("No alert selected", "Choose an alert from the list to see the evidence and the proposed response. Use J and K to move through the list."));
  const backButton = button("Back to list", { class: "back-btn", onclick: () => ctx.navigate("#/queue") });
  const el = h("section", { class: "case-pane", "aria-label": "Alert details" }, backButton, emptyPane, scroll, bar);
  el.dataset.empty = "true";

  let detail = null;
  let currentId = null;
  let selectedEvent = null;
  let signature = "";
  // mode: idle | approve | reject. The draft survives refreshes of the same alert.
  let draft = { mode: "idle", note: "", sending: false };
  const rawCache = new Map();
  let token = 0;

  function reset() {
    detail = null;
    currentId = null;
    selectedEvent = null;
    signature = "";
    draft = { mode: "idle", note: "", sending: false };
    el.dataset.empty = "true";
  }

  async function load(id) {
    const mine = ++token;
    if (id !== currentId) {
      currentId = id;
      selectedEvent = null;
      draft = { mode: "idle", note: "", sending: false };
      signature = "";
    }
    try {
      const data = await api.get(`/api/alerts/${id}`);
      if (mine !== token) return;
      const fresh = !detail || detail.id !== data.id;
      detail = data;
      el.dataset.empty = "false";
      render(fresh);
      if (fresh) scroll.scrollTop = 0;
    } catch (err) {
      if (mine !== token) return;
      reset();
      replace(emptyPane, emptyState(err.status === 404 ? "That alert no longer exists" : "Could not load the alert", errorMessage(err)));
    }
  }

  function refresh() {
    if (currentId !== null) return load(currentId);
    return Promise.resolve();
  }

  // ---- sections ------------------------------------------------------------------------
  function renderHead(d) {
    const rule = ctx.rules.get(d.rule_id);
    const facts = Object.entries(d.entities || {}).map(([k, v]) => [ENTITY_LABEL[k] || humanKey(k), v]);
    replace(
      head,
      h("p", { class: "case-rule" }, mono(d.rule_id), " ", rule ? rule.name : "", rule && rule.attack.length ? h("span", { class: "techniques", title: "MITRE ATT&CK techniques" }, rule.attack.map((t) => mono(t, "tech"))) : null),
      h("h1", { class: "case-title" }, d.title),
      h("div", { class: "case-meta" },
        severityBars(d.severity, { label: true }),
        stageChip(d),
        h("span", { class: "meta-text", title: dateTime(d.first_event_ts) }, `First event ${ago(Date.parse(d.first_event_ts))}`),
        d.first_event_ts !== d.last_event_ts ? h("span", { class: "meta-text" }, `Lasted ${span(d.first_event_ts, d.last_event_ts)}`) : null,
      ),
      h("dl", { class: "facts" }, facts.map(([k, v]) => h("div", { class: "fact" }, h("dt", null, k), h("dd", null, mono(String(v)))))),
    );
  }

  function renderAnalysis(d) {
    const v = d.verdict_detail;
    if (!v) {
      const failed = d.triage_state === "failed";
      replace(analysis, h("h2", { id: "h-analysis" }, "Analysis"), h("p", { class: "muted" }, failed ? "Analysis did not finish. Retry it from the decision bar." : "The analyst is reading the evidence. This usually takes a few seconds with the rules analyst and longer with a language model."), failed ? null : h("div", { class: "progress", "aria-hidden": "true" }));
      return;
    }
    const who = v.provider === "heuristic" ? "Rules analyst" : `${v.provider} ${v.model}`;
    const how = [who, v.steps ? `${v.steps} steps` : null, v.duration_ms != null ? duration(v.duration_ms) : null].filter(Boolean).join(", ");
    replace(
      analysis,
      h("h2", { id: "h-analysis" }, "Analysis"),
      h("div", { class: "verdict-line" }, verdictChip(v.verdict), h("span", { class: "meta-text" }, `Confidence ${Math.round(v.confidence * 100)}%`), h("span", { class: "meta-text" }, how)),
      h("p", { class: "summary" }, v.summary),
      v.reasons.length ? h("ul", { class: "reasons" }, v.reasons.map((r) => h("li", null, r))) : null,
      v.fallback_reason ? h("p", { class: "notice" }, `The language model could not finish (${v.fallback_reason}). The rules analyst answered instead.`) : null,
      v.injection_markers && v.injection_markers.length
        ? h("p", { class: "notice warn" }, `Text in the logs speaks to an AI analyst (${v.injection_markers.join(", ")}). It had no effect on this verdict. Treat the source of that text as hostile.`)
        : null,
    );
  }

  function renderEvidence(d) {
    const rows = d.evidence;
    const table = h("table", { class: "table evidence" },
      h("thead", null, h("tr", null, ["Time", "Who", "What", "From", "Detail"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", null, rows.map((ev) => {
        const tr = h("tr", { "data-id": ev.id, class: ev.outcome === "failure" ? "is-fail" : "", tabindex: 0, "aria-label": `${eventWho(ev)} ${ev.action}` },
          h("td", { class: "mono nowrap", title: ev.ts }, clock(ev.ts)),
          h("td", { class: "mono" }, eventWho(ev)),
          h("td", null, ev.action, ev.outcome === "failure" ? h("span", { class: "tag-fail" }, "failed") : null),
          h("td", { class: "mono" }, ev.src_ip ? String(ev.src_ip) : ""),
          h("td", null, eventDetail(ev)),
        );
        tr.addEventListener("click", () => selectEvent(ev.id, false));
        tr.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            selectEvent(ev.id, false);
          }
        });
        return tr;
      })),
    );
    replace(evidence, h("h2", { id: "h-evidence" }, `Evidence, ${rows.length} ${rows.length === 1 ? "event" : "events"}`), h("div", { class: "table-wrap" }, table), h("div", { class: "raw", hidden: true }));
    paintSelectedRow();
  }

  function paintSelectedRow() {
    for (const tr of evidence.querySelectorAll("tbody tr")) tr.setAttribute("aria-selected", String(Number(tr.dataset.id) === selectedEvent));
    timeline.select(selectedEvent);
  }

  async function selectEvent(id, fromTimeline) {
    selectedEvent = selectedEvent === id && !fromTimeline ? null : id;
    paintSelectedRow();
    const box = evidence.querySelector(".raw");
    if (!box) return;
    if (selectedEvent === null) {
      box.hidden = true;
      return;
    }
    const row = evidence.querySelector(`tr[data-id="${selectedEvent}"]`);
    if (fromTimeline && row) row.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    box.hidden = false;
    replace(box, h("p", { class: "muted" }, "Loading event..."));
    const want = selectedEvent;
    try {
      if (!rawCache.has(want)) rawCache.set(want, await api.get(`/api/events/${want}`));
      if (selectedEvent !== want) return;
      const ev = rawCache.get(want);
      replace(box,
        h("div", { class: "raw-head" }, h("h3", null, `Original record for event ${ev.id}`), button("Close", { onclick: () => selectEvent(want, false) })),
        h("pre", { class: "mono raw-pre", tabindex: 0 }, JSON.stringify(ev.raw, null, 2)),
      );
    } catch (err) {
      replace(box, h("p", { class: "notice warn" }, errorMessage(err)));
    }
  }

  function renderDetails(d) {
    const entries = Object.entries(d.context || {}).filter(([, v]) => typeof v !== "object" || v === null).slice(0, 14);
    const rich = Object.entries(d.context || {}).filter(([, v]) => v && typeof v === "object").slice(0, 4);
    if (!entries.length && !rich.length) {
      details.hidden = true;
      return;
    }
    details.hidden = false;
    replace(
      details,
      h("h2", { id: "h-details" }, "Rule details"),
      h("dl", { class: "kv" }, entries.map(([k, v]) => h("div", null, h("dt", null, humanKey(k)), h("dd", { class: typeof v === "number" ? "num" : "" }, contextValue(k, v))))),
      rich.map(([k, v]) => h("div", { class: "kv-rich" }, h("h3", null, humanKey(k)), h("pre", { class: "mono raw-pre" }, JSON.stringify(v, null, 2)))),
    );
  }

  function renderRelated(d) {
    if (!d.related.length) {
      related.hidden = true;
      return;
    }
    related.hidden = false;
    replace(related, h("h2", { id: "h-related" }, "Other alerts on the same account or address"),
      h("ul", { class: "related" }, d.related.map((r) => h("li", null, h("a", { href: `#/queue/${r.id}` }, severityBars(r.severity), h("span", { class: "mono" }, r.rule_id), r.title)))));
  }

  function renderHistory(d) {
    const rows = [...d.audit].reverse();
    replace(history, h("h2", { id: "h-history" }, "History"),
      h("ol", { class: "history" }, rows.map((e) => {
        const bits = Object.entries(e.details || {}).filter(([, v]) => v !== null && v !== "" && typeof v !== "object").map(([k, v]) => `${humanKey(k).toLowerCase()} ${v}`);
        return h("li", null, h("span", { class: "mono when", title: e.ts }, clock(e.ts)), h("span", { class: "what" }, AUDIT_LABEL[e.action] || e.action), h("span", { class: "who" }, e.actor.replace(/^(user|system):/, "")), bits.length ? h("span", { class: "meta-text" }, bits.join(", ")) : null);
      })));
  }

  // ---- decision bar ---------------------------------------------------------------------
  function barSignature(d) {
    const a = d.action_detail;
    return [d.status, d.triage_state, a && a.state, a && a.kind, a && a.target, draft.mode, draft.sending].join("|");
  }

  async function decide(decision) {
    const id = detail.id;
    const note = draft.note.trim();
    draft = { mode: decision, note: draft.note, sending: true };
    renderBar(detail);
    try {
      const out = await api.post(`/api/alerts/${id}/decision`, { decision, note });
      draft = { mode: "idle", note: "", sending: false };
      const a = out.action;
      ctx.toast(decision === "approve" ? `Approved. ${actionText(a.kind, a.target)} is queued.` : "Rejected. Nothing will run.", { kind: "ok" });
      ctx.refreshStats();
    } catch (err) {
      draft = { mode: "idle", note: draft.note, sending: false };
      ctx.toast(errorMessage(err), { kind: "error" });
    }
    await load(id);
    await ctx.afterDecision(id);
  }

  async function retry() {
    const id = detail.id;
    try {
      await api.post(`/api/alerts/${id}/retry-triage`);
      ctx.toast("Analysis queued again.", { kind: "ok" });
    } catch (err) {
      ctx.toast(errorMessage(err), { kind: "error" });
    }
    await load(id);
  }

  function renderBar(d) {
    const a = d.action_detail;
    const st = stage(d);
    signature = barSignature(d);
    bar.dataset.state = st.key;
    if (st.key === "analysing") {
      replace(bar, h("p", { class: "bar-text" }, h("span", { class: "hover-dot", "aria-hidden": "true" }), "Analysis is running. You can decide as soon as it finishes."));
      return;
    }
    if (st.key === "failed") {
      replace(bar, h("p", { class: "bar-text" }, "Analysis failed after several attempts. Nothing was proposed."), button("Retry analysis", { variant: "primary", onclick: retry }));
      return;
    }
    if (!a) {
      replace(bar, h("p", { class: "bar-text" }, "No action was proposed."));
      return;
    }
    const label = actionText(a.kind, a.target);
    if (st.key === "decide") {
      if (draft.mode === "idle") {
        replace(bar,
          h("div", { class: "bar-main" }, h("p", { class: "bar-label" }, "Proposed response"), h("p", { class: "bar-action" }, label), h("p", { class: "bar-effect" }, ACTION_EFFECT[a.kind] || "")),
          h("div", { class: "bar-buttons" }, button("Reject", { onclick: () => startConfirm("reject") }), button("Approve", { variant: "primary", onclick: () => startConfirm("approve") })),
        );
        return;
      }
      const approving = draft.mode === "approve";
      const note = h("input", { class: "input", type: "text", maxlength: 500, placeholder: "Add a note (optional)", "aria-label": "Decision note", value: draft.note });
      note.addEventListener("input", () => { draft.note = note.value; });
      note.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          decide(draft.mode);
        } else if (e.key === "Escape") {
          cancelConfirm();
        }
      });
      const sending = draft.sending;
      replace(bar,
        h("div", { class: "bar-main" },
          h("p", { class: "bar-label" }, approving ? "Approve this response?" : "Reject this response?"),
          h("p", { class: "bar-action" }, label),
          note,
          h("p", { class: "bar-effect" }, approving ? "This is a simulation. Kestrel records the change but does not call AWS." : "Nothing will run. The decision is recorded."),
        ),
        h("div", { class: "bar-buttons" },
          button("Cancel", { onclick: cancelConfirm, disabled: sending }),
          button(approving ? "Confirm approval" : "Confirm rejection", { variant: "primary", disabled: sending, onclick: () => decide(draft.mode) }),
        ),
      );
      if (!sending) note.focus();
      return;
    }
    if (st.key === "rejected") {
      replace(bar, h("p", { class: "bar-text" }, `Rejected by ${a.decided_by} at ${clock(a.decided_at, false)}. ${a.decision_note ? `Note: ${a.decision_note}` : "Nothing ran."}`));
      return;
    }
    if (st.key === "running") {
      replace(bar, h("p", { class: "bar-text" }, h("span", { class: "hover-dot", "aria-hidden": "true" }), `Approved by ${a.decided_by}. ${label} is waiting for the worker.`));
      return;
    }
    if (st.key === "error") {
      replace(bar, h("p", { class: "bar-text" }, `Approved by ${a.decided_by}, but the action failed. Details are in the history below.`));
      return;
    }
    const result = a.result || {};
    replace(bar, h("div", { class: "bar-main" },
      h("p", { class: "bar-label" }, `Approved by ${a.decided_by}, carried out ${a.executed_at ? clock(a.executed_at, false) : ""}`),
      h("p", { class: "bar-action" }, label),
      h("p", { class: "bar-effect" }, [result.detail, result.simulated ? "Simulated: no change was made outside Kestrel." : null].filter(Boolean).join(" ")),
      a.decision_note ? h("p", { class: "bar-effect" }, `Note: ${a.decision_note}`) : null,
    ));
  }

  function startConfirm(mode) {
    if (!detail || stage(detail).key !== "decide") return;
    draft = { mode, note: draft.note, sending: false };
    renderBar(detail);
  }

  function cancelConfirm() {
    draft = { mode: "idle", note: draft.note, sending: false };
    if (detail) renderBar(detail);
  }

  function render(fresh) {
    const d = detail;
    renderHead(d);
    renderAnalysis(d);
    renderEvidence(d);
    renderDetails(d);
    renderRelated(d);
    renderHistory(d);
    timeline.set(d.evidence, { animate: fresh });
    timeline.select(selectedEvent);
    if (fresh || barSignature(d) !== signature) renderBar(d);
    document.title = `${d.title} - Kestrel`;
  }

  return {
    el,
    load,
    refresh,
    reset() {
      reset();
      replace(emptyPane, emptyState("No alert selected", "Choose an alert from the list to see the evidence and the proposed response. Use J and K to move through the list."));
    },
    get id() { return currentId; },
    approve: () => startConfirm("approve"),
    reject: () => startConfirm("reject"),
    cancel: cancelConfirm,
    destroy: () => timeline.destroy(),
  };
}
