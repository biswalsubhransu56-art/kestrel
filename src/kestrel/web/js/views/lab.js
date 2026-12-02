import { h, replace } from "../dom.js";
import { api } from "../api.js";
import { emptyState, button } from "../parts.js";
import { errorMessage, plural } from "../logic.js";

const GROUPS = [
  { key: "attack", title: "Attacks", note: "Each should raise an alert that analysis calls a real threat." },
  { key: "decoy", title: "Harmless look-alikes", note: "Each raises an alert on purpose. Analysis should recognise it as normal work and dismiss it." },
  { key: "quiet", title: "Quiet activity", note: "Each should raise nothing at all." },
];

export function createLab(ctx) {
  const el = h("div", { class: "page" });
  const results = new Map();

  async function run(scenario, btn) {
    btn.disabled = true;
    btn.textContent = "Running";
    try {
      const out = await api.post("/api/sim/inject", { scenario: scenario.id });
      results.set(scenario.id, { ok: true, text: `${plural(out.accepted, "event")} accepted. Watch the queue.` });
      ctx.toast(`Ran "${scenario.title}".`, { kind: "ok" });
    } catch (err) {
      results.set(scenario.id, { ok: false, text: errorMessage(err) });
      ctx.toast(errorMessage(err), { kind: "error" });
    }
    await load();
  }

  async function load() {
    let data;
    try {
      data = await api.get("/api/sim/scenarios");
    } catch (err) {
      replace(el, h("h1", { class: "page-title" }, "Scenario lab"), emptyState("Could not load scenarios", errorMessage(err)));
      return;
    }
    const admin = ctx.user().role === "admin";
    const intro = h("p", { class: "lead" }, "Run a labelled scenario through the same ingest, detection and analysis path that real logs take. Everything here is fictional: a made-up company, documentation IP ranges and no calls to a cloud provider.");
    let gate = null;
    if (!data.enabled) gate = h("p", { class: "notice warn" }, "The lab is switched off. Set KESTREL_ENABLE_SIM=true and restart the server to use it.");
    else if (!admin) gate = h("p", { class: "notice" }, "Only administrators can run scenarios. Ask one to run them for you.");
    const usable = data.enabled && admin;
    replace(el, h("h1", { class: "page-title" }, "Scenario lab"), intro, gate,
      GROUPS.map((g) => {
        const items = data.scenarios.filter((x) => x.category === g.key);
        return h("section", { class: "panel" }, h("h2", null, g.title), h("p", { class: "muted" }, g.note),
          h("ul", { class: "scenarios" }, items.map((sc) => {
            const res = results.get(sc.id);
            return h("li", null,
              h("div", { class: "scenario-text" }, h("p", { class: "scenario-title" }, sc.title), h("p", { class: "muted" }, `${sc.summary} Spans about ${plural(sc.duration_minutes, "minute")}.`), res ? h("p", { class: res.ok ? "result ok" : "result bad", role: "status" }, res.text) : null),
              button("Run", { disabled: !usable, "aria-label": `Run scenario: ${sc.title}`, onclick: (e) => run(sc, e.currentTarget) }));
          })));
      }),
    );
  }

  return { el, load };
}
