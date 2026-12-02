import { h, replace } from "../dom.js";
import { api } from "../api.js";
import { mono, emptyState, button } from "../parts.js";
import { dateTime, errorMessage, plural } from "../logic.js";

function health(ok, text, detail) {
  return h("li", { class: `health ${ok ? "ok" : "bad"}` },
    h("span", { class: "health-mark", "aria-hidden": "true" }),
    h("div", null, h("p", { class: "health-title" }, text), h("p", { class: "muted" }, detail)));
}

export function createOps(ctx) {
  const el = h("div", { class: "page" });
  let verify = null;
  let timer = 0;

  async function runVerify(btn) {
    btn.disabled = true;
    try {
      verify = await api.get("/api/audit/verify");
    } catch (err) {
      verify = { error: errorMessage(err) };
    }
    await load();
  }

  async function load() {
    let st;
    try {
      st = await ctx.refreshStats();
    } catch (err) {
      replace(el, h("h1", { class: "page-title" }, "Operations"), emptyState("Could not load status", errorMessage(err)));
      return;
    }
    const p = st.pipeline;
    const jobs = p.jobs;
    const workerOk = p.worker_seen_s !== null && p.worker_seen_s < 30;
    const verifyBtn = button("Check the audit log", { onclick: (e) => runVerify(e.currentTarget) });
    const verifyText = !verify ? "The log is a hash chain. Checking it recomputes every link."
      : verify.error ? verify.error
      : verify.ok ? `All ${plural(verify.checked, "entry", "entries")} verified.`
      : `Entry ${verify.first_bad_seq} does not match: ${verify.reason}.`;
    const rules = [...ctx.rules.values()];
    replace(el,
      h("h1", { class: "page-title" }, "Operations"),
      h("ul", { class: "healths" },
        health(workerOk, workerOk ? "Worker is running" : "Worker is not responding", p.worker_seen_s === null ? "It has never reported in. Start it with kestrel worker." : `Last seen ${Math.round(p.worker_seen_s)} s ago.`),
        health(p.detector_lag < 200, p.detector_lag === 0 ? "Detection is caught up" : `Detection is ${plural(p.detector_lag, "event")} behind`, p.detector_updated ? `Last advanced ${dateTime(p.detector_updated)}.` : "It has not processed any events yet."),
        health(jobs.dead === 0, jobs.dead === 0 ? "No failed jobs" : `${plural(jobs.dead, "job")} gave up`, `${jobs.queued} queued, ${jobs.running} running, ${jobs.done} finished.`),
        health(st.events.rejected_24h === 0, st.events.rejected_24h === 0 ? "Every record in the last day was readable" : `${plural(st.events.rejected_24h, "record")} rejected in the last day`, `${st.events.ingested_24h} accepted in the last 24 hours.`),
        health(verify ? Boolean(verify.ok) : true, "Audit log", `${plural(st.audit_entries, "entry", "entries")}. ${verifyText}`),
      ),
      h("div", { class: "actions" }, verifyBtn),
      h("section", { class: "panel" }, h("h2", null, "Detection rules"),
        h("div", { class: "table-wrap" }, h("table", { class: "table rules" },
          h("thead", null, h("tr", null, ["Rule", "What it looks for", "ATT&CK", "Alert level"].map((t) => h("th", { scope: "col" }, t)))),
          h("tbody", null, rules.map((r) => h("tr", null, h("td", { class: "nowrap" }, mono(r.id), " ", r.name), h("td", null, r.description), h("td", { class: "mono nowrap" }, r.attack.join(", ")), h("td", null, r.severity.charAt(0).toUpperCase() + r.severity.slice(1)))))))),
    );
  }

  return {
    el,
    load,
    start() {
      load();
      timer = setInterval(load, 6000);
    },
    stop() {
      clearInterval(timer);
    },
  };
}
