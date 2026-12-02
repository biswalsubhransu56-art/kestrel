import { h, replace } from "../dom.js";
import { api } from "../api.js";
import { emptyState } from "../parts.js";
import { AUDIT_LABEL, dateTime, errorMessage, humanKey } from "../logic.js";

export function createAudit() {
  const el = h("div", { class: "page" });

  async function load() {
    let data;
    try {
      data = await api.get("/api/audit?limit=200");
    } catch (err) {
      replace(el, h("h1", { class: "page-title" }, "Audit log"), emptyState("Could not load the audit log", errorMessage(err)));
      return;
    }
    replace(el,
      h("h1", { class: "page-title" }, "Audit log"),
      h("p", { class: "lead" }, "Every detection, analysis, decision and sign-in is recorded here, newest first. Each entry includes the hash of the one before it, so editing or removing one breaks the chain. Check the chain from the Operations page."),
      data.entries.length === 0 ? emptyState("Nothing recorded yet") : h("div", { class: "table-wrap" }, h("table", { class: "table audit" },
        h("thead", null, h("tr", null, ["#", "Time", "Who", "What", "About", "Detail"].map((t, i) => h("th", { scope: "col", class: i === 0 ? "num" : "" }, t)))),
        h("tbody", null, data.entries.map((e) => {
          const bits = Object.entries(e.details || {}).filter(([, v]) => v !== null && v !== "" && typeof v !== "object").map(([k, v]) => `${humanKey(k).toLowerCase()} ${v}`);
          return h("tr", null, h("td", { class: "num mono" }, String(e.seq)), h("td", { class: "mono nowrap" }, dateTime(e.ts)), h("td", null, e.actor), h("td", null, AUDIT_LABEL[e.action] || e.action), h("td", { class: "mono" }, e.subject), h("td", null, bits.join(", ")));
        })))),
    );
  }

  return { el, load };
}
