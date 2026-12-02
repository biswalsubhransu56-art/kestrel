import { h, s, replace, clear } from "../dom.js";
import { severityBars, mono, emptyState } from "../parts.js";
import { SEVERITIES, SEVERITY_LABEL, VERDICT_LABEL, clock, duration, errorMessage, plural } from "../logic.js";

function niceMax(value) {
  if (value <= 5) return 5;
  const pow = 10 ** Math.floor(Math.log10(value));
  for (const step of [1, 2, 2.5, 5, 10]) if (value <= step * pow) return step * pow;
  return 10 * pow;
}

function hourlyChart(hours) {
  const holder = h("div", { class: "chart" });
  const tip = h("div", { class: "tip", role: "tooltip", hidden: true });
  const wrap = h("div", { class: "chart-wrap" }, holder, tip);
  const max = niceMax(Math.max(0, ...hours.map((x) => x.n)));
  const peak = hours.reduce((best, x) => (x.n > best.n ? x : best), hours[0]);

  function draw() {
    const width = holder.clientWidth;
    if (!width) return;
    const height = 190;
    const left = 40, right = 6, top = 10, bottom = 26;
    const plotW = width - left - right;
    const plotH = height - top - bottom;
    const slot = plotW / hours.length;
    const barW = Math.max(3, Math.min(14, slot * 0.58));
    const svg = s("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Events per hour over the last 24 hours. Busiest hour: ${peak.n} events at ${clock(peak.hour, false)}.` });
    for (const frac of [0, 0.5, 1]) {
      const y = top + plotH - plotH * frac;
      svg.append(s("line", { x1: left, x2: width - right, y1: y, y2: y, class: frac === 0 ? "axis-line" : "grid-line" }), s("text", { x: left - 6, y: y + 4, class: "axis-text", "text-anchor": "end" }, String(Math.round(max * frac))));
    }
    hours.forEach((hour, i) => {
      const x = left + slot * i + (slot - barW) / 2;
      const bh = hour.n ? Math.max(2, (hour.n / max) * plotH) : 0;
      const g = s("g", { class: "bar-col", tabindex: 0, role: "img", "aria-label": `${clock(hour.hour, false)}: ${plural(hour.n, "event")}` });
      g.append(s("rect", { x: left + slot * i, y: top, width: slot, height: plotH, class: "hit" }));
      if (bh) g.append(s("path", { d: `M${x},${top + plotH} V${top + plotH - bh + 3} a3,3 0 0 1 3,-3 h${barW - 6} a3,3 0 0 1 3,3 V${top + plotH} Z`, class: "col" }));
      const show = () => {
        clear(tip).append(h("div", { class: "tip-time mono" }, clock(hour.hour, false)), h("div", { class: "tip-main" }, plural(hour.n, "event")));
        tip.hidden = false;
        const cx = x + barW / 2;
        const half = tip.offsetWidth / 2;
        tip.style.setProperty("--x", `${Math.min(Math.max(cx, half + 4), width - half - 4)}px`);
        tip.style.setProperty("--y", `${top + plotH - bh}px`);
      };
      g.addEventListener("mouseenter", show);
      g.addEventListener("focus", show);
      g.addEventListener("mouseleave", () => { tip.hidden = true; });
      g.addEventListener("blur", () => { tip.hidden = true; });
      svg.append(g);
      if (i % 4 === 0) svg.append(s("text", { x: left + slot * i + slot / 2, y: height - 8, class: "axis-text", "text-anchor": "middle" }, clock(hour.hour, false)));
    });
    replace(holder, svg);
  }

  const ro = new ResizeObserver(draw);
  ro.observe(holder);
  const table = h("details", { class: "table-view" }, h("summary", null, "Show as table"),
    h("table", { class: "table" }, h("thead", null, h("tr", null, h("th", { scope: "col" }, "Hour"), h("th", { scope: "col", class: "num" }, "Events"))), h("tbody", null, hours.map((x) => h("tr", null, h("td", { class: "mono" }, clock(x.hour, false)), h("td", { class: "num mono" }, String(x.n)))))));
  return { el: h("div", null, wrap, table), destroy: () => ro.disconnect() };
}

function barList(rows, { max, label }) {
  return h("ul", { class: "hbars" }, rows.map((r) => {
    const fill = h("span", { class: "fill" });
    fill.style.setProperty("--w", String(max ? Math.max(r.value ? 2 : 0, (r.value / max) * 100) : 0));
    return h("li", null, h("span", { class: "hbar-label" }, label(r)), h("span", { class: "track" }, fill), h("span", { class: "hbar-value mono" }, String(r.value)));
  }));
}

export function createOverview(ctx) {
  const el = h("div", { class: "page" });
  let chart = null;

  async function load() {
    let st;
    try {
      st = await ctx.refreshStats();
    } catch (err) {
      replace(el, h("h1", { class: "page-title" }, "Overview"), emptyState("Could not load the overview", errorMessage(err)));
      return;
    }
    if (chart) chart.destroy();
    chart = hourlyChart(st.events.hourly);
    const a = st.alerts;
    const sevRows = SEVERITIES.map((k) => ({ key: k, value: a.open_by_severity[k] || 0 }));
    const ruleRows = Object.entries(a.by_rule).map(([id, value]) => ({ id, value, name: (ctx.rules.get(id) || {}).name || "" }));
    const verdicts = st.triage.verdicts;
    const total = Object.values(verdicts).reduce((x, y) => x + y, 0);
    replace(el,
      h("h1", { class: "page-title" }, "Overview"),
      h("p", { class: "headline" }, a.needs_decision ? h("a", { href: "#/queue" }, `${plural(a.needs_decision, "alert")} ${a.needs_decision === 1 ? "is" : "are"} waiting for a decision.`) : "Nothing is waiting for a decision."),
      h("p", { class: "muted headline-sub" }, `${a.pending} being analysed. ${a.approved + a.rejected} decided. ${st.events.hourly.reduce((x, y) => x + y.n, 0)} events in the last 24 hours.`),
      h("section", { class: "panel" }, h("h2", null, "Events per hour"), h("p", { class: "muted" }, "Hours are in your local time. Gaps mean no logs arrived."), chart.el),
      h("div", { class: "cols" },
        h("section", { class: "panel" }, h("h2", null, "Open alerts by severity"),
          a.needs_decision + a.pending === 0 ? h("p", { class: "muted" }, "No open alerts.") : barList(sevRows, { max: Math.max(1, ...sevRows.map((r) => r.value)), label: (r) => h("span", { class: "inline" }, severityBars(r.key), SEVERITY_LABEL[r.key]) })),
        h("section", { class: "panel" }, h("h2", null, "Alerts by detection rule"),
          ruleRows.length ? barList(ruleRows, { max: Math.max(1, ...ruleRows.map((r) => r.value)), label: (r) => h("span", { class: "inline" }, mono(r.id), r.name) }) : h("p", { class: "muted" }, "No alerts yet.")),
      ),
      h("section", { class: "panel" }, h("h2", null, "How analysis went"),
        total === 0 ? h("p", { class: "muted" }, "No alert has been analysed yet.") : h("div", { class: "cols" },
          h("div", null, h("ul", { class: "plain-list" }, ["true_positive", "needs_review", "false_positive"].filter((k) => verdicts[k]).map((k) => h("li", null, h("span", null, VERDICT_LABEL[k]), mono(String(verdicts[k])))))),
          h("table", { class: "table" }, h("thead", null, h("tr", null, ["Analyst", "Alerts", "Fell back", "Median time"].map((t, i) => h("th", { scope: "col", class: i ? "num" : "" }, t)))),
            h("tbody", null, st.triage.by_provider.map((p) => h("tr", null, h("td", null, p.provider === "heuristic" ? "Rules analyst" : p.provider), h("td", { class: "num mono" }, String(p.count)), h("td", { class: "num mono" }, String(p.fallbacks)), h("td", { class: "num mono" }, p.median_ms == null ? "" : duration(p.median_ms))))))),
      ),
    );
  }

  return { el, load, destroy: () => chart && chart.destroy() };
}
