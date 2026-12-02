// Small visual parts shared by several screens.
import { h, s } from "./dom.js";
import { SEVERITY_LEVEL, SEVERITY_LABEL, VERDICT_LABEL, stage } from "./logic.js";

// Four bars, like signal strength: the number filled is the severity.
export function severityBars(severity, { label = false } = {}) {
  const level = SEVERITY_LEVEL[severity] || 1;
  const bars = [0, 1, 2, 3].map((i) =>
    s("rect", { x: i * 5, y: 12 - (i + 1) * 3, width: 3.4, height: (i + 1) * 3, rx: 0.8, class: i < level ? "bar on" : "bar" }),
  );
  const svg = s("svg", { viewBox: "0 0 18 12", width: 18, height: 12, class: `sev sev-${severity}`, role: "img", "aria-label": `${SEVERITY_LABEL[severity]} severity` }, ...bars);
  return label ? h("span", { class: `sev-label sev-${severity}` }, svg, SEVERITY_LABEL[severity]) : svg;
}

const VERDICT_GLYPH = {
  true_positive: "M6 1.5 11 6 6 10.5 1 6Z",
  false_positive: "M2 6.2l2.7 2.7L10 3.4",
  needs_review: "M6 1.8v5.2M6 9.2v.4",
};

export function verdictChip(verdict) {
  const glyph = s("svg", { viewBox: "0 0 12 12", width: 12, height: 12, "aria-hidden": "true", class: "glyph" }, s("path", { d: VERDICT_GLYPH[verdict] || VERDICT_GLYPH.needs_review, fill: verdict === "true_positive" ? "currentColor" : "none", stroke: "currentColor", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round" }));
  return h("span", { class: `chip verdict-${verdict}` }, glyph, VERDICT_LABEL[verdict] || verdict);
}

export function stageChip(alert) {
  const st = stage(alert);
  return h("span", { class: `stage stage-${st.key}` }, st.key === "analysing" ? h("span", { class: "hover-dot", "aria-hidden": "true" }) : null, st.text);
}

export function mono(text, cls = "") {
  return h("span", { class: `mono ${cls}`.trim() }, text);
}

export function emptyState(title, hint, ...actions) {
  return h("div", { class: "empty" }, h("p", { class: "empty-title" }, title), hint ? h("p", { class: "empty-hint" }, hint) : null, ...actions);
}

export function button(text, attrs = {}) {
  const { variant = "plain", ...rest } = attrs;
  return h("button", { type: "button", ...rest, class: ["btn", `btn-${variant}`, rest.class] }, text);
}
