// The evidence timeline: one lane per kind of activity, one mark per event.
import { h, s, clear } from "./dom.js";
import { eventDetail, eventWho, flowHeight, layoutTimeline, timeTicks, clock, dateTime } from "./logic.js";

const LANE_H = 30;
const AXIS_H = 26;
const TOP = 6;

export function createTimeline({ onSelect }) {
  const holder = h("div", { class: "timeline-plot" });
  const tip = h("div", { class: "tip", role: "tooltip", hidden: true });
  const root = h("div", { class: "timeline" }, holder, tip);
  let events = [];
  let selected = null;
  let lastWidth = 0;
  let svg = null;
  let sweepNext = false;
  let clipCounter = 0;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const markNodes = new Map();

  function showTip(node, ev) {
    clear(tip);
    tip.append(
      h("div", { class: "tip-time mono" }, dateTime(ev.ts)),
      h("div", { class: "tip-main" }, `${eventWho(ev)}: ${ev.action}`),
      ev.src_ip ? h("div", { class: "mono tip-sub" }, String(ev.src_ip)) : null,
      h("div", { class: "tip-sub" }, [ev.outcome === "failure" ? "Failed" : null, eventDetail(ev)].filter(Boolean).join(". ")),
    );
    tip.hidden = false;
    const box = holder.getBoundingClientRect();
    const at = node.getBoundingClientRect();
    const x = at.left - box.left + at.width / 2;
    const half = tip.offsetWidth / 2;
    tip.style.setProperty("--x", `${Math.min(Math.max(x, half + 4), box.width - half - 4)}px`);
    tip.style.setProperty("--y", `${at.top - box.top}px`);
  }

  function hideTip() {
    tip.hidden = true;
  }

  function draw() {
    const width = holder.clientWidth;
    if (!width || !events.length) return;
    lastWidth = width;
    const labelW = width < 520 ? 92 : 136;
    const plotW = Math.max(120, width - labelW - 14);
    const lay = layoutTimeline(events, { width: plotW, laneHeight: LANE_H });
    if (!lay.extent) return;
    const height = TOP + lay.lanes.length * LANE_H + AXIS_H;
    const maxBytes = Math.max(0, ...events.filter((e) => e.kind === "net.flow").map((e) => e.attrs.bytes || 0));
    const ticks = timeTicks(lay.extent.lo, lay.extent.hi, plotW < 360 ? 3 : 5);
    const multiDay = lay.extent.hi - lay.extent.lo > 36 * 3600_000;

    const grid = s("g", { class: "grid" });
    ticks.forEach((t) => {
      const x = lay.scale(t);
      grid.append(
        s("line", { x1: x, x2: x, y1: TOP, y2: height - AXIS_H, class: "grid-line" }),
        s("text", { x, y: height - 8, class: "axis-text", "text-anchor": x < 22 ? "start" : x > plotW - 22 ? "end" : "middle" }, multiDay ? dateTime(new Date(t).toISOString()).replace(/:\d\d$/, "") : clock(new Date(t).toISOString(), false)),
      );
    });

    const lanes = s("g", { class: "lanes" });
    lay.lanes.forEach((lane, row) => {
      const y = TOP + row * LANE_H;
      lanes.append(
        s("line", { x1: -labelW + 0, x2: plotW, y1: y + LANE_H, y2: y + LANE_H, class: "lane-line" }),
        s("text", { x: -labelW + 2, y: y + LANE_H / 2 + 4, class: "lane-text" }, lane.label),
      );
    });

    const marks = s("g", { class: "marks" });
    markNodes.clear();
    for (const m of lay.marks) {
      const ev = m.ev;
      const failed = ev.outcome === "failure";
      const cy = TOP + m.y + LANE_H / 2;
      const label = `${dateTime(ev.ts)}, ${eventWho(ev)}, ${ev.action}${failed ? ", failed" : ""}`;
      const g = s("g", { class: ["mark", failed ? "mark-fail" : "mark-ok", ev.id === selected ? "is-selected" : ""], tabindex: 0, role: "button", "aria-label": label, "data-id": ev.id });
      g.append(s("circle", { cx: m.x, cy, r: 10, class: "hit" }));
      if (ev.kind === "net.flow") {
        const hgt = flowHeight(ev.attrs.bytes, maxBytes);
        g.append(s("rect", { x: m.x - 2.5, y: TOP + m.y + LANE_H - 5 - hgt, width: 5, height: hgt, rx: 1.5, class: "flow" }));
      } else {
        g.append(s("circle", { cx: m.x, cy: cy - (m.level % 3) * 3.5, r: 4, class: "dot" }));
      }
      g.addEventListener("mouseenter", () => showTip(g, ev));
      g.addEventListener("mouseleave", hideTip);
      g.addEventListener("focus", () => showTip(g, ev));
      g.addEventListener("blur", hideTip);
      g.addEventListener("click", () => onSelect(ev.id));
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(ev.id);
        }
      });
      markNodes.set(ev.id, { g, x: m.x });
      marks.append(g);
    }

    const cursor = s("line", { class: "cursor", y1: TOP, y2: height - AXIS_H, x1: 0, x2: 0, opacity: 0 });
    const plot = s("g", { class: "plot", transform: `translate(${labelW},0)` }, grid, lanes, cursor, marks);
    let defs = null;
    if (sweepNext && !reduced.matches) {
      sweepNext = false;
      const id = `sweep-${(clipCounter += 1)}`;
      const rect = s("rect", { x: 0, y: 0, width: 0, height, class: "sweep-rect" });
      rect.append(s("animate", { attributeName: "width", from: 0, to: plotW + 16, dur: "0.7s", fill: "freeze", calcMode: "spline", keyTimes: "0;1", keySplines: "0.2 0.7 0.2 1" }));
      defs = s("defs", null, s("clipPath", { id }, rect));
      marks.setAttribute("clip-path", `url(#${id})`);
      grid.setAttribute("clip-path", `url(#${id})`);
    } else {
      sweepNext = false;
    }
    svg = s("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": `Evidence timeline with ${events.length} events` }, defs, plot);
    svg.cursorNode = cursor;
    clear(holder).append(svg);
    paintSelection();
  }

  function paintSelection() {
    for (const [id, { g, x }] of markNodes) {
      const on = id === selected;
      g.classList.toggle("is-selected", on);
      if (on && svg) {
        svg.cursorNode.setAttribute("x1", x);
        svg.cursorNode.setAttribute("x2", x);
        svg.cursorNode.setAttribute("opacity", 1);
      }
    }
    if (svg && (selected === null || !markNodes.has(selected))) svg.cursorNode.setAttribute("opacity", 0);
  }

  const observer = new ResizeObserver(() => {
    if (Math.abs(holder.clientWidth - lastWidth) > 1) draw();
  });
  observer.observe(holder);

  return {
    el: root,
    set(list, { animate = false } = {}) {
      events = list;
      sweepNext = animate;
      draw();
    },
    select(id) {
      selected = id;
      paintSelection();
    },
    destroy() {
      observer.disconnect();
    },
  };
}
