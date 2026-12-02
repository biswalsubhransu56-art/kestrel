import { s } from "./dom.js";

// A kestrel seen from below, holding still in the wind: swept wings, a long rounded tail,
// and a dot of the accent colour for the eye.
export function brandMark(size = 22) {
  return s("svg", { viewBox: "0 0 32 32", width: size, height: size, class: "brand-mark", "aria-hidden": "true", focusable: "false" },
    s("path", { d: "M16 4.5c1.7 0 2.6 1.4 2.6 2.9 0 .7-.2 1.3-.5 1.8 3.5 2.6 7.7 4 12.4 4.3-3.8 2.4-8.2 3.1-12 2.2L21.4 26.2c-3.4 1.3-7.4 1.3-10.8 0l3.2-10.5c-3.8.9-8.2.2-12-2.2 4.7-.3 8.9-1.7 12.4-4.3-.3-.5-.5-1.1-.5-1.8 0-1.5.9-2.7 2.3-2.7Z", fill: "currentColor" }),
    s("circle", { cx: 16, cy: 6.9, r: 1, class: "brand-eye" }),
  );
}
