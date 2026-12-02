const KEY = "kestrel-theme";
const root = document.documentElement;

function stored() {
  try { return localStorage.getItem(KEY); } catch { return null; }
}

export function current() {
  const set = root.dataset.theme;
  if (set === "light" || set === "dark") return set;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function apply(theme, animate = true) {
  if (animate) {
    root.classList.add("theming");
    setTimeout(() => root.classList.remove("theming"), 320);
  }
  root.dataset.theme = theme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "dark" ? "#141b24" : "#e6ebf0");
}

export function init() {
  const saved = stored();
  if (saved === "light" || saved === "dark") apply(saved, false);
  else apply(current(), false);
}

export function toggle() {
  const next = current() === "dark" ? "light" : "dark";
  apply(next);
  try { localStorage.setItem(KEY, next); } catch { /* storage may be unavailable */ }
  return next;
}
