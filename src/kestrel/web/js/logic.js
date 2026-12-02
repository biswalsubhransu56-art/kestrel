// Pure helpers with no DOM access, so they can be tested under Node.

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const SEVERITY_LEVEL = { critical: 4, high: 3, medium: 2, low: 1 };
export const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export const VERDICT_LABEL = {
  true_positive: "Real threat",
  false_positive: "Looks harmless",
  needs_review: "Needs a person",
};

export const ACTION_LABEL = {
  lock_account: "Lock account",
  revoke_access_key: "Revoke access key",
  remove_policy: "Remove admin policy from",
  block_ip: "Block address",
  isolate_host: "Isolate host",
  restrict_bucket: "Block public access to",
  restore_logging: "Restore logging on",
  notify_owner: "Notify owner of",
  no_action: "Close without action",
};

export const ACTION_DONE = {
  lock_account: "locked",
  revoke_access_key: "revoked",
  remove_policy: "had its admin policy removed",
  block_ip: "blocked",
  isolate_host: "isolated",
  restrict_bucket: "now blocks public access",
  restore_logging: "has logging restored",
  notify_owner: "owner notified",
};

export function actionText(kind, target) {
  const label = ACTION_LABEL[kind] || kind;
  return target ? `${label} ${target}` : label;
}

export function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many || one + "s"}`;
}

export function bytes(n) {
  if (!Number.isFinite(n)) return "";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = Math.abs(n);
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  const digits = value >= 100 || i === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${n < 0 ? "-" : ""}${value.toFixed(digits)} ${units[i]}`;
}

export function ago(from, now = Date.now()) {
  const sec = Math.round((now - from) / 1000);
  if (sec < 5) return "just now";
  if (sec < 60) return `${sec} s ago`;
  const min = Math.round(sec / 60);
  if (min < 60) return `${min} min ago`;
  const hours = Math.round(min / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

export function duration(ms) {
  if (ms == null) return "";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} s`;
  return `${Math.floor(sec / 60)} min ${Math.round(sec % 60)} s`;
}

export function clock(iso, withSeconds = true) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const opts = { hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
  if (withSeconds) opts.second = "2-digit";
  return d.toLocaleTimeString([], opts);
}

export function dateTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.toLocaleDateString([], { day: "numeric", month: "short" })}, ${clock(iso)}`;
}

export function span(firstIso, lastIso) {
  const a = Date.parse(firstIso);
  const b = Date.parse(lastIso);
  if (Number.isNaN(a) || Number.isNaN(b)) return "";
  return duration(Math.max(0, b - a));
}

// What state is an alert in, in words an analyst would use?
export function stage(alert) {
  const act = alert.action;
  if (alert.status === "new") return alert.triage_state === "failed" ? { key: "failed", text: "Analysis failed" } : { key: "analysing", text: "Analysing" };
  if (alert.status === "triaged") return { key: "decide", text: "Needs your decision" };
  if (alert.status === "rejected") return { key: "rejected", text: "Rejected" };
  if (act && act.state === "executed") return { key: "done", text: "Done" };
  if (act && act.state === "failed") return { key: "error", text: "Action failed" };
  return { key: "running", text: "Approved, running" };
}

export function queueFilterQuery(f) {
  const q = new URLSearchParams();
  q.set("status", f.status || "needs_decision");
  if (f.severity) q.set("severity", f.severity);
  if (f.q && f.q.trim()) q.set("q", f.q.trim().slice(0, 100));
  if (f.before) q.set("before", String(f.before));
  q.set("limit", String(f.limit || 50));
  return q.toString();
}

// Lanes of the evidence timeline, in the order an analyst reads them.
export const LANES = [
  { key: "fail", label: "Failed sign-ins" },
  { key: "login", label: "Sign-ins" },
  { key: "iam", label: "Permission changes" },
  { key: "storage", label: "Storage changes" },
  { key: "trail", label: "Audit logging" },
  { key: "net", label: "Network traffic" },
  { key: "api", label: "Other activity" },
];

export function laneOf(ev) {
  switch (ev.kind) {
    case "auth.login": return ev.outcome === "failure" ? "fail" : "login";
    case "iam.principal_create":
    case "iam.policy_attach":
    case "iam.key_create": return "iam";
    case "storage.exposure": return "storage";
    case "cloud.trail_tamper": return "trail";
    case "net.flow": return "net";
    default: return "api";
  }
}

export function timeExtent(events) {
  const times = events.map((e) => Date.parse(e.ts)).filter((t) => !Number.isNaN(t));
  if (!times.length) return null;
  let lo = Math.min(...times);
  let hi = Math.max(...times);
  if (hi - lo < 60_000) {
    lo -= 30 * 60_000;
    hi += 30 * 60_000;
  } else {
    const pad = (hi - lo) * 0.04;
    lo -= pad;
    hi += pad;
  }
  return { lo, hi };
}

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080].map((m) => m * 60_000);

export function timeTicks(lo, hi, target = 5) {
  const want = (hi - lo) / target;
  const step = STEPS.find((s) => s >= want) || STEPS[STEPS.length - 1];
  const out = [];
  const offset = new Date(lo).getTimezoneOffset() * 60_000;
  for (let t = Math.ceil((lo - offset) / step) * step + offset; t <= hi; t += step) out.push(t);
  return out;
}

// Positions for each mark: x from time, y from lane. Marks closer than `gap` px stack within a lane.
export function layoutTimeline(events, { width, laneHeight, gap = 3 }) {
  const extent = timeExtent(events);
  if (!extent) return { extent: null, lanes: [], marks: [] };
  const used = LANES.filter((l) => events.some((e) => laneOf(e) === l.key));
  const marks = [];
  const scale = (t) => ((t - extent.lo) / (extent.hi - extent.lo)) * width;
  for (const [row, lane] of used.entries()) {
    const inLane = events.filter((e) => laneOf(e) === lane.key).sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
    let lastX = -Infinity;
    let level = 0;
    for (const ev of inLane) {
      const x = scale(Date.parse(ev.ts));
      level = x - lastX < gap ? level + 1 : 0;
      lastX = x;
      marks.push({ ev, lane: lane.key, row, x, level, y: row * laneHeight });
    }
  }
  return { extent, lanes: used, marks, scale };
}

export function nextIndex(current, count, delta) {
  if (count <= 0) return -1;
  if (current < 0) return delta > 0 ? 0 : count - 1;
  return Math.min(count - 1, Math.max(0, current + delta));
}

export function isTyping(target) {
  if (!target || !target.tagName) return false;
  const tag = target.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || target.isContentEditable === true;
}

export function errorMessage(err) {
  if (err && err.status === 429 && err.retryAfter) return `Too many attempts. Try again in ${plural(Math.ceil(err.retryAfter / 60), "minute")}.`;
  if (err && err.message) return err.message;
  return "Something went wrong. Try again.";
}

export function eventWho(ev) {
  return ev.actor || ev.resource || "unknown";
}

// One short phrase of detail for an event, chosen by what matters for its kind.
export function eventDetail(ev) {
  const a = ev.attrs || {};
  const parts = [];
  switch (ev.kind) {
    case "auth.login":
      if (a.geo && a.geo.city) parts.push(`${a.geo.city}, ${a.geo.country}`);
      if (a.mfa_used === true) parts.push("MFA used");
      else if (a.mfa_used === false && ev.outcome === "success") parts.push("no MFA");
      if (a.error_code) parts.push(a.error_code);
      break;
    case "net.flow":
      parts.push(`${bytes(a.bytes)} to ${ev.dst_ip || "?"}${a.dstport ? `:${a.dstport}` : ""}`);
      break;
    case "iam.policy_attach":
      parts.push(a.policy ? `${a.policy} on ${a.target}` : String(a.target || ""));
      break;
    case "iam.key_create":
      parts.push(`key for ${a.target || "?"}`);
      break;
    case "iam.principal_create":
      if (ev.resource) parts.push(ev.resource);
      break;
    default:
      if (ev.resource) parts.push(ev.resource);
      if (a.error_code) parts.push(a.error_code);
  }
  return parts.filter(Boolean).join(", ");
}

export function flowHeight(value, max, minPx = 4, maxPx = 18) {
  if (!(value > 0) || !(max > 0)) return minPx;
  return minPx + (maxPx - minPx) * Math.min(1, Math.log(value + 1) / Math.log(max + 1));
}

export const ACTION_EFFECT = {
  lock_account: "Disables sign-in for the account until an administrator turns it back on.",
  revoke_access_key: "Deactivates the access key so it can no longer sign requests.",
  remove_policy: "Detaches the administrator policy from the account.",
  block_ip: "Adds the address to the deny list.",
  isolate_host: "Moves the host's network interface into a group with no outbound access.",
  restrict_bucket: "Switches on public access blocking for the bucket.",
  restore_logging: "Starts audit logging again on the trail.",
  notify_owner: "Sends the asset owner a message that includes this alert.",
  no_action: "Closes the alert without changing anything.",
};

export const AUDIT_LABEL = {
  "alert.created": "Detected",
  "alert.triaged": "Analysed",
  "alert.triage_failed": "Analysis failed",
  "alert.retry_triage": "Analysis retried",
  "alert.approve": "Approved",
  "alert.reject": "Rejected",
  "action.executed": "Action carried out",
  "action.failed": "Action failed",
  "rule.error": "Rule error",
  "sim.inject": "Scenario run",
  "auth.login": "Signed in",
  "auth.logout": "Signed out",
  "auth.failed": "Failed sign-in",
  "maintenance.prune": "Old data removed",
  "user.created": "User created",
  "user.disabled": "User disabled",
  "user.enabled": "User enabled",
  "ingest_key.created": "Ingest key created",
  "ingest_key.revoked": "Ingest key revoked",
};

export function humanKey(key) {
  const text = String(key).replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function contextValue(key, value) {
  if (typeof value === "number") {
    if (/bytes/.test(key)) return bytes(value);
    return Number.isInteger(value) ? String(value) : String(Math.round(value * 100) / 100);
  }
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "string") return /^\d{4}-\d\d-\d\dT/.test(value) ? dateTime(value) : value;
  if (value === null || value === undefined) return "";
  const text = JSON.stringify(value);
  return text.length > 160 ? `${text.slice(0, 157)}...` : text;
}

export const ENTITY_LABEL = {
  actor: "Account",
  src_ip: "Source address",
  dst_ip: "Destination",
  target: "Target account",
  resource: "Resource",
  access_key: "Access key",
};
