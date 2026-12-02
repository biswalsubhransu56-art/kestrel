import assert from "node:assert/strict";
import { test } from "node:test";

import * as L from "../../src/kestrel/web/js/logic.js";

const ev = (over = {}) => ({ id: 1, ts: "2026-03-10T12:00:00Z", kind: "api.call", outcome: "success", attrs: {}, ...over });

test("plural handles one, many and explicit forms", () => {
  assert.equal(L.plural(1, "event"), "1 event");
  assert.equal(L.plural(0, "event"), "0 events");
  assert.equal(L.plural(2, "policy", "policies"), "2 policies");
});

test("bytes scales and never prints a wrong unit", () => {
  assert.equal(L.bytes(0), "0 B");
  assert.equal(L.bytes(1023), "1023 B");
  assert.equal(L.bytes(1024), "1.00 KiB");
  assert.equal(L.bytes(15 * 1024), "15.0 KiB");
  assert.equal(L.bytes(250 * 1024 * 1024), "250 MiB");
  assert.equal(L.bytes(5 * 1024 ** 5), "5120 TiB");
  assert.equal(L.bytes(Number.NaN), "");
  assert.equal(L.bytes(undefined), "");
});

test("ago steps through units without a 60-minute gap", () => {
  const now = Date.parse("2026-03-10T12:00:00Z");
  const at = (s) => L.ago(now - s * 1000, now);
  assert.equal(at(0), "just now");
  assert.equal(at(4), "just now");
  assert.equal(at(5), "5 s ago");
  assert.equal(at(59), "59 s ago");
  assert.equal(at(60), "1 min ago");
  assert.equal(at(3569), "59 min ago");
  assert.equal(at(3599), "1 h ago");
  assert.equal(at(47 * 3600), "47 h ago");
  assert.equal(at(72 * 3600), "3 days ago");
  assert.equal(at(-30), "just now"); // clock skew: an event stamped slightly in the future
});

test("duration formats milliseconds, seconds and minutes", () => {
  assert.equal(L.duration(null), "");
  assert.equal(L.duration(0), "0 ms");
  assert.equal(L.duration(999.4), "999 ms");
  assert.equal(L.duration(1500), "1.5 s");
  assert.equal(L.duration(42_000), "42 s");
  assert.equal(L.duration(125_000), "2 min 5 s");
});

test("clock never shows 24:00 at midnight and rejects bad input", () => {
  assert.match(L.clock("2026-03-10T00:05:09Z"), /^00:05:09$/);
  assert.match(L.clock("2026-03-10T00:05:09Z", false), /^00:05$/);
  assert.equal(L.clock("not a date"), "");
  assert.equal(L.dateTime("nope"), "");
  assert.match(L.dateTime("2026-03-10T14:30:00Z"), /10 Mar, 14:30:00|Mar 10, 14:30:00/);
});

test("span measures between two timestamps and clamps reversed input", () => {
  assert.equal(L.span("2026-03-10T12:00:00Z", "2026-03-10T12:02:05Z"), "2 min 5 s");
  assert.equal(L.span("2026-03-10T12:02:00Z", "2026-03-10T12:00:00Z"), "0 ms");
  assert.equal(L.span("x", "2026-03-10T12:00:00Z"), "");
});

test("stage names every alert state an analyst can meet", () => {
  assert.equal(L.stage({ status: "new" }).key, "analysing");
  assert.equal(L.stage({ status: "new", triage_state: "failed" }).key, "failed");
  assert.equal(L.stage({ status: "triaged" }).key, "decide");
  assert.equal(L.stage({ status: "rejected" }).key, "rejected");
  assert.equal(L.stage({ status: "approved", action: { state: "executed" } }).key, "done");
  assert.equal(L.stage({ status: "approved", action: { state: "failed" } }).key, "error");
  assert.equal(L.stage({ status: "approved", action: { state: "pending" } }).key, "running");
  assert.equal(L.stage({ status: "approved" }).key, "running");
});

test("queueFilterQuery trims, caps and defaults", () => {
  assert.equal(L.queueFilterQuery({}), "status=needs_decision&limit=50");
  assert.equal(
    L.queueFilterQuery({ status: "all", severity: "high", q: "  root  ", before: 42, limit: 20 }),
    "status=all&severity=high&q=root&before=42&limit=20",
  );
  assert.equal(L.queueFilterQuery({ q: "   " }), "status=needs_decision&limit=50");
  const long = new URLSearchParams(L.queueFilterQuery({ q: "x".repeat(500) })).get("q");
  assert.equal(long.length, 100);
  const tricky = L.queueFilterQuery({ q: "a&b=c" });
  assert.equal(new URLSearchParams(tricky).get("q"), "a&b=c"); // encoded, not injected
  assert.equal(new URLSearchParams(tricky).get("b"), null);
});

test("laneOf separates failed sign-ins and routes each kind", () => {
  assert.equal(L.laneOf(ev({ kind: "auth.login", outcome: "failure" })), "fail");
  assert.equal(L.laneOf(ev({ kind: "auth.login" })), "login");
  assert.equal(L.laneOf(ev({ kind: "iam.key_create" })), "iam");
  assert.equal(L.laneOf(ev({ kind: "iam.policy_attach" })), "iam");
  assert.equal(L.laneOf(ev({ kind: "storage.exposure" })), "storage");
  assert.equal(L.laneOf(ev({ kind: "cloud.trail_tamper" })), "trail");
  assert.equal(L.laneOf(ev({ kind: "net.flow" })), "net");
  assert.equal(L.laneOf(ev({ kind: "something.new" })), "api");
  for (const lane of L.LANES) assert.ok(lane.label && lane.key);
});

test("timeExtent pads, widens a single instant and ignores bad stamps", () => {
  assert.equal(L.timeExtent([]), null);
  assert.equal(L.timeExtent([ev({ ts: "garbage" })]), null);
  const one = L.timeExtent([ev()]);
  assert.equal(one.hi - one.lo, 60 * 60_000);
  const t0 = Date.parse("2026-03-10T12:00:00Z");
  const two = L.timeExtent([ev(), ev({ ts: "2026-03-10T13:00:00Z" }), ev({ ts: "bad" })]);
  assert.ok(two.lo < t0 && two.hi > t0 + 3_600_000);
});

test("timeTicks stay inside the range, are evenly spaced and bounded", () => {
  const lo = Date.parse("2026-03-10T12:07:00Z");
  const hi = Date.parse("2026-03-10T13:52:00Z");
  const ticks = L.timeTicks(lo, hi);
  assert.ok(ticks.length >= 2 && ticks.length <= 12);
  assert.ok(ticks.every((t) => t >= lo && t <= hi));
  const gaps = new Set(ticks.slice(1).map((t, i) => t - ticks[i]));
  assert.equal(gaps.size, 1);
  assert.deepEqual(L.timeTicks(5, 5), L.timeTicks(5, 5));
  const wide = L.timeTicks(0, 400 * 86_400_000);
  assert.ok(wide.length < 100);
});

test("layoutTimeline places marks by time, lanes by kind, and stacks near neighbours", () => {
  const events = [
    ev({ id: 1, ts: "2026-03-10T12:00:00Z", kind: "auth.login", outcome: "failure" }),
    ev({ id: 2, ts: "2026-03-10T12:00:00Z", kind: "auth.login", outcome: "failure" }),
    ev({ id: 3, ts: "2026-03-10T12:30:00Z", kind: "auth.login", outcome: "failure" }),
    ev({ id: 4, ts: "2026-03-10T12:10:00Z", kind: "net.flow" }),
  ];
  const out = L.layoutTimeline(events, { width: 600, laneHeight: 30 });
  assert.deepEqual(out.lanes.map((l) => l.key), ["fail", "net"]);
  const by = Object.fromEntries(out.marks.map((m) => [m.ev.id, m]));
  assert.equal(by[1].level, 0);
  assert.equal(by[2].level, 1); // same instant as mark 1 in the same lane
  assert.equal(by[3].level, 0);
  assert.ok(by[3].x > by[4].x && by[4].x > by[1].x);
  assert.equal(by[4].row, 1);
  assert.ok(out.marks.every((m) => m.x >= 0 && m.x <= 600));
  assert.deepEqual(L.layoutTimeline([], { width: 600, laneHeight: 30 }), { extent: null, lanes: [], marks: [] });
});

test("nextIndex clamps at both ends and copes with empty lists", () => {
  assert.equal(L.nextIndex(0, 0, 1), -1);
  assert.equal(L.nextIndex(-1, 5, 1), 0);
  assert.equal(L.nextIndex(-1, 5, -1), 4);
  assert.equal(L.nextIndex(4, 5, 1), 4);
  assert.equal(L.nextIndex(0, 5, -1), 0);
  assert.equal(L.nextIndex(2, 5, 1), 3);
});

test("isTyping recognises form fields so shortcuts do not fire while typing", () => {
  assert.equal(L.isTyping({ tagName: "INPUT" }), true);
  assert.equal(L.isTyping({ tagName: "textarea" }), true);
  assert.equal(L.isTyping({ tagName: "SELECT" }), true);
  assert.equal(L.isTyping({ tagName: "DIV", isContentEditable: true }), true);
  assert.equal(L.isTyping({ tagName: "BUTTON" }), false);
  assert.equal(L.isTyping(null), false);
  assert.equal(L.isTyping({}), false);
});

test("errorMessage prefers rate-limit wording, then the server message, then a plain default", () => {
  assert.equal(L.errorMessage({ status: 429, retryAfter: 61 }), "Too many attempts. Try again in 2 minutes.");
  assert.equal(L.errorMessage({ status: 429, retryAfter: 30 }), "Too many attempts. Try again in 1 minute.");
  assert.equal(L.errorMessage({ status: 400, message: "bad value" }), "bad value");
  assert.equal(L.errorMessage({}), "Something went wrong. Try again.");
  assert.equal(L.errorMessage(null), "Something went wrong. Try again.");
});

test("eventDetail summarises what matters for each kind without printing 'undefined'", () => {
  assert.equal(
    L.eventDetail(ev({ kind: "auth.login", attrs: { geo: { city: "Lagos", country: "NG" }, mfa_used: false } })),
    "Lagos, NG, no MFA",
  );
  assert.equal(L.eventDetail(ev({ kind: "auth.login", outcome: "failure", attrs: { mfa_used: false, error_code: "InvalidPassword" } })), "InvalidPassword");
  assert.equal(L.eventDetail(ev({ kind: "auth.login", attrs: { mfa_used: true } })), "MFA used");
  assert.equal(L.eventDetail(ev({ kind: "net.flow", dst_ip: "198.51.100.7", attrs: { bytes: 2048, dstport: 443 } })), "2.00 KiB to 198.51.100.7:443");
  assert.equal(L.eventDetail(ev({ kind: "iam.policy_attach", attrs: { policy: "AdministratorAccess", target: "bob" } })), "AdministratorAccess on bob");
  assert.equal(L.eventDetail(ev({ kind: "iam.key_create", attrs: {} })), "key for ?");
  assert.equal(L.eventDetail(ev({ kind: "storage.exposure", resource: "logs-bucket" })), "logs-bucket");
  for (const kind of ["auth.login", "net.flow", "iam.policy_attach", "iam.key_create", "iam.principal_create", "x"]) {
    assert.ok(!/undefined|null|NaN/.test(L.eventDetail(ev({ kind, attrs: {} }))), kind);
  }
  assert.equal(L.eventWho(ev({ actor: "ana" })), "ana");
  assert.equal(L.eventWho(ev({ resource: "main-trail" })), "main-trail");
  assert.equal(L.eventWho(ev()), "unknown");
});

test("flowHeight grows with volume and stays inside its bounds", () => {
  assert.equal(L.flowHeight(0, 100), 4);
  assert.equal(L.flowHeight(-5, 100), 4);
  assert.equal(L.flowHeight(10, 0), 4);
  assert.equal(L.flowHeight(100, 100), 18);
  assert.ok(L.flowHeight(10, 1000) < L.flowHeight(500, 1000));
  assert.equal(L.flowHeight(1e12, 1000), 18); // a value above the stated maximum cannot overflow the lane
});

test("humanKey and contextValue render values a person can read", () => {
  assert.equal(L.humanKey("failed_logins"), "Failed logins");
  assert.equal(L.contextValue("bytes_out", 2048), "2.00 KiB");
  assert.equal(L.contextValue("count", 7), "7");
  assert.equal(L.contextValue("ratio", 3.14159), "3.14");
  assert.equal(L.contextValue("seen", true), "yes");
  assert.equal(L.contextValue("seen", false), "no");
  assert.equal(L.contextValue("x", null), "");
  assert.equal(L.contextValue("x", undefined), "");
  assert.equal(L.contextValue("name", "ana"), "ana");
  assert.equal(L.contextValue("list", [1, 2]), "[1,2]");
  assert.ok(L.contextValue("big", { v: "x".repeat(500) }).endsWith("..."));
  assert.ok(L.contextValue("big", { v: "x".repeat(500) }).length <= 160);
});

test("every action kind the backend can propose has wording in all four tables", () => {
  const kinds = Object.keys(L.ACTION_LABEL);
  for (const kind of kinds) {
    assert.ok(L.ACTION_EFFECT[kind], `effect text for ${kind}`);
    if (kind !== "no_action") assert.ok(L.ACTION_DONE[kind], `done text for ${kind}`);
  }
  assert.equal(L.actionText("lock_account", "ana"), "Lock account ana");
  assert.equal(L.actionText("no_action", ""), "Close without action");
  assert.equal(L.actionText("mystery", "x"), "mystery x");
});

test("audit labels cover the events the backend writes", async () => {
  const { readFileSync } = await import("node:fs");
  const src = ["audit.py", "alerts.py", "approvals.py", "auth.py", "enforce.py", "worker.py", "cli.py", "triage/service.py", "api/app.py", "db.py"]
    .map((f) => {
      try { return readFileSync(new URL(`../../src/kestrel/${f}`, import.meta.url), "utf8"); } catch { return ""; }
    })
    .join("\n");
  const written = new Set([...src.matchAll(/["']((?:alert|action|rule|sim|auth|maintenance|user|ingest_key)\.[a-z_]+)["']/g)].map((m) => m[1]));
  const missing = [...written].filter((k) => !(k in L.AUDIT_LABEL));
  assert.deepEqual(missing, [], "audit actions with no readable label");
});
