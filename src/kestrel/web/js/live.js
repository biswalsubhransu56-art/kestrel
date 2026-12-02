// Server-sent events with resume. The browser resends Last-Event-ID itself when it reconnects.
export const bus = new EventTarget();
let source = null;
let retryTimer = 0;
let delay = 2000;
export let liveState = "connecting";

function setState(next) {
  if (next === liveState) return;
  liveState = next;
  bus.dispatchEvent(new CustomEvent("state", { detail: next }));
}

export function startLive(checkSession) {
  stopLive();
  setState("connecting");
  const es = new EventSource("/api/stream");
  source = es;
  es.addEventListener("ready", () => {
    delay = 2000;
    setState("live");
  });
  es.addEventListener("change", (e) => {
    try { bus.dispatchEvent(new CustomEvent("change", { detail: JSON.parse(e.data) })); } catch { /* ignore malformed frame */ }
  });
  es.addEventListener("resync", () => bus.dispatchEvent(new Event("resync")));
  es.addEventListener("signed_out", () => {
    stopLive();
    bus.dispatchEvent(new Event("signed-out"));
  });
  es.onerror = () => {
    setState("offline");
    if (es.readyState === EventSource.CLOSED) {
      // The browser gave up (for example after a 401 or 429), so retry by hand with backoff.
      clearTimeout(retryTimer);
      retryTimer = setTimeout(async () => {
        if (source !== es) return;
        if (checkSession && !(await checkSession())) return;
        startLive(checkSession);
      }, delay);
      delay = Math.min(delay * 2, 30000);
    }
  };
}

export function stopLive() {
  clearTimeout(retryTimer);
  if (source) {
    source.close();
    source = null;
  }
}
