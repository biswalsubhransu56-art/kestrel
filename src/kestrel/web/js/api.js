let csrf = "";

export class ApiError extends Error {
  constructor(status, code, message, retryAfter) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export const signal = new EventTarget();

export function setCsrf(token) {
  csrf = token || "";
}

export async function request(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = csrf;
  let res;
  try {
    res = await fetch(path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the server. Check that it is running.");
  }
  let data = null;
  const text = await res.text();
  if (text) {
    try { data = JSON.parse(text); } catch { data = null; }
  }
  if (!res.ok) {
    const info = (data && data.error) || {};
    const retry = Number(res.headers.get("retry-after")) || undefined;
    if (res.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/me") signal.dispatchEvent(new Event("signed-out"));
    throw new ApiError(res.status, info.code || "error", info.message || `Request failed (${res.status})`, retry);
  }
  return data;
}

export const api = {
  get: (path) => request("GET", path),
  post: (path, body) => request("POST", path, body === undefined ? {} : body),
};
