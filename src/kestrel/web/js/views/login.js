import { h, replace } from "../dom.js";
import { api, setCsrf } from "../api.js";
import { errorMessage } from "../logic.js";
import { brandMark } from "../brand.js";

export function createLogin(onSignedIn) {
  const error = h("p", { class: "form-error", role: "alert" });
  const user = h("input", { class: "input", id: "login-user", name: "username", type: "text", autocomplete: "username", required: true, autocapitalize: "none", spellcheck: "false" });
  const pass = h("input", { class: "input", id: "login-pass", name: "password", type: "password", autocomplete: "current-password", required: true });
  const submit = h("button", { class: "btn btn-primary btn-wide", type: "submit" }, "Sign in");
  const form = h("form", { class: "login-form", novalidate: true },
    h("div", { class: "login-brand" }, brandMark(34), h("span", { class: "brand-word" }, "Kestrel")),
    h("p", { class: "login-lead" }, "Sign in to review alerts and approve responses."),
    h("label", { for: "login-user" }, "Username"), user,
    h("label", { for: "login-pass" }, "Password"), pass,
    error, submit,
  );
  const el = h("main", { class: "login", hidden: true }, form);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.textContent = "";
    if (!user.value.trim() || !pass.value) {
      error.textContent = "Enter your username and password.";
      return;
    }
    submit.disabled = true;
    submit.textContent = "Signing in";
    try {
      const me = await api.post("/api/auth/login", { username: user.value, password: pass.value });
      setCsrf(me.csrf);
      pass.value = "";
      await onSignedIn(me);
    } catch (err) {
      error.textContent = err.status === 401 ? "That username and password do not match." : errorMessage(err);
      pass.select();
    } finally {
      submit.disabled = false;
      submit.textContent = "Sign in";
    }
  });

  return {
    el,
    show(message) {
      el.hidden = false;
      error.textContent = message || "";
      user.focus();
    },
    hide() {
      el.hidden = true;
    },
  };
}
