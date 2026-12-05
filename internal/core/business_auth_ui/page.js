(() => {
  "use strict";
  const data = JSON.parse(document.getElementById("auth-data").textContent);
  const root = document.documentElement;
  const preferences = document.getElementById("auth-preferences");
  const locale = document.getElementById("auth-lang");
  const theme = document.getElementById("auth-theme");
  const forms = Array.from(
    document.querySelectorAll("form[data-auth-path]"),
    (node) => ({
      node,
      submit: node.querySelector('[type="submit"]'),
      fields: Array.from(node.querySelectorAll("[required]")),
    }),
  );
  const password = document.getElementById("auth-password");
  const toggle = document.getElementById("auth-password-toggle");
  const locales = ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"];
  const themes = ["system", "molin", "jize", "cangqiu", "yaolu"];
  const titleKeys = {
    login: "loginTitle",
    session: "sessionTitle",
    required: "requiredTitle",
    credentials: "credentialsTitle",
    forbidden: "forbiddenTitle",
    busy: "busyTitle",
    locked: "lockedTitle",
    "return-unavailable": "returnUnavailableTitle",
    "session-expired": "sessionExpiredTitle",
  };
  const submitKeys = {
    login: ["signIn", "signingIn"],
    continue: ["continueOriginal", "continuingOriginal"],
    logout: ["signOut", "signingOut"],
  };
  const returnIntent = /^[a-f0-9]{48}$/.test(root.dataset.returnIntent ?? "")
    ? root.dataset.returnIntent
    : "";
  let pendingForm = null;
  const messages = () => data.messages[root.lang];
  const syncToggle = () => {
    if (!toggle || !password) return;
    const visible = password.type === "text";
    toggle.textContent = messages()[visible ? "hidePassword" : "showPassword"];
    toggle.setAttribute("aria-pressed", String(visible));
  };
  const syncSubmit = () => {
    for (const form of forms) {
      const pending = pendingForm === form.node;
      form.submit.disabled = pendingForm !== null;
      form.submit.textContent =
        messages()[submitKeys[form.node.dataset.authPurpose][pending ? 1 : 0]];
      form.node.setAttribute("aria-busy", String(pending));
    }
  };
  const requiredFields = forms.flatMap((form) => form.fields);
  const setRequiredError = (field, invalid) => {
    const error = document.getElementById(field.id + "-error");
    field.setAttribute("aria-invalid", String(invalid));
    error.hidden = !invalid;
    if (invalid) field.setAttribute("aria-describedby", error.id);
    else field.removeAttribute("aria-describedby");
  };
  for (const field of requiredFields) {
    field.addEventListener("input", () => {
      if (field.value.length > 0) setRequiredError(field, false);
    });
  }
  const apply = () => {
    locale.value = locales.includes(locale.value) ? locale.value : "en";
    theme.value = themes.includes(theme.value) ? theme.value : "system";
    root.lang = locale.value;
    root.dataset.theme = theme.value;
    const copy = messages();
    for (const node of document.querySelectorAll("[data-i18n]"))
      node.textContent = copy[node.dataset.i18n];
    for (const node of document.querySelectorAll("[data-theme-name]"))
      node.textContent = data.names[root.lang][node.dataset.themeName];
    document.title = copy[titleKeys[root.dataset.kind]] + " · Happy";
    const query = new URLSearchParams({
      lang: root.lang,
      theme: theme.value,
    }).toString();
    const getQuery = query + (returnIntent ? "&ri=" + returnIntent : "");
    for (const node of document.querySelectorAll("[data-auth-path]")) {
      const post = node.getAttribute("method") === "post";
      node.setAttribute(
        post ? "action" : "href",
        node.dataset.authPath + "?" + (post ? query : getQuery),
      );
    }
    syncToggle();
    syncSubmit();
  };
  preferences.addEventListener("submit", (event) => {
    event.preventDefault();
    apply();
  });
  locale.addEventListener("change", apply);
  theme.addEventListener("change", apply);
  if (toggle && password) {
    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      password.type = password.type === "password" ? "text" : "password";
      syncToggle();
    });
  }
  for (const form of forms)
    form.node.addEventListener("submit", (event) => {
      if (pendingForm !== null) {
        event.preventDefault();
        return;
      }
      let firstInvalid = null;
      for (const field of form.fields) {
        const invalid = field.value.length === 0;
        setRequiredError(field, invalid);
        if (invalid && !firstInvalid) firstInvalid = field;
      }
      if (firstInvalid) {
        event.preventDefault();
        firstInvalid.focus();
        return;
      }
      pendingForm = form.node;
      syncSubmit();
    });
  window.addEventListener("pageshow", () => {
    pendingForm = null;
    syncSubmit();
  });
  window.addEventListener("pagehide", () => {
    if (password) {
      password.value = "";
      password.type = "password";
      syncToggle();
    }
  });
  apply();
  // Native required validation remains available when enhancement cannot load.
  for (const form of forms) form.node.noValidate = true;
  if (
    [
      "required",
      "credentials",
      "forbidden",
      "busy",
      "locked",
      "return-unavailable",
      "session-expired",
    ].includes(root.dataset.kind)
  ) {
    document.getElementById("auth-heading").focus();
  }
})();
