"use strict";
(async () => {
  const t = window.happyRegionalTranslate || (key => key);
  const query = new URL(location.href).searchParams;
  history.replaceState(null, "", location.pathname);
  const message = document.getElementById("status");
  try {
    const provider = location.pathname.split("/")[3];
    const phase = provider === "dropbox" && location.pathname.split("/")[4] === "write" ? "write/" : "";
    if (!["google", "baidu", "dropbox", "115-reference", "115-open", "alipan-reference", "alipan-open"].includes(provider)) throw Error();
    for (const key of query.keys()) {
      if (!["state", "code", "scope", "authuser", "prompt", "error", "error_description", "iss"].includes(key) ||
          query.getAll(key).length !== 1) throw Error();
    }
    if (query.has("error") || (query.has("iss") &&
        (provider !== "google" || query.get("iss") !== "https://accounts.google.com"))) throw Error();
    const state = query.get("state") || "";
    const code = query.get("code") || "";
    if (!/^[\w-]{43}$/.test(state) || !code || code.length > 8192) throw Error();
    const base = {credentials: "same-origin", cache: "no-store", redirect: "error"};
    const authenticated = await fetch("/api/state", base);
    if (!authenticated.ok) throw Error();
    const {sessionStamp} = await authenticated.json();
    if (!sessionStamp) throw Error();
    const completed = await fetch("/api/cloud-storage/" + provider + "/" + phase + "complete", {
      ...base, method: "POST", headers: {"Content-Type": "application/json", "X-Happy-Session": sessionStamp},
      body: JSON.stringify({state, code})
    });
    if (!completed.ok) throw Error();
    location.replace("/cloud-storage");
  } catch {
    message.textContent = t("consentfail");
  }
})();
