"use strict";
(() => {
  const t = window.happyRegionalTranslate || (key => key);
  const mode = location.hash === "#files" ? "files" : "folder";
  const button = document.getElementById("launch");
  const feedback = document.getElementById("feedback");
  const base = {credentials:"same-origin", cache:"no-store", redirect:"error"};
  let loader;
  const loadOfficialScript = () => {
    if (!loader) loader = new Promise((resolve,reject) => {
      const script = document.createElement("script");
      script.src = "https://apis.google.com/js/api.js";
      script.onerror = () => { loader = undefined; script.remove(); reject(Error()); };
      script.onload = resolve;
      document.head.append(script);
    });
    return loader;
  };
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const me = await fetch("/api/state",base);
      if (!me.ok) throw Error();
      const {sessionStamp} = await me.json();
      if (!sessionStamp) throw Error();
      const call = async (action, body) => {
        const r = await fetch("/api/cloud-storage/google/" + action,{
          ...base, method:"POST",
          headers:{"Content-Type":"application/json","X-Happy-Session":sessionStamp},
          body:JSON.stringify(body)
        });
        if (!r.ok) throw Error();
        return r.json();
      };
      const config = await call("picker-ticket",{mode});
      await loadOfficialScript();
      if (!window.gapi) throw Error();
      await new Promise((resolve,reject) => window.gapi.load("picker",{
        callback:resolve,onerror:reject,timeout:12000,ontimeout:reject
      }));
      const api = window.google.picker;
      const view = new api.DocsView(api.ViewId.DOCS);
      view.setIncludeFolders(mode === "folder");
      view.setSelectFolderEnabled(mode === "folder");
      if (config.folder) view.setParent(config.folder);
      const builder = new api.PickerBuilder()
        .addView(view).setAppId(config.appId).setDeveloperKey(config.key)
        .setOrigin(location.origin).setOAuthToken(config.token)
        .setMaxItems(mode === "folder" ? 1 : 8);
      config.token = "";
      if (mode === "files") builder.enableFeature(api.Feature.MULTISELECT_ENABLED);
      let settled = false;
      builder.setCallback(async (result) => {
        if (settled) return;
        const action = result[api.Response.ACTION];
        if (action !== api.Action.PICKED && action !== api.Action.CANCEL) return;
        settled = true;
        if (action === api.Action.CANCEL) {
          feedback.textContent = t("cancelled");
          button.disabled = false;
          return;
        }
        try {
          const items = result[api.Response.DOCUMENTS].map(d => d[api.Document.ID]);
          await call("picker-apply",{ticket:config.ticket,items});
          location.replace("/cloud-storage");
        } catch {
          feedback.textContent = t("denied");
          button.disabled = false;
        }
      }).build().setVisible(true);
    } catch {
      feedback.textContent = t("pickerfail");
      button.disabled = false;
    }
  });
  button.disabled = false;
})();
