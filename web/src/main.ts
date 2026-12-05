import { createApp } from "vue";
import App from "./App.vue";
import { createCentralLocaleBootstrap } from "./central-locale-runtime";
import { centralLocaleBootstrapLabels, prepareCentralLocale } from "./locales";
import { readPreferences, readPreferenceStorage } from "./preferences";
import "./style.css";
import "./console.css";

const saved = readPreferenceStorage();
const selected = readPreferences(saved).locale;
const labels = centralLocaleBootstrapLabels[selected];
const host = document.getElementById("app");
if (host) {
  const root = host;
  let retry: HTMLButtonElement | null = null;
  const start = createCentralLocaleBootstrap(
    selected,
    prepareCentralLocale,
    () => createApp(App, { initialPreferences: { raw: saved } }).mount(root),
    () => showFailure(),
  );
  function showFailure() {
    if (!retry) {
      const notice = document.createElement("section");
      notice.setAttribute(
        "lang",
        selected === "lzh-Hant" ? "zh-Hant" : selected,
      );
      const status = document.createElement("p");
      status.setAttribute("role", "alert");
      status.textContent = `${labels.language}: ${labels.failed}`;
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = labels.refresh;
      button.onclick = () => {
        button.disabled = true;
        void start();
      };
      retry = button;
      notice.append(status, retry);
      root.replaceChildren(notice);
    }
    retry.disabled = false;
  }
  void start();
}
