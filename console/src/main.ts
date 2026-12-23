import { createApp } from "vue";
import { createPinia } from "pinia";
import App from "./App.vue";
import { applyLocalPreferences } from "./app/boot";
import { i18n } from "./app/i18n";
import { router } from "./app/router";
import "./styles/base.css";

// What this browser chose for itself comes first, so the first paint is right.
applyLocalPreferences();

createApp(App).use(createPinia()).use(i18n).use(router).mount("#app");
