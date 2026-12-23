import { createApp } from "vue";
import { createPinia } from "pinia";
import { QueryClient, VueQueryPlugin } from "@tanstack/vue-query";
import App from "./App.vue";
import { applyLocalPreferences } from "./app/boot";
import { i18n } from "./app/i18n";
import { router } from "./app/router";
import "./styles/base.css";

// What this browser chose for itself comes first, so the first paint is right.
applyLocalPreferences();

// Server data is read when a page asks and kept only briefly; nothing is
// refetched just because the window regained focus.
const queries = new QueryClient({
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, staleTime: 10_000 },
  },
});

createApp(App)
  .use(createPinia())
  .use(router)
  .use(i18n)
  .use(VueQueryPlugin, { queryClient: queries })
  .mount("#app");
