import tailwindcss from "@tailwindcss/vite";
import VueI18nPlugin from "@intlify/unplugin-vue-i18n/vite";
import vue from "@vitejs/plugin-vue";
import { fileURLToPath, URL } from "node:url";
import { defineConfig } from "vite";

// The console owns every address outside /api, /legacy and the old console's
// own files. Its own files are served under /app/, so they never collide with
// the old console's /assets. index.html is the page for all of its routes.
export default defineConfig({
  base: "/app/",
  publicDir: false,
  plugins: [
    vue(),
    tailwindcss(),
    // Messages are compiled at build time: the page's content security policy
    // has no room for eval, which the runtime compiler would need.
    VueI18nPlugin({
      include: [fileURLToPath(new URL("./src/locales/**", import.meta.url))],
      // Messages may hold literal angle brackets, as in a command to copy.
      strictMessage: false,
    }),
  ],
  build: { outDir: "dist", emptyOutDir: true },
});
