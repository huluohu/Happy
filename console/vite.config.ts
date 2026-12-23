import tailwindcss from "@tailwindcss/vite";
import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vite";

// The console owns every address outside /api, /legacy and the old console's
// own files. Its own files are served under /app/, so they never collide with
// the old console's /assets. index.html is the page for all of its routes.
export default defineConfig({
  base: "/app/",
  publicDir: false,
  plugins: [vue(), tailwindcss()],
  build: { outDir: "dist", emptyOutDir: true },
});
