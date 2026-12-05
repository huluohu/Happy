import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import { centralLocaleAssets } from "./build/central-locale-assets.ts";
import { immutableStaticGzip } from "./build/immutable-static-gzip.ts";
import { staticEntryBrotli } from "./build/static-entry-brotli.ts";
export default defineConfig({
  plugins: [
    centralLocaleAssets(),
    vue(),
    immutableStaticGzip(),
    staticEntryBrotli(),
  ],
  build: { outDir: "dist", emptyOutDir: true },
});
