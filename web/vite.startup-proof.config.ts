import { defineConfig, mergeConfig } from "vite";
import ordinary from "./vite.config.ts";
import { startupBuildProof } from "./build/startup-build-proof.ts";

export default defineConfig(
  mergeConfig(ordinary, {
    plugins: [
      startupBuildProof(
        process.env.HAPPY_STARTUP_PROOF_FILE ?? "",
        process.env.HAPPY_STARTUP_PROOF_LOCALE ?? "",
      ),
    ],
  }),
);
