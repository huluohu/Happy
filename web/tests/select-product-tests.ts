import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const hostedWorkflowAudit = "workflows.test.ts";

export function selectProductTests(files: string[]) {
  if (!files.includes(hostedWorkflowAudit))
    throw new Error("Missing hosted workflow audit: " + hostedWorkflowAudit);
  const tests = files
    .filter((file) => file.endsWith(".test.ts") && file !== hostedWorkflowAudit)
    .sort();
  if (tests.length === 0) throw new Error("No product tests found");
  return tests;
}

if (import.meta.main) {
  const directory = new URL("./", import.meta.url);
  const entries = readdirSync(directory, { withFileTypes: true });
  for (const entry of entries)
    if (entry.name.endsWith(".test.ts") && !entry.isFile())
      throw new Error("Test entry is not a regular file: " + entry.name);
  const tests = selectProductTests(entries.map((entry) => entry.name));
  const result = spawnSync(
    process.execPath,
    [
      "--experimental-strip-types",
      "--test",
      // Mounted App tests each compile a large fixture. Serialize the image
      // gate to avoid letting the worker count follow the builder's CPU count.
      "--test-concurrency=1",
      ...tests.map((name) =>
        fileURLToPath(new URL("./" + encodeURIComponent(name), directory)),
      ),
    ],
    { stdio: "inherit" },
  );
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
