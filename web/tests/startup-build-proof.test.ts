import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build, type Plugin } from "vite";
import { immutableStaticGzip } from "../build/immutable-static-gzip.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import {
  measureStartup,
  startupBuildProof,
} from "../build/startup-build-proof.ts";

const files = new Map([
  [
    "index.html",
    Buffer.from(
      '<script type="module" src="/assets/a.js"></script><link rel="modulepreload" href="/assets/b.js"><link rel="stylesheet" href="/assets/a.css">',
    ),
  ],
  ["assets/a.js", Buffer.from("entry")],
  ["assets/b.js", Buffer.from("shared")],
  ["assets/c.js", Buffer.from("terminal")],
  ["assets/a.css", Buffer.from("css")],
  ["assets/central-locale-en-AbCd1234.json", Buffer.from("{}")],
  ["assets/central-locale-fr-AbCd1234.json", Buffer.from("{}")],
]);
const gzip = gzipSync(files.get("assets/a.js")!);
files.set("happy-internal-gzip/assets/a.js.gz", gzip);
const chunks = new Map([
  [
    "assets/a.js",
    {
      imports: ["assets/b.js"],
      dynamicImports: ["assets/c.js"],
      modules: { one: 1, unknown: 2 },
    },
  ],
  ["assets/b.js", { imports: [], dynamicImports: [], modules: {} }],
  [
    "assets/c.js",
    { imports: ["assets/b.js"], dynamicImports: [], modules: {} },
  ],
]);
const owner = (id: string) => (id === "one" ? "pkg:npm/vue@3.5.44" : null);

test("counts emitted closure once and separates non-JS, deferred JS, and unknown rendered ownership", () => {
  const proof = measureStartup(files, chunks, "en", owner);
  assert.deepEqual(
    proof.startupJS.map((item) => item.file),
    ["assets/a.js", "assets/b.js"],
  );
  assert.equal(proof.startupJSBytes, gzip.length + 6);
  assert.equal(proof.startupJS[1].encoding, "identity");
  assert.deepEqual(
    proof.dynamicOnlyJS.map((item) => item.file),
    ["assets/c.js"],
  );
  assert.deepEqual(
    proof.stylesheets.map((item) => item.file),
    ["assets/a.css"],
  );
  assert.equal(
    proof.selectedLocale.file,
    "assets/central-locale-en-AbCd1234.json",
  );
  assert.deepEqual(proof.ownership["assets/a.js"], [
    { package: "pkg:npm/vue@3.5.44", renderedLength: 1 },
    { package: null, renderedLength: 2 },
  ]);
  assert.doesNotMatch(JSON.stringify(proof), /"unknown"/);
});

test("rejects mismatched sidecars instead of reporting their byte size", () => {
  const wrong = new Map(files);
  wrong.set("happy-internal-gzip/assets/a.js.gz", gzipSync("different"));
  assert.throws(() => measureStartup(wrong, chunks, "en", owner), /sidecar/);
});

test("fails if explicit startup references or selected locales are unsupported or missing", () => {
  const broken = new Map(files);
  broken.set(
    "index.html",
    Buffer.from(
      '<script type="module" src="https://example.invalid/a.js"></script>',
    ),
  );
  assert.throws(() => measureStartup(broken, chunks, "en", owner), /entry/);
  assert.throws(() => measureStartup(files, chunks, "eo", owner), /locale/);
});

test("Vite fixture records the final HTML/chunks but never writes proof inside dist or overwrites an existing proof", async (t) => {
  const temp = mkdtempSync(join(tmpdir(), "happy-startup-vite-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const root = join(temp, "web");
  const outDir = join(temp, "dist");
  const output = join(temp, "proof.json");
  const actualVue = join(root, "node_modules", "vue");
  mkdirSync(actualVue, { recursive: true });
  writeFileSync(
    join(root, "package-lock.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/vue": { version: "3.5.44" } },
    }),
  );
  writeFileSync(
    join(actualVue, "package.json"),
    '{"name":"vue","version":"3.5.44","type":"module","main":"index.js"}',
  );
  writeFileSync(
    join(actualVue, "index.js"),
    'export const direct = () => "synthetic-package";',
  );
  writeFileSync(
    join(root, "index.html"),
    '<!doctype html><html><head></head><body><script type="module" src="/main.js"></script></body></html>',
  );
  writeFileSync(
    join(root, "main.js"),
    'import { direct } from "vue"; document.title = direct(); window.onload = () => import("./later.js");',
  );
  writeFileSync(join(root, "later.js"), 'export default "later"');
  const emitLocale: Plugin = {
    name: "owned-proof-fixture",
    generateBundle() {
      this.emitFile({
        type: "asset",
        fileName: "assets/central-locale-en-AbCd1234.json",
        source: "{}",
      });
    },
  };
  const run = (report: string) =>
    build({
      configFile: false,
      root,
      logLevel: "silent",
      build: { outDir, emptyOutDir: false },
      plugins: [
        emitLocale,
        immutableStaticGzip(),
        startupBuildProof(report, "en"),
      ],
    });
  await run(output);
  const bytes = readFileSync(output, "utf8");
  const proof = JSON.parse(bytes);
  assert.equal(proof.startupJS.length, 1);
  assert.equal(proof.startupJS[0].encoding, "gzip");
  assert.equal(proof.dynamicOnlyJS.length, 1);
  assert.match(bytes, /pkg:npm\/vue@3.5.44/);
  assert.ok(!bytes.includes(temp)); // No serialized host paths for owned or unknown modules.
  assert.ok(!existsSync(join(outDir, "proof.json")));
  await assert.rejects(run(join(outDir, "copy.json")), /outside/);
  const plugin = startupBuildProof(output, "en");
  const resolveConfigHook = plugin.configResolved;
  assert.equal(typeof resolveConfigHook, "function");
  await assert.rejects(run(output), /EEXIST/);
  assert.equal(readFileSync(output, "utf8"), bytes);
});
