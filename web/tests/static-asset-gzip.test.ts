import assert from "node:assert/strict";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import { immutableAssetGzip } from "../build/immutable-static-gzip.ts";

test("builder emits deterministic exact gzip only for hashed public JS and CSS", () => {
  for (const input of [
    ["assets/index-A17x_31b.js", "const running = true;\n".repeat(150)],
    [
      "assets/terminal-renderer-DDGTF8rc.css",
      ".xterm{color:inherit}\n".repeat(150),
    ],
  ] as const) {
    const [name, body] = input;
    const first = immutableAssetGzip(name, body);
    assert.ok(first);
    assert.equal(first.fileName, "happy-internal-gzip/" + name + ".gz");
    assert.deepEqual(gunzipSync(first.source), Buffer.from(body, "utf8"));
    assert.deepEqual(immutableAssetGzip(name, Buffer.from(body)), first);
  }
  for (const name of [
    "index.html",
    "assets/direct.js",
    "assets/asset-12345678.svg",
    "assets/index-A17x_31b.js.map",
    "assets/nested/index-A17x_31b.js",
    "happy-internal-gzip/assets/index-A17x_31b.js.gz",
  ]) {
    assert.equal(immutableAssetGzip(name, "excluded".repeat(1000)), undefined);
  }
  assert.equal(
    immutableAssetGzip("assets/direct-A17x_31b.js", "const a=1;"),
    undefined,
  );
});

test("Vite fixture bundles sidecars matching its final public JS and CSS bytes", async (t) => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { build } = await import("vite");
  const { immutableStaticGzip } = await import(
    "../build/immutable-static-gzip.ts"
  );
  const root = await mkdtemp(join(tmpdir(), "happy-owned-vite-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(
      join(root, "index.html"),
      '<script type="module" src="/entry.js"></script>',
    ),
    writeFile(
      join(root, "entry.js"),
      'import "./owned.css"; console.log("' +
        "owned synthetics ".repeat(250) +
        '")',
    ),
    writeFile(join(root, "owned.css"), ".owned { width: 24px; }\n".repeat(250)),
  ]);
  const built = await build({
    root,
    configFile: false,
    logLevel: "silent",
    publicDir: false,
    plugins: [immutableStaticGzip()],
    build: { write: false, minify: false, cssMinify: false },
  });
  assert.ok("output" in built);
  const names = built.output.filter((a) =>
    /^assets\/.*\.(js|css)$/.test(a.fileName),
  );
  assert.equal(names.length, 2);
  for (const item of names) {
    const sidecar = built.output.find(
      (a) => a.fileName === "happy-internal-gzip/" + item.fileName + ".gz",
    );
    assert.ok(sidecar?.type === "asset" && typeof sidecar.source !== "string");
    const body = item.type === "chunk" ? item.code : item.source;
    assert.deepEqual(
      gunzipSync(sidecar.source),
      typeof body === "string" ? Buffer.from(body) : body,
    );
  }
  assert.deepEqual(
    built.output.filter((a) => a.fileName.endsWith(".gz")).length,
    2,
  );
});
