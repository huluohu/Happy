import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { brotliDecompressSync } from "node:zlib";
import { compressEntry } from "../build/static-entry-brotli.ts";

test("only the canonical entry gets a deterministic smaller exact pair", () => {
  const name = "assets/index-A17x_31b.js";
  const body = "console.log('owned fixture é');\n".repeat(250);
  const pair = compressEntry(name, body, true);
  assert.ok(pair);
  assert.deepEqual(pair, compressEntry(name, body, true));
  assert.deepEqual(brotliDecompressSync(pair.source), Buffer.from(body));
  const digest = (bytes: string | Uint8Array) =>
    createHash("sha256").update(bytes).digest("hex");
  assert.equal(
    pair.manifest,
    name + "\n" + digest(body) + "\n" + digest(pair.source) + "\n",
  );
  assert.equal(compressEntry(name, body, false), undefined);
  assert.equal(
    compressEntry("assets/helper-A17x_31b.js", body, true),
    undefined,
  );
  assert.equal(
    compressEntry("assets/index-A17x_31b.css", body, true),
    undefined,
  );
  assert.equal(compressEntry(name, "x", true), undefined);
});

test("one miniature offline Vite fixture emits an exact hidden entry pair", async (t) => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { build } = await import("vite");
  const { staticEntryBrotli } = await import("../build/static-entry-brotli.ts");
  const { immutableStaticGzip } = await import(
    "../build/immutable-static-gzip.ts"
  );
  const root = await mkdtemp(join(tmpdir(), "happy-owned-br-fixture-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(
      join(root, "index.html"),
      '<script type="module" src="/local.js"></script>',
    ),
    writeFile(
      join(root, "local.js"),
      'import "./style.css"; console.log("' +
        "synthetic same-origin fixture ".repeat(300) +
        '"); import("./optional.js");',
    ),
    writeFile(
      join(root, "optional.js"),
      'console.log("' +
        "private isolated optional fixture ".repeat(300) +
        '");',
    ),
    writeFile(join(root, "style.css"), ".owned{color:green}"),
  ]);
  const built = await build({
    root,
    configFile: false,
    logLevel: "silent",
    publicDir: false,
    plugins: [immutableStaticGzip(), staticEntryBrotli()],
    build: { write: false },
  });
  assert.ok(!Array.isArray(built) && "output" in built);
  const generated = built.output;
  const entry = generated.find((x) => x.type === "chunk" && x.isEntry);
  assert.ok(entry && entry.type === "chunk");
  const packed = generated.filter((x) => x.fileName.endsWith(".br"));
  assert.equal(packed.length, 1);
  const file = packed[0];
  assert.ok(file?.type === "asset" && typeof file.source !== "string");
  assert.equal(
    file.fileName,
    "happy-internal-gzip/brotli-entry/" + entry.fileName + ".br",
  );
  assert.deepEqual(brotliDecompressSync(file.source), Buffer.from(entry.code));
  assert.ok(
    generated.some(
      (x) => x.fileName === "happy-internal-gzip/" + entry.fileName + ".gz",
    ),
  );
});
