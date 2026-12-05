import test from "node:test";
import { gunzipSync } from "node:zlib";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { centralLocaleAssets } from "../build/central-locale-assets.ts";
import { localeKeys, messages } from "../src/locales.ts";
import { fileMessages } from "../src/file-browser-locales.ts";
import { wafMessages } from "../src/waf-locales.ts";
import { oidcMessages } from "../src/oidc-locales.ts";
import { passkeyMessages } from "../src/passkey-locales.ts";
import { dlnaMessages } from "../src/dlna-locales.ts";
import { mcpMessages } from "../src/mcp-locales.ts";
import { localAIText } from "../src/local-ai-locales.ts";
import { rcloneMessages } from "../src/rclone-locales.ts";
import { grpcMessages } from "../src/grpc-locales.ts";
import { storageCapacityMessages } from "../src/storage-capacity-locales.ts";
import { deviceIdentityMessages } from "../src/device-identity-locales.ts";
import { webdavMessages } from "../src/webdav-locales.ts";
import { iconMessages } from "../src/icon-library-locales.ts";
import { dockerMessages } from "../src/docker-locales.ts";
import { assistantOperationText } from "../src/assistant-operation-locales.ts";
import { assistantEventText } from "../src/assistant-event-locales.ts";
import type { Locale } from "../src/preferences.ts";

const featureRows = {
  fileMessages,
  wafMessages,
  oidcMessages,
  passkeyMessages,
  dlnaMessages,
  mcpMessages,
  localAIText,
  rcloneMessages,
  grpcMessages,
  storageCapacityMessages,
  deviceIdentityMessages,
  webdavMessages,
  iconMessages,
  dockerMessages,
  assistantOperationText,
  assistantEventText,
};
const localizedFeatures = (locale: Locale) =>
  Object.fromEntries(
    Object.entries(featureRows).map(([key, rows]) => [key, rows[locale]]),
  );

test("production generation shards every exact authored dictionary without inlining optional values", () => {
  const transform = centralLocaleAssets().transform;
  assert.equal(typeof transform, "function");
  const emitted: { type: string; name: string; source: string }[] = [];
  const fake = {
    emitFile(asset: (typeof emitted)[number]): string {
      emitted.push(asset);
      return "E" + emitted.length;
    },
  };
  const result = Reflect.apply(
    transform as (...args: unknown[]) => unknown,
    fake,
    [
      "unconsumed original",
      fileURLToPath(new URL("../src/locales.ts", import.meta.url)),
    ],
  ) as { code: string };
  assert.equal(emitted.length, 6);
  for (let i = 0; i < localeKeys.length; i++) {
    const locale = localeKeys[i];
    assert.equal(emitted[i].type, "asset");
    assert.equal(emitted[i].name, "central-locale-" + locale + ".json");
    assert.deepEqual(JSON.parse(emitted[i].source), {
      locale,
      messages: messages[locale],
      features: localizedFeatures(locale),
    });
    const resourceLabels = JSON.parse(emitted[i].source).features
      .dockerMessages;
    for (const key of [
      "resourceRead",
      "resourceTitle",
      "resourceUsage",
      "resourceLimit",
      "resourcePids",
      "resourceMissing",
      "resourceError",
    ]) {
      assert.equal(typeof resourceLabels[key], "string");
      assert.ok(resourceLabels[key].trim());
    }
    assert.match(result.code, new RegExp("ROLLUP_FILE_URL_E" + (i + 1)));
    assert.ok(!result.code.includes(messages[locale].incomplete));
  }
  assert.match(
    result.code,
    /locale=>fetchCentralLocaleAsset\(urls\[locale\]\)/,
  );
  assert.ok(!result.code.includes("preload"));
});

test("sidecars use only emitted central JSON references, not similarly named bundle content", () => {
  const plugin = centralLocaleAssets();
  const refs = new Map<string, string>();
  const sidecars = new Map<string, Uint8Array>();
  const bundle: Record<string, { type: string; source: string }> = {};
  const fake = {
    emitFile(asset: {
      name?: string;
      fileName?: string;
      source: string | Uint8Array;
    }) {
      if (asset.fileName) {
        sidecars.set(asset.fileName, asset.source as Uint8Array);
        return "sidecar";
      }
      const name = "assets/" + asset.name!.replace(".json", "-A17x_31b.json");
      const ref = "ref-" + refs.size;
      refs.set(ref, name);
      bundle[name] = { type: "asset", source: asset.source as string };
      return ref;
    },
    getFileName(ref: string) {
      return refs.get(ref);
    },
  };
  Reflect.apply(plugin.transform as (...args: unknown[]) => unknown, fake, [
    "",
    fileURLToPath(new URL("../src/locales.ts", import.meta.url)),
  ]);
  const fakeName = "assets/central-locale-en-L00kal1k.json";
  bundle[fakeName] = bundle[refs.get("ref-0")!]!;
  bundle["assets/ordinary-L00kal1k.json"] = bundle[fakeName]!;
  const replacedName = refs.get("ref-1")!;
  bundle[replacedName] = {
    type: "asset",
    source: bundle[replacedName]!.source + " ",
  };
  const hook = plugin.generateBundle;
  assert.ok(hook && typeof hook !== "function");
  Reflect.apply(hook.handler, fake, [{}, bundle, true]);
  assert.equal(sidecars.size, localeKeys.length - 1);
  for (const name of refs.values()) {
    const stored = sidecars.get(
      "happy-internal-gzip/central-locales/" + name + ".gz",
    );
    if (name === replacedName) assert.equal(stored, undefined);
    else {
      assert.ok(stored);
      assert.equal(gunzipSync(stored).toString("utf8"), bundle[name]!.source);
    }
  }
  assert.equal(
    sidecars.has("happy-internal-gzip/central-locales/" + fakeName + ".gz"),
    false,
  );
});

test("Vite emits exact gzip bytes for all six final immutable central catalogues", async () => {
  const { build } = await import("vite");
  const built = await build({
    configFile: false,
    publicDir: false,
    logLevel: "silent",
    plugins: [centralLocaleAssets()],
    build: {
      write: false,
      rollupOptions: {
        input: fileURLToPath(new URL("../src/locales.ts", import.meta.url)),
      },
    },
  });
  assert.ok("output" in built);
  const sidecars = built.output.filter((item) => item.fileName.endsWith(".gz"));
  assert.equal(sidecars.length, localeKeys.length);
  for (const locale of localeKeys) {
    const published = built.output.find(
      (item) =>
        item.fileName.startsWith("assets/central-locale-" + locale + "-") &&
        item.fileName.endsWith(".json") &&
        item.fileName.slice(
          ("assets/central-locale-" + locale + "-").length,
          -5,
        ).length === 8,
    );
    assert.ok(published?.type === "asset");
    const coded = sidecars.find(
      (item) =>
        item.fileName ===
        "happy-internal-gzip/central-locales/" + published.fileName + ".gz",
    );
    assert.ok(coded?.type === "asset");
    assert.deepEqual(
      gunzipSync(Buffer.from(coded.source)),
      Buffer.from(published.source),
    );
    assert.deepEqual(
      JSON.parse(Buffer.from(published.source).toString("utf8")),
      {
        locale,
        messages: messages[locale],
        features: localizedFeatures(locale),
      },
    );
  }
});

test("production keeps the existing feature modules synchronous and forwards only sixteen stable dictionaries", () => {
  const transform = centralLocaleAssets().transform;
  for (const [module, key] of [
    ["file-browser", "fileMessages"],
    ["waf", "wafMessages"],
    ["oidc", "oidcMessages"],
    ["passkey", "passkeyMessages"],
    ["dlna", "dlnaMessages"],
    ["mcp", "mcpMessages"],
    ["local-ai", "localAIText"],
    ["rclone", "rcloneMessages"],
    ["grpc", "grpcMessages"],
    ["storage-capacity", "storageCapacityMessages"],
    ["device-identity", "deviceIdentityMessages"],
    ["webdav", "webdavMessages"],
    ["icon-library", "iconMessages"],
    ["docker", "dockerMessages"],
    ["assistant-operation", "assistantOperationText"],
    ["assistant-event", "assistantEventText"],
  ]) {
    const transformed = Reflect.apply(
      transform as (...args: unknown[]) => unknown,
      {},
      [
        "untouched dev dictionary",
        fileURLToPath(
          new URL("../src/" + module + "-locales.ts", import.meta.url),
        ),
      ],
    ) as { code: string };
    assert.match(transformed.code, new RegExp("export const " + key + "\\s*="));
    assert.match(transformed.code, /from ".\/locales.ts"/);
    assert.ok(!transformed.code.includes("import("));
  }
  const unchanged = Reflect.apply(
    transform as (...args: unknown[]) => unknown,
    {},
    [
      "route collection",
      fileURLToPath(new URL("../src/ftp-locales.ts", import.meta.url)),
    ],
  );
  assert.equal(unchanged, undefined);
});
