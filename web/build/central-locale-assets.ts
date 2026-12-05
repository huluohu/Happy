import { Buffer } from "node:buffer";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import type { Plugin } from "vite";
import {
  centralLocaleBootstrapLabels,
  localeKeys,
  messages,
} from "../src/locales.ts";
import { centralLocaleAssetLimit } from "../src/central-locale-runtime.ts";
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

const featureTables = [
  ["file-browser-locales.ts", "fileMessages", fileMessages],
  ["waf-locales.ts", "wafMessages", wafMessages],
  ["oidc-locales.ts", "oidcMessages", oidcMessages],
  ["passkey-locales.ts", "passkeyMessages", passkeyMessages],
  ["dlna-locales.ts", "dlnaMessages", dlnaMessages],
  ["mcp-locales.ts", "mcpMessages", mcpMessages],
  ["local-ai-locales.ts", "localAIText", localAIText],
  ["rclone-locales.ts", "rcloneMessages", rcloneMessages],
  ["grpc-locales.ts", "grpcMessages", grpcMessages],
  [
    "storage-capacity-locales.ts",
    "storageCapacityMessages",
    storageCapacityMessages,
  ],
  [
    "device-identity-locales.ts",
    "deviceIdentityMessages",
    deviceIdentityMessages,
  ],
  ["webdav-locales.ts", "webdavMessages", webdavMessages],
  ["icon-library-locales.ts", "iconMessages", iconMessages],
  ["docker-locales.ts", "dockerMessages", dockerMessages],
  [
    "assistant-operation-locales.ts",
    "assistantOperationText",
    assistantOperationText,
  ],
  ["assistant-event-locales.ts", "assistantEventText", assistantEventText],
] as const;

export function centralLocaleAssets(): Plugin {
  const authoredModule = fileURLToPath(
    new URL("../src/locales.ts", import.meta.url),
  );
  const forward = new Map(
    featureTables.map(([module, name]) => [
      fileURLToPath(new URL("../src/" + module, import.meta.url)),
      name,
    ]),
  );
  const featureKeys = Object.fromEntries(
    featureTables.map(([, name, rows]) => [name, Object.keys(rows.en)]),
  );
  const emitted = new Map<string, { locale: string; source: string }>();
  return {
    name: "happy-central-selected-locale",
    enforce: "pre",
    apply: "build",
    buildStart() {
      emitted.clear();
    },
    transform(_source, id) {
      const forwardName = forward.get(id);
      if (forwardName)
        return {
          code: `
            import {localeFeatures} from "./locales.ts";
            export const ${forwardName}=localeFeatures.${forwardName};
          `,
          map: null,
        };
      if (id !== authoredModule) return;
      const keys = Object.keys(messages.en);
      const urls = localeKeys.map((locale) => {
        const features = Object.fromEntries(
          featureTables.map(([, name, rows]) => {
            const row: Readonly<Record<string, string>> = rows[locale];
            const expected = featureKeys[name];
            if (
              Object.keys(row).length !== expected.length ||
              expected.some(
                (key) =>
                  !Object.hasOwn(row, key) || typeof row[key] !== "string",
              )
            )
              throw new Error("central_locale_feature_incomplete");
            return [name, row];
          }),
        );
        const source = JSON.stringify({
          locale,
          messages: messages[locale],
          features,
        });
        if (Buffer.byteLength(source, "utf8") > centralLocaleAssetLimit)
          throw new Error("central_locale_asset_too_large");
        const ref = this.emitFile({
          type: "asset",
          name: `central-locale-${locale}.json`,
          source,
        });
        emitted.set(ref, { locale, source });
        return `${JSON.stringify(locale)}:import.meta.ROLLUP_FILE_URL_${ref}`;
      });
      return {
        code: `
          import {createCentralLocaleCatalog,fetchCentralLocaleAsset} from "./central-locale-runtime.ts";
          const urls={${urls.join(",")}};
          export const localeKeys=${JSON.stringify(localeKeys)};
          export const centralLocaleBootstrapLabels=${JSON.stringify(centralLocaleBootstrapLabels)};
          const catalog=createCentralLocaleCatalog(${JSON.stringify(keys)},locale=>fetchCentralLocaleAsset(urls[locale]),${JSON.stringify(featureKeys)});
          export const localeFeatures=catalog.features;
          export const messages=catalog.messages;
          export const prepareCentralLocale=catalog.prepare;
        `,
        map: null,
      };
    },
    generateBundle: {
      order: "post",
      handler(_options, bundle) {
        for (const [ref, { locale, source }] of emitted) {
          const name = this.getFileName(ref);
          // Resolve only our own emission references, not bundle-wide names.
          const fingerprint = new RegExp(
            "^assets/central-locale-" + locale + "-[A-Za-z0-9_-]{8}\\.json$",
          );
          const item = bundle[name];
          if (!fingerprint.test(name) || item?.type !== "asset") continue;
          const bytes = Buffer.from(source, "utf8");
          if (
            typeof item.source === "string"
              ? item.source !== source
              : !bytes.equals(item.source)
          )
            continue;
          const compressed = gzipSync(bytes, { level: 6 });
          if (compressed.length >= bytes.length) continue;
          this.emitFile({
            type: "asset",
            fileName: "happy-internal-gzip/central-locales/" + name + ".gz",
            source: compressed,
          });
        }
      },
    },
  };
}
