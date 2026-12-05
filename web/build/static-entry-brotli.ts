import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import {
  brotliCompressSync,
  brotliDecompressSync,
  constants,
  gzipSync,
} from "node:zlib";
import type { Plugin } from "vite";

const entry = /^assets\/index-[A-Za-z0-9_-]{8}\.js$/;
const privateDir = "happy-internal-gzip/brotli-entry";
const sha = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");

export function compressEntry(
  fileName: string,
  code: string,
  isEntry: boolean,
) {
  if (!isEntry || !entry.test(fileName)) return;
  const identity = Buffer.from(code, "utf8");
  if (identity.length > 8 * 1024 * 1024) return;
  const source = brotliCompressSync(identity, {
    params: {
      [constants.BROTLI_PARAM_MODE]: constants.BROTLI_MODE_TEXT,
      [constants.BROTLI_PARAM_QUALITY]: 11,
    },
  });
  if (
    source.length >=
    Math.min(identity.length, gzipSync(identity, { level: 6 }).length)
  )
    return;
  if (!brotliDecompressSync(source).equals(identity)) {
    throw new Error("Brotli entry failed byte verification");
  }
  return {
    fileName: privateDir + "/" + fileName + ".br",
    source,
    manifest: fileName + "\n" + sha(identity) + "\n" + sha(source) + "\n",
  };
}

export function staticEntryBrotli(): Plugin {
  return {
    name: "happy-static-entry-brotli",
    apply: "build",
    enforce: "post",
    generateBundle: {
      order: "post",
      handler(_options, bundle) {
        const pairs = Object.values(bundle).flatMap((item) => {
          const pair =
            item.type === "chunk" &&
            compressEntry(item.fileName, item.code, item.isEntry);
          return pair ? [pair] : [];
        });
        if (pairs.length > 1)
          throw new Error("Multiple canonical Brotli entries");
        const pair = pairs[0];
        if (!pair) return;
        this.emitFile({
          type: "asset",
          fileName: pair.fileName,
          source: pair.source,
        });
        this.emitFile({
          type: "asset",
          fileName: privateDir + "/manifest",
          source: pair.manifest,
        });
      },
    },
  };
}
