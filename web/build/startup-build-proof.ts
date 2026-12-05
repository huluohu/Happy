import {
  closeSync,
  fstatSync,
  openSync,
  constants,
  readSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { gunzipSync } from "node:zlib";
import type { Plugin } from "vite";

const maxAsset = 24 * 1024 * 1024;
const assetPath = /^assets\/[A-Za-z0-9_.-]+\.(?:js|css)$/;
const locales = new Set(["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"]);
const sidecarPrefix = "happy-internal-gzip/";
type Chunk = {
  imports: string[];
  dynamicImports: string[];
  modules: Record<string, number>;
};
type Owner = string | null;

function sha256(bytes: Buffer) {
  return createHash("sha256").update(bytes).digest("hex");
}

function within(root: string, path: string) {
  const rel = relative(root, path);
  return rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
}

export function measureStartup(
  files: ReadonlyMap<string, Buffer>,
  chunks: ReadonlyMap<string, Chunk>,
  locale: string,
  owner: (id: string) => Owner,
) {
  if (!locales.has(locale)) throw Error("Unsupported proof locale");
  function read(name: string) {
    const bytes = files.get(name);
    if (!bytes || bytes.length > maxAsset)
      throw Error("Missing or oversized proof asset");
    return bytes;
  }
  function representation(file: string, sidecar?: string) {
    const identity = read(file);
    if (sidecar && files.has(sidecar)) {
      const gzip = read(sidecar);
      try {
        if (
          !gunzipSync(gzip, {
            maxOutputLength: Math.max(1, identity.length),
          }).equals(identity)
        )
          throw Error();
      } catch {
        throw Error("Proof gzip sidecar does not match identity");
      }
      return {
        file,
        encoding: "gzip",
        bytes: gzip.length,
        identityBytes: identity.length,
        sha256: sha256(gzip),
      };
    }
    return {
      file,
      encoding: "identity",
      bytes: identity.length,
      identityBytes: identity.length,
      sha256: sha256(identity),
    };
  }

  // Only the app's generated index and local bundle references, not arbitrary HTML.
  const html = read("index.html").toString("utf8");
  if (html.length > 64 * 1024) throw Error("Oversized proof index");
  const roots = new Set<string>();
  const css = new Set<string>();
  let entries = 0;
  for (const match of html.matchAll(/<(script|link)\b[^>]*>/gi)) {
    const tag = match[0];
    const fields = new Map<string, string>();
    for (const attr of tag.matchAll(
      /\s([a-z][a-z0-9-]*)\s*=\s*("(?:[^"]*)"|'(?:[^']*)')/gi,
    )) {
      const key = attr[1].toLowerCase();
      if (fields.has(key)) throw Error("Duplicate proof index attribute");
      fields.set(key, attr[2].slice(1, -1));
    }
    const script = match[1].toLowerCase() === "script";
    if (script && fields.get("type") !== "module")
      throw Error("Unsupported proof index script");
    const rel = fields.get("rel");
    if (!script && rel !== "modulepreload" && rel !== "stylesheet") continue;
    const name = fields.get(script ? "src" : "href")?.replace(/^\//, "") ?? "";
    if (
      !assetPath.test(name) ||
      !name.endsWith(rel === "stylesheet" ? ".css" : ".js")
    )
      throw Error("Unsupported local proof entry");
    if (script) entries++;
    (rel === "stylesheet" ? css : roots).add(name);
  }
  if (entries === 0) throw Error("Missing proof entry");

  const startup = new Set<string>();
  const all = new Set<string>();
  function closure(
    seed: Iterable<string>,
    visited: Set<string>,
    dynamic: boolean,
  ) {
    const pending = [...seed];
    while (pending.length) {
      const file = pending.pop()!;
      if (visited.has(file)) continue;
      const chunk = chunks.get(file);
      if (
        !chunk ||
        !assetPath.test(file) ||
        !file.endsWith(".js") ||
        visited.size >= 4096
      )
        throw Error("Unknown proof JS chunk");
      visited.add(file);
      pending.push(...chunk.imports);
      if (dynamic) pending.push(...chunk.dynamicImports);
    }
  }
  closure(roots, startup, false);
  closure(roots, all, true);
  const asset = (name: string) =>
    representation(name, sidecarPrefix + name + ".gz");
  const startupJS = [...startup].sort().map(asset);
  const dynamicOnlyJS = [...all]
    .filter((name) => !startup.has(name))
    .sort()
    .map(asset);
  const selected = [...files.keys()].filter(
    (name) =>
      name.startsWith("assets/central-locale-" + locale + "-") &&
      /^assets\/central-locale-(?:zh-Hans|zh-Hant|lzh-Hant|en|fr|eo)-[A-Za-z0-9_-]{8}\.json$/.test(
        name,
      ) &&
      name.slice(("assets/central-locale-" + locale + "-").length).length ===
        13,
  );
  if (selected.length !== 1)
    throw Error("Expected one selected locale in proof");
  const ownership = Object.fromEntries(
    [...all].sort().map((name) => {
      const lengths = new Map<Owner, number>();
      for (const [id, length] of Object.entries(chunks.get(name)!.modules)) {
        if (!Number.isSafeInteger(length) || length < 0)
          throw Error("Invalid proof rendered length");
        const pkg = owner(id);
        lengths.set(pkg, (lengths.get(pkg) ?? 0) + length);
      }
      return [
        name,
        [...lengths.entries()]
          .sort(([a], [b]) =>
            !a ? (b ? 1 : 0) : !b ? -1 : a < b ? -1 : a > b ? 1 : 0,
          )
          .map(([pkg, renderedLength]) => ({ package: pkg, renderedLength })),
      ];
    }),
  );
  return {
    schema: "happy-startup-static-build-proof-v1",
    scope:
      "generated local static startup JS closure; dynamic-only JS separate; gzip sidecar where byte-equal to identity; not a browser transfer or timing result",
    ownershipScope:
      "Rollup renderedLength units, not compressed bytes; null is unresolved or virtual; repository source is separate from verified installed npm package ownership",
    startupJS,
    startupJSBytes: startupJS.reduce((sum, item) => sum + item.bytes, 0),
    dynamicOnlyJS,
    stylesheets: [...css].sort().map(asset),
    selectedLocale: representation(
      selected[0],
      sidecarPrefix + "central-locales/" + selected[0] + ".gz",
    ),
    html: representation("index.html"),
    ownership,
  };
}

function readJSON(path: string) {
  const fd = openSync(
    path,
    constants.O_RDONLY |
      (constants.O_NONBLOCK ?? 0) |
      (constants.O_NOFOLLOW ?? 0),
  );
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 2 * 1024 * 1024)
      throw Error("Unsupported proof metadata file");
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const n = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (!n) throw Error("Changed proof metadata file");
      offset += n;
    }
    if (readSync(fd, Buffer.alloc(1), 0, 1, null))
      throw Error("Changed proof metadata file");
    return { value: JSON.parse(bytes.toString("utf8")), sha256: sha256(bytes) };
  } finally {
    closeSync(fd);
  }
}

function packageOwner(webRoot: string) {
  const root = realpathSync(webRoot);
  const src = join(root, "src");
  const lockFile = readJSON(join(root, "package-lock.json"));
  const lock = lockFile.value;
  if (
    lock.lockfileVersion !== 3 ||
    !lock.packages ||
    typeof lock.packages !== "object"
  )
    throw Error("Unsupported proof lock");
  const nodeRoot = realpathSync(join(root, "node_modules"));
  const resolved = new Map<string, Owner>();
  const identify = (id: string): Owner => {
    if (!isAbsolute(id) || id.includes("?") || id.includes("\0")) return null;
    let file: string;
    try {
      file = realpathSync(id);
    } catch {
      return null;
    }
    if (within(src, file)) return "repository-source";
    if (!within(nodeRoot, file)) return null;
    const segments = relative(nodeRoot, file).split(sep);
    const nested = segments.lastIndexOf("node_modules");
    const offset = nested + 1;
    const last = offset + (segments[offset]?.startsWith("@") ? 2 : 1);
    if (segments.length <= last) return null;
    const name = segments.slice(offset, last).join("/");
    if (!/^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name))
      return null;
    const key = "node_modules/" + segments.slice(0, last).join("/");
    if (resolved.has(key)) return resolved.get(key)!;
    let owner: Owner = null;
    try {
      const dir = join(nodeRoot, ...segments.slice(0, last));
      const pkg = readJSON(join(dir, "package.json")).value;
      const locked = Object.hasOwn(lock.packages, key)
        ? lock.packages[key]
        : null;
      if (
        pkg.name === name &&
        locked?.version === pkg.version &&
        typeof pkg.version === "string" &&
        /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$/.test(pkg.version)
      ) {
        owner = "pkg:npm/" + name.replace("@", "%40") + "@" + pkg.version;
      }
    } catch {
      /* Unverified ownership remains unknown. */
    }
    resolved.set(key, owner);
    return owner;
  };
  return { identify, lockSha256: lockFile.sha256 };
}

export function startupBuildProof(reportPath: string, locale: string): Plugin {
  if (
    !isAbsolute(reportPath) ||
    !reportPath.endsWith(".json") ||
    !locales.has(locale)
  )
    throw Error(
      "Explicit absolute JSON proof path and supported locale required",
    );
  let webRoot: string;
  let output: string;
  return {
    name: "happy-startup-build-proof",
    apply: "build",
    enforce: "post",
    configResolved(config) {
      if (config.build.write === false)
        throw Error("Startup proof requires final build output");
      webRoot = config.root;
      const target = resolve(webRoot, config.build.outDir);
      const proofDir = realpathSync(dirname(reportPath));
      const webReal = realpathSync(webRoot);
      let targetReal = target;
      try {
        targetReal = realpathSync(target);
      } catch {
        targetReal = join(
          realpathSync(dirname(target)),
          relative(dirname(target), target),
        );
      }
      output = join(proofDir, relative(dirname(reportPath), reportPath));
      if (
        within(webReal, output) ||
        within(target, output) ||
        within(targetReal, output)
      )
        throw Error("Proof path must be outside source and served output");
    },
    writeBundle: {
      order: "post",
      handler(_options, bundle) {
        const files = new Map<string, Buffer>();
        const chunks = new Map<string, Chunk>();
        for (const item of Object.values(bundle)) {
          const name = item.fileName;
          if (item.type === "chunk") {
            chunks.set(name, {
              imports: item.imports,
              dynamicImports: item.dynamicImports,
              modules: Object.fromEntries(
                Object.entries(item.modules).map(([id, module]) => [
                  id,
                  module.renderedLength,
                ]),
              ),
            });
            files.set(name, Buffer.from(item.code));
          } else if (
            name === "index.html" ||
            name.startsWith("assets/") ||
            name.startsWith(sidecarPrefix)
          ) {
            files.set(name, Buffer.from(item.source));
          }
        }
        const { identify, lockSha256 } = packageOwner(webRoot);
        const report = {
          ...measureStartup(files, chunks, locale, identify),
          lockSha256,
        };
        const body = JSON.stringify(report, null, 2) + "\n";
        if (Buffer.byteLength(body) > 4 * 1024 * 1024)
          throw Error("Oversized startup proof report");
        writeFileSync(output, body, {
          flag: "wx",
          mode: 0o600,
        });
      },
    },
  };
}
