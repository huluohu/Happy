import type { StaticSitePolicy } from "./api.ts";
function htmlPath(value: string) {
  return (
    !!value &&
    !/[%\\:?#]/u.test(value) &&
    !value.includes("\0") &&
    value.split("/").every((p) => !!p && !p.startsWith(".")) &&
    /\.html$/.test(value)
  );
}
export function staticIndexOrder(p: StaticSitePolicy): string[] | null {
  const indexes = p.indexFiles ?? [];
  if (
    p.version !== "rebuild-v1" ||
    !Array.isArray(indexes) ||
    indexes.length > 4 ||
    new Set(indexes).size !== indexes.length ||
    indexes.some(
      (v) => typeof v !== "string" || !htmlPath(v) || v.includes("/"),
    )
  )
    return null;
  return [...indexes];
}
export function moveStaticIndex(
  p: StaticSitePolicy,
  source: number,
  direction: -1 | 1,
): string[] | null {
  const indexes = staticIndexOrder(p),
    destination = source + direction;
  if (
    !indexes ||
    !Number.isInteger(source) ||
    (direction !== -1 && direction !== 1) ||
    source < 0 ||
    source >= indexes.length ||
    destination < 0 ||
    destination >= indexes.length
  )
    return null;
  [indexes[source], indexes[destination]] = [
    indexes[destination]!,
    indexes[source]!,
  ];
  return indexes;
}
export function staticPolicyError(p?: StaticSitePolicy): string | null {
  if (!p) return null;
  if (
    p.version !== "rebuild-v1" ||
    !["revalidate", "no-store"].includes(p.cacheMode)
  )
    return "static-cache";
  if (!staticIndexOrder(p)) return "static-index";
  if (p.notFoundFile && !htmlPath(p.notFoundFile)) return "static-not-found";
  if (p.spaFallback && (!htmlPath(p.spaFallback) || p.notFoundFile))
    return "static-fallback";
  return null;
}
