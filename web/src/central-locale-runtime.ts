import { locales, type Locale } from "./preferences.ts";

type LocaleRows<K extends string> = Record<Locale, Readonly<Record<K, string>>>;

function localeRows<K extends string>(keys: readonly K[]): LocaleRows<K> {
  const placeholder = freezeLocaleRow<K>(
    Object.fromEntries(keys.map((key) => [key, ""])),
  );
  return Object.fromEntries(
    locales.map((locale) => [locale, placeholder]),
  ) as unknown as LocaleRows<K>;
}

function freezeLocaleRow<K extends string>(raw: object) {
  return Object.freeze(
    Object.assign(Object.create(null) as Record<K, string>, raw),
  );
}

function isRecord(raw: unknown): raw is Record<string, unknown> {
  return raw !== null && typeof raw === "object" && !Array.isArray(raw);
}

function checkedLocaleRow<K extends string>(raw: unknown, keys: readonly K[]) {
  if (
    !isRecord(raw) ||
    Object.keys(raw).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(raw, key) || typeof raw[key] !== "string")
  )
    throw new Error("central_locale_unavailable");
  return freezeLocaleRow<K>(raw);
}

export function createCentralLocaleCatalog<K extends string>(
  keys: readonly K[],
  load: (locale: Locale) => Promise<unknown>,
  featureKeys: Readonly<Record<string, readonly string[]>> = {},
) {
  const messages = localeRows(keys);
  const namespaces = Object.entries(featureKeys);
  const features = Object.fromEntries(
    namespaces.map(([name, keys]) => [name, localeRows(keys)]),
  );
  const loaded = new Set<Locale>();
  const pending = new Map<Locale, Promise<void>>();

  function prepare(locale: Locale): Promise<void> {
    if (!locales.includes(locale))
      return Promise.reject(new Error("central_locale_unavailable"));
    if (loaded.has(locale)) return Promise.resolve();
    const existing = pending.get(locale);
    if (existing) return existing;
    const operation = Promise.resolve()
      .then(() => load(locale))
      .then((content) => {
        if (
          !isRecord(content) ||
          Object.keys(content).length !== (namespaces.length ? 3 : 2) ||
          !Object.hasOwn(content, "locale") ||
          content.locale !== locale ||
          !Object.hasOwn(content, "messages")
        )
          throw new Error("central_locale_unavailable");
        const central = checkedLocaleRow(content.messages, keys);
        const selectedFeatures: [string, Readonly<Record<string, string>>][] =
          [];
        if (namespaces.length) {
          const bundled = content.features;
          if (
            !Object.hasOwn(content, "features") ||
            !isRecord(bundled) ||
            Object.keys(bundled).length !== namespaces.length
          )
            throw new Error("central_locale_unavailable");
          for (const [name, keys] of namespaces) {
            if (!Object.hasOwn(bundled, name))
              throw new Error("central_locale_unavailable");
            selectedFeatures.push([
              name,
              checkedLocaleRow(bundled[name], keys),
            ]);
          }
        }
        // Commit both catalog types only after all selected text validates.
        // There are no deferred callbacks or reactive observers between writes.
        messages[locale] = central;
        for (const [name, row] of selectedFeatures)
          features[name][locale] = row;
        loaded.add(locale);
      })
      .finally(() => pending.delete(locale));
    pending.set(locale, operation);
    return operation;
  }

  return { messages, features, prepare };
}

type Outcome = "committed" | "unchanged" | "failed" | "superseded";

// Selection and persistence belong to the caller; loading never changes them.
export function createLatestLocaleChoice(
  prepare: (locale: Locale) => Promise<void>,
  current: () => Locale,
  commit: (locale: Locale) => void,
) {
  let generation = 0;
  let disposed = false;
  return {
    async select(locale: Locale): Promise<Outcome> {
      if (disposed) return "superseded";
      const ticket = ++generation;
      if (locale === current()) return "unchanged";
      try {
        await prepare(locale);
      } catch {
        return !disposed && ticket === generation ? "failed" : "superseded";
      }
      if (disposed || ticket !== generation) return "superseded";
      commit(locale);
      return "committed";
    },
    dispose() {
      disposed = true;
      generation++;
    },
  };
}

export const centralLocaleAssetLimit = 256 << 10;

// Assets are shipped by the same complete app build; retries use a fresh fetch,
// not a possibly cached failed dynamic import. Only the selected URL is used.
export async function fetchCentralLocaleAsset(
  url: string,
  request: typeof fetch = fetch,
): Promise<unknown> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  const fallback = () => new Error("central_locale_unavailable");
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  try {
    const response = await request(url, {
      mode: "same-origin",
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: controller.signal,
    });
    reader = response.body?.getReader();
    if (
      !reader ||
      !response.ok ||
      response.redirected ||
      response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
        "application/json"
    ) {
      throw fallback();
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let bytes = 0;
    let text = "";
    for (;;) {
      const part = await reader.read();
      if (controller.signal.aborted) throw fallback();
      if (part.done) break;
      bytes += part.value.byteLength;
      if (bytes > centralLocaleAssetLimit) throw fallback();
      text += decoder.decode(part.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    clearTimeout(timeout);
    if (reader) {
      void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }
}

// Start the regular application once, and only with its selected catalogue ready.
// A rejected startup has no preference or application effect and can retry.
export function createCentralLocaleBootstrap(
  selected: Locale,
  prepare: (locale: Locale) => Promise<void>,
  mount: () => void,
  onFailure: () => void,
) {
  let pending: Promise<void> | null = null;
  let mounted = false;
  return function start(): Promise<void> {
    if (pending) return pending;
    if (mounted) return Promise.resolve();
    const operation = Promise.resolve()
      .then(() => prepare(selected))
      .then(
        () => {
          mounted = true;
          mount();
        },
        () => onFailure(),
      )
      .finally(() => {
        pending = null;
      });
    pending = operation;
    return operation;
  };
}
