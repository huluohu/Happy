import { parseServiceConfigReport } from "./service-config-wire.ts";
import { APIError, managementHeaders } from "./api.ts";
import { visibleControlDisclosure } from "./http-text-model.ts";
export interface ServiceConfigRequest {
  version: number;
  names: readonly string[];
}
export interface ServiceConfigArtifact {
  readonly filename: string;
  readonly contentType: string;
  readonly text: string;
  readonly blob: Blob;
  readonly preview: string;
  readonly bytes: number;
}
const maximumBytes = 8 * 1024 * 1024;
const previewBytes = 16 * 1024;
const failed = () => new APIError("service_export_failed");

export async function exportServiceConfiguration(
  request: ServiceConfigRequest,
  signal?: AbortSignal,
): Promise<ServiceConfigArtifact> {
  const controller = new AbortController();
  const wallDeadline = Date.now() + 8000;
  const monotonicDeadline = performance.now() + 8000;
  const expired = () =>
    Date.now() >= wallDeadline || performance.now() >= monotonicDeadline;
  let response: Response | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let finished = false,
    complete = false,
    cancelled = false;
  let cancelWait: ((reason: APIError) => void) | undefined;
  const cancelBody = (body: ReadableStream<Uint8Array>) => {
    try {
      void body.cancel().catch(() => {});
    } catch {
      /* Cleanup cannot replace the outcome. */
    }
  };
  const cancelOwned = () => {
    if (cancelled || (!reader && !response?.body)) return;
    cancelled = true;
    if (reader) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        /* Cancellation can throw or never settle. */
      }
    } else if (response?.body) cancelBody(response.body);
  };
  const abort = () => {
    controller.abort();
    cancelOwned();
    cancelWait?.(failed());
  };
  const timer = setTimeout(abort, 8000);
  signal?.addEventListener("abort", abort, { once: true });
  const check = () => {
    if (expired() || signal?.aborted) abort();
    if (controller.signal.aborted) throw failed();
  };
  const wait = async <T>(pending: Promise<T>): Promise<T> => {
    let cancel: (reason: APIError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      cancel = reject;
    });
    cancelWait = cancel;
    const raced = Promise.race([pending, cancellation]);
    // Both sources stay observed even if the synchronous deadline check fails.
    void raced.catch(() => {});
    try {
      check();
      const value = await raced;
      check();
      return value;
    } finally {
      if (cancelWait === cancel) cancelWait = undefined;
    }
  };
  const typedArrayName = Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )?.get;
  const read = async (limit: number, expected?: number) => {
    if (!response?.body || response.bodyUsed) throw failed();
    reader = response.body.getReader();
    // A single bounded buffer avoids per-chunk metadata growth for tiny chunks.
    const bytes = new Uint8Array(expected ?? limit);
    const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    const prefixDecoder = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    });
    let size = 0,
      previewSize = 0,
      preview = "";
    for (;;) {
      check();
      const part = await wait(reader.read());
      if (part.done) break;
      if (typedArrayName?.call(part.value) !== "Uint8Array") throw failed();
      if (part.value.byteLength > limit - size)
        throw new APIError(
          limit === maximumBytes
            ? "service_export_limit"
            : "service_export_failed",
        );
      if (part.value.byteLength > bytes.length - size) throw failed();
      bytes.set(part.value, size);
      // Validate every byte, but never retain the full decoded export string.
      for (let offset = 0; offset < part.value.byteLength; offset += 65536) {
        check();
        decoder.decode(part.value.subarray(offset, offset + 65536), {
          stream: true,
        });
      }
      const prefix = part.value.subarray(
        0,
        Math.max(0, previewBytes - previewSize),
      );
      preview += prefixDecoder.decode(prefix, { stream: true });
      previewSize += prefix.byteLength;
      size += part.value.byteLength;
    }
    decoder.decode();
    // Do not flush an incomplete codepoint cut by the byte-limited prefix.
    if (size <= previewBytes) preview += prefixDecoder.decode();
    check();
    if (expected !== undefined && size !== expected) throw failed();
    return {
      bytes: expected === undefined ? bytes.slice(0, size) : bytes,
      size,
      preview,
    };
  };
  try {
    check();
    if (
      !record(request, ["version", "names"]) ||
      !version(request.version) ||
      !Array.isArray(request.names) ||
      request.names.length < 1 ||
      request.names.length > 128 ||
      !request.names.every(name) ||
      new Set(request.names).size !== request.names.length
    )
      throw new APIError("invalid_input");
    const names = Object.freeze([...request.names].sort());
    const requestedVersion = request.version;
    response = await wait<Response>(
      fetch("/api/services/export", {
        method: "POST",
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
        headers: {
          ...managementHeaders("services/export"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ version: requestedVersion, names }),
        signal: controller.signal,
      }).then((value) => {
        if (finished || controller.signal.aborted || expired()) {
          if (value.body) cancelBody(value.body);
          throw failed();
        }
        response = value;
        return value;
      }),
    );
    if (response.status !== 200) {
      if (
        response.status < 400 ||
        !/^application\/json(?:; charset=utf-8)?$/.test(
          response.headers.get("Content-Type") ?? "",
        )
      )
        throw failed();
      const errorLength = response.headers.get("Content-Length");
      if (
        errorLength !== null &&
        (!/^(0|[1-9]\d*)$/.test(errorLength) || Number(errorLength) > 4096)
      )
        throw failed();
      const result = await read(
        4096,
        errorLength === null ? undefined : Number(errorLength),
      );
      const error: unknown = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(result.bytes),
      );
      if (
        !error ||
        typeof error !== "object" ||
        Array.isArray(error) ||
        Object.keys(error).length !== 1 ||
        !("code" in error) ||
        typeof error.code !== "string" ||
        !/^[a-z][a-z0-9_]{0,99}$/.test(error.code)
      )
        throw failed();
      if (!safeErrors[response.status]?.includes(error.code)) throw failed();
      throw new APIError(error.code);
    }
    const contentType = "application/json; charset=utf-8";
    const filename = `happy-services-v${requestedVersion}.json`;
    const length = response.headers.get("Content-Length") ?? "";
    if (
      response.headers.get("Content-Disposition") !==
        `attachment; filename="${filename}"` ||
      response.headers.get("Cache-Control") !== "no-store" ||
      response.headers.get("X-Content-Type-Options") !== "nosniff" ||
      response.headers.get("Content-Type") !== contentType ||
      response.headers.has("Content-Range") ||
      response.headers.has("Content-Encoding") ||
      !/^(0|[1-9]\d*)$/.test(length)
    )
      throw failed();
    const expected = Number(length);
    if (!Number.isSafeInteger(expected) || expected > maximumBytes)
      throw new APIError("service_export_limit");
    const result = await read(maximumBytes, expected);
    check();
    const text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(result.bytes);
    const report = parseServiceConfigReport(text);
    if (
      report.version !== requestedVersion ||
      report.names.length !== names.length ||
      !report.names.every((name, i) => name === names[i])
    )
      throw failed();
    check();
    const blob = new Blob([result.bytes], { type: contentType });
    check();
    // Display only: retain original text/Blob bytes unchanged. Bound again
    // because visible control escapes can grow the source prefix.
    const preview = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(
      new TextEncoder()
        .encode(visibleControlDisclosure(result.preview))
        .subarray(0, previewBytes),
      { stream: true },
    );
    check();
    complete = true;
    return Object.freeze({
      filename,
      contentType,
      text,
      blob,
      preview,
      bytes: result.size,
    });
  } catch (error) {
    if (error instanceof APIError) throw error;
    throw failed();
  } finally {
    finished = true;
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
    if (!complete) abort();
    try {
      reader?.releaseLock();
    } catch {
      /* A pending hostile read cannot delay settlement. */
    }
  }
}

const safeErrors: Record<number, readonly string[]> = {
  400: ["invalid_input", "service_export_unsupported_kind"],
  401: ["unauthorized"],
  403: ["forbidden"],
  409: ["config_conflict", "identity_conflict"],
  408: ["request_cancelled"],
  413: ["service_export_limit"],
  429: ["service_export_busy"],
  503: ["closed"],
  500: ["service_export_failed"],
};
type Check = (value: unknown) => boolean;
const record = (
  v: unknown,
  required: string[],
  optional: string[] = [],
): v is Record<string, unknown> =>
  !!v &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  required.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
const integer: Check = (v) =>
  typeof v === "number" && Number.isSafeInteger(v) && !Object.is(v, -0);
const version: Check = (v) => integer(v) && (v as number) >= 0;
const name: Check = (v) =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v);
