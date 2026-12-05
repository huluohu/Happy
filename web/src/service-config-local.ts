import {
  parseServiceConfigReport,
  type ServiceConfigReport,
} from "./service-config-wire.ts";

const maximumBytes = 8 * 1024 * 1024;
const failed = () => new Error("Local configuration report could not be read");

// Deliberately separate from the pure comparison model and HTTP transport:
// this boundary never creates an APIError or transmits a name or byte.
export async function readLocalServiceConfig(
  file: File,
  signal?: AbortSignal,
): Promise<ServiceConfigReport> {
  const wallDeadline = Date.now() + 8000,
    monotonicDeadline = performance.now() + 8000;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined,
    stream: ReadableStream<Uint8Array> | undefined,
    cancelWait: (() => void) | undefined,
    stopped = false,
    cancelled = false,
    complete = false;
  const cancel = () => {
    if (cancelled || (!reader && !stream)) return;
    cancelled = true;
    try {
      // Never await cleanup: a broken stream may never acknowledge cancel.
      void (reader ? reader.cancel() : stream!.cancel()).catch(() => {});
    } catch {
      /* Cleanup cannot replace the local outcome. */
    }
  };
  const abort = () => {
    stopped = true;
    cancel();
    cancelWait?.();
  };
  const check = () => {
    if (
      signal?.aborted ||
      Date.now() >= wallDeadline ||
      performance.now() >= monotonicDeadline
    )
      abort();
    if (stopped) throw failed();
  };
  const wait = async <T>(pending: Promise<T>): Promise<T> => {
    let stop: () => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      stop = () => reject(failed());
    });
    cancelWait = stop;
    const raced = Promise.race([pending, cancellation]);
    void raced.catch(() => {});
    try {
      check();
      const value = await raced;
      check();
      return value;
    } finally {
      if (cancelWait === stop) cancelWait = undefined;
    }
  };
  const timer = setTimeout(abort, 8000);
  signal?.addEventListener("abort", abort, { once: true });
  try {
    check();
    const size = file.size;
    if (!Number.isSafeInteger(size) || size <= 0 || size > maximumBytes)
      throw failed();
    stream = file.stream();
    check();
    reader = stream.getReader();
    check();
    const bytes = new Uint8Array(size);
    const typedArrayName = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      Symbol.toStringTag,
    )?.get;
    const typedArrayBytes = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )?.get;
    let received = 0;
    for (;;) {
      check();
      const part = await wait(reader.read());
      if (part.done) break;
      const chunk = part.value;
      if (typedArrayName?.call(chunk) !== "Uint8Array") throw failed();
      const length: unknown = typedArrayBytes?.call(chunk);
      if (
        typeof length !== "number" ||
        length > maximumBytes - received ||
        length > size - received
      )
        throw failed();
      bytes.set(chunk, received);
      received += length;
    }
    check();
    if (received !== size) throw failed();
    const text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes);
    check();
    const report = parseServiceConfigReport(text);
    check();
    complete = true;
    return report;
  } catch {
    // Stream, UTF-8 and parser details are never user-controlled UI messages.
    throw failed();
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
    if (!complete) cancel();
    try {
      reader?.releaseLock();
    } catch {
      /* A hostile pending read need not release immediately. */
    }
  }
}
