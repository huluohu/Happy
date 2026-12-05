import { managementHeaders } from "./api.ts";
import { iconURL, type IconItem } from "./icon-library-model.ts";
import { fileSHA256 } from "./file-browser-model.ts";

const cap = 128 * 1024;
const signature = [137, 80, 78, 71, 13, 10, 26, 10];
const failed = () => new Error("icon_png_unverified");

export async function verifiedIconPNG(
  item: IconItem,
  session: string,
  signal: AbortSignal,
): Promise<Blob> {
  const path = iconURL(item);
  const headers = managementHeaders("icons/image");
  const current = () =>
    managementHeaders("icons/image")["X-Happy-Session"] === session;
  if (
    !path ||
    item.mediaType !== "image/png" ||
    item.builtin ||
    item.deleted ||
    !session ||
    headers["X-Happy-Session"] !== session ||
    signal.aborted
  )
    throw failed();
  const controller = new AbortController();
  const wall = Date.now() + 6000,
    mono = performance.now() + 6000;
  let cancelWait: (() => void) | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let complete = false;
  const abort = () => {
    controller.abort();
    cancelWait?.();
  };
  const timer = setTimeout(abort, 6000);
  signal.addEventListener("abort", abort, { once: true });
  const check = () => {
    if (
      signal.aborted ||
      Date.now() >= wall ||
      performance.now() >= mono ||
      !current()
    )
      abort();
    if (controller.signal.aborted) throw failed();
  };
  const wait = async <T>(promise: Promise<T>) => {
    const pending = new Promise<never>((_, reject) => {
      cancelWait = () => reject(failed());
    });
    const raced = Promise.race([promise, pending]);
    void raced.catch(() => {});
    try {
      check();
      const result = await raced;
      check();
      return result;
    } finally {
      cancelWait = undefined;
    }
  };
  try {
    check();
    const request = fetch(path, {
      method: "GET",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers,
      signal: controller.signal,
    });
    void request.then(
      (r) => {
        if (controller.signal.aborted && !r.bodyUsed)
          void r.body?.cancel().catch(() => {});
      },
      () => {},
    );
    const response = await wait(request);
    if (
      response.status !== 200 ||
      response.headers.get("Content-Type") !== "image/png" ||
      response.redirected ||
      !response.body ||
      response.bodyUsed
    ) {
      void response.body?.cancel().catch(() => {});
      throw failed();
    }
    reader = response.body.getReader();
    const declared = response.headers.get("Content-Length");
    if (
      declared !== null &&
      (!/^[1-9][0-9]{0,5}$/.test(declared) || Number(declared) > cap)
    )
      throw failed();
    const bytes = new Uint8Array(cap);
    let size = 0;
    for (;;) {
      const chunk = await wait(reader.read());
      if (chunk.done) break;
      if (chunk.value.byteLength > cap - size) throw failed();
      bytes.set(chunk.value, size);
      size += chunk.value.byteLength;
    }
    const png = bytes.subarray(0, size);
    if (
      (declared !== null && size !== Number(declared)) ||
      !signature.every((value, index) => png[index] === value) ||
      (await wait(fileSHA256(png))) !== item.hash
    )
      throw failed();
    check();
    const blob = new Blob([png], { type: "image/png" });
    complete = true;
    return blob;
  } catch {
    abort();
    throw failed();
  } finally {
    if (!complete && reader) void reader.cancel().catch(() => {});
    clearTimeout(timer);
    signal.removeEventListener("abort", abort);
  }
}
