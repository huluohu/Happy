import {
  decodeFileRecord,
  fileSHA256,
  FileDownloadInterrupted,
  MAX_FILE_BYTES,
  validateFileRecord,
  validFileErrorStatus,
  type FileDownloadProgress,
  type FileItem,
  type FileStage,
  type FileTransport,
} from "./file-browser-model.ts";
import { ownedMountedMediaItem } from "./owned-folders-model.ts";
// Only this transport may attest a decoded, same-origin folder refusal.
// A rejection thrown by fetch is not an authenticated server decision.
class FolderSessionEnded extends Error {}
export function folderDownloadSessionEnded(error: unknown): boolean {
  return error instanceof FolderSessionEnded;
}

function requireDownloadEnvelope(h: Headers, bytes: number) {
  if (
    h.get("Content-Type") !== "application/octet-stream" ||
    h.get("Content-Length") !== String(bytes) ||
    h.get("Cache-Control") !== "no-store" ||
    h.get("X-Content-Type-Options") !== "nosniff" ||
    h.get("Referrer-Policy") !== "no-referrer" ||
    !/^attachment(?:;|$)/i.test(h.get("Content-Disposition") ?? "") ||
    !(() => {
      const directives = (h.get("Content-Security-Policy") ?? "")
        .split(";")
        .map((s) => s.trim())
        .filter(Boolean);
      return (
        directives.length === 2 &&
        directives.includes("sandbox") &&
        directives.includes("default-src 'none'")
      );
    })() ||
    h.has("Content-Encoding")
  )
    throw Error("files_invalid");
}
const decoder = () =>
  new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/** request MUST enforce raw UTF8/duplicate-safe parseFileJSON, 4KiB request,
 * 2MiB success/1KiB error, 8s control deadline and exact management routes.
 * Parsed-object validation cannot reconstruct discarded duplicate keys.
 * headers is the canonical shared session-header source, read per dispatch.
 */
export function createFileTransport(
  request: FileTransport["json"],
  headers: () => Record<string, string>,
  folderDownload?: string,
): FileTransport {
  return scopedFileTransport(request, headers, folderDownload, false);
}

// Only the mounted folder's verified read path may use the larger record.
// This does not grant ordinary upload, mutation, or flat-vault access.
export function createMountedMediaDownload(
  request: FileTransport["json"],
  headers: () => Record<string, string>,
  parent: string,
): FileTransport["download"] {
  if (!/^d-[0-9a-f]{32}$/.test(parent)) throw Error("files_invalid");
  return scopedFileTransport(request, headers, parent, true).download;
}

function scopedFileTransport(
  request: FileTransport["json"],
  headers: () => Record<string, string>,
  folderDownload: string | undefined,
  mountedMedia: boolean,
): FileTransport {
  let payloadActive = false;
  async function payload<T>(
    external: AbortSignal,
    run: (
      signal: AbortSignal,
      wait: <V>(p: Promise<V>, idle?: number) => Promise<V>,
      own: (
        reader:
          | ReadableStreamDefaultReader<Uint8Array>
          | ReadableStream<Uint8Array>,
      ) => void,
      deadlineExpired: () => boolean,
    ) => Promise<T>,
  ): Promise<T> {
    if (payloadActive) throw Error("files_busy");
    if (external.aborted) throw Error("cancelled");
    payloadActive = true;
    const controller = new AbortController();
    const held: {
      reader: ReadableStreamDefaultReader<Uint8Array> | null;
      body: ReadableStream<Uint8Array> | null;
    } = { reader: null, body: null };
    let cancelWait: ((reason: Error) => void) | undefined;
    const abort = () => {
      controller.abort();
      if (held.reader) void held.reader.cancel().catch(() => {});
      cancelWait?.(Error("cancelled"));
    };
    let timedOut = false;
    const expire = () => {
      if (!controller.signal.aborted) timedOut = true;
      abort();
    };
    const timer = setTimeout(expire, 120000);
    external.addEventListener("abort", abort, { once: true });
    const wait = async <V>(promise: Promise<V>, idle = 0): Promise<V> => {
      let cancel: (reason: Error) => void = () => {};
      const cancellation = new Promise<never>((_, reject) => {
        cancel = reject;
      });
      // Retain only the active wait, not one shared Promise reaction per chunk.
      cancelWait = cancel;
      let idleTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        if (idle > 0) idleTimer = setTimeout(expire, idle);
        if (controller.signal.aborted) cancel(Error("cancelled"));
        return await Promise.race([promise, cancellation]);
      } finally {
        if (idleTimer !== undefined) clearTimeout(idleTimer);
        if (cancelWait === cancel) cancelWait = undefined;
      }
    };
    try {
      if (external.aborted) abort();
      return await run(
        controller.signal,
        wait,
        (r) => {
          if ("getReader" in r) held.body = r;
          else held.reader = r;
          if (controller.signal.aborted) void r.cancel().catch(() => {});
        },
        () => timedOut,
      );
    } finally {
      clearTimeout(timer);
      external.removeEventListener("abort", abort);
      controller.abort();
      if (held.reader) {
        try {
          held.reader.releaseLock();
        } catch {
          /* Pending read is cancelled by abort. */
        }
      }
      if (held.body && !held.body.locked)
        void held.body.cancel().catch(() => {});
      payloadActive = false;
    }
  }
  async function read(
    response: Response,
    limit: number,
    wait: <V>(p: Promise<V>, idle?: number) => Promise<V>,
    own: (
      r: ReadableStreamDefaultReader<Uint8Array> | ReadableStream<Uint8Array>,
    ) => void,
    idleError = () => Error("files_expired"),
    receive?: (size: number) => void,
    retained?: { bytes: Uint8Array; size: number },
  ): Promise<Uint8Array> {
    if (!response.body) throw Error("files_invalid");
    const r = response.body.getReader();
    own(r);
    // One bounded accumulation buffer, not an unbounded list of tiny chunks.
    const result = retained?.bytes ?? new Uint8Array(limit);
    let size = retained?.size ?? 0;
    let idleDeadline = Date.now() + 10000;
    try {
      for (;;) {
        const remaining = idleDeadline - Date.now();
        if (remaining <= 0) throw idleError();
        const next = await wait(r.read(), remaining);
        if (next.done) break;
        if (
          !(next.value instanceof Uint8Array) ||
          next.value.length > limit - size
        )
          throw Error("files_size");
        result.set(next.value, size);
        size += next.value.length;
        if (retained) retained.size = size;
        if (next.value.length > 0) {
          idleDeadline = Date.now() + 10000;
          receive?.(size);
        }
      }
      return size === limit ? result : result.slice(0, size);
    } catch (e) {
      // A hostile source may never settle cancellation; still release custody.
      void r.cancel().catch(() => {});
      throw e;
    } finally {
      if (retained) {
        try {
          r.releaseLock();
        } catch {
          /* The outer abort cleanup cancels pending reads. */
        }
      }
    }
  }
  async function checked(
    response: Response,
    wait: <V>(p: Promise<V>, idle?: number) => Promise<V>,
    own: (
      r: ReadableStreamDefaultReader<Uint8Array> | ReadableStream<Uint8Array>,
    ) => void,
    selection?: FileItem,
    range = false,
  ): Promise<void> {
    if (response.redirected || response.headers.has("Content-Encoding"))
      throw Error("files_invalid");
    if (response.status !== 200) {
      if (
        response.status < 400 ||
        response.status > 599 ||
        !/^application\/json(?:;\s*charset=utf-8)?$/i.test(
          response.headers.get("Content-Type") ?? "",
        )
      )
        throw Error("files_invalid");
      const raw = decoder().decode(await read(response, 1024, wait, own));
      const result = (await decodeFileRecord("error", raw)) as { code: string };
      if (!validFileErrorStatus(result.code, response.status))
        throw Error("files_invalid");
      if (
        selection &&
        folderDownload &&
        response instanceof Response &&
        response.status === 401 &&
        result.code === "unauthorized" &&
        response.type === "basic" &&
        response.headers.get("Cache-Control") === "no-store" &&
        typeof location !== "undefined" &&
        location.protocol === "https:" &&
        response.url ===
          location.origin +
            "/api/files/folders/download" +
            (range ? "-range" : "")
      )
        throw new FolderSessionEnded(result.code);
      // Only the decoded refusal of this exact directory read invalidates
      // its listing. A rejected fetch with a similar message is not proof.
      if (
        selection &&
        folderDownload &&
        response.headers.get("Cache-Control") === "no-store" &&
        (result.code === "files_conflict" || result.code === "files_not_found")
      )
        throw Object.assign(Error(result.code), {
          code: result.code,
          status: response.status,
          staleDownloadParent: folderDownload,
          fileId: selection.id,
          revision: selection.revision,
        });
      throw Object.assign(Error(result.code), {
        code: result.code,
        status: response.status,
      });
    }
  }
  return {
    json: <T>(path: string, body?: unknown, signal?: AbortSignal) =>
      request<T>(path, body, signal),
    upload(
      stageId: string,
      file: File,
      signal: AbortSignal,
    ): Promise<FileStage> {
      return payload(signal, async (s, wait, own) => {
        await validateFileRecord("stageRequest", { stageId });
        if (
          !Number.isSafeInteger(file.size) ||
          file.size < 0 ||
          file.size > MAX_FILE_BYTES
        )
          throw Error("files_size");
        const response = await wait(
          fetch("/api/files/stages/body", {
            method: "POST",
            credentials: "same-origin",
            redirect: "error",
            cache: "no-store",
            referrerPolicy: "no-referrer",
            headers: {
              ...headers(),
              "Content-Type": "application/octet-stream",
              "X-Happy-File-Stage": stageId,
            },
            body: file,
            signal: s,
          }).then((response) => {
            // Own even late headers after cancellation has won the wait race.
            if (response.body) own(response.body);
            return response;
          }),
        );
        await checked(response, wait, own);
        if (
          !/^application\/json(?:;\s*charset=utf-8)?$/i.test(
            response.headers.get("Content-Type") ?? "",
          ) ||
          response.headers.has("Content-Encoding")
        )
          throw Error("files_invalid");
        const raw = decoder().decode(
          await read(response, 2_097_152, wait, own),
        );
        return (await decodeFileRecord("stage", raw)) as FileStage;
      });
    },
    download(
      candidate: FileItem,
      signal: AbortSignal,
      progress?: (event: FileDownloadProgress) => void,
    ): Promise<Blob> {
      return payload(signal, async (s, wait, own, deadlineExpired) => {
        const item = mountedMedia
          ? ownedMountedMediaItem(candidate)
          : candidate;
        if (!mountedMedia) await validateFileRecord("item", item);
        if (item.trashed) throw Error("files_forbidden");
        const response = await wait(
          fetch(
            folderDownload
              ? "/api/files/folders/download"
              : "/api/files/download",
            {
              method: "POST",
              credentials: "same-origin",
              ...(folderDownload ? { mode: "same-origin" as const } : {}),
              redirect: "error",
              cache: "no-store",
              referrerPolicy: "no-referrer",
              headers: { ...headers(), "Content-Type": "application/json" },
              body: JSON.stringify({
                ...(folderDownload ? { parent: folderDownload } : {}),
                fileId: item.id,
                revision: item.revision,
                sha256: item.sha256,
              }),
              signal: s,
            },
          ).then((response) => {
            // Own even late headers after cancellation has won the wait race.
            if (response.body) own(response.body);
            return response;
          }),
        );
        await checked(response, wait, own, item);
        const h = response.headers;
        requireDownloadEnvelope(h, item.bytes);
        if (h.has("Content-Range") || h.has("ETag"))
          throw Error("files_invalid");
        const tag = h.get("X-Happy-Folder-Validator");
        if (folderDownload && tag !== null && !/^"[0-9a-f]{64}"$/.test(tag))
          throw Error("files_invalid");
        const retained =
          folderDownload && tag
            ? { bytes: new Uint8Array(item.bytes), size: 0 }
            : undefined;
        // Filename in Content-Disposition is deliberately never consumed.
        const observe = (
          stage: FileDownloadProgress["stage"],
          received: number,
        ) => {
          if (s.aborted) return;
          try {
            progress?.({ stage, received });
          } catch {
            /* Optional instrumentation must not affect the transfer. */
          }
        };
        let bytes: Uint8Array | undefined;
        const report = progress
          ? (size: number) => observe("receiving", size)
          : undefined;
        try {
          bytes = await read(
            response,
            item.bytes,
            wait,
            own,
            () => new FileDownloadInterrupted(),
            report,
            retained,
          );
        } catch (error) {
          if (signal.aborted && error instanceof FileDownloadInterrupted)
            throw Error("cancelled", { cause: error });
          if (retained && !s.aborted && error instanceof TypeError) {
            // A disconnected body can retain exactly the verified envelope's
            // received prefix; mutable/stale or malformed responses cannot.
            bytes = undefined;
          } else if (
            !signal.aborted &&
            ((!s.aborted && error instanceof TypeError) ||
              (deadlineExpired() &&
                error instanceof Error &&
                (error instanceof TypeError ||
                  error.name === "AbortError" ||
                  error.message === "cancelled")))
          )
            throw new FileDownloadInterrupted();
          else throw error;
        }
        if (
          retained &&
          folderDownload &&
          tag &&
          !s.aborted &&
          !signal.aborted &&
          retained.size > 0 &&
          retained.size < item.bytes &&
          (bytes === undefined || bytes.length < item.bytes)
        ) {
          const start = retained.size;
          const encoded = btoa(
            JSON.stringify({
              parent: folderDownload,
              fileId: item.id,
              revision: item.revision,
              sha256: item.sha256,
            }),
          )
            .replaceAll("+", "-")
            .replaceAll("/", "_")
            .replace(/=+$/, "");
          const requestSuffix = () =>
            wait(
              fetch("/api/files/folders/download-range", {
                method: "GET",
                mode: "same-origin",
                credentials: "same-origin",
                redirect: "error",
                cache: "no-store",
                referrerPolicy: "no-referrer",
                headers: {
                  ...headers(),
                  "X-Happy-Folder-Download": encoded,
                  Range: "bytes=" + start + "-",
                  "If-Range": tag,
                },
                signal: s,
              }).then((r) => {
                if (r.body) own(r.body);
                return r;
              }),
              10000,
            );
          let resume = await requestSuffix();
          for (const delay of [100, 250]) {
            if (resume.status !== 429) break;
            let busy = false;
            try {
              await checked(resume, wait, own);
            } catch (error) {
              busy =
                !s.aborted &&
                error instanceof Error &&
                error.message === "files_busy";
            }
            if (!busy) throw new FileDownloadInterrupted();
            // The broken stream can hold the one volume read lease briefly.
            // Only a confirmed busy response with no body bytes may be polled.
            await wait(
              new Promise<void>((resolve) => setTimeout(resolve, delay)),
            );
            if (s.aborted) throw Error("cancelled");
            resume = await requestSuffix();
          }
          // Between the first response and its range the volume can go
          // away or the selected revision can move out of this directory.
          if (
            resume.status === 401 ||
            resume.status === 404 ||
            resume.status === 409 ||
            resume.status === 503
          )
            await checked(resume, wait, own, item, true);
          // Do not append a complete 200, unknown/stale ETag or offset.
          if (
            resume.redirected ||
            resume.status !== 206 ||
            resume.headers.get("ETag") !== tag ||
            resume.headers.get("Content-Range") !==
              "bytes " + start + "-" + (item.bytes - 1) + "/" + item.bytes
          )
            throw new FileDownloadInterrupted();
          requireDownloadEnvelope(resume.headers, item.bytes - start);
          try {
            bytes = await read(
              resume,
              item.bytes,
              wait,
              own,
              () => new FileDownloadInterrupted(),
              report,
              retained,
            );
          } catch (error) {
            if (!s.aborted && error instanceof TypeError)
              throw new FileDownloadInterrupted();
            throw error;
          }
        }
        if (
          !signal.aborted &&
          (deadlineExpired() ||
            (!s.aborted && (bytes === undefined || bytes.length < item.bytes)))
        )
          throw new FileDownloadInterrupted();
        if (!bytes) throw Error("files_invalid");
        if (!s.aborted && bytes.length === item.bytes && progress)
          observe("verifying", bytes.length);
        if (
          s.aborted ||
          bytes.length !== item.bytes ||
          (await wait(fileSHA256(bytes))) !== item.sha256 ||
          s.aborted
        )
          throw Error("files_invalid");
        return new Blob([bytes as Uint8Array<ArrayBuffer>], {
          type: "application/octet-stream",
        });
      });
    },
  };
}
