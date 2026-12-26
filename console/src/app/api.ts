/** A request the server answered with an error, or could not answer at all. */
/** The instance only takes execute keys shaped `k-` plus 32 hex digits. */
export function executionKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return "k-" + [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    /** The server's error code, `unauthorized`, or `network_error`. */
    readonly code: string,
  ) {
    super(code);
    this.name = "ApiError";
  }
}

interface Options {
  method?: "GET" | "POST" | "PUT";
  body?: unknown;
  signal?: AbortSignal;
}

let sessionEnded: (() => void) | undefined;

/** Registers what happens when a request finds the session gone; called once at startup. */
export function whenSessionEnded(handler: () => void): void {
  sessionEnded = handler;
}

/**
 * The session's two stamps, learned from the account's own session. The
 * management namespaces — tunnels, FRP, WebDAV and their kin — only answer a
 * request that carries both beside the session cookie, so every call sends
 * them while the account has them.
 */
let stamps: { session: string; owner: string } | null = null;

/** The session's two stamps, for callers that must check them themselves. */
export function sessionStamps(): { session: string; owner: string } | null {
  return stamps;
}

/** Replaces the stamps the account learned, or forgets them with null. */
export function setSessionStamps(
  value: { session: string; owner: string } | null,
): void {
  stamps = value;
}

async function errorCode(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json();
    if (
      typeof body === "object" &&
      body !== null &&
      "code" in body &&
      typeof body.code === "string" &&
      body.code
    ) {
      return body.code;
    }
  } catch {
    // Not JSON: the status says enough.
  }
  return `http_${response.status}`;
}

/** Calls the management API. Same-origin, never cached, JSON in and out. */
export async function request<T>(
  path: string,
  options: Options = {},
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: options.method ?? "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        ...(options.body === undefined
          ? undefined
          : { "Content-Type": "application/json" }),
        ...(stamps === null
          ? undefined
          : {
              "X-Happy-Session": stamps.session,
              "X-Happy-Owner": stamps.owner,
            }),
      },
      body:
        options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal,
    });
  } catch (error) {
    throw error instanceof DOMException && error.name === "AbortError"
      ? error
      : new ApiError(0, "network_error");
  }
  if (response.status === 401) throw await refused(response);
  if (!response.ok)
    throw new ApiError(response.status, await errorCode(response));
  return (await response.json()) as T;
}

/**
 * A 401 is the session's end only when the server says so. It also answers
 * 401, with another word, to a request it refuses without saying why — a
 * code nobody is waiting with — and that is not the session's end.
 */
async function refused(response: Response): Promise<ApiError> {
  const code = await errorCode(response);
  if (code === "unauthorized" || code === "http_401") sessionEnded?.();
  return new ApiError(401, code === "http_401" ? "unauthorized" : code);
}

/**
 * Fetches a non-JSON answer — a file the server names itself — with the
 * same session and stamps a JSON call would carry.
 */
export async function download(
  path: string,
  body: unknown,
): Promise<{ filename: string; content: string }> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(stamps === null
          ? undefined
          : {
              "X-Happy-Session": stamps.session,
              "X-Happy-Owner": stamps.owner,
            }),
      },
      body: JSON.stringify(body),
    });
  } catch (error) {
    throw error instanceof DOMException && error.name === "AbortError"
      ? error
      : new ApiError(0, "network_error");
  }
  if (response.status === 401) throw await refused(response);
  if (!response.ok)
    throw new ApiError(response.status, await errorCode(response));
  const filename =
    /filename="([^"]+)"/.exec(
      response.headers.get("Content-Disposition") ?? "",
    )?.[1] ?? "";
  return { filename, content: await response.text() };
}

/**
 * Sends raw bytes with an extra header, the way the file vault moves its
 * payloads: metadata rides in headers, the body is the file itself.
 */
export async function rawPost(
  path: string,
  body: Blob | ArrayBuffer | string,
  headers: Record<string, string>,
): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        ...(stamps === null
          ? undefined
          : {
              "X-Happy-Session": stamps.session,
              "X-Happy-Owner": stamps.owner,
            }),
        ...headers,
      },
      body,
    });
  } catch (error) {
    throw error instanceof DOMException && error.name === "AbortError"
      ? error
      : new ApiError(0, "network_error");
  }
  if (response.status === 401) throw await refused(response);
  if (!response.ok)
    throw new ApiError(response.status, await errorCode(response));
  return response;
}

/** Reads a non-JSON answer as bytes with the server's filename. */
export async function downloadBytes(
  path: string,
  body: unknown,
): Promise<{ filename: string; bytes: ArrayBuffer }> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(stamps === null
          ? undefined
          : {
              "X-Happy-Session": stamps.session,
              "X-Happy-Owner": stamps.owner,
            }),
      },
      body: JSON.stringify(body),
    });
  } catch (error) {
    throw error instanceof DOMException && error.name === "AbortError"
      ? error
      : new ApiError(0, "network_error");
  }
  if (response.status === 401) throw await refused(response);
  if (!response.ok)
    throw new ApiError(response.status, await errorCode(response));
  const filename =
    /filename\*?=(?:UTF-8'')?"?([^";]+)"?/.exec(
      response.headers.get("Content-Disposition") ?? "",
    )?.[1] ?? "";
  return { filename, bytes: await response.arrayBuffer() };
}
