import { afterEach, describe, expect, it, vi } from "vitest";
import { request, setSessionStamps, whenSessionEnded } from "../../src/app/api";

describe("request", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends JSON, same-origin and uncached, and reads JSON back", async () => {
    const fetchMock = vi.fn(
      async () => new Response('{"ok":true}', { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await expect(
      request("/api/logout", { method: "POST", body: {} }),
    ).resolves.toEqual({ ok: true });
    const [path, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(path).toBe("/api/logout");
    expect(init).toMatchObject({
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
  });

  it("does not claim to send JSON when there is no body", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await request("/api/auth/mode");
    expect(
      (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].headers,
    ).not.toHaveProperty("Content-Type");
  });

  it("sends the session's stamps once learned, and none without them", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    setSessionStamps(null);
    await request("/api/services");
    expect(
      (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].headers,
    ).not.toHaveProperty("X-Happy-Owner");
    const stamps = { session: "a".repeat(64), owner: "b".repeat(64) };
    setSessionStamps(stamps);
    try {
      await request("/api/cloudflared/status", { method: "POST", body: {} });
    } finally {
      setSessionStamps(null);
    }
    expect(
      (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].headers,
    ).toMatchObject({
      "X-Happy-Session": stamps.session,
      "X-Happy-Owner": stamps.owner,
    });
  });

  it("carries the server's error code", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response('{"code":"password_blocked"}', { status: 400 }),
      ),
    );
    await expect(
      request("/api/setup", { method: "POST", body: {} }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 400,
      code: "password_blocked",
      message: "password_blocked",
    });
  });

  it("names a non-JSON failure by its status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("nope", { status: 503 })),
    );
    await expect(request("/api/x")).rejects.toMatchObject({
      status: 503,
      code: "http_503",
    });
  });

  it("reports a connection that failed as such, and lets a cancelled request through", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("", { status: 500 })),
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    await expect(request("/api/x")).rejects.toMatchObject({
      status: 0,
      code: "network_error",
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("aborted", "AbortError");
      }),
    );
    await expect(request("/api/x")).rejects.toMatchObject({
      name: "AbortError",
    });
  });

  it("tells once when the session is gone", async () => {
    const ended = vi.fn();
    whenSessionEnded(ended);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () => new Response('{"code":"unauthorized"}', { status: 401 }),
      ),
    );
    await expect(request("/api/account/me")).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
    });
    expect(ended).toHaveBeenCalledTimes(1);
  });

  it("keeps the session for a request the server refuses with another word", async () => {
    // A code no device is waiting with: refused without saying whether it exists.
    const ended = vi.fn();
    whenSessionEnded(ended);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response('{"code":"device_request_unavailable"}', {
            status: 401,
          }),
      ),
    );
    await expect(
      request("/api/device-identity/approve/preview", {
        method: "POST",
        body: {},
      }),
    ).rejects.toMatchObject({
      status: 401,
      code: "device_request_unavailable",
    });
    expect(ended).not.toHaveBeenCalled();
  });

  it("still ends the session for a bare 401 that says nothing", async () => {
    const ended = vi.fn();
    whenSessionEnded(ended);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("Sign in", { status: 401 })),
    );
    await expect(request("/api/account/me")).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
    });
    expect(ended).toHaveBeenCalledTimes(1);
  });
});
