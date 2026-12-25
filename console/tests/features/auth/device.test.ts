import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../src/app/api";
import {
  cancelDeviceRequest,
  deviceRequestProblem,
  readDeviceRequest,
  requestDeviceIdentity,
  type DeviceStage,
} from "../../../src/features/auth/device";

afterEach(() => vi.unstubAllGlobals());

function reply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

interface Call {
  path: string;
  body: Record<string, unknown> | undefined;
}

function serve(table: Record<string, unknown>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://127.0.0.1:16666").pathname;
      const text = init?.body ? String(init.body) : "";
      calls.push({ path, body: text ? JSON.parse(text) : undefined });
      const answer = table[path];
      if (answer === undefined) return reply({ code: "not_found" }, 404);
      return reply(answer);
    }),
  );
  return calls;
}

const begin = {
  requestId: "r1",
  registration: {
    id: "a".repeat(48),
    options: {
      publicKey: {
        rp: { name: "Happy", id: "localhost" },
        user: { id: "AAECAwQF", name: "owner", displayName: "Owner" },
        challenge: "AQID",
      },
    },
  },
  expires: "2026-12-26T00:02:00Z",
};

const registered = {
  requestId: "r1",
  assertion: {
    id: "b".repeat(48),
    options: {
      publicKey: {
        challenge: "BAUG",
        rpId: "localhost",
        userVerification: "required",
      },
    },
  },
  expires: "2026-12-26T00:02:00Z",
};

const ready = {
  requestId: "r1",
  state: "ready",
  code: "ABCD-EFGH-JKLM",
  keyDigest: "d".repeat(64),
  expires: "2026-12-26T00:02:00Z",
};

const credential = (response: Record<string, unknown>) =>
  ({
    id: "Y3JlZA",
    rawId: new Uint8Array([0x63, 0x72, 0x65, 0x64]).buffer,
    type: "public-key",
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: new Uint8Array([1]).buffer,
      getTransports: () => ["internal"],
      ...response,
    },
  }) as unknown as PublicKeyCredential;

// What the browser's prompts answer: a credential, or a function that fails.
function browser(create: unknown, get: unknown) {
  const answer = (value: unknown) =>
    typeof value === "function" ? value() : value;
  vi.stubGlobal("PublicKeyCredential", class {});
  Object.defineProperty(navigator, "credentials", {
    value: {
      create: vi.fn(async () => answer(create)),
      get: vi.fn(async () => answer(get)),
    },
    configurable: true,
  });
  return {
    create: vi.mocked(navigator.credentials.create),
    get: vi.mocked(navigator.credentials.get),
  };
}

describe("a device asking to act as an account", () => {
  it("makes a key, proves it, and comes back with the code", async () => {
    const prompts = browser(
      credential({ attestationObject: new Uint8Array([3]).buffer }),
      credential({
        authenticatorData: new Uint8Array([2]).buffer,
        signature: new Uint8Array([4]).buffer,
        userHandle: null,
      }),
    );
    const calls = serve({
      "/api/device-identity/request/begin": begin,
      "/api/device-identity/request/register": registered,
      "/api/device-identity/request/prove": ready,
    });
    const stages: DeviceStage[] = [];
    const got = await requestDeviceIdentity("owner", "Phone", (stage) =>
      stages.push(stage),
    );
    expect(got.code).toBe("ABCD-EFGH-JKLM");
    expect(stages).toEqual(["creating", "proving"]);
    expect(calls.map((call) => call.path)).toEqual([
      "/api/device-identity/request/begin",
      "/api/device-identity/request/register",
      "/api/device-identity/request/prove",
    ]);
    expect(calls[0]!.body).toEqual({ username: "owner", label: "Phone" });
    expect(calls[1]!.body).toMatchObject({
      requestId: "r1",
      response: { response: { clientDataJSON: "AQ", attestationObject: "Aw" } },
    });
    expect(calls[2]!.body).toMatchObject({
      requestId: "r1",
      response: { response: { authenticatorData: "Ag", signature: "BA" } },
    });
    // The second prompt asks for the key the first one made.
    expect([
      ...new Uint8Array(
        (
          prompts.get.mock.calls[0]![0] as {
            publicKey: { challenge: ArrayBuffer };
          }
        ).publicKey.challenge,
      ),
    ]).toEqual([4, 5, 6]);
  });

  it("takes the request back when a prompt is dismissed", async () => {
    browser(
      () => Promise.reject(new DOMException("left", "NotAllowedError")),
      null,
    );
    const calls = serve({
      "/api/device-identity/request/begin": begin,
      "/api/device-identity/request/cancel": {
        requestId: "r1",
        state: "cancelled",
      },
    });
    const stages: DeviceStage[] = [];
    await expect(
      requestDeviceIdentity("owner", "Phone", (stage) => stages.push(stage)),
    ).rejects.toThrow("left");
    expect(stages).toEqual(["creating"]);
    expect(calls[1]!.path).toBe("/api/device-identity/request/cancel");
  });

  it("does not start in a browser that cannot hold a key", async () => {
    const calls = serve({});
    await expect(
      requestDeviceIdentity("owner", "Phone", () => undefined),
    ).rejects.toThrow("passkey_unsupported");
    expect(calls).toEqual([]);
  });

  it("refuse an answer that is not ready", async () => {
    browser(
      credential({ attestationObject: new Uint8Array([3]).buffer }),
      credential({
        authenticatorData: new Uint8Array([2]).buffer,
        signature: new Uint8Array([4]).buffer,
        userHandle: null,
      }),
    );
    serve({
      "/api/device-identity/request/begin": begin,
      "/api/device-identity/request/register": registered,
      "/api/device-identity/request/prove": {
        requestId: "r1",
        state: "pending",
      },
      "/api/device-identity/request/cancel": {},
    });
    await expect(
      requestDeviceIdentity("owner", "Phone", () => undefined),
    ).rejects.toThrow("device_invalid");
  });
});

describe("how the request stands", () => {
  it("is asked by its identifier, and a request can be given up", async () => {
    const calls = serve({
      "/api/device-identity/request/status": ready,
      "/api/device-identity/request/cancel": {
        requestId: "r1",
        state: "cancelled",
      },
    });
    expect((await readDeviceRequest("r1")).state).toBe("ready");
    await cancelDeviceRequest("r1");
    expect(calls.map((call) => call.body)).toEqual([
      { requestId: "r1" },
      { requestId: "r1" },
    ]);
  });

  it("says what a refusal was", () => {
    const says = (status: number, code: string) =>
      deviceRequestProblem(new ApiError(status, code));
    expect(says(403, "device_transport_denied")).toBe(
      "auth.device.error.transport",
    );
    expect(says(503, "device_unavailable")).toBe(
      "auth.device.error.unavailable",
    );
    expect(says(401, "device_request_unavailable")).toBe(
      "auth.device.error.request",
    );
    expect(says(429, "device_busy")).toBe("common.error.busy");
    expect(
      deviceRequestProblem(new DOMException("left", "NotAllowedError")),
    ).toBe("auth.device.error.cancelled");
    expect(says(409, "device_conflict")).toBe("common.error.generic");
  });
});
