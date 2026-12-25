import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  cancelPasskey,
  enrollPasskey,
  executePasskey,
  fetchPasskeys,
  passkeyProblem,
  previewRemoval,
} from "../../../../src/features/system/passkey/model";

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

/** Answers the passkey endpoints from a table and records what was sent. */
function serve(table: Record<string, unknown | (() => Response)>): {
  calls: Call[];
} {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://127.0.0.1:16666").pathname;
      const text = init?.body ? String(init.body) : "";
      calls.push({ path, body: text ? JSON.parse(text) : undefined });
      const answer = table[path];
      if (answer === undefined) return reply({ code: "not_found" }, 404);
      return typeof answer === "function" ? answer() : reply(answer);
    }),
  );
  return { calls };
}

const view = {
  available: true,
  version: 4,
  identityVersion: 2,
  origin: "https://example.com",
  rpId: "example.com",
  devices: [
    {
      id: "d1",
      label: "Work laptop",
      origin: "https://example.com",
      rpId: "example.com",
      active: true,
      backupEligible: true,
      backupState: true,
      created: "2026-12-01T08:00:00Z",
      lastUsed: "2026-12-25T08:00:00Z",
    },
  ],
};

const registration = {
  id: "a".repeat(48),
  options: {
    publicKey: {
      rp: { name: "Happy", id: "example.com" },
      user: { id: "AAECAwQF", name: "owner", displayName: "Owner" },
      challenge: "AQID",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    },
  },
};

const plan = {
  id: "b".repeat(48),
  operation: "identity.passkey.enroll",
  deviceId: "",
  label: "Work laptop",
  origin: "https://example.com",
  rpId: "example.com",
  version: 4,
  identityVersion: 2,
  passkeyVersion: 3,
  keyDigest: "",
  expires: "2026-12-25T13:00:00Z",
  digest: "d".repeat(64),
};

/** A browser that can create a credential, answering with `made`. */
function browser(made: unknown): ReturnType<typeof vi.fn> {
  vi.stubGlobal("PublicKeyCredential", class {});
  const create = vi.fn(async () => made);
  Object.defineProperty(navigator, "credentials", {
    value: { create },
    configurable: true,
  });
  return create;
}

const created = {
  id: "Y3JlZA",
  rawId: new Uint8Array([0x63, 0x72, 0x65, 0x64]).buffer,
  type: "public-key",
  authenticatorAttachment: "platform",
  getClientExtensionResults: () => ({}),
  response: {
    clientDataJSON: new Uint8Array([1, 2]).buffer,
    attestationObject: new Uint8Array([3, 4]).buffer,
    getTransports: () => ["internal"],
  },
};

describe("the account's passkeys", () => {
  it("are listed with how each is kept", async () => {
    serve({ "/api/passkey/devices": view });
    const got = await fetchPasskeys();
    expect(got.rpId).toBe("example.com");
    expect(got.devices[0]).toMatchObject({
      id: "d1",
      label: "Work laptop",
      backupState: true,
    });
  });

  it("refuse an answer without its devices", async () => {
    serve({ "/api/passkey/devices": { available: true, version: 4 } });
    await expect(fetchPasskeys()).rejects.toThrow("passkey_invalid");
  });
});

describe("adding a passkey", () => {
  it("asks the browser for a credential and the server for what it would keep", async () => {
    const { calls } = serve({
      "/api/passkey/enroll-begin": registration,
      "/api/passkey/enroll-preview": plan,
    });
    const create = browser(created);
    const got = await enrollPasskey(
      "violet lantern river stone",
      "Work laptop",
    );
    expect(got.operation).toBe("identity.passkey.enroll");
    expect(got.label).toBe("Work laptop");
    expect(calls[0]).toMatchObject({
      path: "/api/passkey/enroll-begin",
      body: {
        currentPassword: "violet lantern river stone",
        label: "Work laptop",
      },
    });
    const options = create.mock.calls[0]![0].publicKey;
    expect([...new Uint8Array(options.challenge)]).toEqual([1, 2, 3]);
    expect(calls[1]).toMatchObject({
      path: "/api/passkey/enroll-preview",
      body: {
        attemptId: "a".repeat(48),
        response: {
          rawId: "Y3JlZA",
          response: { clientDataJSON: "AQI", attestationObject: "AwQ" },
        },
      },
    });
  });

  it("releases the attempt when the prompt is dismissed", async () => {
    vi.stubGlobal("PublicKeyCredential", class {});
    Object.defineProperty(navigator, "credentials", {
      value: {
        create: vi.fn(() =>
          Promise.reject(new DOMException("left", "NotAllowedError")),
        ),
      },
      configurable: true,
    });
    const { calls } = serve({
      "/api/passkey/enroll-begin": registration,
      "/api/passkey/enroll-cancel": { cancelled: true },
    });
    await expect(enrollPasskey("secret", "Phone")).rejects.toThrow("left");
    expect(calls.map((call) => call.path)).toEqual([
      "/api/passkey/enroll-begin",
      "/api/passkey/enroll-cancel",
    ]);
    expect(calls[1]!.body).toEqual({ attemptId: "a".repeat(48) });
  });

  it("releases the attempt when the options are unusable", async () => {
    const { calls } = serve({
      "/api/passkey/enroll-begin": {
        id: "a".repeat(48),
        options: { publicKey: { rp: { name: "Happy" } } },
      },
      "/api/passkey/enroll-cancel": { cancelled: true },
    });
    browser(created);
    await expect(enrollPasskey("secret", "Phone")).rejects.toThrow(
      "webauthn_options",
    );
    expect(calls[1]!.path).toBe("/api/passkey/enroll-cancel");
  });

  it("does not start in a browser that cannot hold a passkey", async () => {
    const { calls } = serve({});
    await expect(enrollPasskey("secret", "Phone")).rejects.toThrow(
      "passkey_unsupported",
    );
    expect(calls).toEqual([]);
  });
});

describe("confirming a passkey change", () => {
  it("asks about a removal with the password again", async () => {
    const { calls } = serve({
      "/api/passkey/delete-preview": {
        ...plan,
        operation: "identity.passkey.delete",
        deviceId: "d1",
      },
    });
    const got = await previewRemoval("d1", "violet lantern river stone");
    expect(got.operation).toBe("identity.passkey.delete");
    expect(calls[0]!.body).toEqual({
      deviceId: "d1",
      currentPassword: "violet lantern river stone",
    });
  });

  it("confirms once with a key of its own", async () => {
    const { calls } = serve({
      "/api/passkey/execute": {
        id: "j1",
        planId: "b".repeat(48),
        operation: "identity.passkey.enroll",
        status: "succeeded",
        version: 5,
      },
    });
    const job = await executePasskey("b".repeat(48));
    expect(job.status).toBe("succeeded");
    const body = calls[0]!.body as { key: string; confirm: boolean };
    expect(body.key).toMatch(/^k-[0-9a-f]{32}$/);
    expect(body.confirm).toBe(true);
  });

  it("lets a change go", async () => {
    const { calls } = serve({ "/api/passkey/cancel": { cancelled: true } });
    await cancelPasskey("b".repeat(48));
    expect(calls[0]!.body).toEqual({ planId: "b".repeat(48) });
  });

  it("refuses a job of another kind", async () => {
    serve({
      "/api/passkey/execute": {
        id: "j1",
        planId: "p",
        operation: "identity.oidc.provider",
        status: "succeeded",
      },
    });
    await expect(executePasskey("p")).rejects.toThrow("passkey_invalid");
  });
});

describe("what a refused step says", () => {
  const says = (status: number, code: string) =>
    passkeyProblem(new ApiError(status, code));

  it("names a wrong password, the limit, the transport and a change underneath", () => {
    expect(says(400, "reauth_failed")).toBe("system.passkey.error.reauth");
    expect(says(400, "capacity")).toBe("system.passkey.error.limit");
    expect(says(403, "passkey_transport_denied")).toBe(
      "system.passkey.error.transport",
    );
    expect(says(403, "approval_binding")).toBe("system.passkey.error.changed");
    expect(says(429, "rate_limited")).toBe("common.error.rate_limited");
    expect(says(409, "approval_consumed")).toBe("services.error.plan_expired");
  });

  it("tells a dismissed prompt apart from a fault", () => {
    expect(passkeyProblem(new DOMException("left", "NotAllowedError"))).toBe(
      "system.passkey.error.cancelled",
    );
    expect(passkeyProblem(new TypeError("x"))).toBe("common.error.generic");
    expect(says(400, "something_else")).toBe("common.error.generic");
  });
});
