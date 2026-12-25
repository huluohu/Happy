import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  cancelDevice,
  deviceProblem,
  executeDevice,
  fetchDeviceMode,
  fetchDevices,
  grantExpiry,
  normalizeCode,
  previewApproval,
  previewRevocation,
} from "../../../../src/features/system/deviceidentity/model";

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
      return typeof answer === "function"
        ? answer(calls.length)
        : reply(answer);
    }),
  );
  return calls;
}

const grant = {
  id: "dev-" + "a".repeat(32),
  label: "Phone",
  keyDigest: "b".repeat(64),
  role: "owner",
  scoped: false,
  serviceNames: [],
  created: "2026-12-26T00:00:00Z",
  expires: "2026-12-26T06:00:00Z",
  active: true,
  revoked: false,
  revokedAt: "0001-01-01T00:00:00Z",
};

describe("the code a device shows", () => {
  it("is read with any spacing, and put the way the server spells it", () => {
    expect(normalizeCode("abcd efgh jklm")).toBe("ABCD-EFGH-JKLM");
    expect(normalizeCode("2345-6789-BCDE")).toBe("2345-6789-BCDE");
  });

  it("is nothing when it is not twelve of its symbols", () => {
    // 0, 1, I and O are not in its alphabet, so a look-alike is not guessed at.
    expect(normalizeCode("ABCD-EFGH-JKLI")).toBe("");
    expect(normalizeCode("0BCD-EFGH-JKLM")).toBe("");
    expect(normalizeCode("ABCD-EFGH-JK")).toBe("");
    expect(normalizeCode("")).toBe("");
  });
});

describe("how long a device may act", () => {
  it("is a whole second in UTC, in the one shape the server reads", () => {
    const at = grantExpiry(6, new Date("2026-12-26T00:00:00.500Z"));
    expect(at).toBe("2026-12-26T06:00:00Z");
    expect(at).toMatch(
      /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$/,
    );
  });
});

describe("the devices", () => {
  it("say whether this instance authorizes any", async () => {
    serve({ "/api/device-identity/mode": { available: true } });
    expect(await fetchDeviceMode()).toBe(true);
  });

  it("are read a page at a time, each later page with the version of the first", async () => {
    const calls = serve({
      "/api/device-identity/devices": (count: number) =>
        reply(
          count === 1
            ? {
                available: true,
                version: 7,
                total: 51,
                nextOffset: 50,
                devices: [grant],
              }
            : {
                available: true,
                version: 7,
                total: 51,
                devices: [{ ...grant, id: "dev-second" }],
              },
        ),
    });
    const first = await fetchDevices();
    expect(calls[0]!.body).toEqual({ offset: 0, version: 0 });
    expect(first.nextOffset).toBe(50);
    const second = await fetchDevices(first);
    expect(calls[1]!.body).toEqual({ offset: 50, version: 7 });
    expect(second.nextOffset).toBeUndefined();
    expect(second.devices[0]!.id).toBe("dev-second");
  });

  it("refuse an answer without its list", async () => {
    serve({
      "/api/device-identity/devices": { available: true, version: 1 },
    });
    await expect(fetchDevices()).rejects.toThrow("device_invalid");
  });
});

describe("authorizing and revoking", () => {
  const review = {
    id: "c".repeat(48),
    operation: "identity.device.approve",
    deviceID: grant.id,
    label: "Phone",
    role: "owner",
    scoped: false,
    serviceNames: [],
    grantExpires: "2026-12-26T06:00:00Z",
    expires: "2026-12-26T00:02:00Z",
  };

  it("asks about a code and the time it would end", async () => {
    const calls = serve({
      "/api/device-identity/approve/preview": review,
    });
    const got = await previewApproval("ABCD-EFGH-JKLM", "2026-12-26T06:00:00Z");
    expect(got.label).toBe("Phone");
    expect(calls[0]!.body).toEqual({
      code: "ABCD-EFGH-JKLM",
      expiresAt: "2026-12-26T06:00:00Z",
    });
  });

  it("asks about taking one back", async () => {
    const calls = serve({
      "/api/device-identity/revoke/preview": {
        ...review,
        operation: "identity.device.revoke",
      },
    });
    const got = await previewRevocation(grant.id);
    expect(got.operation).toBe("identity.device.revoke");
    expect(calls[0]!.body).toEqual({ deviceId: grant.id });
  });

  it("confirms once with a key of its own, and lets a change go", async () => {
    const calls = serve({
      "/api/device-identity/execute": {
        id: "j1",
        planId: review.id,
        operation: "identity.device.approve",
        status: "succeeded",
      },
      "/api/device-identity/cancel": { cancelled: true },
    });
    const job = await executeDevice(review.id);
    expect(job.status).toBe("succeeded");
    const body = calls[0]!.body as { key: string; confirm: boolean };
    expect(body.key).toMatch(/^k-[0-9a-f]{32}$/);
    expect(body.confirm).toBe(true);
    await cancelDevice(review.id);
    expect(calls[1]!.body).toEqual({ planId: review.id });
  });

  it("refuse a plan of another kind", async () => {
    serve({
      "/api/device-identity/approve/preview": {
        id: "c".repeat(48),
        operation: "identity.passkey.enroll",
      },
    });
    await expect(
      previewApproval("ABCD-EFGH-JKLM", "2026-12-26T06:00:00Z"),
    ).rejects.toThrow("device_invalid");
  });
});

describe("what a refused step says", () => {
  const says = (status: number, code: string) =>
    deviceProblem(new ApiError(status, code));

  it("names what was refused", () => {
    expect(says(403, "device_transport_denied")).toBe(
      "system.deviceIdentity.error.transport",
    );
    expect(says(503, "device_unavailable")).toBe(
      "system.deviceIdentity.error.unavailable",
    );
    expect(says(401, "device_request_unavailable")).toBe(
      "system.deviceIdentity.error.request",
    );
    expect(says(400, "device_approval_invalid")).toBe(
      "system.deviceIdentity.error.approval",
    );
    expect(says(409, "device_page_conflict")).toBe(
      "system.deviceIdentity.error.changed",
    );
    expect(says(429, "device_capacity")).toBe("common.error.busy");
    expect(says(409, "approval_consumed")).toBe("services.error.plan_expired");
    expect(says(409, "device_conflict")).toBe("common.error.generic");
  });
});
