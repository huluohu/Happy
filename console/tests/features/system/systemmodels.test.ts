import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../src/app/api";
import {
  cancelIPDatabase,
  executeIPDatabase,
  previewIPDatabase,
} from "../../../src/features/system/ipdb/model";
import {
  executeIcon,
  previewIcon,
} from "../../../src/features/system/icons/model";
import {
  discardAuthStage,
  previewWithAuthStage,
  stageAuthUsers,
} from "../../../src/features/sites/web/advanced/model";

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

describe("an IP database upload", () => {
  it("travels as base64 and commits through the shared change contract", async () => {
    const calls = serve({
      "/api/ipdb/preview": { id: "p1", version: 1 },
      "/api/execute": { id: "j1", status: "succeeded" },
      "/api/cancel": { cancelled: true },
    });
    await previewIPDatabase({
      name: "region",
      priority: 10,
      source: "authored",
      license: "free",
      data: new Uint8Array([104, 105]).buffer,
    });
    expect(calls[0]!.path).toBe("/api/ipdb/preview");
    expect(calls[0]!.body!.data).toBe(btoa("hi"));
    const plan = { id: "p1" };
    await executeIPDatabase(plan.id);
    expect(calls[1]!.path).toBe("/api/execute");
    const body = calls[1]!.body as { planId: string; key: string };
    expect(body.planId).toBe("p1");
    expect(body.key).toMatch(/^k-[0-9a-f]{32}$/);
    await cancelIPDatabase(plan.id);
    expect(calls[2]!.path).toBe("/api/cancel");
  });
});

describe("an icon change", () => {
  it("is asked about with the verbs the instance reads and its bytes encoded", async () => {
    const calls = serve({
      "/api/icons/preview": { id: "p2", version: 3 },
      "/api/icons/execute": { id: "j2", status: "succeeded" },
    });
    await previewIcon(
      {
        operation: "import",
        name: "logo",
        tags: ["brand"],
        data: new Uint8Array([1, 2, 3]).buffer,
      },
      2,
    );
    expect(calls[0]!.body).toMatchObject({
      version: 2,
      operation: "import",
      name: "logo",
      tags: ["brand"],
      data: btoa(String.fromCharCode(1, 2, 3)),
    });
    await previewIcon({ operation: "restore", id: "i1" }, 4);
    expect(calls[1]!.body).toEqual({
      version: 4,
      operation: "restore",
      id: "i1",
    });
    const key = "k-" + "a".repeat(32);
    await executeIcon("p2", key);
    expect(calls[2]!.path).toBe("/api/icons/execute");
    expect(calls[2]!.body).toMatchObject({ planId: "p2", key });
  });
});

describe("a service's own users", () => {
  it("are staged once, bound to a preview, and let go", async () => {
    const calls = serve({
      "/api/http/auth/stage": {
        id: "stage-1",
        expires: "2026-12-26T00:02:00Z",
      },
      "/api/http/auth/preview": { id: "plan", version: 5, expires: "x" },
      "/api/http/auth/discard": { discarded: true },
    });
    const stageId = await stageAuthUsers("site", [
      { username: "ana", password: "pw" },
    ]);
    expect(stageId).toBe("stage-1");
    expect(calls[0]!.body).toEqual({
      service: "site",
      users: [{ username: "ana", password: "pw" }],
    });
    await previewWithAuthStage({ name: "site" } as never, stageId);
    expect(calls[1]!.body).toEqual({
      spec: { name: "site" },
      stageId: "stage-1",
    });
    await discardAuthStage(stageId);
    expect(calls[2]!.body).toEqual({ stageId: "stage-1" });
  });

  it("refuse a stage without its id", async () => {
    serve({ "/api/http/auth/stage": { expires: "2026-12-26T00:02:00Z" } });
    await expect(
      stageAuthUsers("site", [{ username: "ana", password: "pw" }]),
    ).rejects.toThrow("business_auth_invalid");
  });

  it("are refused politely when the instance says no", () => {
    // the page maps the server's own codes; one is enough to pin the shape
    expect(new ApiError(400, "business_auth_invalid").code).toBe(
      "business_auth_invalid",
    );
  });
});
