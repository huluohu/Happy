import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  cancelStage,
  executeMutation,
  fetchVault,
  parseSnapshot,
  previewMutation,
  stageFile,
  vaultProblem,
} from "../../../../src/features/files/vault/model";

afterEach(() => vi.unstubAllGlobals());

const snapshot = {
  schema: 1,
  storeId: "s-" + "a".repeat(32),
  version: 7,
  blocked: false,
  observation: "o".repeat(64),
  items: [
    {
      id: "f-1",
      name: "backup.tar",
      bytes: 1024,
      sha256: "a".repeat(64),
      revision: 3,
      trashed: false,
    },
    {
      id: "f-2",
      name: "old.txt",
      bytes: 12,
      sha256: "b".repeat(64),
      revision: 1,
      trashed: true,
    },
  ],
  stages: [],
  receipts: [],
  limits: {
    fileBytes: 104857600,
    ownerFiles: 64,
    payloadBytes: 65536,
    ownerReceipts: 256,
  },
};

describe("the snapshot", () => {
  it("is read strictly with every item and the limits", () => {
    const parsed = parseSnapshot(snapshot);
    expect(parsed.items).toHaveLength(2);
    expect(parsed.items[0]).toMatchObject({
      name: "backup.tar",
      trashed: false,
    });
    expect(parsed.limits).toMatchObject({
      fileBytes: 104857600,
      ownerFiles: 64,
    });
    const broken = { ...snapshot, items: [{ id: "x" }] };
    expect(() => parseSnapshot(broken)).toThrow("files_invalid");
  });

  it("is fetched with the session's stamps", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      void input;
      return new Response(JSON.stringify(snapshot), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);
    await fetchVault();
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/files");
  });
});

describe("staging bytes", () => {
  it("reserves, sends the raw body, and reads the stage back", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      const path = String(input);
      if (path.endsWith("/stages"))
        return new Response(
          JSON.stringify({
            id: "s-" + "a".repeat(32),
            name: "x.bin",
            bytes: 3,
            status: "staging",
            expiresAt: "2026-12-25T10:00:00Z",
          }),
          { status: 201 },
        );
      if (path.endsWith("/stages/body"))
        return new Response(
          JSON.stringify({
            id: "s-" + "a".repeat(32),
            name: "x.bin",
            bytes: 3,
            sha256: "a".repeat(64),
            status: "staged",
            expiresAt: "2026-12-25T10:00:00Z",
          }),
          { status: 200 },
        );
      throw new Error("unexpected " + path);
    });
    vi.stubGlobal("fetch", fetchMock);
    const stage = await stageFile("x.bin", new Uint8Array([1, 2, 3]).buffer);
    expect(stage.status).toBe("staged");
    expect(stage.sha256).toBe("a".repeat(64));
    const bodyCall = fetchMock.mock.calls[1] as unknown as [
      string,
      RequestInit,
    ];
    expect(bodyCall[0]).toBe("/api/files/stages/body");
    const headers = bodyCall[1].headers as Record<string, string>;
    expect(headers["X-Happy-File-Stage"]).toBe("s-" + "a".repeat(32));
    expect(headers["Content-Type"]).toBe("application/octet-stream");
  });

  it("cancels a stage without a body", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ cancelled: true }), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await cancelStage("s-1");
    const [, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(init.body).toBe(JSON.stringify({ stageId: "s-1" }));
  });
});

describe("mutations", () => {
  it("previews a publish and executes with the confirm key", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      const path = String(input);
      if (path.endsWith("/preview"))
        return new Response(
          JSON.stringify({
            id: "p-1",
            operation: "publish",
            storeId: "s-" + "a".repeat(32),
            identityVersion: 1,
            version: 7,
            before: null,
            after: {
              id: "f-1",
              name: "backup.tar",
              bytes: 1024,
              sha256: "a".repeat(64),
              revision: 4,
              trashed: false,
            },
            expiresAt: "2026-12-25T10:10:00Z",
            digest: "d".repeat(64),
          }),
          { status: 200 },
        );
      if (path.endsWith("/execute"))
        return new Response(
          JSON.stringify({
            id: "r-1",
            planId: "p-1",
            operation: "publish",
            fileId: "f-1",
            after: {
              id: "f-1",
              name: "backup.tar",
              bytes: 1024,
              sha256: "a".repeat(64),
              revision: 4,
              trashed: false,
            },
            status: "committed",
            recordedAt: "2026-12-25T10:00:01Z",
          }),
          { status: 200 },
        );
      throw new Error("unexpected " + path);
    });
    vi.stubGlobal("fetch", fetchMock);
    const plan = await previewMutation({
      operation: "publish",
      version: 7,
      stageId: "s-1",
    });
    expect(plan).toMatchObject({ operation: "publish", version: 7 });
    expect(plan.after).toMatchObject({ name: "backup.tar" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ operation: "publish", version: 7, stageId: "s-1" });
    const receipt = await executeMutation("p-1", "k-" + "a".repeat(32));
    expect(receipt).toMatchObject({ status: "committed", planId: "p-1" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ planId: "p-1", key: "k-" + "a".repeat(32) });
  });
});

describe("what a refusal says", () => {
  it("names the codes the interface has words for", () => {
    expect(vaultProblem(new ApiError(409, "files_name_conflict"))).toBe(
      "files.vault.error.conflict",
    );
    expect(vaultProblem(new ApiError(413, "files_size"))).toBe(
      "files.vault.error.size",
    );
    expect(vaultProblem(new ApiError(409, "files_expired"))).toBe(
      "services.error.plan_expired",
    );
    expect(vaultProblem(new Error("x"))).toBe("common.error.generic");
  });
});
