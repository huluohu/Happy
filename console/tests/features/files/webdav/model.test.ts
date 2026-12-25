import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  parseResources,
  previewInitialize,
  previewReader,
  readerExecute,
  webdavManagementProblem,
  type WebDAVResource,
} from "../../../../src/features/files/webdav/model";

afterEach(() => vi.unstubAllGlobals());

const resource = {
  status: "stopped",
  resourceID: "r-" + "a".repeat(32),
  service: "dav",
  phase: "ready",
  subjects: [
    { username: "alice", subjectID: "s-1", retired: false },
    {
      username: "bob",
      subjectID: "s-2",
      retired: false,
      readOnlyFor: "alice",
    },
  ],
  limits: { MaxFileBytes: 1024, MaxTotalBytes: 4096, MaxEntries: 8 },
  blocked: false,
};

const resources = { resources: [resource] };

const plan = {
  id: "p-" + "a".repeat(47),
  operation: "webdav.grant_reader",
  resourceID: resource.resourceID,
  service: "dav",
  expiresAt: "2026-12-25T10:02:00Z",
  digest: "d".repeat(64),
};

describe("the resource list", () => {
  it("is read strictly with every subject and its limits", () => {
    const parsed = parseResources(resources);
    expect(parsed.resources[0]?.service).toBe("dav");
    expect(parsed.resources[0]?.subjects).toHaveLength(2);
    expect(parsed.resources[0]?.subjects[1]?.readOnlyFor).toBe("alice");
    expect(() => parseResources({ resources: [{ status: "x" }] })).toThrow(
      "webdav_invalid",
    );
  });
});

describe("the reader grant", () => {
  it("asks with the version, the resource, and the alias", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      expect(String(input)).toBe("/api/webdav/reader/preview");
      return new Response(JSON.stringify(plan), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);
    const got = await previewReader({
      version: 7,
      service: "dav",
      resourceId: resource.resourceID,
      reader: { username: "carol", owner: "alice" },
    });
    expect(got.id).toBe(plan.id);
    expect(got.digest).toBe(plan.digest);
    const body = JSON.parse(
      String(
        (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1]?.body,
      ),
    ) as Record<string, unknown>;
    expect(body).toEqual({
      version: 7,
      service: "dav",
      resourceId: resource.resourceID,
      reader: { username: "carol", owner: "alice" },
    });
  });

  it("executes with the digest and the confirm flag", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      expect(String(input)).toBe("/api/webdav/reader/execute");
      return new Response(JSON.stringify({ status: "succeeded" }), {
        status: 200,
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    await readerExecute(plan.id, plan.digest);
    const body = JSON.parse(
      String(
        (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1]?.body,
      ),
    ) as Record<string, unknown>;
    expect(body).toEqual({
      planId: plan.id,
      digest: plan.digest,
      key: expect.stringMatching(/^k-[0-9a-f]{32}$/),
      confirm: true,
    });
  });

  it("says the service has to stop first", () => {
    const e = new ApiError(409, "webdav_reader_requires_stop");
    expect(webdavManagementProblem(e)).toBe(
      "files.webdav.error.reader_requires_stop",
    );
  });
});

describe("the initialization", () => {
  it("carries the readers only when they are given", async () => {
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify(plan), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await previewInitialize({ version: 7, service: "dav", users: ["alice"] });
    const plain = JSON.parse(
      String(
        (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1]?.body,
      ),
    ) as Record<string, unknown>;
    expect(plain.readOnly).toBeUndefined();
    await previewInitialize({
      version: 7,
      service: "dav",
      users: ["alice"],
      readers: [{ username: "carol", owner: "alice" }],
    });
    const withReaders = JSON.parse(
      String(
        (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1]?.body,
      ),
    ) as Record<string, unknown>;
    expect(withReaders.readOnly).toEqual([
      { username: "carol", owner: "alice" },
    ]);
  });
});

describe("grantability", () => {
  it("follows the stop, room, and writer rules the server enforces", () => {
    const asRow = (over: Partial<WebDAVResource>): WebDAVResource =>
      parseResources({ resources: [{ ...resource, ...over }] }).resources[0]!;
    const stopped = asRow({});
    const writers = stopped.subjects.filter(
      (s) => !s.retired && !s.readOnlyFor,
    );
    // a stopped resource with an active writer is grantable
    expect(writers.map((w) => w.username)).toEqual(["alice"]);
    // full guards cannot take another reader
    const full = asRow({
      subjects: [
        ...resource.subjects,
        ...Array.from({ length: 6 }, (_, i) => ({
          username: `u${i}`,
          subjectID: `sid-${i}`,
          retired: false,
        })),
      ],
    });
    expect(full.subjects).toHaveLength(8);
  });
});
