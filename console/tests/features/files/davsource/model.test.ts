import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  commitSource,
  davSourceProblem,
  fetchCatalog,
  fetchSourceStatus,
  forgetSource,
  previewSource,
} from "../../../../src/features/files/davsource/model";

afterEach(() => vi.unstubAllGlobals());

const status = {
  configured: true,
  collection: "https://dav.example.com/dav",
  caSha256: "a".repeat(64),
  privateLan: false,
};

const plan = {
  configured: false,
  collection: "https://dav.example.com/dav",
  caSha256: "b".repeat(64),
  privateLan: false,
  id: "p-" + "a".repeat(47),
  expires: "2026-12-25T13:51:00Z",
};

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200 });
}

describe("the source status", () => {
  it("reads a configured source with its fingerprint", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(status)),
    );
    const got = await fetchSourceStatus();
    expect(got.configured).toBe(true);
    expect(got.collection).toBe("https://dav.example.com/dav");
    expect(got.caSha256).toHaveLength(64);
  });

  it("reads an unconfigured instance without any collection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ configured: false, privateLan: false })),
    );
    const got = await fetchSourceStatus();
    expect(got.configured).toBe(false);
    expect(got.collection).toBeUndefined();
  });

  it("refuses a configured answer without its collection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ configured: true, privateLan: false })),
    );
    await expect(fetchSourceStatus()).rejects.toThrow("dav_source_input");
  });
});

describe("the registration", () => {
  it("previews through the plain registry when none is live", async () => {
    const fetchMock = vi.fn(async () => jsonResponse(plan));
    vi.stubGlobal("fetch", fetchMock);
    const got = await previewSource(
      {
        collection: "https://dav.example.com/dav",
        caPEM: "pem",
        privateLan: false,
      },
      null,
    );
    expect(got.id).toBe(plan.id);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/files/dav-source/registry/preview");
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body.collection).toBe("https://dav.example.com/dav");
    expect(body.privateIP).toBeUndefined();
  });

  it("previews through the catalog when sources already exist", async () => {
    // The catalog's plan nests the vetted source below the plan envelope.
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        id: "p-" + "a".repeat(47),
        operation: "add",
        revision: 3,
        expires: "2026-12-25T13:51:00Z",
        source: {
          id: "dav-" + "b".repeat(32),
          collection: "https://dav.example.com/dav",
          caSha256: "b".repeat(64),
          privateLan: true,
          privateIP: "192.168.9.10",
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const got = await previewSource(
      {
        collection: "https://dav.example.com/dav",
        caPEM: "pem",
        privateLan: true,
        privateIP: "192.168.9.10",
      },
      { revision: 3, editable: true },
    );
    expect(got.collection).toBe("https://dav.example.com/dav");
    expect(got.id).toHaveLength(49);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/files/dav-source/registry/catalog/preview");
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body.operation).toBe("add");
    expect(body.privateIP).toBe("192.168.9.10");
  });

  it("refuses a plan whose collection differs from the draft", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ ...plan, collection: "https://other.example.com/" }),
      ),
    );
    await expect(
      previewSource(
        {
          collection: "https://dav.example.com/dav",
          caPEM: "pem",
          privateLan: false,
        },
        null,
      ),
    ).rejects.toThrow("dav_source_input");
  });

  it("commits with the confirm flag", async () => {
    const fetchMock = vi.fn(async () => jsonResponse(status));
    vi.stubGlobal("fetch", fetchMock);
    await commitSource(plan.id, null);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/files/dav-source/registry/commit");
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body).toEqual({ planId: plan.id, confirm: true });
  });
});

describe("the catalog", () => {
  it("reads the sources with their active one", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          active: "dav-" + "a".repeat(28),
          revision: 2,
          editable: true,
          sources: [
            {
              id: "dav-" + "a".repeat(28),
              collection: "https://dav.example.com/dav",
              caSha256: "a".repeat(64),
              privateLan: false,
            },
          ],
        }),
      ),
    );
    const got = await fetchCatalog();
    expect(got.sources).toHaveLength(1);
    expect(got.active).toBe(got.sources[0]?.id);
    expect(got.editable).toBe(true);
  });

  it("forgets through preview then commit", async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith("/preview"))
        return jsonResponse({ ...plan, id: "p-" + "f".repeat(47) });
      if (url.endsWith("/commit"))
        return jsonResponse({ configured: false, privateLan: false });
      throw new Error("unexpected " + url);
    });
    vi.stubGlobal("fetch", fetchMock);
    await forgetSource({ sourceId: "dav-" + "a".repeat(28), revision: 2 });
    const [url, init] = fetchMock.mock.calls[1] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/files/dav-source/registry/catalog/commit");
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body.planId).toBe("p-" + "f".repeat(47));
  });
});

describe("what a refused step says", () => {
  it("names the disabled registry, the taken source and the stale plan", () => {
    const cases: [string, string][] = [
      ["dav_registry_not_enabled", "files.davsource.error.not_enabled"],
      [
        "dav_source_already_registered",
        "files.davsource.error.already_registered",
      ],
      ["dav_source_input", "files.davsource.error.input"],
      ["dav_catalog_changed", "files.davsource.error.stale"],
      ["dav_registry_unconfirmed", "files.davsource.error.unavailable"],
      ["files_forbidden", "files.davsource.error.forbidden"],
    ];
    for (const [code, expected] of cases) {
      expect(davSourceProblem(new ApiError(400, code))).toBe(expected);
    }
  });
});
