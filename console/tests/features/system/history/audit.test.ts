import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  auditProblem,
  exportAudit,
  fetchHistoryState,
  momentUTC,
  queryAudit,
} from "../../../../src/features/system/history/audit";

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

describe("the audit record", () => {
  it("asks with only the filters it holds, and reads a page back", async () => {
    const calls = serve({
      "/api/audit/query": {
        entries: [
          {
            id: "a1",
            jobId: "j1",
            actor: "owner",
            service: "web",
            action: "http.configure",
            status: "succeeded",
            at: "2026-12-26T00:00:00Z",
          },
        ],
        nextCursor: "n-1",
        snapshotAt: "2026-12-26T00:01:00Z",
      },
    });
    const page = await queryAudit(
      { service: "web", status: "succeeded", from: "2026-12-26T00:00:00Z" },
      50,
    );
    expect(page.entries[0]!.action).toBe("http.configure");
    expect(page.nextCursor).toBe("n-1");
    expect(calls[0]!.body).toEqual({
      service: "web",
      status: "succeeded",
      from: "2026-12-26T00:00:00Z",
      limit: 50,
    });
  });

  it("carries the cursor of the page it follows", async () => {
    const calls = serve({ "/api/audit/query": { entries: [] } });
    await queryAudit({}, 25, "n-1");
    expect(calls[0]!.body).toEqual({ cursor: "n-1" });
  });

  it("writes itself out with the query, the language and the format", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response("record", {
            status: 200,
            headers: {
              "Content-Type": "text/markdown; charset=utf-8",
              "Content-Disposition": 'attachment; filename="happy-audit.md"',
            },
          }),
      ),
    );
    const file = await exportAudit({ service: "web" }, 25, "en", "markdown");
    expect(file.filename).toBe("happy-audit.md");
    const [url, init] = vi.mocked(fetch).mock.calls[0]!;
    expect(String(url)).toContain("/api/audit/export");
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({
      query: { service: "web" },
      locale: "en",
      format: "markdown",
    });
  });
});

describe("the instance's own state", () => {
  it("is read for its jobs and the versions it kept", async () => {
    serve({
      "/api/state": {
        version: 9,
        jobs: [
          {
            id: "j1",
            operation: "http.configure",
            service: "web",
            status: "succeeded",
            version: 9,
            at: "2026-12-26T00:00:00Z",
          },
        ],
        snapshots: [{ version: 8, services: [{ name: "web", kind: "http" }] }],
      },
    });
    const state = await fetchHistoryState();
    expect(state.jobs[0]!.operation).toBe("http.configure");
    expect(state.snapshots[0]!.version).toBe(8);
    expect(state.snapshots[0]!.services[0]!.name).toBe("web");
  });
});

describe("a time box's value", () => {
  it("goes to the instance as UTC, or not at all", () => {
    expect(momentUTC("")).toBe("");
    expect(momentUTC("not a time")).toBe("");
    // A local time box reads as that local moment: the round trip through
    // Date decides, whatever zone the runner keeps.
    const value = momentUTC("2026-12-26T08:30");
    expect(new Date(value).getTime()).toBe(
      new Date("2026-12-26T08:30").getTime(),
    );
  });
});

describe("what a refused step of the record says", () => {
  it("names what was refused", () => {
    expect(auditProblem(new ApiError(400, "invalid_audit_query"))).toBe(
      "system.history.error.query",
    );
    expect(auditProblem(new ApiError(429, "audit_busy"))).toBe(
      "common.error.busy",
    );
    expect(auditProblem(new ApiError(403, "forbidden"))).toBe(
      "system.history.error.forbidden",
    );
  });
});
