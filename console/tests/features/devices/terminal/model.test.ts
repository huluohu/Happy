import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  cancelTerminal,
  executeTerminal,
  fetchTerminalStatus,
  issueTerminalTicket,
  previewTerminal,
  terminalProblem,
  terminalReceipt,
  type TerminalReview,
} from "../../../../src/features/devices/terminal/model";
import { TerminalConnection } from "../../../../src/features/devices/terminal/socket";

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

const profile = {
  name: "bash",
  programSHA256: "a".repeat(64),
  binding: "owner@tty",
};

const review: TerminalReview = {
  id: "t-1",
  operation: "terminal.start",
  sessionId: "",
  profile,
  rows: 24,
  cols: 80,
  expires: "2026-12-26T00:02:00Z",
  digest: "b".repeat(48),
};

describe("the terminal's inventory", () => {
  it("is read with an empty ask, and keeps what each session runs as", async () => {
    const calls = serve({
      "/api/terminal/status": {
        available: true,
        version: 4,
        profiles: [profile],
        sessions: [
          {
            id: "s-1",
            profile: "bash",
            runtime: "ready",
            phase: "ready",
          },
        ],
        remaining: 2,
        isolation: "alone",
      },
    });
    const status = await fetchTerminalStatus();
    expect(status.available).toBe(true);
    expect(status.sessions[0]!.runtime).toBe("ready");
    expect(calls[0]!.body).toEqual({});
  });

  it("says so when the instance keeps no shell at all", async () => {
    serve({});
    await expect(fetchTerminalStatus()).rejects.toMatchObject({
      code: "terminal_unavailable",
    });
  });
});

describe("starting and stopping", () => {
  it("is asked about, confirmed once with its digest, and can be let go", async () => {
    const calls = serve({
      "/api/terminal/preview": review,
      "/api/terminal/execute": { id: "j1", status: "succeeded" },
      "/api/terminal/cancel": { status: "cancelled" },
    });
    const got = await previewTerminal({
      operation: "terminal.start",
      profile: "bash",
      sessionId: "",
      version: 4,
      rows: 24,
      cols: 80,
    });
    expect(calls[0]!.body).toEqual({
      operation: "terminal.start",
      profile: "bash",
      sessionId: "",
      version: 4,
      rows: 24,
      cols: 80,
    });
    const job = await executeTerminal(got);
    expect(job.status).toBe("succeeded");
    const body = calls[1]!.body as {
      planId: string;
      digest: string;
      key: string;
    };
    expect(body.planId).toBe("t-1");
    expect(body.digest).toBe(review.digest);
    expect(body.key).toMatch(/^k-[0-9a-f]{32}$/);
    await cancelTerminal("t-1");
    expect(calls[2]!.body).toEqual({ planId: "t-1" });
  });

  it("leaves a receipt to read when the answer went missing", async () => {
    serve({
      "/api/terminal/receipt": { id: "j1", status: "failed", code: "x" },
    });
    const job = await terminalReceipt("t-1", review.digest);
    expect(job.status).toBe("failed");
  });
});

describe("the ticket", () => {
  it("is minted as 64 hex symbols bound to one session", async () => {
    serve({
      "/api/terminal/ticket": {
        token: "c".repeat(64),
        sessionId: "s-1",
        expires: "2026-12-26T00:02:00Z",
      },
    });
    const ticket = await issueTerminalTicket("s-1");
    expect(ticket.token).toMatch(/^[0-9a-f]{64}$/);
    expect(ticket.sessionId).toBe("s-1");
  });

  it("refuses anything else", async () => {
    serve({ "/api/terminal/ticket": { token: "short", sessionId: "s-1" } });
    await expect(issueTerminalTicket("s-1")).rejects.toThrow(
      "terminal_ticket_invalid",
    );
  });
});

describe("what a refused terminal step says", () => {
  const says = (status: number, code: string) =>
    terminalProblem(new ApiError(status, code));

  it("names what was refused", () => {
    expect(says(403, "terminal_transport_denied")).toBe(
      "devices.terminal.error.transport",
    );
    expect(says(503, "terminal_unavailable")).toBe(
      "devices.terminal.error.unavailable",
    );
    expect(says(429, "terminal_busy")).toBe("common.error.busy");
    expect(says(409, "terminal_ticket_invalid")).toBe(
      "devices.terminal.error.ticket",
    );
    expect(says(409, "config_conflict")).toBe("services.error.plan_expired");
  });
});

describe("the socket's frames", () => {
  const socket = (origin: string, token: string) => {
    const events: string[] = [];
    class FakeSocket {
      static last: FakeSocket | null = null;
      sent: Uint8Array[] = [];
      binaryType = "";
      readyState = 1;
      bufferedAmount = 0;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: ArrayBuffer }) => void) | null = null;
      onclose: (() => void) | null = null;
      onerror: (() => void) | null = null;
      constructor() {
        FakeSocket.last = this;
      }
      send(data: Uint8Array): void {
        this.sent.push(data);
      }
      close(): void {
        events.push("closed");
      }
    }
    vi.stubGlobal("WebSocket", FakeSocket);
    const sink = {
      written: [] as Uint8Array[],
      write(bytes: Uint8Array): void {
        this.written.push(bytes);
      },
      dispose(): void {
        events.push("disposed");
      },
    };
    const connection = new TerminalConnection(
      origin,
      token,
      sink,
      () => events.push("ready"),
      () => events.push("ended"),
    );
    return { connection, sink, events, last: () => FakeSocket.last! };
  };

  it("carries the ticket first, then input and resize, and writes output", async () => {
    const token = "d".repeat(64);
    const { connection, sink, events, last } = socket(
      "https://localhost:16667",
      token,
    );
    last().onopen?.();
    expect(events).toContain("ready");
    const sent = last().sent[0]!;
    expect(sent.length).toBe(65);
    expect(sent[0]).toBe(2);
    expect(new TextDecoder().decode(sent.subarray(1))).toBe(token);

    expect(connection.input("ls\n")).toBe(true);
    const input = last().sent[1]!;
    expect(input[0]).toBe(0);
    expect(new TextDecoder().decode(input.subarray(1))).toBe("ls\n");

    expect(connection.resize(30, 120)).toBe(true);
    const resize = last().sent[2]!;
    expect(resize.length).toBe(5);
    expect(resize[0]).toBe(1);
    expect(resize[1]).toBe(0);
    expect(resize[2]).toBe(30);
    expect(resize[3]).toBe(0);
    expect(resize[4]).toBe(120);

    const frame = new Uint8Array(3);
    frame[0] = 0;
    frame.set(new TextEncoder().encode("ok"), 1);
    last().onmessage?.({ data: frame.buffer });
    expect(new TextDecoder().decode(sink.written[0]!)).toBe("ok");

    connection.close();
    expect(events).toContain("ended");
  });

  it("refuses an insecure origin or a malformed ticket before dialing", () => {
    expect(() => socket("http://localhost:16667", "d".repeat(64))).toThrow(
      "terminal_transport_denied",
    );
    expect(() => socket("https://localhost:16667", "nothex")).toThrow(
      "terminal_ticket_invalid",
    );
  });

  it("closes on output the instance does not frame as output", () => {
    const token = "d".repeat(64);
    const { events, last } = socket("https://localhost:16667", token);
    last().onopen?.();
    const frame = new Uint8Array(3);
    frame[0] = 9;
    last().onmessage?.({ data: frame.buffer });
    expect(events).toContain("ended");
  });
});
