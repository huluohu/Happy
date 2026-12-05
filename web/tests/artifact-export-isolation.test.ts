import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { APIError, exportAudit, exportCertificate } from "../src/api.ts";

// These exercise the actual exports and native bodies, with only transport and
// independently controlled wall/monotonic clocks substituted. No network runs.
const pem = "PUBLIC SYNTHETIC PEM\n";
const pemHash = createHash("sha256").update(pem).digest("hex");
const auditContent = "literal,汉字\r\n";
const nativeSetTimeout = globalThis.setTimeout;
const nativeClearTimeout = globalThis.clearTimeout;

type Kind = "audit" | "certificate";

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((yes) => {
    resolve = yes;
  });
  return { promise, resolve };
}

async function within<T>(pending: Promise<T>, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_, reject) => {
        timer = nativeSetTimeout(
          () => reject(new Error(`${label}: finite watchdog expired`)),
          500,
        );
      }),
    ]);
  } finally {
    nativeClearTimeout(timer);
  }
}

function clocks() {
  const originalSet = globalThis.setTimeout;
  const originalClear = globalThis.clearTimeout;
  const originalDate = Date.now;
  const originalPerformance = Object.getOwnPropertyDescriptor(
    performance,
    "now",
  );
  let wall = 1_000_000,
    monotonic = 10_000,
    next = 0;
  const timers = new Map<number, { due: number; fire: () => void }>();
  globalThis.setTimeout = ((fire: () => void, ms: number) => {
    assert.equal(ms, 8000, "each export owns its eight-second timer");
    const id = ++next;
    timers.set(id, { due: monotonic + ms, fire });
    return id;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((id: number) => {
    timers.delete(id);
  }) as unknown as typeof clearTimeout;
  Date.now = () => wall;
  Object.defineProperty(performance, "now", {
    configurable: true,
    value: () => monotonic,
  });
  return {
    advance(ms: number, deliver: boolean) {
      // Keep two independent clock stores; no production clock calls another.
      wall += ms;
      monotonic += ms;
      if (deliver) {
        for (const [id, timer] of timers) {
          if (timer.due <= monotonic) {
            timers.delete(id);
            timer.fire();
          }
        }
      }
    },
    get active() {
      return timers.size;
    },
    restore() {
      globalThis.setTimeout = originalSet;
      globalThis.clearTimeout = originalClear;
      Date.now = originalDate;
      if (originalPerformance)
        Object.defineProperty(performance, "now", originalPerformance);
      else Reflect.deleteProperty(performance, "now");
    },
  };
}

function nativeBody() {
  let source!: ReadableStreamDefaultController<Uint8Array>;
  let cancelled = 0,
    closed = false;
  const reading = deferred<void>();
  const body = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        source = controller;
      },
      pull() {
        reading.resolve();
      },
      cancel() {
        cancelled++;
      },
    },
    { highWaterMark: 0 },
  );
  return {
    body,
    reading: reading.promise,
    get cancelled() {
      return cancelled;
    },
    finish(content: string) {
      if (cancelled || closed) return;
      closed = true;
      source.enqueue(new TextEncoder().encode(content));
      source.close();
    },
  };
}

function fixture() {
  const time = clocks();
  const originalFetch = globalThis.fetch;
  const bodies = { audit: nativeBody(), certificate: nativeBody() };
  const signals = new Map<Kind, AbortSignal>();
  const pending: Promise<unknown>[] = [];
  globalThis.fetch = async (input, init) => {
    const kind: Kind = input === "/api/audit/export" ? "audit" : "certificate";
    assert.equal(
      input,
      kind === "audit" ? "/api/audit/export" : "/api/certificates/export",
    );
    assert.equal(init?.method, "POST");
    assert.equal(init?.redirect, "error");
    assert.ok(init?.signal);
    assert.equal(signals.has(kind), false, "one request per export");
    signals.set(kind, init.signal);
    const headers =
      kind === "audit"
        ? {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition":
              'attachment; filename="happy-audit-20261110T120000.csv"',
          }
        : {
            "Content-Type": "application/x-pem-file",
            "Content-Disposition": `attachment; filename="happy-public-cert-v3-${pemHash.slice(0, 12)}.pem"`,
            "X-Happy-SHA256": pemHash,
            "X-Happy-Config-Version": "3",
          };
    return new Response(bodies[kind].body, { headers });
  };
  return {
    time,
    bodies,
    signals,
    start(kind: Kind) {
      const request =
        kind === "audit"
          ? exportAudit({ limit: 25 }, "en", "csv")
          : exportCertificate("cert", 3, pemHash);
      // Attach immediately so a deliberately expired operation cannot leak a
      // rejection while the other native stream is being prepared.
      void request.catch(() => {});
      pending.push(request);
      return request;
    },
    async cleanup() {
      try {
        bodies.audit.finish(auditContent);
        bodies.certificate.finish(pem);
        await within(Promise.allSettled(pending), "fixture cleanup");
      } finally {
        globalThis.fetch = originalFetch;
        time.restore();
      }
    },
  };
}

for (const first of ["audit", "certificate"] as const) {
  const second: Kind = first === "audit" ? "certificate" : "audit";
  // Catches shared abort/cleanup state, or an expired read that never settles.
  test(
    `${first} deadline cannot abort a concurrent ${second} export`,
    { timeout: 2500 },
    async () => {
      const f = fixture();
      try {
        const expired = f.start(first); // t=0
        await within(f.bodies[first].reading, `${first} native read starts`);
        f.time.advance(4000, false);
        const survivor = f.start(second); // t=4,000
        await within(f.bodies[second].reading, `${second} native read starts`);
        assert.equal(f.time.active, 2);
        assert.notEqual(f.signals.get(first), f.signals.get(second));
        assert.equal(f.bodies[first].body.locked, true);
        assert.equal(f.bodies[second].body.locked, true);
        f.time.advance(4000, true); // t=8,000; only the first deadline is due
        await assert.rejects(
          within(expired, `${first} timeout completion`),
          (error: unknown) => {
            assert.ok(
              error instanceof APIError,
              "expired export must settle with its API error before watchdog cleanup",
            );
            assert.equal(
              error.code,
              first === "audit"
                ? "audit_request_failed"
                : "certificate_export_failed",
            );
            return true;
          },
        );
        assert.equal(f.signals.get(first)?.aborted, true);
        assert.equal(f.bodies[first].cancelled, 1);
        assert.equal(f.bodies[first].body.locked, false);
        assert.equal(
          f.signals.get(second)?.aborted,
          false,
          "unexpired request keeps its own live signal",
        );
        assert.equal(f.bodies[second].cancelled, 0);
        assert.equal(f.bodies[second].body.locked, true);
        assert.equal(f.time.active, 1);
        f.bodies[second].finish(second === "audit" ? auditContent : pem);
        const artifact = await within(
          survivor,
          `${second} actual Promise completion`,
        );
        assert.equal(artifact.content, second === "audit" ? auditContent : pem);
        assert.equal(f.signals.get(second)?.aborted, second === "certificate");
        assert.equal(f.bodies[second].cancelled, 0);
        assert.equal(f.bodies[second].body.locked, false);
        assert.equal(f.time.active, 0);
      } finally {
        await f.cleanup();
      }
    },
  );
}

// Catches accidentally unifying the protocols' intentionally different success
// cleanup, or returning before the real certificate WebCrypto digest finishes.
test(
  "simultaneous success preserves audit live and certificate aborted signals",
  { timeout: 2500 },
  async () => {
    const f = fixture();
    try {
      const audit = f.start("audit"),
        certificate = f.start("certificate");
      await within(
        Promise.all([f.bodies.audit.reading, f.bodies.certificate.reading]),
        "both native reads start",
      );
      assert.equal(f.time.active, 2);
      assert.notEqual(f.signals.get("audit"), f.signals.get("certificate"));
      f.bodies.audit.finish(auditContent);
      f.bodies.certificate.finish(pem);
      const [auditArtifact, certificateArtifact] = await within(
        Promise.all([audit, certificate]),
        "both actual export Promises",
      );
      assert.equal(auditArtifact.content, auditContent);
      assert.equal(auditArtifact.filename, "happy-audit-20261110T120000.csv");
      assert.equal(certificateArtifact.content, pem);
      assert.equal(
        certificateArtifact.filename,
        `happy-public-cert-v3-${pemHash.slice(0, 12)}.pem`,
      );
      assert.equal(f.signals.get("audit")?.aborted, false);
      assert.equal(f.signals.get("certificate")?.aborted, true);
      for (const kind of ["audit", "certificate"] as const) {
        assert.equal(f.bodies[kind].cancelled, 0);
        assert.equal(f.bodies[kind].body.locked, false);
      }
      assert.equal(f.time.active, 0);
    } finally {
      await f.cleanup();
    }
  },
);
