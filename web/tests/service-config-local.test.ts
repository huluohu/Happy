/* eslint-disable @typescript-eslint/no-explicit-any -- Hostile file/stream implementations test the local trust boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import {
  goReportText,
  reportDocument,
} from "./helpers/service-config-report.ts";
import { bounded, clock, deferred } from "./helpers/json-deadline.ts";
const local = await import("../src/service-config-local.ts").catch(() => null);
const read = (file: File, signal?: AbortSignal) => {
  assert.ok(local, "bounded local reader exists");
  return local.readLocalServiceConfig(file, signal);
};
const file = (value = JSON.stringify(reportDocument())) =>
  new File([value], "private.json");
test("local reader accepts strict Go projection and detached frozen reports", async () => {
  const report = await read(file(goReportText));
  assert.deepEqual(report.names, ["alpha", "beta"]);
  assert.ok(Object.isFrozen(report));
});
test("local reader rejects malformed/schema/duplicate/unsafe token/depth/UTF8 inputs", async () => {
  const raw = JSON.stringify(reportDocument());
  for (const value of [
    "{",
    raw.replace('"version":7', '"version":7.0000000000000001'),
    raw.replace('"version":7', '"version":7,"version":7'),
    raw.replace('"formatVersion":1', '"formatVersion":2'),
    raw.replace('"target":""', '"target":"","unknown":true'),
    raw.replace(
      '"target":""',
      '"target":' + "[".repeat(17) + "0" + "]".repeat(17),
    ),
  ])
    await assert.rejects(read(file(value)));
  await assert.rejects(
    read(new File([new Uint8Array([0xc0, 0xaf])], "invalid")),
  );
});
test("size check is early and actual streaming bytes must match advertised size within 8MiB", async () => {
  let opened = 0,
    cancelled = 0;
  await assert.rejects(
    read({
      size: 8388609,
      stream() {
        opened++;
        throw Error();
      },
    } as any),
  );
  assert.equal(opened, 0);
  for (const size of [0, -1, NaN, 1.5, Infinity])
    await assert.rejects(
      read({
        size,
        stream() {
          throw Error();
        },
      } as any),
    );
  for (const [size, chunk] of [
    [1, new Uint8Array(8388609)],
    [2, new Uint8Array(1)],
    [1, new Uint16Array(1)],
  ] as const) {
    const f = {
      size,
      stream: () =>
        new ReadableStream({
          start(c) {
            c.enqueue(chunk);
            if (chunk.byteLength <= size) c.close();
          },
          cancel() {
            cancelled++;
          },
        }),
    };
    await assert.rejects(read(f as any));
  }
  assert.ok(cancelled >= 1);
});
test("missing, throwing, rejected or non-byte streams fail without text fallback", async () => {
  for (const f of [
    { size: 1 },
    {
      size: 1,
      stream() {
        return null;
      },
    },
    {
      size: 1,
      stream() {
        throw Error("401");
      },
    },
    {
      size: 1,
      stream() {
        return new ReadableStream({
          pull() {
            throw Error("401");
          },
        });
      },
    },
  ])
    await assert.rejects(read(f as any));
});
test("abort settles without awaiting a hostile never-settling read/cancel and observes late rejection", async () => {
  const pending = deferred<any>();
  let cancelled = 0;
  const f = {
    size: 1,
    stream: () => ({
      getReader: () => ({
        read: () => pending.promise,
        cancel() {
          cancelled++;
          return new Promise(() => {});
        },
        releaseLock() {
          throw Error();
        },
      }),
    }),
  };
  const controller = new AbortController();
  const result = read(f as any, controller.signal);
  controller.abort();
  await assert.rejects(bounded(result));
  assert.equal(cancelled, 1);
  pending.reject(Error("late"));
  const already = new AbortController();
  already.abort();
  await assert.rejects(read(file(), already.signal));
});
test("timer, wall and monotonic deadlines suppress late reports and never await cancellation", async (t) => {
  const time = clock(t);
  for (const mode of ["timer", "wall", "mono"]) {
    const pending = deferred<any>();
    let cancelled = 0;
    const f = {
      size: 1,
      stream: () => ({
        getReader: () => ({
          read: () => pending.promise,
          cancel() {
            cancelled++;
            return new Promise(() => {});
          },
          releaseLock() {},
        }),
      }),
    };
    const result = read(f as any);
    if (mode === "timer") time.fire();
    else {
      time.move(mode === "wall" ? 8000 : -9000, mode === "mono" ? 8000 : 0);
      pending.resolve({ done: true });
    }
    await assert.rejects(bounded(result));
    assert.equal(cancelled, 1);
    assert.equal(time.active, 0);
  }
});
test("exact 8MiB boundary and split UTF8 chunks are admitted without trusting MIME or extension", async () => {
  const raw = JSON.stringify(reportDocument());
  assert.equal(
    (
      await read(
        file(raw + " ".repeat(8388608 - new TextEncoder().encode(raw).length)),
      )
    ).version,
    7,
  );
  const value = reportDocument();
  value.services[0]!.target = "終😀";
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let offset = 0;
  const f = {
    size: bytes.length,
    stream: () =>
      new ReadableStream<Uint8Array>({
        pull(c) {
          if (offset < bytes.length) c.enqueue(bytes.slice(offset, ++offset));
          else c.close();
        },
      }),
  };
  assert.equal((await read(f as any)).services[0]!.target, "終😀");
});
test("throwing or rejecting cancellation cannot replace failure or create unhandled rejection", async () => {
  for (const cancel of [
    () => {
      throw Error("private");
    },
    () => Promise.reject(Error("private")),
  ]) {
    const f = {
      size: 1,
      stream: () => ({
        getReader: () => ({
          read: () => new Promise(() => {}),
          cancel,
          releaseLock() {},
        }),
      }),
    };
    const c = new AbortController();
    const result = read(f as any, c.signal);
    c.abort();
    await assert.rejects(bounded(result));
  }
});
test("deadline is checked after synchronous decoding, even if wall clock rolls backwards", async (t) => {
  const time = clock(t),
    decode = TextDecoder.prototype.decode;
  t.after(() => {
    TextDecoder.prototype.decode = decode;
  });
  TextDecoder.prototype.decode = function (...args: Parameters<typeof decode>) {
    const result = decode.apply(this, args);
    time.move(-9000, 8000);
    return result;
  };
  await assert.rejects(read(file()));
  assert.equal(time.active, 0);
});
test("deadline is checked after synchronous strict report parsing", async (t) => {
  const time = clock(t),
    parse = JSON.parse;
  t.after(() => {
    JSON.parse = parse;
  });
  JSON.parse = (...args: Parameters<typeof parse>) => {
    const value = parse(...args);
    if (
      typeof args[0] === "string" &&
      args[0].startsWith('{"format":"happy-authorized-service-config"')
    )
      time.move(8000, 0);
    return value;
  };
  await assert.rejects(read(file()));
  assert.equal(time.active, 0);
});
test("actual typed-array byte lengths cannot be hidden by shadowed byteLength properties", async () => {
  const raw = new TextEncoder().encode(JSON.stringify(reportDocument())),
    first = raw.slice();
  Object.defineProperty(first, "byteLength", { value: raw.length - 1 });
  const f = {
    size: raw.length,
    stream: () =>
      new ReadableStream({
        start(c) {
          c.enqueue(first);
          c.enqueue(raw.slice(-1));
          c.close();
        },
      }),
  };
  await assert.rejects(read(f as any));
});
test("read-result value accessor is captured once for brand, length and copying", async (t) => {
  const raw = new TextEncoder().encode(JSON.stringify(reportDocument()));
  assert.equal((await read(new File([raw], "normal.json"))).version, 7);
  let calls = 0,
    valueAccesses = 0;
  const hostile = {
    size: raw.length,
    stream: () => ({
      getReader: () => ({
        async read() {
          if (calls++ === 0)
            return {
              done: false,
              get value() {
                valueAccesses++;
                return valueAccesses === 2
                  ? raw.subarray(0, raw.length - 1)
                  : raw;
              },
            };
          if (calls === 2) return { done: false, value: raw.subarray(-1) };
          return { done: true };
        },
        cancel() {
          return Promise.resolve();
        },
        releaseLock() {},
      }),
    }),
  };
  const outcome = await read(hostile as any).then(
    (value) => ({ accepted: true, names: value.names }),
    () => ({ accepted: false }),
  );
  t.diagnostic(
    JSON.stringify({ ...outcome, advertised: raw.length, valueAccesses }),
  );
  assert.equal(outcome.accepted, false);
  assert.equal(valueAccesses, 1);
  let positiveReads = 0,
    positiveAccesses = 0;
  const positive = {
    size: raw.length,
    stream: () => ({
      getReader: () => ({
        async read() {
          return positiveReads++ === 0
            ? {
                done: false,
                get value() {
                  positiveAccesses++;
                  return raw;
                },
              }
            : { done: true };
        },
        cancel() {
          return Promise.resolve();
        },
        releaseLock() {},
      }),
    }),
  };
  assert.equal((await read(positive as any)).version, 7);
  assert.equal(positiveAccesses, 1);
});
