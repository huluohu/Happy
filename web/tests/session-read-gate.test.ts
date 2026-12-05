import test from "node:test";
import assert from "node:assert/strict";
import { SessionReadGate } from "../src/session-read-gate.ts";

function deferred<T>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
const unexpected = (error: unknown) => {
  throw error;
};

test("current success is consumed once and run returns no transport value", async () => {
  const gate = new SessionReadGate(),
    values: string[] = [];
  const result = await gate.run(
    () => Promise.resolve("current"),
    (value) => {
      values.push(value);
    },
    unexpected,
  );
  assert.equal(result, undefined);
  assert.deepEqual(values, ["current"]);
});
for (const synchronous of [false, true]) {
  test(`current ${synchronous ? "synchronous throw" : "request rejection"} calls fail once`, async () => {
    const gate = new SessionReadGate(),
      error = new Error("current"),
      failures: unknown[] = [];
    let consumed = 0;
    const result = await gate.run<string>(
      () => {
        if (synchronous) throw error;
        return Promise.reject(error);
      },
      () => {
        consumed++;
      },
      (failure) => {
        failures.push(failure);
      },
    );
    assert.equal(result, undefined);
    assert.equal(consumed, 0);
    assert.deepEqual(failures, [error]);
  });
}
for (const outcome of ["resolve", "reject"]) {
  test(`old ${outcome} is discarded after signout/relogin invalidation without replay`, async () => {
    const gate = new SessionReadGate(),
      old = deferred<string>(),
      effects: string[] = [];
    let requests = 0;
    const pending = gate.run(
      () => {
        requests++;
        return old.promise;
      },
      (value) => {
        effects.push(value);
      },
      () => {
        effects.push("old-error");
      },
    );
    gate.invalidate();
    await gate.run(
      () => Promise.resolve("new-user-state"),
      (value) => {
        effects.push(value);
      },
      unexpected,
    );
    if (outcome === "resolve") old.resolve("old-user-state");
    else old.reject(new Error("unauthorized"));
    await pending;
    assert.deepEqual(effects, ["new-user-state"]);
    assert.equal(requests, 1);
  });
  test(`newer read alone supersedes pending ${outcome}`, async () => {
    const gate = new SessionReadGate(),
      old = deferred<string>(),
      effects: string[] = [];
    const pending = gate.run(
      () => old.promise,
      (v) => {
        effects.push(v);
      },
      () => {
        effects.push("old-error");
      },
    );
    await gate.run(
      () => Promise.resolve("newer"),
      (v) => {
        effects.push(v);
      },
      unexpected,
    );
    if (outcome === "resolve") old.resolve("old");
    else old.reject(new Error("old"));
    await pending;
    assert.deepEqual(effects, ["newer"]);
  });
  test(`${outcome} then queued invalidate has no gap before synchronous consumption`, async () => {
    const gate = new SessionReadGate(),
      transport = deferred<string>(),
      effects: string[] = [];
    const pending = gate.run(
      () => transport.promise,
      (v) => {
        effects.push(v);
      },
      () => {
        effects.push("current-error");
      },
    );
    if (outcome === "resolve") transport.resolve("current-value");
    else transport.reject(new Error("current"));
    queueMicrotask(() => {
      gate.invalidate();
      effects.push("invalidate");
    });
    await pending;
    assert.deepEqual(effects, [
      outcome === "resolve" ? "current-value" : "current-error",
      "invalidate",
    ]);
  });
}
test("accepted consumer can invalidate and still route its synchronous error once", async () => {
  const gate = new SessionReadGate(),
    error = new Error("consumer"),
    effects: unknown[] = [];
  await gate.run(
    () => Promise.resolve("value"),
    (value) => {
      effects.push(value);
      gate.invalidate();
      throw error;
    },
    (failure) => {
      effects.push(failure);
    },
  );
  assert.deepEqual(effects, ["value", error]);
});
test("successful self-invalidating consumer finishes its whole accepted batch", async () => {
  const gate = new SessionReadGate(),
    effects: string[] = [];
  await gate.run(
    () => Promise.resolve("value"),
    () => {
      effects.push("publish");
      gate.invalidate();
      effects.push("reconcile");
    },
    unexpected,
  );
  assert.deepEqual(effects, ["publish", "reconcile"]);
});
for (const origin of ["request", "consumer"] as const) {
  test(`fail callback throw from ${origin} rejects run and is never handled twice`, async () => {
    const gate = new SessionReadGate(),
      initial = new Error("initial"),
      final = new Error("fail");
    const failures: unknown[] = [];
    const pending = gate.run(
      () =>
        origin === "request"
          ? Promise.reject(initial)
          : Promise.resolve("value"),
      () => {
        gate.invalidate();
        throw initial;
      },
      (error) => {
        failures.push(error);
        throw final;
      },
    );
    await assert.rejects(pending, (error) => error === final);
    assert.deepEqual(failures, [initial]);
  });
}

test("delayed root preview cannot republish after identity or configuration version changes", async () => {
  const { PreviewGate } = await import("../src/request-gate.ts");
  const gate = new PreviewGate();
  let version = 1,
    identityVersion = 2;
  const request = gate.begin(version, identityVersion);
  let finish!: (value: string) => void;
  const pending = (async () => {
    const value = await new Promise<string>((resolve) => {
      finish = resolve;
    });
    return gate.accepts(request, version, identityVersion) ? value : undefined;
  })();
  identityVersion = 3;
  finish("old-authority-review");
  assert.equal(await pending, undefined);
  const next = gate.begin(version, identityVersion);
  version = 2;
  assert.equal(gate.accepts(next, version, identityVersion), false);
});
