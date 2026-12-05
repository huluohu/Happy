import test from "node:test";
import assert from "node:assert/strict";
import { authenticationRequest } from "../src/auth-transport.ts";

test("browser authentication requires shared origin coordination before sending any request", async () => {
  let sent = 0;
  await assert.rejects(
    authenticationRequest(undefined, async () => {
      sent++;
      return true;
    }),
    /login_unavailable/,
  );
  assert.equal(sent, 0);
  const names: string[] = [];
  const result = await authenticationRequest(
    {
      request: async (name, action) => {
        names.push(name);
        return action();
      },
    },
    async () => {
      sent++;
      return 7;
    },
  );
  assert.equal(result, 7);
  assert.equal(sent, 1);
  assert.deepEqual(names, ["happy-auth-transition-v1"]);
});

test("a queued authentication attempt rechecks cancellation when it acquires the shared lock", async () => {
  let acquire!: () => Promise<number>;
  let current = true,
    sent = 0;
  const pending = authenticationRequest(
    {
      request: (_name, action) =>
        new Promise((resolve, reject) => {
          acquire = async () => {
            try {
              const result = await action();
              resolve(result);
              return result as number;
            } catch (error) {
              reject(error);
              throw error;
            }
          };
        }),
    },
    async () => {
      sent++;
      return 1;
    },
    () => current,
  );
  current = false;
  const rejected = assert.rejects(pending, /authentication_superseded/);
  await assert.rejects(acquire(), /authentication_superseded/);
  await rejected;
  assert.equal(sent, 0);
});

test("API external abort affects only that request and removes listeners on every settlement", async () => {
  const { api, APIError } = await import("../src/api.ts");
  const previous = globalThis.fetch;
  const seen: AbortSignal[] = [];
  globalThis.fetch = (_input, init) =>
    new Promise((_resolve, reject) => {
      const signal = init!.signal!;
      seen.push(signal);
      signal.addEventListener("abort", () => reject(Error("aborted")), {
        once: true,
      });
    });
  const external = new AbortController();
  let adds = 0,
    removes = 0;
  const add = external.signal.addEventListener.bind(external.signal),
    remove = external.signal.removeEventListener.bind(external.signal);
  external.signal.addEventListener = (
    ...args: Parameters<AbortSignal["addEventListener"]>
  ) => {
    adds++;
    return add(...args);
  };
  external.signal.removeEventListener = (
    ...args: Parameters<AbortSignal["removeEventListener"]>
  ) => {
    removes++;
    return remove(...args);
  };
  try {
    const cancelled = api(
      "http/auth/stage",
      { service: "docs", users: [] },
      external.signal,
    );
    const rejection = assert.rejects(
      cancelled,
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    external.abort();
    assert.equal(seen[0].aborted, true);
    await rejection;
    assert.equal(adds, 1);
    assert.equal(removes, 1);
    globalThis.fetch = async (_i, init) => {
      assert.equal(init?.signal?.aborted, false);
      return new Response('{"ok":true}');
    };
    assert.deepEqual(await api("state"), { ok: true });
  } finally {
    globalThis.fetch = previous;
  }
});

test("API abort leaves a concurrently pending request alive and snapshots the body synchronously", async () => {
  const { api } = await import("../src/api.ts");
  const previous = globalThis.fetch;
  const signals: AbortSignal[] = [];
  const finish: ((response: Response) => void)[] = [];
  let serialized = "";
  globalThis.fetch = (_input, init) =>
    new Promise((resolve, reject) => {
      signals.push(init!.signal!);
      finish.push(resolve);
      if (init?.body) serialized = String(init.body);
      init!.signal!.addEventListener("abort", () => reject(Error("aborted")), {
        once: true,
      });
    });
  try {
    const external = new AbortController();
    const body = {
      service: "docs",
      users: [
        { username: "visitor", password: "Synthetic transport phrase 19281" },
      ],
    };
    const first = api("http/auth/stage", body, external.signal);
    const rejected = assert.rejects(first, /connection_unknown/);
    const second = api("state");
    body.users[0].username = body.users[0].password = "";
    assert.equal(JSON.parse(serialized).users.length, 1);
    assert.equal(JSON.parse(serialized).users[0].username.length, 7);
    external.abort();
    await rejected;
    assert.equal(signals[0].aborted, true);
    assert.equal(signals[1].aborted, false);
    finish[1](new Response('{"read":true}'));
    assert.deepEqual(await second, { read: true });
  } finally {
    globalThis.fetch = previous;
  }
});

test("API removes external listeners after success, HTTP failure and already-aborted admission", async () => {
  const { api } = await import("../src/api.ts");
  const previous = globalThis.fetch;
  try {
    for (const mode of ["success", "failure", "preaborted"]) {
      const controller = new AbortController();
      let adds = 0,
        removes = 0,
        sent = 0;
      const add = controller.signal.addEventListener.bind(controller.signal),
        remove = controller.signal.removeEventListener.bind(controller.signal);
      controller.signal.addEventListener = (
        ...args: Parameters<AbortSignal["addEventListener"]>
      ) => {
        adds++;
        return add(...args);
      };
      controller.signal.removeEventListener = (
        ...args: Parameters<AbortSignal["removeEventListener"]>
      ) => {
        removes++;
        return remove(...args);
      };
      globalThis.fetch = async () => {
        sent++;
        return new Response('{"code":"request_failed"}', {
          status: mode === "success" ? 200 : 500,
        });
      };
      if (mode === "preaborted") controller.abort();
      const pending = api("state", undefined, controller.signal);
      if (mode === "success") await pending;
      else
        await assert.rejects(
          pending,
          mode === "failure" ? /request_failed/ : /connection_unknown/,
        );
      assert.equal(sent, mode === "preaborted" ? 0 : 1);
      assert.equal(adds, 1);
      assert.equal(removes, 1);
    }
  } finally {
    globalThis.fetch = previous;
  }
});
