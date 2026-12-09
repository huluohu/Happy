import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeFRPNativeStatus,
  readFRPNativeStatus,
} from "../src/frp-peer-api.ts";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

test("native FRP readiness uses only exact local supervisor wire fields", () => {
  assert.deepEqual(decodeFRPNativeStatus({ enabled: false, running: false }), {
    enabled: false,
  });
  const stopped = {
    enabled: true,
    running: false,
    mode: "sudp",
    localRelay: "127.0.0.1:18441",
  };
  assert.deepEqual(decodeFRPNativeStatus(stopped), stopped);
  for (const v of [
    { enabled: false, running: true },
    { ...stopped, running: "false" },
    { ...stopped, mode: "unknown" },
    { ...stopped, localRelay: "localhost:18441" },
    { ...stopped, localRelay: "127.0.0.1:65536" },
    { ...stopped, ready: true },
  ])
    assert.throws(() => decodeFRPNativeStatus(v));
});

test("mounted native FRP dashboard never treats stopped or a failed read as ready", async (t) => {
  const requests: unknown[][] = [];
  let outcome: "running" | "stopped" | "error" = "running";
  const host = harness(
    async () => assert.fail("only the scoped native status adapter may read"),
    undefined,
    {
      imports: {
        "./frp-peer-api": {
          async readFRPNativeStatus(...args: unknown[]) {
            requests.push(args);
            if (outcome === "error")
              throw Error("owned state response unavailable");
            return {
              enabled: true,
              running: outcome === "running",
              mode: "stcp",
              localRelay: "127.0.0.1:18441",
            };
          },
        },
      },
    },
  );
  const owner = "a".repeat(64),
    session = "b".repeat(64);
  const view = host.mount("FRPNativeStatusPanel.vue", {
    owner,
    session,
    locale: "en",
  });
  t.after(() => view.app.unmount());
  await flush();
  const data = () => host.id("frp-native-state").props["data-state"];
  const text = () =>
    host
      .nodes()
      .map((node) => node.text)
      .filter(Boolean)
      .join(" ");
  assert.equal(data(), "running");
  assert.match(text(), /does not establish target reachability/i);
  outcome = "stopped";
  await host.id("frp-native-refresh").props.onClick();
  await flush();
  assert.equal(data(), "stopped");
  assert.match(text(), /restart/i);
  assert.doesNotMatch(
    host.id("frp-native-state").text ?? "",
    /supervisor running/i,
  );
  outcome = "error";
  await host.id("frp-native-refresh").props.onClick();
  await flush();
  assert.equal(data(), "unavailable");
  assert.match(host.id("frp-native-state").text ?? "", /Status unavailable/i);
  assert.doesNotMatch(text(), /127\.0\.0\.1:18441/);
  assert.equal(requests.length, 3);
  assert.ok(
    requests.every(
      ([seenOwner, seenSession]) =>
        seenOwner === owner && seenSession === session,
    ),
  );
});

test("native supervisor status reads only its exact owner/session route", async (t) => {
  const owner = "e".repeat(64);
  const session = "f".repeat(64);
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const read = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "/api/frp-local/status");
    assert.equal(options?.method ?? "GET", "GET");
    assert.equal(options?.body, undefined);
    assert.equal(options?.credentials, "same-origin");
    assert.equal(options?.redirect, "error");
    assert.deepEqual(options?.headers, {
      "X-Happy-Owner": owner,
      "X-Happy-Session": session,
    });
    const raw = JSON.stringify({
      enabled: true,
      running: false,
      mode: "tcp",
      localRelay: "127.0.0.1:18441",
    });
    return new Response(raw, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(raw.length),
      },
    });
  });
  assert.deepEqual(await readFRPNativeStatus(owner, session, t.signal), {
    enabled: true,
    running: false,
    mode: "tcp",
    localRelay: "127.0.0.1:18441",
  });
  await assert.rejects(readFRPNativeStatus(owner, "c".repeat(64), t.signal));
  assert.equal(read.mock.callCount(), 1);
});

test("an off snapshot expires without polling and needs a fresh review", async (t) => {
  let reads = 0;
  let expire: (() => void) | undefined;
  const host = harness(
    async () => assert.fail("only the requested native status read is allowed"),
    undefined,
    {
      imports: {
        "./frp-peer-api": {
          async readFRPNativeStatus() {
            if (++reads === 1) return { enabled: false };
            return {
              enabled: true,
              running: false,
              mode: "stcp",
              localRelay: "127.0.0.1:18441",
            };
          },
        },
      },
      globals: {
        setTimeout(callback: () => void, milliseconds: number) {
          assert.equal(milliseconds, 8000);
          expire = callback;
          return 1;
        },
        clearTimeout() {
          expire = undefined;
        },
      },
    },
  );
  const m = host.mount("FRPNativeStatusPanel.vue", {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => m.app.unmount());
  const state = () => host.id("frp-native-state");
  await flush();
  assert.equal(state().props["data-state"], "disabled");
  assert.equal(reads, 1);
  assert.ok(expire, "disabled process evidence should not live forever");
  expire();
  await flush();
  assert.equal(state().props["data-state"], "stale");
  assert.match(state().text ?? "", /no recent status/i);
  assert.doesNotMatch(state().text ?? "", /not enabled|unavailable/i);
  assert.equal(reads, 1, "expiry is not permission to poll");
  await host.id("frp-native-refresh").props.onClick();
  await flush();
  assert.equal(state().props["data-state"], "stopped");
  assert.equal(reads, 2);
  assert.ok(expire, "successful refresh should restart the freshness window");
});
