/* eslint-disable @typescript-eslint/no-explicit-any -- Actual Vue renderer with controlled API responses only. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes, formatLocale } from "../src/preferences.ts";
import { APIError } from "../src/api.ts";
const m = messages["zh-Hans"];
const text = (node: N): string =>
  (node.text ?? "") + node.children.map(text).join("");
function deferred() {
  let resolve!: (value: any) => void, reject!: (error: unknown) => void;
  const promise = new Promise<any>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
function diagnostic(protocol: "tcp" | "udp", instance = "c".repeat(48)) {
  return {
    version: 1,
    protocol,
    instance,
    startedAt: "2026-11-16T10:00:00Z",
    sampledAt: "2026-11-16T10:02:00Z",
    code: protocol === "tcp" ? "dial_failed" : "upstream_read_failed",
    at: "2026-11-16T10:01:59Z",
    ...(protocol === "tcp"
      ? {
          tcp: {
            accepted: 1004,
            connected: 1003,
            active: 1,
            bytesToTarget: 24,
            bytesToClient: 48,
            dialFailures: 1,
            transferFailures: 0,
            sourceRejected: 2,
            localRejected: 3,
            globalRejected: 5,
          },
        }
      : {
          udp: {
            received: 19,
            forwarded: 7,
            replied: 6,
            active: 2,
            bytesToTarget: 49,
            bytesToClient: 42,
            sourceRejected: 1,
            oversized: 2,
            sessionRejected: 3,
            globalRejected: 4,
            dialFailures: 1,
            writeFailures: 1,
            readFailures: 2,
            replyFailures: 3,
            replyOversized: 4,
          },
        }),
  };
}
function setup(t: test.TestContext, canWrite = true) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    schema: 20,
    version: 3,
    appliedVersion: 3,
    identityVersion: 2,
    canWrite,
    canManageAccounts: true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: ["tcp", "udp", "web"].map((name) => ({
      name,
      kind: name === "web" ? "http" : name,
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:19090",
      enabled: true,
    })),
    runtime: { tcp: "listening", udp: "listening", web: "listening" },
    snapshots: [],
    jobs: [],
    audit: [],
    httpDiagnostics: {
      web: {
        code: "traffic_observed",
        requests: 9,
        responses: 8,
        rejected: 0,
        failures: 1,
      },
    },
    forwardingDiagnostics: { tcp: diagnostic("tcp"), udp: diagnostic("udp") },
  };
  const calls: string[] = [];
  let read = () => Promise.resolve(structuredClone(current));
  const h = harness(
    (path) => {
      calls.push(path);
      if (path === "state") return read();
      if (path === "auth/mode")
        return Promise.resolve({ kind: "local-account" });
      if (path === "logout") return Promise.resolve({});
      throw new Error("Unexpected request " + path);
    },
    undefined,
    { components: ["./ForwardingDiagnostics.vue"], api: { APIError } },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  const refresh = () => {
    const button = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && text(n).trim() === messages["zh-Hans"].refresh,
      );
    assert.ok(button);
    return button.props.onClick({ preventDefault() {} });
  };
  return {
    h,
    current,
    calls,
    refresh,
    read: (value: () => Promise<any>) => {
      read = value;
    },
    panel: (name = "tcp") => h.id("forwarding-diagnostics-" + name),
    status: (name = "tcp") => text(h.id("forwarding-status-" + name)),
    has: (id: string) => h.nodes().some((n) => n.props.id === id),
  };
}
test("actual Forwarding selected detail shows only its passive TCP/UDP evidence, not Web observations", async (t) => {
  const x = setup(t, false);
  await flush();
  await click(x.h.id("nav-forwarding"));
  assert.equal(x.panel().type, "details");
  assert.match(text(x.panel()), /1,004|1004/);
  assert.equal(text(x.h.id("forwarding-counter-tcp-connected")), "1,003");
  assert.equal(x.status(), m.forwardingObserved);
  assert.equal(text(x.h.id("forwarding-reason-tcp")), m.forwardingReasonDial);
  assert.ok(x.h.id("service-edit-tcp").props.disabled);
  assert.ok(!x.has("forwarding-diagnostics-udp"));
  await click(x.h.id("service-inspect-udp"));
  assert.ok(!x.has("forwarding-diagnostics-tcp"));
  assert.equal(text(x.h.id("forwarding-counter-udp-forwarded")), "7");
  assert.equal(text(x.h.id("forwarding-counter-udp-readFailures")), "2");
  assert.ok(text(x.panel("udp")).includes(m.forwardingUDPHelp));
  await click(x.h.id("nav-web"));
  assert.ok(!x.has("forwarding-diagnostics-web"));
  assert.ok(
    x.h
      .nodes()
      .some((n) => n.type === "summary" && text(n) === m.proxyDiagnostics),
  );
  assert.deepEqual(x.calls, ["auth/mode", "state"]);
});
test("manual read shows loading/failure honestly, then new instance; passive reads preserve dirty draft and newer focus", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-edit-tcp"));
  await set(x.h.id("target"), "127.0.0.1:19091");
  const dirty = x.h.id("target"),
    query = x.h.id("services-query");
  query.focus();
  const pending = deferred();
  x.read(() => pending.promise);
  const read = x.refresh();
  await flush();
  assert.equal(x.status(), m.forwardingReading);
  assert.equal(x.panel().props["aria-busy"], true);
  assert.ok(!x.has("forwarding-counter-tcp-connected"));
  assert.ok(!x.has("forwarding-counter-tcp-bytesToTarget"));
  pending.reject(new APIError("connection_unknown"));
  await read;
  await flush();
  assert.equal(x.status(), m.forwardingReadFailed);
  assert.ok(!x.has("forwarding-counter-tcp-bytesToClient"));
  assert.ok(!x.has("forwarding-counter-tcp-connected"));
  assert.equal(x.h.id("target"), dirty);
  assert.equal(dirty.value, "127.0.0.1:19091");
  assert.equal(x.h.focused, "services-query");
  x.current.forwardingDiagnostics.tcp = {
    ...diagnostic("tcp", "d".repeat(48)),
    tcp: {
      ...diagnostic("tcp").tcp,
      connected: 0,
      active: 0,
      bytesToTarget: 0,
      bytesToClient: 0,
    },
  };
  x.read(() => Promise.resolve(structuredClone(x.current)));
  await x.refresh();
  await flush();
  assert.equal(text(x.h.id("forwarding-counter-tcp-connected")), "0");
  assert.equal(text(x.h.id("forwarding-instance-tcp")), "d".repeat(48));
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToTarget")), "0");
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToClient")), "0");
  assert.equal(dirty.value, "127.0.0.1:19091");
  assert.equal(x.h.focused, "services-query");
  assert.ok(
    !x.calls.some((path) => ["preview", "execute", "cancel"].includes(path)),
  );
});
test("no instance, old-server absence, malformed entry and initial no traffic never fabricate success", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  for (const [diagnostics, expected] of [
    [{}, m.forwardingNoInstance],
    [undefined, m.forwardingUnavailable],
    [{ tcp: { ...diagnostic("tcp"), version: 2 } }, m.forwardingUnavailable],
    [
      { tcp: { ...diagnostic("tcp"), protocol: "udp" } },
      m.forwardingUnavailable,
    ],
  ]) {
    x.current.forwardingDiagnostics = diagnostics;
    await x.refresh();
    await flush();
    assert.equal(x.status(), expected);
    assert.ok(!x.has("forwarding-counter-tcp-connected"));
  }
  const empty = diagnostic("tcp");
  empty.code = "no_traffic";
  delete (empty as any).at;
  empty.tcp = Object.fromEntries(
    Object.keys(empty.tcp!).map((key) => [key, 0]),
  ) as any;
  x.current.forwardingDiagnostics = { tcp: empty };
  await x.refresh();
  await flush();
  assert.equal(x.status(), m.forwardingNoTraffic);
  assert.equal(text(x.h.id("forwarding-counter-tcp-connected")), "0");
});
test("newer accepted read and scope/identity removal cannot be undone by old success or failure", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  const old = deferred(),
    newer = deferred();
  x.read(() => old.promise);
  const first = x.refresh();
  x.read(() => newer.promise);
  const second = x.refresh();
  const restricted = structuredClone(x.current);
  restricted.identityVersion++;
  restricted.services = [restricted.services[1]];
  restricted.forwardingDiagnostics = { udp: diagnostic("udp", "e".repeat(48)) };
  newer.resolve(restricted);
  await second;
  await flush();
  assert.ok(!x.has("forwarding-diagnostics-tcp"));
  assert.equal(text(x.h.id("forwarding-instance-udp")), "e".repeat(48));
  old.resolve(structuredClone(x.current));
  await first;
  await flush();
  assert.ok(!x.has("forwarding-diagnostics-tcp"));
  assert.equal(x.status("udp"), m.forwardingObserved);
  const stale = deferred();
  x.read(() => stale.promise);
  const third = x.refresh();
  x.read(() => Promise.resolve(restricted));
  await x.refresh();
  stale.reject(new APIError("unauthorized"));
  await third;
  await flush();
  assert.equal(x.status("udp"), m.forwardingObserved);
});
test("session expiry removes evidence and old in-flight sample cannot revive it", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  x.panel();
  const pending = deferred();
  x.read(() => pending.promise);
  const read = x.refresh();
  await click(x.h.id("account-expiry"));
  pending.resolve(structuredClone(x.current));
  await read;
  await flush();
  assert.ok(!x.has("forwarding-diagnostics-tcp"));
  assert.ok(!x.has("forwarding-diagnostics-udp"));
  x.h.id("login-username");
});
test("six locales/four themes relabel safe evidence without writes, persistent data or focus movement", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  x.panel();
  const calls = x.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.ok(text(x.panel()).includes(messages[locale].forwardingTitle));
      assert.ok(text(x.panel()).includes(messages[locale].forwardingTCPHelp));
      assert.equal(
        text(x.h.id("forwarding-counter-tcp-accepted")),
        new Intl.NumberFormat(formatLocale(locale)).format(1004),
      );
    }
  assert.equal(x.calls.length, calls);
  assert.ok(!JSON.stringify(x.h.storage).includes("cccccccc"));
  assert.ok(!JSON.stringify(x.h.storage).includes("bytesToTarget"));
});
test("passive Forwarding refresh preserves hidden Web credential draft and its original focus owner", async (t) => {
  const x = setup(t);
  x.current.services[2].httpAuth = { version: "rebuild-v1", mode: "basic" };
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "synthetic-private-draft");
  const secret = x.h.id("business-auth-password"),
    editor = x.h.id("name");
  await click(x.h.id("nav-forwarding"));
  const continueDraft = x.h.id("service-continue-draft");
  continueDraft.focus();
  await x.refresh();
  await flush();
  assert.equal(x.status(), m.forwardingObserved);
  assert.equal(x.h.id("name"), editor);
  assert.equal(x.h.id("business-auth-password"), secret);
  assert.equal(secret.value, "synthetic-private-draft");
  assert.equal(x.h.focused, "service-continue-draft");
  assert.equal(x.h.id("service-continue-draft"), continueDraft);
  await click(continueDraft);
  assert.equal(secret.value, "synthetic-private-draft");
  assert.ok(
    !x.calls.some((path) =>
      ["preview", "execute", "cancel", "http/auth/stage"].includes(path),
    ),
  );
  assert.ok(!JSON.stringify(x.h.storage).includes("synthetic-private-draft"));
});

test("active TCP write totals advance only with an accepted manual sample, not a throughput claim", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  assert.equal(text(x.h.id("forwarding-counter-tcp-active")), "1");
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToTarget")), "24");
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToClient")), "48");
  x.current.forwardingDiagnostics.tcp.tcp.bytesToTarget = 96;
  x.current.forwardingDiagnostics.tcp.tcp.bytesToClient = 192;
  await flush();
  assert.equal(
    text(x.h.id("forwarding-counter-tcp-bytesToTarget")),
    "24",
    "no automatic polling or guessed live total",
  );
  const before = x.calls.length;
  await x.refresh();
  await flush();
  assert.equal(x.calls.length, before + 1);
  assert.equal(x.calls.at(-1), "state");
  assert.equal(text(x.h.id("forwarding-counter-tcp-active")), "1");
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToTarget")), "96");
  assert.equal(text(x.h.id("forwarding-counter-tcp-bytesToClient")), "192");
  const patterns = [
    /本机每次实际写入/,
    /本機每次實際寫入/,
    /本機每次實寫/,
    /each actual local write/,
    /chaque écriture locale effective/,
    /ĉiu efektiva loka skribo/,
  ];
  for (const [i, locale] of locales.entries()) {
    await set(x.h.id("top-locale"), locale);
    assert.match(messages[locale].forwardingTCPHelp, patterns[i]!);
    assert.ok(text(x.panel()).includes(messages[locale].forwardingTCPHelp));
  }
  assert.equal(x.calls.length, before + 1);
});

test("service rows require current listener evidence after a failed state read", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-forwarding"));
  const runtime = (name: string) =>
    text(x.h.id("service-runtime-" + name))
      .replace(/\s+/g, " ")
      .trim();
  assert.ok(runtime("tcp").endsWith(m.listening));
  assert.ok(runtime("udp").endsWith(m.listening));
  const pending = deferred();
  x.read(() => pending.promise);
  const reading = x.refresh();
  await flush();
  assert.ok(runtime("tcp").endsWith(m.unknown));
  assert.ok(runtime("udp").endsWith(m.unknown));
  pending.reject(new APIError("connection_unknown"));
  await reading;
  await flush();
  assert.ok(runtime("tcp").endsWith(m.unknown));
  assert.ok(runtime("udp").endsWith(m.unknown));

  x.current.runtime.tcp = "stopped";
  x.current.runtime.udp = "failed";
  x.read(() => Promise.resolve(structuredClone(x.current)));
  await x.refresh();
  await flush();
  assert.ok(
    x.current.services.every(
      (service: { enabled: boolean }) => service.enabled,
    ),
  );
  assert.ok(runtime("tcp").endsWith(m.stopped));
  assert.ok(runtime("udp").endsWith(m.failed));
  assert.ok(
    !x.calls.some((path) => ["preview", "execute", "cancel"].includes(path)),
  );
});
