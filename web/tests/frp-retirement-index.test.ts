import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness, type N } from "./auth-static-harness.ts";

const owner = "a".repeat(64),
  session = "b".repeat(64);
const named = "/api/frp-peer/named-pair",
  managed = "/api/frp-peer/managed-stcp";
const text = (node: N): string =>
  (node.text ?? "") + node.children.map(text).join(" ");
function dashboard(t: TestContext, legacy = false) {
  const calls: { path: string; method?: string; action?: string }[] = [];
  const pair = {
    port: 18443,
    version: 1,
    services: ["a", "b"].map((slot, i) => ({
      slot,
      host: slot + ".fixture.test",
      state: "running",
      revision: String(i + 1).repeat(32),
    })),
  };
  const approved = {
    status: "bound",
    service: "a.fixture.test",
    otherService: "b.fixture.test",
    digest: "d".repeat(64),
    version: 1,
    port: 18443,
  };
  const current: {
    stamp: string;
    hold?: Promise<void>;
    missing?: boolean;
    actor?: string;
  } = {
    stamp: session,
  };
  const h = harness(
    async () => {
      throw Error("no generic API");
    },
    undefined,
    {
      components: [
        "./FRPManagedSTCPPanel.vue",
        "./FRPNamedPairPanel.vue",
        ...(legacy ? ["./FRPVisitorPanel.vue"] : []),
      ],
      origin: "https://127.0.0.1:8443",
      api: { managementHeaders: () => ({ "X-Happy-Session": current.stamp }) },
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          const body = JSON.parse(String(r.body ?? "{}"));
          calls.push({ path, method: r.method, action: body.action });
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            current.actor ?? owner,
          );
          if (legacy) {
            if (path === "/api/frp-peer/relay")
              return Response.json({
                state: "running",
                revision: "a".repeat(32),
                relayIP: "10.42.0.6",
                relayPort: 18443,
                serviceName: "a.fixture.test",
                secondServiceName: "b.fixture.test",
              });
            return new Response(null, { status: 404 });
          }
          if (body.confirm) throw Error("response lost");
          if (current.hold) await current.hold;
          if (current.missing) return new Response(null, { status: 404 });
          const preview = "A".repeat(26);
          if (path === managed)
            return Response.json(
              r.method === "GET"
                ? approved
                : { ...approved, status: "preview", preview },
            );
          assert.equal(path, named);
          return Response.json(
            r.method === "GET"
              ? pair
              : {
                  status: "preview",
                  preview,
                  port: pair.port,
                  slot: "b",
                  host: pair.services[1]!.host,
                  otherHost: pair.services[0]!.host,
                },
          );
        },
      },
    },
  );
  const view = h.mount("FRPDashboard.vue", { owner, session, locale: "en" });
  t.after(() => view.app.unmount());
  const targets = () =>
    h
      .nodes()
      .filter((n) => n.props["data-retirement-target"])
      .map((n) => n.props["data-retirement-target"]);
  const link = (id: string) => {
    const n = h.nodes().find((n) => n.props["data-retirement-target"] === id);
    assert.ok(n, id);
    return n;
  };
  return { h, view, current, calls, targets, link, pair, approved };
}
const target = "stcp-review",
  a = "frp-named-preview-a",
  b = "frp-named-preview-b";
test("same port and service names never merge STCP and named review; jumping is not a request", async (t) => {
  const x = dashboard(t);
  await flush();
  assert.deepEqual(x.targets(), [target, a, b]);
  assert.equal(x.calls.length, 2);
  assert.ok(x.calls.every((c) => c.method === "GET"));
  for (const id of [target, a, b]) {
    const link = x.link(id);
    assert.match(text(link), /127\.0\.0\.1:18443/);
    assert.match(text(link), id === target ? /STCP/ : /Named FRP/);
    assert.ok(
      text(link).includes(id === b ? "b.fixture.test" : "a.fixture.test"),
    );
    assert.ok(
      text(link.parent!).includes(
        id === b ? "a.fixture.test" : "b.fixture.test",
      ),
    );
    await click(link);
    assert.equal(x.h.focused, id);
  }
  assert.equal(x.calls.length, 2);
  await click(x.h.id(b));
  assert.deepEqual(x.targets(), [target]);
  assert.ok(x.h.id("frp-named-confirm"));
  await click(x.h.id(target));
  assert.deepEqual(x.targets(), []);
  assert.ok(x.h.id("stcp-confirm"));
  assert.deepEqual(
    x.calls.filter((c) => c.method === "POST").map((c) => c.action),
    ["preview-retirement", "retire"],
  );
  await click(x.h.id("stcp-cancel"));
  assert.deepEqual(x.targets(), [target]);
});
test("busy, lost readings, background and stale session remove review access", async (t) => {
  const x = dashboard(t);
  await flush();
  const old = x.link(b);
  let release!: () => void;
  x.current.hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  const pending = click(x.h.id("frp-named-refresh"));
  await flush();
  assert.deepEqual(x.targets(), [target]);
  await click(old);
  assert.notEqual(x.h.focused, b);
  x.pair.services[0]!.state = "stopped";
  release();
  await pending;
  await flush();
  assert.deepEqual(x.targets(), [target]);
  x.h.setVisibility("hidden");
  await flush();
  assert.deepEqual(x.targets(), []);
  x.current.missing = true;
  x.h.setVisibility("visible");
  await flush();
  assert.deepEqual(x.targets(), []);
  x.current.missing = false;
  x.h.setVisibility("hidden");
  x.h.setVisibility("visible");
  await flush();
  assert.deepEqual(x.targets(), [target]);
  const oldOwner = x.link(target);
  x.current.stamp = "c".repeat(64);
  await click(oldOwner);
  assert.notEqual(x.h.focused, target);
  x.current.stamp = session;
  x.view.props.session = "c".repeat(64);
  await flush();
  assert.deepEqual(x.targets(), []);
  await click(oldOwner);
  assert.notEqual(x.h.focused, target);
  assert.ok(x.calls.every((c) => c.method === "GET"));
});
test("only full eligibility counts, not a saved listener, launch or retirement record", async (t) => {
  const x = dashboard(t);
  x.pair.services[1]!.state = "starting";
  x.approved.status = "enrolled";
  await flush();
  await click(x.h.id("frp-named-refresh"));
  for (const status of [
    "enrolled",
    "recorded",
    "unconfirmed",
    "resume",
    "stopped",
  ]) {
    x.approved.status = status;
    await click(x.h.id("stcp-read"));
    assert.deepEqual(x.targets(), []);
  }
  assert.ok(x.calls.every((c) => c.method === "GET"));
});

test("an uncertain named retirement cannot become an invitation to retry after a read", async (t) => {
  const x = dashboard(t);
  await flush();
  await click(x.h.id(b));
  await click(x.h.id("frp-named-confirm"));
  await click(x.h.id("frp-named-refresh"));
  assert.deepEqual(x.targets(), [target]);
  assert.ok(x.h.id("frp-named-ack"));
  assert.equal(x.calls.filter((c) => c.method === "POST").length, 2);
});
test("an ordinary relay on the same port never grants individual controls", async (t) => {
  const x = dashboard(t, true);
  await flush();
  const relay = x.h.nodes().find((n) => n.props["data-frp-role"] === "relay");
  assert.ok(relay);
  assert.ok(text(relay).includes("10.42.0.6:18443"), text(relay));
  assert.deepEqual(x.targets(), []);
  assert.ok(x.calls.every((c) => c.method === "GET"));
});
test("an owner replacement with no new inventory cannot inherit old shortcuts", async (t) => {
  const x = dashboard(t);
  await flush();
  const stale = [x.link(target), x.link(a), x.link(b)];
  x.current.missing = true;
  x.current.actor = "e".repeat(64);
  x.view.props.owner = x.current.actor;
  await flush();
  assert.deepEqual(x.targets(), []);
  for (const button of stale) await click(button);
  assert.ok(![target, a, b].includes(x.h.focused ?? ""));
  assert.ok(x.calls.every((c) => c.method === "GET"));
});
