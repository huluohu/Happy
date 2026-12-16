import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness, type N } from "./auth-static-harness.ts";

const owner = "a".repeat(64),
  session = "b".repeat(64);
const named = "/api/frp-peer/named-pair",
  managed = "/api/frp-peer/managed-stcp";
const text = (node: N): string =>
  (node.text ?? "") + node.children.map(text).join(" ");
function dashboard(
  t: TestContext,
  legacy = false,
  initial?: {
    relay?: Record<string, unknown>;
    relayRole?: "relay" | "relay-secondary";
  },
) {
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
    relay?: Record<string, unknown>;
    relayReadFailed?: boolean;
    relayRole?: "relay" | "relay-secondary";
  } = {
    stamp: session,
    ...initial,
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
            if (path === "/api/frp-peer/" + (current.relayRole ?? "relay")) {
              if (current.relayReadFailed)
                return new Response(null, { status: 503 });
              if (current.hold) await current.hold;
              return Response.json(
                current.relay ?? {
                  state: "running",
                  revision: "a".repeat(32),
                  relayIP: "10.42.0.6",
                  relayPort: 18443,
                  serviceName: "a.fixture.test",
                  secondServiceName: "b.fixture.test",
                },
              );
            }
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

function ordinaryClients(
  t: TestContext,
  mode: "service" | "sni" | "dedicated" = "service",
  saveReply: Record<string, unknown> = {},
  controls?: {
    stop?: (reply: Record<string, unknown>) => Promise<Response>;
    sibling?: () => Promise<void>;
    connector?: boolean;
    actor?: string;
    stopRefusal?: () => string;
  },
) {
  const role = controls?.connector ? "connector" : "visitor";
  const slots = [
    role === "visitor" ? "frp-managed" : "frp-connector",
    "frp-" + role + "-secondary",
  ];
  const names = ["files", "media"];
  const revisions = ["a", "b"].map((x) => x.repeat(32));
  const savedRoute = (i: number) => ({
    relayIP: "127.0.0.1",
    relayPort: mode === "dedicated" ? 17441 + i : 17441,
    ...(role === "connector"
      ? { targetPort: 17500 + i }
      : { visitorPort: 17500 + i }),
    ...(mode === "service" ? { serviceName: names[i] } : {}),
    ...(mode === "sni" ? { namedTLSHost: names[i] + ".fixture.test" } : {}),
  });
  const states = ["unconfigured", "unconfigured"];
  const posts: string[] = [];
  const calls: string[] = [];
  const polls = new Set<() => void>();
  let offline = false;
  const h = harness(
    async () => {
      throw Error("unexpected API");
    },
    undefined,
    {
      components: ["./FRPVisitorPanel.vue"],
      origin: "https://127.0.0.1:8443",
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        setTimeout(fn: () => void, ms: number) {
          if (ms === 1400) polls.add(fn);
          return fn;
        },
        clearTimeout(fn: () => void) {
          polls.delete(fn);
        },
        fetch: async (path: string, r: RequestInit) => {
          const slot = [
            "/api/frp-peer/" + role,
            "/api/frp-peer/" + role + "-secondary",
          ].indexOf(path);
          if (slot < 0) {
            assert.equal(r.method, "GET");
            return Response.json({
              state: "unconfigured",
              revision: "f".repeat(32),
            });
          }
          calls.push((r.method ?? "GET") + " " + path);
          const before = revisions[slot]!;
          const name = names[slot]!;
          const profile = savedRoute(slot);
          if (r.method === "POST") {
            const body = JSON.parse(String(r.body));
            posts.push(name + ":" + body.action);
            assert.equal(body.revision, before);
            assert.equal(body.confirm, true);
            if (body.action === "save") {
              assert.equal(states[slot], "unconfigured");
              for (const [k, v] of Object.entries(profile))
                assert.equal(body.profile[k], v);
              states[slot] = "stopped";
            } else if (body.action === "start") {
              assert.equal(states[slot], "stopped");
              states[slot] = "running";
            } else {
              assert.equal(body.action, "stop");
              assert.equal(states[slot], "running");
              if (slot === 0 && controls?.stopRefusal) {
                assert.equal(body.profile, undefined);
                const code = controls.stopRefusal();
                const bodyText = JSON.stringify({ code });
                // Model a new owned worker revision winning before this stop.
                revisions[slot] = "d".repeat(32);
                return new Response(bodyText, {
                  status: 409,
                  headers: {
                    "Content-Type": "application/json",
                    "Content-Length": String(bodyText.length),
                  },
                });
              }
              states[slot] = "stopped";
            }
            revisions[slot] = String(posts.length).repeat(32);
            const reply = {
              ...profile,
              revision: revisions[slot],
              state: states[slot],
              ...(body.action === "stop"
                ? { stoppedFromRevision: before }
                : {}),
              ...(body.action === "save" ? saveReply : {}),
            };
            if (slot === 0 && body.action === "stop" && controls?.stop)
              return controls.stop(reply);
            return Response.json(reply);
          }
          if (slot === 1 && controls?.sibling) await controls.sibling();
          if (offline && slot === 1) return new Response("", { status: 503 });
          return Response.json({
            state: states[slot],
            revision: before,
            ...(states[slot] === "unconfigured" ? {} : profile),
            ...(states[slot] === "running"
              ? { readiness: "listener-bound", readinessValidForMS: 2500 }
              : {}),
          });
        },
      },
    },
  );
  const view = h.mount("FRPDashboard.vue", {
    owner: controls?.actor ?? owner,
    session,
    locale: "en",
  });
  t.after(() => view.app.unmount());
  const id = (i: number, key: string) => h.id(slots[i] + "-" + key);
  const row = (i: number) =>
    h
      .nodes()
      .find(
        (n) => n.props["data-frp-role"] === (i ? role + "-secondary" : role),
      )!;
  async function save(i: number) {
    const saved = savedRoute(i);
    for (const [k, v] of Object.entries({
      relay: saved.relayIP,
      "relay-port": saved.relayPort,
      "local-port": saved.visitorPort ?? saved.targetPort,
      service: saved.serviceName ?? "",
      "named-tls-host": saved.namedTLSHost ?? "",
      ca: "owned CA",
      cert: "owned certificate",
      key: "private material",
      token: "1".repeat(64),
      secret: (i ? "3" : "2").repeat(64),
      review: true,
    })) {
      const input = id(i, k);
      input.props["onUpdate:modelValue"](v);
      input.props.onInput?.();
    }
    await flush();
    assert.equal(id(i, "save").props.disabled, false);
    await id(i, "save").parent!.props.onSubmit({ preventDefault() {} });
    await flush();
  }
  async function poll(fail = false) {
    offline = fail;
    const active = [...polls];
    polls.clear();
    assert.ok(active.length);
    for (const refresh of active) refresh();
    await flush();
  }
  return { h, row, id, save, poll, calls, posts, revisions };
}

test("first-run clients on one relay retain their own saved routes and status through a single stop", async (t) => {
  const { h, row, id, save, poll, posts, revisions } = ordinaryClients(t);
  await flush();
  await save(0);
  await save(1);
  await poll();
  assert.deepEqual(posts, ["files:save", "media:save"]);
  assert.match(text(row(0)), /files.*127\.0\.0\.1:17441.*127\.0\.0\.1:17500/s);
  assert.match(text(row(1)), /media.*127\.0\.0\.1:17441.*127\.0\.0\.1:17501/s);
  assert.doesNotMatch(text(row(0)), /media|17501|private material|111111111/);
  for (const slot of [0, 1]) {
    await click(id(slot, "start"));
    await click(id(slot, "confirm"));
  }
  await poll();
  const sibling = revisions[1];
  const link = h.nodes().find((n) => n.type === "a" && row(0).contains(n))!;
  Object.assign(id(0, "title"), { scrollIntoView() {} });
  await click(link);
  assert.equal(h.focused, "frp-managed-title");
  await click(id(0, "stop"));
  assert.match(text(id(0, "action-scope")), /files/);
  assert.equal(posts.length, 4);
  await click(id(0, "confirm"));
  await poll();
  assert.deepEqual(posts, [
    "files:save",
    "media:save",
    "files:start",
    "media:start",
    "files:stop",
  ]);
  assert.equal(sibling, revisions[1]);
  assert.match(text(row(0)), /Stopped/);
  assert.match(text(row(1)), /media/);
  assert.match(
    text(row(1)),
    /local listener verified.*remote service not checked/i,
  );
  await poll(true);
  assert.doesNotMatch(text(row(1)), /media|17501|listener verified/i);
  assert.match(text(row(0)), /files/);
});

test("the overview never calls a read back stopped state a confirmed stop after a late mismatched receipt", async (t) => {
  const stop = Promise.withResolvers<Response>();
  const entered = Promise.withResolvers<Record<string, unknown>>();
  const sibling = Promise.withResolvers<void>();
  let delaySibling = false;
  const { row, id, save, poll, calls, posts, revisions } = ordinaryClients(
    t,
    "service",
    {},
    {
      stop(reply) {
        entered.resolve(reply);
        return stop.promise;
      },
      sibling: async () => {
        if (delaySibling) await sibling.promise;
      },
    },
  );
  await flush();
  await save(0);
  await save(1);
  for (const slot of [0, 1]) {
    await click(id(slot, "start"));
    await click(id(slot, "confirm"));
  }
  const [originalA, originalB] = revisions;
  const actionCallsStart = calls.length;
  delaySibling = true;
  await poll();
  await click(id(0, "stop"));
  const pending = click(id(0, "confirm"));
  const reply = await entered.promise;
  assert.equal(reply.state, "stopped");
  assert.equal(reply.stoppedFromRevision, originalA);
  assert.notEqual(originalA, originalB);
  stop.resolve(Response.json({ ...reply, stoppedFromRevision: originalB }));
  await pending;
  await flush();
  assert.equal(id(0, "state").props["data-state"], "stopped");
  assert.match(text(id(0, "outcome")), /Operation outcome not verified/);
  assert.match(text(row(0)), /Operation outcome not verified/);
  assert.doesNotMatch(text(row(0)), /Stopped/);
  sibling.resolve();
  await flush();
  await poll(); // A plain background GET is not an acknowledgment.
  assert.match(text(row(0)), /Operation outcome not verified/);
  assert.match(text(row(1)), /media.*17501/s);
  assert.match(
    text(row(1)),
    /local listener verified.*remote service not checked/i,
  );
  assert.equal(revisions[1], originalB);
  assert.equal(
    posts.filter((x) => x.endsWith(":stop")).join(","),
    "files:stop",
  );
  assert.deepEqual(
    calls.slice(actionCallsStart).filter((c) => c.startsWith("POST ")),
    ["POST /api/frp-peer/visitor"],
  );
  assert.ok(
    calls
      .slice(actionCallsStart)
      .includes("GET /api/frp-peer/visitor-secondary"),
  );
  assert.equal(id(0, "review-outcome").props.disabled, true);
  const beforeReview = calls.length;
  await click(id(0, "retry-state"));
  assert.equal(id(0, "review-outcome").props.disabled, false);
  assert.match(text(row(0)), /Operation outcome not verified/);
  await click(id(0, "review-outcome"));
  assert.deepEqual(calls.slice(beforeReview), ["GET /api/frp-peer/visitor"]);
  assert.match(text(row(0)), /Stopped/);
  assert.doesNotMatch(text(row(0)), /Operation outcome not verified/);
});

test("an exact owned connector Stop refusal reads back the replacement rather than reporting an unknown mutation", async (t) => {
  for (const code of ["frp_visitor_conflict", "frp_visitor_stop_unconfirmed"]) {
    await t.test(code, async (t) => {
      const x = ordinaryClients(
        t,
        "service",
        {},
        {
          connector: true,
          actor: (code === "frp_visitor_conflict" ? "c" : "d").repeat(64),
          stopRefusal: () => code,
        },
      );
      const present = (i: number, key: string) =>
        x.h
          .nodes()
          .some(
            (n) =>
              n.props.id === "frp-connector" + (i ? "-secondary-" : "-") + key,
          );
      await flush();
      for (const slot of [0, 1]) {
        await x.save(slot);
        await click(x.id(slot, "start"));
        await click(x.id(slot, "confirm"));
      }
      const originalB = x.revisions[1];
      const afterStart = x.calls.length;
      await click(x.id(0, "stop"));
      await click(x.id(0, "confirm"));
      await flush();
      assert.deepEqual(
        x.calls.slice(afterStart).filter((entry) => entry.startsWith("POST ")),
        ["POST /api/frp-peer/connector"],
      );
      assert.ok(!present(1, "validation-rejected"));
      assert.equal(x.revisions[1], originalB);
      assert.match(text(x.row(1)), /media.*17501/s);
      if (code !== "frp_visitor_conflict") {
        assert.ok(present(0, "outcome"));
        assert.ok(!present(0, "validation-rejected"));
        return;
      }
      assert.equal(x.id(0, "validation-rejected").props["data-code"], code);
      assert.match(
        text(x.id(0, "validation-rejected")),
        /This stop did not run/,
      );
      assert.ok(!present(0, "outcome"));
      assert.ok(
        !present(0, "state"),
        "the old worker observation was invalidated",
      );
      assert.doesNotMatch(text(x.row(0)), /Stopped/);
      const beforePoll = x.calls.length;
      await x.poll();
      assert.ok(
        !x.calls.slice(beforePoll).includes("GET /api/frp-peer/connector"),
      );
      assert.ok(
        x.calls
          .slice(beforePoll)
          .includes("GET /api/frp-peer/connector-secondary"),
      );
      assert.ok(present(0, "validation-rejected"));
      assert.ok(!present(0, "state"));
      const beforeReview = x.calls.length;
      await click(x.id(0, "retry-state"));
      assert.deepEqual(x.calls.slice(beforeReview), [
        "GET /api/frp-peer/connector",
      ]);
      assert.ok(!present(0, "validation-rejected"));
      assert.equal(x.id(0, "state").props["data-state"], "running");
      assert.match(text(x.row(0)), /files.*17500/s);
      assert.equal(x.revisions[1], originalB);
    });
  }
});

test("dedicated and SNI clients retain distinct saved routes without requiring a service ID", async (t) => {
  for (const mode of ["dedicated", "sni"] as const) {
    await t.test(mode, async (t) => {
      const { row, save, posts } = ordinaryClients(t, mode);
      await flush();
      await save(0);
      await save(1);
      assert.match(
        text(row(0)),
        mode === "sni" ? /SNI: files\.fixture\.test/ : /127\.0\.0\.1:17441/,
      );
      assert.match(
        text(row(1)),
        mode === "sni" ? /SNI: media\.fixture\.test/ : /127\.0\.0\.1:17442/,
      );
      assert.deepEqual(posts, ["files:save", "media:save"]);
    });
  }
});

test("a manual save requires the selected client's exact receipt and explicit recovery on mismatch", async (t) => {
  for (const [mode, change] of [
    ["service", { serviceName: "media" }],
    ["sni", { namedTLSHost: "media.fixture.test" }],
    ["service", { relayPort: 17443 }],
    ["service", { visitorPort: 17501 }],
    ["dedicated", { targetPort: 17501 }],
    ["service", { state: "running" }],
    ["service", { revision: "a".repeat(32) }],
  ] as const) {
    await t.test(Object.keys(change)[0]!, async (t) => {
      const { id, row, posts, save } = ordinaryClients(t, mode, change);
      await flush();
      await save(0);
      assert.equal(id(0, "outcome").props["data-action"], "save");
      assert.equal(id(0, "review-outcome").props.disabled, true);
      assert.doesNotMatch(text(row(0)), /files|media|17500/);
      await click(id(0, "retry-state"));
      assert.equal(id(0, "review-outcome").props.disabled, false);
      await click(id(0, "review-outcome"));
      assert.match(text(row(0)), /127\.0\.0\.1:17500/);
      assert.ok(id(0, "start"));
      assert.deepEqual(posts, ["files:save"]);
    });
  }
});

for (const role of ["relay", "relay-secondary"] as const) {
  test(
    "saved legacy relay supplies a read-only operator pointer: " + role,
    async (t) => {
      const x = dashboard(t, true, {
        relayRole: role,
        relay: {
          state: role === "relay" ? "running" : "stopped",
          revision: "a".repeat(32),
          relayIP: "127.0.0.1",
          relayPort: 18443,
          serviceName: "owned-alpha",
          secondServiceName: "owned-beta",
        },
      });
      await flush();
      const guide = () =>
        x.h.nodes().find((n) => n.props["data-frp-migration-guide"] === role);
      const link = () =>
        x.h.nodes().find((n) => n.props["data-frp-migration-target"] === role);
      assert.ok(guide() && link());
      assert.match(text(guide()!), /still reserves its port when stopped/);
      assert.doesNotMatch(
        text(guide()!),
        /18443|127\.0\.0\.1|owned-alpha|owned-beta/,
      );
      const old = link()!,
        calls = x.calls.length;
      await click(old);
      const originalHeading = x.h.focused;
      assert.equal(originalHeading, "frp-" + role + "-title");
      assert.equal(x.calls.length, calls);
      x.current.relayReadFailed = true;
      x.h.setVisibility("hidden");
      await flush();
      x.h.setVisibility("visible");
      await flush();
      assert.ok(!guide() && !link());

      x.current.actor = "c".repeat(64);
      x.current.stamp = "d".repeat(64);
      x.current.relayReadFailed = true;
      x.view.props.owner = x.current.actor;
      x.view.props.session = x.current.stamp;
      await flush();
      assert.ok(!guide() && !link());
      await click(old);
      assert.ok(x.calls.every((c) => c.method === "GET"));
    },
  );
}
test("a saved single or invalid shared relay does not offer migration guidance", async (t) => {
  const x = dashboard(t, true, {
    relay: {
      state: "stopped",
      revision: "a".repeat(32),
      relayIP: "127.0.0.1",
      relayPort: 18443,
      serviceName: "owned-alpha",
    },
  });
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.props["data-frp-migration-guide"]));
});
