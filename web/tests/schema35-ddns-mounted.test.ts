/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled DDNS component with controlled HTTP calls, no provider execution. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { api, APIError, setExpectedSession } from "../src/api.ts";
const cf = {
  kind: "ddns",
  name: "cf-a",
  enabled: true,
  listen: "",
  target: "",
  cloudflareDNS: {
    provider: "cloudflare-v1",
    credentialRef: "dns-primary",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "home.example.com",
    recordType: "A",
    content: "203.0.113.9",
  },
};
test("actual DDNS view does not expose legacy fixture action controls for a Cloudflare configuration", async (t) => {
  const calls: any[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    throw Error("no provider request expected");
  });
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      version: 4,
      identityVersion: 2,
      services: [cf],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  const row = h
    .nodes()
    .find(
      (n) =>
        n.props.class === "service-row" &&
        n.children.some((c) => c.children.some((x) => x.text === "cf-a")),
    );
  assert.equal(
    row?.children.some((c) => c.props.class === "actions"),
    false,
  );
  assert.ok(h.nodes().some((n) => n.text?.includes("Cloudflare")));
  assert.equal(calls.length, 0);
});
test("a saved Cloudflare-only configuration shows its disabled state after reload without resuming a check", async (t) => {
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      throw Error("opening the configuration must not contact a provider");
    },
    undefined,
    { components: ["./DDNSReadCheck.vue"] },
  );
  const enabled = {
    schema: 36,
    version: 4,
    appliedVersion: 4,
    identityVersion: 2,
    sessionStamp: "c".repeat(64),
    ownerStamp: "d".repeat(64),
    services: [cf],
    jobs: [],
    writeBlocked: false,
    canWrite: true,
    canManageAccounts: true,
  };
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: enabled,
  });
  await flush();
  const empty = () =>
    h.nodes().some((n) => n.text?.startsWith("No services yet"));
  const saved = () => h.nodes().find((n) => n.props["data-ddns-config-state"]);
  const schedule = () =>
    h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === "Schedule one read-only check",
      );
  assert.equal(empty(), false);
  assert.equal(saved()?.text, "Saved configuration enabled");
  assert.ok(schedule());

  const disabled = {
    ...enabled,
    version: 5,
    appliedVersion: 5,
    services: [{ ...cf, enabled: false }],
  };
  m.props.state = disabled;
  await flush();
  assert.equal(empty(), false);
  assert.equal(saved()?.text, "Saved configuration disabled");
  assert.equal(schedule(), undefined);
  m.app.unmount();

  const restarted = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: { ...disabled, sessionStamp: "e".repeat(64) },
  });
  t.after(() => restarted.app.unmount());
  await flush();
  assert.equal(empty(), false);
  assert.equal(saved()?.text, "Saved configuration disabled");
  assert.equal(schedule(), undefined);

  restarted.props.state = {
    ...disabled,
    version: 6,
    appliedVersion: 6,
    sessionStamp: "e".repeat(64),
    services: [cf],
  };
  await flush();
  assert.equal(saved()?.text, "Saved configuration enabled");
  assert.ok(schedule());
  assert.deepEqual(calls, []);
});
test("legacy fixture controls remain available and issue only fixture preview", async (t) => {
  const calls: any[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    throw Error("controlled refusal");
  });
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      version: 4,
      identityVersion: 2,
      services: [
        {
          kind: "ddns",
          name: "fixture",
          enabled: true,
          listen: "",
          target: "",
          ddns: {
            provider: "fixture-v1",
            endpoint: "127.0.0.1:16674",
            domain: "example.com",
            ipv4: "203.0.113.1",
            ipv6: "",
            ttl: 300,
          },
        },
      ],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = h
    .nodes()
    .find(
      (n) => n.type === "button" && n.text === "Preview one simulated update",
    );
  assert.ok(button);
  await click(button);
  assert.equal(calls[0].path, "ddns/fixture-preview");
  assert.equal(calls[0].body.name, "fixture");
});
test("editing an existing fixture cannot restore old fields over a newer saved configuration", async (t) => {
  const calls: { path: string; body: any }[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    if (path !== "preview")
      throw Error("no execution or provider request expected");
    return {
      id: "a".repeat(48),
      actor: "owner",
      digest: "b".repeat(64),
      version: m.props.state.version,
      identityVersion: 2,
      before: m.props.state.services[0],
      after: body,
      expires: "2099-01-01T00:00:00Z",
      cancelled: false,
    };
  });
  const before = {
    kind: "ddns",
    name: "owned-local-fixture",
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "before.example.test",
      ipv4: "192.0.2.8",
      ipv6: "",
      ttl: 300,
    },
  };
  const state = {
    schema: 36,
    version: 4,
    appliedVersion: 4,
    identityVersion: 2,
    services: [before],
    jobs: [],
    writeBlocked: false,
    canWrite: true,
  };
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state,
    currentState: () => m.props.state,
  });
  t.after(() => m.app.unmount());
  await flush();
  const edit = () =>
    click(
      h
        .nodes()
        .find((n) => n.type === "button" && n.text === "Edit configuration")!,
    );
  const submit = async () => {
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  await edit();
  await set(h.id("ddns-ttl"), 600);
  m.props.state = {
    ...state,
    version: 5,
    appliedVersion: 5,
    services: [
      {
        ...before,
        enabled: false,
        ddns: { ...before.ddns, domain: "current.example.test" },
      },
    ],
  };
  await flush();
  await submit();
  assert.deepEqual(calls, []);
  assert.equal(h.id("ddns-domain").value, "before.example.test");
  assert.equal(h.id("ddns-ttl").value, 600);
  assert.ok(
    h.nodes().some((n) => n.text?.includes("Reload the saved configuration")),
  );
  await edit();
  assert.equal(h.id("ddns-domain").value, "current.example.test");
  await set(h.id("ddns-ttl"), 600);
  await submit();
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.path, "preview");
  assert.equal(calls[0]?.body.enabled, false);
  assert.equal(calls[0]?.body.ddns.domain, "current.example.test");
  assert.equal(calls[0]?.body.ddns.ttl, 600);

  // Once the live read confirms exactly this draft, a further edit does not
  // require reopening the row. An independent enable-only edit stays intact.
  m.props.state = {
    ...m.props.state,
    version: 6,
    appliedVersion: 6,
    services: [{ ...calls[0]?.body, enabled: true }],
  };
  await flush();
  await set(h.id("ddns-ttl"), 900);
  await submit();
  assert.equal(calls.length, 2);
  assert.equal(calls[1]?.path, "preview");
  assert.equal(calls[1]?.body.enabled, true);
  assert.equal(calls[1]?.body.ddns.domain, "current.example.test");
  assert.equal(calls[1]?.body.ddns.ttl, 900);
});

test("cached old fixture review cannot execute after its current name becomes typed Cloudflare", async (t) => {
  const calls: any[] = [];
  const fixture = {
    kind: "ddns",
    name: cf.name,
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "example.com",
      ipv4: "203.0.113.1",
      ipv6: "",
      ttl: 300,
    },
  };
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    if (path === "ddns/fixture-preview")
      return {
        id: "a".repeat(48),
        actor: "owner",
        digest: "b".repeat(64),
        version: 4,
        identityVersion: 2,
        operation: "ddns.fixture_sync",
        before: fixture,
        after: fixture,
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
    throw Error("no execute permitted");
  });
  const state = {
    version: 4,
    identityVersion: 2,
    services: [fixture],
    jobs: [],
    writeBlocked: false,
    canWrite: true,
  };
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state,
    currentState: () => m.props.state,
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(
    h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === "Preview one simulated update",
      )!,
  );
  await flush();
  const review = h.id("ddns-review");
  const execute = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(execute);
  m.props.state = { ...state, services: [cf] };
  await click(execute);
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});

test("a configuration revision cannot release a dispatched DDNS read-check review", async (t) => {
  const paths: string[] = [];
  const dueUTC = "2026-12-11T05:10:00.000000000Z";
  const id = "c".repeat(48);
  const review = {
    id,
    dueUTC,
    service: cf.name,
    recordName: cf.cloudflareDNS.recordName,
    recordType: cf.cloudflareDNS.recordType,
  };
  const scheduled = {
    service: cf.name,
    dueUTC,
    state: "scheduled_read_only",
    scheduleId: id,
    address: "",
    recordContent: "",
    completedUTC: "",
  };
  let finish: (x: unknown) => void = () => {};
  let enableSignal: AbortSignal | undefined;
  let reads = 0;
  const h = harness(
    async (path, _body, signal) => {
      paths.push(path);
      if (path === "ddns/read-check/prepare") return review;
      if (path === "ddns/read-check/enable") {
        enableSignal = signal;
        return new Promise((resolve) => {
          finish = resolve;
        });
      }
      if (path === "ddns/read-check/status") {
        if (++reads === 1) return { ...scheduled, scheduleId: "d".repeat(48) };
        return scheduled;
      }
      assert.fail("unexpected request: " + path);
    },
    undefined,
    { components: ["./DDNSReadCheck.vue"] },
  );
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      version: 4,
      identityVersion: 2,
      services: [cf],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
      canManageAccounts: true,
    },
  });
  t.after(() => m.app.unmount());
  const button = (label: string) =>
    h.nodes().find((row) => row.type === "button" && row.text === label);
  await flush();
  await click(button("Schedule one read-only check")!);
  void button("Confirm read-only check")!.props.onClick();
  await flush();
  assert.ok(enableSignal, "exact enable was dispatched once");
  m.props.state = { ...m.props.state, version: 5 };
  await flush();
  assert.equal(enableSignal?.aborted, true);
  finish(scheduled);
  await flush();
  assert.equal(button("Schedule one read-only check")?.props.disabled, true);
  assert.equal(
    button("Cancel scheduled check"),
    undefined,
    "late response is not presented as truth",
  );
  await click(button("Check status")!);
  assert.equal(
    button("Cancel scheduled check")?.props.disabled,
    true,
    "unrelated queue entry is not actionable",
  );
  await click(button("Check status")!);
  assert.equal(
    button("Cancel scheduled check")?.props.disabled,
    false,
    "fresh exact status restores cancellation",
  );
  assert.deepEqual(paths, [
    "ddns/read-check/prepare",
    "ddns/read-check/enable",
    "ddns/read-check/status",
    "ddns/read-check/status",
  ]);
});

test("DDNS rows share one review and timer without losing per-record status", async (t) => {
  for (const release of [
    "discard",
    "cancel",
    "removed",
    "acknowledge",
  ] as const) {
    await t.test(release, async (t) => {
      const v6 = {
        ...cf,
        name: "cf-aaaa",
        cloudflareDNS: {
          ...cf.cloudflareDNS,
          recordId: "d".repeat(32),
          recordType: "AAAA",
          content: "2001:db8::1",
        },
      };
      const calls: string[] = [];
      const ready = Promise.withResolvers<void>();
      const dueUTC = "2026-12-11T05:10:00.000000000Z";
      const id = "c".repeat(48);
      const h = harness(
        async (path, body) => {
          const action = path.split("/").at(-1);
          calls.push(action + ":" + (body.name ?? body.id));
          if (action === "prepare") {
            if (body.name === cf.name) await ready.promise;
            const row = body.name === cf.name ? cf : v6;
            return {
              id,
              dueUTC,
              service: row.name,
              recordName: row.cloudflareDNS.recordName,
              recordType: row.cloudflareDNS.recordType,
            };
          }
          if (action === "discard-review")
            return {
              discarded: true,
              service: body.name,
              id: body.id,
              dueUTC: body.dueUTC,
            };
          const idle = {
            service: body.name,
            state: "idle",
            scheduleId: "",
            dueUTC: "",
            completedUTC: "",
            address: "",
            recordContent: "",
          };
          if (action === "status") return idle;
          if (action === "enable") {
            if (release === "acknowledge") throw Error("lost receipt");
            return {
              ...idle,
              service: cf.name,
              state: "scheduled_read_only",
              dueUTC,
              scheduleId: id,
            };
          }
          if (action === "cancel") {
            assert.equal(body.scheduleId, id);
            assert.equal(body.name, cf.name);
            return { ...idle, state: "cancelled_before_read", dueUTC };
          }
          assert.fail(path);
        },
        undefined,
        { components: ["./DDNSReadCheck.vue"] },
      );
      const m = h.mount("DDNSView.vue", {
        locale: "en",
        blocked: false,
        state: {
          version: 4,
          identityVersion: 2,
          services: [cf, v6],
          jobs: [],
          writeBlocked: false,
          canWrite: true,
          canManageAccounts: true,
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      const button = (label: string, index = 0) =>
        h.nodes().filter((n) => n.type === "button" && n.text === label)[
          index
        ]!;
      const prep = "Schedule one read-only check";
      const first = click(button(prep));
      const second = click(button(prep, 1)); // even before Vue patches disabled
      ready.resolve();
      await Promise.all([first, second]);
      assert.deepEqual(calls, ["prepare:cf-a"]);
      assert.equal(button(prep, 1).props.disabled, true);
      await click(button("Check status", 1));
      assert.equal(button(prep, 1).props.disabled, true);
      if (release === "discard") await click(button("Cancel"));
      else if (release === "removed") {
        m.props.state.services = [v6];
        await flush();
      } else {
        await click(button("Confirm read-only check"));
        assert.equal(button(prep, 1).props.disabled, true);
        if (release === "cancel") await click(button("Cancel scheduled check"));
        else {
          await click(button("Check status"));
          assert.equal(button(prep, 1).props.disabled, true);
          await click(button("Acknowledge status without resending"));
        }
      }
      const next = button(prep, release === "removed" ? 0 : 1);
      assert.equal(next.props.disabled, false);
      await click(next);
      assert.equal(calls.at(-1), "prepare:cf-aaaa");
      assert.equal(calls.filter((x) => x.startsWith("prepare:")).length, 2);
    });
  }
});

test("a new IPv6-only fixture can be reviewed disabled without changing a saved row", async (t) => {
  const calls: any[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    throw Error("controlled refusal");
  });
  const saved = {
    name: "saved",
    enabled: true,
    kind: "ddns",
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "saved.example.test",
      ipv4: "192.0.2.8",
      ipv6: "",
      ttl: 300,
    },
  };
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      version: 4,
      identityVersion: 2,
      services: [saved],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  const field = (id: string) => h.nodes().find((n) => n.props.id === id);
  const submit = async () => {
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({
        preventDefault() {},
      });
    await flush();
  };
  await set(field("ddns-name")!, "new-v6");
  await set(field("ddns-domain")!, "new.example.test");
  await set(field("ddns-ipv6")!, "2001:db8::8");
  assert.ok(field("ddns-initial-enabled"));
  await set(field("ddns-initial-enabled")!, false);
  assert.equal(calls.length, 0);
  await submit();
  assert.equal(calls[0].path, "preview");
  assert.equal(calls[0].body.enabled, false);
  assert.equal(calls[0].body.ddns.ipv4, "");
  assert.equal(calls[0].body.ddns.ipv6, "2001:db8::8");
  assert.equal(Object.hasOwn(calls[0].body, "initiallyEnabled"), false);
  await set(field("ddns-name")!, "saved");
  assert.equal(field("ddns-initial-enabled"), undefined);
  await submit();
  assert.equal(calls[1].path, "preview");
  assert.equal(calls[1].body.enabled, true);
  assert.equal(calls.length, 2);
});

async function finder(
  t: test.TestContext,
  count: number,
  read: (name: string, signal: AbortSignal) => unknown,
) {
  const rows = Array.from({ length: count }, (_, i) => ({
    ...cf,
    name: "cf-" + i,
    cloudflareDNS: {
      ...cf.cloudflareDNS,
      recordId: (i + 1).toString(16).padStart(32, "0"),
    },
  }));
  const calls: { path: string; body: any }[] = [];
  const h = harness(
    async (path, body, signal) => {
      calls.push({ path, body: { ...body } });
      if (path === "ddns/read-check/status") return read(body.name, signal!);
      if (path === "ddns/read-check/cancel")
        return {
          ...idleStatus(body.name),
          state: "cancelled_before_read",
          dueUTC: body.dueUTC,
        };
      assert.fail(path);
    },
    undefined,
    { components: ["./DDNSReadCheck.vue"] },
  );
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    currentState: () => null,
    state: {
      schema: 36,
      version: 4,
      appliedVersion: 4,
      identityVersion: 2,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageAccounts: true,
      canWrite: true,
      writeBlocked: false,
      jobs: [],
      services: [
        {
          ...cf,
          name: "disabled",
          enabled: false,
          cloudflareDNS: { ...cf.cloudflareDNS, recordId: "f".repeat(32) },
        },
        ...rows,
      ],
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  m.props.currentState = () => m.props.state;
  await flush();
  const lookup = () => h.id("ddns-find-check");
  const result = () =>
    h.nodes().find((n) => n.props.id === "ddns-check-found")?.text;
  const action = (text: string, i = 0) =>
    h.nodes().filter((n) => n.type === "button" && n.text === text)[i];
  return { h, m, lookup, result, action, calls };
}
function idleStatus(service: string) {
  return {
    service,
    state: "idle",
    dueUTC: "",
    scheduleId: "",
    address: "",
    recordContent: "",
    completedUTC: "",
  };
}
const due = "2026-12-11T05:10:00.000000000Z";
function queued(name: string, id = "e".repeat(48)) {
  return {
    ...idleStatus(name),
    state: "scheduled_read_only",
    dueUTC: due,
    scheduleId: id,
  };
}
test("after reopening, locate a queued DDNS check without adopting any schedule ID", async (t) => {
  let id = "e".repeat(48);
  const x = await finder(t, 3, (name) =>
    name === "cf-1" ? queued(name, id) : idleStatus(name),
  );
  assert.deepEqual(x.calls, []);
  await click(x.lookup());
  assert.deepEqual(
    x.calls.map((c) => c.body.name),
    ["cf-0", "cf-1"],
  );
  assert.ok(
    x.calls.every(
      (c) =>
        c.path === "ddns/read-check/status" && Object.keys(c.body).length === 1,
    ),
  );
  assert.equal(x.result(), "cf-1");
  assert.equal(x.action("Cancel scheduled check"), undefined);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(id)));
  id = "d".repeat(48);
  await click(x.action("Check status", 1)!);
  assert.equal(x.result(), undefined);
  assert.equal(x.calls.length, 3);
  await click(x.action("Cancel scheduled check")!);
  assert.deepEqual(x.calls.at(-1), {
    path: "ddns/read-check/cancel",
    body: { name: "cf-1", scheduleId: id, dueUTC: due },
  });
});
test("lookup requests one explicit bounded page and reports incomplete evidence instead of an empty slot", async (t) => {
  const x = await finder(t, 10, (name) =>
    name === "cf-9" ? queued("wrong") : idleStatus(name),
  );
  const original = x.lookup();
  await click(original);
  assert.equal(x.calls.length, 8);
  assert.equal(x.lookup().text, "Check next services");
  await click(x.lookup());
  assert.equal(x.calls.length, 10);
  assert.equal(x.result(), undefined);
  assert.ok(x.h.id("ddns-check-incomplete"));
});
for (const change of [
  "sessionStamp",
  "ownerStamp",
  "services",
  "canManageAccounts",
]) {
  test(
    "DDNS lookup stops and drops late evidence after " + change + " changes",
    async (t) => {
      const delayed = Promise.withResolvers<unknown>();
      let signal!: AbortSignal;
      const x = await finder(t, 3, (_name, s) => {
        signal = s;
        return delayed.promise;
      });
      const old = x.lookup();
      const work = click(old);
      await flush();
      await click(old);
      assert.equal(x.calls.length, 1);
      const state = x.m.props.state;
      x.m.props.state = {
        ...state,
        [change]:
          change === "services"
            ? state.services.slice(1, 3)
            : change === "canManageAccounts"
              ? false
              : "f".repeat(64),
      };
      await flush();
      assert.equal(signal.aborted, true);
      delayed.resolve(queued("cf-0"));
      await work;
      assert.equal(x.result(), undefined);
      await click(old);
      assert.equal(x.calls.length, 1);
    },
  );
}
test("a running check has no cancellation ID; an idle pass is not a running result", async (t) => {
  let running = true;
  const x = await finder(t, 2, (name) =>
    running
      ? { ...queued(name, ""), state: "reading_read_only" }
      : idleStatus(name),
  );
  await click(x.lookup());
  assert.equal(x.result(), "cf-0");
  assert.equal(x.calls.length, 1);
  assert.equal(x.action("Cancel scheduled check"), undefined);
  running = false;
  await click(x.lookup());
  assert.equal(x.result(), undefined);
  assert.ok(
    x.h
      .nodes()
      .some((n) => n.text?.includes("No active check found for this account")),
  );
  assert.deepEqual(
    x.calls.map((c) => c.body.name),
    ["cf-0", "cf-0", "cf-1"],
  );
});

for (const scenario of [
  "expired",
  "old address",
  "different session",
  "different owner",
  "different identity",
  "detached",
  "inactive",
  "header replaced",
  "conflict",
  "offline",
  "wrong code",
]) {
  test(
    "one read-only DDNS row handles " + scenario + " without replay",
    async (t) => {
      const state = {
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        version: 4,
        identityVersion: 2,
        services: [cf],
        jobs: [],
        writeBlocked: false,
        canWrite: true,
        canManageAccounts: true,
      };
      let current: typeof state | null = state,
        expired = 0;
      const dueUTC = "2026-12-11T05:10:00.000000000Z";
      const address = "203.0.113.17";
      const paths: string[] = [];
      const original = globalThis.fetch;
      const pending = Promise.withResolvers<Response>();
      setExpectedSession(state.sessionStamp);
      globalThis.fetch = async (url) => {
        paths.push(String(url));
        if (paths.length === 1)
          return Response.json(
            scenario === "old address"
              ? {
                  service: cf.name,
                  state: "matches",
                  address,
                  recordContent: address,
                  dueUTC,
                  completedUTC: dueUTC,
                  scheduleId: "",
                }
              : {
                  service: cf.name,
                  id: "d".repeat(48),
                  dueUTC,
                  recordName: cf.cloudflareDNS.recordName,
                  recordType: "A",
                },
          );
        if (paths.length === 3 && scenario === "inactive")
          return Response.json({
            service: cf.name,
            state: "idle",
            scheduleId: "",
            dueUTC: "",
            address: "",
            recordContent: "",
            completedUTC: "",
          });
        if (scenario === "offline") throw Error("offline");
        return pending.promise;
      };
      t.after(() => {
        globalThis.fetch = original;
        setExpectedSession("");
      });
      const h = harness(api, undefined, {
        components: ["./DDNSReadCheck.vue"],
        api: { APIError },
      });
      const m = h.mount("DDNSView.vue", {
        locale: "en",
        blocked: false,
        state,
        currentState: () => current,
        onUnauthorized: () => {
          expired++;
        },
      });
      t.after(() => {
        if (scenario !== "detached") m.app.unmount();
      });
      const button = (label: string) =>
        h.nodes().find((row) => row.type === "button" && row.text === label);
      const observed = () => h.nodes().some((n) => n.text === address);
      const start = "Schedule one read-only check",
        status = "Check status";
      const confirm = "Confirm read-only check";
      await flush();
      const previous = scenario === "old address";
      await click(button(previous ? status : start)!);
      const stale = button(confirm);
      if (previous) assert.ok(observed());
      else assert.ok(stale);
      const receiving = click(button(previous ? start : status)!);
      await flush();
      assert.equal(paths.length, 2);
      if (scenario === "different session") {
        current = { ...state, sessionStamp: "e".repeat(64) };
        setExpectedSession(current.sessionStamp);
        m.props.state = current;
      }
      if (scenario === "inactive") current = null;
      if (scenario === "header replaced") setExpectedSession("c".repeat(64));
      if (scenario === "different owner")
        current = { ...state, ownerStamp: "f".repeat(64) };
      if (scenario === "different identity")
        current = { ...state, identityVersion: 3 };
      if (scenario === "detached") m.app.unmount();
      await flush();
      pending.resolve(
        Response.json(
          {
            code: scenario === "wrong code" ? "unavailable" : "unauthorized",
          },
          { status: scenario === "conflict" ? 409 : 401 },
        ),
      );
      await receiving;
      await flush();
      assert.equal(expired, scenario === "expired" || previous ? 1 : 0);
      if (expired) {
        assert.equal(observed(), false);
        assert.ok(!button(confirm));
        assert.equal(button(start)?.props.disabled, true);
        await stale?.props.onClick();
        await button(status)?.props.onClick();
      }
      if (scenario === "header replaced") {
        assert.ok(!button(confirm));
        await stale?.props.onClick();
      }
      if (scenario === "different session")
        assert.equal(button(start)?.props.disabled, false);
      if (["offline", "conflict", "wrong code"].includes(scenario))
        assert.ok(h.nodes().some((n) => n.props.role === "alert"));
      assert.deepEqual(
        paths,
        (previous ? ["status", "prepare"] : ["prepare", "status"]).map(
          (action) => "/api/ddns/read-check/" + action,
        ),
      );
      if (scenario === "inactive") {
        current = state;
        assert.ok(!button(confirm));
        await stale?.props.onClick();
        assert.equal(paths.length, 2);
        assert.equal(button(start)?.props.disabled, true);
        await click(button(status)!);
        assert.equal(paths[2], "/api/ddns/read-check/status");
        assert.equal(button(start)?.props.disabled, false);
      }
    },
  );
}

for (const action of ["status", "prepare"])
  for (const change of [
    "hidden",
    "owner",
    "record",
    "provider",
    "revision",
    "unchanged",
  ]) {
    test(
      "one DDNS " + action + " reply stays with its original row: " + change,
      async (t) => {
        const state = {
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          version: 4,
          identityVersion: 2,
          services: [cf],
          jobs: [],
          writeBlocked: false,
          canWrite: true,
          canManageAccounts: true,
        };
        let current: typeof state | null = structuredClone(state);
        const address = "203.0.113.17",
          dueUTC = "2026-12-11T05:10:00.000000000Z";
        const result =
          action === "prepare"
            ? {
                service: cf.name,
                id: "a".repeat(48),
                dueUTC,
                recordName: cf.cloudflareDNS.recordName,
                recordType: "A",
              }
            : {
                service: cf.name,
                state: "matches",
                address,
                recordContent: address,
                dueUTC,
                completedUTC: dueUTC,
                scheduleId: "",
              };
        const pending = Promise.withResolvers<typeof result>();
        const calls: string[] = [];
        const h = harness(
          async (path) => {
            calls.push(path);
            return pending.promise;
          },
          undefined,
          { components: ["./DDNSReadCheck.vue"] },
        );
        const m = h.mount("DDNSView.vue", {
          locale: "en",
          blocked: false,
          state,
          currentState: () => current,
        });
        t.after(() => m.app.unmount());
        await flush();
        const label =
          action === "status" ? "Check status" : "Schedule one read-only check";
        const readButton = () =>
          h.nodes().find((n) => n.type === "button" && n.text === label)!;
        const observed = () =>
          h
            .nodes()
            .some(
              (n) =>
                n.text ===
                (action === "status" ? address : "Confirm read-only check"),
            );
        const read = click(readButton());
        await flush();
        assert.deepEqual(calls, ["ddns/read-check/" + action]);
        if (change === "owner") current.ownerStamp = "f".repeat(64);
        if (change === "record")
          current.services[0]!.cloudflareDNS.recordId = "c".repeat(32);
        if (change === "provider")
          current.services[0]!.cloudflareDNS.provider = "fixture-v1";
        if (change === "revision") current.version++;
        if (change === "hidden") current = null;
        pending.resolve(result);
        await read;
        current = state;
        await flush();
        assert.equal(observed(), change === "unchanged");
        assert.equal(calls.length, 1);
        if (change === "unchanged") return;
        await click(readButton());
        assert.ok(observed());
        assert.deepEqual(calls, [
          "ddns/read-check/" + action,
          "ddns/read-check/" + action,
        ]);
      },
    );
  }

for (const action of ["enable", "discard-review", "cancel"] as const)
  for (const change of ["before", "during", "late refusal", "unchanged"]) {
    test(`DDNS ${action} stays with the reviewed record: ${change}`, async (t) => {
      const state = {
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        version: 4,
        appliedVersion: 4,
        identityVersion: 2,
        services: [cf],
        jobs: [],
        writeBlocked: false,
        canWrite: true,
        canManageAccounts: true,
      };
      const current = structuredClone(state);
      const review = {
        service: cf.name,
        id: "c".repeat(48),
        dueUTC: "2026-12-11T05:10:00.000000000Z",
        recordName: cf.cloudflareDNS.recordName,
        recordType: "A",
      };
      const scheduled = {
        service: cf.name,
        dueUTC: review.dueUTC,
        state: "scheduled_read_only",
        scheduleId: review.id,
        address: "",
        recordContent: "",
        completedUTC: "",
      };
      const replies = {
        enable: scheduled,
        "discard-review": { ...review, discarded: true },
        cancel: {
          ...scheduled,
          scheduleId: "",
          state: "cancelled_before_read",
        },
      };
      const controls = {
        enable: "Confirm read-only check",
        "discard-review": "Cancel",
        cancel: "Cancel scheduled check",
      };
      const repliesShown = {
        enable: "Read-only check scheduled",
        "discard-review": "Review discarded. This check was not scheduled.",
        cancel: "Cancelled before any lookup",
      };
      const pending = Promise.withResolvers<unknown>();
      const calls: string[] = [];
      const h = harness(
        async (path) => {
          calls.push(path);
          if (path === "ddns/read-check/prepare") return review;
          if (path === "ddns/read-check/status") return scheduled;
          assert.equal(path, "ddns/read-check/" + action);
          return pending.promise;
        },
        undefined,
        { components: ["./DDNSReadCheck.vue"], api: { APIError } },
      );
      const m = h.mount("DDNSView.vue", {
        locale: "en",
        blocked: false,
        state,
        currentState: () => current,
      });
      t.after(() => m.app.unmount());
      const button = (label: string) =>
        h.nodes().find((n) => n.type === "button" && n.text === label);
      await flush();
      const prepare = "Schedule one read-only check";
      await click(button(action === "cancel" ? "Check status" : prepare)!);
      const shown = button(controls[action])!;
      const replace = () => {
        current.version++;
        current.services[0]!.cloudflareDNS.recordId = "f".repeat(32);
      };
      if (change === "before") replace();
      const dispatched = click(shown);
      await flush();
      if (change === "during") replace();
      if (change === "late refusal") {
        current.appliedVersion++;
        pending.reject(
          new APIError(
            {
              enable: "connection_unknown",
              cancel: "auto_check_expired",
              "discard-review": "auto_check_review_already_enabled",
            }[action],
          ),
        );
      } else pending.resolve(replies[action]);
      await dispatched;
      await flush();
      assert.equal(calls.length, change === "before" ? 1 : 2);
      const text = h
        .nodes()
        .map((n) => n.text ?? "")
        .join(" ");
      assert.equal(text.includes(repliesShown[action]), change === "unchanged");
      if (change === "unchanged") return;
      assert.equal(button(controls[action]), undefined);
      assert.doesNotMatch(
        text,
        /The check expired|This check was already scheduled/,
      );
      if (
        action === "cancel" ||
        change === "late refusal" ||
        (action === "enable" && change === "during")
      ) {
        assert.equal(button(prepare)?.props.disabled, true);
        Object.assign(current, structuredClone(state));
        await click(button("Check status")!);
        assert.equal(button("Cancel scheduled check")?.props.disabled, false);
        assert.equal(calls.at(-1), "ddns/read-check/status");
      }
      assert.equal(
        calls.filter((p) => p.endsWith("/" + action)).length,
        change === "before" ? 0 : 1,
      );
    });
  }

for (const action of ["toggle", "sync"] as const) {
  test(
    "a saved DDNS row does not accept stale " +
      action +
      " and still allows its current operation",
    async (t) => {
      const before = {
        kind: "ddns",
        name: "owned-local-fixture",
        enabled: true,
        listen: "",
        target: "",
        ddns: {
          provider: "fixture-v1",
          endpoint: "127.0.0.1:16674",
          domain: "previous.example.test",
          ipv4: "192.0.2.8",
          ipv6: "",
          ttl: 300,
        },
      };
      const next = {
        ...before,
        ddns: {
          ...before.ddns,
          endpoint: "127.0.0.1:16675",
          domain: "current.example.test",
          ipv4: "192.0.2.9",
          ipv6: "2001:db8::9",
          ttl: 600,
        },
      };
      let live = {
        schema: 36,
        version: 4,
        appliedVersion: 4,
        identityVersion: 2,
        sessionStamp: "c".repeat(64),
        ownerStamp: "d".repeat(64),
        services: [before],
        jobs: [],
        writeBlocked: false,
        canWrite: true,
      };
      const seen: Array<{ path: string; body: any }> = [];
      const planID = "a".repeat(48);
      const digest = "b".repeat(64);
      const path = action === "sync" ? "ddns/fixture-preview" : "preview";
      const h = harness(
        async (operation, body) => {
          seen.push({
            path: operation,
            body:
              body === undefined ? undefined : JSON.parse(JSON.stringify(body)),
          });
          if (operation === path)
            return {
              id: planID,
              actor: "owner",
              digest,
              version: live.version,
              identityVersion: live.identityVersion,
              ...(action === "sync" ? { operation: "ddns.fixture_sync" } : {}),
              before: live.services[0],
              after: action === "sync" ? live.services[0] : body,
              expires: "2099-01-01T00:00:00Z",
              cancelled: false,
            };
          if (operation !== "execute") throw Error("unexpected operation");
          assert.equal(body.planId, planID);
          assert.equal(body.confirm, true);
          return {
            id: "e".repeat(48),
            operation:
              action === "sync" ? "ddns.fixture_sync" : "ddns.configure",
            planId: planID,
            digest,
            version: action === "sync" ? live.version : live.version + 1,
            service: before.name,
            status: "succeeded",
          };
        },
        undefined,
        { components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"] },
      );
      const m = h.mount("DDNSView.vue", {
        locale: "en",
        blocked: false,
        state: live,
        currentState: () => live,
        onRefresh: () => {
          if (action === "toggle") {
            live = {
              ...live,
              version: live.version + 1,
              appliedVersion: live.appliedVersion + 1,
              services: [{ ...next, enabled: false }],
            };
            m.props.state = live;
          }
        },
      });
      t.after(() => m.app.unmount());
      const button = () =>
        h
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.text ===
                (action === "sync"
                  ? "Preview one simulated update"
                  : "Preview disabling"),
          )!;
      await flush();
      const held = button().props.onClick;
      live = { ...live, version: 5, appliedVersion: 5, services: [next] };
      m.props.state = live;
      await flush();

      await held();
      await flush();
      assert.deepEqual(
        seen,
        [],
        "old rendered action must not prepare any operation",
      );
      await click(button());
      assert.deepEqual(seen, [
        {
          path,
          body:
            action === "sync"
              ? { name: next.name }
              : { ...next, enabled: false },
        },
      ]);
      const confirm = h
        .nodes()
        .find((n) => n.type === "button" && n.text === "Confirm & apply");
      assert.ok(confirm);
      await click(confirm);
      assert.deepEqual(
        seen.map((r) => r.path),
        [path, "execute"],
      );
      assert.equal(live.services[0].ddns.domain, next.ddns.domain);
      assert.ok(h.nodes().some((n) => n.text?.includes(next.ddns.endpoint)));
      assert.ok(
        h
          .nodes()
          .some((n) =>
            n.text?.includes(
              action === "toggle"
                ? "Simulated configuration disabled"
                : "Simulated configuration saved",
            ),
          ),
      );
      assert.equal(live.services[0].enabled, action === "sync");
    },
  );
}
