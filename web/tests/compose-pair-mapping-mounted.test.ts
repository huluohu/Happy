import { authenticationRequest } from "../src/auth-transport.ts";
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";

test("output-folder review cannot survive a management hold or dispatch from its queue", async (t) => {
  const pair: FrontendPairRenewal = {
    binding: "a".repeat(64),
    revision: 3,
    activeLeafSHA256: "b".repeat(64),
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    enabled: false,
    phase: "paused",
    mappingEditable: true,
  };
  const calls: Record<string, unknown>[] = [];
  let queued: (() => void) | undefined;
  let hold = true;
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/compose-pair-mapping");
      calls.push(body);
      if (body.action === "preview") {
        return {
          renewal: pair,
          review: {
            token: String(calls.length).repeat(48),
            expires: new Date(Date.now() + 180000).toISOString(),
            directory: "/data/certificate-exports/consumer",
            remove: false,
            leafSHA256: pair.activeLeafSHA256,
          },
        };
      }
      assert.equal(body.action, "install");
      return {
        renewal: {
          ...pair,
          revision: 4,
          mappingDirectory: "/data/certificate-exports/consumer",
        },
      };
    },
    async (action, current) => {
      if (hold)
        await new Promise<void>((resolve) => {
          queued = resolve;
        });
      return current?.() === false ? undefined : action();
    },
  );
  let changes = 0;
  const view = h.mount("ComposePairMapping.vue", {
    pair,
    active: true,
    authority: "owner",
    blocked: false,
    locale: "en",
    onChanged: () => changes++,
  });
  t.after(() => view.app.unmount());
  const id = (value: string) => h.nodes().find((n) => n.props.id === value);
  const form = () => h.nodes().find((n) => n.type === "form");
  const submit = async () => {
    form()!.props.onSubmit({ preventDefault() {} });
    await flush();
  };

  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  assert.ok(queued, "preview should be queued at the authentication boundary");
  view.props.blocked = true;
  await flush();
  queued();
  await flush();
  assert.equal(calls.length, 0, "queued request dispatched after the hold");

  hold = false;
  view.props.blocked = false;
  await flush();
  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  assert.ok(id("compose-mapping-review"), "fresh review did not appear");
  hold = true;
  queued = undefined;
  const pendingInstall = click(id("compose-mapping-install")!);
  await flush();
  assert.ok(queued, "installation should be waiting at the same boundary");
  view.props.blocked = true;
  await flush();
  queued!();
  await pendingInstall;
  assert.equal(calls.length, 1, "queued install reached the network");
  hold = false;
  view.props.blocked = false;
  await flush();
  assert.equal(
    id("compose-mapping-install"),
    undefined,
    "old approval survived",
  );
  assert.equal(changes, 0);

  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  await click(id("compose-mapping-install")!);
  assert.equal(changes, 1);
  assert.deepEqual(
    calls.map(({ action, revision, binding, name, review, confirm }) => ({
      action,
      revision,
      binding,
      name,
      review,
      confirm,
    })),
    [
      {
        action: "preview",
        revision: 3,
        binding: pair.binding,
        name: "consumer",
        review: undefined,
        confirm: undefined,
      },
      {
        action: "preview",
        revision: 3,
        binding: pair.binding,
        name: "consumer",
        review: undefined,
        confirm: undefined,
      },
      {
        action: "install",
        revision: 3,
        binding: pair.binding,
        name: undefined,
        review: "2".repeat(48),
        confirm: true,
      },
    ],
  );
});

for (const example of [
  "show expiry",
  "expired in queue",
  "one ms before expiry",
  "already expired",
  "wrong binding",
  "wrong directory",
  "wrong leaf",
  "different owner",
  "already enabled",
  "remove",
  "wrong removal",
  "lost reply",
  "owner returned",
  "page returned",
  "binding returned",
] as const) {
  test("certificate output review: " + example, async (t) => {
    const remove = example === "remove" || example === "wrong removal";
    const directory = "/data/certificate-exports/consumer";
    const pair: FrontendPairRenewal = {
      binding: "a".repeat(64),
      revision: 2,
      activeLeafSHA256: "b".repeat(64),
      listen: "127.0.0.1:18443",
      hosts: ["owned.test", "edge.owned.test"],
      enabled: false,
      phase: "paused",
      mappingEditable: true,
      ...(remove ? { mappingDirectory: directory } : {}),
    };
    const start = Date.UTC(2026, 11, 12, 12);
    let now = start;
    const expires = new Date(
      start + (example === "already expired" ? 0 : 180000),
    ).toISOString();
    let tick: (() => void) | undefined;
    let release: (() => void) | undefined;
    let queue = false,
      changes = 0;
    let respond: (() => void) | undefined;
    const calls: string[] = [];
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/compose-pair-mapping");
        calls.push(body.action);
        if (body.action !== "install")
          return {
            renewal:
              example === "wrong binding"
                ? { ...pair, binding: "f".repeat(64) }
                : pair,
            review: {
              token: "d".repeat(48),
              expires,
              remove,
              directory:
                example === "wrong directory" || example === "wrong removal"
                  ? directory + "-other"
                  : directory,
              leafSHA256:
                example === "wrong leaf"
                  ? "c".repeat(64)
                  : pair.activeLeafSHA256,
            },
          };
        assert.equal(body.confirm, true);
        assert.equal(body.review, "d".repeat(48));
        if (example.endsWith(" returned"))
          await new Promise<void>((resolve) => {
            respond = resolve;
          });
        if (example === "lost reply") throw Error("connection_unknown");
        return {
          renewal: {
            ...pair,
            revision: 3,
            mappingDirectory: remove ? undefined : directory,
          },
        };
      },
      async (action, current) => {
        if (queue)
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        if (current?.() === false) throw Error("authentication_superseded");
        return action();
      },
      {
        globals: {
          Date: class extends Date {
            static now() {
              return now;
            }
          },
          setTimeout(callback: () => void, delay: number) {
            if (delay === 180000) tick = callback;
            return setTimeout(callback, delay);
          },
        },
      },
    );
    const view = h.mount("ComposePairMapping.vue", {
      pair,
      authority: "first",
      active: true,
      blocked: false,
      locale: "en",
      onChanged: () => changes++,
    });
    t.after(() => view.app.unmount());
    await flush();
    const install = () =>
      h.nodes().find((n) => n.props.id === "compose-mapping-install");
    if (remove) await click(h.id("compose-mapping-remove"));
    else {
      await set(h.id("compose-mapping-name"), "consumer");
      await h
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
    }
    const initial = remove ? "preview-remove" : "preview";
    assert.deepEqual(calls, [initial]);
    if (example.startsWith("wrong") || example === "already expired") {
      assert.ok(!install());
      assert.ok(h.nodes().some((n) => n.props.role === "alert"));
      return;
    }
    const control = install();
    assert.ok(control);
    if (example === "show expiry") {
      assert.ok(h.nodes().some((n) => n.props.datetime === expires));
      assert.ok(tick);
      now += 180000;
      tick();
      await flush();
      assert.ok(!install());
      assert.ok(h.nodes().some((n) => n.text?.includes("Preview expired")));
      await click(control);
      assert.deepEqual(calls, [initial]);
      return;
    }
    queue = true;
    const confirm = click(control);
    await flush();
    assert.ok(release);
    if (example === "expired in queue") now += 180000;
    if (example === "one ms before expiry") now += 179999;
    if (example === "different owner") view.props.authority = "second";
    if (example === "already enabled")
      view.props.pair = { ...pair, enabled: true };
    await flush();
    release();
    if (example.endsWith(" returned")) {
      await flush();
      assert.ok(respond);
      if (example === "owner returned") view.props.authority = "second";
      if (example === "page returned") view.props.active = false;
      if (example === "binding returned")
        view.props.pair = { ...pair, binding: "9".repeat(64) };
      await flush();
      Object.assign(view.props, { authority: "first", active: true, pair });
      await flush();
      respond();
      await confirm;
      assert.deepEqual(calls, [initial, "install"]);
      assert.equal(
        changes,
        0,
        "do not refresh another visit after an old install settles",
      );
      assert.equal(
        h.id("compose-mapping-preview").parent!.props.disabled,
        false,
      );
      return;
    }
    await confirm;
    const dispatched = [
      "one ms before expiry",
      "remove",
      "lost reply",
    ].includes(example);
    assert.deepEqual(calls, dispatched ? [initial, "install"] : [initial]);
    assert.equal(
      changes,
      dispatched ? 1 : 0,
      "only a dispatched change asks parent to read back",
    );
    assert.ok(!install());
  });
}

test("TLS page reads back the paused output after a lost response without publishing again", async (t) => {
  const directory = "/data/certificate-exports/consumer";
  const pair: FrontendPairRenewal = {
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    binding: "a".repeat(64),
    revision: 0,
    phase: "paused",
    enabled: false,
    mappingEditable: true,
    activeLeafSHA256: "b".repeat(64),
  };
  const calls: string[] = [];
  const h = harness(
    async (path, body) => {
      if (path === "http/tls") {
        assert.equal(body, undefined);
        calls.push("read");
        return {
          mode: "short-term-sealed-memory",
          version: 9,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [],
          pairRenewal:
            calls.length === 1
              ? pair
              : {
                  ...pair,
                  revision: 1,
                  mappingDirectory: directory,
                  mappingPhase: "paused",
                },
        };
      }
      assert.equal(path, "http/tls/compose-pair-mapping");
      calls.push(body.action);
      if (body.action === "preview")
        return {
          renewal: pair,
          review: {
            directory,
            remove: false,
            token: "e".repeat(48),
            leafSHA256: pair.activeLeafSHA256,
            expires: new Date(Date.now() + 180000).toISOString(),
          },
        };
      assert.equal(body.action, "install");
      throw Error("response lost");
    },
    undefined,
    { components: ["./ComposePairMapping.vue"] },
  );
  const view = h.mount("FrontendTLSView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    recovery: null,
    state: {
      version: 9,
      identityVersion: 2,
      sessionStamp: "owner-session",
      ownerStamp: "owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
  });
  t.after(() => view.app.unmount());
  await flush();
  await set(h.id("compose-mapping-name"), "consumer");
  await h
    .id("compose-mapping-preview")
    .parent!.parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  await click(h.id("compose-mapping-install"));
  await flush();
  assert.deepEqual(calls, ["read", "preview", "install", "read"]);
  assert.ok(
    h
      .id("frontend-pair-mapping-state")
      .children.some((n) => n.text === directory),
  );
  assert.ok(h.id("compose-mapping-remove"));
});

for (const remove of [false, true]) {
  test(
    "pending mapping " +
      (remove ? "removal" : "installation") +
      " stays held through opening and cancelling the separate renewal review",
    async (t) => {
      const directory = "/data/certificate-exports/consumer";
      const pair: FrontendPairRenewal = {
        listen: "127.0.0.1:18443",
        hosts: ["owned.test", "edge.owned.test"],
        binding: "a".repeat(64),
        revision: 0,
        phase: "paused",
        enabled: false,
        mappingEditable: true,
        activeLeafSHA256: "b".repeat(64),
        ...(remove
          ? { mappingDirectory: directory, mappingPhase: "paused" as const }
          : {}),
      };
      const calls: string[] = [];
      let finish!: () => void;
      const pending = new Promise<void>((resolve) => {
        finish = resolve;
      });
      let locks = 0,
        tail = Promise.resolve();
      const h = harness(
        async (path, body) => {
          if (path === "http/tls") {
            calls.push("read");
            return {
              mode: "short-term-sealed-memory",
              version: 9,
              canManage: true,
              privateKeyMaxBytes: 4096,
              items: [],
              pairRenewal:
                calls.length === 1
                  ? pair
                  : {
                      ...pair,
                      revision: 1,
                      mappingDirectory: remove ? undefined : directory,
                      mappingPhase: remove ? undefined : "paused",
                    },
            };
          }
          assert.equal(path, "http/tls/compose-pair-mapping");
          calls.push(body.action);
          if (body.action === (remove ? "preview-remove" : "preview"))
            return {
              renewal: pair,
              review: {
                directory,
                remove,
                token: "e".repeat(48),
                leafSHA256: pair.activeLeafSHA256,
                expires: new Date(Date.now() + 180000).toISOString(),
              },
            };
          assert.equal(body.action, "install");
          await pending;
          throw Error("missing response");
        },
        (action, current) =>
          authenticationRequest(
            {
              request(_name, run) {
                locks++;
                const started = tail.then(run);
                tail = started.then(
                  () => {},
                  () => {},
                );
                return started;
              },
            },
            action,
            current,
          ),
        { components: ["./ComposePairMapping.vue"] },
      );
      const view = h.mount("FrontendTLSView.vue", {
        active: true,
        blocked: false,
        locale: "en",
        recovery: null,
        state: {
          version: 9,
          identityVersion: 2,
          sessionStamp: "owner-session",
          ownerStamp: "owner",
          canManageAccounts: true,
          writeBlocked: false,
          jobs: [],
          services: [],
        },
      });
      t.after(() => view.app.unmount());
      const control = () =>
        remove
          ? h.id("compose-mapping-remove")
          : h.id("compose-mapping-preview").parent!;
      const preview = async () => {
        if (remove) {
          await click(control());
          return;
        }
        await set(h.id("compose-mapping-name"), "consumer");
        await control().parent!.props.onSubmit({ preventDefault() {} });
        await flush();
      };
      await flush();
      await preview();
      const install = click(h.id("compose-mapping-install"));
      await flush();
      assert.equal(control().props.disabled, true);
      await click(h.id("frontend-pair-renewal-action"));
      const cancel = h
        .id("frontend-pair-renewal-apply")
        .parent!.children.find((n) => n.type === "button" && !n.props.id)!;
      await click(cancel);
      const stillHeld = control().props.disabled;
      const before = locks;
      const second = !stillHeld ? preview() : undefined;
      await flush();
      const queued = locks - before;
      finish();
      await install;
      await second;
      await flush();
      assert.deepEqual(calls, [
        "read",
        remove ? "preview-remove" : "preview",
        "install",
        "read",
      ]);
      assert.ok(
        h.id(remove ? "compose-mapping-preview" : "compose-mapping-remove"),
      );
      assert.equal(
        queued,
        0,
        "no second preview queued and discarded while the opposite folder action settles",
      );
      assert.equal(stillHeld, true);
    },
  );
}
