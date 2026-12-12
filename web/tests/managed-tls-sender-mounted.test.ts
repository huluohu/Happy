import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { receiverCopy } from "../src/managed-tls-receiver-copy.ts";

for (const change of ["hold", "renewal revision"] as const) {
  test(`certificate sender replaces only the freshly reviewed receiver after ${change}`, async (t) => {
    const writes: Record<string, unknown>[] = [];
    let reads = 0;
    let pauseNext = false;
    let release: (() => void) | undefined;
    let paired = 0;
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/managed-sender");
        if (!body) return { phase: "replace", revision: ++reads };
        writes.push(body);
        if (body.action === "preview") {
          return {
            status: {
              phase: "review",
              revision: reads,
              endpoint: `https://receiver-${reads}.test:18443`,
            },
            review: `receiver-review-${reads}`,
          };
        }
        assert.equal(body.action, "pair");
        return { status: { phase: "paired", revision: reads + 1 } };
      },
      async (action, current) => {
        if (pauseNext) {
          pauseNext = false;
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        }
        return current?.() === false ? undefined : action();
      },
      { imports: { "./managed-tls-receiver-copy": { receiverCopy } } },
    );
    const view = h.mount("ManagedTLSSender.vue", {
      locale: "en",
      active: true,
      blocked: false,
      decisionRevision: 8,
      onPaired: () => paired++,
    });
    t.after(() => view.app.unmount());
    const id = (value: string) => h.nodes().find((n) => n.props.id === value);
    const review = async (invitation: string) => {
      await set(id("tls-sender-invitation")!, invitation);
      h.nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      assert.ok(id("tls-sender-review"));
    };
    await flush();
    await review("first-owned-receiver-invitation");
    pauseNext = true;
    const waiting = click(id("tls-sender-pair")!);
    await flush();
    assert.ok(release, "confirmation is queued");
    if (change === "hold") view.props.blocked = true;
    else view.props.decisionRevision = 9;
    await flush();
    release();
    await waiting;
    assert.deepEqual(
      writes.map((body) => body.action),
      ["preview"],
      "original receiver pairing crossed the authority boundary",
    );
    assert.equal(paired, 0);

    if (change === "hold") view.props.blocked = false;
    await flush();
    assert.equal(id("tls-sender-review"), undefined);
    assert.equal(reads, 2, "new decision did not refresh sender status");
    await review("replacement-owned-receiver-invitation");
    await click(id("tls-sender-pair")!);
    assert.deepEqual(
      writes.map(({ action, revision, invitation, review, confirm }) => [
        action,
        revision,
        invitation,
        review,
        confirm,
      ]),
      [
        ["preview", 1, "first-owned-receiver-invitation", undefined, undefined],
        [
          "preview",
          2,
          "replacement-owned-receiver-invitation",
          undefined,
          undefined,
        ],
        ["pair", 2, undefined, "receiver-review-2", true],
      ],
    );
    assert.equal(paired, 1);
  });
}

test("first sender read failure stays reachable and retries GET only", async (t) => {
  const calls: unknown[] = [];
  const h = harness(async (path, body) => {
    assert.equal(path, "http/tls/managed-sender");
    calls.push(body);
    if (calls.length < 3) throw Error("offline");
    return { phase: "idle", revision: 0 };
  });
  const view = h.mount("ManagedTLSSender.vue", {
    active: true,
    blocked: false,
    locale: "en",
  });
  t.after(() => view.app.unmount());
  await flush();
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  await click(h.id("tls-sender-refresh"));
  assert.ok(!h.nodes().some((n) => n.props.id === "tls-sender-generate"));
  await click(h.id("tls-sender-refresh"));
  assert.ok(h.id("tls-sender-generate"));
  assert.deepEqual(calls, [undefined, undefined, undefined]);
});

for (const action of ["generate", "rotate", "pair"] as const) {
  test(
    "lost sender " +
      action +
      " cannot replay the original action or retain a review",
    async (t) => {
      const calls: string[] = [];
      let reads = 0,
        paired = 0;
      const h = harness(async (path, body) => {
        assert.equal(path, "http/tls/managed-sender");
        calls.push(body?.action ?? "read");
        if (!body) {
          if (++reads === 2) throw Error("still offline");
          // A real status read may show the old decision again. It does not
          // revive a detached control or attest to an individual POST.
          return {
            phase: action === "generate" ? "idle" : "replace",
            revision: 7,
          };
        }
        if (body.action === "preview")
          return {
            status: {
              phase: "review",
              revision: 7,
              endpoint: "https://owned.test:18000",
            },
            review: "only-this-review",
          };
        assert.equal(body.action, action);
        throw Error("response lost");
      });
      const view = h.mount("ManagedTLSSender.vue", {
        active: true,
        blocked: false,
        decisionRevision: 4,
        locale: "en",
        onPaired: () => paired++,
      });
      t.after(() => view.app.unmount());
      const has = (id: string) => h.nodes().some((n) => n.props.id === id);
      await flush();
      const preview = async () => {
        await set(h.id("tls-sender-invitation"), "owned receiver");
        await h
          .nodes()
          .find((n) => n.type === "form")!
          .props.onSubmit({ preventDefault() {} });
        await flush();
      };
      if (action === "pair") await preview();
      const old = h.id("tls-sender-" + action);
      await click(old);
      for (const suffix of [
        "review",
        "invitation",
        "export",
        "generate",
        "rotate",
        "pair",
      ])
        assert.ok(!has("tls-sender-" + suffix), suffix);
      await click(old);
      await click(h.id("tls-sender-refresh"));
      assert.ok(!has("tls-sender-" + action));
      await click(h.id("tls-sender-refresh"));
      if (action === "pair") await preview();
      assert.ok(has("tls-sender-" + action));
      await click(old);
      assert.equal(paired, 0);
      assert.deepEqual(
        calls,
        action === "pair"
          ? ["read", "preview", "pair", "read", "read", "preview"]
          : ["read", action, "read", "read"],
      );
    },
  );
}

for (const code of ["forbidden", "unauthorized"] as const) {
  test(
    "sender " +
      code +
      " discards old material without offering offline recovery",
    async (t) => {
      let unauthorized = 0;
      const calls: string[] = [];
      class APIError extends Error {
        code: string;
        constructor() {
          super(code);
          this.code = code;
        }
      }
      const h = harness(
        async () => {
          throw Error("unexpected route");
        },
        undefined,
        {
          imports: {
            "./api": {
              APIError,
              authenticationTransaction: (work: () => unknown) => work(),
              api: async (_path: string, body?: { action: string }) => {
                calls.push(body?.action ?? "read");
                const status = { phase: "ready", revision: 2 };
                if (calls.length === 1) return status;
                if (calls.length === 2)
                  return {
                    status,
                    publicCA: "old ca",
                    publicCertificate: "old public certificate",
                  };
                throw new APIError();
              },
            },
          },
        },
      );
      const view = h.mount("ManagedTLSSender.vue", {
        active: true,
        blocked: false,
        locale: "en",
        onUnauthorized: () => unauthorized++,
      });
      t.after(() => view.app.unmount());
      await flush();
      const old = h.id("tls-sender-export");
      await click(old);
      assert.ok(h.id("tls-sender-cert"));
      const refresh = h
        .nodes()
        .find(
          (n) =>
            n.props.id === "tls-sender-refresh" ||
            n.text === receiverCopy.en.refresh,
        )!;
      await click(refresh);
      assert.ok(
        !h.nodes().some((n) => n.type === "textarea" || n.type === "button"),
      );
      await click(old);
      await click(refresh);
      assert.equal(unauthorized, code === "unauthorized" ? 1 : 0);
      assert.deepEqual(calls, ["read", "export", "read"]);
    },
  );
}

test("TLS owner replacement drops the sender identity and ignores a late read for the previous owner", async (t) => {
  let reads = 0,
    finish: (() => void) | undefined;
  const writes: string[] = [];
  const h = harness(
    async (path, body) => {
      if (path === "http/tls")
        return {
          mode: "short-term-sealed-memory",
          version: 9,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [],
        };
      assert.equal(path, "http/tls/managed-sender");
      if (body) {
        writes.push(body.action);
        return {
          status: { phase: "ready", revision: 2 },
          publicCA: "old ca",
          publicCertificate: "old public certificate",
        };
      }
      const observed = ++reads;
      if (observed === 2)
        await new Promise<void>((resolve) => {
          finish = resolve;
        });
      return { phase: observed <= 2 ? "ready" : "idle", revision: 2 };
    },
    undefined,
    { components: ["./ManagedTLSSender.vue"] },
  );
  const view = h.mount("FrontendTLSView.vue", {
    state: {
      version: 9,
      identityVersion: 4,
      sessionStamp: "session",
      ownerStamp: "owner-a",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
  });
  t.after(() => view.app.unmount());
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  await flush();
  await click(h.id("tls-sender-export"));
  assert.ok(has("tls-sender-cert"));
  const old = h.id("tls-sender-export");
  const waiting = click(
    h
      .nodes()
      .find(
        (n) =>
          n.props.id === "tls-sender-refresh" ||
          n.text === receiverCopy.en.refresh,
      )!,
  );
  await flush();
  assert.ok(finish);
  view.props.state = { ...view.props.state, ownerStamp: "owner-b" };
  await flush();
  assert.ok(!has("tls-sender-cert") && !has("tls-sender-export"));
  assert.ok(has("tls-sender-generate"));
  finish();
  await waiting;
  await click(old);
  assert.ok(!has("tls-sender-cert") && !has("tls-sender-export"));
  assert.ok(has("tls-sender-generate"));
  assert.deepEqual(writes, ["export"]);
});

test("readback can show an existing pair but never claims the lost POST was acknowledged", async (t) => {
  let reads = 0,
    receipts = 0;
  const writes: string[] = [];
  const h = harness(async (_path, body) => {
    if (!body)
      return { phase: ++reads === 1 ? "ready" : "paired", revision: reads };
    writes.push(body.action);
    if (body.action === "preview")
      return {
        status: { phase: "review", revision: 1 },
        review: "owned-review",
      };
    throw Error("offline");
  });
  const view = h.mount("ManagedTLSSender.vue", {
    active: true,
    blocked: false,
    locale: "en",
    onPaired: () => receipts++,
  });
  t.after(() => view.app.unmount());
  await flush();
  await set(h.id("tls-sender-invitation"), "owned invitation");
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  await click(h.id("tls-sender-pair"));
  await click(h.id("tls-sender-refresh"));
  assert.ok(h.id("tls-sender-paired"));
  assert.equal(receipts, 0);
  assert.deepEqual(writes, ["preview", "pair"]);
});
