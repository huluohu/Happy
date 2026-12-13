import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { receiverCopy } from "../src/managed-tls-receiver-copy.ts";

const imports = { "./managed-tls-receiver-copy": { receiverCopy } };
const active = {
  phase: "listening",
  expires: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
  revision: 1,
  service: "old-owned.test",
  endpoint: "https://127.0.0.1:18444",
};
const withdrawn = { phase: "revoked", revision: 2, service: "old-owned.test" };
const replacement = {
  phase: "listening",
  expires: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
  revision: 3,
  service: "new-owned.test",
  endpoint: "https://127.0.0.1:18445",
};

test("unpair with lost receipt requires reconciliation before explicit re-pair", async (t) => {
  let reads = 0;
  const writes: Record<string, unknown>[] = [];
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/managed-receiver");
      if (!body) return ++reads === 1 ? active : withdrawn;
      writes.push(JSON.parse(JSON.stringify(body)));
      if (body.action === "revoke") throw Error("synthetic lost response");
      if (body.action === "preview")
        return {
          status: { ...replacement, phase: "review", revision: 2 },
          review: "replacement-exact-review",
        };
      if (body.action === "enable") return { status: replacement };
      if (body.action === "export" && body.revision === replacement.revision)
        return { status: replacement, enrollment: "fresh-owned-invitation" };
      throw Error("ambiguous revoke must not leave another export action");
    },
    undefined,
    { imports },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    authority: "operator-a",
  });
  t.after(() => view.app.unmount());
  await flush();
  await click(h.id("tls-receiver-revoke"));
  await click(h.id("tls-receiver-revoke-approve"));
  assert.equal(reads, 1, "ambiguous recovery requires explicit check");
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  const staleExport = h
    .nodes()
    .find((n) => n.props.id === "tls-receiver-export");
  assert.ok(
    !staleExport || staleExport.props.disabled,
    "could export the potentially revoked grant",
  );
  if (staleExport) await click(staleExport);
  assert.deepEqual(writes, [{ action: "revoke", revision: 1, confirm: true }]);

  await click(h.id("tls-receiver-refresh"));
  assert.equal(reads, 2);
  await set(h.id("tls-receiver-endpoint"), replacement.endpoint);
  await set(h.id("tls-receiver-label"), "New receiver");
  await set(h.id("tls-receiver-sender-ca"), "owned public ca");
  await set(h.id("tls-receiver-sender-cert"), "owned public certificate");
  h.id("tls-receiver-preview").parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(writes.length, 2, "preview must not authorize the listener");
  assert.equal(writes[1]?.revision, 2);
  await click(h.id("tls-receiver-approve"));
  assert.deepEqual(writes[2], {
    action: "enable",
    revision: 2,
    confirm: true,
    review: "replacement-exact-review",
  });
  assert.equal(
    h.nodes().some((n) => n.props.id === "tls-receiver-invitation"),
    false,
    "enable must not expose the grant",
  );
  await click(h.id("tls-receiver-export"));
  assert.deepEqual(writes[3], { action: "export", revision: 3, confirm: true });
  assert.equal(
    h.id("tls-receiver-invitation").props.value,
    "fresh-owned-invitation",
  );
});

test("a late receiver invitation never becomes visible to a replacement operator", async (t) => {
  let reads = 0;
  let release: (() => void) | undefined;
  let writes = 0;
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/frontend-receiver");
      if (!body) return ++reads === 1 ? active : replacement;
      writes++;
      assert.equal(body.action, "export");
      if (writes === 1) {
        await new Promise<void>((done) => {
          release = done;
        });
        return { status: active, enrollment: "retired-owned-invitation" };
      }
      return { status: replacement, enrollment: "fresh-owned-invitation" };
    },
    undefined,
    { imports },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    frontend: true,
    authority: "operator-a",
  });
  t.after(() => view.app.unmount());
  await flush();
  const old = click(h.id("frontend-tls-receiver-export"));
  await flush();
  assert.ok(release);
  view.props.authority = "operator-b";
  await flush();
  release();
  await old;
  assert.equal(
    h.nodes().some((n) => n.props.id === "frontend-tls-receiver-invitation"),
    false,
  );
  assert.equal(reads, 2);
  await click(h.id("frontend-tls-receiver-export"));
  assert.equal(
    h.id("frontend-tls-receiver-invitation").props.value,
    "fresh-owned-invitation",
  );
});

test("operator can identify the exact active receiver enrollment before withdrawing it", async (t) => {
  const calls: string[] = [];
  const senderFingerprint = "c".repeat(64);
  const previousLeaf = "d".repeat(64);
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/frontend-receiver");
      calls.push(body?.action ?? "read");
      if (!body)
        return {
          ...active,
          senderFingerprint,
          previousLeaf,
          enrollment: "not a status field or visible invitation",
        };
      return { status: withdrawn };
    },
    undefined,
    { imports },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    frontend: true,
    authority: "owner",
  });
  t.after(() => view.app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  const text = (value: string) => h.nodes().some((n) => n.text === value);
  await flush();
  assert.ok(text(senderFingerprint), "owner needs the exact bound sender");
  assert.ok(text(previousLeaf), "owner needs the pairing-time anchor");
  assert.ok(text("Certificate fingerprint at pairing"));
  assert.equal(text("Current live certificate fingerprint"), false);
  assert.ok(exists("frontend-tls-receiver-listening-boundary"));
  assert.equal(exists("frontend-tls-receiver-invitation"), false);

  await click(h.id("frontend-tls-receiver-revoke"));
  assert.ok(
    text(senderFingerprint),
    "review must identify the sender being withdrawn",
  );
  assert.ok(text(previousLeaf));
  assert.deepEqual(calls, ["read"]);
  await click(h.id("frontend-tls-receiver-revoke-approve"));
  assert.equal(text(senderFingerprint), false);
  assert.equal(text(previousLeaf), false);
  assert.equal(exists("frontend-tls-receiver-listening-boundary"), false);
  assert.deepEqual(calls, ["read", "revoke"]);
});

test("receiver survives a failed first status read and never offers old controls after a failed refresh", async (t) => {
  let reads = 0;
  let writes = 0;
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/managed-receiver");
      if (body) {
        writes++;
        throw Error("no mutating request expected");
      }
      reads++;
      if (reads === 1 || reads === 3)
        throw Error("owned receiver status unavailable");
      return reads === 2 ? active : withdrawn;
    },
    undefined,
    { imports },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    authority: "owner-fixture",
  });
  t.after(() => view.app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  const errorShown = () => h.nodes().some((n) => n.props.role === "alert");
  const assertReadOnlyRecovery = () => {
    assert.ok(
      exists("tls-receiver-refresh"),
      "status outage left no recovery control",
    );
    assert.ok(errorShown(), "status outage was not shown");
    assert.equal(exists("tls-receiver-export"), false);
    assert.equal(exists("tls-receiver-revoke"), false);
    assert.equal(exists("tls-receiver-preview"), false);
  };

  await flush();
  assert.equal(reads, 1);
  assertReadOnlyRecovery();
  await click(h.id("tls-receiver-refresh"));
  assert.equal(reads, 2);
  assert.equal(errorShown(), false);
  assert.ok(exists("tls-receiver-export"));

  await click(h.id("tls-receiver-refresh"));
  assert.equal(reads, 3);
  assertReadOnlyRecovery();
  await click(h.id("tls-receiver-refresh"));
  assert.equal(reads, 4);
  assert.equal(errorShown(), false);
  assert.equal(exists("tls-receiver-export"), false);
  assert.ok(
    exists("tls-receiver-preview"),
    "fresh withdrawn state permits preview, not an automatic pairing",
  );
  assert.equal(writes, 0);
});

test("an open receiver withdraws its invitation at expiry and requires explicit new approval", async (t) => {
  let now = Date.parse("2026-12-10T02:00:00Z");
  const expires = new Date(now + 1000).toISOString();
  let timer: (() => void) | undefined;
  let reads = 0;
  const writes: Record<string, unknown>[] = [];
  const previous = { ...active, expires };
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/managed-receiver");
      if (!body)
        return ++reads === 1 ? previous : { ...previous, phase: "expired" };
      writes.push(JSON.parse(JSON.stringify(body)));
      if (body.action === "export")
        return { status: previous, enrollment: "owned-expiring-invitation" };
      if (body.action === "revoke") return { status: withdrawn };
      if (body.action === "preview")
        return {
          status: { ...replacement, phase: "review", revision: 2 },
          review: "new-reviewed-receiver",
        };
      if (body.action === "enable") return { status: replacement };
      throw Error("unexpected receiver operation");
    },
    undefined,
    {
      imports,
      globals: {
        Date: { now: () => now, parse: Date.parse },
        setTimeout: (fn: () => void) => {
          timer = fn;
          return 1;
        },
        clearTimeout: () => {
          timer = undefined;
        },
      },
    },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    authority: "owner",
  });
  t.after(() => view.app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  await flush();
  await click(h.id("tls-receiver-export"));
  assert.equal(
    h.id("tls-receiver-invitation").props.value,
    "owned-expiring-invitation",
  );
  now += 1000;
  timer?.();
  await flush();
  assert.equal(exists("tls-receiver-invitation"), false);
  assert.equal(exists("tls-receiver-export"), false);
  assert.ok(exists("tls-receiver-expired-boundary"));
  assert.equal(reads, 1);
  assert.deepEqual(writes, [{ action: "export", revision: 1, confirm: true }]);
  await click(h.id("tls-receiver-refresh"));
  assert.equal(reads, 2);
  await click(h.id("tls-receiver-revoke"));
  await click(h.id("tls-receiver-revoke-approve"));
  await set(h.id("tls-receiver-endpoint"), replacement.endpoint);
  await set(h.id("tls-receiver-label"), "New receiver");
  await set(h.id("tls-receiver-sender-ca"), "owned public ca");
  await set(h.id("tls-receiver-sender-cert"), "owned public certificate");
  h.id("tls-receiver-preview").parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(writes[2]?.action, "preview");
  assert.equal(writes[2]?.revision, 2);
  await click(h.id("tls-receiver-approve"));
  assert.deepEqual(writes[3], {
    action: "enable",
    revision: 2,
    confirm: true,
    review: "new-reviewed-receiver",
  });
  assert.equal(exists("tls-receiver-invitation"), false);
});

test("a delayed export response cannot resurrect an invitation after its reported deadline", async (t) => {
  let now = Date.parse("2026-12-10T02:00:00Z");
  const previous = { ...active, expires: new Date(now + 1000).toISOString() };
  let reply: (() => void) | undefined;
  const h = harness(
    async (_path, body) => {
      if (!body) return previous;
      assert.equal(body.action, "export");
      await new Promise<void>((resolve) => {
        reply = resolve;
      });
      return { status: previous, enrollment: "stale-receiver-invitation" };
    },
    undefined,
    { imports, globals: { Date: { parse: Date.parse, now: () => now } } },
  );
  const view = h.mount("ManagedTLSReceiver.vue", {
    active: true,
    blocked: false,
    locale: "en",
    authority: "owner",
  });
  t.after(() => view.app.unmount());
  await flush();
  const pending = click(h.id("tls-receiver-export"));
  await flush();
  assert.ok(reply);
  now += 1000;
  reply();
  await pending;
  assert.equal(
    h.nodes().some((n) => n.props.id === "tls-receiver-invitation"),
    false,
  );
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
});

for (const frontend of [false, true])
  test(`receiver approval matches the draft submitted to ${frontend ? "sites" : "management"}`, async (t) => {
    for (const change of [
      "endpoint",
      "label",
      "sender-ca",
      "sender-cert",
      "edit-back",
      "wrong-endpoint",
      "waiting-for-lock",
    ]) {
      await t.test(change, async (t) => {
        const writes: Record<string, unknown>[] = [];
        let release!: () => void;
        const wait = new Promise<void>((resolve) => {
          release = resolve;
        });
        let queued = false;
        const h = harness(
          async (path, body) => {
            assert.equal(
              path,
              frontend
                ? "http/tls/frontend-receiver"
                : "http/tls/managed-receiver",
            );
            if (!body) return withdrawn;
            writes.push(structuredClone(body));
            if (body.action === "enable") return { status: replacement };
            assert.equal(body.action, "preview");
            await wait;
            const first = change !== "waiting-for-lock" && writes.length === 1;
            return {
              status: {
                ...replacement,
                revision: 2,
                phase: "review",
                endpoint:
                  first && change === "wrong-endpoint"
                    ? active.endpoint
                    : body.endpoint,
              },
              review: first ? "old-review" : "fresh-review",
            };
          },
          async (action, current) => {
            if (queued) await wait;
            if (current && !current()) throw Error("authentication_superseded");
            return action();
          },
          { imports },
        );
        const view = h.mount("ManagedTLSReceiver.vue", {
          active: true,
          blocked: false,
          locale: "en",
          authority: "operator-a",
          frontend,
        });
        t.after(() => view.app.unmount());
        const id = (key: string) =>
          (frontend ? "frontend-" : "") + "tls-receiver-" + key;
        const submit = () =>
          h.id(id("preview")).parent!.props.onSubmit({ preventDefault() {} });
        await flush();
        const draft = {
          endpoint: replacement.endpoint,
          label: "New receiver",
          "sender-ca": "owned public ca",
          "sender-cert": "owned public certificate",
        };
        for (const [key, value] of Object.entries(draft))
          await set(h.id(id(key)), value);
        queued = change === "waiting-for-lock";
        submit();
        await flush();
        if (change !== "wrong-endpoint") {
          const key = ["waiting-for-lock", "edit-back"].includes(change)
            ? "label"
            : change;
          const value =
            key === "endpoint" ? active.endpoint : "revised public draft";
          await set(h.id(id(key)), value);
          if (change === "edit-back") await set(h.id(id(key)), draft.label);
          else Object.assign(draft, { [key]: value });
        }
        release();
        await flush();
        assert.ok(!h.nodes().some((node) => node.props.id === id("approve")));
        assert.deepEqual(
          writes.map((body) => body.action),
          queued ? [] : ["preview"],
        );
        assert.equal(h.id(id("preview")).props.disabled, false);
        submit();
        await flush();
        assert.deepEqual(writes.at(-1), {
          action: "preview",
          revision: 2,
          endpoint: draft.endpoint,
          label: draft.label,
          senderCA: draft["sender-ca"],
          senderCertificate: draft["sender-cert"],
        });
        await click(h.id(id("approve")));
        assert.deepEqual(writes.at(-1), {
          action: "enable",
          revision: 2,
          confirm: true,
          review: "fresh-review",
        });
        assert.equal(
          writes.filter((body) => body.action === "enable").length,
          1,
        );
      });
    }
  });
