import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { receiverCopy } from "../src/managed-tls-receiver-copy.ts";

const imports = { "./managed-tls-receiver-copy": { receiverCopy } };
const active = {
  phase: "listening",
  revision: 1,
  service: "old-owned.test",
  endpoint: "https://127.0.0.1:18444",
};
const withdrawn = { phase: "revoked", revision: 2, service: "old-owned.test" };
const replacement = {
  phase: "listening",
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
