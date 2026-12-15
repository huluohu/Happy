import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";

const slot = (host: string, automatic = true) => ({
  host,
  hosts: [host],
  fileSource: host.split(".")[0],
  automatic,
});
function item() {
  return {
    listen: "127.0.0.1:18443",
    certificate: "site",
    fingerprint: "1".repeat(64),
    revision: 4,
    hosts: ["one.test", "two.test"],
    enabled: true,
    status: "active",
    materialAvailable: true,
    fileSlots: [slot("one.test"), slot("two.test")],
  };
}
const props = { version: 9, active: true, blocked: false, locale: "en" };
const options = { globals: { isSecureContext: true } };
const review = {
  token: "d".repeat(48),
  listen: "127.0.0.1:18443",
  host: "two.test",
  hosts: ["two.test"],
  directory: "/owned/certificate-sources/two",
  previousLeaf: "a".repeat(64),
  nextLeaf: "b".repeat(64),
  trustAnchor: "c".repeat(64),
};
const submit = async (h: ReturnType<typeof harness>, id: string) => {
  await h.id(id).parent!.props.onSubmit({ preventDefault() {} });
  await flush();
};

for (const change of ["hold", "new policy", "SNI change", "inactive"]) {
  test("queued install loses the original approval on " + change, async (t) => {
    let queued = false,
      release: (() => void) | undefined,
      refreshes = 0;
    const calls: string[] = [];
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/file-source");
        calls.push(body.action);
        assert.equal(body.host, "two.test");
        return { review };
      },
      async (action, current) => {
        if (queued)
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        return current?.() === false ? undefined : action();
      },
      options,
    );
    const v = h.mount("FrontendFileSource.vue", {
      ...props,
      item: item(),
      onChanged: () => refreshes++,
    });
    t.after(() => v.app.unmount());
    await flush();
    await set(h.id("frontend-file-source-host"), "two.test");
    await submit(h, "frontend-file-source-preview");
    queued = true;
    const waiting = submit(h, "frontend-file-source-confirm");
    await flush();
    assert.ok(release);
    if (change === "new policy") v.props.version = 10;
    else if (change === "hold") v.props.blocked = true;
    else if (change === "inactive") v.props.active = false;
    else await set(h.id("frontend-file-source-host"), "one.test");
    await flush();
    v.props.blocked = false;
    v.props.active = true;
    await flush();
    release();
    await waiting;
    assert.deepEqual(calls, ["preview"]);
    assert.equal(refreshes, 0);
    assert.ok(h.id("frontend-file-source-preview"));
    assert.ok(
      !h.nodes().some((n) => n.props.id === "frontend-file-source-review"),
    );
  });
}

for (const action of ["disable-auto", "install"]) {
  test(
    "lost " +
      action +
      " requires fresh TLS inventory, never a repeated command",
    async (t) => {
      let reads = 0,
        refreshes = 0;
      const calls: string[] = [];
      const h = harness(
        async (path, body) => {
          if (!body) {
            assert.equal(path, "http/tls");
            if (++reads === 1) throw Error("offline");
            return {
              mode: "short-term-sealed-memory",
              version: 9,
              canManage: true,
              items: [item()],
            };
          }
          calls.push(body.action);
          assert.equal(path, "http/tls/file-source");
          assert.equal(body.host, "two.test");
          assert.equal(body.source, "two");
          if (body.action === "preview") return { review };
          assert.equal(body.action, action);
          assert.equal(body.confirm, true);
          if (action === "install") assert.equal(body.review, review.token);
          throw Error("lost reply");
        },
        undefined,
        options,
      );
      const v = h.mount("FrontendFileSource.vue", {
        ...props,
        item: item(),
        onChanged: () => refreshes++,
      });
      t.after(() => v.app.unmount());
      await flush();
      const has = (id: string) => h.nodes().some((n) => n.props.id === id);
      await set(h.id("frontend-file-source-host"), "two.test");
      if (action === "install") await submit(h, "frontend-file-source-preview");
      const old = h.id("frontend-file-source-disable-auto");
      if (action === "install") await submit(h, "frontend-file-source-confirm");
      else await click(old);
      assert.equal(refreshes, 1);
      assert.ok(!has("frontend-file-source-disable-auto"));
      assert.ok(!has("frontend-file-source-auto-state"));
      assert.ok(!has("frontend-file-source-review"));
      await click(old);
      await click(h.id("frontend-file-source-refresh"));
      assert.ok(!has("frontend-file-source-preview"));
      await click(h.id("frontend-file-source-refresh"));
      assert.ok(has("frontend-file-source-preview"));
      await click(old);
      assert.equal(reads, 2);
      assert.deepEqual(
        calls,
        action === "install" ? ["preview", "install"] : ["disable-auto"],
      );
    },
  );
}
test("real TLS page reads changed state and selected SNI after an uncertain write", async (t) => {
  const writes: string[] = [];
  let version = 9;
  const h = harness(
    async (path, body) => {
      if (path === "http/tls") {
        const row = item();
        row.fileSlots[1] = slot("two.test", version === 9);
        return {
          mode: "short-term-sealed-memory",
          version,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [row],
        };
      }
      assert.equal(path, "http/tls/file-source");
      writes.push(body.action);
      assert.equal(body.host, "two.test");
      version = 10;
      throw Error("offline");
    },
    undefined,
    { ...options, components: ["./FrontendFileSource.vue"] },
  );
  const v = h.mount("FrontendTLSView.vue", {
    state: {
      version,
      identityVersion: 4,
      sessionStamp: "session",
      ownerStamp: "owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    onRefresh: () => {
      v.props.state = { ...v.props.state, version };
    },
  });
  t.after(() => v.app.unmount());
  await flush();
  await set(h.id("frontend-file-source-host"), "two.test");
  await click(h.id("frontend-file-source-disable-auto"));
  await flush();
  assert.equal(v.props.state.version, 10);
  assert.ok(
    !h.nodes().some((n) => n.props.id === "frontend-file-source-disable-auto"),
  );
  assert.ok(h.id("frontend-file-source-preview"));
  await set(h.id("frontend-file-source-host"), "one.test");
  assert.ok(h.id("frontend-file-source-disable-auto"));
  assert.deepEqual(writes, ["disable-auto"]);
});

test("a held in-flight operation never exposes the cached grant after release or a conflicting GET", async (t) => {
  const original = item();
  let release: (() => void) | undefined,
    reads = 0,
    writes = 0;
  const h = harness(
    async (path, body) => {
      if (body) {
        assert.equal(path, "http/tls/file-source");
        writes++;
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        throw Error("offline");
      }
      assert.equal(path, "http/tls");
      const row = item();
      if (++reads === 1) row.fileSlots[0] = slot("one.test", false);
      return {
        mode: "short-term-sealed-memory",
        version: 9,
        canManage: true,
        items: [
          {
            fileSlots: row.fileSlots,
            ...Object.fromEntries(
              Object.entries(row).filter(([k]) => k !== "fileSlots"),
            ),
          },
        ],
      };
    },
    undefined,
    options,
  );
  const v = h.mount("FrontendFileSource.vue", { ...props, item: original });
  t.after(() => v.app.unmount());
  await flush();
  const pending = click(h.id("frontend-file-source-disable-auto"));
  await flush();
  assert.ok(release);
  v.props.blocked = true;
  await flush();
  release();
  await pending;
  v.props.blocked = false;
  await flush();
  const has = () =>
    h.nodes().some((n) => n.props.id === "frontend-file-source-disable-auto");
  assert.ok(!has());
  await click(h.id("frontend-file-source-refresh"));
  assert.ok(!has());
  await click(h.id("frontend-file-source-refresh"));
  assert.ok(has());
  assert.equal(writes, 1);
});

test("explicit rejection preserves an editable form, not an invented replacement", async (t) => {
  class APIError extends Error {
    code = "frontend_tls_material_invalid";
  }
  let writes = 0,
    refreshes = 0;
  const h = harness(
    async () => {
      throw Error("wrong route");
    },
    undefined,
    {
      ...options,
      imports: {
        "./api": {
          APIError,
          authenticationTransaction: (work: () => unknown) => work(),
          api: async (_path: string, body: { action: string }) => {
            if (body.action === "preview") return { review };
            writes++;
            throw new APIError();
          },
        },
      },
    },
  );
  const v = h.mount("FrontendFileSource.vue", {
    ...props,
    item: item(),
    onChanged: () => refreshes++,
  });
  t.after(() => v.app.unmount());
  await flush();
  await set(h.id("frontend-file-source-host"), "two.test");
  await submit(h, "frontend-file-source-preview");
  await submit(h, "frontend-file-source-confirm");
  assert.ok(h.id("frontend-file-source-preview"));
  assert.match(
    h.id("frontend-file-source-error").text ?? "",
    /did not pass validation/,
  );
  assert.equal(writes, 1);
  assert.equal(refreshes, 0);
});
test("switching listeners cannot clear an outstanding read or retarget a prior control", async (t) => {
  const source = {
    ...item(),
    fileSlots: undefined,
    manualEligible: true,
    fileSource: "main",
    fileAutomatic: true,
  };
  const other = { ...source, listen: "127.0.0.1:18444", fileSource: "other" };
  let finish: (() => void) | undefined;
  const writes: string[] = [];
  const h = harness(
    async (_path, body) => {
      writes.push(body.source);
      assert.equal(body.host, undefined);
      if (writes.length > 1) throw Error("old control reused");
      await new Promise<void>((resolve) => {
        finish = resolve;
      });
      throw Error("offline");
    },
    undefined,
    options,
  );
  const v = h.mount("FrontendFileSource.vue", { ...props, item: source });
  t.after(() => v.app.unmount());
  await flush();
  const old = h.id("frontend-file-source-disable-auto");
  const pending = click(old);
  await flush();
  assert.ok(finish);
  v.props.item = other;
  await flush();
  finish();
  await pending;
  assert.ok(h.id("frontend-file-source-disable-auto"));
  await click(old);
  v.props.item = source;
  await flush();
  assert.ok(h.id("frontend-file-source-refresh"));
  assert.deepEqual(writes, ["main"]);
});

for (const result of [
  "changed",
  "offline",
  "older",
  "denied",
  "other owner",
  "inactive",
  "bad version",
]) {
  test("explicit site TLS read after lost import: " + result, async (t) => {
    const writes: string[] = [];
    let reads = 0,
      refreshes = 0;
    const pending = Promise.withResolvers<void>();
    const h = harness(
      async (path, body) => {
        if (path === "http/tls") {
          const i = ++reads;
          if (i === 2) await pending.promise;
          if (i === 2 && result === "offline") throw Error("offline");

          let version = 9;
          if (i !== 1)
            version =
              result === "older" ? 8 : result === "bad version" ? 9.5 : 10;
          const fingerprint =
            i === 1
              ? review.previousLeaf
              : i === 2
                ? "f".repeat(64)
                : review.nextLeaf;
          return {
            version,
            mode: "short-term-sealed-memory",
            canManage: i === 1 || result !== "denied",
            privateKeyMaxBytes: 4096,
            items: [
              {
                ...item(),
                certificates: [
                  {
                    certificate: "first",
                    fingerprint: "1".repeat(64),
                    hosts: ["one.test"],
                  },
                  {
                    certificate: "second",
                    fingerprint,
                    hosts: ["two.test"],
                  },
                ],
              },
            ],
          };
        }
        assert.equal(path, "http/tls/file-source");
        assert.equal(body.host, "two.test");
        writes.push(body.action);
        if (body.action === "preview") return { review };
        assert.equal(body.action, "install");
        assert.equal(body.review, review.token);
        throw Error("lost reply");
      },
      undefined,
      { ...options, components: ["./FrontendFileSource.vue"] },
    );
    const v = h.mount("FrontendTLSView.vue", {
      state: {
        version: 9,
        identityVersion: 4,
        sessionStamp: "session",
        ownerStamp: "owner",
        canManageAccounts: true,
        writeBlocked: false,
        jobs: [],
        services: [],
      },
      locale: "en",
      active: true,
      blocked: false,
      recovery: null,
      onRefresh: () => {
        // First parent inventory was offline. Only the subsequent explicit
        // request may advance the parent; do not trust the child version.
        if (++refreshes === 2 && result === "changed")
          v.props.state = { ...v.props.state, version: 10 };
      },
    });
    t.after(() => v.app.unmount());
    await flush();
    await set(h.id("frontend-file-source-host"), "two.test");
    await submit(h, "frontend-file-source-preview");
    await submit(h, "frontend-file-source-confirm");
    assert.equal(refreshes, 1);
    const check = click(h.id("frontend-tls-refresh"));
    await flush();
    assert.equal(reads, 2);
    if (result === "other owner")
      v.props.state = { ...v.props.state, ownerStamp: "other" };
    if (result === "inactive") v.props.active = false;
    await flush();
    pending.resolve();
    await check;
    await flush();
    assert.deepEqual(writes, ["preview", "install"]);
    assert.ok(!h.nodes().some((n) => n.text?.includes("f".repeat(64))));
    assert.equal(refreshes, result === "changed" ? 2 : 1);
    if (result === "changed") {
      assert.equal(reads, 3);
      assert.ok(
        h
          .nodes()
          .some(
            (n) =>
              n.text?.includes(review.nextLeaf) &&
              n.parent?.children.some((c) => c.text?.includes("two.test")),
          ),
      );
      assert.ok(!h.nodes().some((n) => n.text?.includes(review.previousLeaf)));
    }
  });
}

for (const at of ["settled", "pending", "owner", "generation"]) {
  test(
    "a plain listener detour never restores a stale file grant: " + at,
    async (t) => {
      const source = item();
      const plain = "127.0.0.1:18444";
      let version = 9;
      const other = "127.0.0.1:18445";
      const calls: string[] = [];
      const pending = Promise.withResolvers<void>();
      const h = harness(
        async (path, body) => {
          if (path === "http/tls") {
            calls.push("read");
            return {
              mode: "short-term-sealed-memory",
              version,
              canManage: true,
              privateKeyMaxBytes: 4096,
              items: [item(), { ...item(), listen: other }],
            };
          }
          assert.equal(path, "http/tls/file-source");
          assert.equal(body.listen, source.listen);
          assert.equal(body.host, "one.test");
          calls.push(body.action);
          await pending.promise;
          throw Error("lost reply");
        },
        undefined,
        { ...options, components: ["./FrontendFileSource.vue"] },
      );
      const v = h.mount("FrontendTLSView.vue", {
        ...props,
        recovery: null,
        state: {
          version: 9,
          identityVersion: 4,
          sessionStamp: "session",
          ownerStamp: "owner",
          canManageAccounts: true,
          writeBlocked: false,
          jobs: [],
          services: [
            {
              name: "site-1",
              kind: "http",
              listen: source.listen,
              httpHost: "one.test",
            },
            {
              name: "plain",
              kind: "http",
              listen: plain,
              httpHost: "plain.test",
            },
          ],
        },
        onRefresh: () => {
          /* parent refresh unavailable */
        },
      });
      t.after(() => v.app.unmount());
      await flush();
      const has = (id: string) => h.nodes().some((n) => n.props.id === id);
      const pendingWrite = click(h.id("frontend-file-source-disable-auto"));
      await flush();
      if (at === "settled") {
        pending.resolve();
        await pendingWrite;
        assert.ok(has("frontend-file-source-refresh"));
      }
      await set(h.id("frontend-tls-listen"), plain);
      assert.ok(!has("frontend-file-source"));
      await set(h.id("frontend-tls-listen"), other);
      assert.ok(
        has("frontend-file-source-disable-auto"),
        "independent listener",
      );
      if (at === "owner" || at === "generation") {
        if (at === "owner") v.props.state.ownerStamp = "another";
        else v.props.state.version = ++version;
        await flush();
        await set(h.id("frontend-tls-listen"), source.listen);
        pending.resolve();
        await pendingWrite;
        await flush();
        assert.ok(has("frontend-file-source-disable-auto"));
        assert.deepEqual(calls, ["read", "disable-auto", "read"]);
        return;
      }
      await set(h.id("frontend-tls-listen"), source.listen);
      if (at === "pending") {
        assert.ok(!has("frontend-file-source-disable-auto"), "in flight");
        assert.equal(h.id("frontend-file-source-refresh").props.disabled, true);
        pending.resolve();
        await pendingWrite;
        await flush();
      }
      assert.deepEqual(calls, ["read", "disable-auto"]);
      assert.ok(
        !has("frontend-file-source-disable-auto"),
        "old auto grant must not be reused without a read",
      );
      assert.ok(has("frontend-file-source-refresh"));
      await click(h.id("frontend-file-source-refresh"));
      assert.ok(has("frontend-file-source-disable-auto"));
      assert.deepEqual(calls, ["read", "disable-auto", "read"]);
    },
  );
}
