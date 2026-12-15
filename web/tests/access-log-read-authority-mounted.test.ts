import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import type {
  AccessPage,
  AccessQuery,
  AccessStatus,
} from "../src/access-log-model.ts";

const policy = (hours: number): AccessStatus => ({
  version: 4,
  status: "ready",
  policy: { enabled: true, retentionHours: hours, maxEntries: 1024 },
  retained: hours,
  dropped: 0,
});
const query = { cursor: "", snapshotAt: "2026-12-09T08:00:00Z", entries: [] };
function setup(
  request: () => Promise<AccessStatus>,
  transaction?: Parameters<typeof harness>[1],
  readQuery: (body: AccessQuery) => AccessPage = () => query,
) {
  let policyCalls = 0;
  const host = harness(async (path, body) => {
    if (path === "access-log/policy") {
      ++policyCalls;
      return request();
    }
    assert.equal(path, "access-log/query");
    return readQuery(body);
  }, transaction);
  const view = host.mount("AccessLogView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageAccessLog: true,
      writeBlocked: false,
    },
  });
  return {
    host,
    view,
    refresh: () =>
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.refresh)!
        .props.onClick(),
    locked: () => host.id("access-preview").parent?.props.disabled,
    hours: () => host.id("access-hours").value,
    text: () =>
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" "),
    policyCalls: () => policyCalls,
  };
}

test("a failed retention refresh does not reopen editing against old policy", async (t) => {
  let reads = 0;
  const x = setup(async () => {
    if (++reads === 2) throw new Error("connection_unknown");
    return policy(reads === 1 ? 24 : 48);
  });
  t.after(() => x.view.app.unmount());
  await flush();
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 24);
  await x.refresh();
  await flush();
  assert.equal(x.locked(), true);
  assert.doesNotMatch(x.text(), /Version 4/);
  await x.refresh();
  await flush();
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 48);
});

test("owner replacement requests new retention status and retires stale queued policy reads", async (t) => {
  let hold = false;
  const queue: (() => Promise<void>)[] = [];
  let reads = 0;
  const x = setup(
    async () => policy(++reads === 1 ? 24 : 48),
    (action, current) => {
      if (!hold) return action();
      return new Promise((resolve, reject) => {
        queue.push(async () => {
          if (current && !current()) resolve(undefined);
          else {
            try {
              resolve(await action());
            } catch (e) {
              reject(e);
            }
          }
        });
      });
    },
  );
  t.after(() => x.view.app.unmount());
  await flush();
  assert.equal(Number(x.hours()), 24);
  hold = true;
  const old = x.refresh();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "c".repeat(64) };
  await flush();
  assert.equal(x.locked(), true);
  assert.doesNotMatch(x.text(), /Version 4/);
  assert.equal(queue.length, 3);
  await queue.shift()!();
  await old;
  assert.equal(x.policyCalls(), 1);
  for (const next of queue) await next();
  await flush();
  assert.equal(x.policyCalls(), 2);
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 48);
});

test("a queued page cursor and filters from the previous owner do not cross the authentication lock", async (t) => {
  let hold = false;
  let release!: () => void;
  const requests: AccessQuery[] = [];
  const x = setup(
    async () => policy(24),
    (action, current) => {
      const run = () =>
        current && !current()
          ? Promise.reject(new Error("authentication_superseded"))
          : action();
      if (!hold) return run();
      hold = false;
      return new Promise((resolve, reject) => {
        release = () => void run().then(resolve, reject);
      });
    },
    (body) => {
      requests.push(structuredClone(body));
      const row = (name: string) => ({
        id: name,
        at: query.snapshotAt,
        service: name,
        method: "GET",
        status: 200,
        durationMs: 2,
      });
      return body.service === "owned-filter"
        ? {
            ...query,
            ...(body.cursor
              ? { cursor: body.cursor, entries: [row("older-row")] }
              : {
                  nextCursor: "original-cursor",
                  entries: [row("first-filtered-row")],
                }),
          }
        : { ...query, entries: [row("fresh-unfiltered-row")] };
    },
  );
  t.after(() => x.view.app.unmount());
  const search = () =>
    x.host.id("access-service").parent?.parent?.parent?.props.onSubmit({
      preventDefault() {},
    });
  const next = () =>
    x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.auditNext)!
      .props.onClick();
  await flush();
  await set(x.host.id("access-service"), "owned-filter");
  await search();
  await flush();
  assert.match(x.text(), /first-filtered-row/);
  // Ordinary pagination really opens the next page with the original filter.
  await next();
  await flush();
  assert.match(x.text(), /older-row/);
  assert.deepEqual(requests.at(-1), {
    limit: 25,
    service: "owned-filter",
    cursor: "original-cursor",
  });
  await search();
  await flush();
  hold = true;
  const abandoned = next();
  await flush();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "e".repeat(64) };
  await flush();
  release();
  await abandoned;
  await flush();
  assert.equal(
    requests.filter((q) => q.cursor === "original-cursor").length,
    1,
  );
  assert.deepEqual(requests.at(-1), { limit: 25 });
  assert.equal(x.host.id("access-service").value, "");
  assert.match(x.text(), /fresh-unfiltered-row/);
  assert.doesNotMatch(x.text(), /first-filtered-row|older-row/);
});

function reviewedPolicy(read: () => Promise<AccessStatus>) {
  const actions: string[] = [];
  let initial = true;
  const host = harness(async (path, body) => {
    actions.push(path);
    if (path === "access-log/query") return query;
    if (path === "access-log/policy") {
      if (!initial) return read();
      initial = false;
      return policy(24);
    }
    if (path === "access-log/preview")
      return {
        id: "review",
        version: 4,
        configVersion: 2,
        before: policy(24).policy,
        after: body.policy,
        expires: "2099-01-01T00:00:00Z",
      };
    if (path === "access-log/execute") throw Error("connection_unknown");
    throw Error("unexpected action");
  });
  const view = host.mount("AccessLogView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageAccessLog: true,
      writeBlocked: false,
    },
  });
  const button = (text: string) =>
    host.nodes().find((n) => n.type === "button" && n.text === text)!;
  const preview = async () => {
    await flush();
    await set(host.id("access-hours"), 12);
    await host
      .id("access-preview")
      .parent!.parent!.props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(host.id("access-review"));
    return button(messages.en.execute);
  };
  const refresh = () => button(messages.en.refresh).props.onClick();
  const reviewing = () =>
    host.nodes().some((n) => n.props.id === "access-review");
  return { host, view, preview, refresh, reviewing, actions };
}

for (const change of [
  "version",
  "policy",
  "blocked",
  "failure",
  "expired",
  "counters",
]) {
  test(
    "retention policy reload with a pending review: " + change,
    async (t) => {
      const x = reviewedPolicy(async () => {
        if (change === "failure") throw Error("connection_unknown");
        const next = policy(change === "policy" ? 48 : 24);
        if (change === "version") next.version++;
        if (change === "blocked") next.status = "blocked";
        next.retained++;
        return next;
      });
      t.after(() => x.view.app.unmount());
      const old = await x.preview();
      if (change === "expired")
        t.mock.method(Date, "now", () => Date.parse("2099-01-01T00:00:00Z"));
      await x.refresh();
      await flush();
      if (change === "counters") {
        assert.equal(x.reviewing(), true);
        assert.equal(old.props.disabled, false);
        assert.equal(Number(x.host.id("access-hours").value), 12);
      } else {
        assert.equal(x.reviewing(), false);
        await old.props.onClick();
        await flush();
        assert.equal(
          x.host.id("access-preview").parent!.props.disabled,
          change === "blocked" || change === "failure",
        );
      }
      assert.equal(
        x.actions.filter((p) => p === "access-log/preview").length,
        1,
      );
      assert.equal(x.actions.includes("access-log/execute"), false);
      assert.equal(x.actions.includes("access-log/cancel"), false);
    },
  );
}

test("a changed retention read cannot erase a dispatched operation awaiting its receipt", async (t) => {
  const x = reviewedPolicy(async () => ({ ...policy(48), version: 5 }));
  t.after(() => x.view.app.unmount());
  const execute = await x.preview();
  await execute.props.onClick();
  await flush();
  assert.ok(x.host.id("access-receipt"));
  await x.refresh();
  await flush();
  assert.ok(x.host.id("access-receipt"));
  assert.equal(x.reviewing(), true);
  assert.equal(x.actions.filter((p) => p === "access-log/execute").length, 1);
  assert.equal(x.actions.includes("access-log/receipt"), false);
});

test("a late retention refresh cannot retire a new owner's review", async (t) => {
  let release!: (value: AccessStatus) => void;
  const pending = new Promise<AccessStatus>((resolve) => {
    release = resolve;
  });
  let first = true;
  const x = reviewedPolicy(async () => {
    if (!first) return policy(24);
    first = false;
    return pending;
  });
  t.after(() => x.view.app.unmount());
  await x.preview();
  const old = x.refresh();
  await flush();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "c".repeat(64) };
  await x.preview();
  release({ ...policy(48), version: 5 });
  await old;
  await flush();
  assert.equal(x.reviewing(), true);
  assert.equal(Number(x.host.id("access-hours").value), 12);
  assert.equal(x.actions.includes("access-log/execute"), false);
});
