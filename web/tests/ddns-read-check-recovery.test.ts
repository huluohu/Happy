import test from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";

const review = {
  id: "a".repeat(48),
  service: "cf-a",
  recordName: "home.example.com",
  recordType: "A",
  dueUTC: "2026-12-11T05:10:00.000000000Z",
};
const scheduled = {
  service: review.service,
  state: "scheduled_read_only",
  dueUTC: review.dueUTC,
  scheduleId: review.id,
  completedUTC: "",
  address: "",
  recordContent: "",
};
const history = {
  ...scheduled,
  state: "matches",
  dueUTC: "2026-12-11T05:00:00.000000000Z",
  completedUTC: "2026-12-11T05:00:01.000000000Z",
  scheduleId: "",
  address: "192.0.2.10",
  recordContent: "192.0.2.10",
};
const prepare = "Schedule one read-only check";
const confirm = "Confirm read-only check";
const status = "Check status";

test("historical or unrelated status cannot resolve a lost exact DDNS enable acknowledgement", async (t) => {
  const calls: string[] = [];
  const results = [
    history,
    { ...scheduled, scheduleId: "b".repeat(48) },
    scheduled,
  ];
  const h = harness(async (path) => {
    calls.push(path);
    if (path.endsWith("/prepare")) return review;
    if (path.endsWith("/enable"))
      throw Error("owned lost acknowledgement fixture");
    if (path.endsWith("/status")) return results.shift();
    assert.fail("unexpected request: " + path);
  });
  const m = h.mount("DDNSReadCheck.vue", {
    ...review,
    name: review.service,
    enabled: true,
    blocked: false,
    locale: "en",
    state: { version: 1, identityVersion: 1, canManageAccounts: true },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = (label: string) => {
    const n = h.nodes().find((x) => x.type === "button" && x.text === label);
    assert.ok(n, label);
    return n;
  };
  const has = (value: string) => h.nodes().some((x) => x.text?.includes(value));
  await click(button(prepare));
  await click(button(confirm));
  assert.equal(button(prepare).props.disabled, true);
  await click(button(status));
  assert.ok(has("Address and record matched at the check"));
  assert.equal(
    button(prepare).props.disabled,
    true,
    "old status is not the original acknowledgement",
  );
  await click(button(status));
  assert.equal(
    button(prepare).props.disabled,
    true,
    "same due is not the original reviewed ID",
  );
  assert.equal(button("Cancel scheduled check").props.disabled, true);
  await click(button(status));
  assert.equal(button(prepare).props.disabled, true, "an exact queued check cannot be prepared again");
  assert.equal(button("Cancel scheduled check").props.disabled, false, "exact status resolves the enable uncertainty");
  assert.deepEqual(
    calls.map((p) => p.split("/").at(-1)),
    ["prepare", "enable", "status", "status", "status"],
  );
});

test("status acknowledgement dismisses uncertainty without implying an exact run or replaying enable", async (t) => {
  const calls: string[] = [];
  const h = harness(async (path) => {
    calls.push(path);
    if (path.endsWith("/prepare")) return review;
    if (path.endsWith("/enable"))
      throw Error("owned lost acknowledgement fixture");
    if (path.endsWith("/status"))
      return { ...history, dueUTC: review.dueUTC, completedUTC: review.dueUTC };
    assert.fail("unexpected request: " + path);
  });
  const m = h.mount("DDNSReadCheck.vue", {
    ...review,
    name: review.service,
    enabled: true,
    blocked: false,
    locale: "en",
    state: { version: 1, identityVersion: 1, canManageAccounts: true },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = (label: string) =>
    h.nodes().find((x) => x.type === "button" && x.text === label);
  const clickNamed = async (label: string) => {
    const n = button(label);
    assert.ok(n, label);
    await click(n);
  };
  const ack = "Acknowledge status without resending";
  await clickNamed(prepare);
  await clickNamed(confirm);
  assert.equal(button(ack), undefined);
  await clickNamed(status);
  assert.equal(
    button(prepare)?.props.disabled,
    true,
    "same due without an ID is not exact evidence",
  );
  await clickNamed(ack);
  assert.equal(button(prepare)?.props.disabled, false);
  assert.deepEqual(
    calls.map((p) => p.split("/").at(-1)),
    ["prepare", "enable", "status"],
  );
});

test("switching session or disabling the service retires a late exact acknowledgement without replay", async (t) => {
  for (const gate of ["session", "disabled"] as const) {
    await t.test(gate, async (t) => {
      const calls: string[] = [];
      let arrived!: () => void;
      let finish!: () => void;
      const pending = new Promise<void>((r) => {
        arrived = r;
      });
      const response = new Promise<void>((r) => {
        finish = r;
      });
      const h = harness(async (path) => {
        calls.push(path.split("/").at(-1)!);
        if (path.endsWith("/prepare")) return review;
        if (path.endsWith("/enable"))
          throw Error("owned lost acknowledgement fixture");
        if (path.endsWith("/status")) {
          if (calls.length === 1) return history;
          arrived();
          await response;
          return scheduled;
        }
        assert.fail("unexpected request: " + path);
      });
      const m = h.mount("DDNSReadCheck.vue", {
        ...review,
        name: review.service,
        enabled: true,
        blocked: false,
        locale: "en",
        state: {
          version: 1,
          identityVersion: 1,
          canManageAccounts: true,
          sessionStamp: "a",
          ownerStamp: "owner",
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      const button = (label: string) =>
        h.nodes().find((x) => x.type === "button" && x.text === label);
      const clickNamed = async (label: string) => {
        const n = button(label);
        assert.ok(n, label);
        await click(n);
      };
      await clickNamed(status);
      await clickNamed(prepare);
      await clickNamed(confirm);
      assert.equal(button(prepare)?.props.disabled, true);
      const inFlight = clickNamed(status);
      await pending;
      if (gate === "session")
        m.props.state = { ...m.props.state, sessionStamp: "b" };
      else m.props.enabled = false;
      await flush();
      finish();
      await inFlight;
      if (gate === "disabled") m.props.enabled = true;
      await flush();
      assert.ok(button(prepare));
      assert.equal(button("Cancel scheduled check"), undefined);
      assert.equal(button("Acknowledge status without resending"), undefined);
      assert.deepEqual(calls, ["status", "prepare", "enable", "status"]);
    });
  }
});

test("acknowledging an unrelated queued check does not authorize its cancellation", async (t) => {
  const calls: string[] = [];
  const unrelated = { ...scheduled, scheduleId: "b".repeat(48) };
  const h = harness(async (path) => {
    calls.push(path.split("/").at(-1)!);
    if (path.endsWith("/prepare")) return review;
    if (path.endsWith("/enable"))
      throw Error("owned lost acknowledgement fixture");
    if (path.endsWith("/status")) return unrelated;
    assert.fail("unexpected request: " + path);
  });
  const m = h.mount("DDNSReadCheck.vue", {
    ...review,
    name: review.service,
    enabled: true,
    blocked: false,
    locale: "en",
    state: { version: 1, identityVersion: 1, canManageAccounts: true },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = (label: string) =>
    h.nodes().find((x) => x.type === "button" && x.text === label);
  const clickNamed = async (label: string) => {
    const n = button(label);
    assert.ok(n, label);
    await click(n);
  };
  const cancel = "Cancel scheduled check";
  await clickNamed(prepare);
  await clickNamed(confirm);
  await clickNamed(status);
  assert.equal(button(cancel)?.props.disabled, true);
  await clickNamed("Acknowledge status without resending");
  assert.equal(
    Boolean(button(cancel)),
    false,
    "acknowledging the lost attempt does not authorize cancellation of another check",
  );
  assert.equal(button(prepare)?.props.disabled, true, "the observed check is still active");
  await button(prepare)?.props.onClick();
  await flush();
  assert.deepEqual(calls, ["prepare", "enable", "status"]);
  await clickNamed(status);
  assert.equal(
    button(cancel)?.props.disabled,
    false,
    "fresh intentional read can expose the actual queued check",
  );
  assert.deepEqual(calls, ["prepare", "enable", "status", "status"]);
});

test("a known queued DDNS check keeps only status or cancellation available until it expires", async (t) => {
  const calls: [string, unknown][] = [];
  let read = scheduled;
  const h = harness(async (path, body) => {
    const action = path.split("/").at(-1)!;
    calls.push([action, JSON.parse(JSON.stringify(body))]);
    if (action === "status") return read;
    if (action === "prepare") return review;
    assert.fail("unexpected request: " + path);
  });
  const view = h.mount("DDNSReadCheck.vue", {
    ...review, name: review.service, enabled: true, blocked: false, locale: "en",
    state: { version: 1, identityVersion: 1, canManageAccounts: true },
  });
  t.after(() => view.app.unmount());
  const button = (label: string) => {
    const n = h.nodes().find((x) => x.type === "button" && x.text === label);
    assert.ok(n, label);
    return n;
  };
  await flush();
  await click(button(status));
  assert.equal(button(prepare).props.disabled, true, "the exact queued check cannot be scheduled again");
  assert.equal(button("Cancel scheduled check").props.disabled, false);
  await button(prepare).props.onClick();
  await flush();
  assert.deepEqual(calls, [["status", { name: review.service }]]);
  read = { ...scheduled, state: "expired_before_read", scheduleId: "" };
  await click(button(status));
  assert.ok(h.nodes().some((x) => x.text?.includes("The check expired before it started")));
  assert.equal(button(prepare).props.disabled, false);
  await click(button(prepare));
  assert.deepEqual(calls.map(([action]) => action), ["status", "status", "prepare"]);
});

test("DDNS permission changes retire reviews without replaying a dispatched enable", async (t) => {
  for (const gate of ["blocked", "writeBlocked", "canManageAccounts"] as const) {
    for (const phase of ["review", "submitted"] as const) {
      await t.test(gate + ":" + phase, async (t) => {
        const calls: string[] = [];
        let finish: (() => void) | undefined;
        let signal: AbortSignal | undefined;
        const h = harness(async (path, _body, requestSignal) => {
          calls.push(path);
          if (path.endsWith("/prepare")) return review;
          if (path.endsWith("/enable")) {
            signal = requestSignal as AbortSignal | undefined;
            await new Promise<void>((resolve) => { finish = resolve; });
            return scheduled;
          }
          if (path.endsWith("/status")) return scheduled;
          assert.fail("unexpected operation " + path);
        });
        const m = h.mount("DDNSReadCheck.vue", {
          ...review,
          name: review.service,
          enabled: true,
          blocked: false,
          locale: "en",
          state: {
            version: 1, identityVersion: 1, canManageAccounts: true, writeBlocked: false,
          },
        });
        t.after(() => m.app.unmount());
        const button = (label: string) =>
          h.nodes().find((x) => x.type === "button" && x.text === label);
        await flush();
        await click(button(prepare)!);
        assert.ok(button(confirm));
        if (phase === "submitted") {
          // Do not wait for the owned response yet.
          button(confirm)!.props.onClick();
          await flush();
          assert.ok(finish, "exact enable was dispatched once");
        }
        const restrict = (value: boolean) => {
          if (gate === "blocked") m.props.blocked = value;
          else m.props.state = { ...m.props.state, [gate]: gate === "canManageAccounts" ? !value : value };
        };
        restrict(true);
        await flush();
        restrict(false);
        await flush();
        assert.equal(Boolean(button(confirm)), false, "old confirmation survived authority hold");
        if (phase === "review") {
          assert.deepEqual(calls, ["ddns/read-check/prepare"]);
          assert.notEqual(button(prepare)?.props.disabled, true);
          return;
        }
        assert.equal(signal?.aborted, true);
        finish!();
        await flush();
        assert.equal(button(prepare)?.props.disabled, true, "unresolved exact enable must stay fenced");
        assert.equal(Boolean(button("Cancel scheduled check")), false, "late enable receipt was rendered");
        await click(button(status)!);
        assert.equal(button("Cancel scheduled check")?.props.disabled, false);
        assert.deepEqual(calls, ["ddns/read-check/prepare", "ddns/read-check/enable", "ddns/read-check/status"]);
      });
    }
  }
});

test("active DDNS status retires an obsolete review without granting cancellation", async (t) => {
  for (const state of ["scheduled_read_only", "reading_read_only"] as const) {
    await t.test(state, async (t) => {
      const calls: string[] = [];
      let response = { ...scheduled, state, scheduleId: "" };
      const h = harness(async (path) => {
        const action = path.split("/").at(-1)!;
        calls.push(action);
        if (action === "prepare") return review;
        if (action === "status") return response;
        assert.fail("unexpected operation: " + action);
      });
      const m = h.mount("DDNSReadCheck.vue", {
        ...review, name: review.service, enabled: true, blocked: false, locale: "en",
        state: { version: 1, identityVersion: 1, canManageAccounts: true },
      });
      t.after(() => m.app.unmount());
      const button = (label: string) =>
        h.nodes().find((x) => x.type === "button" && x.text === label);
      await flush();
      await click(button(prepare)!);
      const obsolete = button(confirm);
      assert.ok(obsolete);
      await click(button(status)!);
      assert.equal(button(prepare)?.props.disabled, true, "active work need not carry a cancel ID");
      assert.equal(Boolean(button(confirm)), false, "active work from another tab superseded the local review");
      assert.equal(button("Cancel scheduled check"), undefined);
      await obsolete.props.onClick();
      await button(prepare)!.props.onClick();
      await flush();
      assert.deepEqual(calls, ["prepare", "status"]);
      response = { ...scheduled, state: "idle", scheduleId: "", dueUTC: "" };
      await click(button(status)!);
      assert.equal(button(prepare)?.props.disabled, false);
      assert.equal(Boolean(button(confirm)), false, "the obsolete review cannot reappear after completion");
      await click(button(prepare)!);
      assert.deepEqual(calls, ["prepare", "status", "status", "prepare"]);
    });
  }
});
