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
  assert.equal(
    button(prepare).props.disabled,
    true,
    "an exact queued check cannot be prepared again",
  );
  assert.equal(
    button("Cancel scheduled check").props.disabled,
    false,
    "exact status resolves the enable uncertainty",
  );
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
  assert.equal(
    button(prepare)?.props.disabled,
    true,
    "the observed check is still active",
  );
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
    ...review,
    name: review.service,
    enabled: true,
    blocked: false,
    locale: "en",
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
  assert.equal(
    button(prepare).props.disabled,
    true,
    "the exact queued check cannot be scheduled again",
  );
  assert.equal(button("Cancel scheduled check").props.disabled, false);
  await button(prepare).props.onClick();
  await flush();
  assert.deepEqual(calls, [["status", { name: review.service }]]);
  read = { ...scheduled, state: "expired_before_read", scheduleId: "" };
  await click(button(status));
  assert.ok(
    h
      .nodes()
      .some((x) => x.text?.includes("The check expired before it started")),
  );
  assert.equal(button(prepare).props.disabled, false);
  await click(button(prepare));
  assert.deepEqual(
    calls.map(([action]) => action),
    ["status", "status", "prepare"],
  );
});

test("DDNS permission changes retire reviews without replaying a dispatched enable", async (t) => {
  for (const gate of [
    "blocked",
    "writeBlocked",
    "canManageAccounts",
  ] as const) {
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
            await new Promise<void>((resolve) => {
              finish = resolve;
            });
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
            version: 1,
            identityVersion: 1,
            canManageAccounts: true,
            writeBlocked: false,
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
          else
            m.props.state = {
              ...m.props.state,
              [gate]: gate === "canManageAccounts" ? !value : value,
            };
        };
        restrict(true);
        await flush();
        restrict(false);
        await flush();
        assert.equal(
          Boolean(button(confirm)),
          false,
          "old confirmation survived authority hold",
        );
        if (phase === "review") {
          assert.deepEqual(calls, ["ddns/read-check/prepare"]);
          assert.notEqual(button(prepare)?.props.disabled, true);
          return;
        }
        assert.equal(signal?.aborted, true);
        finish!();
        await flush();
        assert.equal(
          button(prepare)?.props.disabled,
          true,
          "unresolved exact enable must stay fenced",
        );
        assert.equal(
          Boolean(button("Cancel scheduled check")),
          false,
          "late enable receipt was rendered",
        );
        await click(button(status)!);
        assert.equal(button("Cancel scheduled check")?.props.disabled, false);
        assert.deepEqual(calls, [
          "ddns/read-check/prepare",
          "ddns/read-check/enable",
          "ddns/read-check/status",
        ]);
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
        ...review,
        name: review.service,
        enabled: true,
        blocked: false,
        locale: "en",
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
      assert.equal(
        button(prepare)?.props.disabled,
        true,
        "active work need not carry a cancel ID",
      );
      assert.equal(
        Boolean(button(confirm)),
        false,
        "active work from another tab superseded the local review",
      );
      assert.equal(button("Cancel scheduled check"), undefined);
      await obsolete.props.onClick();
      await button(prepare)!.props.onClick();
      await flush();
      assert.deepEqual(calls, ["prepare", "status"]);
      response = { ...scheduled, state: "idle", scheduleId: "", dueUTC: "" };
      await click(button(status)!);
      assert.equal(button(prepare)?.props.disabled, false);
      assert.equal(
        Boolean(button(confirm)),
        false,
        "the obsolete review cannot reappear after completion",
      );
      await click(button(prepare)!);
      assert.deepEqual(calls, ["prepare", "status", "status", "prepare"]);
    });
  }
});

test("DDNS withdraws prior addresses while refreshing and after failed status reads", async (t) => {
  let reject: ((reason: Error) => void) | undefined;
  let reads = 0;
  const h = harness(async (path) => {
    assert.equal(path, "ddns/read-check/status");
    if (++reads === 1) return history;
    return new Promise((_, fail) => {
      reject = fail;
    });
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
  const button = () =>
    h.nodes().find((n) => n.type === "button" && n.text === status)!;
  const visible = () =>
    h.nodes().some((n) => n.text?.includes(history.address));
  await flush();
  await click(button());
  assert.ok(visible());
  void button().props.onClick();
  await flush();
  const during = visible();
  reject!(new Error("status unavailable"));
  await flush();
  assert.deepEqual([during, visible()], [false, false]);
  assert.equal(
    h.nodes().some((n) => n.text?.includes("Address and record matched")),
    false,
  );
  assert.equal(reads, 2);
});

test("DDNS reports only canonical A or AAAA comparisons consistent with the outcome", async (t) => {
  for (const [type, value, other, wrong] of [
    ["A", "192.0.2.10", "192.0.2.11", "2001:db8::1"],
    ["AAAA", "2001:db8::1", "2001:db8::2", "192.0.2.10"],
  ] as const) {
    await t.test(type, async (t) => {
      const current = { ...history, address: value, recordContent: value };
      const changed = {
        ...current,
        state: "manual_review_required",
        recordContent: other,
      };
      let next = current;
      const h = harness(async (path) => {
        assert.equal(path, "ddns/read-check/status");
        return next;
      });
      const m = h.mount("DDNSReadCheck.vue", {
        ...review,
        name: review.service,
        recordType: type,
        enabled: true,
        blocked: false,
        locale: "en",
        state: { version: 1, identityVersion: 1, canManageAccounts: true },
      });
      t.after(() => m.app.unmount());
      await flush();
      const read = async (v: typeof current) => {
        next = v;
        await click(
          h.nodes().find((n) => n.type === "button" && n.text === status)!,
        );
        return h
          .nodes()
          .filter((n) => n.type === "code")
          .map((n) => n.text);
      };
      assert.deepEqual(await read(current), [value, value]);
      assert.deepEqual(await read(changed), [value, other]);
      for (const invalid of [
        { ...current, address: wrong, recordContent: wrong },
        { ...changed, recordContent: wrong },
        { ...current, recordContent: other },
        { ...changed, recordContent: value },
        { ...current, address: "dead", recordContent: "dead" },
        {
          ...current,
          address: "::ffff:c000:201",
          recordContent: "::ffff:c000:201",
        },
      ])
        assert.deepEqual(await read(invalid), []);
      assert.deepEqual(await read(current), [value, value]);
    });
  }
});

test("a DDNS review cannot outlive its one-minute confirmation window or applied configuration", async (t) => {
  for (const fault of [
    "expiry",
    "throttled",
    "suspended",
    "late prepare",
    "applied",
    "in flight",
  ]) {
    await t.test(fault, async (t) => {
      const calls: string[] = [];
      const slots: boolean[] = [];
      let mono = 0,
        wall = 0,
        delay = 0;
      let expire: (() => void) | undefined;
      let finish: (() => void) | undefined;
      const h = harness(
        async (path) => {
          calls.push(path);
          if (path.endsWith("/prepare")) {
            mono = wall = fault === "late prepare" ? 60000 : 700;
            return review;
          }
          if (path.endsWith("/enable")) {
            if (fault === "in flight")
              await new Promise<void>((done) => {
                finish = done;
              });
            return scheduled;
          }
          assert.fail("unexpected request: " + path);
        },
        undefined,
        {
          globals: {
            performance: { now: () => mono },
            Date: { now: () => wall },
            setTimeout: (fn: () => void, ms: number) => {
              expire = fn;
              delay = ms;
              return 1;
            },
            clearTimeout: () => {
              expire = undefined;
            },
          },
        },
      );
      const m = h.mount("DDNSReadCheck.vue", {
        ...review,
        name: review.service,
        enabled: true,
        blocked: false,
        locale: "en",
        state: {
          version: 2,
          appliedVersion: 1,
          identityVersion: 1,
          canManageAccounts: true,
        },
        onCheckState: (name: string, occupied: boolean) => {
          assert.equal(name, review.service);
          slots.push(occupied);
        },
      });
      t.after(() => m.app.unmount());
      const button = (label: string) =>
        h.nodes().find((x) => x.type === "button" && x.text === label);
      await flush();
      await click(button(prepare)!);
      if (fault === "expiry") {
        assert.equal(delay, 59300);
        mono = wall = 60000;
        expire!();
      } else if (fault === "applied") {
        m.props.state = { ...m.props.state, appliedVersion: 2 };
      } else if (fault === "in flight") {
        const oldTimer = expire;
        mono = wall = 59999;
        button(confirm)!.props.onClick();
        await flush();
        assert.ok(finish);
        assert.equal(expire, undefined);
        mono = wall = 60000;
        oldTimer?.();
        finish();
        await flush();
        assert.ok(button("Cancel scheduled check"));
        assert.equal(slots.at(-1), true);
        assert.deepEqual(calls, [
          "ddns/read-check/prepare",
          "ddns/read-check/enable",
        ]);
        return;
      } else if (fault !== "late prepare") {
        if (fault === "throttled") mono = 60000;
        else wall = 60000;
        await click(button(confirm)!);
      }
      await flush();
      assert.deepEqual(calls, ["ddns/read-check/prepare"]);
      assert.equal(Boolean(button(confirm)), false);
      assert.equal(button(prepare)?.props.disabled, false);
      assert.equal(slots.at(-1), false);
      assert.equal(expire, undefined);
      if (fault !== "applied")
        assert.ok(h.nodes().some((x) => x.text?.includes("Review expired")));
    });
  }
});

test("a stale DDNS action cannot confirm, discard or cancel the next check with the same due time", async (t) => {
  for (const [action, label] of [
    ["enable", confirm],
    ["discard-review", "Cancel"],
    ["cancel", "Cancel scheduled check"],
  ] as const) {
    await t.test(action, async (t) => {
      let id = review.id;
      let expire: (() => void) | undefined;
      const calls: string[] = [];
      const sent: unknown[] = [];
      const h = harness(
        async (path, body) => {
          calls.push(path);
          if (path.endsWith("/prepare")) return { ...review, id };
          if (path.endsWith("/status")) return { ...scheduled, scheduleId: id };
          sent.push({ ...body });
          if (action === "enable") return { ...scheduled, scheduleId: id };
          if (action === "cancel")
            return {
              ...scheduled,
              state: "cancelled_before_read",
              scheduleId: "",
            };
          return {
            service: review.service,
            dueUTC: review.dueUTC,
            id,
            discarded: true,
          };
        },
        undefined,
        {
          globals: {
            setTimeout: (fn: () => void) => {
              expire = fn;
              return 1;
            },
            clearTimeout: () => {
              expire = undefined;
            },
          },
        },
      );
      const m = h.mount("DDNSReadCheck.vue", {
        ...review,
        name: review.service,
        enabled: true,
        blocked: false,
        locale: "en",
        state: {
          version: 2,
          appliedVersion: 2,
          identityVersion: 1,
          canManageAccounts: true,
        },
      });
      t.after(() => m.app.unmount());
      const button = (text: string) =>
        h.nodes().find((n) => n.type === "button" && n.text === text)!;
      await flush();
      const load = action === "cancel" ? status : prepare;
      await click(button(load));
      const old = button(label);
      assert.ok(old);
      if (action !== "cancel") {
        expire!();
        await flush();
      }
      id = "b".repeat(48);
      await click(button(load));
      const current = button(label);
      assert.ok(current);
      await click(old);
      assert.deepEqual(
        sent,
        [],
        "the old click must not target the replacement",
      );
      assert.equal(calls.length, 2);
      assert.equal(current.props.disabled, false);
      await click(current);
      assert.equal(calls.at(-1), "ddns/read-check/" + action);
      const expected =
        action === "enable"
          ? { id, confirm: id }
          : {
              name: review.service,
              dueUTC: review.dueUTC,
              [action === "cancel" ? "scheduleId" : "id"]: id,
            };
      assert.deepEqual(sent, [expected]);
    });
  }
});

test("a new DDNS enable retires an earlier idle or matched status even if its reply is lost", async (t) => {
  for (const previous of [
    { ...scheduled, state: "idle", scheduleId: "", dueUTC: "" },
    history,
  ]) {
    await t.test(previous.state, async (t) => {
      const calls: string[] = [];
      let reject!: (error: Error) => void;
      const h = harness(async (path) => {
        calls.push(path.split("/").at(-1)!);
        if (path.endsWith("/status"))
          return calls.length === 1 ? previous : scheduled;
        if (path.endsWith("/prepare")) return review;
        if (path.endsWith("/enable"))
          return new Promise((_, fail) => {
            reject = fail;
          });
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
      const button = (label: string) =>
        h.nodes().find((n) => n.type === "button" && n.text === label)!;
      const has = (text: string) =>
        h.nodes().some((n) => n.text?.includes(text));
      const stale = () =>
        has("No check scheduled") ||
        has("Address and record matched") ||
        has(history.address);
      await flush();
      await click(button(status));
      assert.equal(stale(), true);
      await click(button(prepare));
      assert.equal(stale(), true, "preparing alone does not schedule a check");
      void button(confirm).props.onClick();
      await flush();
      const during = stale();
      reject(new Error("lost enable response"));
      await flush();
      assert.deepEqual([during, stale()], [false, false]);
      assert.equal(has("No result received"), true);
      assert.equal(button(prepare).props.disabled, true);
      await click(button(status));
      assert.equal(has("No result received"), false);
      assert.equal(has("Read-only check scheduled"), true);
      assert.equal(button("Cancel scheduled check").props.disabled, false);
      assert.deepEqual(calls, ["status", "prepare", "enable", "status"]);
    });
  }
});

test("DDNS keeps the shared slot while a known check awaits status, without retaining cancel rights", async (t) => {
  class Fault extends Error {
    code: string;
    constructor(code: string) {
      super(code);
      this.code = code;
    }
  }
  for (const mode of [
    "late",
    "enabled",
    "refresh",
    "lost cancel",
    "expired",
    "cancelled",
    "session",
    "owner",
    "hold",
  ]) {
    await t.test(mode, async (t) => {
      const calls: string[] = [];
      let read: unknown = scheduled,
        unavailable = false;
      const h = harness(
        async (path, body) => {
          const action = path.split("/").at(-1)!;
          calls.push(action);
          assert.equal(body.name, review.service);
          if (action === "prepare") return review;
          if (action === "discard-review")
            throw new Fault("auto_check_review_already_enabled");
          if (action === "cancel") {
            if (mode === "cancelled")
              return {
                ...scheduled,
                state: "cancelled_before_read",
                scheduleId: "",
              };
            if (mode === "lost cancel") throw Error("lost");
            throw new Fault(
              mode === "expired" ? "auto_check_expired" : "auto_check_too_late",
            );
          }
          assert.equal(action, "status");
          if (unavailable) throw Error("lost");
          return read;
        },
        undefined,
        { components: ["./DDNSReadCheck.vue"], api: { APIError: Fault } },
      );
      const view = h.mount("DDNSView.vue", {
        locale: "en",
        blocked: false,
        state: {
          version: 1,
          identityVersion: 1,
          canManageAccounts: true,
          jobs: [],
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [review.service, "cf-b"].map((name) => ({
            name,
            enabled: true,
            kind: "ddns",
            cloudflareDNS: {
              recordName: review.recordName,
              recordType: "A",
              content: history.address,
            },
          })),
        },
      });
      t.after(() => view.app.unmount());
      const buttons = (name: string) =>
        h.nodes().filter((x) => x.type === "button" && x.text === name);
      const blocked = (value: boolean) =>
        assert.deepEqual(
          buttons(prepare).map((n) => n.props.disabled),
          [value, value],
        );
      await flush();
      blocked(false);
      await click(buttons(mode === "enabled" ? prepare : status)[0]);
      blocked(true);
      const stale = buttons(
        mode === "enabled" ? "Cancel" : "Cancel scheduled check",
      )[0];
      if (mode === "refresh") {
        unavailable = true;
        await click(buttons(status)[0]);
      } else {
        await click(stale);
      }
      if (mode === "expired" || mode === "cancelled") {
        blocked(false);
        return;
      }
      const before = [...calls];
      blocked(true);
      assert.equal(buttons("Cancel scheduled check").length, 0);
      assert.equal(buttons(confirm).length, 0);
      await stale.props.onClick();
      for (const n of buttons(prepare)) await n.props.onClick();
      await flush();
      assert.deepEqual(calls, before);
      if (mode === "session" || mode === "owner") {
        view.props.state = {
          ...view.props.state,
          [mode + "Stamp"]: "c".repeat(64),
        };
        await flush();
        blocked(false);
        return;
      }
      if (mode === "hold") {
        view.props.blocked = true;
        await flush();
        view.props.blocked = false;
        await flush();
        blocked(true);
      }
      unavailable = true;
      await click(buttons(status)[0]);
      blocked(true);
      unavailable = false;
      read = {
        ...scheduled,
        state: "idle",
        dueUTC: "",
        scheduleId: "",
        completedUTC: null,
      };
      await click(buttons(status)[0]);
      blocked(true);
      read = { ...scheduled, state: "reading_read_only", scheduleId: "" };
      await click(buttons(status)[0]);
      blocked(true);
      read = { ...scheduled, state: "idle", dueUTC: "", scheduleId: "" };
      await click(buttons(status)[0]);
      blocked(false);
      assert.deepEqual(calls, [
        ...before,
        "status",
        "status",
        "status",
        "status",
      ]);
    });
  }
});

test("DDNS explicit status displays only complete read-only evidence", async (t) => {
  const calls: string[] = [];
  const { completedUTC: omitted, ...missing } = scheduled;
  assert.equal(omitted, "");
  const replies = [
    { ...history, unexpected: "not part of the status DTO" },
    missing,
    { ...scheduled, state: "read_failed", scheduleId: "" },
    history,
  ];
  const h = harness(async (path) => {
    calls.push(path);
    assert.equal(path, "ddns/read-check/status");
    return replies.shift();
  });
  const m = h.mount("DDNSReadCheck.vue", {
    name: review.service,
    recordName: review.recordName,
    recordType: review.recordType,
    enabled: true,
    blocked: false,
    locale: "en",
    state: { version: 1, identityVersion: 1, canManageAccounts: true },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = (label: string) =>
    h.nodes().find((x) => x.type === "button" && x.text === label);
  const has = (value: string) => h.nodes().some((x) => x.text?.includes(value));
  await click(button(status)!);
  assert.equal(has(history.address), false);
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  await click(button(status)!);
  assert.equal(button("Cancel scheduled check"), undefined);
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  await click(button(status)!);
  assert.equal(has(history.address), false);
  assert.equal(
    h.nodes().some((n) => n.props.role === "alert"),
    false,
  );
  await click(button(status)!);
  assert.ok(has(history.address));
  assert.ok(has(history.completedUTC));
  assert.deepEqual(calls, Array(4).fill("ddns/read-check/status"));
});
