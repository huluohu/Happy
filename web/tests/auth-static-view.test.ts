/* eslint-disable @typescript-eslint/no-explicit-any -- The Vue compiler VM and host-renderer event boundary are intentionally untyped test adapters. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, click } from "./auth-static-harness.ts";
import { locales, themes } from "../src/preferences.ts";
import { messages } from "../src/locales.ts";
const policy = () => ({
  version: "rebuild-v1",
  mode: "session",
  excludedPaths: [],
});
const spec = () => ({
  name: "docs",
  kind: "static",
  listen: "127.0.0.1:8443",
  target: "",
  enabled: true,
  site: "docs",
  httpAuth: policy(),
});
const plan = () => ({
  id: "approval",
  actor: "owner",
  businessAuthUserCount: 1,
  version: 3,
  digest: "a".repeat(64),
  before: null,
  after: spec(),
  cancelled: false,
  expires: "2099-01-01T00:00:00Z",
});
function props() {
  return {
    modelValue: policy(),
    kind: "static",
    action: "proxy",
    locale: "en",
    active: true,
    blocked: false,
    canManage: true,
    service: "docs",
    context: "owner:session:3:1:0",
    enabled: true,
  };
}
test("auth editor really masks, validates first field, stages once and clears secrets", async () => {
  const calls: { path: string; body: any }[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body: structuredClone(body) });
    return path.endsWith("stage")
      ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
      : plan();
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  assert.equal(h.id("business-auth-password").props.type, "password");
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.equal(h.focused, "business-auth-username");
  assert.equal(h.id("business-auth-username").props["aria-invalid"], true);
  await set(h.id("business-auth-username"), "visitor");
  await set(h.id("business-auth-password"), "Long unique password 19281");
  await click(h.id("business-auth-show"));
  assert.equal(h.id("business-auth-password").props.type, "text");
  const result = await v.exposed.value.preview(spec());
  await flush();
  assert.equal(result.id, "approval");
  assert.equal(h.id("business-auth-password").value, "");
  assert.equal(h.id("business-auth-username").value, "");
  assert.equal(h.id("business-auth-password").props.type, "password");
  assert.deepEqual(
    calls.map((c) => c.path),
    ["http/auth/stage", "http/auth/preview"],
  );
  assert.equal(JSON.stringify(calls[1].body).includes("Long unique"), false);
  assert.equal(JSON.stringify(h.storage).includes("Long unique"), false);
  v.app.unmount();
});
test("all lifecycle transitions reject late stage and never republish or restage secrets", async () => {
  for (const change of [
    "new",
    "load",
    "copy",
    "kind",
    "route",
    "owner",
    "version",
    "blocked",
    "cancel",
    "unmount",
  ]) {
    let resolve!: (v: any) => void;
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      if (path.endsWith("stage"))
        return new Promise((r) => {
          resolve = r;
        });
      return {};
    });
    const v = h.mount("BusinessAuthEditor.vue", props());
    await flush();
    await set(h.id("business-auth-username"), "visitor");
    await set(h.id("business-auth-password"), "Long unique password 19281");
    const pending = v.exposed.value.preview(spec());
    await flush();
    assert.equal(await v.exposed.value.preview(spec()), null);
    if (change === "unmount") v.app.unmount();
    else if (change === "cancel") v.exposed.value.reset();
    else if (change === "route") v.props.active = false;
    else if (change === "blocked") v.props.blocked = true;
    else if (change === "kind") v.props.kind = "http";
    else v.props.context += ":" + change;
    await flush();
    resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
    assert.equal(await pending, null);
    await flush();
    assert.equal(calls.filter((p) => p.endsWith("stage")).length, 1, change);
    assert.ok(!calls.includes("http/auth/preview"), change);
    if (change !== "unmount") {
      assert.equal(h.id("business-auth-password").value, "", change);
      v.app.unmount();
    }
  }
});
test("static editor renders six localized native controls across unchanged theme preferences", async () => {
  for (const locale of locales)
    for (const theme of themes) {
      const h = harness(async () => {
        throw Error("no automatic request");
      });
      const v = h.mount("StaticSitePolicyEditor.vue", {
        modelValue: {
          version: "rebuild-v1",
          indexFiles: ["index.html"],
          cacheMode: "revalidate",
        },
        locale,
        disabled: false,
        tried: true,
        theme,
      });
      await flush();
      assert.equal(h.id("static-cache").type, "select");
      assert.equal(h.id("static-index").type, "input");
      assert.ok(h.nodes().some((n) => n.props.for === "static-index"));
      assert.ok(
        h.nodes().some((n) => n.text?.includes(messages[locale].staticSite)),
      );
      v.app.unmount();
    }
});
test("staged credentials are invalidated by later secret input without emitting any secret", async () => {
  const calls: string[] = [],
    events: unknown[] = [];
  const h = harness(async (path) => {
    calls.push(path);
    return path.endsWith("stage")
      ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
      : plan();
  });
  const v = h.mount("BusinessAuthEditor.vue", {
    ...props(),
    onInvalidate: (...args: unknown[]) => events.push(args),
  });
  await flush();
  await set(h.id("business-auth-username"), "visitor");
  await set(h.id("business-auth-password"), "Long unique password 19281");
  await v.exposed.value.preview(spec());
  await flush();
  const before = events.length;
  await set(h.id("business-auth-password"), "Replacement secret 291922");
  assert.ok(events.length > before);
  assert.ok(calls.includes("http/auth/discard"));
  assert.ok(!JSON.stringify(events).includes("Replacement"));
  assert.equal(
    h.id("business-auth-password").value,
    "Replacement secret 291922",
  );
  v.app.unmount();
});
test("same-authority draft reset discards a stage but changed authority cannot discard it", async () => {
  for (const ownerChange of [false, true]) {
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      return path.endsWith("stage")
        ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
        : plan();
    });
    const v = h.mount("BusinessAuthEditor.vue", {
      ...props(),
      authority: "session-a",
    });
    await flush();
    await set(h.id("business-auth-username"), "visitor");
    await set(h.id("business-auth-password"), "Long unique password 19281");
    await v.exposed.value.preview(spec());
    if (ownerChange) v.props.authority = "session-b";
    v.props.context += ":changed";
    await flush();
    assert.equal(calls.includes("http/auth/discard"), !ownerChange);
    v.app.unmount();
  }
});
test("late stage is discarded only under its original management authority, never consumed", async () => {
  for (const changedSession of [false, true]) {
    let resolve!: (value: any) => void,
      owns = true;
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      return path.endsWith("stage")
        ? new Promise((r) => {
            resolve = r;
          })
        : {};
    });
    const v = h.mount("BusinessAuthEditor.vue", {
      ...props(),
      authority: "original-session",
      current: () => owns,
    });
    await flush();
    await set(h.id("business-auth-username"), "visitor");
    await set(h.id("business-auth-password"), "Distinct password 789102");
    const pending = v.exposed.value.preview(spec());
    await flush();
    if (changedSession) {
      owns = false;
      v.props.authority = "new-session";
    }
    v.props.context += ":new-draft";
    await flush();
    resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
    assert.equal(await pending, null);
    await flush();
    assert.equal(
      calls.filter((p) => p === "http/auth/discard").length,
      changedSession ? 0 : 1,
    );
    assert.ok(!calls.includes("http/auth/preview"));
    assert.equal(h.id("business-auth-password").value, "");
    v.app.unmount();
  }
});
test("late preview cannot return authority after route leave-return or session change", async () => {
  for (const changedSession of [false, true]) {
    let resolve!: (value: any) => void,
      owns = true;
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      if (path.endsWith("stage"))
        return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
      if (path.endsWith("preview"))
        return new Promise((r) => {
          resolve = r;
        });
      return {};
    });
    const v = h.mount("BusinessAuthEditor.vue", {
      ...props(),
      authority: "original",
      current: () => owns,
    });
    await flush();
    await set(h.id("business-auth-username"), "visitor");
    await set(h.id("business-auth-password"), "Distinct password 789102");
    const pending = v.exposed.value.preview(spec());
    await flush();
    if (changedSession) {
      owns = false;
      v.props.authority = "replacement";
    } else v.props.active = false;
    await flush();
    v.props.active = true;
    await flush();
    resolve(plan());
    assert.equal(await pending, null);
    await flush();
    assert.equal(calls.includes("http/auth/discard"), !changedSession);
    assert.equal(h.id("business-auth-password").value, "");
    v.app.unmount();
  }
});

test("auth fields retain real labels, described errors, masking and IME admission across six languages", async () => {
  for (const locale of locales) {
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      return {};
    });
    const v = h.mount("BusinessAuthEditor.vue", { ...props(), locale });
    await flush();
    for (const id of [
      "business-auth-mode",
      "business-auth-excluded",
      "business-auth-username",
      "business-auth-password",
    ]) {
      assert.ok(
        h
          .nodes()
          .some(
            (n) => n.type === "label" && n.props.for === id && n.text?.trim(),
          ),
      );
      const input = h.id(id);
      assert.ok(
        input.props["aria-describedby"]
          .split(" ")
          .every((id: string) => h.nodes().some((n) => n.props.id === id)),
      );
    }
    await set(h.id("business-auth-username"), "visitor");
    await set(h.id("business-auth-password"), "Long unique password 19281");
    const fields = h.nodes().find((n) => n.type === "fieldset")!;
    fields.props.onCompositionstart();
    assert.equal(await v.exposed.value.preview(spec()), null);
    assert.equal(calls.length, 0);
    fields.props.onCompositionend();
    assert.equal(h.id("business-auth-password").props.type, "password");
    v.app.unmount();
  }
});

test("same-event duplicate editor preview cannot interleave credential capture and clearing", async () => {
  const calls: { path: string; body: any }[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body: structuredClone(body) });
    return path.endsWith("stage")
      ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
      : plan();
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await set(h.id("business-auth-username"), "visitor");
  await set(h.id("business-auth-password"), "Long unique password 19281");
  const first = v.exposed.value.preview(spec());
  const second = v.exposed.value.preview(spec());
  const results = await Promise.all([first, second]);
  await flush();
  assert.equal(calls.filter((c) => c.path === "http/auth/stage").length, 1);
  assert.equal(calls[0].body.users[0].username, "visitor");
  assert.equal(calls[0].body.users[0].password, "Long unique password 19281");
  assert.equal(results[0]?.id, "approval");
  assert.equal(results[1], null);
  assert.equal(calls.filter((c) => c.path === "http/auth/preview").length, 1);
  v.app.unmount();
});

const fillVisitor = async (
  h: ReturnType<typeof harness>,
  suffix = "",
  name = "visitor",
) => {
  await set(h.id("business-auth-username" + suffix), name);
  await set(
    h.id("business-auth-password" + suffix),
    "Long unique password 19281",
  );
};
test("visitor rows enforce one/eight bounds and retain stable focus after removal", async () => {
  const h = harness(async () => {
    throw Error("no requests");
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  assert.equal(h.id("business-auth-remove").props.disabled, true);
  for (let i = 1; i < 8; i++) {
    await click(h.id("business-auth-add"));
    assert.equal(h.focused, "business-auth-username-" + i);
  }
  assert.equal(h.id("business-auth-add").props.disabled, true);
  await fillVisitor(h, "-1", "second");
  await click(h.id("business-auth-remove"));
  assert.equal(h.focused, "business-auth-username-1");
  assert.equal(h.id("business-auth-username-1").value, "second");
  await click(h.id("business-auth-remove-7"));
  assert.equal(h.focused, "business-auth-username-6");
  v.app.unmount();
});
test("later duplicates focus their real labeled username and preserve all local input", async () => {
  const h = harness(async () => {
    throw Error("no requests");
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h);
  await click(h.id("business-auth-add"));
  await fillVisitor(h, "-1");
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.equal(h.focused, "business-auth-username-1");
  assert.equal(h.id("business-auth-username-1").props["aria-invalid"], true);
  assert.equal(
    h.id("business-auth-password").value,
    "Long unique password 19281",
  );
  v.app.unmount();
});
test("two submitted names are local immutable review evidence only for the matching plan", async () => {
  const calls: any[] = [];
  let retained: any;
  const h = harness(async (path, body) => {
    calls.push({ path, body: structuredClone(body) });
    if (path.endsWith("stage")) {
      retained = body;
      return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
    }
    return { ...plan(), businessAuthUserCount: 2 };
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h, "", "first");
  await click(h.id("business-auth-add"));
  await fillVisitor(h, "-1", "second");
  const approved = await v.exposed.value.preview(spec());
  assert.equal(approved.id, "approval");
  await flush();
  assert.deepEqual(
    calls[0].body.users.map((u: any) => u.username),
    ["first", "second"],
  );
  assert.ok(!JSON.stringify(retained).includes("first"));
  assert.ok(!JSON.stringify(retained).includes("password 19281"));
  assert.ok(
    !h.nodes().some((n) => n.props.id === "business-auth-review-names"),
  );
  v.props.reviewPlanId = "approval";
  await flush();
  const names = h.id("business-auth-review-names");
  assert.equal(
    names.children
      .filter((n) => n.type === "li")
      .map((n) => n.text)
      .join(","),
    "first,second",
  );
  v.props.reviewPlanId = "foreign";
  await flush();
  assert.ok(
    !h.nodes().some((n) => n.props.id === "business-auth-review-names"),
  );
  v.props.reviewPlanId = "approval";
  await flush();
  v.exposed.value.submitted();
  await flush();
  assert.ok(
    !h.nodes().some((n) => n.props.id === "business-auth-review-names"),
  );
  assert.equal(JSON.stringify(h.storage).includes("first"), false);
  v.app.unmount();
});
test("missing mismatched and out-of-range authoritative counts never produce approval", async () => {
  for (const count of [undefined, 0, 2, 9, 1.5]) {
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      return path.endsWith("stage")
        ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
        : { ...plan(), businessAuthUserCount: count };
    });
    const v = h.mount("BusinessAuthEditor.vue", props());
    await flush();
    await fillVisitor(h);
    assert.equal(await v.exposed.value.preview(spec()), null, String(count));
    await flush();
    assert.ok(calls.includes("http/auth/discard"));
    v.app.unmount();
  }
});
test("cancellation clears a queued request before dispatch and aborts only its stage signal", async () => {
  let acquire!: () => Promise<any>;
  let sent = 0;
  const h = harness(
    async () => {
      sent++;
      return {};
    },
    (action, current) =>
      new Promise((resolve, reject) => {
        acquire = async () => {
          try {
            if (current && !current()) throw Error("superseded");
            resolve(await action());
          } catch (e) {
            reject(e);
          }
        };
      }),
  );
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h);
  assert.equal(typeof v.exposed.value.cancelStaging, "function");
  const pending = v.exposed.value.preview(spec());
  await flush();
  assert.equal(v.exposed.value.staging, true);
  assert.equal(v.exposed.value.cancelStaging(), true);
  assert.equal(v.exposed.value.staging, false);
  await acquire();
  assert.equal(await pending, null);
  assert.equal(sent, 0);
  v.app.unmount();
});
test("late cancelled stage cannot clear a newer staging owner or replace its review", async () => {
  const stages: {
    resolve: (x: any) => void;
    signal?: AbortSignal;
    body: any;
  }[] = [];
  const h = harness(async (path, body, signal) =>
    path.endsWith("stage")
      ? new Promise((resolve) => stages.push({ resolve, signal, body }))
      : { ...plan(), id: "new-plan" },
  );
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h, "", "old");
  assert.equal(typeof v.exposed.value.cancelStaging, "function");
  const old = v.exposed.value.preview(spec());
  await flush();
  const oldSignal = stages[0].signal;
  assert.ok(oldSignal);
  v.exposed.value.cancelStaging();
  assert.equal(oldSignal.aborted, true);
  await flush();
  await fillVisitor(h, "", "new");
  const fresh = v.exposed.value.preview(spec());
  await flush();
  assert.equal(stages[1].signal?.aborted, false);
  stages[0].resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  assert.equal(await old, null);
  assert.equal(v.exposed.value.staging, true);
  stages[1].resolve({ id: "b".repeat(48), expires: "2099-01-01T00:00:00Z" });
  assert.equal((await fresh).id, "new-plan");
  assert.equal(v.exposed.value.staging, false);
  v.app.unmount();
});
test("all locale/theme choices retain two rows visibility and IME state without requests", async () => {
  let sent = 0;
  const h = harness(async () => {
    sent++;
    return {};
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h, "", "first");
  await click(h.id("business-auth-add"));
  await fillVisitor(h, "-1", "second");
  await click(h.id("business-auth-show-1"));
  for (const locale of locales)
    for (const theme of themes) {
      v.props.locale = locale;
      v.props.theme = theme;
      await flush();
      assert.equal(h.id("business-auth-username").value, "first");
      assert.equal(h.id("business-auth-username-1").value, "second");
      assert.equal(h.id("business-auth-password-1").props.type, "text");
      for (const key of [
        "businessAuthUsersHelp",
        "businessAuthReplacement",
        "businessAuthReplaceImpact",
        "businessAuthReviewNames",
        "businessAuthCancelStaging",
        "businessAuthCountUnavailable",
      ]) {
        assert.equal(
          typeof (messages[locale] as any)[key],
          "string",
          locale + key,
        );
      }
    }
  const field = h
    .nodes()
    .find((n) => n.type === "fieldset" && n.props.onCompositionstart)!;
  field.props.onCompositionstart();
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.equal(sent, 0);
  v.app.unmount();
});

test("request objects release credential references before the stage response settles", async () => {
  let bodyRef: any, resolve!: (v: any) => void;
  const h = harness(async (path, body) =>
    path.endsWith("stage")
      ? new Promise((r) => {
          bodyRef = body;
          resolve = r;
        })
      : plan(),
  );
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h);
  const pending = v.exposed.value.preview(spec());
  await flush();
  assert.ok(bodyRef);
  assert.equal(JSON.stringify(bodyRef).includes("visitor"), false);
  assert.equal(JSON.stringify(bodyRef).includes("Long unique"), false);
  assert.equal(h.id("business-auth-username").value, "");
  assert.equal(h.id("business-auth-password").value, "");
  resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await pending;
  v.app.unmount();
});
test("a lost stage response requires full re-entry and never replays stage or preview", async () => {
  const calls: string[] = [];
  const h = harness(async (path) => {
    calls.push(path);
    throw Error("lost response");
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h);
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.deepEqual(calls, ["http/auth/stage"]);
  assert.equal(h.id("business-auth-password").value, "");
  v.app.unmount();
});
test("eight credentials serialize as one complete set and the last invalid field prevents every request", async () => {
  let staged: any;
  const h = harness(async (path, body) => {
    if (path.endsWith("stage")) {
      staged = structuredClone(body);
      return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
    }
    return { ...plan(), businessAuthUserCount: 8 };
  });
  const v = h.mount("BusinessAuthEditor.vue", props());
  await flush();
  await fillVisitor(h, "", "user0");
  for (let i = 1; i < 8; i++) {
    await click(h.id("business-auth-add"));
    await fillVisitor(h, "-" + i, "user" + i);
  }
  await set(h.id("business-auth-password-7"), "short");
  assert.equal(await v.exposed.value.preview(spec()), null);
  assert.equal(h.focused, "business-auth-password-7");
  assert.equal(staged, undefined);
  await set(h.id("business-auth-password-7"), "Long unique password 19281");
  assert.equal(
    (await v.exposed.value.preview(spec())).businessAuthUserCount,
    8,
  );
  assert.equal(staged.users.length, 8);
  v.app.unmount();
});
test("wrong service or enabled policy cannot bind locally frozen names", async () => {
  for (const after of [
    { ...spec(), name: "foreign" },
    { ...spec(), enabled: false },
    { ...spec(), httpAuth: { ...policy(), mode: "basic" } },
    { ...spec(), httpAuth: { ...policy(), excludedPaths: ["/new"] } },
  ]) {
    const h = harness(async (path) =>
      path.endsWith("stage")
        ? { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" }
        : { ...plan(), after },
    );
    const v = h.mount("BusinessAuthEditor.vue", {
      ...props(),
      reviewPlanId: "approval",
    });
    await flush();
    await fillVisitor(h);
    assert.equal(await v.exposed.value.preview(spec()), null);
    assert.ok(
      !h.nodes().some((n) => n.props.id === "business-auth-review-names"),
    );
    v.app.unmount();
  }
});
