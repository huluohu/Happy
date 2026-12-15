/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App and owned Engine DTO semantics; synthetic HTTP/browser boundary, not real-daemon/browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, type N } from "./auth-static-harness.ts";
import {
  APIError,
  setExpectedSession,
  dockerManagementRequest,
} from "../src/api.ts";
import { messages } from "../src/locales.ts";
const wire = JSON.parse(
  readFileSync(new URL("./docker-go-golden.json", import.meta.url), "utf8"),
);
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f(), "bounded actual Docker App state reached");
}
function setup(t: test.TestContext, options: any = {}) {
  const activeReview = options.unknown
    ? wire.unknownReview
    : options.stop
      ? wire.stopReview
      : wire.startReview;
  t.mock.method(Date, "now", () => Date.parse(activeReview.expires) - 30000);
  const state: any = {
    schema: 33,
    version: wire.startReview.configVersion,
    appliedVersion: 0,
    identityVersion: wire.startReview.identityVersion,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: !options.viewer,
    canWrite: !options.viewer,
    canEditProfile: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  const calls: any[] = [];
  const api = async (path: string, body?: any) => {
    calls.push({ path, body: copy(body ?? null) });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state")
      return options.stateRead ? options.stateRead() : copy(state);
    throw new APIError("not_found");
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = String(url).slice(5),
      body = JSON.parse(String(init?.body));
    calls.push({ path, body });
    assert.match(path, /^docker\//);
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      state.sessionStamp,
    );
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      state.ownerStamp,
    );
    const action = path.slice(7);
    const intercepted = await options.intercept?.(action, body, init);
    if (intercepted !== undefined) return intercepted;
    let value: any;
    if (action === "status")
      value =
        options.status ??
        (options.unknown
          ? {
              ...wire.configured,
              version: wire.unknownReview.version,
              receipts: [wire.startReceipt, wire.stopReceipt],
            }
          : options.stop
            ? {
                ...wire.configured,
                version: wire.stopReview.version,
                receipts: [wire.startReceipt],
              }
            : wire.configured);
    else if (action === "inspect")
      value = options.unknown
        ? wire.unknownReview.before
        : options.stop
          ? wire.stopReview.before
          : wire.snapshot;
    else if (action === "preview") value = activeReview;
    else if (action === "execute") {
      if (options.lost) throw Error("connection_unknown");
      value = options.unknown
        ? wire.unknownExecute
        : options.stop
          ? wire.stopExecute
          : wire.startExecute;
    } else if (action === "receipt")
      value = options.receipt
        ? await options.receipt()
        : options.unknown
          ? wire.unknownReceipt
          : options.stop
            ? wire.stopReceipt
            : wire.startReceipt;
    else if (action === "cancel") value = { cancelled: true };
    else throw Error(action);
    return value instanceof Response
      ? value
      : new Response(JSON.stringify(value), {
          headers: { "Content-Type": "application/json" },
        });
  });
  const h = harness(api, options.transaction, {
    components: ["./DockerManagement.vue"],
    routes: ["docker", "terminal", "identity", "passkey"],
    origin: "https://management.test",
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
    api: { APIError, setExpectedSession, dockerManagementRequest },
    expose: [
      "state",
      "prefs",
      "navigate",
      "mutations",
      "publishState",
      "workspace",
      "stateReadStatus",
      "dockerRecoveries",
      "dockerEvents",
      "dockerFreshContext",
      "dockerAuthorityContext",
      "dockerTransport",
      "authenticated",
      "refresh",
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    setExpectedSession("");
  });
  return { h, v, state, calls, root: () => v.exposed.value.testState };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  await flush();
  const refresh = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Refresh status");
  assert.ok(refresh);
  await click(refresh);
  await until(() => x.h.nodes().some((n) => n.props.id === "docker-inspect"));
  await click(x.h.id("docker-inspect"));
  await click(x.h.id("docker-preview"));
  await until(() => x.h.nodes().some((n) => n.props.id === "docker-review"));
}
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("docker-review"),
    b = x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          review.contains(n) &&
          text(n) === messages.en.execute,
      );
  assert.ok(b);
  await click(b);
}
test("actual Docker App uses owner-stamped canonical transport and waits for separately fetched full original Receipt", async (t) => {
  let release!: (v: unknown) => void;
  const x = setup(t, {
    receipt: () =>
      new Promise((r) => {
        release = r;
      }),
  });
  await prepare(x);
  assert.equal(x.root().mutations.modules.docker.awaiting, true);
  assert.equal(x.root().mutations.unknown, false);
  const work = apply(x);
  await until(() => !!release);
  assert.equal(x.root().mutations.unknown, true);
  assert.equal(x.root().dockerRecoveries.value.length, 1);
  release(wire.startReceipt);
  await work;
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.root().dockerRecoveries.value.length, 0);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "docker/receipt").length, 1);
});
test("actual Docker App viewer self-passkey authority cannot navigate owner control", async (t) => {
  const x = setup(t, { viewer: true });
  await flush();
  assert.equal(x.root().navigate("docker"), false);
  assert.equal(
    x.calls.some((c) => c.path === "docker/status"),
    false,
  );
});
test("actual Docker App dispatch loss preserves original metadata across generic state, empty arrays and invalid full Receipt events", async (t) => {
  let receiptReady = false;
  const x = setup(t, {
    lost: true,
    receipt: () => {
      if (!receiptReady) throw Error("connection_unknown");
      return wire.startReceipt;
    },
  });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.dockerRecoveries.value[0]);
  assert.ok(original);
  for (const key of [
    "key",
    "review",
    "endpoint",
    "containerId",
    "sessionStamp",
  ])
    assert.equal(Object.hasOwn(original, key), false);
  x.state.jobs = [{ ...wire.startExecute, actor: "actor-" + "c".repeat(24) }];
  r.publishState(copy(x.state));
  r.dockerEvents().unresolved([]);
  await flush();
  for (const bad of [
    wire.startExecute,
    {
      ...wire.startReceipt,
      moduleVersion: wire.startReceipt.moduleVersion + 1,
    },
    {
      ...wire.startReceipt,
      before: { ...wire.startReceipt.before, stateSHA256: "c".repeat(64) },
    },
    {
      ...wire.startReceipt,
      job: { ...wire.startReceipt.job, actor: "actor-" + "c".repeat(24) },
    },
  ]) {
    r.dockerEvents().settled(original, bad);
    assert.equal(r.mutations.unknown, true);
    assert.equal(r.dockerRecoveries.value.length, 1);
  }
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Check original receipt");
  assert.ok(verify);
  receiptReady = true;
  await click(verify);
  assert.equal(r.mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
  assert.ok(
    x.h.storage.every(
      (v) => !v.includes("abababab-abab-abab-abab-abababababab"),
    ),
  );
});
test("actual Docker App queued route cancellation never dispatches execute or creates unknown", async (t) => {
  let hold = false,
    release: (() => void) | undefined;
  const x = setup(t, {
    transaction: (action: () => Promise<unknown>, current?: () => boolean) =>
      hold
        ? new Promise((resolve) => {
            release = () =>
              resolve(current && !current() ? undefined : action());
          })
        : current && !current()
          ? Promise.resolve(undefined)
          : action(),
  });
  await prepare(x);
  hold = true;
  const work = apply(x);
  await flush();
  assert.ok(release);
  x.root().navigate("overview");
  release!();
  await work;
  assert.equal(
    x.calls.some((c) => c.path === "docker/execute"),
    false,
  );
  assert.equal(x.root().dockerRecoveries.value.length, 0);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual Docker App retains installed schemas through 36 but rejects 29/30/37 and private State.Docker", async (t) => {
  const x = setup(t);
  await flush();
  x.root().navigate("docker");
  for (const schema of [29, 30]) {
    x.root().publishState({
      ...copy(x.state),
      schema,
      canManageMCPGrants: false,
    });
    await flush();
    assert.equal(x.root().dockerFreshContext(), null);
  }
  for (const schema of [28, 31, 32, 33, 34, 35, 36]) {
    x.root().publishState({
      ...copy(x.state),
      schema,
      canManageMCPGrants: false,
    });
    await flush();
    assert.ok(x.root().dockerFreshContext());
  }
  assert.throws(() =>
    x.root().publishState({
      ...copy(x.state),
      schema: 37,
      canManageMCPGrants: false,
    }),
  );
  for (const key of ["docker", "Docker"])
    assert.throws(() =>
      x.root().publishState({ ...copy(x.state), [key]: { private: true } }),
    );
});

test("actual Docker App stop retains distinct module1 and config0 versions through full fresh receipt", async (t) => {
  let release!: (v: unknown) => void;
  const x = setup(t, {
    stop: true,
    receipt: () =>
      new Promise((r) => {
        release = r;
      }),
  });
  await prepare(x);
  const work = apply(x);
  await until(() => !!release);
  const local = x.root().dockerRecoveries.value[0],
    registry = x.root().mutations.modules.docker.evidence[0];
  assert.equal(local.version, wire.stopReview.version);
  assert.notEqual(local.version, local.configVersion);
  assert.equal(registry.version, wire.stopReview.configVersion);
  release(wire.stopReceipt);
  await work;
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
});

test("actual Docker owner authority removal clears existing selection/review while SELF passkeys remain reachable", async (t) => {
  const x = setup(t);
  await prepare(x);
  assert.ok(x.h.id("docker-review"));
  x.root().state.value.canManageAccounts = false;
  await flush();
  assert.equal(
    x.h
      .nodes()
      .some(
        (n) => n.props.id === "docker-review" || n.props.id === "docker-target",
      ),
    false,
  );
  assert.equal(x.root().navigate("docker"), false);
  assert.equal(x.root().navigate("passkey"), true);
  assert.equal(
    x.calls.some((c) => c.path === "docker/execute"),
    false,
  );
});

test("actual Docker App genuine EOF unknown Receipt stays unknown despite automatic and explicit fresh reads", async (t) => {
  const x = setup(t, { unknown: true });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    e = r.dockerRecoveries.value[0];
  assert.ok(e);
  assert.equal(e.version, wire.unknownReview.version);
  assert.equal(e.jobId, wire.unknownExecute.id);
  assert.equal(r.mutations.unknown, true);
  assert.equal(x.calls.filter((c) => c.path === "docker/receipt").length, 1);
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Check original receipt");
  assert.ok(verify);
  await click(verify);
  assert.equal(x.calls.filter((c) => c.path === "docker/receipt").length, 2);
  assert.equal(r.mutations.unknown, true);
  assert.equal(r.dockerRecoveries.value.length, 1);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
});

// Independent review: mutate real owned-Engine DTOs only at the raw HTTP edge.
// These are actual compiled App/component calls, not a browser or daemon claim.
test("independent Docker actual App refuses each coherent raw Receipt mismatch until exact original fresh read", async (t) => {
  for (const mismatch of [
    "containerId",
    "imageId",
    "actor",
    "binding",
    "securitySHA256",
    "stateSHA256",
    "moduleVersion",
    "job-only",
  ])
    await t.test(mismatch, async (child) => {
      const invalid = copy(wire.startReceipt);
      if (mismatch === "moduleVersion") invalid.moduleVersion++;
      else if (mismatch === "actor") invalid.job.actor = "e".repeat(64);
      else if (mismatch !== "job-only") {
        invalid.before[mismatch] =
          (mismatch === "imageId" ? "sha256:" : "") + "e".repeat(64);
        if (invalid.after && mismatch !== "stateSHA256")
          invalid.after[mismatch] = invalid.before[mismatch];
      }
      let exact = false;
      const x = setup(child, {
        receipt: () =>
          exact
            ? wire.startReceipt
            : mismatch === "job-only"
              ? wire.startExecute
              : invalid,
      });
      await prepare(x);
      await apply(x);
      const r = x.root(),
        original = copy(r.dockerRecoveries.value[0]);
      assert.ok(original);
      assert.equal(r.mutations.unknown, true);
      assert.equal(
        x.calls.filter((c) => c.path === "docker/receipt").length,
        1,
      );
      // Root independently rejects even a directly emitted valid-shape mismatch.
      r.dockerEvents().settled(
        original,
        mismatch === "job-only" ? wire.startExecute : invalid,
      );
      assert.deepEqual(copy(r.dockerRecoveries.value), [original]);
      assert.equal(r.mutations.unknown, true);
      exact = true;
      await click(
        x.h
          .nodes()
          .find(
            (n) => n.type === "button" && text(n) === "Check original receipt",
          )!,
      );
      assert.equal(r.mutations.unknown, false);
      assert.equal(r.dockerRecoveries.value.length, 0);
      assert.equal(
        x.calls.filter((c) => c.path === "docker/execute").length,
        1,
      );
      assert.deepEqual(
        x.calls.filter((c) => c.path === "docker/receipt").map((c) => c.body),
        [
          { planId: original.planId, digest: original.digest },
          { planId: original.planId, digest: original.digest },
        ],
      );
    });
});

test("independent Docker actual App queued execute is cancelled before dispatch by session book role or explicit pending cancellation", async (t) => {
  for (const change of ["session", "book", "role", "cancel"])
    await t.test(change, async (child) => {
      let hold = false;
      const releases: Array<() => void> = [];
      const x = setup(child, {
        transaction: (
          action: () => Promise<unknown>,
          current?: () => boolean,
        ) =>
          hold
            ? new Promise((resolve) => {
                releases.push(() =>
                  resolve(current && !current() ? undefined : action()),
                );
              })
            : current && !current()
              ? Promise.resolve(undefined)
              : action(),
      });
      await prepare(x);
      hold = true;
      const work = apply(x);
      await until(() => releases.length > 0);
      if (change === "cancel") await click(x.h.id("docker-cancel-pending"));
      else {
        if (change === "session") x.state.sessionStamp = "e".repeat(64);
        if (change === "book") x.state.identityVersion++;
        if (change === "role") x.state.canManageAccounts = false;
        x.root().publishState(copy(x.state));
        await flush();
      }
      hold = false;
      releases.splice(0).forEach((release) => release());
      await work;
      await flush();
      assert.equal(
        x.calls.filter((c) => c.path === "docker/execute").length,
        0,
      );
      assert.equal(
        x.calls.filter((c) => c.path === "docker/receipt").length,
        0,
      );
      assert.equal(x.root().dockerRecoveries.value.length, 0);
      assert.equal(x.root().mutations.unknown, false);
    });
});

test("independent Docker actual App late original receipt cannot settle after route book session or role changes", async (t) => {
  for (const change of ["route", "book", "session", "role"])
    await t.test(change, async (child) => {
      let release: ((v: unknown) => void) | undefined;
      const x = setup(child, {
        receipt: () =>
          new Promise((resolve) => {
            release = resolve;
          }),
      });
      await prepare(x);
      const work = apply(x);
      await until(() => !!release);
      const r = x.root(),
        original = copy(r.dockerRecoveries.value[0]);
      assert.ok(original);
      if (change === "route") r.navigate("overview");
      else {
        if (change === "book") x.state.identityVersion++;
        if (change === "session") x.state.sessionStamp = "e".repeat(64);
        if (change === "role") x.state.canManageAccounts = false;
        r.publishState(copy(x.state));
      }
      await flush();
      release!(wire.startReceipt);
      await work;
      await flush();
      assert.equal(r.mutations.unknown, true);
      assert.deepEqual(copy(r.dockerRecoveries.value), [original]);
      assert.equal(
        x.calls.filter((c) => c.path === "docker/execute").length,
        1,
      );
      assert.equal(
        x.calls.filter((c) => c.path === "docker/receipt").length,
        1,
      );
    });
});

test("independent Docker actual App late receipt during real state read cannot settle but new explicit fresh read can", async (t) => {
  let held = true,
    release: ((v: unknown) => void) | undefined,
    completeState: ((v: unknown) => void) | undefined;
  const options: any = {
    receipt: () =>
      held
        ? new Promise((resolve) => {
            release = resolve;
          })
        : wire.startReceipt,
  };
  const x = setup(t, options);
  await prepare(x);
  const work = apply(x);
  await until(() => !!release);
  const r = x.root(),
    original = copy(r.dockerRecoveries.value[0]);
  options.stateRead = () =>
    new Promise((resolve) => {
      completeState = resolve;
    });
  const reading = r.refresh();
  await until(() => !!completeState);
  assert.equal(r.dockerFreshContext(), null);
  assert.ok(r.dockerAuthorityContext());
  release!(wire.startReceipt);
  await work;
  r.dockerEvents().settled(original, wire.startReceipt);
  assert.equal(r.mutations.unknown, true);
  assert.deepEqual(copy(r.dockerRecoveries.value), [original]);
  options.stateRead = () => copy(x.state);
  completeState!(copy(x.state));
  await reading;
  await flush();
  held = false;
  await click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === "Check original receipt",
      )!,
  );
  assert.equal(r.mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
});

test("independent Docker actual App late old-owner status success or401 cannot leak inventory or sign out replacement owner", async (t) => {
  for (const unauthorized of [false, true])
    await t.test(String(unauthorized), async (child) => {
      let first = true,
        release: ((v: Response) => void) | undefined;
      const x = setup(child, {
        intercept: (action: string) => {
          if (action !== "status") return;
          if (first) {
            first = false;
            return new Promise<Response>((resolve) => {
              release = resolve;
            });
          }
          return new Response(JSON.stringify(wire.restartLocked), {
            headers: { "Content-Type": "application/json" },
          });
        },
      });
      await flush();
      x.root().prefs.locale = "en";
      x.root().navigate("docker");
      await flush();
      const initialRefresh = click(
        x.h
          .nodes()
          .find((n) => n.type === "button" && text(n) === "Refresh status")!,
      );
      await until(() => !!release);
      x.state.sessionStamp = "e".repeat(64);
      x.state.ownerStamp = "f".repeat(64);
      x.state.identityVersion++;
      x.root().publishState(copy(x.state));
      await until(
        () => x.calls.filter((c) => c.path === "docker/status").length >= 2,
      );
      release!(
        new Response(
          unauthorized
            ? '{"code":"unauthorized"}'
            : JSON.stringify(wire.configured),
          {
            status: unauthorized ? 401 : 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await initialRefresh;
      await flush();
      await flush();
      assert.equal(x.root().authenticated.value, true);
      assert.equal(x.root().state.value.ownerStamp, x.state.ownerStamp);
      assert.equal(
        x.h.nodes().some((n) => n.props.id === "docker-target"),
        false,
      );
      assert.equal(x.root().dockerRecoveries.value.length, 0);
    });
});

test("independent Docker actual App owner replacement archives original unknown and stale events cannot clear it on return", async (t) => {
  const x = setup(t, {
    lost: true,
    receipt: () => {
      throw Error("connection_unknown");
    },
  });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    ownerA = copy(x.state),
    original = copy(r.dockerRecoveries.value[0]),
    stale = r.dockerEvents();
  x.state.ownerStamp = "f".repeat(64);
  x.state.sessionStamp = "e".repeat(64);
  x.state.identityVersion++;
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.dockerRecoveries.value.length, 0);
  stale.unresolved([original]);
  stale.settled(original, wire.startReceipt);
  assert.equal(r.dockerRecoveries.value.length, 0);
  Object.assign(x.state, ownerA, {
    sessionStamp: "d".repeat(64),
    identityVersion: x.state.identityVersion + 1,
  });
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.mutations.unknown, true);
  assert.deepEqual(copy(r.dockerRecoveries.value), [original]);
  stale.settled(original, wire.startReceipt);
  assert.equal(r.mutations.unknown, true);
  assert.deepEqual(copy(r.dockerRecoveries.value), [original]);
  assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 1);
});

test("independent actual App viewer SELF route remains available while owner helper only filters privileged destinations", async (t) => {
  const { ownerManagementDestination } = await import(
    "../src/navigation-model.ts"
  );
  const x = setup(t, { viewer: true });
  await flush();
  for (const destination of [
    "auth",
    "dlna",
    "webdav",
    "rclone",
    "ftp",
    "terminal",
    "identity",
    "docker",
  ]) {
    assert.equal(ownerManagementDestination(destination), true);
    assert.equal(x.root().navigate(destination), false);
  }
  assert.equal(ownerManagementDestination("passkey"), false);
  assert.equal(ownerManagementDestination("profile"), false);
  assert.equal(ownerManagementDestination("sessions"), false);
  assert.equal(x.root().navigate("passkey"), true);
  assert.equal(
    x.calls.some((c) => c.path.startsWith("docker/")),
    false,
  );
});

test("independent actual Docker App exact fixed stop labels preserve config0 and module1 across six locales and dispatch the original tuple", async (t) => {
  const { dockerMessages } = await import("../src/docker-locales.ts");
  const x = setup(t, { stop: true });
  await prepare(x);
  assert.equal(wire.stopReview.configVersion, 0);
  assert.equal(wire.stopReview.version, 1);
  for (const locale of [
    "en",
    "zh-Hans",
    "zh-Hant",
    "lzh-Hant",
    "fr",
    "eo",
  ] as const) {
    x.root().prefs.locale = locale;
    await flush();
    const reviewText = text(x.h.id("docker-review")).replace(/\s+/g, " ");
    assert.ok(
      reviewText.includes(`${messages[locale].version} 0`),
      locale + " must show actual global configVersion",
    );
    assert.equal(
      text(x.h.id("docker-module-version")).replace(/\s+/g, " ").trim(),
      `${dockerMessages[locale].moduleVersion}: 1`,
    );
    assert.equal(x.calls.filter((c) => c.path === "docker/execute").length, 0);
  }
  x.root().prefs.locale = "en";
  await flush();
  await apply(x);
  assert.equal(x.root().mutations.unknown, false);
  const sent = x.calls.filter((c) => c.path === "docker/execute");
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].body, {
    planId: wire.stopReview.id,
    digest: wire.stopReview.digest,
    key: "abababab-abab-abab-abab-abababababab",
    confirm: true,
  });
  assert.deepEqual(
    x.calls.filter((c) => c.path === "docker/receipt").map((c) => c.body),
    [{ planId: wire.stopReview.id, digest: wire.stopReview.digest }],
  );
});

for (const op of ["start", "stop"] as const) {
  test(
    "Docker App lost " +
      op +
      " drops stale state and allows only pinned diagnosis before original receipt",
    async (t) => {
      const receipt = wire[op + "Receipt"];
      let dispatched = false,
        ready = false;
      const x = setup(t, {
        stop: op === "stop",
        lost: true,
        intercept(action: string) {
          if (action === "execute") dispatched = true;
          if (action === "inspect" && dispatched)
            return Response.json(receipt.after);
        },
        receipt() {
          if (!ready) throw Error("receipt_unavailable");
          return receipt;
        },
      });
      await prepare(x);
      assert.ok(x.h.id("docker-observation"));
      await apply(x);
      const root = x.root();
      const original = copy(root.dockerRecoveries.value[0]);
      assert.equal(original.planId, receipt.job.planId);
      assert.equal(root.mutations.unknown, true);
      assert.ok(x.h.id("docker-review"));
      assert.equal(
        x.h.nodes().some((n) => n.props.id === "docker-observation"),
        false,
        "pre-dispatch state survived a lost execution",
      );
      const inspect = x.h.id("docker-inspect");
      assert.equal(inspect.props.disabled, false);
      assert.equal(x.h.id("docker-target").props.disabled, true);
      await click(inspect);
      await until(() =>
        x.h.nodes().some((n) => n.props.id === "docker-observation"),
      );
      assert.equal(
        x.h.id("docker-observed-time").props.datetime,
        receipt.after.observedAt,
      );
      assert.deepEqual(copy(root.dockerRecoveries.value[0]), original);
      assert.equal(root.mutations.unknown, true);
      assert.ok(x.h.id("docker-preview").props.disabled);
      await x.h.id("docker-preview").props.onClick();
      assert.deepEqual(
        x.calls.filter((c) => c.path.startsWith("docker/")).map((c) => c.path),
        [
          "docker/status",
          "docker/inspect",
          "docker/preview",
          "docker/execute",
          "docker/receipt",
          "docker/inspect",
        ],
      );
      ready = true;
      const verify = x.h
        .nodes()
        .find(
          (n) => n.type === "button" && text(n) === "Check original receipt",
        );
      assert.ok(verify);
      await click(verify);
      await until(() => !root.mutations.unknown);
      assert.equal(root.dockerRecoveries.value.length, 0);
      assert.equal(
        x.calls.filter((c) => c.path === "docker/execute").length,
        1,
      );
    },
  );
}

async function readDockerHistory(x: ReturnType<typeof setup>) {
  const refresh = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Refresh status");
  assert.ok(refresh);
  await click(refresh);
  await flush();
}

function runningStartStatus() {
  const before = copy(wire.startReceipt);
  before.job.status = "running";
  delete before.after;
  return { ...copy(wire.configured), version: 1, receipts: [before] };
}

test("Docker reload while a job runs blocks duplicate preview until fresh status confirms the original", async (t) => {
  const options = { status: runningStartStatus() };
  const x = setup(t, options);
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  await readDockerHistory(x);
  await click(x.h.id("docker-inspect"));
  assert.equal(
    x.h.id("docker-preview").props.disabled,
    true,
    "running receipt did not fence duplicate action",
  );
  await x.h.id("docker-preview").props.onClick();
  const row = "docker-history-" + wire.startReceipt.job.id;
  assert.ok(text(x.h.id(row)).includes(messages.en.running));
  assert.ok(text(x.h.id(row)).includes(wire.startReceipt.before.containerId));
  assert.equal(x.root().dockerRecoveries.value.length, 0);
  options.status.receipts = [wire.startReceipt];
  await readDockerHistory(x);
  assert.ok(text(x.h.id(row)).includes(messages.en.succeeded));
  assert.ok(x.h.id("docker-preview").props.disabled);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "docker-observation"),
    false,
  );
  assert.deepEqual(
    x.calls.filter((c) => c.path.startsWith("docker/")).map((c) => c.path),
    ["docker/status", "docker/inspect", "docker/status"],
  );
});

test("Docker reloaded running job cannot be replaced by a changed container or missing receipt", async (t) => {
  const options = { status: runningStartStatus() };
  const x = setup(t, options);
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  await readDockerHistory(x);
  const changed = copy(wire.startReceipt);
  changed.before.containerId = changed.after.containerId = "9".repeat(64);
  for (const receipts of [[changed], []]) {
    options.status.receipts = receipts;
    await readDockerHistory(x);
    assert.ok(x.h.id("docker-error"));
    assert.ok(x.h.id("docker-inspect").props.disabled);
    assert.ok(
      !x.h
        .nodes()
        .some(
          (n) => n.props.id === "docker-history-" + wire.startReceipt.job.id,
        ),
    );
  }
  options.status.receipts = [wire.startReceipt];
  await readDockerHistory(x);
  assert.ok(
    text(x.h.id("docker-history-" + wire.startReceipt.job.id)).includes(
      messages.en.succeeded,
    ),
  );
  assert.equal(
    x.calls.filter(
      (c) => c.path.startsWith("docker/") && c.path !== "docker/status",
    ).length,
    0,
  );
});

test("Docker restart-locked owner can read completed history, but replacement session cannot inherit it", async (t) => {
  const options = { status: wire.restartLocked };
  const x = setup(t, options);
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  await readDockerHistory(x);
  const row = "docker-history-" + wire.stopReceipt.job.id;
  assert.ok(text(x.h.id(row)).includes(messages.en.succeeded));
  assert.ok(x.h.id("docker-durable-unknown-" + wire.unknownReceipt.job.id));
  assert.equal(x.root().dockerRecoveries.value.length, 0);
  options.status = wire.defaultOff;
  x.state.sessionStamp = "9".repeat(64);
  x.state.ownerStamp = "c".repeat(64);
  x.root().publishState(copy(x.state));
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.props.id === row));
  assert.equal(
    x.calls.filter(
      (c) => c.path.startsWith("docker/") && c.path !== "docker/status",
    ).length,
    0,
  );
});

test("Docker running history hands off to exact unknown without creating browser evidence", async (t) => {
  const running = copy(wire.blocked);
  running.blocked = false;
  const job = running.receipts.find(
    (r: any) => r.job.id === wire.unknownReceipt.job.id,
  ).job;
  job.status = "running";
  delete job.code;
  const options = { status: running };
  const x = setup(t, options);
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  await readDockerHistory(x);
  assert.ok(
    text(x.h.id("docker-history-" + job.id)).includes(messages.en.running),
  );
  options.status = wire.blocked;
  await readDockerHistory(x);
  assert.ok(x.h.id("docker-durable-unknown-" + job.id));
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "docker-history-" + job.id),
  );
  assert.equal(x.root().dockerRecoveries.value.length, 0);
  assert.equal(
    x.calls.filter(
      (c) => c.path.startsWith("docker/") && c.path !== "docker/status",
    ).length,
    0,
  );
});

test("Docker fresh history rejects another actor and future configuration evidence", async (t) => {
  const options = { status: runningStartStatus() };
  const x = setup(t, options);
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-docker"));
  for (const change of [
    { actor: "e".repeat(64) },
    { version: x.state.version + 1 },
  ]) {
    options.status = runningStartStatus();
    Object.assign(options.status.receipts[0].job, change);
    await readDockerHistory(x);
    assert.ok(x.h.id("docker-error"));
    assert.ok(
      !x.h
        .nodes()
        .some(
          (n) => n.props.id === "docker-history-" + wire.startReceipt.job.id,
        ),
    );
  }
  options.status = {
    ...wire.defaultOff,
    version: 1,
    receipts: [wire.failedReceipt],
  };
  await readDockerHistory(x);
  assert.ok(
    text(x.h.id("docker-history-" + wire.failedReceipt.job.id)).includes(
      messages.en.failed,
    ),
  );
  assert.equal(x.root().dockerRecoveries.value.length, 0);
});
