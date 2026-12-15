import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";

const owner = "a".repeat(64),
  session = "b".repeat(64);
const approved = {
  service: "service-A",
  otherService: "service-B",
  digest: "d".repeat(64),
  version: 1,
  port: 18443,
};
const token = "P".repeat(26);

function reply(body: string) {
  return new Response(body, {
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(body)),
    },
  });
}

function setup(
  t: TestContext,
  status: string,
  origin = "https://127.0.0.1:8443",
  service = approved.service,
  override: Partial<
    Record<"GET" | "preview" | "receipt", Record<string, unknown>>
  > = {},
  pending?: Promise<Response>,
  reads: (Response | Error | Promise<Response>)[] = [],
) {
  const calls: RequestInit[] = [];
  const h = harness(
    async () => {
      throw Error("unexpected generic API");
    },
    undefined,
    {
      origin,
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          assert.equal(path, "/api/frp-peer/managed-stcp");
          assert.equal(r.redirect, "error");
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            owner,
          );
          calls.push(r);
          if (r.method === "GET" && reads.length) {
            const read = reads.shift()!;
            if (read instanceof Error) throw read;
            return read;
          }
          const body = JSON.parse(String(r.body ?? "{}"));
          const value =
            r.method === "GET"
              ? { ...approved, status }
              : body.confirm
                ? { ...approved, status: "retired", version: 2 }
                : { ...approved, status: "preview", preview: token, service };
          const phase =
            r.method === "GET" ? "GET" : body.confirm ? "receipt" : "preview";
          if (phase === "receipt" && pending) return pending;
          const {
            status: nextStatus,
            service: target,
            otherService,
            digest,
            version,
            port,
            ...extra
          } = { ...value, ...override[phase] };
          return reply(
            JSON.stringify({
              status: nextStatus,
              service: target,
              otherService,
              digest,
              version,
              port,
              ...extra,
            }),
          );
        },
      },
    },
  );
  let mounted = h.mount("FRPManagedSTCPPanel.vue", {
    locale: "en",
    owner,
    session,
  });
  t.after(() => mounted.app.unmount());
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  function remount() {
    mounted.app.unmount();
    mounted = h.mount("FRPManagedSTCPPanel.vue", {
      locale: "en",
      owner,
      session,
    });
    return mounted.props;
  }
  return { h, calls, has, props: mounted.props, remount };
}

test("a bound listener only allows the approved target after a separate review", async (t) => {
  const { h, calls, has } = setup(t, "bound");
  await flush();
  assert.equal(calls.length, 1);
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), true);
  assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action: "retire" });
  await click(h.id("stcp-confirm"));
  assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
    action: "retire",
    confirm: true,
    preview: token,
  });
  assert.equal(has("stcp-confirm"), false);
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-result"), true);
});
test("not an approved native listener: no controls and no mutation", async (t) => {
  const { calls, has } = setup(t, "bound", "https://management.test");
  await flush();
  assert.equal(calls.length, 0);
  assert.equal(has("stcp-review"), false);
});
test("a different returned target cannot be confirmed", async (t) => {
  const { h, has, calls } = setup(t, "bound", undefined, "service-B");
  await flush();
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), false);
  assert.equal(calls.length, 2);
});
test("hiding or replacing a session drops the prior confirmation", async (t) => {
  const { h, calls, has, props } = setup(t, "bound");
  await flush();
  await click(h.id("stcp-review"));
  h.setVisibility("hidden");
  h.setVisibility("visible");
  await flush();
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  props.session = "c".repeat(64);
  await flush();
  assert.equal(has("stcp-confirm"), false);
  assert.equal(
    calls.filter((r) => r.body && JSON.parse(String(r.body)).confirm).length,
    0,
  );
});
for (const [status, action] of [
  ["new", "enroll"],
  ["enrolled", "start"],
  ["resume", "start"],
  ["recorded", ""],
  ["unconfirmed", ""],
  ["stopped", ""],
]) {
  test("only the reviewed next action for " + status, async (t) => {
    const { h, has, calls } = setup(
      t,
      status!,
      undefined,
      undefined,
      status === "resume"
        ? { GET: { version: 2 }, preview: { version: 2 } }
        : {},
    );
    await flush();
    assert.equal(has("stcp-review"), !!action);
    if (action) {
      await click(h.id("stcp-review"));
      assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action });
      await click(h.id("stcp-cancel"));
      assert.equal(calls.length, 2);
    } else assert.equal(calls.length, 1);
  });
}

test("owner can compare the approved pair and exact config after restart, without contacting either proxy", async (t) => {
  const { h, calls, props } = setup(t, "resume", undefined, undefined, {
    GET: { version: 2 },
  });
  const { locales } = await import("../src/preferences.ts");
  for (const locale of locales) {
    props.locale = locale;
    await flush();
    assert.equal(h.id("stcp-target").text, approved.service);
    assert.equal(h.id("stcp-other").text, approved.otherService);
    assert.equal(h.id("stcp-digest").text, approved.digest);
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.method, "GET");
});
for (const [phase, change] of [
  ["GET", { otherService: approved.service }],
  ["GET", { digest: null }],
  ["preview", { otherService: "another-service" }],
  ["preview", { digest: "e".repeat(64) }],
  ["receipt", { otherService: "another-service" }],
  ["receipt", { digest: "e".repeat(64) }],
] as const) {
  test(
    phase +
      ": no confirmation or success with a changed " +
      Object.keys(change)[0],
    async (t) => {
      const { h, calls, has } = setup(t, "bound", undefined, undefined, {
        [phase]: change,
      });
      await flush();
      if (phase !== "GET") await click(h.id("stcp-review"));
      if (phase === "receipt") await click(h.id("stcp-confirm"));
      assert.equal(has("stcp-confirm"), false);
      assert.equal(has("stcp-review"), false);
      if (phase !== "GET")
        assert.match(h.id("stcp-result").text ?? "", /unconfirmed/i);
      assert.equal(
        calls.length,
        phase === "GET" ? 1 : phase === "preview" ? 2 : 3,
      );
    },
  );
}

for (const [status, receipt, version, more] of [
  ["new", "enrolled", 1, true],
  ["enrolled", "bound", 1, true],
  ["resume", "bound", 2, false],
] as const) {
  test(
    status + ": an exact review and receipt preserve the pair scope",
    async (t) => {
      const { h, calls, has } = setup(t, status, undefined, undefined, {
        GET: { version },
        preview: { version },
        receipt: { status: receipt, version },
      });
      await flush();
      await click(h.id("stcp-review"));
      await click(h.id("stcp-confirm"));
      assert.equal(calls.length, 3);
      assert.equal(has("stcp-review"), more);
      assert.equal(h.id("stcp-target").text, approved.service);
      assert.equal(h.id("stcp-other").text, approved.otherService);
      assert.equal(h.id("stcp-digest").text, approved.digest);
      if (status === "resume")
        assert.match(h.id("stcp-result").text ?? "", /recorded/i);
    },
  );
}

const exact = JSON.stringify({
  status: "retired",
  service: approved.service,
  otherService: approved.otherService,
  digest: approved.digest,
  version: 2,
  port: approved.port,
});
for (const when of ["before", "during", "after"]) {
  test(
    "retirement reply " +
      when +
      " backgrounding survives only a matching foreground read",
    async (t) => {
      const read: Record<string, unknown> = {};
      const pending = Promise.withResolvers<Response>();
      const { h, calls, has } = setup(
        t,
        "bound",
        undefined,
        undefined,
        { GET: read },
        pending.promise,
      );
      await flush();
      await click(h.id("stcp-review"));
      const finished = click(h.id("stcp-confirm"));
      await flush();
      if (when === "before") {
        pending.resolve(reply(exact));
        await finished;
        assert.match(
          h.id("stcp-result").text!,
          /^Service retired and its old connections closed/,
        );
      }
      Object.assign(read, { status: "recorded", version: 2 });
      h.setVisibility("hidden");
      await flush();
      assert.equal(has("stcp-target"), false);
      if (when !== "before") assert.equal(calls[2]?.signal?.aborted, false);
      if (when === "after") h.setVisibility("visible");
      assert.equal(calls.length, 3);
      if (when !== "before") {
        pending.resolve(reply(exact));
        await finished;
      }
      if (when !== "after") h.setVisibility("visible");
      await flush();
      assert.deepEqual(
        calls.map((r) => r.method),
        ["GET", "POST", "POST", "GET"],
      );
      assert.equal(has("stcp-review"), false);
      assert.match(
        h.id("stcp-result").text!,
        /^Service retired and its old connections closed/,
      );
      await click(h.id("stcp-read"));
      assert.match(
        h.id("stcp-result").text!,
        /^Service retired and its old connections closed/,
      );
      read.digest = "e".repeat(64);
      await click(h.id("stcp-read"));
      assert.doesNotMatch(
        h.id("stcp-result").text!,
        /^Service retired and its old connections closed/,
      );
    },
  );
}
for (const scenario of ["version", "pair", "not-exact", "session", "failed"]) {
  test("foreground cannot infer a drain receipt: " + scenario, async (t) => {
    const read: Record<string, unknown> = {};
    const pending = Promise.withResolvers<Response>();
    const { h, calls, has, props } = setup(
      t,
      "bound",
      undefined,
      undefined,
      { GET: read },
      pending.promise,
    );
    await flush();
    await click(h.id("stcp-review"));
    const finished = click(h.id("stcp-confirm"));
    await flush();
    h.setVisibility("hidden");
    Object.assign(read, {
      status: "recorded",
      version: scenario === "version" ? 3 : 2,
    });
    if (scenario === "pair") read.otherService = "replacement";
    if (scenario === "session") {
      props.session = "c".repeat(64);
      await flush();
      assert.equal(calls[2]?.signal?.aborted, true);
      props.session = session;
    }
    if (scenario === "failed") pending.reject(Error("reply lost"));
    else
      pending.resolve(
        reply(
          scenario === "not-exact"
            ? exact.replace("{", '{"status":"unconfirmed",')
            : exact,
        ),
      );
    await finished;
    h.setVisibility("visible");
    await flush();
    assert.equal(has("stcp-review"), false);
    assert.match(h.id("stcp-result").text!, /recorded/i);
    assert.deepEqual(
      calls.map((r) => r.method),
      ["GET", "POST", "POST", "GET"],
    );
  });
}

for (const scenario of [
  "lost",
  "reload",
  "other",
  "revision",
  "extra",
  "ledger",
  "resume",
]) {
  test("same-run retirement receipt readback: " + scenario, async (t) => {
    const read: Record<string, unknown> = {};
    const pending = Promise.withResolvers<Response>();
    const receipt = JSON.parse(exact);
    if (scenario === "other") receipt.otherService = "new-B";
    if (scenario === "revision") receipt.version++;
    if (scenario === "extra") receipt.preview = token;
    const snapshot = {
      status: scenario === "resume" ? "resume" : "recorded",
      version: 2,
      ...(scenario === "ledger" ? {} : { receipt }),
    };
    if (scenario !== "lost") Object.assign(read, snapshot);
    const { h, calls, has } = setup(
      t,
      "bound",
      undefined,
      undefined,
      { GET: read },
      pending.promise,
    );
    if (scenario === "lost") {
      await flush();
      await click(h.id("stcp-review"));
      const done = click(h.id("stcp-confirm"));
      await flush();
      pending.reject(Error("HTTP response lost"));
      await done;
      assert.match(h.id("stcp-result").text!, /unconfirmed/i);
    }
    if (scenario === "lost") Object.assign(read, snapshot);
    if (scenario === "lost") await click(h.id("stcp-read"));
    await flush();
    assert.equal(
      has("stcp-result") &&
        /^Service retired and its old connections closed/.test(
          h.id("stcp-result").text!,
        ),
      scenario === "lost" || scenario === "reload",
    );
    assert.equal(has("stcp-confirm"), false);
    assert.deepEqual(
      calls.map((r) => r.method),
      scenario === "lost" ? ["GET", "POST", "POST", "GET"] : ["GET"],
    );
  });
}

function refusedRead(status = 409, code = "frp_managed_control_refused") {
  const raw = JSON.stringify({ code });
  return new Response(raw, {
    status,
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(raw)),
    },
  });
}

test("a managed owner conflict can be reread but cannot authorize a restart", async (t) => {
  const reads = [
    refusedRead(),
    reply(JSON.stringify({ ...approved, status: "stopped" })),
  ];
  const { h, calls, has } = setup(
    t,
    "resume",
    undefined,
    undefined,
    {
      GET: { version: 2 },
      preview: { version: 2 },
    },
    undefined,
    reads,
  );
  await flush();
  assert.equal(has("stcp-read"), true);
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-target"), false);
  await click(h.id("stcp-read"));
  assert.match(h.id("stcp-result").text!, /stopped/i);
  assert.equal(has("stcp-review"), false);
  await click(h.id("stcp-read"));
  assert.match(h.id("stcp-review").text!, /resume/i);
  assert.equal(has("stcp-confirm"), false);
  assert.deepEqual(
    calls.map((c) => c.method),
    ["GET", "GET", "GET"],
  );
  await click(h.id("stcp-review"));
  assert.deepEqual(JSON.parse(String(calls[3]?.body)), { action: "start" });
  assert.equal(has("stcp-confirm"), true);
  await click(h.id("stcp-cancel"));
  assert.equal(calls.length, 4);
});

test("lost foreground read leaves only a manual GET after a dispatched retirement", async (t) => {
  const reads: (Response | Error)[] = [];
  const pending = Promise.withResolvers<Response>();
  const { h, has, calls } = setup(
    t,
    "bound",
    undefined,
    undefined,
    {},
    pending.promise,
    reads,
  );
  await flush();
  await click(h.id("stcp-review"));
  const done = click(h.id("stcp-confirm"));
  await flush();
  h.setVisibility("hidden");
  reads.push(new Error("offline"));
  h.setVisibility("visible");
  pending.resolve(reply(exact));
  await done;
  await flush();
  assert.equal(has("stcp-read"), true);
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-confirm"), false);
  assert.equal(has("stcp-target"), false);
  reads.push(
    reply(JSON.stringify({ ...approved, status: "recorded", version: 2 })),
  );
  await click(h.id("stcp-read"));
  assert.match(h.id("stcp-result").text!, /^Service retired/);
  assert.deepEqual(
    calls.map((c) => c.method),
    ["GET", "POST", "POST", "GET", "GET"],
  );
});

for (const status of [401, 403, 404, 409]) {
  test(
    "do not expose the last pair after a refused read " + status,
    async (t) => {
      const reads: Response[] = [];
      const { h, has, calls } = setup(
        t,
        "bound",
        undefined,
        undefined,
        {},
        undefined,
        reads,
      );
      await flush();
      reads.push(refusedRead(status, "other"));
      await click(h.id("stcp-read"));
      assert.equal(has("stcp-target"), false);
      assert.equal(has("stcp-read"), false);
      assert.equal(has("stcp-review"), false);
      assert.equal(calls.length, 2);
    },
  );
}
test("the recovery control does not follow the previous login", async (t) => {
  const { props, has, calls } = setup(
    t,
    "bound",
    undefined,
    undefined,
    {},
    undefined,
    [refusedRead()],
  );
  await flush();
  assert.equal(has("stcp-read"), true);
  props.session = "e".repeat(64);
  await flush();
  assert.equal(has("stcp-read"), false);
  assert.equal(calls.length, 1);
});

test("a denied retry forgets a successful receipt and never replays the POST", async (t) => {
  const reads: (Response | Error)[] = [];
  const read: Record<string, unknown> = {};
  const { h, has, calls } = setup(
    t,
    "bound",
    undefined,
    undefined,
    { GET: read },
    undefined,
    reads,
  );
  await flush();
  await click(h.id("stcp-review"));
  await click(h.id("stcp-confirm"));
  assert.match(h.id("stcp-result").text!, /^Service retired/);
  reads.push(new Error("offline"), refusedRead(403, "frp_visitor_forbidden"));
  await click(h.id("stcp-read"));
  assert.equal(has("stcp-digest"), false);
  await click(h.id("stcp-read"));
  assert.equal(has("stcp-read"), false);
  Object.assign(read, { status: "recorded", version: 2 });
  h.setVisibility("hidden");
  h.setVisibility("visible");
  await flush();
  assert.match(h.id("stcp-result").text!, /recorded/i);
  assert.deepEqual(
    calls.map((c) => c.method),
    ["GET", "POST", "POST", "GET", "GET", "GET"],
  );
});

for (const [status, version, after] of [
  ["enrolled", 1, "bound"],
  ["resume", 2, "recorded"],
  ["resume", 2, "stopped"],
  ["resume", 2, "lost"],
  ["resume", 2, "denied"],
  ["resume", 2, "timeout"],
  ["resume", 2, "logout"],
] as const) {
  test(
    status + ": foreground waits for dispatched start before " + after,
    async (t) => {
      const read = { status: String(status), version };
      const pending = Promise.withResolvers<Response>();
      const { h, calls, has, props } = setup(
        t,
        status,
        undefined,
        undefined,
        { GET: read, preview: { version } },
        pending.promise,
      );
      await flush();
      await click(h.id("stcp-review"));
      const timeout = new AbortController();
      const original = AbortSignal.timeout;
      if (after === "timeout") {
        t.mock.method(AbortSignal, "timeout", (ms: number) =>
          ms === 48000 ? timeout.signal : original.call(AbortSignal, ms),
        );
      }
      const finished = click(h.id("stcp-confirm"));
      await flush();
      assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
        action: "start",
        confirm: true,
        preview: token,
      });
      h.setVisibility("hidden");
      await flush();
      assert.equal(has("stcp-target"), false);
      assert.equal(calls[2]?.signal?.aborted, false);
      h.setVisibility("visible");
      await flush();
      assert.equal(calls.length, 3);
      assert.equal(has("stcp-review"), false);
      if (after === "logout") {
        props.session = "e".repeat(64);
        await flush();
        assert.equal(calls[2]?.signal?.aborted, true);
      }
      if (after === "timeout") {
        timeout.abort();
        assert.equal(calls[2]?.signal?.aborted, true);
      }
      const unknown = after === "lost" || after === "timeout";
      read.status = unknown ? "unconfirmed" : after;
      if (unknown) pending.reject(Error("offline"));
      else if (after === "denied") pending.resolve(refusedRead(403));
      else
        pending.resolve(
          reply(JSON.stringify({ ...approved, status: "bound", version })),
        );
      await finished;
      await flush();
      const gone = after === "logout" || after === "denied";
      assert.deepEqual(
        calls.map((r) => r.method),
        gone ? ["GET", "POST", "POST"] : ["GET", "POST", "POST", "GET"],
      );
      assert.equal(has("stcp-target"), !gone);
      assert.equal(has("stcp-confirm"), false);
      assert.equal(has("stcp-review"), after === "bound");
      if (!gone) {
        assert.match(
          h.id("stcp-result").text!,
          unknown ? /unconfirmed/i : new RegExp(after, "i"),
        );
      }
    },
  );
}

for (const second of [false, true]) {
  test(
    "resume review distinguishes the retired service from the eligible sibling: " +
      (second ? "second" : "first"),
    async (t) => {
      const pair = {
        service: second ? "media" : "files",
        otherService: second ? "files" : "media",
        version: 2,
      };
      const { h, has, calls, props } = setup(
        t,
        "resume",
        undefined,
        undefined,
        {
          GET: pair,
          preview: pair,
          receipt: { ...pair, status: "bound" },
        },
      );
      await flush();
      await click(h.id("stcp-review"));
      const { locales } = await import("../src/preferences.ts");
      const labels = {
        "zh-Hans": ["继续保持撤销", "可重新连接（尚未验证可达）"],
        "zh-Hant": ["繼續保持撤銷", "可重新連線（尚未驗證可達性）"],
        "lzh-Hant": ["仍撤之役", "可復接之役（未驗其通）"],
        en: [
          "Remains retired",
          "Eligible to reconnect (reachability not verified)",
        ],
        fr: ["Reste retiré", "Reconnexion autorisée (accès non vérifié)"],
        eo: ["Restas revokita", "Rekonekto permesata (atingeblo nekontrolita)"],
      };
      for (const locale of locales) {
        props.locale = locale;
        await flush();
        assert.equal(h.id("stcp-resume-retired-label").text, labels[locale][0]);
        assert.equal(
          h.id("stcp-resume-eligible-label").text,
          labels[locale][1],
        );
        assert.equal(h.id("stcp-resume-retired").text, pair.service);
        assert.equal(h.id("stcp-resume-eligible").text, pair.otherService);
      }
      assert.deepEqual(
        calls.map((c) => c.method),
        ["GET", "POST"],
      );
      await click(h.id("stcp-confirm"));
      assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
        action: "start",
        confirm: true,
        preview: token,
      });
      assert.equal(has("stcp-resume-eligible"), false);
      assert.equal(has("stcp-review"), false);
      assert.equal(calls.length, 3);
    },
  );
}

test("two recorded retirements offer no eligible service on resume", async (t) => {
  const { h, has, calls } = setup(t, "resume", undefined, undefined, {
    GET: { version: 3 },
    preview: { version: 3 },
  });
  await flush();
  await click(h.id("stcp-review"));
  assert.equal(h.id("stcp-resume-retired").text, approved.service);
  assert.equal(has("stcp-resume-eligible"), false);
  await click(h.id("stcp-cancel"));
  assert.equal(calls.length, 2);
});

for (const [phase, change] of [
  ["GET", { version: 1 }],
  ["GET", { version: 4 }],
  ["GET", { version: 2, extra: true }],
  ["preview", { version: 3 }],
  ["preview", { receipt: {} }],
  ["preview", { otherService: "replacement" }],
] as const) {
  test(
    "no resume selection from an inconsistent " +
      phase +
      " " +
      JSON.stringify(change),
    async (t) => {
      const { h, has, calls } = setup(t, "resume", undefined, undefined, {
        GET: { version: 2 },
        preview: { version: 2 },
        [phase]: Object.assign({ version: 2 }, change),
      });
      await flush();
      if (phase === "preview") await click(h.id("stcp-review"));
      assert.equal(has("stcp-resume-eligible"), false);
      assert.equal(has("stcp-confirm"), false);
      assert.equal(has("stcp-review"), false);
      assert.equal(calls.length, phase === "preview" ? 2 : 1);
    },
  );
}
test("changed resume review leaves a stale confirmation inert", async (t) => {
  const preview = { version: 2, otherService: approved.otherService };
  const { h, has, calls } = setup(t, "resume", undefined, undefined, {
    GET: { version: 2 },
    preview,
  });
  await flush();
  await click(h.id("stcp-review"));
  const old = h.id("stcp-confirm");
  await click(h.id("stcp-cancel"));
  preview.otherService = "replacement";
  await click(h.id("stcp-review"));
  assert.match(h.id("stcp-result").text ?? "", /unconfirmed/i);
  assert.equal(has("stcp-confirm"), false);
  await click(old);
  assert.deepEqual(
    calls.map((c) => c.method),
    ["GET", "POST", "POST"],
  );
  assert.ok(calls.slice(1).every((c) => !JSON.parse(String(c.body)).confirm));
});

for (const after of [
  "enrolled",
  "lost",
  "timeout",
  "denied",
  "session",
  "owner",
  "background",
] as const) {
  test(
    "initialization waits for the original confirmation: " + after,
    async (t) => {
      const pending = Promise.withResolvers<Response>();
      const read = { status: "new" };
      const { h, calls, has, props } = setup(
        t,
        "new",
        undefined,
        undefined,
        { GET: read },
        pending.promise,
      );
      await flush();
      await click(h.id("stcp-review"));
      const timeout = new AbortController();
      const original = AbortSignal.timeout;
      if (after === "timeout") {
        t.mock.method(AbortSignal, "timeout", (ms: number) =>
          ms === 48000 ? timeout.signal : original.call(AbortSignal, ms),
        );
      }
      const finished = click(h.id("stcp-confirm"));
      await flush();
      assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
        action: "enroll",
        confirm: true,
        preview: token,
      });
      h.setVisibility("hidden");
      await flush();
      assert.equal(has("stcp-target"), false);
      assert.equal(calls[2]?.signal?.aborted, false);
      if (after !== "background") {
        h.setVisibility("visible");
        await flush();
        assert.equal(calls.length, 3);
        assert.equal(has("stcp-review"), false);
      }
      if (after === "session" || after === "owner") {
        if (after === "session") props.session = "e".repeat(64);
        else props.owner = "c".repeat(64);
        await flush();
        assert.equal(calls[2]?.signal?.aborted, true);
      }
      if (after === "timeout") timeout.abort();
      const unknown = after === "lost" || after === "timeout";
      if (unknown) pending.reject(Error("offline"));
      else if (after === "denied") pending.resolve(refusedRead(403));
      else {
        read.status = "enrolled";
        pending.resolve(
          reply(JSON.stringify({ ...approved, status: read.status })),
        );
      }
      await finished;
      await flush();
      if (after === "background") {
        assert.equal(calls.length, 3);
        assert.equal(has("stcp-target"), false);
        h.setVisibility("visible");
        await flush();
      }
      const gone =
        after === "session" || after === "owner" || after === "denied";
      assert.deepEqual(
        calls.map((r) => r.method),
        gone ? ["GET", "POST", "POST"] : ["GET", "POST", "POST", "GET"],
      );
      assert.equal(has("stcp-confirm"), false);
      if (gone) {
        assert.equal(has("stcp-target"), false);
        return;
      }
      if (unknown) {
        assert.equal(has("stcp-review"), false);
        await click(h.id("stcp-read"));
        assert.equal(has("stcp-review"), false);
        read.status = "enrolled";
        await click(h.id("stcp-read"));
      }
      assert.match(h.id("stcp-review").text!, /start local listener/i);
      assert.equal(calls.filter((r) => r.method === "POST").length, 2);
      await click(h.id("stcp-review"));
      assert.deepEqual(JSON.parse(String(calls.at(-1)?.body)), {
        action: "start",
      });
    },
  );
}

test("initialization never enables start before the foreground read has resolved", async (t) => {
  const pending = Promise.withResolvers<Response>();
  const read = Promise.withResolvers<Response>();
  const reads: (Response | Error | Promise<Response>)[] = [];
  const { h, calls, has } = setup(
    t,
    "new",
    undefined,
    undefined,
    {},
    pending.promise,
    reads,
  );
  await flush();
  await click(h.id("stcp-review"));
  const original = h.id("stcp-confirm");
  const finished = click(original);
  await flush();
  h.setVisibility("hidden");
  h.setVisibility("visible");
  await flush();
  reads.push(read.promise);
  pending.resolve(reply(JSON.stringify({ ...approved, status: "enrolled" })));
  await finished;
  await flush();
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-confirm"), false);
  await click(original);
  assert.deepEqual(
    calls.map((r) => r.method),
    ["GET", "POST", "POST", "GET"],
  );
  read.resolve(reply(JSON.stringify({ ...approved, status: "enrolled" })));
  await flush();
  assert.match(h.id("stcp-review").text!, /start local listener/i);
  assert.equal(calls.length, 4);
});

for (const first of [
  "bound",
  "offline",
  "ledger",
  "conflict",
  "wrong pair",
  "wrong version",
] as const) {
  test(
    "reopening FRP after a dispatched retirement is read-only: " + first,
    async (t) => {
      const reads: (Response | Error)[] = [];
      const pending = Promise.withResolvers<Response>();
      const { h, calls, has, remount } = setup(
        t,
        "bound",
        undefined,
        undefined,
        {},
        pending.promise,
        reads,
      );
      await flush();
      await click(h.id("stcp-review"));
      const done = click(h.id("stcp-confirm"));
      await flush();
      const receipt = JSON.parse(exact);
      const ledger = { ...receipt, status: "recorded" };
      if (first === "offline") reads.push(Error("offline"));
      if (first === "ledger") reads.push(reply(JSON.stringify(ledger)));
      if (first === "conflict") reads.push(refusedRead());
      if (first === "wrong pair" || first === "wrong version") {
        const other = {
          ...receipt,
          ...(first === "wrong pair"
            ? { otherService: "third" }
            : { version: 3 }),
        };
        reads.push(
          reply(
            JSON.stringify({ ...other, status: "recorded", receipt: other }),
          ),
        );
      }
      remount();
      await flush();
      pending.resolve(reply(exact));
      await done;
      assert.equal(has("stcp-read"), true);
      assert.equal(has("stcp-review"), false);
      assert.equal(has("stcp-confirm"), false);
      assert.doesNotMatch(h.id("stcp-result").text!, /^Service retired/);
      await click(h.id("stcp-read"));
      assert.equal(has("stcp-review"), false);
      assert.match(h.id("stcp-result").text!, /unconfirmed/i);
      reads.push(reply(JSON.stringify({ ...ledger, receipt })));
      await click(h.id("stcp-read"));
      assert.match(h.id("stcp-result").text!, /^Service retired/);
      assert.deepEqual(
        calls.map((call) => call.method),
        ["GET", "POST", "POST", "GET", "GET", "GET"],
      );
    },
  );
}

for (const change of ["owner", "session"] as const) {
  test(
    "a retired-service intent cannot follow a different " + change,
    async (t) => {
      const pending = Promise.withResolvers<Response>();
      const { h, calls, has, remount } = setup(
        t,
        "bound",
        undefined,
        undefined,
        {},
        pending.promise,
      );
      await flush();
      await click(h.id("stcp-review"));
      const done = click(h.id("stcp-confirm"));
      await flush();
      const props = remount();
      await flush();
      assert.equal(has("stcp-review"), false);
      props[change] = "f".repeat(64);
      await flush();
      pending.resolve(reply(exact));
      await done;
      assert.equal(has("stcp-target"), false);
      assert.equal(has("stcp-read"), false);
      assert.equal(has("stcp-review"), false);
      assert.deepEqual(
        calls.map((call) => call.method),
        ["GET", "POST", "POST", "GET"],
      );
    },
  );
}

test("only a definite refusal of that retirement releases a new review", async (t) => {
  const pending = Promise.withResolvers<Response>();
  const { h, calls, has, remount } = setup(
    t,
    "bound",
    undefined,
    undefined,
    {},
    pending.promise,
  );
  await flush();
  await click(h.id("stcp-review"));
  const done = click(h.id("stcp-confirm"));
  pending.resolve(refusedRead());
  await done;
  remount();
  await flush();
  assert.equal(has("stcp-review"), true);
  assert.equal(has("stcp-confirm"), false);
  assert.deepEqual(
    calls.map((call) => call.method),
    ["GET", "POST", "POST", "GET"],
  );
});

test("an unrelated 409 after dispatch cannot release a second review", async (t) => {
  const pending = Promise.withResolvers<Response>();
  const { h, calls, has, remount } = setup(
    t,
    "bound",
    undefined,
    undefined,
    {},
    pending.promise,
  );
  await flush();
  await click(h.id("stcp-review"));
  const done = click(h.id("stcp-confirm"));
  pending.resolve(refusedRead(409, "other"));
  await done;
  remount();
  await flush();
  assert.equal(has("stcp-review"), false);
  assert.match(h.id("stcp-result").text!, /unconfirmed/i);
  assert.deepEqual(
    calls.map((call) => call.method),
    ["GET", "POST", "POST", "GET"],
  );
});

for (const outcome of [
  "stopped",
  "wrong generation",
  "wrong digest",
  "wrong sibling",
  "extra field",
  "resume",
] as const) {
  test("unconfirmed retirement after helper exit: " + outcome, async (t) => {
    const reads: Response[] = [];
    const pending = Promise.withResolvers<Response>();
    const { h, calls, has, remount } = setup(
      t,
      "bound",
      undefined,
      undefined,
      {},
      pending.promise,
      reads,
    );
    await flush();
    await click(h.id("stcp-review"));
    const done = click(h.id("stcp-confirm"));
    await flush();
    const stopped = { status: "stopped", ...approved };
    reads.push(
      reply(
        JSON.stringify({
          ...stopped,
          ...(outcome === "wrong generation" ? { version: 2 } : {}),
          ...(outcome === "wrong digest" ? { digest: "e".repeat(64) } : {}),
          ...(outcome === "wrong sibling" ? { otherService: "third" } : {}),
          ...(outcome === "extra field" ? { preview: token } : {}),
          ...(outcome === "resume" ? { status: "resume", version: 2 } : {}),
        }),
      ),
    );
    remount();
    await flush();
    pending.reject(Error("lost retirement response"));
    await done;
    const text = h.id("stcp-result").text!;
    assert.match(text, /unconfirmed/i);
    assert.equal(text.includes("Listener stopped."), outcome === "stopped");
    assert.equal(has("stcp-target"), outcome === "stopped");
    assert.equal(has("stcp-review"), false);
    assert.equal(has("stcp-confirm"), false);
    // No receipt was recovered. A subsequent bound read isn't a new grant.
    await click(h.id("stcp-read"));
    assert.equal(has("stcp-review"), false);
    assert.equal(has("stcp-target"), false);
    assert.doesNotMatch(h.id("stcp-result").text!, /stopped|Service retired/);
    assert.deepEqual(
      calls.map((r) => r.method),
      ["GET", "POST", "POST", "GET", "GET"],
    );
  });
}

for (const change of ["new token", "replacement pair"]) {
  for (const stale of ["confirm", "cancel"]) {
    test("retired STCP " + stale + " cannot act on " + change, async (t) => {
      const next = "Q".repeat(26);
      const GET = { ...approved };
      const preview = { ...approved, preview: token };
      const receipt = { ...approved, version: 2 };
      const { h, calls, has } = setup(t, "bound", undefined, undefined, {
        GET,
        preview,
        receipt,
      });
      await flush();
      await click(h.id("stcp-review"));
      const old = h.id("stcp-" + stale);
      await click(h.id("stcp-cancel"));
      if (change === "replacement pair") {
        const replacement = {
          service: "service-C",
          otherService: "service-D",
          digest: "e".repeat(64),
        };
        for (const row of [GET, preview, receipt])
          Object.assign(row, replacement);
        await click(h.id("stcp-read"));
      }
      preview.preview = next;
      await click(h.id("stcp-review"));
      assert.equal(h.id("stcp-target").text, GET.service);
      assert.equal(h.id("stcp-other").text, GET.otherService);
      assert.equal(h.id("stcp-digest").text, GET.digest);
      assert.ok(has("stcp-confirm"));
      const posts = () =>
        calls
          .filter((r) => r.method === "POST")
          .map((r) => JSON.parse(String(r.body)));
      await click(old);
      assert.deepEqual(posts(), [{ action: "retire" }, { action: "retire" }]);
      assert.ok(has("stcp-confirm"));
      await click(h.id("stcp-confirm"));
      assert.deepEqual(posts(), [
        { action: "retire" },
        { action: "retire" },
        { action: "retire", confirm: true, preview: next },
      ]);
      assert.match(h.id("stcp-result").text ?? "", /old connections closed/);
      assert.equal(h.id("stcp-target").text, GET.service);
      assert.equal(h.id("stcp-other").text, GET.otherService);
    });
  }
}

for (const status of ["bound", "new"]) {
  for (const outcome of [
    "refused",
    "offline",
    "other",
    "lost",
    "timeout",
    "logout",
  ]) {
    test(status + ": hidden reply: " + outcome, async (t) => {
      const pending = Promise.withResolvers<Response>();
      const read = Promise.withResolvers<Response>();
      const reads: Promise<Response>[] = [];
      const { h, calls, has, props } = setup(
        t,
        status,
        undefined,
        undefined,
        {},
        pending.promise,
        reads,
      );
      await flush();
      await click(h.id("stcp-review"));
      const timeout = new AbortController();
      const original = AbortSignal.timeout;
      if (outcome === "timeout")
        t.mock.method(AbortSignal, "timeout", (ms: number) =>
          ms === 48000 ? timeout.signal : original.call(AbortSignal, ms),
        );
      const finished = click(h.id("stcp-confirm"));
      await flush();
      h.setVisibility("hidden");
      await flush();
      if (outcome === "timeout") timeout.abort();
      if (outcome === "logout") props.session = "f".repeat(64);
      if (outcome === "lost") pending.reject(Error("offline"));
      else if (outcome === "other") pending.resolve(refusedRead(409, "other"));
      else pending.resolve(refusedRead());
      await finished;
      await flush();
      assert.equal(calls.length, 3);
      assert.equal(has("stcp-read"), false);
      assert.equal(has("stcp-target"), false);
      reads.push(read.promise);
      h.setVisibility("visible");
      await flush();
      assert.equal(has("stcp-review"), false);
      if (outcome === "logout") {
        assert.equal(calls.length, 3);
        return;
      }
      assert.deepEqual(
        calls.map((c) => c.method),
        ["GET", "POST", "POST", "GET"],
      );
      if (outcome === "offline") {
        read.reject(Error("status unavailable"));
        await flush();
        assert.equal(has("stcp-review"), false);
        assert.equal(has("stcp-read"), true);
        await click(h.id("stcp-read"));
        assert.equal(has("stcp-review"), true);
        assert.deepEqual(
          calls.map((c) => c.method),
          ["GET", "POST", "POST", "GET", "GET"],
        );
        return;
      }
      read.resolve(reply(JSON.stringify({ status, ...approved })));
      await flush();
      assert.equal(has("stcp-confirm"), false);
      assert.equal(has("stcp-review"), outcome === "refused");
      if (outcome !== "refused") {
        assert.equal(has("stcp-read"), true);
        return;
      }
      await click(h.id("stcp-review"));
      assert.deepEqual(JSON.parse(String(calls[4]?.body)), {
        action: status === "bound" ? "retire" : "enroll",
      });
      assert.equal(has("stcp-confirm"), true);
      await click(h.id("stcp-cancel"));
    });
  }
}

test("first transport loss permits only a manual reread before fresh sibling approval", async (t) => {
  const { h, calls, has } = setup(
    t,
    "resume",
    undefined,
    undefined,
    {
      GET: { version: 2 },
      preview: { version: 2 },
      receipt: { status: "bound", version: 2 },
    },
    undefined,
    [Error("offline"), Error("offline")],
  );
  await flush();
  for (const count of [1, 2]) {
    assert.equal(calls.length, count);
    assert.equal(has("stcp-target"), false);
    assert.equal(has("stcp-review"), false);
    assert.equal(has("stcp-confirm"), false);
    assert.equal(has("stcp-read"), true);
    await click(h.id("stcp-read"));
  }
  assert.deepEqual(
    calls.map((c) => c.method),
    ["GET", "GET", "GET"],
  );
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  assert.equal(h.id("stcp-resume-retired").text, approved.service);
  assert.equal(h.id("stcp-resume-eligible").text, approved.otherService);
  assert.deepEqual(JSON.parse(String(calls[3]?.body)), { action: "start" });
  await click(h.id("stcp-confirm"));
  assert.deepEqual(JSON.parse(String(calls[4]?.body)), {
    action: "start",
    confirm: true,
    preview: token,
  });
  assert.equal(calls.length, 5);
  assert.equal(has("stcp-review"), false);
});

for (const code of [401, 403, 404, 409, 500, 200]) {
  test(
    "first transport retry stops after a denial or invalid response: " + code,
    async (t) => {
      const { h, has, calls } = setup(
        t,
        "resume",
        undefined,
        undefined,
        {},
        undefined,
        [Error("offline"), refusedRead(code, "other")],
      );
      await flush();
      await click(h.id("stcp-read"));
      assert.equal(has("stcp-read"), false);
      assert.equal(has("stcp-target"), false);
      assert.equal(has("stcp-review"), false);
      assert.deepEqual(
        calls.map((c) => c.method),
        ["GET", "GET"],
      );
    },
  );
}

test("late initial transport failure cannot follow the owner into a new session", async (t) => {
  const pending = Promise.withResolvers<Response>();
  const { props, calls, has } = setup(
    t,
    "resume",
    undefined,
    undefined,
    {},
    undefined,
    [pending.promise],
  );
  await flush();
  props.session = "e".repeat(64);
  await flush();
  pending.reject(Error("offline"));
  await flush();
  assert.equal(has("stcp-read"), false);
  assert.equal(has("stcp-review"), false);
  assert.equal(calls.length, 1);
});

for (const scenario of [
  "new",
  "offline",
  "wrong pair",
  "wrong revision",
  "wrong port",
  "wrong digest",
  "extra field",
  "mixed receipt",
  "late denial",
  "new login",
  "new owner",
  "identity change",
] as const) {
  test(
    "managed registration across dashboard remount: " + scenario,
    async (t) => {
      const pending = Promise.withResolvers<Response>();
      let actor = { owner, session, identityVersion: 3 };
      const calls: RequestInit[] = [];
      const response = (status: string, extra = {}) =>
        reply(JSON.stringify({ status, ...approved, ...extra }));
      const reads: (Response | Error)[] = [response("new")];
      const h = harness(
        async () => {
          throw Error("unexpected API");
        },
        undefined,
        {
          origin: "https://127.0.0.1:8443",
          components: ["./FRPManagedSTCPPanel.vue"],
          api: {
            managementHeaders: () => ({ "X-Happy-Session": actor.session }),
          },
          globals: {
            AbortSignal,
            fetch: async (path: string, request: RequestInit) => {
              assert.equal(path, "/api/frp-peer/managed-stcp");
              assert.equal(
                (request.headers as Record<string, string>)["X-Happy-Owner"],
                actor.owner,
              );
              calls.push(request);
              if (request.method === "GET") {
                const next = reads.shift();
                if (next instanceof Error) throw next;
                assert.ok(next);
                return next;
              }
              return JSON.parse(String(request.body)).confirm
                ? pending.promise
                : response("preview", { preview: token });
            },
          },
        },
      );
      const mount = () =>
        h.mount("FRPDashboard.vue", { locale: "en", ...actor });
      const has = (id: string) => h.nodes().some((n) => n.props.id === id);
      let view = mount();
      t.after(() => view.app.unmount());
      await flush();
      await click(h.id("stcp-review"));
      const old = h.id("stcp-confirm");
      const done = click(old);
      await flush();
      assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
        action: "enroll",
        preview: token,
        confirm: true,
      });
      if (scenario !== "late denial") {
        if (scenario === "mixed receipt") {
          pending.resolve(response("enrolled", { extra: true }));
        } else pending.reject(Error("lost"));
        await done;
        assert.equal(has("stcp-review"), false);
      }
      view.app.unmount();
      if (scenario === "new login")
        actor = { ...actor, session: "c".repeat(64) };
      if (scenario === "new owner")
        actor = { ...actor, owner: "e".repeat(64), session: "f".repeat(64) };
      if (scenario === "identity change")
        actor = { ...actor, identityVersion: 4 };
      reads.push(
        scenario === "offline"
          ? Error("unavailable")
          : scenario === "wrong pair"
            ? response("enrolled", { otherService: "service-C" })
            : scenario === "wrong revision"
              ? response("enrolled", { version: 2 })
              : scenario === "wrong port"
                ? response("enrolled", { port: approved.port + 1 })
                : scenario === "wrong digest"
                  ? response("enrolled", { digest: "0".repeat(63) + "a" })
                  : scenario === "extra field"
                    ? response("enrolled", { extra: true })
                    : response("new"),
      );
      view = mount();
      await flush();
      if (scenario === "late denial") {
        pending.resolve(refusedRead(403));
        await done;
      }
      assert.equal(has("stcp-confirm"), false);
      if (["new owner", "new login", "identity change"].includes(scenario)) {
        assert.equal(has("stcp-review"), true);
      } else {
        assert.equal(has("stcp-review"), false);
        assert.equal(has("stcp-target"), false);
        await click(old);
        reads.push(response("new"), response("enrolled"));
        await click(h.id("stcp-read"));
        assert.equal(has("stcp-review"), false);
        await click(h.id("stcp-read"));
        assert.match(h.id("stcp-review").text!, /start local listener/i);
      }
      assert.deepEqual(
        calls
          .filter((c) => c.method === "POST")
          .map((c) => JSON.parse(String(c.body))),
        [
          { action: "enroll" },
          { action: "enroll", preview: token, confirm: true },
        ],
      );
    },
  );
}
