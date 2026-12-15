import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, click } from "./auth-static-harness.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("certificate inventory narrows existing rows by alias or fingerprint and configured state", async (t) => {
  const services = [
    {
      name: "old-edge",
      kind: "certificate",
      enabled: false,
      certificateSHA256: "ab".repeat(32),
      listen: "",
      target: "",
    },
    {
      name: "edge",
      kind: "certificate",
      enabled: true,
      certificateSHA256: "cd".repeat(32),
      listen: "",
      target: "",
    },
    { name: "proxy", kind: "http", enabled: true, listen: "", target: "" },
  ];
  const paths: string[] = [];
  const h = harness(async (path) => {
    paths.push(path);
    throw Error("unexpected network");
  });
  const view = h.mount("CertificateView.vue", {
    state: {
      services,
      snapshots: [],
      version: 2,
      identityVersion: 1,
      sessionStamp: "first",
      ownerStamp: "owner",
    },
    locale: "en",
    active: true,
    blocked: false,
  });
  t.after(() => view.app.unmount());
  await flush();
  const rows = () =>
    h.id("certificate-inventory").children.flatMap(function walk(n): string[] {
      return n.type === "tr" && n.children[0]?.type === "td"
        ? [n.children[0].text ?? ""]
        : n.children.flatMap(walk);
    });
  assert.deepEqual(rows(), ["old-edge", "edge"]);
  const query = h.id("certificate-inventory-search"),
    status = h.id("certificate-inventory-configured");
  await set(query, "ABAB");
  assert.deepEqual(rows(), ["old-edge"]);
  await set(status, "enabled");
  assert.deepEqual(rows(), []);
  assert.ok(h.nodes().some((n) => n.text === messages.en.layoutNoResults));
  await set(query, "EDGE");
  assert.deepEqual(rows(), ["edge"]);
  for (const locale of localeKeys) {
    view.props.locale = locale;
    await flush();
    assert.equal(status.props.id, "certificate-inventory-configured");
    assert.deepEqual(rows(), ["edge"]);
  }
  assert.deepEqual(paths, []);
  view.props.state = { ...view.props.state, sessionStamp: "second" };
  await flush();
  assert.deepEqual(rows(), ["old-edge", "edge"]);
});

test("switching certificate aliases cannot reuse a historical restore selection from the old alias", async (t) => {
  const cert = (name: string, character: string) => ({
    name,
    kind: "certificate",
    enabled: true,
    certificateSHA256: character.repeat(64),
    certificatePEM: "owned fixture",
  });
  const a = cert("owned-a", "a"),
    b = cert("owned-b", "b");
  const calls: [string, unknown][] = [];
  const h = harness(async (path, body) => {
    calls.push([path, JSON.parse(JSON.stringify(body))]);
    throw Error("owned fixture only records the review request");
  });
  const view = h.mount("CertificateView.vue", {
    state: {
      services: [a, b],
      snapshots: [{ version: 3, services: [a, b] }],
      version: 4,
      identityVersion: 1,
      sessionStamp: "d".repeat(64),
      ownerStamp: "c".repeat(64),
      canWrite: true,
      writeBlocked: false,
      jobs: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    readStatus: "current",
  });
  t.after(() => view.app.unmount());
  await flush();
  const alias = h.id("certificate-selection"),
    revision = h.id("certificate-revision");
  const preview = () => {
    const button = revision.parent?.parent?.children.find(
      (n) => n.type === "button",
    );
    assert.ok(button);
    return button;
  };
  await set(alias, a.name);
  await set(revision, "3");
  assert.equal(
    preview().props.disabled,
    false,
    "explicit A revision was selected",
  );
  await set(alias, b.name);
  assert.equal(
    preview().props.disabled,
    true,
    "B must not inherit A's shared global revision",
  );
  await preview().props.onClick();
  await flush();
  assert.deepEqual(calls, []);
  await set(revision, "3");
  await click(preview());
  assert.deepEqual(calls, [
    ["certificates/restore-preview", { name: b.name, version: 3 }],
  ]);
});

function reader(t: test.TestContext) {
  const row = (name: string, byte: string) => ({
    name,
    kind: "certificate",
    enabled: true,
    certificateSHA256: byte.repeat(64),
  });
  const a = row("edge", "a"),
    b = row("backup", "b");
  const response = (selected = a) => ({
    name: selected.name,
    enabled: selected.enabled,
    version: 5,
    report: {
      sha256: selected.certificateSHA256,
      renewalWindow: { status: "due", startsAt: "2026-12-12T00:00:00Z" },
      hostnameStatus: "not_checked",
      chainStatus: "incomplete",
      currentlyValid: true,
      certificates: [
        {
          isCA: false,
          sha256: "e".repeat(64),
          dnsNames: ["edge.invalid"],
          ipAddresses: [],
          notBefore: "2026-11-01T00:00:00Z",
          notAfter: "2027-01-01T00:00:00Z",
          timeStatus: "valid",
        },
      ],
    },
  });
  const calls: string[][] = [];
  let answer: () => unknown = response;
  let refresh = 0;
  const read = async (
    name: string,
    session: string,
    _signal: AbortSignal,
    hostname: string,
  ) => {
    calls.push([name, session, hostname]);
    return answer();
  };
  const h = harness(
    async (path) => {
      throw Error("unexpected " + path);
    },
    undefined,
    {
      components: ["./CertificateReport.vue"],
      api: { readComparedCertificate: read },
    },
  );
  const view = h.mount("CertificateView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    readStatus: "current",
    state: {
      version: 5,
      identityVersion: 1,
      ownerStamp: "c".repeat(64),
      sessionStamp: "d".repeat(64),
      services: [a, b],
      canWrite: false,
      writeBlocked: false,
      jobs: [],
      snapshots: [],
    },
    onRefresh: () => refresh++,
  });
  t.after(() => view.app.unmount());
  const displayed = () =>
    h
      .nodes()
      .some((n) => n.props["data-testid"] === "certificate-renewal-window");
  const inspect = () => click(h.id("certificate-inspect-edge"));
  return {
    h,
    view,
    a,
    b,
    response,
    calls,
    displayed,
    inspect,
    setAnswer: (fn: () => unknown) => (answer = fn),
    refresh: () => refresh,
  };
}

test("single inventory inspection reads only the selected row and verifies same-revision renewal metadata", async (t) => {
  const r = reader(t);
  await flush();
  assert.deepEqual(r.calls, []);
  await r.inspect();
  assert.equal(r.displayed(), true);
  assert.deepEqual(r.calls, [["edge", "d".repeat(64), ""]]);
  await set(r.h.id("certificate-hostname"), "edge.invalid");
  assert.equal(r.displayed(), false);
  r.setAnswer(() => ({
    ...r.response(),
    report: { ...r.response().report, hostnameStatus: "matched" },
  }));
  const form = r.h.id("certificate-selection").parent!.parent!;
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(r.calls[1], ["edge", "d".repeat(64), "edge.invalid"]);
  assert.equal(r.displayed(), true);
  for (const mismatch of [
    {
      ...r.response(),
      report: { ...r.response().report, hostnameStatus: "matched" },
    },
    { ...r.response(), name: r.b.name },
    { ...r.response(), enabled: false },
    { ...r.response(), version: 4 },
    { ...r.response(), report: r.response(r.b).report },
  ]) {
    r.setAnswer(() => mismatch);
    await r.inspect();
    assert.equal(r.displayed(), false);
  }
  assert.equal(r.refresh(), 5);
});

for (const change of [
  "alias",
  "owner",
  "hold",
  "same-version swap",
  "delete",
  "not current",
  "session",
  "hostname",
  "disabled",
  "inactive",
] as const) {
  test(
    "remove displayed and suppress late certificate inspection on " + change,
    async (t) => {
      const r = reader(t);
      await flush();
      const update = async () => {
        const props = r.view.props;
        if (change === "alias")
          await set(r.h.id("certificate-selection"), r.b.name);
        if (change === "hostname")
          await set(r.h.id("certificate-hostname"), "other.invalid");
        if (change === "inactive") props.active = false;
        if (change === "disabled")
          props.state.services = [{ ...r.a, enabled: false }, r.b];
        if (change === "hold") props.blocked = true;
        if (change === "owner") props.state.ownerStamp = "f".repeat(64);
        if (change === "session") props.state.sessionStamp = "f".repeat(64);
        if (change === "not current") props.readStatus = "stale";
        if (change === "delete") props.state.services = [r.b];
        if (change === "same-version swap")
          props.state.services = [
            { ...r.a, certificateSHA256: "f".repeat(64) },
            r.b,
          ];
        await flush();
      };
      await r.inspect();
      assert.equal(r.displayed(), true);
      await update();
      assert.equal(r.displayed(), false);
      r.view.props.state = {
        ...r.view.props.state,
        ownerStamp: "c".repeat(64),
        sessionStamp: "d".repeat(64),
        services: [r.a, r.b],
      };
      r.view.props.active = true;
      r.view.props.blocked = false;
      r.view.props.readStatus = "current";
      await flush();
      let resolve!: (x: unknown) => void;
      r.setAnswer(
        () =>
          new Promise((done) => {
            resolve = done;
          }),
      );
      const pending = r.inspect();
      await flush();
      assert.equal(typeof resolve, "function");
      await update();
      resolve(r.response());
      await pending;
      assert.equal(r.displayed(), false);
      assert.equal(r.refresh(), 0);
      assert.equal(r.calls.length, 2);
    },
  );
}

test("compare only the inspected first DER leaf with a complete tls-confirm line, entirely offline", async (t) => {
  const r = reader(t);
  r.view.props.state.services = [r.a];
  const response = r.response(),
    first = response.report.certificates[0];
  response.report.certificates.push({
    ...first,
    isCA: true,
    sha256: "f".repeat(64),
  });
  r.setAnswer(() => response);
  await flush();
  await r.inspect();
  const field = r.h.id("certificate-leaf-paste");
  const paste = field.props.onPaste;
  const output = () =>
    r.h.nodes().find((n) => n.props.id === "certificate-leaf-comparison");
  const line = "live-leaf-confirmed " + first.sha256;
  for (const [value, expected] of [
    [line + "\n", "match"],
    [line + "\r\n", "match"],
    [line, "match"],
    ["live-leaf-confirmed " + response.report.sha256, "different"],
    [
      "live-leaf-confirmed " + response.report.certificates[1].sha256,
      "different",
    ],
    ["staged-not-confirmed " + first.sha256, "invalid"],
    [first.sha256, "invalid"],
    [line + "\n" + line, "invalid"],
    [line + "\n\n", "invalid"],
    [" " + line, "invalid"],
    [line + "0", "invalid"],
    [line.toUpperCase(), "invalid"],
    ["", "invalid"],
  ]) {
    let prevented = false;
    paste({
      preventDefault() {
        prevented = true;
      },
      clipboardData: { getData: () => value },
    });
    await flush();
    assert.ok(prevented);
    assert.equal(output()?.props["data-result"], expected);
  }
  paste({ preventDefault() {}, clipboardData: { getData: () => line } });
  await flush();
  for (const locale of localeKeys) {
    r.view.props.locale = locale;
    await flush();
    assert.ok(output()?.text);
  }
  const target = { value: "edit" };
  field.props.onInput({ target });
  await flush();
  assert.equal(target.value, "");
  assert.equal(output(), undefined);
  paste({ preventDefault() {}, clipboardData: { getData: () => line } });
  await flush();
  await click(r.h.id("certificate-leaf-clear"));
  assert.equal(output(), undefined);
  await r.inspect();
  paste({ preventDefault() {}, clipboardData: { getData: () => line } });
  await flush();
  assert.equal(
    output(),
    undefined,
    "a detached paste cannot attach to a fresh inspection",
  );
  first.isCA = true;
  await r.inspect();
  assert.equal(
    r.h.nodes().some((n) => n.props.id === "certificate-leaf-paste"),
    false,
  );
  assert.equal(
    r.calls.length,
    3,
    "only deliberate inventory inspections read anything",
  );
});

for (const cause of [
  "owner",
  "version",
  "session",
  "alias",
  "paused",
  "inactive",
] as const) {
  test("drop pasted leaf comparison on " + cause, async (t) => {
    const r = reader(t);
    await flush();
    await r.inspect();
    const paste = r.h.id("certificate-leaf-paste").props.onPaste;
    const event = {
      preventDefault() {},
      clipboardData: { getData: () => "live-leaf-confirmed " + "e".repeat(64) },
    };
    paste(event);
    await flush();
    assert.equal(
      r.h.id("certificate-leaf-comparison").props["data-result"],
      "match",
    );
    const p = r.view.props;
    if (cause === "owner") p.state.ownerStamp = "f".repeat(64);
    if (cause === "session") p.state.sessionStamp = "f".repeat(64);
    if (cause === "version") p.state.version++;
    if (cause === "alias") await set(r.h.id("certificate-selection"), r.b.name);
    if (cause === "paused") p.blocked = true;
    if (cause === "inactive") p.active = false;
    await flush();
    paste(event);
    await flush();
    assert.equal(
      r.h.nodes().some((n) => n.props.id === "certificate-leaf-comparison"),
      false,
    );
    assert.equal(r.calls.length, 1);
  });
}

function pendingFile(t: test.TestContext, queue = false) {
  const calls: [string, unknown][] = [];
  let finish!: (bytes: ArrayBuffer) => void, resume!: () => void;
  let release!: () => void;
  const h = harness(
    async (path, body) => {
      calls.push([path, JSON.parse(JSON.stringify(body))]);
      if (path === "certificates/preview") {
        await new Promise<void>((done) => {
          release = done;
        });
        return {
          id: "fixture",
          version: 3,
          expires: "2030-01-01T00:00:00Z",
          after: {
            name: body.name,
            enabled: true,
            kind: "certificate",
            certificateSHA256: "b".repeat(64),
          },
        };
      }
      return {
        sha256: "b".repeat(64),
        certificates: [],
        currentlyValid: true,
        hostnameStatus: "not_checked",
        chainStatus: "incomplete",
      };
    },
    async (send, current) => {
      if (queue)
        await new Promise<void>((resolve) => {
          resume = resolve;
        });
      if (!current || current()) return send();
    },
  );
  const view = h.mount("CertificateView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    readStatus: "current",
    state: {
      services: [],
      snapshots: [],
      jobs: [],
      version: 3,
      identityVersion: 4,
      ownerStamp: "c".repeat(64),
      sessionStamp: "d".repeat(64),
      canWrite: true,
      writeBlocked: false,
    },
  });
  t.after(() => view.app.unmount());
  const pick = (name: string) =>
    h.id("certificate-file").props.onChange({
      target: {
        files: [
          {
            name,
            size: 3,
            arrayBuffer: () =>
              new Promise<ArrayBuffer>((resolve) => {
                finish = resolve;
              }),
          },
        ],
      },
    });
  const inspect = () => {
    const button = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.text === messages.en.certificateInspectFile,
      );
    assert.ok(button);
    return click(button);
  };
  const preview = () =>
    h
      .id("certificate-file")
      .parent!.parent!.props.onSubmit({ preventDefault() {} });
  return {
    h,
    view,
    pick,
    inspect,
    preview,
    calls,
    finish: () => finish(new Uint8Array([65, 66, 67]).buffer),
    resume: () => resume(),
    release: () => release(),
    shown: () =>
      h.nodes().some((n) => n.props.id === "certificate-inspection-result"),
  };
}

for (const change of [
  "file",
  "hostname",
  "format",
  "inactive",
  "blocked",
  "owner",
  "session",
  "stale",
]) {
  test(
    "file certificate check never sends a superseded read: " + change,
    async (t) => {
      const r = pendingFile(t);
      r.pick("old.pem");
      await flush();
      const pending = r.inspect();
      await flush();
      if (change === "file") r.pick("new.pem");
      if (change === "hostname")
        await set(r.h.id("certificate-file-hostname"), "other.invalid");
      if (change === "format") await set(r.h.id("certificate-format"), "der");
      if (change === "inactive") r.view.props.active = false;
      if (change === "blocked") r.view.props.blocked = true;
      if (change === "owner") r.view.props.state.ownerStamp = "e".repeat(64);
      if (change === "session")
        r.view.props.state.sessionStamp = "f".repeat(64);
      if (change === "stale") r.view.props.readStatus = "stale";
      await flush();
      r.finish();
      await pending;
      assert.deepEqual(r.calls, []);
      assert.equal(r.shown(), false);
    },
  );
}

for (const flow of ["inspect", "preview"] as const) {
  test(
    "queued public certificate " + flow + " cannot follow a change of owner",
    async (t) => {
      const r = pendingFile(t, true);
      await set(r.h.id("certificate-name"), "owned");
      r.pick("old.pem");
      await flush();
      const pending = r[flow]();
      await flush();
      r.finish();
      await flush();
      assert.deepEqual(r.calls, []);
      r.view.props.state.ownerStamp = "e".repeat(64);
      await flush();
      r.resume();
      await pending;
      assert.deepEqual(r.calls, []);
      assert.equal(r.shown(), false);
      await r.inspect();
      assert.deepEqual(r.calls, []);
    },
  );
}

test("public file inspection uses the selected DER and hostname once", async (t) => {
  const r = pendingFile(t);
  await set(r.h.id("certificate-format"), "der");
  await set(r.h.id("certificate-file-hostname"), "edge.invalid");
  r.pick("owned.der");
  await flush();
  const pending = r.inspect();
  await flush();
  r.finish();
  await pending;
  assert.deepEqual(r.calls, [
    ["certificates/inspect", { der: "QUJD", hostname: "edge.invalid" }],
  ]);
  assert.equal(r.shown(), true);
});

for (const update of ["none", "owner", "inactive", "write permission"]) {
  test(
    "public file preview respects parent pending echo and late " + update,
    async (t) => {
      const r = pendingFile(t, true);
      r.view.props.onMutationState = (pending: boolean) => {
        r.view.props.blocked = pending;
      };
      await set(r.h.id("certificate-name"), "owned");
      r.pick("owned.pem");
      await flush();
      const pending = r.preview();
      await flush();
      r.finish();
      await flush();
      assert.equal(r.view.props.blocked, false);
      r.resume();
      await flush();
      assert.equal(r.view.props.blocked, true);
      assert.deepEqual(r.calls, [
        ["certificates/preview", { name: "owned", pem: "ABC", enabled: true }],
      ]);
      if (update === "owner") r.view.props.state.ownerStamp = "e".repeat(64);
      if (update === "inactive") r.view.props.active = false;
      if (update === "write permission") r.view.props.state.canWrite = false;
      await flush();
      r.release();
      await pending;
      await flush();
      assert.equal(r.view.props.blocked, false);
      assert.equal(
        r.h.nodes().some((n) => n.props.id === "certificate-review"),
        update === "none",
      );
      assert.equal(r.calls.length, 1);
    },
  );
}

for (const bad of [
  { status: "due", startsAt: "not-a-date" },
  { status: "due", startsAt: "2026-11-31T00:00:00Z" },
  { status: "renewed", startsAt: "2026-12-12T00:00:00Z" },
  { status: "due", startsAt: "2028-01-01T00:00:00Z" },
]) {
  test(
    "invalid optional renewal hint leaves the certificate readable: " +
      JSON.stringify(bad),
    async (t) => {
      const r = reader(t);
      await flush();
      r.setAnswer(() => ({
        ...r.response(),
        report: { ...r.response().report, renewalWindow: bad },
      }));
      await r.inspect();
      assert.equal(r.displayed(), false);
      assert.ok(r.h.id("certificate-inspection-result"));
      assert.ok(
        r.h.nodes().some((n) => n.text === messages.en.certificateTimeValid),
      );
      assert.equal(r.refresh(), 0);
      assert.equal(r.calls.length, 1);
      r.setAnswer(() => r.response());
      await r.inspect();
      assert.equal(r.displayed(), true);
      assert.equal(r.calls.length, 2);
    },
  );
}

test("invalid optional renewal status cannot disagree with its own UTC observation", async (t) => {
  const r = reader(t);
  await flush();
  for (const [observedAt, status, shown] of [
    ["2026-12-11T23:59:59.999999999Z", "upcoming", true],
    ["2026-12-11T23:59:59.999999999Z", "due", false],
    ["2026-12-12T00:00:00Z", "due", true],
    ["2026-12-12T00:00:00Z", "upcoming", false],
    ["2026-12-12T00:00:00.2Z", "due", true],
    ["2026-12-12T00:00:00.123456Z", "due", true],
    ["2027-01-01T00:00:00Z", "due", true],
    ["2027-01-01T00:00:00Z", "expired", false],
    ["2027-01-01T00:00:00.000000001Z", "expired", true],
    ["2027-01-01T00:00:00.000000001Z", "due", false],
    ["2026-10-09T00:00:00Z", "upcoming", false],
    ["not-an-instant", "due", false],
  ] as const) {
    const current = r.response();
    const leaf = current.report.certificates[0]!;
    const expired = observedAt.endsWith(".000000001Z");
    r.setAnswer(() => ({
      ...current,
      report: {
        ...current.report,
        observedAt,
        currentlyValid: !expired,
        certificates: [
          {
            ...leaf,
            notBefore: "2026-11-02T00:00:00Z",
            timeStatus: expired ? "expired" : "valid",
          },
        ],
        renewalWindow: { startsAt: "2026-12-12T00:00:00Z", status },
      },
    }));
    await r.inspect();
    assert.equal(r.displayed(), shown, observedAt + " " + status);
  }
  assert.equal(r.refresh(), 0);
});

test("a short leaf may legitimately open its renewal window exactly at expiry", async (t) => {
  const r = reader(t);
  await flush();
  const current = r.response();
  const end = "2026-12-12T00:00:00Z";
  r.setAnswer(() => ({
    ...current,
    report: {
      ...current.report,
      observedAt: end,
      certificates: [
        {
          ...current.report.certificates[0]!,
          notBefore: "2026-12-11T23:59:59Z",
          notAfter: end,
        },
      ],
    },
  }));
  await r.inspect();
  assert.equal(r.displayed(), true);
  assert.equal(r.refresh(), 0);
});
