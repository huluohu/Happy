/* eslint-disable @typescript-eslint/no-explicit-any -- Owned mounted transport fixture, not browser/daemon qualification. */
import { messages } from "../src/locales.ts";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set } from "./auth-static-harness.ts";
const golden = JSON.parse(
  readFileSync(new URL("./docker-go-golden.json", import.meta.url), "utf8"),
);
function setup(options: any = {}) {
  const calls: any[] = [],
    events: any[] = [],
    settled: any[] = [],
    mutationStates: any[] = [];
  const context = {
    sessionStamp: "1".repeat(64),
    ownerStamp: "2".repeat(64),
    identityVersion: golden.startReview.identityVersion,
    configVersion: golden.startReview.configVersion,
  };
  let current: any = context;
  let dispatched = false;
  const request = async (
    action: string,
    body: any,
    c: any,
    signal: any,
    hook: any,
  ) => {
    calls.push({ action, body, c });
    if (action === "status") {
      if (options.statusWait) await options.statusWait();
      if (options.statusFail) throw Error("status unavailable");
      return options.off
        ? golden.defaultOff
        : (options.statusReply ?? golden.configured);
    }
    if (action === "inspect") return options.inspectReply ?? golden.snapshot;
    if (action === "stats") return options.statsReply?.(body, signal);
    if (action === "preview") {
      if (options.previewWait) await options.previewWait();
      return {
        ...(options.previewReply ?? golden.startReview),
        expires: new Date(Date.now() + 60000).toISOString(),
      };
    }
    if (action === "execute") {
      if (options.beforeDispatch) await options.beforeDispatch();
      hook?.();
      dispatched = true;
      if (options.afterDispatch) await options.afterDispatch();
      if (options.fail) throw Error("outcome_unknown");
      return options.executeReply ?? golden.startExecute;
    }
    if (action === "receipt") {
      if (options.receiptFail) throw Error("unauthorized");
      return options.receiptReply ?? golden.startReceipt;
    }
    if (action === "cancel") return options.cancelReply ?? { cancelled: true };
    throw Error(action);
  };
  const host = harness(
    async () => {
      throw Error("no generic API");
    },
    undefined,
    {
      randomUUID: () => "12345678-1234-4234-8234-123456789abc",
      components: ["./ApprovalReview.vue"],
      globals: options.clock,
    },
  );
  const view = host.mount("DockerManagement.vue", {
    locale: "en",
    active: true,
    canManage: true,
    externallyBlocked: false,
    context,
    currentContext: () => current,
    authorityContext: options.authority ? () => current : undefined,
    request,
    recoveries: [],
    jobs: [],
    onUnresolved: (v: any) => events.push(v),
    onMutationState: (...v: any[]) => mutationStates.push(v),
    onSettled: (...v: any[]) => settled.push(v),
  });
  return {
    host,
    view,
    calls,
    events,
    settled,
    mutationStates,
    setCurrent: (c: any) => {
      current = c;
    },
    context,
    get dispatched() {
      return dispatched;
    },
  };
}
async function prepare(x: any) {
  await flush();
  await x.host.id("docker-inspect").props.onClick();
  await flush();
  await x.host.id("docker-preview").props.onClick();
  await flush();
}
async function execute(x: any) {
  const review = x.host.id("docker-review");
  assert.ok(review);
  const button = x.host
    .nodes()
    .find(
      (n: any) =>
        n.type === "button" &&
        (n.text === messages.en.execute ||
          n.children.some((c: any) => c.text === messages.en.execute)),
    );
  assert.ok(button);
  await button.props.onClick();
  await flush();
}
test("Docker mounted default off never exposes actionable target", async () => {
  const x = setup({ off: true });
  try {
    await flush();
    assert.equal(
      x.host.nodes().find((n: any) => n.props.id === "docker-inspect"),
      undefined,
    );
    assert.equal(x.calls.length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("Docker explicit inspect and review then separate original receipt settle", async () => {
  const x = setup();
  try {
    await prepare(x);
    assert.equal(
      x.calls.some((c: any) => c.action === "execute"),
      false,
    );
    await execute(x);
    assert.equal(x.events.length, 2);
    assert.equal(x.settled.length, 1);
    assert.deepEqual(
      x.calls.map((c: any) => c.action),
      ["status", "inspect", "preview", "execute", "receipt"],
    );
    assert.equal(JSON.stringify(x.events).includes("key"), false);
  } finally {
    x.view.app.unmount();
  }
});
test("Docker dispatched missing receipt retains original unknown", async () => {
  const x = setup({ receiptFail: true });
  try {
    await prepare(x);
    await execute(x);
    assert.equal(x.settled.length, 0);
    assert.equal(x.events.at(-1).length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("Docker queued owner change prevents dispatch and does not create unknown", async () => {
  const x: any = setup({
    beforeDispatch: async () =>
      x.setCurrent({ ...x.context, ownerStamp: "3".repeat(64) }),
  });
  try {
    await prepare(x);
    await execute(x);
    assert.equal(x.dispatched, false);
    assert.equal(x.events.length, 0);
    assert.equal(x.settled.length, 0);
  } finally {
    x.view.app.unmount();
  }
});
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}
test("Docker cancellation before actual queue dispatch creates no capsule", async () => {
  const d = deferred(),
    x = setup({ beforeDispatch: () => d.promise });
  try {
    await prepare(x);
    const p = execute(x);
    await flush();
    await x.host.id("docker-cancel-pending").props.onClick();
    d.resolve();
    await p;
    assert.equal(x.dispatched, false);
    assert.equal(x.events.length, 0);
  } finally {
    d.resolve();
    x.view.app.unmount();
  }
});
test("Docker cancellation after actual dispatch preserves original capsule and suppresses late reply", async () => {
  const d = deferred(),
    x = setup({ afterDispatch: () => d.promise });
  try {
    await prepare(x);
    const p = execute(x);
    await flush();
    assert.equal(x.events.length, 1);
    await x.host.id("docker-cancel-pending").props.onClick();
    d.resolve();
    await p;
    assert.equal(x.events.length, 1);
    assert.equal(x.settled.length, 0);
    assert.equal(x.calls.filter((c: any) => c.action === "receipt").length, 0);
  } finally {
    d.resolve();
    x.view.app.unmount();
  }
});
test("Docker late session replacement cannot settle previous execute", async () => {
  const x: any = setup({
    afterDispatch: async () =>
      x.setCurrent({ ...x.context, sessionStamp: "4".repeat(64) }),
  });
  try {
    await prepare(x);
    await execute(x);
    assert.equal(x.events.length, 1);
    assert.equal(x.settled.length, 0);
  } finally {
    x.view.app.unmount();
  }
});
test("Docker wrong receipt and unknown receipt cannot settle original capsule", async () => {
  for (const receiptReply of [
    golden.unknownReceipt,
    {
      ...golden.startReceipt,
      job: { ...golden.startReceipt.job, digest: "5".repeat(64) },
    },
  ]) {
    const x = setup({ receiptReply });
    try {
      await prepare(x);
      await execute(x);
      assert.equal(x.settled.length, 0);
      assert.equal(x.events.at(-1).length, 1);
    } finally {
      x.view.app.unmount();
    }
  }
});
test("Docker external lock checked at actual dispatch", async () => {
  const x: any = setup({
    beforeDispatch: async () => {
      x.view.props.externallyBlocked = true;
    },
  });
  try {
    await prepare(x);
    await execute(x);
    assert.equal(x.dispatched, false);
    assert.equal(x.events.length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("Docker delayed review must not steal moved focus", async () => {
  const d = deferred(),
    x = setup({ previewWait: () => d.promise });
  try {
    await flush();
    await x.host.id("docker-inspect").props.onClick();
    await flush();
    const p = x.host.id("docker-preview").props.onClick();
    await flush();
    x.host.id("docker-target").focus();
    d.resolve();
    await p;
    await flush();
    assert.equal(x.host.focused, "docker-target");
  } finally {
    d.resolve();
    x.view.app.unmount();
  }
});

test("Docker malformed cancel does not discard review", async () => {
  const x = setup({ cancelReply: { cancelled: false } });
  try {
    await prepare(x);
    const b = x.host
      .nodes()
      .find(
        (n: any) =>
          n.type === "button" &&
          (n.text === messages.en.cancel ||
            n.children.some((c: any) => c.text === messages.en.cancel)),
      );
    assert.ok(b);
    await b.props.onClick();
    await flush();
    assert.ok(x.host.id("docker-review"));
    assert.ok(x.host.id("docker-error"));
  } finally {
    x.view.app.unmount();
  }
});

test("independent Docker review preview uses canonical pending unknown awaiting event order", async () => {
  const x = setup();
  try {
    await prepare(x);
    await flush();
    assert.deepEqual(
      x.mutationStates.at(-1),
      [false, false, true],
      "preview is awaiting approval, not unknown before dispatch",
    );
  } finally {
    x.view.app.unmount();
  }
});
test("independent Docker review dispatched cancel reports unknown not a fresh awaiting approval", async () => {
  const d = deferred(),
    x = setup({ afterDispatch: () => d.promise });
  try {
    await prepare(x);
    const work = execute(x);
    await flush();
    await x.host.id("docker-cancel-pending").props.onClick();
    await flush();
    assert.deepEqual(
      x.mutationStates.at(-1),
      [false, true, false],
      "dispatched capsule remains unknown after local cancel",
    );
    d.resolve();
    await work;
  } finally {
    d.resolve();
    x.view.app.unmount();
  }
});
test("independent Docker review explicit live authority loss clears private target and review", async () => {
  const x = setup();
  try {
    await prepare(x);
    assert.ok(x.host.id("docker-target"));
    assert.ok(x.host.id("docker-review"));
    x.view.props.authorityContext = () => null;
    x.view.props.currentContext = () => null;
    await flush();
    assert.equal(
      x.host.nodes().some((n: any) => n.props.id === "docker-target"),
      false,
      "private inventory must follow authoritative scope, not only delayed context props",
    );
    assert.equal(
      x.host.nodes().some((n: any) => n.props.id === "docker-review"),
      false,
      "revoked authority cannot retain private approval review",
    );
  } finally {
    x.view.app.unmount();
  }
});

test("Docker same-scope pure reading retains private review but prevents dispatch", async () => {
  const x = setup({ authority: true });
  try {
    await prepare(x);
    x.view.props.authorityContext = () => ({ ...x.context });
    x.view.props.currentContext = () => null;
    await flush();
    assert.ok(x.host.id("docker-target"));
    assert.ok(x.host.id("docker-review"));
    const approve = x.host
      .nodes()
      .find((n: any) => n.type === "button" && n.props.class === "primary");
    assert.ok(approve);
    assert.equal(approve.props.disabled, true);
    await approve.props.onClick();
    await flush();
    assert.equal(x.dispatched, false);
    assert.equal(x.events.length, 0);
    assert.ok(x.host.id("docker-review"));
  } finally {
    x.view.app.unmount();
  }
});
test("Docker new live owner clears private inventory despite stale props", async () => {
  const x = setup();
  try {
    await prepare(x);
    x.view.props.authorityContext = () => ({
      ...x.context,
      ownerStamp: "8".repeat(64),
    });
    x.view.props.currentContext = () => null;
    await flush();
    assert.equal(
      x.host
        .nodes()
        .some(
          (n: any) =>
            n.props.id === "docker-target" || n.props.id === "docker-review",
        ),
      false,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("Docker authority loss hides recovery target while preserving original capsule", async () => {
  const x = setup({ receiptFail: true });
  try {
    await prepare(x);
    await execute(x);
    const original = JSON.stringify(x.events.at(-1));
    x.view.props.authorityContext = () => null;
    x.view.props.currentContext = () => null;
    await flush();
    assert.equal(
      x.host.nodes().some((n: any) => n.text === golden.startReview.target),
      false,
    );
    assert.equal(JSON.stringify(x.events.at(-1)), original);
    assert.equal(x.settled.length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("Docker settled event includes complete fresh receipt for root revalidation", async () => {
  const x = setup();
  try {
    await prepare(x);
    await execute(x);
    assert.equal(x.settled.length, 1);
    assert.deepEqual(
      JSON.parse(JSON.stringify(x.settled[0][1])),
      golden.startReceipt,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("independent Docker review historical capsule is readonly and only fresh original receipt settles", async () => {
  const options: any = { fail: true, receiptFail: true },
    x = setup(options);
  try {
    await prepare(x);
    const inspect = x.host.id("docker-inspect").props.onClick,
      preview = x.host.id("docker-preview").props.onClick;
    await execute(x);
    assert.equal(x.settled.length, 0);
    const original = JSON.parse(JSON.stringify(x.events.at(-1)[0]));
    const next = {
      ...x.context,
      sessionStamp: "3".repeat(64),
      identityVersion: x.context.identityVersion + 1,
      configVersion: x.context.configVersion + 1,
    };
    x.setCurrent(next);
    x.view.props.context = next;
    x.view.props.authorityContext = () => next;
    x.view.props.recoveries = [original];
    x.view.props.jobs = [
      { ...golden.startExecute, actor: "actor-" + "a".repeat(24) },
    ];
    await flush();
    await inspect();
    await preview();
    await flush();
    assert.equal(x.calls.filter((v: any) => v.action === "inspect").length, 1);
    assert.equal(x.calls.filter((v: any) => v.action === "preview").length, 1);
    assert.equal(x.calls.filter((v: any) => v.action === "execute").length, 1);
    assert.equal(
      x.settled.length,
      0,
      "generic matching Job does not prove original outcome",
    );
    const label = (n: any): string =>
      (n.text ?? "") + n.children.map(label).join("");
    const verify = x.host
      .nodes()
      .find(
        (n: any) =>
          n.type === "button" && label(n).includes("original receipt"),
      );
    assert.ok(verify);
    x.view.props.currentContext = () => null;
    await flush();
    const count = x.calls.filter((v: any) => v.action === "receipt").length;
    await verify.props.onClick();
    await flush();
    assert.equal(
      x.calls.filter((v: any) => v.action === "receipt").length,
      count,
      "same-owner reading authority cannot issue a new receipt read",
    );
    options.receiptFail = false;
    x.view.props.currentContext = () => next;
    await flush();
    await verify.props.onClick();
    await flush();
    assert.equal(
      x.settled.length,
      0,
      "an old capsule alone cannot identify the original container",
    );
    const refresh = x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === "Refresh status");
    assert.ok(refresh);
    options.statusReply = {
      ...golden.configured,
      version: golden.startReceipt.moduleVersion,
      receipts: [golden.startReceipt],
    };
    await refresh.props.onClick();
    await flush();
    await verify.props.onClick();
    await flush();
    assert.equal(x.settled.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(x.settled[0][0])), original);
    const request = x.calls.filter((v: any) => v.action === "receipt").at(-1);
    assert.deepEqual(JSON.parse(JSON.stringify(request.body)), {
      planId: original.planId,
      digest: original.digest,
    });
    assert.deepEqual(JSON.parse(JSON.stringify(request.c)), next);
    assert.equal(x.calls.filter((v: any) => v.action === "execute").length, 1);
  } finally {
    x.view.app.unmount();
  }
});

test("independent Docker review owned Go stop DTO follows its own explicit review and full original receipt", async () => {
  const x = setup({
    statusReply: { ...golden.configured, version: golden.stopReview.version },
    inspectReply: golden.stopReview.before,
    previewReply: golden.stopReview,
    executeReply: golden.stopExecute,
    receiptReply: golden.stopReceipt,
  });
  try {
    await prepare(x);
    assert.equal(
      x.calls.some((v: any) => v.action === "execute"),
      false,
    );
    const draft = x.calls.find((v: any) => v.action === "preview").body;
    assert.equal(draft.operation, "docker.stop");
    assert.equal(draft.target, golden.stopReview.target);
    assert.equal(draft.version, golden.stopReview.version);
    await execute(x);
    assert.equal(x.settled.length, 1);
    const proof = JSON.parse(JSON.stringify(x.settled[0][1]));
    assert.deepEqual(
      proof,
      golden.stopReceipt,
      "settled carries closed full native receipt, not a generic Job",
    );
    assert.equal(x.calls.filter((v: any) => v.action === "execute").length, 1);
    assert.equal(x.calls.filter((v: any) => v.action === "receipt").length, 1);
  } finally {
    x.view.app.unmount();
  }
});

test("Docker genuine stop distinguishes global configuration version from module version in every locale", async () => {
  const moduleLabels = {
    en: "Docker module version",
    "zh-Hans": "Docker 模块版本",
    "zh-Hant": "Docker 模組版本",
    "lzh-Hant": "Docker 模組版次",
    fr: "Version du module Docker",
    eo: "Versio de la Docker-modulo",
  } as const;
  assert.equal(golden.stopReview.version, 1);
  assert.equal(golden.stopReview.configVersion, 0);
  const x = setup({
    statusReply: { ...golden.configured, version: golden.stopReview.version },
    inspectReply: golden.stopReview.before,
    previewReply: golden.stopReview,
    executeReply: golden.stopExecute,
    receiptReply: golden.stopReceipt,
  });
  const text = (n: any): string =>
    (n.text ?? "") + n.children.map(text).join("");
  try {
    await prepare(x);
    for (const locale of Object.keys(
      moduleLabels,
    ) as (keyof typeof moduleLabels)[]) {
      x.view.props.locale = locale;
      await flush();
      const content = text(x.host.id("docker-review")).replace(/\s+/g, " ");
      assert.ok(
        content.includes(
          messages[locale].version + " " + golden.stopReview.configVersion,
        ),
        locale + " global configuration label must bind configVersion",
      );
      assert.equal(
        text(x.host.id("docker-module-version")).replace(/\s+/g, " ").trim(),
        moduleLabels[locale] + ": " + golden.stopReview.version,
      );
    }
    assert.equal(
      x.calls.some((c: any) => c.action === "execute"),
      false,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("Docker explicit owner inspect shows only exact observed identity, state and time", async () => {
  const inspectReply = { ...golden.snapshot, status: "created" };
  const x = setup({ inspectReply });
  const byID = (id: string) =>
    x.host.nodes().find((n: any) => n.props.id === id);
  try {
    await flush();
    assert.equal(byID("docker-observation"), undefined);
    await x.host.id("docker-inspect").props.onClick();
    await flush();
    assert.equal(byID("docker-observed-state")?.text, "Observed created");
    assert.equal(
      byID("docker-observed-container")?.text,
      inspectReply.containerId,
    );
    assert.equal(byID("docker-observed-image")?.text, inspectReply.imageId);
    assert.equal(
      byID("docker-observed-time")?.props.datetime,
      inspectReply.observedAt,
    );
    assert.deepEqual(
      x.calls.map((c: any) => c.action),
      ["status", "inspect"],
    );
    const refresh = x.host
      .nodes()
      .find((n: any) => n.type === "button" && n.text === "Refresh status");
    assert.ok(refresh);
    await refresh.props.onClick();
    await flush();
    assert.equal(byID("docker-observation"), undefined);
    assert.deepEqual(
      x.calls.map((c: any) => c.action),
      ["status", "inspect", "status"],
    );
  } finally {
    x.view.app.unmount();
  }
});
test("Docker does not show an inspect response for another container or retain readback after owner change", async () => {
  const bad = setup({
    inspectReply: { ...golden.snapshot, containerId: "9".repeat(64) },
  });
  const live = setup({ authority: true });
  const present = (x: any) =>
    x.host.nodes().some((n: any) => n.props.id === "docker-observation");
  try {
    await flush();
    await bad.host.id("docker-inspect").props.onClick();
    await live.host.id("docker-inspect").props.onClick();
    await flush();
    assert.equal(present(bad), false);
    assert.equal(present(live), true);
    live.view.props.authorityContext = () => ({
      ...live.context,
      ownerStamp: "9".repeat(64),
    });
    await flush();
    assert.equal(present(live), false);
    assert.deepEqual(
      live.calls.map((c: any) => c.action),
      ["status", "inspect"],
    );
  } finally {
    bad.view.app.unmount();
    live.view.app.unmount();
  }
});

test("Docker resource reads are explicit and hidden when the inspected state no longer matches", async () => {
  const inspect = { ...golden.snapshot, running: true, status: "running" };
  let matching = true,
    reported = true;
  const x = setup({
    inspectReply: inspect,
    statsReply: () => ({
      target: inspect.target,
      containerId: inspect.containerId,
      stateSHA256: matching ? inspect.stateSHA256 : "2".repeat(64),
      sampledAt: "2026-11-27T17:52:00Z",
      pids: 0,
      cpuPercentHundredths: 15000,
      ...(reported
        ? {
            networkRxBytes: 750,
            networkTxBytes: 0,
            blockReadBytes: 32,
            blockWriteBytes: 0,
          }
        : {}),
      healthStatus: "unhealthy",
    }),
  });
  try {
    await flush();
    await x.host.id("docker-inspect").props.onClick();
    await flush();
    assert.deepEqual(
      x.calls.map((c: any) => c.action),
      ["status", "inspect"],
    );
    await x.host.id("docker-resource-sample").props.onClick();
    await flush();
    assert.equal(x.calls.at(-1).body.target, inspect.target);
    const text = () =>
      x.host
        .nodes()
        .map((n: any) => n.text ?? "")
        .join(" ");
    assert.match(text(), /Not reported/);
    assert.match(text(), /Process count 0/);
    assert.match(text(), /CPU usage 150%/);
    assert.match(text(), /Engine health Unhealthy/);
    assert.match(text(), /Network received \(bytes\) 750/);
    assert.match(text(), /Network sent \(bytes\) 0/);
    assert.match(text(), /Block read \(bytes\) 32/);
    assert.match(text(), /Block written \(bytes\) 0/);
    reported = false;
    await x.host.id("docker-resource-sample").props.onClick();
    await flush();
    assert.match(text(), /Network received \(bytes\) Not reported/);
    assert.match(text(), /Network sent \(bytes\) Not reported/);
    assert.match(text(), /Block read \(bytes\) Not reported/);
    assert.match(text(), /Block written \(bytes\) Not reported/);
    matching = false;
    await x.host.id("docker-resource-sample").props.onClick();
    await flush();
    assert.doesNotMatch(
      text(),
      /Process count 0|CPU usage 150%|Engine health Unhealthy|Network received|Network sent/,
    );
    assert.match(text(), /Sample not confirmed/);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "docker-observation"));
    assert.equal(x.host.id("docker-preview").props.disabled, true);
    await x.host.id("docker-preview").props.onClick();
    assert.ok(!x.calls.some((c) => c.action === "preview"));
    assert.equal(x.dispatched, false);
    await x.host.id("docker-inspect").props.onClick();
    await flush();
    assert.equal(x.host.id("docker-preview").props.disabled, false);
    assert.doesNotMatch(text(), /Sample not confirmed/);
  } finally {
    x.view.app.unmount();
  }
});

test("Docker permits pinned observations while exact mutation receipt remains unresolved", async (t) => {
  const running = golden.stopReview.before;
  const x = setup({
    receiptFail: true,
    inspectReply: running,
    previewReply: golden.stopReview,
    statusReply: { ...golden.configured, version: golden.stopReview.version },
    statsReply: () => ({
      target: running.target,
      containerId: running.containerId,
      stateSHA256: running.stateSHA256,
      sampledAt: "2026-11-27T17:52:00Z",
      pids: 2,
    }),
  });
  t.after(() => x.view.app.unmount());
  await prepare(x);
  await execute(x);
  const check = x.host
    .nodes()
    .find(
      (n: any) => n.type === "button" && n.text === "Check original receipt",
    );
  assert.ok(check);
  assert.ok(x.host.id("docker-review"));
  // Close the unexecutable old review without claiming another outcome.
  const refresh = x.host
    .nodes()
    .find((n: any) => n.type === "button" && n.text === "Refresh status");
  assert.ok(refresh);
  await refresh.props.onClick();
  await flush();
  const baseline = x.calls.length;
  const inspect = x.host.id("docker-inspect");
  assert.equal(inspect.props.disabled, false);
  await inspect.props.onClick();
  await flush();
  assert.ok(x.host.id("docker-observation"));
  const sample = x.host.id("docker-resource-sample");
  assert.equal(sample.props.disabled, false);
  await sample.props.onClick();
  await flush();
  assert.deepEqual(
    x.calls.slice(baseline).map((c: any) => c.action),
    ["inspect", "stats"],
  );
  assert.ok(x.host.id("docker-preview").props.disabled);
  await x.host.id("docker-preview").props.onClick();
  assert.equal(
    x.calls.slice(baseline).some((c: any) => c.action === "preview"),
    false,
  );
  assert.equal(x.calls.filter((c: any) => c.action === "execute").length, 1);
  assert.equal(x.settled.length, 0);
  assert.match(
    x.host
      .nodes()
      .map((n: any) => n.text ?? "")
      .join(" "),
    /Outcome unknown/,
  );
  x.view.props.externallyBlocked = true;
  await flush();
  assert.equal(x.host.id("docker-inspect").props.disabled, true);
  assert.equal(x.host.id("docker-resource-sample").props.disabled, true);
  const locked = x.calls.length;
  await x.host.id("docker-inspect").props.onClick();
  await x.host.id("docker-resource-sample").props.onClick();
  assert.equal(x.calls.length, locked);
});

test("a reopened Docker page checks the exact durable unknown without recreating settlement authority", async (t) => {
  const initial = golden.blocked.receipts.find(
    (r: any) => r.job.status === "unknown",
  );
  assert.ok(initial);
  const x = setup({
    statusReply: golden.blocked,
    receiptReply: initial,
  });
  t.after(() => x.view.app.unmount());
  await flush();
  const row = x.host.id("docker-durable-unknown-" + initial.job.id);
  const display = x.host
    .nodes()
    .filter((n: any) => row.contains(n))
    .map((n: any) => n.text ?? "")
    .join(" ");
  assert.ok(display.includes(initial.target));
  assert.ok(display.includes(initial.job.id));
  assert.deepEqual(
    x.calls.map((c: any) => c.action),
    ["status"],
  );
  await x.host.id("docker-durable-check-" + initial.job.id).props.onClick();
  await flush();
  assert.deepEqual(
    x.calls.map((c: any) => c.action),
    ["status", "receipt"],
  );
  assert.deepEqual(structuredClone(x.calls.at(-1).body), {
    planId: initial.job.planId,
    digest: initial.job.digest,
  });
  assert.ok(x.host.id("docker-durable-checked-" + initial.job.id));
  assert.equal(x.events.length, 0);
  assert.equal(x.settled.length, 0);
  assert.equal(x.host.id("docker-preview").props.disabled, true);
});

test("a durable history check rejects another receipt or changed owner without publishing success", async (t) => {
  const initial = golden.blocked.receipts.find(
    (r: any) => r.job.status === "unknown",
  );
  assert.ok(initial);
  const x = setup({
    statusReply: golden.blocked,
    receiptReply: { ...initial, job: { ...initial.job, id: "e".repeat(48) } },
    authority: true,
  });
  t.after(() => x.view.app.unmount());
  await flush();
  const check = x.host.id("docker-durable-check-" + initial.job.id);
  await check.props.onClick();
  await flush();
  assert.ok(x.host.id("docker-error"));
  assert.ok(
    !x.host
      .nodes()
      .some(
        (n: any) => n.props.id === "docker-durable-checked-" + initial.job.id,
      ),
  );
  const previous = x.calls.length;
  x.setCurrent({ ...x.context, ownerStamp: "9".repeat(64) });
  await check.props.onClick();
  await flush();
  assert.equal(x.calls.length, previous);
  assert.equal(x.events.length, 0);
  assert.equal(x.settled.length, 0);
});

test("Docker failed explicit refresh withdraws stale observation and approval without probing or writing", async () => {
  const options: any = {};
  const x = setup(options);
  try {
    await prepare(x);
    assert.ok(x.host.id("docker-observation"));
    assert.ok(x.host.id("docker-review"));
    const refresh = () =>
      x.host
        .nodes()
        .find((n: any) => n.type === "button" && n.text === "Refresh status");
    const button = refresh();
    assert.ok(button);
    options.statusFail = true;
    await button.props.onClick();
    await flush();
    assert.ok(x.host.id("docker-error"));
    assert.equal(
      x.host.nodes().some((n: any) => n.props.id === "docker-observation"),
      false,
    );
    assert.equal(
      x.host.nodes().some((n: any) => n.props.id === "docker-review"),
      false,
    );
    assert.equal(x.host.id("docker-inspect").props.disabled, true);
    await x.host.id("docker-inspect").props.onClick(); // even a stale host callback does not send
    assert.deepEqual(
      x.calls.map((c) => c.action),
      ["status", "inspect", "preview", "status"],
    );
    options.statusFail = false;
    const retry = refresh();
    assert.ok(retry);
    await retry.props.onClick();
    await flush();
    assert.equal(x.host.id("docker-inspect").props.disabled, false);
    assert.deepEqual(
      x.calls.map((c) => c.action),
      ["status", "inspect", "preview", "status", "status"],
    );
  } finally {
    x.view.app.unmount();
  }
});

test("Docker failed status read preserves the exact durable unknown without authorizing new work", async () => {
  const options: any = { statusReply: golden.blocked };
  const x = setup(options);
  try {
    await flush();
    const known = golden.blocked.receipts.find(
      (r: any) => r.job.status === "unknown",
    );
    const id = "docker-durable-unknown-" + known.job.id;
    assert.ok(x.host.id(id));
    options.statusFail = true;
    const button = x.host
      .nodes()
      .find((n: any) => n.type === "button" && n.text === "Refresh status");
    assert.ok(button);
    await button.props.onClick();
    await flush();
    assert.ok(x.host.id(id));
    assert.equal(x.host.id("docker-preview").props.disabled, true);
    assert.deepEqual(
      x.calls.map((c) => c.action),
      ["status", "status"],
    );
    assert.equal(x.settled.length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("Docker refresh keeps the selected target but requires a fresh matching observation after its pins change", async (t) => {
  const first = golden.configured.descriptor.targets[0];
  const second = {
    ...first,
    Name: "owned-secondary",
    ContainerID: "c".repeat(64),
    ImageID: "sha256:" + "d".repeat(64),
  };
  const newer = {
    ...second,
    ContainerID: "e".repeat(64),
    ImageID: "sha256:" + "f".repeat(64),
    SecuritySHA256: "3".repeat(64),
  };
  const status = (target: typeof second) => ({
    ...golden.configured,
    descriptor: {
      ...golden.configured.descriptor,
      targets: [first, target],
    },
  });
  const observation = (target: typeof second) => ({
    ...golden.snapshot,
    target: target.Name,
    containerId: target.ContainerID,
    imageId: target.ImageID,
    securitySHA256: target.SecuritySHA256,
  });
  const options = {
    statusReply: status(second),
    inspectReply: observation(second),
  };
  const x = setup(options);
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("docker-target"), second.Name);
  const inspect = async () => {
    await x.host.id("docker-inspect").props.onClick();
    await flush();
  };
  const byId = (id: string) =>
    x.host.nodes().find((node) => node.props.id === id);
  await inspect();
  assert.equal(byId("docker-observed-image")?.text, second.ImageID);

  options.statusReply = status(newer);
  const refresh = x.host
    .nodes()
    .find((node) => node.type === "button" && node.text === "Refresh status");
  assert.ok(refresh);
  await refresh.props.onClick();
  await flush();
  assert.equal(byId("docker-observed-image"), undefined);
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  assert.deepEqual(
    x.calls.map((call) => call.action),
    ["status", "inspect", "status"],
  );

  // The target label remains selected, but it is not authority or evidence.
  // Mix the new container/capability with a stale image; it must not be shown.
  options.inspectReply = { ...observation(newer), imageId: second.ImageID };
  await inspect();
  assert.equal(x.calls.at(-1)?.body.target, second.Name);
  assert.equal(byId("docker-observed-image"), undefined);
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  assert.ok(byId("docker-error"));

  options.inspectReply = observation(newer);
  await inspect();
  assert.equal(x.calls.at(-1)?.body.target, second.Name);
  assert.equal(byId("docker-observed-image")?.text, newer.ImageID);
  assert.equal(byId("docker-observed-container")?.text, newer.ContainerID);
  assert.equal(x.host.id("docker-preview").props.disabled, false);
  assert.ok(
    !x.calls.some((call) => ["preview", "execute"].includes(call.action)),
  );

  options.statusReply = golden.configured;
  await refresh.props.onClick();
  await flush();
  assert.equal(byId("docker-observed-image"), undefined);
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  options.inspectReply = golden.snapshot;
  await inspect();
  assert.equal(x.calls.at(-1)?.body.target, first.Name);
  assert.equal(byId("docker-observed-image")?.text, first.ImageID);
  assert.deepEqual(
    x.calls.map((call) => call.action),
    ["status", "inspect", "status", "inspect", "inspect", "status", "inspect"],
  );
});

test("cancelling an explicit Docker status refresh does not restore a stale observation", async (t) => {
  let release = () => {};
  let park = false;
  const options = {
    statusWait: () =>
      park
        ? new Promise<void>((resolve) => {
            release = resolve;
          })
        : Promise.resolve(),
  };
  const x = setup(options);
  t.after(() => x.view.app.unmount());
  await flush();
  await x.host.id("docker-inspect").props.onClick();
  await flush();
  assert.ok(x.host.id("docker-observed-state"));
  assert.equal(x.host.id("docker-preview").props.disabled, false);

  const refresh = x.host
    .nodes()
    .find((node) => node.type === "button" && node.text === "Refresh status");
  assert.ok(refresh);
  park = true;
  const flight = refresh.props.onClick();
  await flush();
  await x.host.id("docker-cancel-pending").props.onClick();
  park = false;
  release();
  await flight;
  await flush();

  assert.ok(
    !x.host.nodes().some((node) => node.props.id === "docker-observed-state"),
  );
  assert.equal(x.host.id("docker-inspect").props.disabled, true);
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  await x.host.id("docker-inspect").props.onClick();
  await x.host.id("docker-preview").props.onClick();
  assert.deepEqual(
    x.calls.map((call) => call.action),
    ["status", "inspect", "status"],
  );

  await refresh.props.onClick();
  await flush();
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  await x.host.id("docker-inspect").props.onClick();
  await flush();
  assert.equal(x.host.id("docker-preview").props.disabled, false);
  assert.deepEqual(
    x.calls.map((call) => call.action),
    ["status", "inspect", "status", "status", "inspect"],
  );
});

for (const op of ["start", "stop"] as const) {
  test(
    "Docker " +
      op +
      " requires the inspected generation even for the same container and state label",
    async (t) => {
      const accepted = golden[op + "Review"];
      const options = {
        statusReply: { ...golden.configured, version: accepted.version },
        inspectReply: { ...accepted.before, stateSHA256: "7".repeat(64) },
        previewReply: accepted,
        executeReply: golden[op + "Execute"],
        receiptReply: golden[op + "Receipt"],
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await prepare(x);
      assert.ok(!x.host.nodes().some((n) => n.props.id === "docker-review"));
      assert.ok(
        !x.host.nodes().some((n) => n.props.id === "docker-observation"),
      );
      assert.equal(x.host.id("docker-preview").props.disabled, true);
      await x.host.id("docker-preview").props.onClick();
      await flush();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["status", "inspect", "preview"],
      );
      assert.equal(x.dispatched, false);
      assert.equal(x.events.length, 0);
      options.inspectReply = {
        ...accepted.before,
        observedAt: "2026-11-26T12:34:56Z",
      };
      await prepare(x);
      assert.ok(x.host.id("docker-review"));
      assert.equal(x.dispatched, false);
      await execute(x);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        [
          "status",
          "inspect",
          "preview",
          "inspect",
          "preview",
          "execute",
          "receipt",
        ],
      );
      assert.equal(x.settled.length, 1);
      assert.deepEqual(
        JSON.parse(JSON.stringify(x.settled[0][1])),
        options.receiptReply,
      );
    },
  );
}

for (const action of ["inspect", "stats"] as const) {
  test(
    "Docker cancelled " + action + " cannot revive prior inspection",
    async (t) => {
      const before = golden.stopReview.before;
      let release!: (reply: unknown) => void;
      const wait = new Promise((resolve) => {
        release = resolve;
      });
      const options = {
        inspectReply: before,
        statsReply: () => wait,
        previewReply: golden.stopReview,
        statusReply: {
          ...golden.configured,
          version: golden.stopReview.version,
        },
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await flush();
      await x.host.id("docker-inspect").props.onClick();
      await flush();
      assert.equal(x.host.id("docker-preview").props.disabled, false);
      options.inspectReply = wait;
      const flight = x.host
        .id(action === "inspect" ? "docker-inspect" : "docker-resource-sample")
        .props.onClick();
      await flush();
      await x.host.id("docker-cancel-pending").props.onClick();
      await flush();
      release(
        action === "inspect"
          ? before
          : {
              target: before.target,
              containerId: before.containerId,
              stateSHA256: before.stateSHA256,
              sampledAt: "2026-11-27T17:52:00Z",
              pids: 1,
            },
      );
      await flight;
      await flush();
      assert.equal(x.host.id("docker-preview").props.disabled, true);
      await x.host.id("docker-preview").props.onClick();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["status", "inspect", action],
      );
      options.inspectReply = before;
      await prepare(x);
      assert.ok(x.host.id("docker-review"));
      assert.equal(x.dispatched, false);
      assert.equal(x.events.length, 0);
    },
  );
}

for (const outcome of ["confirmed", "malformed", "lost"] as const) {
  test(
    "Docker abandoned review cannot execute after cancellation is " + outcome,
    async (t) => {
      const former = "f".repeat(48);
      assert.notEqual(former, golden.startReview.id);
      const options = {
        previewReply: { ...golden.startReview, id: former },
        cancelReply:
          outcome === "lost"
            ? {
                then(_: unknown, reject: (err: Error) => void) {
                  reject(Error("lost"));
                },
              }
            : { cancelled: outcome === "confirmed" },
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await prepare(x);
      const button = x.host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.cancel);
      const approve = x.host
        .nodes()
        .find((n) => n.type === "button" && n.props.class === "primary");
      assert.ok(button);
      assert.ok(approve);
      await button.props.onClick();
      await flush();
      assert.equal(x.calls.at(-1).body.planId, former);
      await approve.props.onClick();
      await flush();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["status", "inspect", "preview", "cancel"],
      );
      assert.equal(x.dispatched, false);
      assert.equal(x.events.length, 0);
      assert.deepEqual(x.mutationStates.at(-1), [false, false, false]);
      if (outcome === "confirmed") {
        assert.ok(
          !x.host.nodes().some((node) => node.props.id === "docker-review"),
        );
      } else {
        assert.ok(x.host.id("docker-review"));
        assert.ok(x.host.id("docker-error"));
        assert.equal(approve.props.disabled, true);
      }
      options.previewReply = golden.startReview;
      const refresh = x.host
        .nodes()
        .find(
          (node) => node.type === "button" && node.text === "Refresh status",
        );
      assert.ok(refresh);
      await refresh.props.onClick();
      await prepare(x);
      assert.equal(x.dispatched, false);
      await execute(x);
      assert.deepEqual(
        x.calls.filter((c) => c.action === "execute").map((c) => c.body.planId),
        [golden.startReview.id],
      );
      assert.equal(x.settled.length, 1);
    },
  );
}

test("Docker local abandonment during a read hold does not queue cancellation or revive approval", async (t) => {
  const x = setup({ authority: true });
  t.after(() => x.view.app.unmount());
  await prepare(x);
  const cancel = x.host
    .nodes()
    .find((node) => node.type === "button" && node.text === messages.en.cancel);
  assert.ok(cancel);
  x.view.props.authorityContext = () => ({ ...x.context });
  await flush();
  assert.equal(cancel.props.disabled, false);
  // Hold begins before the click reaches the still-enabled control.
  x.setCurrent(null);
  await cancel.props.onClick();
  x.setCurrent(x.context);
  await flush();
  await execute(x);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["status", "inspect", "preview"],
  );
  assert.equal(x.events.length, 0);
  assert.equal(x.dispatched, false);
});

for (const stage of [
  "idle",
  "late click",
  "queued",
  "late dispatch",
  "dispatched",
]) {
  test("Docker expires only unsent approvals: " + stage, async (t) => {
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    let release!: () => void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    let timer: (() => void) | undefined;
    const x = setup({
      clock: {
        setTimeout(fn: () => void) {
          timer = fn;
          return fn;
        },
        clearTimeout(fn: () => void) {
          if (timer === fn) timer = undefined;
        },
      },
      beforeDispatch: ["queued", "late dispatch"].includes(stage)
        ? () => hold
        : undefined,
      afterDispatch: stage === "dispatched" ? () => hold : undefined,
      receiptFail: stage === "dispatched",
    });
    t.after(() => {
      release();
      x.view.app.unmount();
    });
    await prepare(x);
    const original = timer;
    const pending = ["queued", "late dispatch", "dispatched"].includes(stage)
      ? execute(x)
      : undefined;
    await flush();
    now += 60000;
    if (stage === "late click") await execute(x);
    else if (stage !== "late dispatch") original?.();
    release();
    await pending;
    await flush();
    if (stage === "dispatched") {
      assert.equal(x.dispatched, true);
      assert.deepEqual(x.mutationStates.at(-1), [false, true, false]);
      assert.ok(x.host.id("docker-review"));
      assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
      assert.equal(x.calls.at(-1).action, "receipt");
      return;
    }
    assert.deepEqual(x.mutationStates.at(-1), [false, false, false]);
    assert.equal(x.events.length, 0);
    assert.equal(x.dispatched, false);
    assert.equal(
      x.calls.some((c) => c.action === "cancel" || c.action === "receipt"),
      false,
    );
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "docker-review"),
      false,
    );
    assert.ok(x.host.id("docker-error"));
    assert.equal(x.host.id("docker-preview").props.disabled, true);
    assert.equal(x.host.id("docker-inspect").props.disabled, false);
    await prepare(x);
    original?.();
    await flush();
    assert.ok(x.host.id("docker-review"));
    await execute(x);
    assert.equal(x.settled.length, 1);
  });
}

for (const stage of ["review", "queued", "dispatched"]) {
  test(
    "Docker old local cancel cannot interrupt another container: " + stage,
    async (t) => {
      const first = golden.configured.descriptor.targets[0];
      const other = {
        ...first,
        Name: "owned-secondary",
        ContainerID: "c".repeat(64),
      };
      const read = deferred(),
        wait = deferred();
      const options: any = {
        statusReply: {
          ...golden.configured,
          descriptor: {
            ...golden.configured.descriptor,
            targets: [first, other],
          },
        },
        inspectReply: read.promise.then(() => ({
          ...golden.snapshot,
          target: other.Name,
          containerId: other.ContainerID,
        })),
        beforeDispatch: stage === "queued" ? () => wait.promise : undefined,
        afterDispatch: stage === "dispatched" ? () => wait.promise : undefined,
      };
      const x = setup(options);
      t.after(() => {
        wait.resolve();
        read.resolve();
        x.view.app.unmount();
      });
      await flush();
      await set(x.host.id("docker-target"), other.Name);
      const inspect = x.host.id("docker-inspect").props.onClick();
      await flush();
      const old = x.host.id("docker-cancel-pending").props.onClick;
      read.resolve();
      await inspect;
      await flush();
      assert.equal(
        x.host.id("docker-observed-container").text,
        other.ContainerID,
      );
      await set(x.host.id("docker-target"), first.Name);
      options.inspectReply = golden.snapshot;
      await prepare(x);
      assert.equal(
        x.host.id("docker-observed-container").text,
        first.ContainerID,
      );
      assert.equal(x.calls.at(-1).body.target, first.Name);
      if (stage === "review") {
        await old();
        await flush();
        assert.ok(!x.calls.some((c) => c.action === "cancel"));
        const cancel = x.host
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.cancel);
        assert.ok(cancel);
        await cancel.props.onClick();
        await flush();
        assert.deepEqual(
          x.calls
            .filter((c) => c.action === "cancel")
            .map((c) => ({ ...c.body })),
          [{ planId: golden.startReview.id }],
        );
        assert.equal(x.dispatched, false);
        return;
      }
      const flight = execute(x);
      await flush();
      assert.equal(x.dispatched, stage === "dispatched");
      await old();
      await flush();
      wait.resolve();
      await flight;
      await flush();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["status", "inspect", "inspect", "preview", "execute", "receipt"],
      );
      assert.equal(x.settled.length, 1);
      assert.equal(x.settled[0][0].target, first.Name);
      assert.equal(x.settled[0][0].planId, golden.startReview.id);
    },
  );
}

for (const stale of ["cancel", "execute"] as const) {
  test("Docker detached review cannot " + stale + " a new plan", async (t) => {
    const former = "f".repeat(48);
    const options = { previewReply: { ...golden.startReview, id: former } };
    const x = setup(options);
    t.after(() => x.view.app.unmount());
    await prepare(x);
    const old = x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en[stale]);
    assert.ok(old);
    const refresh = x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === "Refresh status");
    assert.ok(refresh);
    await refresh.props.onClick();
    options.previewReply = golden.startReview;
    await prepare(x);
    const before = x.calls.length;
    await old.props.onClick();
    await flush();
    assert.equal(x.calls.length, before);
    await execute(x);
    assert.equal(x.settled.length, 1);
  });
}
for (const action of ["execute", "cancel"] as const) {
  test(
    "Docker delayed preview cannot replace the plan for " + action,
    async (t) => {
      const options = { previewReply: golden.startReview };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await flush();
      await x.host.id("docker-inspect").props.onClick();
      await flush();
      const preview = x.host.id("docker-preview").props.onClick;
      await preview();
      await flush();
      const old = x.host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en[action]);
      assert.ok(old);
      options.previewReply = { ...golden.startReview, id: "f".repeat(48) };
      await preview();
      await flush();
      await old.props.onClick();
      await flush();
      assert.deepEqual(
        x.calls.filter((c) => c.action === action).map((c) => c.body.planId),
        [golden.startReview.id],
      );
      assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
    },
  );
}

for (const outcome of [
  "start",
  "stop",
  "still running",
  "unknown",
  "failed",
  "already complete",
  "wrong status",
  "wrong job",
  "changed before",
  "wrong time",
  "wrong owner",
  "lost",
  "late session",
]) {
  test(
    "Docker reopened history checks only the original receipt: " + outcome,
    async (t) => {
      const terminal = structuredClone(
        outcome === "stop"
          ? golden.stopReceipt
          : outcome === "failed"
            ? golden.failedReceipt
            : outcome === "unknown"
              ? golden.unknownReceipt
              : golden.startReceipt,
      );
      const old = structuredClone(terminal);
      if (outcome !== "already complete") {
        delete old.after;
        delete old.job.code;
        old.job.status = "running";
      }
      const { id, planId, digest } = old.job;
      const status = (r: any) => ({
        ...golden.configured,
        descriptor: {
          ...golden.configured.descriptor,
          ownerId: r.job.actor,
          binding: r.before.binding,
        },
        version: r.moduleVersion,
        blocked: r.job.status === "unknown",
        receipts: [r],
      });
      const options: any = {
        statusReply: status(old),
        receiptReply: structuredClone(terminal),
        authority: true,
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await flush();
      const has = (id: string) => x.host.nodes().some((n) => n.props.id === id);
      const check = x.host.id("docker-history-check-" + id).props.onClick;
      const detail = "docker-history-proof-" + id;
      assert.ok(!has(detail));
      if (outcome === "still running") options.receiptReply = old;
      if (outcome === "wrong job") options.receiptReply.job.id = "e".repeat(48);
      if (outcome === "changed before")
        options.receiptReply.before.stateSHA256 = "f".repeat(64);
      if (outcome === "wrong time")
        options.receiptReply.job.at = "2026-11-20T12:00:00Z";
      if (outcome === "wrong owner")
        options.receiptReply.job.actor = "e".repeat(64);
      if (outcome === "lost") options.receiptFail = true;
      if (outcome !== "wrong status") options.statusReply = status(terminal);
      const flight = check();
      if (outcome === "late session")
        x.setCurrent({ ...x.context, sessionStamp: "4".repeat(64) });
      await flight;
      await flush();
      assert.deepEqual(structuredClone(x.calls[1].body), { planId, digest });
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["start", "stop", "unknown", "failed", "wrong status"].includes(outcome)
          ? ["status", "receipt", "status"]
          : ["status", "receipt"],
      );
      const proven = [
        "start",
        "stop",
        "already complete",
        "still running",
        "failed",
      ].includes(outcome);
      assert.equal(has(detail), proven);
      assert.equal(has("docker-durable-checked-" + id), outcome === "unknown");
      if (proven) {
        const proof = x.host.id(detail);
        const lines = x.host
          .nodes()
          .filter((n) => proof.contains(n))
          .map((n) => n.text)
          .join(" ");
        assert.ok(lines.includes(old.before.observedAt));
        assert.ok(lines.includes("Before action"));
        if (terminal.after)
          assert.equal(
            lines.includes(terminal.after.observedAt),
            outcome !== "still running",
          );
      }
      assert.equal(has("docker-observation"), false);
      assert.equal(x.host.id("docker-preview").props.disabled, true);
      assert.deepEqual(x.events, []);
      assert.deepEqual(x.settled, []);
      if (outcome === "start" || outcome === "stop") {
        await check();
        assert.equal(x.calls.length, 3);
      }
    },
  );
}

test("Docker owner history rereads the complete status and retains the next running hold", async (t) => {
  const { dockerManagementRequest, setExpectedSession } = await import(
    "../src/api.ts"
  );
  const first = structuredClone(golden.startReceipt);
  const running = (r: any) => {
    const result = structuredClone(r);
    delete result.after;
    result.job.status = "running";
    return result;
  };
  const x = setup({
    statusReply: {
      ...golden.configured,
      version: 1,
      receipts: [running(first)],
    },
  });
  t.after(() => x.view.app.unmount());
  await flush();
  setExpectedSession(x.context.sessionStamp);
  t.after(() => setExpectedSession(""));
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    calls.push(url);
    const headers = new Headers(init.headers);
    assert.equal(headers.get("X-Happy-Session"), x.context.sessionStamp);
    assert.equal(headers.get("X-Happy-Owner"), x.context.ownerStamp);
    assert.equal(init.method, "POST");
    if (url === "/api/docker/receipt") {
      assert.deepEqual(JSON.parse(String(init.body)), {
        planId: first.job.planId,
        digest: first.job.digest,
      });
      return Response.json(first);
    }
    if (url === "/api/docker/inspect")
      return Response.json(golden.stopReview.before);
    assert.equal(url, "/api/docker/status");
    return Response.json({
      ...golden.configured,
      version: 2,
      receipts: [first, running(golden.stopReceipt)],
    });
  });
  x.view.props.request = (
    action: string,
    body: unknown,
    c: any,
    signal: AbortSignal,
    check: () => void,
  ) =>
    dockerManagementRequest("docker/" + action, body, c, signal, () => {
      check();
      return true;
    });
  await flush();
  await x.host.id("docker-history-check-" + first.job.id).props.onClick();
  await flush();
  assert.ok(x.host.id("docker-history-proof-" + first.job.id));
  await x.host.id("docker-inspect").props.onClick();
  await flush();
  assert.ok(x.host.id("docker-observation"));
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  assert.deepEqual(calls, [
    "/api/docker/receipt",
    "/api/docker/status",
    "/api/docker/inspect",
  ]);
  assert.deepEqual(x.events, []);
  assert.deepEqual(x.settled, []);
});

for (const stale of ["older", "missing", "replaced", "edited", "global"]) {
  test(
    "Docker refresh retains an unresolved action across a contradictory inventory: " +
      stale,
    async (t) => {
      const known = golden.blocked.receipts.find(
        (row: any) => row.job.status === "unknown",
      );
      const options: any = {
        statusReply:
          stale === "global"
            ? { ...golden.blocked, receipts: [] }
            : golden.blocked,
        receiptReply: known,
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await flush();
      const id = known.job.id;
      const refresh = x.host
        .nodes()
        .find((n: any) => n.type === "button" && n.text === "Refresh status");
      assert.ok(refresh);
      const retry = async () => {
        await refresh.props.onClick();
        await flush();
      };
      const failed = structuredClone(golden.blocked);
      if (stale === "missing") failed.receipts.pop();
      if (stale === "replaced") failed.receipts.at(-1).job.id = "e".repeat(48);
      if (stale === "edited")
        failed.receipts[0].before.stateSHA256 = "f".repeat(64);
      if (stale === "global") {
        failed.receipts = [];
        failed.blocked = false;
      }
      options.statusReply = stale === "older" ? golden.configured : failed;
      await retry();
      assert.equal(x.host.id("docker-inspect").props.disabled, true);
      assert.ok(x.host.id("docker-error"));
      if (stale !== "global")
        assert.ok(x.host.id("docker-durable-unknown-" + id));
      assert.equal(x.host.id("docker-preview").props.disabled, true);
      // An authentic locked restart can still return the original owner history.
      options.statusReply = golden.restartLocked;
      await retry();
      assert.ok(!x.host.nodes().some((n) => n.props.id === "docker-error"));
      await x.host.id("docker-durable-check-" + id).props.onClick();
      await flush();
      assert.ok(x.host.id("docker-durable-checked-" + id));
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["status", "status", "status", "receipt"],
      );
      assert.deepEqual(x.settled, []);
      assert.deepEqual(x.events, []);
    },
  );
}

test("Docker full ledger retains inspection, health and receipt reads but cannot preview", async (t) => {
  // Status exposes only this owner's receipts. Its version counts the whole ledger.
  const inspect = golden.stopReview.before;
  const x = setup({
    statusReply: {
      ...golden.configured,
      version: 64,
      receipts: [golden.startReceipt],
    },
    inspectReply: inspect,
    statsReply: () => ({
      target: inspect.target,
      containerId: inspect.containerId,
      stateSHA256: inspect.stateSHA256,
      sampledAt: inspect.observedAt,
      healthStatus: "healthy",
    }),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await x.host.id("docker-inspect").props.onClick();
  await flush();
  await x.host.id("docker-resource-sample").props.onClick();
  await flush();
  assert.equal(x.host.id("docker-preview").props.disabled, true);
  await x.host.id("docker-preview").props.onClick();
  await flush();
  const labels = new Set<string>();
  for (const locale of ["en", "zh-Hans", "zh-Hant", "lzh-Hant", "eo", "fr"]) {
    x.view.props.locale = locale;
    await flush();
    const label = x.host.id("docker-ledger-full").text;
    assert.ok(label);
    labels.add(label);
  }
  assert.equal(labels.size, 6);
  const job = golden.startReceipt.job.id;
  await x.host.id("docker-history-check-" + job).props.onClick();
  await flush();
  assert.ok(x.host.id("docker-history-proof-" + job));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["status", "inspect", "stats", "receipt"],
  );
});

test("Docker still accepts a review for the last available ledger slot", async (t) => {
  const x = setup({
    statusReply: { ...golden.configured, version: 63 },
    previewReply: { ...golden.startReview, version: 63 },
  });
  t.after(() => x.view.app.unmount());
  await prepare(x);
  assert.ok(x.host.id("docker-review"));
  assert.equal(x.calls.at(-1).body.version, 63);
});

for (const changed of ["container", "image", "engine", "owner", "missing"]) {
  test(
    "Docker lost stop keeps the original target after refresh: " + changed,
    async (t) => {
      const options: any = {
        statusReply: {
          ...golden.configured,
          version: golden.stopReview.version,
        },
        inspectReply: golden.stopReview.before,
        previewReply: golden.stopReview,
        receiptReply: golden.stopReceipt,
        fail: true,
        receiptFail: true,
      };
      const x = setup(options);
      t.after(() => x.view.app.unmount());
      await prepare(x);
      await execute(x);
      const evidence = JSON.stringify(x.events.at(-1));
      assert.ok(!evidence.includes(golden.stopReview.before.containerId));
      assert.ok(!evidence.includes(golden.stopReview.before.imageId));
      const refresh = x.host
        .nodes()
        .find((n) => n.type === "button" && n.text === "Refresh status");
      assert.ok(refresh);
      const next = structuredClone(options.statusReply);
      const target = next.descriptor.targets[0];
      if (changed === "container") target.ContainerID = "8".repeat(64);
      if (changed === "image") target.ImageID = "sha256:" + "7".repeat(64);
      if (changed === "engine") next.descriptor.binding = "6".repeat(64);
      if (changed === "owner") next.descriptor.ownerId = "5".repeat(64);
      if (changed === "missing") target.Name = "other-container";
      const approved = options.statusReply;
      options.statusReply = next;
      options.receiptFail = false;
      await refresh.props.onClick();
      await flush();
      assert.equal(x.host.id("docker-inspect").props.disabled, true);
      await x.host.id("docker-inspect").props.onClick();
      const verify = x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text === "Check original receipt",
        );
      assert.ok(verify);
      await verify.props.onClick();
      await flush();
      assert.equal(x.settled.length, 0);
      assert.equal(JSON.stringify(x.events.at(-1)), evidence);
      options.statusReply = approved;
      await refresh.props.onClick();
      await flush();
      await verify.props.onClick();
      await flush();
      assert.equal(x.settled.length, 1);
      for (const step of ["inspect", "preview", "execute"])
        assert.equal(x.calls.filter((c) => c.action === step).length, 1);
      assert.equal(x.calls.filter((c) => c.action === "receipt").length, 3);
    },
  );
}
