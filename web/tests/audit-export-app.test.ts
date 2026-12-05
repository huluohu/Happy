/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App host and synthetic wire boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
import * as shared from "../src/api.ts";

function deferred<T = Response>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
const literal = '<script>alert("never")</script>,汉字\r\n';
function artifact(format = "markdown", content = literal) {
  return new Response(content, {
    headers: {
      "Content-Type":
        format === "csv"
          ? "text/csv; charset=utf-8"
          : "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="happy-audit-20261110T120000.${format === "csv" ? "csv" : "md"}"`,
    },
  });
}
function setup(
  t: test.TestContext,
  override?: (path: string, body: any, init: RequestInit) => any,
) {
  const current: any = {
    schema: 18,
    version: 37,
    appliedVersion: 31,
    identityVersion: 7,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: true,
    canManageAccounts: true,
    canManageAccessLog: true,
    writeBlocked: false,
    snapshots: [],
    services: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: any }[] = [],
    blobs: Blob[] = [],
    revoked: string[] = [];
  const fetch = globalThis.fetch,
    create = URL.createObjectURL,
    revoke = URL.revokeObjectURL;
  let signedIn = false,
    unmounted = false;
  URL.createObjectURL = (blob) => {
    blobs.push(blob);
    return "blob:synthetic-" + blobs.length;
  };
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url),
      body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ path, body });
    let value = override?.(path, body, init);
    if (value !== undefined) value = await value;
    else if (path === "/api/auth/mode") value = { kind: "local-account" };
    else if (path === "/api/login") {
      signedIn = true;
      value = {};
    } else if (path === "/api/logout") {
      signedIn = false;
      value = {};
    } else if (path === "/api/state")
      value = signedIn
        ? structuredClone(current)
        : new Response('{"code":"unauthorized"}', {
            status: 401,
            headers: { "Content-Type": "application/json" },
          });
    else if (path === "/api/audit/query")
      value = {
        cursor: body.cursor || "current-page",
        snapshotAt: "2026-11-10T12:00:00Z",
        nextCursor: "next-page",
        entries: [],
      };
    else if (path === "/api/audit/export") value = artifact(body.format);
    else value = {};
    return value instanceof Response
      ? value
      : new Response(JSON.stringify(value), {
          headers: { "Content-Type": "application/json" },
        });
  };
  const h = harness(shared.api, undefined, {
    routes: ["history"],
    api: {
      ...shared,
      authenticationTransaction: (f: any, current?: () => boolean) =>
        !current || current() ? f() : undefined,
    },
  });
  const mounted = h.mount("App.vue");
  const unmount = () => {
    if (!unmounted) {
      mounted.app.unmount();
      unmounted = true;
    }
  };
  t.after(() => {
    try {
      unmount();
    } finally {
      globalThis.fetch = fetch;
      URL.createObjectURL = create;
      URL.revokeObjectURL = revoke;
      shared.setExpectedSession("");
    }
  });
  const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
  // Persistent live regions may be empty; only populated alerts report errors.
  const alertMessages = () =>
    h
      .nodes()
      .filter((n) => n.props.role === "alert")
      .map((n) => text(n).trim())
      .filter(Boolean);
  const button = (label: string) => {
    const n = h.nodes().find((n) => n.type === "button" && text(n) === label);
    assert.ok(n, label);
    return n;
  };
  const search = async () => {
    const form = h.nodes().find(
      (n) =>
        n.type === "form" &&
        n.children.some(function contains(c): boolean {
          return c.props.id === "audit-service" || c.children.some(contains);
        }),
    );
    assert.ok(form);
    await form.props.onSubmit({ preventDefault() {} });
    await flush();
  };
  const refresh = async () => {
    await click(button(messages["zh-Hans"].refresh));
  };
  const exports = () => calls.filter((c) => c.path === "/api/audit/export");
  return {
    ...h,
    calls,
    blobs,
    revoked,
    current,
    text,
    alertMessages,
    button,
    search,
    refresh,
    exports,
    unmount,
    start: () =>
      h.id("audit-export-generate").props.onClick({ preventDefault() {} }),
    generate: async () => {
      await click(h.id("audit-export-generate"));
    },
    login: async () => {
      await flush();
      await set(h.id("login-username"), "owner");
      await set(h.id("login-password"), "synthetic-only");
      const form = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
      assert.ok(form);
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
    },
    history: async () => {
      await click(h.id("nav-history"));
      await flush();
    },
    noArtifact: () =>
      assert.equal(
        h.nodes().some((n) => n.props.id === "audit-export-download"),
        false,
      ),
  };
}

test("actual App defaults Markdown and exports CSV using committed cursor, literal preview and validated Blob", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  assert.equal((h.id("audit-export-format") as any).selectedIndex, 0);
  await set(h.id("audit-service"), "draft-not-committed");
  await h.generate();
  assert.equal(h.exports()[0]!.body.query.cursor, "current-page");
  assert.equal(h.exports()[0]!.body.query.service, "");
  assert.equal(h.exports()[0]!.body.format, "markdown");
  assert.equal(h.blobs[0]!.type, "text/markdown; charset=utf-8");
  assert.equal(h.id("audit-export-preview").text, literal);
  assert.equal(
    h.id("audit-export-download").props.download,
    "happy-audit-20261110T120000.md",
  );
  assert.equal(
    h.nodes().some((n) => n.type === "script"),
    false,
  );
  await set(h.id("audit-export-format"), "csv");
  h.noArtifact();
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  await h.generate();
  assert.equal(h.exports()[1]!.body.format, "csv");
  assert.equal(h.blobs[1]!.type, "text/csv; charset=utf-8");
  assert.equal(
    h.id("audit-export-download").props.download,
    "happy-audit-20261110T120000.csv",
  );
  assert.equal(await h.blobs[1]!.text(), literal);
  await h.generate();
  assert.deepEqual(h.revoked, ["blob:synthetic-1", "blob:synthetic-2"]);
  assert.equal(h.id("audit-export-download").props.href, "blob:synthetic-3");
});
test("empty page generates, duplicate dispatch is held, and failures show inline without a link", async (t) => {
  const pending = deferred();
  let first = true;
  const h = setup(t, (path) =>
    path === "/api/audit/export" && first
      ? ((first = false), pending.promise)
      : undefined,
  );
  await h.login();
  await h.history();
  const a = h.start();
  await flush();
  const b = h.start();
  await flush();
  assert.equal(h.exports().length, 1);
  assert.equal(h.id("audit-export-generate").props.disabled, true);
  pending.resolve(
    new Response('{"code":"audit_export_limit"}', {
      status: 400,
      headers: { "Content-Type": "application/json" },
    }),
  );
  await Promise.all([a, b]);
  await flush();
  h.noArtifact();
  assert.equal(h.blobs.length, 0);
  assert.deepEqual(h.alertMessages(), [messages["zh-Hans"].audit_export_limit]);
  await h.generate();
  assert.equal(h.exports().length, 2);
  assert.ok(h.id("audit-export-download"));
  assert.deepEqual(h.alertMessages(), []);
});
for (const change of ["format", "locale"]) {
  for (const outcome of ["resolve", "reject"]) {
    test(`pending ${change} change discards old ${outcome}, error and finally without clearing newer busy`, async (t) => {
      const old = deferred(),
        newer = deferred();
      let count = 0;
      const h = setup(t, (path) =>
        path === "/api/audit/export"
          ? ++count === 1
            ? old.promise
            : newer.promise
          : undefined,
      );
      await h.login();
      await h.history();
      const a = h.start();
      await flush();
      await set(
        h.id(change === "format" ? "audit-export-format" : "top-locale"),
        change === "format" ? "csv" : "fr",
      );
      h.noArtifact();
      assert.equal(h.id("audit-export-generate").props.disabled, false);
      const b = h.start();
      await flush();
      if (outcome === "resolve") old.resolve(artifact());
      else old.reject(new Error("stale"));
      await a;
      await flush();
      h.noArtifact();
      assert.equal(h.id("audit-export-generate").props.disabled, true);
      assert.deepEqual(h.alertMessages(), []);
      newer.resolve(artifact(change === "format" ? "csv" : "markdown"));
      await b;
      await flush();
      assert.ok(h.id("audit-export-download"));
      assert.equal(h.id("audit-export-generate").props.disabled, false);
      assert.equal(
        h.exports()[1]!.body.locale,
        change === "locale" ? "fr" : "zh-Hans",
      );
    });
  }
}

for (const change of [
  "search",
  "next",
  "previous",
  "refresh",
  "subview",
  "navigation",
  "logout",
  "identity",
  "unmount",
]) {
  test(`completed artifact is revoked once on ${change}`, async (t) => {
    const h = setup(t);
    await h.login();
    await h.history();
    if (change === "previous")
      await click(h.button(messages["zh-Hans"].auditNext));
    await h.generate();
    const url = h.id("audit-export-download").props.href;
    switch (change) {
      case "search":
        await h.search();
        break;
      case "next":
        await click(h.button(messages["zh-Hans"].auditNext));
        break;
      case "previous":
        await click(h.button(messages["zh-Hans"].auditPrevious));
        break;
      case "refresh":
        await h.refresh();
        break;
      case "subview":
        await set(h.id("history-view"), "access");
        break;
      case "navigation":
        await click(h.id("nav-overview"));
        break;
      case "logout":
        await click(h.id("account-signout"));
        break;
      case "identity":
        h.current.identityVersion++;
        await h.refresh();
        assert.equal(h.id("audit-export-generate").props.disabled, true);
        break;
      case "unmount":
        h.unmount();
        break;
    }
    await flush();
    h.noArtifact();
    assert.deepEqual(h.revoked, [url]);
  });
}
for (const change of [
  "subview",
  "navigation",
  "logout-relogin",
  "identity",
  "unmount",
]) {
  for (const outcome of ["success", "unauthorized"]) {
    test(`late ${outcome} export cannot restore data or sign out newer context after ${change}`, async (t) => {
      const pending = deferred();
      const h = setup(t, (path) =>
        path === "/api/audit/export" ? pending.promise : undefined,
      );
      await h.login();
      await h.history();
      const a = h.start();
      await flush();
      switch (change) {
        case "subview":
          await set(h.id("history-view"), "access");
          break;
        case "navigation":
          await click(h.id("nav-overview"));
          break;
        case "logout-relogin":
          await click(h.id("account-signout"));
          h.current.sessionStamp = "c".repeat(64);
          await h.login();
          break;
        case "identity":
          h.current.identityVersion++;
          await h.refresh();
          break;
        case "unmount":
          h.unmount();
          break;
      }
      pending.resolve(
        outcome === "success"
          ? artifact()
          : new Response('{"code":"unauthorized"}', {
              status: 401,
              headers: { "Content-Type": "application/json" },
            }),
      );
      await a;
      await flush();
      h.noArtifact();
      assert.equal(h.blobs.length, 0);
      if (change !== "unmount")
        assert.equal(
          h.nodes().some((n) => n.props.id === "login-username"),
          false,
        );
    });
  }
}

test("identity change discards pending audit read and requires explicit search", async (t) => {
  const read = deferred<any>();
  let hold = false;
  const h = setup(t, (path) =>
    path === "/api/audit/query" && hold ? read.promise : undefined,
  );
  await h.login();
  await h.history();
  hold = true;
  const search = h.search();
  await flush();
  h.current.identityVersion++;
  await h.refresh();
  read.resolve({
    cursor: "stale-authority",
    snapshotAt: "2026-11-10T12:00:00Z",
    entries: [],
  });
  await search;
  await flush();
  assert.equal(h.id("audit-export-generate").props.disabled, true);
  hold = false;
  const before = h.calls.filter((c) => c.path === "/api/audit/query").length;
  await h.search();
  assert.equal(
    h.calls.filter((c) => c.path === "/api/audit/query").length,
    before + 1,
  );
  assert.equal(h.id("audit-export-generate").props.disabled, false);
});
test("six locales and four themes retain native labels, format copy, busy state and escaped preview", async (t) => {
  let pending = deferred();
  const h = setup(t, (path) =>
    path === "/api/audit/export" ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  for (const locale of locales) {
    await set(h.id("top-locale"), locale);
    await set(h.id("audit-export-format"), "csv");
    for (const theme of themes) {
      await set(h.id("top-theme"), theme);
      const select = h.id("audit-export-format");
      assert.equal(select.type, "select");
      assert.equal(select.props.disabled, undefined);
      assert.ok(
        h
          .nodes()
          .some(
            (n) =>
              n.type === "label" &&
              n.props.for === "audit-export-format" &&
              h.text(n) === messages[locale].auditExportFormat,
          ),
      );
      assert.deepEqual(
        select.children.map((n) => h.text(n)),
        [messages[locale].auditFormatMarkdown, messages[locale].auditFormatCSV],
      );
      assert.ok(
        h.nodes().some((n) => h.text(n) === messages[locale].auditCSVHelp),
      );
      pending = deferred();
      const generation = h.start();
      await flush();
      h.noArtifact();
      assert.equal(h.id("audit-export-generate").props.disabled, true);
      assert.equal(h.id("audit-export-generate").props["aria-busy"], true);
      assert.equal(h.id("audit-export-format").props.disabled, undefined);
      pending.resolve(artifact("csv"));
      await generation;
      await flush();
      assert.equal(h.id("audit-export-generate").props.disabled, false);
      assert.equal(
        h.text(h.id("audit-export-download")),
        messages[locale].auditCSVDownload,
      );
      assert.ok(
        h
          .nodes()
          .some(
            (n) =>
              n.props.role === "status" &&
              h.text(n) === messages[locale].auditCSVReady,
          ),
      );
      assert.equal(h.id("audit-export-preview").text, literal);
      const count = h.exports().length,
        url = h.id("audit-export-download").props.href;
      await set(
        h.id("top-theme"),
        themes[(themes.indexOf(theme) + 1) % themes.length],
      );
      assert.equal(h.exports().length, count);
      assert.equal(h.id("audit-export-download").props.href, url);
      assert.equal(h.revoked.includes(url), false);
    }
  }
});

function fullArtifact(format = "markdown", content = literal) {
  return new Response(content, {
    headers: {
      "Content-Type":
        format === "csv"
          ? "text/csv; charset=utf-8"
          : "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="happy-audit-all-20261110T130000.${format === "csv" ? "csv" : "md"}"`,
      "Content-Length": String(new TextEncoder().encode(content).length),
    },
  });
}
test("all retained export uses committed filters without cursor or limit and previews only a bounded prefix", async (t) => {
  const prefix = "汉字,".repeat(30000);
  const content =
    prefix +
    "x".repeat(8 * 1024 * 1024 - new TextEncoder().encode(prefix).byteLength);
  const h = setup(t, (path, body) =>
    path === "/api/audit/export-all"
      ? fullArtifact(body.format, content)
      : undefined,
  );
  await h.login();
  await h.history();
  await set(h.id("audit-service"), "service-a");
  assert.equal(h.id("audit-full-export-generate").props.disabled, true);
  await h.search();
  await set(h.id("audit-export-format"), "csv");
  await click(h.id("audit-full-export-generate"));
  const requests = h.calls.filter((c) => c.path === "/api/audit/export-all");
  assert.equal(requests.length, 1);
  assert.equal(requests[0]!.body.query.service, "service-a");
  assert.ok(!("cursor" in requests[0]!.body.query));
  assert.ok(!("limit" in requests[0]!.body.query));
  assert.equal(h.exports().length, 0);
  assert.equal(h.blobs.length, 1);
  assert.equal(await h.blobs[0]!.text(), content);
  assert.ok(h.id("audit-full-export-preview").text!.length <= 16384);
  assert.ok(
    new TextEncoder().encode(h.id("audit-full-export-preview").text!)
      .byteLength <= 16384,
  );
  assert.equal(h.blobs[0]!.size, 8 * 1024 * 1024);
  assert.equal(
    h.id("audit-full-export-download").props.download,
    "happy-audit-all-20261110T130000.csv",
  );
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.ok(
        h
          .text(h.id("audit-full-export-help"))
          .includes(messages[locale].auditFullExportHelp),
      );
    }
  assert.equal(
    h.calls.filter((c) => c.path === "/api/audit/export-all").length,
    1,
  );
});
test("full-export cancel aborts the owned transport and late data cannot publish a download", async (t) => {
  const late = deferred();
  let signal: AbortSignal | undefined;
  const h = setup(t, (path, _body, init) => {
    if (path === "/api/audit/export-all") {
      signal = init.signal as AbortSignal;
      return late.promise;
    }
  });
  await h.login();
  await h.history();
  const pending = h
    .id("audit-full-export-generate")
    .props.onClick({ preventDefault() {} });
  await flush();
  await click(h.id("audit-full-export-cancel"));
  assert.equal(signal?.aborted, true);
  await pending;
  late.resolve(fullArtifact());
  await flush();
  assert.equal(h.blobs.length, 0);
  assert.ok(
    !h.nodes().some((n) => n.props.id === "audit-full-export-download"),
  );
  assert.ok(
    h
      .text(h.id("audit-full-export-cancelled"))
      .includes(messages["zh-Hans"].auditFullExportCancelled),
  );
});

for (const change of [
  "filter",
  "format",
  "locale",
  "navigation",
  "subview",
  "logout-relogin",
  "identity",
  "owner",
  "unmount",
]) {
  test(`full export aborts and refuses stale success/authority after ${change}`, async (t) => {
    const old = deferred();
    let signal: AbortSignal | undefined;
    const h = setup(t, (path, _body, init) => {
      if (path === "/api/audit/export-all") {
        signal = init.signal as AbortSignal;
        return old.promise;
      }
    });
    await h.login();
    await h.history();
    const pending = h
      .id("audit-full-export-generate")
      .props.onClick({ preventDefault() {} });
    await flush();
    await h
      .id("audit-full-export-generate")
      .props.onClick({ preventDefault() {} });
    assert.equal(
      h.calls.filter((c) => c.path === "/api/audit/export-all").length,
      1,
    );
    switch (change) {
      case "filter":
        await set(h.id("audit-service"), "another");
        break;
      case "format":
        await set(h.id("audit-export-format"), "csv");
        break;
      case "locale":
        await set(h.id("top-locale"), "fr");
        break;
      case "navigation":
        await click(h.id("nav-overview"));
        break;
      case "subview":
        await set(h.id("history-view"), "access");
        break;
      case "logout-relogin":
        await click(h.id("account-signout"));
        h.current.sessionStamp = "c".repeat(64);
        await h.login();
        break;
      case "identity":
        h.current.identityVersion++;
        await h.refresh();
        break;
      case "owner":
        h.current.ownerStamp = "d".repeat(64);
        await h.refresh();
        break;
      case "unmount":
        h.unmount();
        break;
    }
    assert.equal(signal?.aborted, true);
    await pending;
    old.resolve(
      new Response('{"code":"unauthorized"}', {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await flush();
    assert.equal(h.blobs.length, 0);
    assert.ok(
      !h.nodes().some((n) => n.props.id === "audit-full-export-download"),
    );
    assert.deepEqual(h.alertMessages(), []);
    assert.equal(h.exports().length, 0);
  });
}
test("full-export newer generation owns its busy state and blob, with no unavailable-endpoint fallback", async (t) => {
  const first = deferred(),
    second = deferred();
  let count = 0;
  const h = setup(t, (path) =>
    path === "/api/audit/export-all"
      ? ++count === 1
        ? first.promise
        : count === 2
          ? second.promise
          : new Response('{"code":"not_found"}', {
              status: 404,
              headers: { "Content-Type": "application/json" },
            })
      : undefined,
  );
  await h.login();
  await h.history();
  const a = h
    .id("audit-full-export-generate")
    .props.onClick({ preventDefault() {} });
  await flush();
  await set(h.id("audit-export-format"), "csv");
  await a;
  const b = h
    .id("audit-full-export-generate")
    .props.onClick({ preventDefault() {} });
  await flush();
  first.resolve(fullArtifact());
  await flush();
  assert.equal(h.id("audit-full-export-generate").props.disabled, true);
  assert.equal(h.blobs.length, 0);
  second.resolve(fullArtifact("csv"));
  await b;
  await flush();
  assert.equal(h.blobs.length, 1);
  const url = h.id("audit-full-export-download").props.href;
  await set(h.id("top-theme"), themes.find((v) => v !== "molin")!);
  assert.equal(h.id("audit-full-export-download").props.href, url);
  await set(h.id("audit-service"), "new");
  assert.deepEqual(h.revoked, [url]);
  await h.search();
  await click(h.id("audit-full-export-generate"));
  assert.equal(h.exports().length, 0);
  assert.ok(
    h
      .text(h.id("audit-full-export-error"))
      .includes(messages["zh-Hans"].auditFullExportFailed),
  );
  assert.ok(
    !h.nodes().some((n) => n.props.id === "audit-full-export-download"),
  );
});

test("current-page actor view narrows redacted rows without changing export scope or the next page", async (t) => {
  const row = (i: number, actor: string) => ({
    id: "event-" + i,
    jobId: "job-" + i,
    actor,
    service: "alpha",
    action: "tcp.configure",
    status: "succeeded",
    at: "2026-11-10T12:00:00Z",
  });
  const h = setup(t, (path, body) => {
    if (path !== "/api/audit/query") return;
    if (body.cursor === "next-page")
      return {
        cursor: "next-page",
        snapshotAt: row(1, "").at,
        entries: [row(4, "actor-3")],
      };
    return {
      cursor: "current-page",
      nextCursor: "next-page",
      snapshotAt: row(1, "").at,
      entries: [row(1, "actor-1"), row(2, "actor-2"), row(3, "actor-1")],
    };
  });
  const jobs = () =>
    h
      .nodes()
      .filter((n) => n.type === "code" && n.text?.startsWith("job-"))
      .map((n) => n.text);
  await h.login();
  await h.history();
  assert.deepEqual(jobs(), ["job-1", "job-2", "job-3"]);
  const reads = h.calls.length;
  const selector = h.id("audit-page-actor");
  assert.deepEqual(
    selector.children
      .filter((n) => n.type === "option")
      .map((n) => n.props.value),
    ["", "actor-1", "actor-2"],
  );
  await set(selector, "actor-1");
  assert.deepEqual(jobs(), ["job-1", "job-3"]);
  assert.equal(h.id("audit-page-actor-count").text, "本页显示 2 条，共 3 条。");
  assert.equal(
    h.id("audit-page-actor-scope").text,
    messages["zh-Hans"].auditPageActorScope,
  );
  assert.equal(h.calls.length, reads);
  await h.generate();
  assert.equal(h.exports()[0]!.body.query.cursor, "current-page");
  assert.equal(Object.hasOwn(h.exports()[0]!.body.query, "actor"), false);
  await set(selector, "");
  assert.deepEqual(jobs(), ["job-1", "job-2", "job-3"]);
  assert.ok(h.id("audit-export-download"));
  await set(selector, "actor-2");
  await click(h.button(messages["zh-Hans"].auditNext));
  assert.deepEqual(jobs(), ["job-4"]);
  assert.ok(!h.nodes().some((n) => n.props.id === "audit-page-actor"));
  await click(h.button(messages["zh-Hans"].auditPrevious));
  assert.deepEqual(jobs(), ["job-1", "job-2", "job-3"]);
});
