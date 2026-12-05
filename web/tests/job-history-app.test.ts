/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App host with synthetic transport fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
import * as shared from "../src/api.ts";

const m = messages["zh-Hans"];
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const short = (j: { id: string }) => j.id.slice(0, 12);
const jobs = (count: number) =>
  Array.from({ length: count }, (_, i) => ({
    id: `job-${String(i).padStart(8, "0")}-authorized`,
    planId: `plan-${i}`,
    service: "docs",
    version: i + 1,
    status: "succeeded",
    code: "",
    // Intentionally not timestamp-sorted: append order is authoritative.
    at: i % 2 ? "2026-11-10T12:00:00Z" : "2026-11-10T13:00:00Z",
  }));
const service = (name = "docs") => ({
  name,
  kind: "tcp",
  listen: "127.0.0.1:8443",
  target: "127.0.0.1:8080",
  enabled: false,
});
function deferred<T = any>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}
function setup(
  t: test.TestContext,
  count = 101,
  override?: (path: string, body: any) => any,
) {
  const current: any = {
    schema: 18,
    version: 37,
    appliedVersion: 37,
    identityVersion: 7,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: true,
    canManageAccounts: true,
    writeBlocked: false,
    snapshots: [],
    services: [],
    jobs: jobs(count),
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: any }[] = [],
    published: any[] = [],
    blobs: Blob[] = [],
    revoked: string[] = [];
  const fetch = globalThis.fetch,
    create = URL.createObjectURL,
    revoke = URL.revokeObjectURL;
  let signedIn = false;
  URL.createObjectURL = (blob) => {
    blobs.push(blob);
    return `blob:job-history-${blobs.length}`;
  };
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url),
      body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ path, body });
    let value: any = override?.(path, body);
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
        cursor: body.cursor || "audit-current",
        snapshotAt: "2026-11-10T12:00:00Z",
        nextCursor: "audit-next",
        entries: [],
      };
    else if (path === "/api/audit/export")
      value = new Response("synthetic current audit page", {
        headers: {
          "Content-Type": "text/markdown; charset=utf-8",
          "Content-Disposition":
            'attachment; filename="happy-audit-20261110T120000.md"',
        },
      });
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
      api: async (path: string, body?: any) => {
        const value: any = await shared.api(path, body);
        if (path === "state") {
          Object.freeze(value.jobs);
          published.push(value);
        }
        return value;
      },
      authenticationTransaction: (f: any, valid?: () => boolean) =>
        !valid || valid() ? f() : undefined,
    },
  });
  const mounted = h.mount("App.vue");
  t.after(() => {
    try {
      mounted.app.unmount();
    } finally {
      globalThis.fetch = fetch;
      URL.createObjectURL = create;
      URL.revokeObjectURL = revoke;
      shared.setExpectedSession("");
    }
  });
  const button = (label: string) => {
    const n = h
      .nodes()
      .find((n) => n.type === "button" && text(n).trim() === label);
    assert.ok(n, label);
    return n;
  };
  const submit = async (id?: string) => {
    const form = h.nodes().find(
      (n) =>
        n.type === "form" &&
        n.props.onSubmit &&
        (!id ||
          n.children.some(function contains(c): boolean {
            return c.props.id === id || c.children.some(contains);
          })),
    );
    assert.ok(form);
    await form.props.onSubmit({ preventDefault() {} });
    await flush();
  };
  return {
    ...h,
    current,
    calls,
    published,
    blobs,
    revoked,
    button,
    submit,
    get focused() {
      return h.focused;
    },
    login: async () => {
      await flush();
      await set(h.id("login-username"), "owner");
      await set(h.id("login-password"), "synthetic-only");
      await submit("login-username");
    },
    history: async () => click(h.id("nav-history")),
    refresh: async () => click(button(m.refresh)),
    rows: () => {
      const table =
        h.nodes().find((n) => n.props.id === "job-history-table") ??
        h.nodes().find((n) => n.type === "table");
      const tbody = table?.children.find((n) => n.type === "tbody");
      return (
        tbody?.children
          .filter((n) => n.type === "tr")
          .map((n) => text(n.children[0]!)) ?? []
      );
    },
    range: () => text(h.id("job-history-range")).replace(/\s+/g, " ").trim(),
    page: () => text(h.id("job-history-page")).replace(/\s+/g, " ").trim(),
  };
}

test("actual App reaches the oldest of 101 authorized jobs instead of silently capping at 100", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  assert.ok(!h.rows().includes(short(h.current.jobs[0])));
  assert.ok(
    h.nodes().some((n) => n.props.id === "job-history-next"),
    "native next-page control makes older authorized jobs reachable",
  );
  const source = h.published.at(-1).jobs;
  const order = source.map(short);
  const seen = [...h.rows()];
  while (!h.id("job-history-next").props.disabled) {
    await click(h.id("job-history-next"));
    seen.push(...h.rows());
  }
  assert.deepEqual(seen, [...h.current.jobs].reverse().map(short));
  assert.equal(new Set(seen).size, 101, "truncated fixture IDs remain unique");
  assert.deepEqual(
    source.map(short),
    order,
    "canonical authorized append order is never mutated",
  );
  assert.equal(h.range(), "101–101 / 101");
  assert.equal(h.page(), `${m.layoutPage} 6 / 6`);
  assert.equal(h.id("job-history-next").props.disabled, true);
  const backwards = [...h.rows()];
  while (!h.id("job-history-previous").props.disabled) {
    await click(h.id("job-history-previous"));
    backwards.push(...h.rows());
  }
  assert.equal(backwards.length, 101);
  assert.equal(h.range(), "1–20 / 101");
});

for (const count of [0, 1, 20, 21, 101]) {
  test(`actual App exposes native bounded ranges for ${count} authorized jobs`, async (t) => {
    const h = setup(t, count);
    await h.login();
    await h.history();
    assert.equal(h.rows().length, Math.min(20, count));
    assert.equal(
      h.range(),
      `${count ? 1 : 0}–${Math.min(20, count)} / ${count}`,
    );
    assert.equal(
      h.page(),
      `${m.layoutPage} 1 / ${Math.max(1, Math.ceil(count / 20))}`,
    );
    assert.equal(h.id("job-history-previous").props.disabled, true);
    assert.equal(h.id("job-history-next").props.disabled, count <= 20);
    assert.equal(h.id("job-history-next").type, "button");
    assert.equal(h.id("job-history-next").props.type, "button");
    assert.equal(h.id("job-history-next").props["aria-label"], m.layoutNext);
    assert.equal(
      h.id("job-history-previous").props["aria-label"],
      m.layoutPrevious,
    );
    const ids = h
      .nodes()
      .map((n) => n.props.id)
      .filter(Boolean);
    assert.equal(new Set(ids).size, ids.length);
    if (!count) assert.ok(h.nodes().some((n) => text(n) === m.noJobs));
    if (count > 20) {
      h.id("job-history-next").focus();
      await click(h.id("job-history-next"));
      assert.equal(
        h.focused,
        "job-history-next",
        "page update does not steal native-button focus",
      );
      assert.equal(h.range(), `21–${Math.min(40, count)} / ${count}`);
      assert.equal(h.id("job-history-previous").props.disabled, false);
    }
  });
}

test("actual App renders at most 20 of 10000 already-loaded authorized jobs and reports finite 500 pages", async (t) => {
  const h = setup(t, 10000);
  await h.login();
  await h.history();
  assert.equal(h.page(), `${m.layoutPage} 1 / 500`);
  assert.deepEqual(h.rows(), h.current.jobs.slice(-20).reverse().map(short));
  await click(h.id("job-history-next"));
  assert.equal(h.rows().length, 20);
  assert.equal(h.range(), "21–40 / 10000");
});

test("same-session refresh preserves valid pages, updates membership/status and persists shrink/empty clamps", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  for (let i = 0; i < 5; i++) await click(h.id("job-history-next"));
  const appended = jobs(102);
  h.current.jobs = appended;
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 6 / 6`);
  assert.deepEqual(
    h.rows(),
    appended.slice(0, 2).reverse().map(short),
    "append shifts membership, unlike an audit snapshot",
  );
  h.current.jobs[0].status = "failed";
  h.current.jobs[0].code = "request_failed";
  await h.refresh();
  assert.ok(text(h.id("job-history-table")).includes("request_failed"));
  assert.equal(h.page(), `${m.layoutPage} 6 / 6`);
  h.current.jobs = jobs(21);
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 2 / 2`);
  assert.equal(h.range(), "21–21 / 21");
  h.current.jobs = jobs(101);
  await h.refresh();
  assert.equal(
    h.page(),
    `${m.layoutPage} 2 / 6`,
    "old invalid page six cannot reappear after growth",
  );
  h.current.jobs = [];
  await h.refresh();
  assert.equal(h.range(), "0–0 / 0");
  h.current.jobs = jobs(101);
  await h.refresh();
  assert.equal(
    h.page(),
    `${m.layoutPage} 1 / 6`,
    "empty clamp is retained after growth",
  );
});

test("job paging does no transport/storage/write and preserves audit committed query, draft and prepared Blob", async (t) => {
  const h = setup(t);
  await h.login();
  await click(h.id("nav-forwarding"));
  await set(h.id("name"), "detached-draft");
  await set(h.id("listen"), "127.0.0.1:9443");
  await set(h.id("target"), "127.0.0.1:9080");
  await h.history();
  await set(h.id("audit-service"), "committed-service");
  await h.submit("audit-service");
  await set(h.id("audit-service"), "uncommitted-draft");
  await click(h.id("audit-export-generate"));
  const download = h.id("audit-export-download"),
    preview = h.id("audit-export-preview");
  const calls = structuredClone(h.calls),
    storage = [...h.storage],
    revoked = [...h.revoked];
  await click(h.id("job-history-next"));
  await click(h.id("job-history-next"));
  await click(h.id("job-history-previous"));
  assert.deepEqual(
    h.calls,
    calls,
    "no fetch, approval, receipt or write dispatch",
  );
  assert.deepEqual(h.storage, storage);
  assert.deepEqual(h.revoked, revoked);
  assert.equal(h.id("audit-export-download"), download);
  assert.equal(h.id("audit-export-preview"), preview);
  assert.equal(h.id("audit-service").value, "uncommitted-draft");
  await click(h.id("audit-export-generate"));
  const exports = h.calls.filter((c) => c.path === "/api/audit/export");
  assert.equal(exports.at(-1)!.body.query.cursor, "audit-current");
  assert.equal(exports.at(-1)!.body.query.service, "committed-service");
  await click(h.id("nav-forwarding"));
  assert.equal(h.id("name").value, "detached-draft");
  assert.equal(h.id("listen").value, "127.0.0.1:9443");
  assert.equal(h.id("target").value, "127.0.0.1:9080");
  // The mounted host has no URL/history adapter. Guard the local presentation owner too.
  const source = readFileSync(
    new URL("../src/App.vue", import.meta.url),
    "utf8",
  );
  const owner = source.slice(
    source.indexOf("const jobHistoryPage"),
    source.indexOf("const auditPager"),
  );
  assert.doesNotMatch(
    owner,
    /api\(|localStorage|sessionStorage|location|pushState|replaceState/,
  );
});

test("job paging preserves the audit next/previous cursor history", async (t) => {
  const h = setup(t, 101, (path, body) => {
    if (path !== "/api/audit/query") return undefined;
    const cursor = body.cursor || "audit-current";
    return {
      cursor,
      snapshotAt: "2026-11-10T12:00:00Z",
      nextCursor:
        cursor === "audit-current"
          ? "audit-second"
          : cursor === "audit-second"
            ? "audit-third"
            : "",
      entries: [],
    };
  });
  await h.login();
  await h.history();
  await set(h.id("audit-service"), "uncommitted-draft");
  assert.equal(h.button(m.auditPrevious).props.disabled, true);
  await click(h.button(m.auditNext));
  let calls = structuredClone(h.calls);
  await click(h.id("job-history-next"));
  assert.deepEqual(h.calls, calls);
  assert.equal(h.button(m.auditPrevious).props.disabled, false);
  await click(h.button(m.auditNext));
  calls = structuredClone(h.calls);
  await click(h.id("job-history-next"));
  assert.deepEqual(h.calls, calls);
  assert.equal(h.button(m.auditNext).props.disabled, true);
  await click(h.id("audit-export-generate"));
  const exported = h.calls.filter((c) => c.path === "/api/audit/export").at(-1);
  assert.equal(exported!.body.query.cursor, "audit-third");
  assert.equal(exported!.body.query.service, "");
  await click(h.button(m.auditPrevious));
  calls = structuredClone(h.calls);
  await click(h.id("job-history-previous"));
  assert.deepEqual(h.calls, calls);
  await click(h.button(m.auditPrevious));
  assert.equal(h.button(m.auditPrevious).props.disabled, true);
  assert.equal(h.button(m.auditNext).props.disabled, false);
  assert.equal(h.id("audit-service").value, "uncommitted-draft");
  assert.equal(h.page(), `${m.layoutPage} 2 / 6`);
  assert.deepEqual(
    h.calls
      .filter((c) => c.path === "/api/audit/query")
      .map((c) => c.body.cursor || ""),
    ["", "audit-second", "audit-third", "audit-second", "audit-current"],
  );
});

test("job paging does not discard a deferred audit query response", async (t) => {
  const pending = deferred();
  let delay = false;
  const h = setup(t, 101, (path) =>
    path === "/api/audit/query" && delay ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  await set(h.id("audit-service"), "committed-later");
  delay = true;
  const searching = h.submit("audit-service");
  await flush();
  assert.equal(h.id("audit-export-generate").props.disabled, true);
  const calls = structuredClone(h.calls);
  await click(h.id("job-history-next"));
  await click(h.id("job-history-next"));
  await click(h.id("job-history-previous"));
  assert.deepEqual(h.calls, calls);
  pending.resolve({
    cursor: "deferred-current",
    snapshotAt: "2026-11-10T12:00:00Z",
    nextCursor: "deferred-next",
    entries: [
      {
        id: "deferred-audit-entry",
        jobId: "deferred-audit-job",
        actor: "synthetic-actor",
        service: "committed-later",
        action: "tcp.configure",
        status: "succeeded",
        at: "2026-11-10T12:00:00Z",
      },
    ],
  });
  await searching;
  await flush();
  assert.ok(
    h
      .nodes()
      .some((n) => n.type === "code" && text(n) === "deferred-audit-job"),
  );
  assert.equal(h.button(m.auditNext).props.disabled, false);
  assert.equal(h.id("audit-export-generate").props.disabled, false);
  await click(h.id("audit-export-generate"));
  const exported = h.calls.filter((c) => c.path === "/api/audit/export").at(-1);
  assert.equal(exported!.body.query.cursor, "deferred-current");
  assert.equal(exported!.body.query.service, "committed-later");
  assert.equal(h.page(), `${m.layoutPage} 2 / 6`);
});

test("job paging preserves an in-flight audit export generation", async (t) => {
  const pending = deferred<Response>();
  const h = setup(t, 101, (path) =>
    path === "/api/audit/export" ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  const generating = h.id("audit-export-generate").props.onClick({
    preventDefault() {},
  });
  await flush();
  await click(h.id("job-history-next"));
  assert.equal(h.id("audit-export-generate").props["aria-busy"], true);
  pending.resolve(
    new Response("retained pending generation", {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
          'attachment; filename="happy-audit-20261110T120000.md"',
      },
    }),
  );
  await generating;
  await flush();
  assert.equal(
    text(h.id("audit-export-preview")),
    "retained pending generation",
  );
  assert.equal(h.revoked.length, 0);
});

test("paging retains snapshot latest-ten scope and selected loaded service draft", async (t) => {
  const h = setup(t);
  h.current.snapshots = Array.from({ length: 12 }, (_, i) => ({
    version: i + 1,
    services: [service(`snapshot-${i}`)],
  }));
  await h.login();
  await h.history();
  const snapshotButtons = () =>
    h
      .nodes()
      .filter((n) => n.type === "button" && text(n).includes("snapshot-"));
  const before = snapshotButtons();
  assert.equal(before.length, 10);
  assert.ok(!before.some((n) => text(n).endsWith("snapshot-0")));
  await click(h.id("job-history-next"));
  assert.deepEqual(snapshotButtons(), before);
  await click(before[3]!);
  assert.equal(h.id("name").value, "snapshot-8");
  await h.history();
  await click(h.id("job-history-next"));
  await click(h.id("nav-forwarding"));
  assert.equal(h.id("name").value, "snapshot-8");
});

test("off-page exact original receipt clears uncertainty; mismatched off-page receipt and unknown warning remain", async (t) => {
  let reviewed: any;
  const receipt = {
    id: "original-job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 38,
    status: "unknown",
    code: "persistence_uncertain",
    at: "2026-11-10T12:00:00Z",
  };
  const h = setup(t, 101, (path, body) => {
    if (path === "/api/preview")
      return (reviewed = {
        id: "original",
        actor: "owner",
        version: 37,
        after: body,
        before: service(),
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      });
    if (path === "/api/execute") return receipt;
  });
  h.current.services = [service()];
  await h.login();
  await click(h.id("nav-forwarding"));
  await click(h.button(m.edit));
  await h.submit("name");
  assert.ok(reviewed);
  await click(h.button(m.execute));
  await click(h.id("account-expiry"));
  h.current.sessionStamp = "c".repeat(64);
  await h.login();
  await h.history();
  h.current.jobs = [
    { ...receipt, status: "succeeded", code: "", digest: "0".repeat(64) },
    ...jobs(101),
  ];
  await h.refresh();
  assert.ok(h.nodes().some((n) => n.props.id === "service-receipt-check"));
  assert.ok(!h.rows().includes(short(receipt)));
  const before = h.calls.length;
  await click(h.id("job-history-next"));
  assert.equal(h.calls.length, before);
  h.id("service-receipt-check");
  h.current.jobs = [
    { ...receipt, status: "succeeded", code: "" },
    {
      ...jobs(1)[0],
      id: "unknown-old-job",
      planId: "unknown-old-plan",
      status: "unknown",
      code: "outcome_unknown",
    },
    ...jobs(101),
  ];
  await h.refresh();
  assert.ok(!h.nodes().some((n) => n.props.id === "service-receipt-check"));
  assert.ok(!h.rows().includes(short({ id: "unknown-old-job" })));
  assert.ok(
    h
      .nodes()
      .some(
        (n) =>
          n.type === "p" &&
          n.props.class === "caption" &&
          text(n).trim() === m.unknown,
      ),
    "full-array unknown warning includes jobs outside the visible twenty",
  );
  await click(h.id("nav-forwarding"));
  assert.equal(
    h.id("root-preview").props.disabled,
    false,
    "only the exact off-page receipt releases the original fence",
  );
  assert.equal(h.calls.filter((c) => c.path === "/api/execute").length, 1);
});

for (const transition of ["session", "owner", "identity"] as const) {
  test(`actual ${transition} context transition resets paging and removes prior authorized rows`, async (t) => {
    const h = setup(t);
    await h.login();
    await h.history();
    await click(h.id("job-history-next"));
    if (transition === "session") h.current.sessionStamp = "c".repeat(64);
    if (transition === "owner") h.current.ownerStamp = "d".repeat(64);
    if (transition === "identity") h.current.identityVersion++;
    h.current.jobs = jobs(41).map((j: any) => ({
      ...j,
      id: j.id.replace("job-", "new-"),
    }));
    await h.refresh();
    assert.equal(h.page(), `${m.layoutPage} 1 / 3`);
    assert.ok(h.rows().every((id) => id.startsWith("new-")));
    assert.ok(
      !h.nodes().some((n) => n.type === "code" && text(n).startsWith("job-")),
    );
  });
}

test("deferred old-session state cannot restore old rows or page after signout and another owner's login", async (t) => {
  const pending = deferred();
  let delay = false;
  const h = setup(t, 101, (path) =>
    path === "/api/state" && delay ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  await click(h.id("job-history-next"));
  delay = true;
  const old = h.button(m.refresh).props.onClick({ preventDefault() {} });
  await flush();
  await click(h.id("account-signout"));
  assert.equal(h.rows().length, 0);
  assert.ok(!h.nodes().some((n) => n.props.id === "job-history-next"));
  delay = false;
  const previous = structuredClone(h.current);
  h.current.sessionStamp = "c".repeat(64);
  h.current.ownerStamp = "d".repeat(64);
  h.current.jobs = jobs(41).map((j: any) => ({
    ...j,
    id: j.id.replace("job-", "new-"),
  }));
  await h.login();
  await h.history();
  assert.equal(h.page(), `${m.layoutPage} 1 / 3`);
  pending.resolve(previous);
  await old;
  await flush();
  assert.equal(h.page(), `${m.layoutPage} 1 / 3`);
  assert.ok(h.rows().every((id) => id.startsWith("new-")));
});

test("ordinary routes/subviews and all six locales/four themes preserve page using shared native labels", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  await click(h.id("job-history-next"));
  await set(h.id("history-view"), "access");
  await set(h.id("history-view"), "audit");
  await click(h.id("nav-overview"));
  await h.history();
  assert.equal(h.page(), `${m.layoutPage} 2 / 6`);
  const order = h.rows();
  for (const locale of locales) {
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(h.page(), `${messages[locale].layoutPage} 2 / 6`);
      assert.deepEqual(h.rows(), order);
      assert.equal(
        h.id("job-history-next").props["aria-label"],
        messages[locale].layoutNext,
      );
      assert.equal(
        h.id("job-history-previous").props["aria-label"],
        messages[locale].layoutPrevious,
      );
      assert.equal(h.id("job-history-next").props.disabled, false);
    }
  }
});

// These scenarios exercise the actual App through the same mounted host as the
// original paging cases. They need the existing Vue/compiler dependency set.
test("combined loaded-history filters run before paging and every criterion resets page one", async (t) => {
  const h = setup(t, 83);
  h.current.jobs = h.current.jobs.map((j: any, i: number) => ({
    ...j,
    service: i % 2 ? "other" : "docs",
    status: i % 4 ? "succeeded" : "failed",
  }));
  await h.login();
  await h.history();
  await click(h.id("job-history-next"));
  await set(h.id("job-history-service"), "docs");
  assert.equal(h.page(), `${m.layoutPage} 1 / 3`);
  assert.equal(h.range(), "1–20 / 42");
  await click(h.id("job-history-next"));
  await set(h.id("job-history-status"), "failed");
  assert.equal(h.page(), `${m.layoutPage} 1 / 2`);
  assert.equal(h.range(), "1–20 / 21");
  await click(h.id("job-history-next"));
  await set(h.id("job-history-prefix"), " job-0000000 ");
  assert.equal(h.page(), `${m.layoutPage} 1 / 1`);
  assert.deepEqual(h.rows(), ["job-00000008", "job-00000004", "job-00000000"]);
  assert.ok(text(h.id("job-history-scope")).includes(m.jobHistoryLoadedScope));
  assert.equal(h.id("job-history-service").props.maxlength, "48");
  assert.equal(h.id("job-history-prefix").props.maxlength, "128");
});

test("filtered refresh retains criteria and persists shrink and empty-to-growth clamps", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  await set(h.id("job-history-service"), "docs");
  await set(h.id("job-history-status"), "succeeded");
  await set(h.id("job-history-prefix"), "job-");
  for (let i = 0; i < 5; i++) await click(h.id("job-history-next"));
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 6 / 6`);
  h.current.jobs = jobs(21);
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 2 / 2`);
  h.current.jobs = jobs(101);
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 2 / 6`);
  h.current.jobs = [];
  await h.refresh();
  assert.equal(h.range(), "0–0 / 0");
  assert.ok(h.nodes().some((n) => text(n) === m.noJobs));
  h.current.jobs = jobs(101);
  await h.refresh();
  assert.equal(h.page(), `${m.layoutPage} 1 / 6`);
  assert.equal(h.id("job-history-service").value, "docs");
  assert.equal(h.id("job-history-status").value, "succeeded");
  assert.equal(h.id("job-history-prefix").value, "job-");
});

test("an absent selected status remains explicit with no matches and safe novel labels", async (t) => {
  const h = setup(t, 21);
  h.current.jobs[0].status = "<future>";
  h.current.jobs[1].status = "toString";
  await h.login();
  await h.history();
  const options = () =>
    h.id("job-history-status").children.filter((n) => n.type === "option");
  assert.ok(options().some((n) => text(n) === "<future>"));
  assert.ok(options().some((n) => text(n) === "toString"));
  await set(h.id("job-history-status"), "<future>");
  h.current.jobs = jobs(21);
  await h.refresh();
  assert.equal(h.id("job-history-status").value, "<future>");
  assert.ok(options().some((n) => n.props.value === "<future>"));
  assert.equal(h.range(), "0–0 / 0");
  assert.ok(
    text(h.id("job-history-no-matches")).includes(m.jobHistoryNoMatches),
  );
  await set(h.id("job-history-status"), "");
  assert.equal(h.range(), "1–20 / 21");
});

for (const transition of ["session", "owner", "identity"] as const) {
  test(`${transition} authority change clears every filter before displaying replacement jobs`, async (t) => {
    const h = setup(t);
    await h.login();
    await h.history();
    await set(h.id("job-history-service"), "docs");
    await set(h.id("job-history-status"), "succeeded");
    await set(h.id("job-history-prefix"), "job-");
    await click(h.id("job-history-next"));
    if (transition === "session") h.current.sessionStamp = "c".repeat(64);
    if (transition === "owner") h.current.ownerStamp = "d".repeat(64);
    if (transition === "identity") h.current.identityVersion++;
    h.current.jobs = jobs(41).map((j: any) => ({
      ...j,
      id: j.id.replace("job-", "new-"),
      service: "new",
      status: "running",
    }));
    await h.refresh();
    for (const id of ["service", "status", "prefix"])
      assert.equal(h.id("job-history-" + id).value, "");
    assert.equal(h.page(), `${m.layoutPage} 1 / 3`);
    assert.ok(h.rows().every((id) => id.startsWith("new-")));
    assert.ok(
      !h
        .id("job-history-status")
        .children.some((n) => n.props.value === "succeeded"),
    );
  });
}

test("route, history subview and all preference combinations retain local criteria and page", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  await set(h.id("job-history-service"), "docs");
  await set(h.id("job-history-status"), "succeeded");
  await set(h.id("job-history-prefix"), "job-");
  await click(h.id("job-history-next"));
  await set(h.id("history-view"), "access");
  await set(h.id("history-view"), "audit");
  await click(h.id("nav-overview"));
  await h.history();
  const order = h.rows();
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(h.id("job-history-service").value, "docs");
      assert.equal(h.id("job-history-status").value, "succeeded");
      assert.equal(h.id("job-history-prefix").value, "job-");
      assert.equal(h.page(), `${messages[locale].layoutPage} 2 / 6`);
      assert.deepEqual(h.rows(), order);
      assert.equal(h.id("job-history-clear").props.disabled, false);
      assert.equal(
        text(h.id("job-history-clear")),
        messages[locale].jobHistoryClear,
      );
      assert.equal(
        text(h.id("job-history-clear-prefix")),
        messages[locale].jobHistoryClearPrefix,
      );
    }
});

test("local filter and clear actions preserve audit cursors, drafts, prepared artifacts and transport", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  await set(h.id("audit-service"), "committed-service");
  await h.submit("audit-service");
  await set(h.id("audit-service"), "uncommitted-draft");
  await click(h.id("audit-export-generate"));
  const download = h.id("audit-export-download"),
    preview = h.id("audit-export-preview");
  const calls = structuredClone(h.calls),
    storage = [...h.storage],
    revoked = [...h.revoked],
    blobs = [...h.blobs];
  await set(h.id("job-history-service"), "docs");
  await set(h.id("job-history-status"), "succeeded");
  await set(h.id("job-history-prefix"), "job-");
  await click(h.id("job-history-next"));
  await click(h.id("job-history-clear-prefix"));
  await click(h.id("job-history-clear-service"));
  await click(h.id("job-history-clear"));
  assert.deepEqual(h.calls, calls);
  assert.deepEqual(h.storage, storage);
  assert.deepEqual(h.revoked, revoked);
  assert.deepEqual(h.blobs, blobs);
  assert.equal(h.id("audit-export-download"), download);
  assert.equal(h.id("audit-export-preview"), preview);
  assert.equal(h.id("audit-service").value, "uncommitted-draft");
  await click(h.id("audit-export-generate"));
  const exported = h.calls.filter((c) => c.path === "/api/audit/export").at(-1);
  assert.equal(exported!.body.query.cursor, "audit-current");
  assert.equal(exported!.body.query.service, "committed-service");
});

test("local filtering and clearing preserve an in-flight audit export", async (t) => {
  const pending = deferred<Response>();
  const h = setup(t, 101, (path) =>
    path === "/api/audit/export" ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  const generating = h
    .id("audit-export-generate")
    .props.onClick({ preventDefault() {} });
  await flush();
  const calls = structuredClone(h.calls);
  await set(h.id("job-history-service"), "absent");
  await set(h.id("job-history-status"), "succeeded");
  await set(h.id("job-history-prefix"), "job-");
  await click(h.id("job-history-clear"));
  assert.deepEqual(h.calls, calls);
  assert.equal(h.id("audit-export-generate").props["aria-busy"], true);
  pending.resolve(
    new Response("pending filtered export", {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
          'attachment; filename="happy-audit-20261110T120000.md"',
      },
    }),
  );
  await generating;
  await flush();
  assert.equal(text(h.id("audit-export-preview")), "pending filtered export");
  assert.equal(h.revoked.length, 0);
});

test("field and clear-all actions focus their live inputs while inactive or empty actions stay inert", async (t) => {
  const h = setup(t);
  await h.login();
  await h.history();
  const clearAll = h.id("job-history-clear");
  assert.equal(clearAll.props.disabled, true);
  await set(h.id("job-history-service"), "docs");
  await set(h.id("job-history-prefix"), "job-");
  const serviceInput = h.id("job-history-service"),
    prefixInput = h.id("job-history-prefix");
  await click(h.id("job-history-clear-prefix"));
  assert.equal(h.focused, "job-history-prefix");
  assert.equal(h.id("job-history-prefix"), prefixInput);
  await click(h.id("job-history-clear-service"));
  assert.equal(h.focused, "job-history-service");
  assert.equal(h.id("job-history-service"), serviceInput);
  await set(h.id("job-history-service"), "docs");
  const staleClear = h.id("job-history-clear-service");
  clearAll.focus();
  await click(clearAll);
  assert.equal(h.focused, "job-history-service");
  assert.equal(h.id("job-history-service"), serviceInput);
  assert.equal(h.id("job-history-clear"), clearAll);
  assert.equal(clearAll.props.disabled, true);
  prefixInput.focus();
  await click(clearAll);
  assert.equal(
    h.focused,
    "job-history-prefix",
    "empty criteria make a stale clear-all action inert",
  );
  await set(h.id("job-history-service"), "docs");
  await set(h.id("history-view"), "access");
  h.id("history-view").focus();
  await click(clearAll);
  assert.equal(
    h.focused,
    "history-view",
    "inactive audit controls cannot steal focus",
  );
  assert.equal(h.id("job-history-service").value, "docs");
  await set(h.id("history-view"), "audit");
  await click(h.id("nav-forwarding"));
  h.id("name").focus();
  await click(staleClear);
  await click(clearAll);
  assert.equal(
    h.focused,
    "name",
    "an unmounted history control cannot steal focus",
  );
  await h.history();
  assert.equal(
    h.id("job-history-service").value,
    "docs",
    "inactive actions cannot clear retained criteria",
  );
});

test("filter-excluded original receipts reconcile against full jobs and hidden unknowns still warn", async (t) => {
  const receipt = {
    id: "original-job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 38,
    status: "unknown",
    code: "persistence_uncertain",
    at: "2026-11-10T12:00:00Z",
  };
  const h = setup(t, 101, (path, body) => {
    if (path === "/api/preview")
      return {
        id: "original",
        actor: "owner",
        version: 37,
        after: body,
        before: service(),
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
    if (path === "/api/execute") return receipt;
  });
  h.current.services = [service()];
  await h.login();
  await click(h.id("nav-forwarding"));
  await click(h.button(m.edit));
  await h.submit("name");
  await click(h.button(m.execute));
  await click(h.id("account-expiry"));
  h.current.sessionStamp = "c".repeat(64);
  await h.login();
  await h.history();
  await set(h.id("job-history-service"), "absent");
  await set(h.id("job-history-status"), "succeeded");
  await set(h.id("job-history-prefix"), "excluded-");
  const calls = h.calls.length;
  h.current.jobs = [
    { ...receipt, status: "succeeded", code: "", digest: "0".repeat(64) },
    ...jobs(101),
  ];
  await h.refresh();
  h.id("service-receipt-check");
  assert.equal(h.rows().length, 0);
  h.current.jobs = [
    { ...receipt, status: "succeeded", code: "" },
    {
      ...jobs(1)[0],
      id: "hidden-unknown",
      status: "unknown",
      code: "outcome_unknown",
    },
    ...jobs(101),
  ];
  await h.refresh();
  assert.ok(!h.nodes().some((n) => n.props.id === "service-receipt-check"));
  assert.equal(h.rows().length, 0);
  assert.ok(
    h
      .nodes()
      .some(
        (n) =>
          n.type === "p" &&
          n.props.class === "caption" &&
          text(n).trim() === m.unknown,
      ),
  );
  assert.equal(
    h.calls.length,
    calls + 2,
    "only explicit state refreshes dispatch",
  );
  await click(h.id("nav-forwarding"));
  assert.equal(h.id("root-preview").props.disabled, false);
  assert.equal(h.calls.filter((c) => c.path === "/api/execute").length, 1);
});

test("real Vue text-model composition commits the prefix only after IME completion", async (t) => {
  const { createRequire } = await import("node:module");
  const { vModelText } = createRequire(import.meta.url)("vue");
  const directive: any = vModelText;
  const created = directive.created;
  const listeners = new Map<string, (event: any) => void>();
  let input: any;
  directive.created = (el: any, ...args: any[]) => {
    if (args[1].props?.id === "job-history-prefix") {
      input = el;
      el.tagName = "INPUT";
      el.addEventListener = (type: string, listener: (event: any) => void) =>
        listeners.set(type, listener);
      el.dispatchEvent = (event: Event) => {
        listeners.get(event.type)?.({ type: event.type, target: el });
        return true;
      };
    }
    return created?.(el, ...args);
  };
  t.after(() => {
    directive.created = created;
  });
  const h = setup(t);
  await h.login();
  await h.history();
  await click(h.id("job-history-next"));
  const calls = structuredClone(h.calls);
  assert.ok(input);
  assert.ok(listeners.has("input"));
  assert.ok(listeners.has("compositionstart"));
  assert.ok(listeners.has("compositionend"));
  listeners.get("compositionstart")!({ target: input });
  input.value = "job-0000000";
  listeners.get("input")!({ target: input });
  await flush();
  assert.equal(h.page(), `${m.layoutPage} 2 / 6`);
  assert.equal(h.range(), "21–40 / 101");
  listeners.get("compositionend")!({ target: input });
  await flush();
  assert.equal(h.page(), `${m.layoutPage} 1 / 1`);
  assert.equal(h.range(), "1–10 / 10");
  assert.deepEqual(h.calls, calls);
});

// Task2 authored mounted-host scenarios. They require the existing Vue/compiler
// dependencies; actual-body offline tests separately execute App lifecycle code.
test("job CSV captures just the filtered visible page, with explicit escaped preview and no request", async (t) => {
  const h = setup(t, 41);
  h.current.canWrite = false;
  await h.login();
  await h.history();
  await set(h.id("job-history-service"), "docs");
  await click(h.id("job-history-next"));
  const calls = structuredClone(h.calls),
    storage = [...h.storage];
  h.id("job-history-export-generate").focus();
  await click(h.id("job-history-export-generate"));
  const link = h.id("job-history-export-download"),
    preview = text(h.id("job-history-export-preview"));
  assert.equal(h.focused, "job-history-export-generate");
  assert.match(link.props.download, /^happy-jobs-\d{8}T\d{6}\.csv$/);
  assert.equal(link.props.href, "blob:job-history-1");
  assert.equal(h.blobs[0]!.type, "text/csv; charset=utf-8");
  assert.equal(await h.blobs[0]!.text(), preview);
  assert.ok(
    preview.indexOf(short(h.current.jobs[20])) <
      preview.indexOf(short(h.current.jobs[1])),
  );
  assert.ok(
    !preview.includes(short(h.current.jobs[40])) &&
      !preview.includes("authorized") &&
      !preview.includes("docs"),
  );
  assert.equal(preview.split("\r\n").length, 23);
  assert.deepEqual(h.calls, calls);
  assert.deepEqual(h.storage, storage);
  assert.equal(
    text(h.id("job-history-export-status")).trim(),
    m.jobHistoryExportReady,
  );
});
for (const count of [0, 1, 20, 21])
  test(`mounted job CSV supports ${count} loaded jobs including empty metadata`, async (t) => {
    const h = setup(t, count);
    await h.login();
    await h.history();
    await click(h.id("job-history-export-generate"));
    assert.equal(
      text(h.id("job-history-export-preview")).split("\r\n").length,
      Math.min(count, 20) + 3,
    );
  });
test("job export replacement/filter/page clears revoke only job URLs and preserve prepared audit", async (t) => {
  const h = setup(t, 41);
  await h.login();
  await h.history();
  await click(h.id("audit-export-generate"));
  const audit = h.id("audit-export-download"),
    auditPreview = h.id("audit-export-preview");
  await click(h.id("job-history-export-generate"));
  await click(h.id("job-history-export-generate"));
  assert.deepEqual(h.revoked, ["blob:job-history-2"]);
  const calls = structuredClone(h.calls);
  await set(h.id("job-history-service"), "docs");
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
  await click(h.id("job-history-export-generate"));
  await click(h.id("job-history-next"));
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-preview"),
  );
  assert.equal(h.id("audit-export-download"), audit);
  assert.equal(h.id("audit-export-preview"), auditPreview);
  assert.deepEqual(h.calls, calls);
  assert.ok(!h.revoked.includes("blob:job-history-1"));
});
test("job URL creation failure clears old artifact and shows localized inline alert without stale download", async (t) => {
  const h = setup(t, 1);
  await h.login();
  await h.history();
  await click(h.id("job-history-export-generate"));
  URL.createObjectURL = () => {
    throw Error("synthetic unavailable URL");
  };
  await click(h.id("job-history-export-generate"));
  assert.equal(
    text(h.id("job-history-export-error")).trim(),
    m.job_export_failed,
  );
  assert.equal(h.id("job-history-export-error").props.role, "alert");
  assert.ok(
    !h
      .nodes()
      .some(
        (n) =>
          n.props.id === "job-history-export-download" ||
          n.props.id === "job-history-export-preview",
      ),
  );
  assert.deepEqual(h.revoked, ["blob:job-history-1"]);
});
test("job export clears at refresh start and later publication, while allowing still-authorized loaded page", async (t) => {
  let delay = false;
  const pending = deferred(),
    h = setup(t, 1, (path) =>
      path === "/api/state" && delay ? pending.promise : undefined,
    );
  await h.login();
  await h.history();
  await click(h.id("job-history-export-generate"));
  delay = true;
  const refreshing = h.refresh();
  await flush();
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
  await click(h.id("job-history-export-generate"));
  h.id("job-history-export-download");
  pending.resolve(structuredClone(h.current));
  await refreshing;
  await flush();
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
});
test("job locale/navigation/session invalidation differs from theme-only preservation", async (t) => {
  const h = setup(t, 1);
  await h.login();
  await h.history();
  await click(h.id("job-history-export-generate"));
  const download = h.id("job-history-export-download"),
    preview = h.id("job-history-export-preview");
  await set(h.id("top-theme"), "jize");
  assert.equal(h.id("job-history-export-download"), download);
  assert.equal(h.id("job-history-export-preview"), preview);
  await set(h.id("top-locale"), "en");
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
  await click(h.id("job-history-export-generate"));
  const stale = h.id("job-history-export-generate");
  await set(h.id("history-view"), "access");
  await click(stale);
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
  await set(h.id("history-view"), "audit");
  await click(stale);
  await click(h.id("nav-overview"));
  await click(stale);
  await h.history();
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
  await click(h.id("job-history-export-generate"));
  await click(h.id("account-expiry"));
  await click(stale);
  assert.ok(
    !h.nodes().some((n) => n.props.id === "job-history-export-download"),
  );
});

test("pending audit export and its later URL never replace a prepared job artifact", async (t) => {
  const pending = deferred<Response>();
  const h = setup(t, 21, (path) =>
    path === "/api/audit/export" ? pending.promise : undefined,
  );
  await h.login();
  await h.history();
  const generating = h
    .id("audit-export-generate")
    .props.onClick({ preventDefault() {} });
  await flush();
  await click(h.id("job-history-export-generate"));
  const download = h.id("job-history-export-download"),
    preview = h.id("job-history-export-preview");
  assert.equal(h.id("audit-export-generate").props["aria-busy"], true);
  pending.resolve(
    new Response("separate audit bytes", {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
          'attachment; filename="happy-audit-20261110T120000.md"',
      },
    }),
  );
  await generating;
  await flush();
  assert.equal(h.id("job-history-export-download"), download);
  assert.equal(h.id("job-history-export-preview"), preview);
  assert.equal(download.props.href, "blob:job-history-1");
  assert.equal(h.id("audit-export-download").props.href, "blob:job-history-2");
  assert.deepEqual(h.revoked, []);
});

test("job export has six-locale native copy and theme changes preserve each prepared artifact", async (t) => {
  const h = setup(t, 1);
  await h.login();
  await h.history();
  for (const locale of locales) {
    await set(h.id("top-locale"), locale);
    assert.ok(
      !h.nodes().some((n) => n.props.id === "job-history-export-download"),
    );
    await click(h.id("job-history-export-generate"));
    const download = h.id("job-history-export-download"),
      preview = h.id("job-history-export-preview");
    assert.equal(
      text(h.id("job-history-export-generate")).trim(),
      messages[locale].jobHistoryExport,
    );
    assert.equal(
      text(h.id("job-history-csv-help")).trim(),
      messages[locale].jobHistoryCSVHelp,
    );
    assert.equal(
      text(h.id("job-history-export-status")).trim(),
      messages[locale].jobHistoryExportReady,
    );
    assert.equal(text(download).trim(), messages[locale].jobHistoryDownload);
    for (const theme of themes) {
      await set(h.id("top-theme"), theme);
      assert.equal(h.id("job-history-export-download"), download);
      assert.equal(h.id("job-history-export-preview"), preview);
    }
  }
});
