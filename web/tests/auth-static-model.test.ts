import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
const load = async (file: string) => {
  const url = new URL("../src/" + file + ".ts", import.meta.url);
  assert.ok(existsSync(url), file + " must implement the public contract");
  return import(url.href);
};
test("auth paths are bounded canonical segments; redirect and private credentials remain separate", async () => {
  const m = await load("business-auth-model");
  const policy = {
    version: "rebuild-v1",
    mode: "session",
    excludedPaths: ["/public"],
  };
  assert.equal(m.businessAuthError(policy, "static"), null);
  for (const path of [
    "/",
    "/public/",
    "/a//b",
    "/%2f",
    "/a/../b",
    "/a/.happy-auth/b",
    "/a?b",
    "/a:b",
  ])
    assert.equal(
      m.businessAuthError({ ...policy, excludedPaths: [path] }, "http"),
      "business-auth-excluded",
    );
  assert.equal(
    m.businessAuthError(policy, "http", "redirect"),
    "business-auth-mode",
  );
  assert.equal(m.businessUsernameValid("業務"), true);
  for (const name of ["", "a:b", "a\n", "界".repeat(22)])
    assert.equal(m.businessUsernameValid(name), false);
});
test("static policy is optional; custom404 and SPA are exclusive and filenames bounded", async () => {
  const m = await load("static-site-policy");
  assert.equal(m.staticPolicyError(undefined), null);
  const p = {
    version: "rebuild-v1",
    cacheMode: "revalidate",
    indexFiles: ["index.html"],
  };
  assert.equal(m.staticPolicyError(p), null);
  for (const name of [
    "../a.html",
    "/a.html",
    "a/.hidden.html",
    "a/.happy-auth/i.html",
    "a.js",
    "index.htm",
  ])
    assert.equal(
      m.staticPolicyError({ ...p, notFoundFile: name }),
      "static-not-found",
    );
  assert.equal(
    m.staticPolicyError({ ...p, indexFiles: ["dir/index.html"] }),
    "static-index",
  );
  assert.equal(
    m.staticPolicyError({
      ...p,
      notFoundFile: "404.html",
      spaFallback: "index.html",
    }),
    "static-fallback",
  );
});
test("root receipts verify only the original public tuple including empty normal operation", async () => {
  const m = await load("service-receipt");
  const plan = {
    id: "p",
    digest: "a".repeat(64),
    version: 7,
    after: { name: "docs" },
  };
  const receipt = m.serviceReceipt(plan);
  const job = {
    id: "j",
    planId: "p",
    digest: plan.digest,
    service: "docs",
    status: "succeeded",
    at: "2026-11-07T12:00:00Z",
    version: 8,
  };
  assert.equal(m.serviceReceiptOutcome(receipt, [job]), "succeeded");
  assert.equal(
    m.serviceReceiptOutcome(receipt, [
      { ...job, status: "failed", code: "site_changed" },
    ]),
    "failed",
  );
  for (const delta of [
    { id: "" },
    { planId: "other" },
    { digest: "b".repeat(64) },
    { service: "other" },
    { version: 7 },
    { operation: "http.frontend_tls" },
    { status: "running" },
    { status: "unknown" },
  ])
    assert.equal(
      m.serviceReceiptOutcome(receipt, [{ ...job, ...delta }]),
      "unknown",
    );
  assert.equal(
    m.serviceReceiptOutcome({ ...receipt, jobId: "original" }, [job]),
    "unknown",
  );
  assert.equal(m.serviceReceiptOutcome(receipt, [job, job]), "unknown");
  assert.equal(m.serviceReceiptOutcome(null, [job]), "unknown");
  assert.deepEqual(Object.keys(receipt).sort(), [
    "digest",
    "jobAt",
    "jobId",
    "operation",
    "planId",
    "restoreVersion",
    "service",
    "version",
  ]);
});

test("receipt shape and terminal code consistency fail closed without pinning mutable status/code", async () => {
  const m = await load("service-receipt");
  const receipt = m.serviceReceipt({
    id: "p",
    digest: "d".repeat(64),
    version: 3,
    after: { name: "docs" },
  });
  const job = {
    id: "job",
    planId: "p",
    service: "docs",
    digest: "d".repeat(64),
    version: 4,
    status: "succeeded",
    at: "2026-11-07T12:00:00Z",
  };
  for (const delta of [
    { at: undefined },
    { at: "not-a-date" },
    { at: 3 },
    { code: "site_changed" },
    { status: "failed", code: undefined },
    { status: "failed", code: 42 },
    { status: "failed", code: "persistence_uncertain" },
    { status: "failed", code: "outcome_unknown" },
    { status: "failed", code: "unsafe\ntext" },
    { restoreVersion: 9 },
    { restoreVersion: "0" },
    { id: 44 },
    { operation: null },
  ])
    assert.equal(
      m.serviceReceiptOutcome(receipt, [{ ...job, ...delta }]),
      "unknown",
      JSON.stringify(delta),
    );
  assert.equal(
    m.serviceReceiptOutcome(receipt, [
      { ...job, operation: "", restoreVersion: 0 },
    ]),
    "succeeded",
  );
  const observed = { ...receipt, jobId: "job", jobAt: job.at };
  assert.equal(
    m.serviceReceiptOutcome(observed, [
      { ...job, status: "failed", code: "site_changed" },
    ]),
    "failed",
  );
  assert.equal(
    m.serviceReceiptOutcome(observed, [{ ...job, at: "2026-11-07T12:00:01Z" }]),
    "unknown",
  );
});

test("visitor sets validate every row in visual order without normalizing usernames", async () => {
  const m = await load("business-auth-model");
  assert.equal(typeof m.businessAuthUsersError, "function");
  const row = (
    username = "Alice",
    password = "Long unique password 19281",
  ) => ({ key: username, username, password, show: false });
  assert.equal(m.businessAuthUsersError([row()]), null);
  assert.equal(
    m.businessAuthUsersError(
      Array.from({ length: 8 }, (_, i) => row("user" + i)),
    ),
    null,
  );
  for (const count of [0, 9])
    assert.deepEqual(
      m.businessAuthUsersError(
        Array.from({ length: count }, (_, i) => row("u" + i)),
      ),
      { index: 0, field: "users", code: "count" },
    );
  assert.equal(
    m.businessAuthUsersError([
      row("Alice"),
      row("alice"),
      row(" Alice"),
      row("é"),
      row("e\u0301"),
    ]),
    null,
  );
  assert.deepEqual(m.businessAuthUsersError([row(), row("Alice")]), {
    index: 1,
    field: "username",
    code: "duplicate",
  });
  assert.deepEqual(
    m.businessAuthUsersError([row("Alice", "short"), row("Alice")]),
    { index: 0, field: "password", code: "password" },
  );
  for (const name of [
    "",
    "a:b",
    "a\n",
    "\ud800",
    "界".repeat(22),
    "a".repeat(65),
  ])
    assert.deepEqual(m.businessAuthUsersError([row(name)]), {
      index: 0,
      field: "username",
      code: "username",
    });
  for (const name of ["a".repeat(64), "界".repeat(21), " A ", "😀"])
    assert.equal(m.businessAuthUsersError([row(name)]), null);
  for (const password of [
    "a".repeat(14),
    "a".repeat(129),
    "\ud800" + "a".repeat(15),
    "a" + "\u0301".repeat(512),
  ])
    assert.deepEqual(m.businessAuthUsersError([row("A", password)]), {
      index: 0,
      field: "password",
      code: "password",
    });
  for (const password of [
    "a".repeat(15),
    "😀".repeat(128),
    "e\u0301".repeat(15),
  ])
    assert.equal(m.businessAuthUsersError([row("A", password)]), null);
});

test("count-bearing plans never expand the detached receipt projection", async () => {
  const { serviceReceipt } = await load("service-receipt");
  const receipt = serviceReceipt({
    id: "p",
    after: { name: "docs" },
    version: 3,
    digest: "a".repeat(64),
    businessAuthUserCount: 8,
  });
  assert.deepEqual(Object.keys(receipt).sort(), [
    "digest",
    "jobAt",
    "jobId",
    "operation",
    "planId",
    "restoreVersion",
    "service",
    "version",
  ]);
});
