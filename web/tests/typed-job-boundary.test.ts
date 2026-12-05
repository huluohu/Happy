import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  wolCancellationJobs,
  wolCancellationOwner,
  wolReadContext,
} from "../src/wol-model.ts";
const f = JSON.parse(
  readFileSync(
    new URL("./fixtures/wol-cancel-state.json", import.meta.url),
    "utf8",
  ),
);
const context = wolReadContext(f.plan, f.state.identityVersion)!,
  owner = wolCancellationOwner(f.state)!;
test("known DLNA public receipts participate in strict composed WoL proof without swallowing unknown fields", () => {
  const job = {
    id: "a".repeat(48),
    planId: "b".repeat(48),
    digest: "c".repeat(64),
    actor: "actor-" + "d".repeat(24),
    operation: "dlna.start",
    service: "owned-media",
    version: 0,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  const state = {
    ...f.state,
    schema: 24,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, job],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "dlna.unknown" },
    { resourcePath: "/private" },
    { actor: "raw-owner" },
    { code: "interrupted" },
    { status: "failed", code: "invented" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...job, ...patch }] },
        [],
      ),
      null,
    );
});

test("uninstalled WAF operation namespace is explicit fail-closed rather than legacy generic", async () => {
  const { installedReceiptJob } = await import("../src/typed-job-boundary.ts");
  assert.equal(installedReceiptJob({ operation: "waf.unknown" }), null);
  assert.equal(installedReceiptJob({ operation: "http.waf" }), null);
});
test("schema25 composed proof admits only installed exact public http.waf jobs", () => {
  const job = {
    id: "e".repeat(48),
    planId: "f".repeat(48),
    digest: "c".repeat(64),
    actor: "actor-" + "d".repeat(24),
    operation: "http.waf",
    service: "owned-http",
    version: 1,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  const state = {
    ...f.state,
    schema: 25,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, job],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "http.waf.unknown" },
    { operation: "waf.configure" },
    { waf: {} },
    { actor: "a".repeat(64) },
    { code: "interrupted" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...job, ...patch }] },
        [],
      ),
      null,
    );
});
test("closed WebDAV initializer and Rclone Job payloads compose without authorizing generic settlement", async () => {
  const { fixture, receipt } = await import("./rclone-fixture.ts");
  const approved = await fixture();
  const copy = receipt(approved);
  const dav = {
    id: "d".repeat(48),
    planId: "e".repeat(48),
    digest: "f".repeat(64),
    actor: "actor-" + "d".repeat(24),
    service: "private-dav",
    operation: "webdav.initialize",
    version: 0,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  const state = {
    ...f.state,
    version: Math.max(f.state.version, copy.version),
    schema: 25,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, copy, dav],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const j of [
    { ...copy, rclone: { ...copy.rclone, unexpected: true } },
    { ...copy, operation: "rclone.future" },
    { ...dav, operation: "webdav.configure" },
    { ...dav, subjectID: "not-public" },
    { ...dav, actor: "a".repeat(64) },
    { ...copy, version: state.version + 1 },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, j] },
        [],
      ),
      null,
    );
});
test("schema26 composes installed exact FTP public jobs and rejects future namespaces/schema", () => {
  const ftp = {
    id: "1".repeat(48),
    planId: "2".repeat(48),
    digest: "3".repeat(64),
    actor: "actor-" + "4".repeat(24),
    operation: "ftp.start",
    service: "private-ftps",
    version: 0,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  const state = {
    ...f.state,
    schema: 26,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, ftp],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "ftp.future" },
    { actor: "a".repeat(64) },
    { ftp: { enabled: true } },
    { status: "failed", code: "future" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...ftp, ...patch }] },
        [],
      ),
      null,
    );
  assert.equal(
    wolCancellationJobs(context, owner, { ...state, schema: 29 }, []),
    null,
  );
});
test("schema27 complete proof admits only installed closed Passkey jobs alongside FTP/WAF", () => {
  const job = {
    id: "5".repeat(48),
    planId: "6".repeat(48),
    digest: "7".repeat(64),
    actor: "actor-" + "8".repeat(24),
    operation: "identity.passkey.enroll",
    version: 0,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  const state = {
    ...f.state,
    schema: 27,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, job],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "identity.passkey.future" },
    { actor: "a".repeat(64) },
    { service: "should-not-occur" },
    { status: "failed", code: "future" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...job, ...patch }] },
        [],
      ),
      null,
    );
  assert.equal(
    wolCancellationJobs(context, owner, { ...state, schema: 29 }, []),
    null,
  );
});
test("schema31 admits only installed closed terminal Jobs without opening29–30 protocols/private State", async () => {
  const wire = JSON.parse(
    readFileSync(
      new URL(
        "./fixtures/terminal-native-cli-https-wire.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  const state = {
    ...f.state,
    schema: 31,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, wire.receipt],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "terminal.end" },
    { service: "ordinary-service-name" },
    { actor: "a".repeat(64) },
    { terminal: { command: "forbidden" } },
    { status: "failed", code: "future" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...wire.receipt, ...patch }] },
        [],
      ),
      null,
    );
  for (const schema of [29, 30, 34])
    assert.equal(
      wolCancellationJobs(context, owner, { ...state, schema }, []),
      null,
    );
  assert.equal(
    wolCancellationJobs(
      context,
      owner,
      { ...state, terminal: { private: true } },
      [],
    ),
    null,
  );
  for (const operation of [
    "cloudflared.start",
    "frp.start",
    "smb.initialize",
  ]) {
    const job = {
      ...f.state.jobs[0],
      id: "a".repeat(48),
      planId: "b".repeat(48),
      operation,
    };
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, job] },
        [],
      ),
      null,
    );
  }
});

test("schema32 complete proof admits only closed device authorization Jobs with independently installed older modules", async () => {
  const { wire } = JSON.parse(
    readFileSync(
      new URL("./fixtures/device-identity-http-wire.json", import.meta.url),
      "utf8",
    ),
  );
  const state = {
    ...f.state,
    schema: 32,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, wire.receipt],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { operation: "identity.device.future" },
    { operation: "device.approve" },
    { service: "ordinary-service" },
    { actor: "a".repeat(64) },
    { code: "interrupted" },
    { privateKey: "forbidden" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...wire.receipt, ...patch }] },
        [],
      ),
      null,
    );
  for (const schema of [29, 30, 34])
    assert.equal(
      wolCancellationJobs(context, owner, { ...state, schema }, []),
      null,
    );
  for (const key of [
    "deviceAuthorizations",
    "DeviceAuthorizations",
    "deviceIdentity",
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, [key]: { private: true } },
        [],
      ),
      null,
    );
});

test("schema33 full proof admits installed Docker public Jobs, never raw endpoint actors or private control state", () => {
  const wire = JSON.parse(
    readFileSync(new URL("./docker-go-golden.json", import.meta.url), "utf8"),
  );
  const job = { ...wire.stopExecute, actor: "actor-" + "a".repeat(24) };
  const state = {
    ...f.state,
    schema: 33,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, job],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { actor: wire.stopExecute.actor },
    { operation: "docker.future" },
    { service: "unix:///private/socket" },
    { code: "interrupted" },
    { status: "failed", code: "future" },
    { before: wire.stopReceipt.before },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...job, ...patch }] },
        [],
      ),
      null,
    );
  for (const schema of [29, 30, 34])
    assert.equal(
      wolCancellationJobs(context, owner, { ...state, schema }, []),
      null,
    );
  for (const key of ["docker", "Docker"])
    assert.equal(
      wolCancellationJobs(context, owner, { ...state, [key]: {} }, []),
      null,
    );
});

test("schema28 installs only exact Cloudflared public Jobs alongside31/32/33 and refuses private state and unknown29/30/34", async () => {
  const { installedReceiptJob } = await import("../src/typed-job-boundary.ts");
  const wire = JSON.parse(
    readFileSync(
      new URL("./fixtures/cloudflared-go-wire.json", import.meta.url),
      "utf8",
    ),
  );
  const job = wire.stopReceipt;
  assert.deepEqual(installedReceiptJob(job), job);
  for (const schema of [28, 31, 32, 33]) {
    const state = {
      ...f.state,
      schema,
      fileBrowser: { available: true, initialized: false, blocked: false },
      jobs: [...f.state.jobs, job],
    };
    assert.deepEqual(
      wolCancellationJobs(context, owner, state, []),
      state.jobs,
    );
    for (const key of ["cloudflared", "Cloudflared"])
      assert.equal(
        wolCancellationJobs(context, owner, { ...state, [key]: {} }, []),
        null,
      );
  }
  for (const patch of [
    { operation: "cloudflared.future" },
    { actor: "a".repeat(64) },
    { sourceService: "private" },
    { componentSHA256: "a".repeat(64) },
    { status: "failed", code: "future" },
  ])
    assert.equal(installedReceiptJob({ ...job, ...patch }), null);
  for (const schema of [29, 30, 34])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        {
          ...f.state,
          schema,
          fileBrowser: { available: true, initialized: false, blocked: false },
          jobs: [...f.state.jobs, job],
        },
        [],
      ),
      null,
    );
});

test("schemas 34 through 36 keep MCP jobs closed and reject unknown schema 37", () => {
  const metadata = {
    grantId: "a".repeat(48),
    names: ["alpha"],
    expires: "2099-01-01T00:00:00Z",
    configVersion: 0,
  };
  const job = {
    id: "e".repeat(48),
    planId: "f".repeat(48),
    digest: "c".repeat(64),
    actor: "actor-" + "d".repeat(24),
    operation: "mcp.grant.create",
    version: 0,
    at: "2026-11-18T00:00:00Z",
    status: "succeeded",
    mcpGrant: metadata,
  };
  const state = {
    ...f.state,
    schema: 34,
    canManageMCPGrants: true,
    fileBrowser: { available: true, initialized: false, blocked: false },
    jobs: [...f.state.jobs, job],
  };
  assert.equal(
    wolCancellationJobs(context, owner, { ...state, schema: 37 }, []),
    null,
  );
  for (const schema of [34, 35, 36]) {
    const accepted = { ...state, schema };
    assert.deepEqual(
      wolCancellationJobs(context, owner, accepted, []),
      accepted.jobs,
    );
    for (const canManageMCPGrants of [false, null])
      assert.equal(
        wolCancellationJobs(
          context,
          owner,
          { ...accepted, canManageMCPGrants },
          [],
        ),
        null,
      );
    for (const patch of [
      { operation: "mcp.future" },
      { mcpGrant: null },
      { token: "secret" },
    ])
      assert.equal(
        wolCancellationJobs(
          context,
          owner,
          { ...accepted, jobs: [{ ...job, ...patch }] },
          [],
        ),
        null,
      );
  }
});
