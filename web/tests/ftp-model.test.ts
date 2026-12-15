import test from "node:test";
import assert from "node:assert/strict";
import {
  ftpForm,
  ftpDecodeKey,
  ftpPayload,
  ftpField,
  decodeFTPJob,
  decodeFTPStatus,
  decodeFTPReview,
  ftpReceipt,
  ftpReceiptJob,
  restoreFTPRecovery,
} from "../src/ftp-model.ts";
const h = (n: number, c = "a") => c.repeat(n);
const context = {
  session: h(64, "a"),
  owner: h(64, "b"),
  identity: 3,
  version: 7,
  active: true,
  current: true,
  allowed: true,
  blocked: false,
};
export function fixture() {
  const form = ftpForm();
  form.name = "owned-ftps";
  form.certificate = "fixture-cert";
  const request = ftpPayload(form, 0, h(48, "c"), h(48, "d"));
  const record = {
    name: form.name,
    revision: 0,
    enabled: false,
    phase: "initializing",
    ownerId: h(64, "e"),
    identityEpoch: h(64, "f"),
    resourceId: "ftp-" + h(32, "1"),
    subjects: [{ username: "alice", subjectId: "ftpsub-" + h(32, "2") }],
    limits: {
      MaxFileBytes: 67108864,
      MaxTotalBytes: 268435456,
      MaxEntries: 1024,
    },
    config: { ...request.config, ServiceID: "ftp-" + h(32, "1") },
    certificate: form.certificate,
    certificateSHA256: h(64, "3"),
    materialId: h(48, "d"),
    materialRevision: 8,
    leafSHA256: h(64, "4"),
    digest: h(64, "5"),
  };
  const review = {
    id: h(48, "6"),
    name: form.name,
    operation: "ftp.start",
    version: 0,
    configVersion: 7,
    identityVersion: 3,
    digest: h(64, "7"),
    expires: new Date(Date.now() + 60000).toISOString(),
    record,
  };
  const job = {
    operation: "ftp.start",
    service: form.name,
    planId: review.id,
    id: h(48, "8"),
    actor: record.ownerId,
    digest: review.digest,
    status: "succeeded",
    version: 7,
    at: "2026-11-17T12:00:00Z",
  };
  return { form, request, record, review, job };
}
test("FTP form keeps raw invalid policy, exact scope and every budget", () => {
  const { form } = fixture();
  assert.equal(ftpField(form), null);
  const copy = structuredClone(form);
  copy.listen = "0.0.0.0:23230";
  assert.equal(ftpField(copy), "listen");
  copy.listen = form.listen;
  copy.passiveLast = "23270";
  assert.equal(ftpField(copy), "passiveLast");
  copy.passiveLast = form.passiveLast;
  copy.cidrs = "127.0.0.2/8";
  assert.equal(ftpField(copy), "cidrs");
  copy.cidrs = form.cidrs;
  copy.sessionSeconds = "1";
  assert.equal(ftpField(copy), "sessionSeconds");
  assert.equal(copy.sessionSeconds, "1");
});
test("FTPS fractional seconds round-trip only from the selected restart-locked inventory", () => {
  const { review } = fixture();
  const row = {
    ...review.record,
    revision: 1,
    enabled: true,
    phase: "ready",
    runtime: "restart_locked",
    config: {
      ...review.record.config,
      IdleTimeout: 1_000_000_001,
      TransferTimeout: 2_000_000_003,
      SessionTimeout: 2_000_000_004,
    },
  };
  const inventory = decodeFTPStatus({
    version: 1,
    services: [row],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  });
  assert.ok(inventory);
  const selected = inventory.services[0]!;
  const source = { inventory, selected };
  const form = ftpForm(selected);
  assert.equal(ftpField(form), "idleSeconds");
  assert.equal(ftpField(form, source), null);
  assert.deepEqual(ftpPayload(form, 1, h(48), h(48), source).config, {
    ...row.config,
    ServiceID: "",
  });
  assert.throws(() => ftpPayload(form, 1, h(48), h(48)));
  assert.throws(() => ftpPayload(form, 2, h(48), h(48), source));
  assert.throws(() =>
    ftpPayload(form, 1, h(48), h(48), {
      inventory,
      selected: { ...selected, resourceId: "ftp-" + h(32, "7") },
    }),
  );
  for (const patch of [
    { idleSeconds: "1.5" },
    { transferSeconds: "2.000000005" },
    { sessionSeconds: "2.000000002" },
    { listen: "127.0.0.1:24100" },
  ])
    assert.throws(() =>
      ftpPayload({ ...form, ...patch }, 1, h(48), h(48), source),
    );
  selected.runtime = "stopped";
  assert.throws(() => ftpPayload(form, 1, h(48), h(48), source));
});

test("FTP closed status/review validates nested policy and original request binding", () => {
  const { review, request, record } = fixture();
  assert.ok(
    decodeFTPReview(review, {
      context,
      request,
      certificateSHA256: record.certificateSHA256,
      leafSHA256: record.leafSHA256,
      usernames: ["alice"],
      existing: null,
    }),
  );
  const bad = structuredClone(review);
  bad.record.config.ImplicitTLS = true;
  assert.equal(
    decodeFTPReview(bad, {
      context,
      request,
      certificateSHA256: record.certificateSHA256,
      leafSHA256: record.leafSHA256,
      usernames: ["alice"],
      existing: null,
    }),
    null,
  );
  const status = {
    version: 1,
    services: [
      {
        ...record,
        revision: 1,
        phase: "ready",
        enabled: true,
        runtime: "restart_locked",
      },
    ],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  };
  assert.ok(decodeFTPStatus(status));
  assert.equal(decodeFTPStatus({ ...status, extra: true }), null);
  const extra = structuredClone(status);
  Object.assign(extra.services[0].limits, { path: "/private" });
  assert.equal(decodeFTPStatus(extra), null);
  assert.equal(
    decodeFTPStatus({
      ...status,
      services: [...status.services, ...status.services],
    }),
    null,
  );
});
test("FTP strict Job grammar and immutable original owner receipt never trust status alone", () => {
  const { review, job } = fixture();
  const r = ftpReceipt(review, context);
  assert.ok(decodeFTPJob(job));
  assert.ok(ftpReceiptJob(r, job));
  for (const bad of [
    { ...job, key: "execute" },
    { ...job, status: "succeeded", code: "interrupted" },
    { ...job, actor: "someone" },
    { ...job, operation: "ftp.copy" },
    { ...job, at: "yesterday" },
    { ...job, version: 8 },
    { ...job, actor: h(64, "a") },
    { ...job, planId: h(48, "b") },
  ])
    assert.equal(ftpReceiptJob(r, bad), null);
  assert.ok(decodeFTPJob({ ...job, actor: "actor-" + h(24) }, true));
  assert.equal(decodeFTPJob(job, true), null);
  const pinned = { ...r, jobId: job.id, jobAt: job.at };
  assert.equal(
    ftpReceiptJob(pinned, { ...job, at: "2026-11-17T12:00:01Z" }),
    null,
  );
});
test("FTP detached multi-unknown recovery excludes executable state and original book cannot be rebased", () => {
  const { review } = fixture();
  const a = ftpReceipt(review, context);
  const b = { ...a, planId: h(48, "9"), digest: h(64, "a") };
  const value = { receipts: [a, b] };
  assert.deepEqual(restoreFTPRecovery(value), [a, b]);
  for (const bad of [
    { receipts: [a, a] },
    { receipts: [{ ...a, key: "live-key" }] },
    { receipts: [{ ...a, review }] },
    { receipts: [{ ...a, identityVersion: 0 }] },
    { receipts: [{ ...a, resourceId: "/home" }] },
  ])
    assert.equal(restoreFTPRecovery(bad), null);
  assert.deepEqual(restoreFTPRecovery(null), []);
  assert.equal(a.identityVersion, 3);
  assert.equal(JSON.stringify(a).includes("materialId"), false);
});

test("FTP exact identities, unsafe versions, status/address contradictions and every nested extra fail closed", () => {
  const { record, review, job } = fixture();
  for (const extra of ["path", "privateKey", "key", "authStageId"]) {
    assert.equal(
      decodeFTPStatus({
        version: 1,
        services: [
          {
            ...record,
            revision: 1,
            phase: "ready",
            runtime: "stopped",
            [extra]: "forbidden",
          },
        ],
        credentialMode: "transient-business-verifiers",
        tlsMode: "short-term-sealed-memory",
      }),
      null,
    );
  }
  assert.equal(
    decodeFTPJob({ ...job, version: Number.MAX_SAFE_INTEGER + 1 }),
    null,
  );
  assert.equal(decodeFTPJob({ ...job, at: "2026-02-30T12:00:00Z" }), null);
  assert.equal(
    decodeFTPJob({ ...job, operation: "ftp.start ", code: "" }),
    null,
  );
  const r = ftpReceipt(review, context);
  assert.equal(
    restoreFTPRecovery({ receipts: [{ ...r, ownerStamp: "actor-" + h(24) }] }),
    null,
  );
  const status = {
    version: 1,
    services: [
      {
        ...record,
        revision: 1,
        phase: "ready",
        runtime: "listening",
        address: "127.0.0.2:23230",
      },
    ],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  };
  assert.equal(decodeFTPStatus(status), null);
});

test("FTP bounded key decoder rejects malformed UTF8, BOM and oversize without normalizing bytes", () => {
  const bytes = new TextEncoder().encode("synthetic fixture PEM bytes");
  assert.equal(ftpDecodeKey(bytes), "synthetic fixture PEM bytes");
  for (const bad of [
    new Uint8Array(),
    new Uint8Array(4097),
    new Uint8Array([0xc0, 0xaf]),
    new Uint8Array([0xef, 0xbb, 0xbf, 65]),
  ])
    assert.throws(() => ftpDecodeKey(bad));
});

test("FTP existing-resource start endpoint cannot substitute a valid exact-stop approval", () => {
  const { review, request, record } = fixture();
  const existing = {
    ...record,
    phase: "ready" as const,
    revision: 1,
    enabled: true,
  };
  const start = { ...review, version: 1, record: existing };
  const expected = {
    context,
    request: { ...request, version: 1 },
    certificateSHA256: record.certificateSHA256,
    leafSHA256: record.leafSHA256,
    usernames: ["alice"],
    existing,
  };
  assert.ok(decodeFTPReview(start, expected));
  assert.equal(
    decodeFTPReview({ ...start, operation: "ftp.stop" }, expected),
    null,
  );
  assert.equal(decodeFTPReview(start, { context, existing }), null);
  assert.ok(
    decodeFTPReview({ ...start, operation: "ftp.stop" }, { context, existing }),
  );
});

test("FTPS control cannot consume a passive port, but old records stay editable", () => {
  const { record } = fixture();
  for (const port of [23231, 23234, 23238]) {
    const listen = "127.0.0.1:" + port;
    const status = decodeFTPStatus({
      version: 1,
      services: [
        {
          ...record,
          revision: 1,
          phase: "ready",
          runtime: "stopped",
          config: { ...record.config, ControlListen: listen },
        },
      ],
      credentialMode: "transient-business-verifiers",
      tlsMode: "short-term-sealed-memory",
    });
    assert.ok(status);
    const draft = ftpForm(status.services[0]);
    assert.equal(draft.listen, listen);
    assert.equal(ftpField(draft), "listen");
    assert.throws(() => ftpPayload(draft, 1, h(48), h(48)));
    assert.equal(draft.listen, listen);
    for (const free of [23230, 23239]) {
      draft.listen = "127.0.0.1:" + free;
      assert.equal(ftpField(draft), null);
    }
  }
});
