import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";
import {
  restoreDAVRecovery,
  previewDAVRecovery,
  validDAVBackupId,
  type DAVRecoveryPreview,
} from "../src/files-dav-recovery-api.ts";

test("restoration sends only the reviewed receipt and accepts only exact confirmed readback", async () => {
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const review: DAVRecoveryPreview = {
    backupId: "c".repeat(64),
    sourceId: "dav-" + "d".repeat(32),
    sha256: "e".repeat(64),
    etag: '"original"',
    name: "文档.bin",
    folder: [],
    bytes: 0,
    canRestore: true,
  };
  const signal = new AbortController().signal;
  let calls = 0;
  let mode = "valid";
  let copyName: string | undefined;
  const old = globalThis.fetch;
  setExpectedSession(authority.session);
  globalThis.fetch = async (url, req) => {
    calls++;
    assert.equal(url, "/api/files/dav-source/write/recovery/restore");
    assert.equal(req?.method, "POST");
    assert.equal(req?.redirect, "error");
    assert.equal(
      new Headers(req?.headers).get("X-Happy-Owner"),
      authority.owner,
    );
    assert.deepEqual(JSON.parse(String(req?.body)), {
      backupId: review.backupId,
      sourceId: review.sourceId,
      sha256: review.sha256,
      confirm: true,
      ...(copyName ? { copyName } : {}),
    });
    if (mode === "conflict")
      return davResponse(409, '{"code":"dav_source_file_exists"}');
    if (mode === "unknown") return new Response("{}", { status: 503 });
    const s = JSON.stringify({
      restored: true,
      backupId: review.backupId,
      sha256: mode === "wrong" ? "0".repeat(64) : review.sha256,
      ...(copyName
        ? { copyName: mode === "wrong-name" ? "different.bin" : copyName }
        : {}),
    });
    return new Response(s, {
      status: 201,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(new TextEncoder().encode(s).byteLength),
      },
    });
  };
  try {
    await assert.rejects(
      restoreDAVRecovery(authority, signal, { ...review, canRestore: false }),
      /dav_restore_rejected/,
    );
    assert.equal(calls, 0);
    await restoreDAVRecovery(authority, signal, review);
    mode = "conflict";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_rejected/,
    );
    mode = "unknown";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_unconfirmed/,
    );
    mode = "wrong";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_unconfirmed/,
    );
    assert.equal(calls, 4);
    for (const bad of [
      "",
      review.name,
      "../forbidden.bin",
      "x%2F.bin",
      "复本.",
    ]) {
      await assert.rejects(
        restoreDAVRecovery(authority, signal, review, bad),
        /dav_restore_rejected/,
      );
    }
    assert.equal(calls, 4);
    mode = "valid";
    copyName = "恢复 副本.bin";
    await restoreDAVRecovery(authority, signal, review, copyName);
    mode = "wrong-name";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review, copyName),
      /dav_restore_unconfirmed/,
    );
    assert.equal(calls, 6);
    setExpectedSession("");
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /files_forbidden/,
    );
    assert.equal(calls, 6);
  } finally {
    setExpectedSession("");
    globalThis.fetch = old;
  }
});

function davResponse(
  status: number,
  raw: string,
  type = "application/json",
  length = Buffer.byteLength(raw),
) {
  return new Response(raw, {
    status,
    headers: { "Content-Type": type, "Content-Length": String(length) },
  });
}

test("lost or mismatched DAV restore refusals keep the write uncertain and block a second submission", async (t) => {
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const review: DAVRecoveryPreview = {
    backupId: "c".repeat(64),
    sourceId: "dav-" + "d".repeat(32),
    sha256: "e".repeat(64),
    etag: '"old"',
    name: "report.txt",
    folder: [],
    bytes: 1,
    canRestore: true,
  };
  const old = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = old;
    setExpectedSession("");
  });
  setExpectedSession(authority.session);
  let attempts = 0;
  const conflict = '{"code":"dav_source_file_exists"}';
  let response = () => davResponse(409, "{}");
  globalThis.fetch = async (url, req) => {
    if (url === "/api/files/dav-source/write/recovery")
      return davResponse(200, JSON.stringify(review));
    assert.equal(url, "/api/files/dav-source/write/recovery/restore");
    attempts++;
    assert.equal(
      new Headers(req?.headers).get("X-Happy-Owner"),
      authority.owner,
    );
    return response();
  };
  const host = harness(
    async () => assert.fail("unexpected network"),
    undefined,
    {
      globals: { Error }, // Match the browser's shared Error constructor across API and SFC.
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId,
          previewDAVRecovery,
          restoreDAVRecovery,
        },
      },
    },
  );
  const mounted = host.mount("DAVRecoveryPanel.vue", {
    ...authority,
    active: true,
    locale: "en",
    receipt: review.backupId,
  });
  t.after(() => mounted.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  const click = async (id: string) => {
    const el = row(id);
    assert.ok(el, id);
    await el.props.onClick();
    await flush();
  };
  const approve = async () => {
    row("restore-ack")!.props["onUpdate:modelValue"](true);
    await flush();
  };
  const ok = () =>
    JSON.stringify({
      restored: true,
      backupId: review.backupId,
      sha256: review.sha256,
    });
  const ambiguous = [
    () => davResponse(409, "{}"),
    () => new Response(null, { status: 409 }),
    () => davResponse(409, "{"),
    () => davResponse(409, "<html>Proxy conflict</html>", "text/html"),
    () => davResponse(201, ok().slice(0, -1), "application/json", ok().length),
    () => davResponse(201, '{"restored":true}'),
  ];
  for (const [i, reply] of ambiguous.entries()) {
    review.backupId = i.toString().repeat(64);
    mounted.props.receipt = review.backupId;
    await flush();
    response = reply;
    await click("recovery-preview");
    await approve();
    await click("restore-confirm");
    assert.equal(attempts, i + 1);
    assert.ok(
      row("restore-unknown"),
      "missing or invalid receipt is not a refusal",
    );
    assert.ok(row("restore-verify"));
    assert.ok(!row("restore-done"));
    await click("recovery-preview");
    await approve();
    await click("restore-confirm");
    assert.equal(attempts, i + 1);
  }
  review.backupId = "f".repeat(64);
  mounted.props.receipt = review.backupId;
  await flush();
  response = () => davResponse(409, conflict);
  await click("recovery-preview");
  await approve();
  await click("restore-confirm");
  assert.ok(!row("restore-unknown"));
  assert.ok(!row("restore-done"));
  assert.equal(attempts, ambiguous.length + 1);
  response = () => davResponse(201, ok());
  await click("restore-confirm");
  assert.equal(attempts, ambiguous.length + 1);
  await approve();
  await click("restore-confirm");
  assert.ok(row("restore-done"));
  assert.equal(attempts, ambiguous.length + 2);
  const submit = () =>
    restoreDAVRecovery(authority, new AbortController().signal, review);
  for (response of [
    () => davResponse(409, conflict, "text/html"),
    () => davResponse(409, conflict, "application/json", conflict.length - 1),
    () =>
      davResponse(
        409,
        '{"code":"dav_source_changed","code":"dav_source_changed"}',
      ),
    () => davResponse(409, '{"code":"dav_source_changed","restored":true}'),
    () => davResponse(409, '{"code":"dav_source_write_unconfirmed"}'),
    () => davResponse(403, conflict),
    () => davResponse(429, "{}"),
    () => {
      throw Error("files_busy");
    },
  ])
    await assert.rejects(submit(), /dav_restore_unconfirmed/);
  response = () => davResponse(429, '{"code":"files_busy"}');
  await assert.rejects(submit(), /files_busy/);
  response = () => davResponse(403, '{"code":"files_forbidden"}');
  await assert.rejects(submit(), /files_forbidden/);
});
