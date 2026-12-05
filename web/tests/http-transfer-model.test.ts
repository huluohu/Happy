import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import { diagnosticMessage } from "../src/service-http-model.ts";
import { service } from "./http-transfer-fixture.ts";
async function model() {
  assert.ok(
    existsSync(new URL("../src/http-transfer-model.ts", import.meta.url)),
    "raw transfer draft owner exists",
  );
  return await import("../src/http-transfer-model.ts");
}
test("disabled defaults preserve legacy nil and enabled default budgets", async () => {
  const m = await model(),
    d = m.transferDraft();
  assert.deepEqual(d, {
    enabled: false,
    totalSeconds: "120",
    uploadSeconds: "120",
    responseHeaderSeconds: "15",
  });
  assert.equal(m.transferPolicy(d), undefined);
  d.enabled = true;
  assert.deepEqual(m.transferPolicy(d), {
    version: "bounded-v1",
    totalSeconds: 120,
    uploadSeconds: 120,
    responseHeaderSeconds: 15,
  });
});
test("raw invalid strings and cross-budget bounds fail without rewriting input", async () => {
  const m = await model();
  for (const field of [
    "totalSeconds",
    "uploadSeconds",
    "responseHeaderSeconds",
  ] as const)
    for (const raw of [
      "",
      " ",
      "1.5",
      "1e2",
      "Infinity",
      "NaN",
      "+5",
      "-5",
      " 5",
      "5 ",
      "5\n",
      "5\r\n",
      "5\t",
      "５",
    ]) {
      const d = { ...m.transferDraft(), enabled: true, [field]: raw };
      assert.notEqual(m.transferErrorField(d), null, field + raw);
      assert.throws(
        () => m.transferPolicy(d),
        /^Error: http_transfer_policy_invalid$/,
      );
      assert.equal(d[field], raw);
      d.enabled = false;
      assert.equal(m.transferErrorField(d), null);
      assert.equal(m.transferPolicy(d), undefined);
    }
  for (const [total, upload, header, want] of [
    [5, 1, 1, null],
    [900, 900, 120, null],
    [4, 1, 1, "http-transfer-total"],
    [901, 1, 1, "http-transfer-total"],
    [5, 6, 1, "http-transfer-upload"],
    [900, 901, 1, "http-transfer-upload"],
    [5, 1, 6, "http-transfer-header"],
    [900, 1, 121, "http-transfer-header"],
    [5, 0, 1, "http-transfer-upload"],
    [5, 1, 0, "http-transfer-header"],
  ] as const) {
    assert.equal(
      m.transferErrorField({
        enabled: true,
        totalSeconds: String(total),
        uploadSeconds: String(upload),
        responseHeaderSeconds: String(header),
      }),
      want,
    );
  }
});
test("load and copy detach policy and active raw owner wins; hidden policies never serialize", async () => {
  const original = service(),
    loaded = serviceDraft(original),
    copied = serviceDraft(original, "copy");
  assert.notEqual(
    loaded.httpTransfer,
    original.httpTransfer,
    "load policy must detach",
  );
  assert.notEqual(
    copied.httpTransfer,
    original.httpTransfer,
    "copy policy must detach",
  );
  const detached = servicePayload(loaded);
  assert.notEqual(detached.httpTransfer, loaded.httpTransfer);
  for (const kind of ["tcp", "udp", "static"] as const)
    assert.equal(
      servicePayload({ ...loaded, kind }).httpTransfer,
      undefined,
      kind,
    );
  assert.equal(
    servicePayload({ ...loaded, httpAction: "redirect" }).httpTransfer,
    undefined,
  );
  const m = await model(),
    d = m.transferDraft();
  assert.equal(
    servicePayload(loaded, undefined, undefined, d).httpTransfer,
    undefined,
  );
  d.enabled = true;
  d.totalSeconds = "80";
  d.uploadSeconds = "70";
  assert.deepEqual(
    servicePayload(loaded, undefined, undefined, d).httpTransfer,
    {
      version: "bounded-v1",
      totalSeconds: 80,
      uploadSeconds: 70,
      responseHeaderSeconds: 15,
    },
  );
  m.replaceTransferDraft(d, original.httpTransfer);
  assert.equal(d.totalSeconds, "120");
  m.replaceTransferDraft(d);
  assert.equal(d.enabled, false);
  const old = serviceDraft({ ...original, httpTransfer: undefined });
  assert.ok(!JSON.stringify(servicePayload(old)).includes("httpTransfer"));
});
test("fixed diagnostics map to specific bounded and neutral messages", () => {
  for (const code of [
    "http_transfer_policy_invalid",
    "http_transfer_unavailable",
    "http_transfer_total_timeout",
    "http_transfer_upload_timeout",
    "http_transfer_incomplete_upload",
    "http_transfer_completion_unverified",
  ])
    assert.equal(diagnosticMessage(code), code);
});

test("hidden invalid raw budget does not validate or leak into other action payloads", async () => {
  const m = await model(),
    d = { ...m.transferDraft(), enabled: true, totalSeconds: "" };
  for (const kind of ["tcp", "udp", "static"] as const)
    assert.equal(
      servicePayload({ ...service(), kind }, undefined, undefined, d)
        .httpTransfer,
      undefined,
    );
  assert.equal(
    servicePayload(
      { ...service(), httpAction: "redirect" },
      undefined,
      undefined,
      d,
    ).httpTransfer,
    undefined,
  );
  assert.throws(
    () => servicePayload(service(), undefined, undefined, d),
    /^Error: http_transfer_policy_invalid$/,
  );
  assert.equal(d.totalSeconds, "");
});
