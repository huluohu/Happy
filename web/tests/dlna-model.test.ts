import test from "node:test";
import assert from "node:assert/strict";
import {
  dlnaForm,
  dlnaMediaCategory,
  dlnaSavedSourceFreshness,
  dlnaDetachedReceipt,
  dlnaPayload,
  dlnaField,
  decodeDLNAReview,
  decodeDLNAFolder,
  dlnaReceiptJob,
  type DLNAReview,
} from "../src/dlna-model.ts";
const item = {
  id: "f-" + "a".repeat(32),
  name: "owned.wav",
  bytes: 1234,
  sha256: "b".repeat(64),
  revision: 1,
  trashed: false,
};
const context = {
  session: "c".repeat(64),
  owner: "d".repeat(64),
  identity: 3,
  version: 7,
  active: true,
  current: true,
  allowed: true,
  blocked: false,
};
function request(grouped = false) {
  const form = dlnaForm();
  form.name = "media";
  if (grouped) form.groupByMediaType = true;
  form.deviceId = "12345678-1234-1234-1234-123456789abc";
  form.selected = [
    {
      id: item.id,
      revision: item.revision,
      sha256: item.sha256,
      title: item.name,
      mime: "audio/wav",
    },
  ];
  return dlnaPayload(form, [item], 0, false);
}
function review(): DLNAReview {
  const req = request();
  const id = "e".repeat(48);
  return {
    id,
    name: req.name,
    operation: "dlna.start",
    version: 0,
    configVersion: 7,
    digest: "f".repeat(64),
    expires: new Date(Date.now() + 60000).toISOString(),
    selections: req.selections,
    resources: [
      {
        ID: item.id,
        Version: item.sha256,
        Title: item.name,
        MIME: "audio/wav",
        Size: item.bytes,
        ETag: item.sha256,
        Modified: "0001-01-01T00:00:00Z",
      },
    ],
    config: {
      ...req.config,
      ApprovedShareID: "dlna-" + id,
      ApprovedDigest: "a".repeat(64),
    },
  };
}
test("DLNA payload selects only current owned IDs/revisions/SHA and defaults to no network sends", () => {
  const req = request();
  assert.equal(req.selections[0].sha256, item.sha256);
  assert.equal(req.config.SSDP, null);
  assert.equal(req.config.Network, null);
  assert.equal(req.config.ApprovedDigest, "");
  const form = dlnaForm();
  form.selected = [
    {
      id: "/home/private",
      revision: 1,
      sha256: item.sha256,
      title: "private",
      mime: "audio/wav",
    },
  ];
  assert.equal(dlnaField(form, [item], false), "name");
  form.name = "safe";
  form.deviceId = "12345678-1234-1234-1234-123456789abc";
  assert.equal(dlnaField(form, [item], false), "resources");
});
test("DLNA review must match exact selected resources network and both versions", () => {
  const r = review();
  assert.ok(decodeDLNAReview(r, request(), context, 0, [item]));
  for (const mutate of [
    (x: DLNAReview) => (x.config.HTTPListen = "127.0.0.1:65530"),
    (x: DLNAReview) => (x.selections[0].sha256 = "0".repeat(64)),
    (x: DLNAReview) => x.configVersion++,
    (x: DLNAReview) => x.resources[0].Size++,
  ]) {
    const altered = structuredClone(r);
    mutate(altered);
    assert.equal(
      decodeDLNAReview(altered, request(), context, 0, [item]),
      null,
    );
  }
});
test("DLNA original receipt rejects foreign identity or contradictory codes", () => {
  const r = review();
  const receipt = dlnaDetachedReceipt(r, context);
  const job = {
    operation: r.operation,
    service: r.name,
    planId: r.id,
    id: "1".repeat(48),
    actor: "owner",
    digest: r.digest,
    status: "succeeded",
    version: 7,
    at: "2026-11-17T12:00:00Z",
  };
  assert.ok(dlnaReceiptJob(receipt, job));
  assert.equal(
    dlnaReceiptJob(receipt, { ...job, digest: "0".repeat(64) }),
    null,
  );
  assert.equal(
    dlnaReceiptJob(receipt, { ...job, code: "persistence_uncertain" }),
    null,
  );
  assert.ok(
    dlnaReceiptJob(receipt, {
      ...job,
      status: "unknown",
      code: "persistence_uncertain",
    }),
  );
});

test("strict DLNA public Job decoder admits only complete typed pseudonym receipts", async () => {
  const { decodeDLNAJob } = await import("../src/dlna-model.ts");
  const base = {
    operation: "dlna.stop",
    service: "media",
    planId: "a".repeat(48),
    id: "b".repeat(48),
    actor: "actor-" + "c".repeat(24),
    digest: "d".repeat(64),
    status: "succeeded",
    version: 0,
    at: "2026-11-17T12:00:00.123456789Z",
  };
  assert.ok(decodeDLNAJob(base, true));
  for (const change of [
    { actor: "owner" },
    { operation: "dlna.configure" },
    { status: "failed" },
    { code: "" },
    { version: Number.MAX_SAFE_INTEGER + 1 },
    { id: "B".repeat(48) },
    { at: "2026-02-30T12:00:00Z" },
    { at: "2026-11-17T12:00:00+00:00" },
    { wol: null },
  ])
    assert.equal(decodeDLNAJob({ ...base, ...change }, true), null);
  assert.ok(
    decodeDLNAJob(
      { ...base, status: "failed", code: "dlna_listener_unavailable" },
      true,
    ),
  );
  const roster = { ...base, status: "failed", code: "dlna_folder_changed" };
  assert.equal(decodeDLNAJob(roster, true), null);
  assert.ok(decodeDLNAJob({ ...roster, operation: "dlna.start" }, true));
  assert.equal(
    decodeDLNAJob(
      { ...roster, operation: "dlna.start", status: "succeeded" },
      true,
    ),
    null,
  );
});
test("selected source revisions never silently rebase and multiple recovery evidence is complete", async () => {
  const { restoreDLNARecovery, dlnaEvidenceKey } = await import(
    "../src/dlna-model.ts"
  );
  const d = dlnaForm();
  d.name = "media";
  d.deviceId = "12345678-1234-1234-1234-123456789abc";
  d.selected = [
    {
      id: item.id,
      revision: 1,
      sha256: item.sha256,
      title: item.name,
      mime: "audio/wav",
    },
  ];
  assert.equal(dlnaField(d, [{ ...item, revision: 2 }], false), "resources");
  const one = dlnaDetachedReceipt(review(), context);
  const two = structuredClone(one);
  two.planId = "2".repeat(48);
  two.name = "other";
  const all = restoreDLNARecovery({ receipts: [one, two] });
  assert.equal(all?.length, 2);
  assert.notDeepEqual(dlnaEvidenceKey(all![0]), dlnaEvidenceKey(all![1]));
  assert.equal(restoreDLNARecovery({ receipts: [one, one] }), null);
});

test("detached recovery contains no execution key or reusable approval and preserves original scope", async () => {
  const model = await import("../src/dlna-model.ts");
  const detached = model.dlnaDetachedReceipt(review(), context);
  assert.equal(detached.ownerStamp, context.owner);
  assert.equal(detached.identityVersion, context.identity);
  const raw = JSON.stringify(detached);
  for (const key of [
    '"key"',
    '"review"',
    '"config"',
    '"selections"',
    '"expires"',
  ])
    assert.ok(!raw.includes(key));
  assert.ok(model.restoreDLNARecovery({ receipts: [detached] }));
  assert.equal(
    model.restoreDLNARecovery({
      receipts: [{ ...detached, key: "must-not-survive" }],
    }),
    null,
  );
  assert.equal(
    model.restoreDLNARecovery({
      receipts: [{ ...detached, review: review() }],
    }),
    null,
  );
});

test("media categories use recognized filename extensions without altering MIME approval", () => {
  assert.equal(dlnaMediaCategory("Fixture.WAV"), "audio");
  assert.equal(dlnaMediaCategory("fixture.webm"), "video");
  assert.equal(dlnaMediaCategory("fixture.PNG"), "image");
  assert.equal(dlnaMediaCategory("wav"), "other");
  assert.equal(dlnaMediaCategory("fixture.txt"), "other");
});

test("saved source observations are ID/revision/hash-bound, not name or playback checks", () => {
  const approved = {
    fileId: item.id,
    revision: item.revision,
    sha256: item.sha256,
    mime: "audio/wav",
    title: item.name,
  };
  assert.equal(dlnaSavedSourceFreshness(approved, [item]), "matches");
  assert.equal(
    dlnaSavedSourceFreshness(approved, [{ ...item, sha256: "f".repeat(64) }]),
    "changed",
  );
  assert.equal(
    dlnaSavedSourceFreshness(approved, [
      { ...item, id: "f-" + "c".repeat(32) },
    ]),
    "absent",
  );
  assert.equal(
    dlnaSavedSourceFreshness(approved, [{ ...item, trashed: true }]),
    "absent",
  );
  assert.equal(dlnaSavedSourceFreshness(approved, null), "unavailable");
});

test("DLNA grouping is an exact reviewed option and does not silently alter legacy shares", () => {
  const r = review();
  const groupedRequest = request(true);
  assert.equal(groupedRequest.config.GroupByMediaType, true);
  assert.equal(r.config.GroupByMediaType, undefined);
  assert.equal(decodeDLNAReview(r, groupedRequest, context, 0, [item]), null);
  r.config.GroupByMediaType = true;
  assert.ok(decodeDLNAReview(r, groupedRequest, context, 0, [item]));
  assert.equal(decodeDLNAReview(r, request(), context, 0, [item]), null);
  assert.equal(
    decodeDLNAReview(
      { ...r, config: { ...r.config, GroupByMediaType: "true" } },
      groupedRequest,
      context,
      0,
      [item],
    ),
    null,
  );
});

test("DLNA folder choice keeps all eligible children, the exact parent and a hard limit", () => {
  const folder = "d-" + "c".repeat(32);
  const fixtures = Array.from({ length: 17 }, (_, i) => ({
    ...item,
    id: "f-" + (i + 1).toString(16).padStart(32, "0"),
    name: `media ${i}.wav`,
  }));
  const catalog = {
    version: 21,
    generation: 21,
    current: { id: folder, parent: "root", name: "Media", revision: 18 },
    children: [],
    items: fixtures,
    excluded: 1,
    overLimit: true,
  };
  assert.equal(decodeDLNAFolder(catalog, folder).items.length, 17);
  assert.throws(() =>
    decodeDLNAFolder({ ...catalog, overLimit: false }, folder),
  );
  assert.throws(() =>
    decodeDLNAFolder(
      {
        ...catalog,
        items: [{ ...item, name: "unexpected.txt" }],
        overLimit: false,
      },
      folder,
    ),
  );
  assert.throws(() => decodeDLNAFolder(catalog, "d-" + "d".repeat(32)));
  const form = dlnaForm();
  form.name = "media";
  form.deviceId = "12345678-1234-1234-1234-123456789abc";
  form.maxItems = "16";
  form.selected = fixtures.slice(0, 16).map((i) => ({
    id: i.id,
    revision: i.revision,
    sha256: i.sha256,
    title: i.name,
    mime: "audio/wav",
    folderId: folder,
  }));
  const request = dlnaPayload(form, fixtures, 0, false);
  assert.equal(request.selections.length, 16);
  assert.ok(request.selections.every((i) => i.folderId === folder));
  form.selected[0].folderId = undefined;
  assert.equal(dlnaField(form, fixtures, false), "resources");
});

test("a saved LAN share can return to loopback without hidden LAN settings", () => {
  const saved = review();
  const group = "239.255.255.250:1900";
  saved.config.HTTPListen = "192.168.1.8:23020";
  saved.config.AdvertiseURL = "http://" + saved.config.HTTPListen;
  saved.config.AllowedClients = ["192.168.1.0/24"];
  saved.config.Network = {
    InterfaceName: "eth0",
    InterfaceIndex: 2,
    InterfaceAddress: "192.168.1.8/24",
    MulticastGroup: group,
  };
  saved.config.ApprovedNetworkDigest = "1".repeat(64);
  saved.config.SSDP = {
    Multicast: true,
    Listen: "192.168.1.8:1900",
    NotifyTargets: [group],
    MaxAge: 1800e9,
    MulticastTTL: 2,
  };
  const form = dlnaForm({
    name: saved.name,
    revision: 1,
    enabled: false,
    runtime: "stopped",
    digest: saved.digest,
    config: saved.config,
    selections: saved.selections,
  });
  const lan = dlnaPayload(form, [item], 0, true);
  assert.deepEqual(lan.config.SSDP, saved.config.SSDP);
  form.mode = "loopback";
  assert.throws(() => dlnaPayload(form, [item], 0, false));
  form.listen = "127.0.0.1:23020";
  form.ssdpListen = "127.0.0.1:23021";
  form.cidrs = "127.0.0.1/32";
  const local = dlnaPayload(form, [item], 0, false);
  assert.equal(local.config.Network, null);
  assert.equal(local.config.AdvertiseURL, "");
  assert.equal(local.config.SSDP?.Multicast, false);
  assert.equal(local.config.SSDP?.NotifyTargets, null);
  assert.equal(JSON.stringify(local).includes("192.168."), false);
  assert.equal(decodeDLNAReview(saved, local, context, 0, [item]), null);
  const checked = review();
  checked.config.SSDP = local.config.SSDP;
  assert.ok(decodeDLNAReview(checked, local, context, 0, [item]));
  for (const key of ["notifyTargets", "eventTargets"] as const) {
    form[key] = "192.168.1.12:1900";
    assert.throws(() => dlnaPayload(form, [item], 0, false));
    form[key] = "";
  }
  // The draft may switch back without silently weakening the LAN review.
  form.mode = "lan";
  form.listen = saved.config.HTTPListen;
  form.ssdpListen = saved.config.SSDP.Listen;
  form.cidrs = saved.config.AllowedClients.join("\n");
  assert.throws(() => dlnaPayload(form, [item], 0, false));
  assert.deepEqual(dlnaPayload(form, [item], 0, true), lan);
});

test("changing a local listener cannot strand a hidden explicit advertise URL", () => {
  const form = dlnaForm();
  const req = request();
  form.name = req.name;
  form.deviceId = req.config.DeviceID;
  form.selected = [{ ...item, title: item.name, mime: "audio/wav" }];
  form.advertise = "http://" + form.listen;
  assert.equal(
    dlnaPayload(form, [item], 0, false).config.AdvertiseURL,
    form.advertise,
  );
  form.listen = "127.0.0.1:23333";
  const config = dlnaPayload(form, [item], 0, false).config;
  assert.equal(config.HTTPListen, form.listen);
  assert.equal(config.AdvertiseURL, "");
});
