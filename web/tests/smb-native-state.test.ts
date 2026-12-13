import assert from "node:assert/strict";
import test from "node:test";
import { decodeNativeSMBStatus } from "../src/smb-native-api.ts";

test("native SMB status accepts only explicit disabled or exact signed local read-only metadata", () => {
  const disabled = {
    enabled: false,
    listening: false,
    readOnly: false,
    signingRequired: false,
  };
  assert.deepEqual(decodeNativeSMBStatus(disabled), disabled);
  const signed = {
    enabled: true,
    listening: true,
    address: "127.0.0.1:14445",
    share: "happy",
    readOnly: true,
    signingRequired: true,
  };
  assert.deepEqual(decodeNativeSMBStatus(signed), signed);
  const extras = { ...signed, additionalShares: ["team-files", "archive"] };
  assert.deepEqual(decodeNativeSMBStatus(extras), extras);
  assert.deepEqual(decodeNativeSMBStatus({ ...signed, listening: false }), {
    ...signed,
    listening: false,
  });
  const revoked = {
    ...signed,
    listening: false,
    revocationAffectedAccounts: 3,
  };
  assert.deepEqual(decodeNativeSMBStatus(revoked), revoked);
  for (const rejected of [
    { ...signed, revocationAffectedAccounts: 3 },
    { ...disabled, revocationAffectedAccounts: 1 },
    { ...revoked, revocationAffectedAccounts: 0 },
    { ...revoked, revocationAffectedAccounts: 18 },
    { ...revoked, revocationAffectedAccounts: "3" },
    { ...revoked, revocationAffectedAccounts: 2.5 },
    { ...signed, address: "0.0.0.0:14445" },
    { ...signed, address: "127.0.0.1:04445" },
    { ...signed, readOnly: false },
    { ...signed, signingRequired: false },
    { ...signed, directory: "/private/shared" },
    { ...signed, additionalShares: [] },
    { ...signed, additionalShares: ["team", "team"] },
    { ...signed, additionalShares: ["happy"] },
    { ...signed, additionalShares: ["../private"] },
    { ...signed, additionalShares: ["one", "two", "three", "four"] },
    { ...disabled, listening: true },
  ])
    assert.throws(
      () => decodeNativeSMBStatus(rejected),
      /smb_native_unavailable/,
    );
});

test("native SMB accepts an exact private bind only with mandatory encryption", () => {
  const receipt = {
    enabled: true,
    listening: true,
    address: "192.168.57.10:14445",
    share: "happy",
    readOnly: true,
    signingRequired: true,
    encryptionRequired: true,
  };
  assert.deepEqual(decodeNativeSMBStatus(receipt), receipt);
  for (const rejected of [
    { ...receipt, encryptionRequired: false },
    { ...receipt, address: "127.0.0.1:14445" },
    { ...receipt, address: "192.168.57.999:14445" },
    { ...receipt, address: "192.168.57.010:14445" },
    { ...receipt, address: "172.32.0.10:14445" },
    { ...receipt, address: "8.8.8.8:14445" },
    { ...receipt, client: "192.168.57.21" },
  ])
    assert.throws(
      () => decodeNativeSMBStatus(rejected),
      /smb_native_unavailable/,
    );
  const unsigned: Record<string, unknown> = { ...receipt };
  delete unsigned.encryptionRequired;
  assert.throws(
    () => decodeNativeSMBStatus(unsigned),
    /smb_native_unavailable/,
  );
});

test("SMB keeps the snapshot read-only and exposes a separate workspace with the same transport restrictions", () => {
  const row = {
    enabled: true,
    listening: true,
    address: "127.0.0.1:14445",
    share: "happy",
    readOnly: true,
    signingRequired: true,
    additionalShares: ["archive"],
    writableWorkspace: "team-files",
  };
  assert.deepEqual(decodeNativeSMBStatus(row), row);
  const encrypted = {
    ...row,
    address: "192.168.57.10:14445",
    encryptionRequired: true,
  };
  assert.deepEqual(decodeNativeSMBStatus(encrypted), encrypted);
  for (const value of [
    { ...row, writableWorkspace: "archive" },
    { ...row, writableWorkspace: "happy" },
    { ...row, writableWorkspace: "../private" },
    {
      ...row,
      writableWorkspace: { name: "team-files", username: "not-public" },
    },
    { ...row, address: "192.168.57.10:14445", encryptionRequired: false },
  ])
    assert.throws(() => decodeNativeSMBStatus(value), /smb_native_unavailable/);
});

test("SMB retirement does not interpret pending, malformed or mismatched replies as settlement", async () => {
  const { decodeSMBRetirement } = await import("../src/smb-native-api.ts");
  for (const state of ["pending", "retry", "settled"]) {
    const code = state === "settled" ? 200 : 202;
    const result = { state, untilRestart: true };
    assert.equal(decodeSMBRetirement(code, result), state);
    for (const invalid of [
      { ...result, untilRestart: false },
      { ...result, account: "alice" },
      { state: "complete" },
    ]) {
      assert.throws(() => decodeSMBRetirement(code, invalid));
    }
    assert.throws(() => decodeSMBRetirement(code === 200 ? 202 : 200, result));
  }
});

test("SMB receipt requests send only the exact account, never confirm or retry a retirement", async (t) => {
  const { setExpectedSession } = await import("../src/api.ts");
  const { readNativeSMBRetirement } = await import("../src/smb-native-api.ts");
  const who = { owner: "a".repeat(64), session: "b".repeat(64) };
  const lifetime = new AbortController();
  setExpectedSession(who.session);
  t.after(() => setExpectedSession(""));
  const seen: string[] = [];
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      seen.push(path);
      assert.equal(init.method, "POST");
      assert.equal(init.cache, "no-store");
      assert.equal(init.redirect, "error");
      const h = new Headers(init.headers);
      assert.equal(h.get("X-Happy-Session"), who.session);
      assert.equal(h.get("X-Happy-Owner"), who.owner);
      assert.deepEqual(JSON.parse(String(init.body)), { account: "alice" });
      const raw = JSON.stringify({ state: "retry", untilRestart: true });
      return new Response(raw, {
        status: seen.length === 1 ? 202 : 409,
        headers: {
          "Content-Length": String(raw.length),
          "Content-Type": "application/json",
        },
      });
    },
  );
  const read = () => readNativeSMBRetirement(who, "alice", lifetime.signal);
  assert.equal(await read(), "retry");
  await assert.rejects(read);
  setExpectedSession("c".repeat(64));
  await assert.rejects(read);
  assert.deepEqual(seen, [
    "/api/smb-local/retire/receipt",
    "/api/smb-local/retire/receipt",
  ]);
});

test("SMB data-only access requires an explicit live capability and a distinct exact receipt", async () => {
  const { decodeSMBDataAccess, decodeSMBRetirement } = await import(
    "../src/smb-native-api.ts"
  );
  const status = {
    enabled: true,
    listening: true,
    readOnly: true,
    signingRequired: true,
    share: "happy",
    address: "127.0.0.1:1445",
    revokeDataAccess: true,
  };
  assert.deepEqual(decodeNativeSMBStatus(status), status);
  for (const bad of [
    { ...status, listening: false },
    { ...status, revokeDataAccess: false },
    { ...status, revokeDataAccess: 1 },
    { ...status, revocationAffectedAccounts: 1 },
  ])
    assert.throws(() => decodeNativeSMBStatus(bad));
  for (const state of ["pending", "retry", "settled"]) {
    const code = state === "settled" ? 200 : 202;
    const hard = { state, untilRestart: true };
    const data = { ...hard, operation: "revoke-data-access" };
    assert.equal(decodeSMBDataAccess(code, data), state);
    assert.throws(() => decodeSMBRetirement(code, data));
    for (const bad of [
      hard,
      { ...data, operation: "retire" },
      { ...data, untilRestart: false },
      { ...data, account: "alice" },
      { ...data, state: "unknown" },
    ])
      assert.throws(() => decodeSMBDataAccess(code, bad));
    assert.throws(() => decodeSMBDataAccess(code === 200 ? 202 : 200, data));
  }
});

test("SMB dedicated account transports require an explicit live listener independent of data-only control", () => {
  const live = {
    enabled: true,
    listening: true,
    readOnly: true,
    signingRequired: true,
    address: "127.0.0.1:1445",
    share: "happy",
    dedicatedAccountTransports: true,
  };
  for (const status of [
    live,
    {
      ...live,
      address: "192.168.1.4:1445",
      encryptionRequired: true,
      revokeDataAccess: true,
    },
  ])
    assert.deepEqual(decodeNativeSMBStatus(status), status);
  for (const bad of [
    { ...live, listening: false },
    { ...live, enabled: false },
    { ...live, revocationAffectedAccounts: 2 },
    { ...live, unknown: true },
    ...[false, null, 0, 1, "true", undefined].map(
      (dedicatedAccountTransports) => ({ ...live, dedicatedAccountTransports }),
    ),
  ])
    assert.throws(() => decodeNativeSMBStatus(bad));
});
