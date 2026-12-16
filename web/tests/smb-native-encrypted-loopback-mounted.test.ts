import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { decodeNativeSMBStatus } from "../src/smb-native-api.ts";
import { flush, harness } from "./auth-static-harness.ts";

const listening = {
  enabled: true,
  listening: true,
  address: "127.0.0.1:14445",
  share: "happy",
  readOnly: true,
  signingRequired: true,
  encryptionRequired: true,
  savedDedicatedLoopback: true,
  dedicatedAccountTransports: true,
  revokeDataAccess: true,
};
const viewOnly = {
  enabled: true,
  listening: true,
  address: "127.0.0.1:14445",
  share: "happy",
  readOnly: true,
  signingRequired: true,
  encryptionRequired: true,
  savedDedicatedLoopback: true,
};

for (const writable of [false, true])
  test(
    "owned encrypted SMB on exact IPv4 loopback obtains a per-account retirement receipt: writable=" +
      writable,
    async (t) => {
      const session = "a".repeat(64);
      const owner = "b".repeat(64);
      const review = "1900000000." + "c".repeat(64);
      const original = globalThis.fetch;
      const host = harness(
        async () => assert.fail("unexpected ambient read"),
        undefined,
        { origin: "https://management.test" },
      );
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        owner,
        session,
        locale: "en",
      });
      t.after(() => {
        mounted.app.unmount();
        globalThis.fetch = original;
        setExpectedSession("");
      });
      setExpectedSession(session);
      const calls: string[] = [];
      globalThis.fetch = async (url, init) => {
        const path = String(url);
        const headers = new Headers(init?.headers);
        assert.equal(headers.get("X-Happy-Owner"), owner);
        assert.equal(headers.get("X-Happy-Session"), session);
        assert.equal(init?.credentials, "same-origin");
        assert.equal(init?.redirect, "error");
        calls.push(path);
        function json(value: unknown, status = 200) {
          const body = JSON.stringify(value);
          return new Response(body, {
            status,
            headers: {
              "Cache-Control": "no-store",
              "Content-Type": "application/json",
              "Content-Length": String(Buffer.byteLength(body)),
            },
          });
        }
        if (path === "/api/smb-local/status") {
          assert.equal(init?.method, "GET");
          return json(
            writable
              ? {
                  ...listening,
                  savedWritableWorkspace: true,
                  writableWorkspace: "project-files",
                }
              : listening,
          );
        }
        assert.equal(init?.method, "POST");
        assert.deepEqual(
          JSON.parse(String(init?.body)),
          path.endsWith("/execute")
            ? { account: "alice", review, confirmUntilRestart: true }
            : { account: "alice" },
        );
        if (path === "/api/smb-local/retire/preview") return json({ review });
        if (path === "/api/smb-local/retire/execute")
          return json({ state: "pending", untilRestart: true }, 202);
        assert.equal(path, "/api/smb-local/retire/receipt");
        return json({ state: "settled", untilRestart: true });
      };
      const node = (name: string) =>
        host
          .nodes()
          .find((row) => row.props["data-testid"] === "native-smb-" + name);
      async function click(name: string) {
        const entry = node(name);
        assert.ok(entry, name + " is visible");
        assert.ok(!entry.props.disabled, name + " is enabled");
        await entry.props.onClick();
        await flush();
      }
      const content = () =>
        host
          .nodes()
          .map((row) => row.text ?? "")
          .join(" ");
      await click("read");
      assert.match(content(), /127\.0\.0\.1:14445/);
      assert.match(
        content(),
        /signing and encryption required, no guests\. Available on this computer only/,
      );
      assert.doesNotMatch(
        content(),
        /configured private-network client may connect/,
      );
      if (writable) assert.match(content(), /project-files/);
      await click("retire");
      node("account")!.props.onInput({ target: { value: "alice" } });
      await flush();
      await click("review");
      await click("confirm");
      await click("receipt");
      assert.match(content(), /all sessions for this account had ended/);
      assert.deepEqual(calls, [
        "/api/smb-local/status",
        "/api/smb-local/retire/preview",
        "/api/smb-local/retire/execute",
        "/api/smb-local/retire/receipt",
      ]);
    },
  );

test("the exact encrypted loopback V3 status remains readable without exposing masked or stopped controls", () => {
  assert.deepEqual(decodeNativeSMBStatus(viewOnly), viewOnly);
  const stopped = {
    ...viewOnly,
    listening: false,
    revocationAffectedAccounts: 2,
  };
  assert.deepEqual(decodeNativeSMBStatus(stopped), stopped);
  const lan: Record<string, unknown> = {
    ...listening,
    address: "192.168.1.5:14445",
  };
  delete lan.savedDedicatedLoopback;
  assert.deepEqual(decodeNativeSMBStatus(lan), lan);
});

test("encrypted loopback is restricted to the exact approved one-share status, never a public address or partial authority", () => {
  for (const change of [
    { address: "8.8.8.8:14445" },
    { address: "192.168.1.5:14445" },
    { savedDedicatedLoopback: false },
    { savedDedicatedLoopback: "true" },
    { savedDedicatedLoopback: null },
    { address: "127.0.0.2:14445" },
    { address: "0.0.0.0:14445" },
    { address: "127.0.0.1:00001" },
    { address: "127.0.0.1:65536" },
    { address: "[::1]:14445" },
    { share: "other" },
    { additionalShares: ["other"] },
    { writableWorkspace: "writer" },
    { dedicatedAccountTransports: false },
    { revokeDataAccess: false },
    { listening: false },
    { encryptionRequired: false },
  ])
    assert.throws(
      () => decodeNativeSMBStatus({ ...listening, ...change }),
      /smb_native_unavailable/,
    );
  assert.throws(
    () => decodeNativeSMBStatus({ ...viewOnly, revokeDataAccess: true }),
    /smb_native_unavailable/,
  );
  assert.throws(
    () =>
      decodeNativeSMBStatus({ ...viewOnly, dedicatedAccountTransports: true }),
    /smb_native_unavailable/,
  );
  for (const source of [listening, viewOnly]) {
    const unmarked: Record<string, unknown> = { ...source };
    delete unmarked.savedDedicatedLoopback;
    assert.throws(
      () => decodeNativeSMBStatus(unmarked),
      /smb_native_unavailable/,
    );
  }
  const unencrypted: Record<string, unknown> = { ...viewOnly };
  delete unencrypted.encryptionRequired;
  assert.throws(
    () => decodeNativeSMBStatus(unencrypted),
    /smb_native_unavailable/,
  );
  assert.throws(
    () =>
      decodeNativeSMBStatus({
        enabled: false,
        listening: false,
        readOnly: false,
        signingRequired: false,
        savedDedicatedLoopback: true,
      }),
    /smb_native_unavailable/,
  );
});

test("masked and stopped encrypted loopback remain visibly local without offering owner actions", async (t) => {
  const session = "d".repeat(64);
  const owner = "e".repeat(64);
  const original = globalThis.fetch;
  const host = harness(async () => assert.fail("unexpected read"), undefined, {
    origin: "https://management.test",
  });
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner,
    session,
    locale: "en",
  });
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession(session);
  let status = viewOnly;
  let calls = 0;
  globalThis.fetch = async (url, init) => {
    assert.equal(url, "/api/smb-local/status");
    assert.equal(init?.method, "GET");
    calls++;
    const body = JSON.stringify(status);
    return new Response(body, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });
  };
  const node = (name: string) =>
    host
      .nodes()
      .find((row) => row.props["data-testid"] === "native-smb-" + name);
  const read = async () => {
    await node("read")!.props.onClick();
    await flush();
  };
  const content = () =>
    host
      .nodes()
      .map((row) => row.text ?? "")
      .join(" ");
  await read();
  assert.match(content(), /Available on this computer only/);
  assert.ok(!node("retire") && !node("data-open"));
  node("verify-port")!.props.onInput({ target: { value: "14445" } });
  await flush();
  await node("verify-read")!.props.onClick();
  await flush();
  assert.equal(node("verify-result")?.props["data-outcome"], "encryptedLocal");
  assert.match(
    node("verify-result")?.text ?? "",
    /local listener requiring encryption/,
  );
  status = { ...viewOnly, listening: false };
  await read();
  assert.match(content(), /not accepting connections/);
  assert.ok(!node("retire") && !node("data-open"));
  assert.equal(calls, 3);
});

test("encrypted saved workspace needs the distinct V4 marker and remains readable when stopped", () => {
  const v4 = {
    ...listening,
    savedWritableWorkspace: true,
    writableWorkspace: "project-files",
  };
  assert.deepEqual(decodeNativeSMBStatus(v4), v4);
  const stopped = {
    ...viewOnly,
    listening: false,
    savedWritableWorkspace: true,
    writableWorkspace: "project-files",
    revocationAffectedAccounts: 5,
  };
  assert.deepEqual(decodeNativeSMBStatus(stopped), stopped);
  for (const row of [
    { ...listening, writableWorkspace: "project-files" },
    { ...listening, savedWritableWorkspace: true },
    { ...v4, savedWritableWorkspace: false },
    { ...v4, additionalShares: ["other"] },
    { ...v4, address: "192.168.1.5:14445" },
  ])
    assert.throws(() => decodeNativeSMBStatus(row), /smb_native_unavailable/);
});
