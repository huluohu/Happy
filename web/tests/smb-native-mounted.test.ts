import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

test("SMB view reads only on request and discards an earlier owner's listener response", async () => {
  let active: AbortSignal | undefined;
  let settle: (v: unknown) => void = () => {};
  let calls = 0;
  const host = harness(
    async () => {
      throw Error("unexpected ambient read");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async (
            _authority: unknown,
            signal: AbortSignal,
          ) => {
            active = signal;
            calls++;
            if (calls === 1)
              return new Promise((ok) => {
                settle = ok;
              });
            return {
              enabled: false,
              listening: false,
              readOnly: false,
              signingRequired: false,
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  const click = () =>
    host
      .nodes()
      .find((n) => n.props["data-testid"] === "native-smb-read")
      ?.props.onClick();
  const content = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    assert.equal(calls, 0);
    const old = click();
    assert.equal(calls, 1);
    mounted.props.owner = "c".repeat(64);
    await flush();
    assert.equal(active?.aborted, true);
    settle({
      additionalShares: ["previous-owner"],
      enabled: true,
      listening: true,
      address: "127.0.0.1:14445",
      share: "happy",
      readOnly: true,
      signingRequired: true,
    });
    await old;
    await flush();
    assert.doesNotMatch(content(), /14445|previous-owner/);
    await click();
    await flush();
    assert.match(content(), /not enabled/);
  } finally {
    mounted.app.unmount();
  }
});

test("SMB explicitly lists each approved share without another request", async () => {
  let calls = 0;
  const host = harness(
    async () => {
      throw Error("unexpected ambient read");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => {
            calls++;
            return {
              enabled: true,
              listening: true,
              address: "127.0.0.1:14445",
              share: "happy",
              readOnly: true,
              signingRequired: true,
              additionalShares: ["team-files", "archive"],
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "zh-Hans",
  });
  try {
    assert.equal(calls, 0);
    await host
      .nodes()
      .find((n) => n.props["data-testid"] === "native-smb-read")
      ?.props.onClick();
    await flush();
    const text = host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
    for (const name of ["happy", "team-files", "archive"])
      assert.match(text, new RegExp("127\\.0\\.0\\.1:14445 / " + name));
    assert.equal(calls, 1);
  } finally {
    mounted.app.unmount();
  }
});

test("the owner sees the private listener and mandatory encryption, without a client identity", async () => {
  const host = harness(
    async () => {
      throw Error("unexpected ambient read");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            address: "192.168.57.10:14445",
            share: "happy",
            readOnly: true,
            signingRequired: true,
            encryptionRequired: true,
          }),
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "zh-Hans",
  });
  try {
    await host
      .nodes()
      .find((n) => n.props["data-testid"] === "native-smb-read")
      ?.props.onClick();
    await flush();
    const content = host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
    assert.match(content, /192\.168\.57\.10:14445/);
    assert.match(content, /强制签名和加密/);
    assert.match(content, /一台内网客户端/);
    assert.doesNotMatch(content, /仅本机可连接|192\.168\.57\.21/);
  } finally {
    mounted.app.unmount();
  }
});

test("SMB writable private-network view explains separate reader and writer permissions", async () => {
  const host = harness(
    async () => {
      throw Error("unexpected ambient read");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            signingRequired: true,
            readOnly: true,
            address: "192.168.57.10:14445",
            share: "happy",
            encryptionRequired: true,
            writableWorkspace: "project-files",
          }),
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "zh-Hans",
  });
  try {
    await host
      .nodes()
      .find((n) => n.props["data-testid"] === "native-smb-read")
      ?.props.onClick();
    await flush();
    const text = host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
    assert.match(text, /192\.168\.57\.10:14445 \/ project-files/);
    assert.match(text, /强制签名和加密/);
    assert.match(text, /写入账号可改文件，只读账号不能修改/);
    assert.doesNotMatch(text, /仅本机可连接/);
  } finally {
    mounted.app.unmount();
  }
});

test("SMB stopped configuration retains shares without claiming live read or write access", async (t) => {
  let requests = 0;
  const reads = [
    { listening: false, writableWorkspace: "media" },
    { listening: true, writableWorkspace: "media", revokeDataAccess: true },
    { listening: true, additionalShares: ["media"], revokeDataAccess: true },
  ];
  const host = harness(
    async () => {
      throw Error("listener refresh must not send writes or probes");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            readOnly: true,
            signingRequired: true,
            share: "happy",
            address: "127.0.0.1:14445",
            ...reads[requests++],
          }),
        },
      },
    },
  );
  const view = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => view.app.unmount());
  const row = (name: string) =>
    host
      .nodes()
      .find((item) => item.props["data-testid"] === "native-smb-" + name);
  const text = () =>
    host
      .nodes()
      .map((item) => item.text ?? "")
      .join(" ");
  const read = async () => {
    await row("read")!.props.onClick();
    await flush();
  };
  await read();
  assert.ok(row("workspace"));
  assert.match(text(), /14445 \/ media/);
  assert.match(text(), /shares and permissions are configuration only/);
  assert.match(text(), /not accepting connections/);
  assert.ok(!row("retire") && !row("data-open"));
  await read();
  assert.ok(row("workspace") && row("data-open"));
  assert.match(text(), /designated writer accounts can write/);
  assert.doesNotMatch(text(), /configuration only|not accepting connections/);
  await read();
  assert.ok(!row("workspace"));
  assert.match(text(), /14445 \/ media/);
  assert.match(text(), /Read only, SMB signing required/);
  assert.doesNotMatch(text(), /designated writer accounts can write/);
  assert.equal(requests, 3);
});

test("SMB shows explicit recovery only for a confirmed stopped listener", async () => {
  let calls = 0;
  const configured = {
    enabled: true,
    address: "127.0.0.1:14445",
    share: "happy",
    readOnly: true,
    signingRequired: true,
  };
  const host = harness(
    async () => {
      throw Error("the read-only recovery panel must not dispatch writes");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => {
            calls++;
            if (calls === 4) throw Error("unavailable");
            if (calls === 2)
              return {
                ...configured,
                listening: false,
                revocationAffectedAccounts: 3,
              };
            return { ...configured, listening: calls === 3 };
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  const controls = (id: string) =>
    host.nodes().filter((n) => n.props["data-testid"] === id);
  const click = async () => {
    await controls("native-smb-read")[0]?.props.onClick();
    await flush();
  };
  const content = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    assert.equal(calls, 0);
    assert.equal(controls("native-smb-recovery").length, 0);
    await click();
    assert.equal(controls("native-smb-recovery").length, 1);
    assert.match(content(), /disconnects every share on this listener/);
    assert.match(content(), /Do not restore the revoked credential/);
    assert.match(content(), /Remove only that account from suspendedAccounts/);
    assert.match(content(), /Keep the other suspended accounts/);
    assert.match(
      content(),
      /If the list is empty, remove the field and set version to 1/,
    );
    assert.match(content(), /record a new SHA-256 for the reviewed profile/);
    assert.match(content(), /smb-profile-check/);
    assert.match(
      content(),
      /Restart Happy on the host only after the check passes/,
    );
    assert.match(content(), /Recheck listener status/);
    assert.equal(controls("native-smb-revocation-impact").length, 0);
    await click();
    assert.equal(controls("native-smb-revocation-impact").length, 1);
    assert.match(content(), /3 configured accounts/);
    await click();
    assert.equal(controls("native-smb-recovery").length, 0);
    assert.equal(controls("native-smb-revocation-impact").length, 0);
    assert.match(content(), /Listening/);
    await click();
    assert.equal(controls("native-smb-recovery").length, 0);
    assert.match(content(), /Could not read local share status/);
    assert.equal(calls, 4);
  } finally {
    mounted.app.unmount();
  }
});

test("manual SMB expiry and suspended read", async () => {
  let wall = 10000,
    mono = 0,
    calls = 0,
    seq = 0;
  const timers = new Map<number, () => void>();
  let settle: (v: unknown) => void = () => {};
  const configured = {
    enabled: true,
    readOnly: true,
    signingRequired: true,
    share: "happy",
    address: "127.0.0.1:14445",
  };
  const host = harness(
    async () => {
      throw Error("unexpected request");
    },
    undefined,
    {
      globals: {
        Date: { now: () => wall },
        performance: { now: () => mono },
        setTimeout(fn: () => void) {
          timers.set(++seq, fn);
          return seq;
        },
        clearTimeout(id: number) {
          timers.delete(id);
        },
      },
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => {
            if (++calls === 2)
              return new Promise((ok) => {
                settle = ok;
              });
            return {
              ...configured,
              listening: calls === 1,
              ...(calls > 1 ? { revocationAffectedAccounts: 2 } : {}),
            };
          },
        },
      },
    },
  );
  const m = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  const control = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const content = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const click = () => control("native-smb-read")!.props.onClick();
  const sweep = async () => {
    wall += 3000;
    mono += 3000;
    for (const [id, cb] of [...timers]) {
      timers.delete(id);
      cb();
    }
    await flush();
  };
  try {
    assert.equal(calls, 0);
    await click();
    await flush();
    assert.match(content(), /Listening.*14445/);
    await sweep();
    assert.ok(control("native-smb-expired"));
    assert.doesNotMatch(content(), /Listening|14445/);
    assert.equal(calls, 1);
    const delayed = click();
    wall += 3001;
    settle({ ...configured, listening: true });
    await delayed;
    await flush();
    assert.ok(control("native-smb-expired"));
    assert.doesNotMatch(content(), /Listening|14445/);
    assert.equal(calls, 2);
    await click();
    await flush();
    assert.doesNotMatch(content(), /expired/);
    assert.match(content(), /Listener stopped/);
    assert.match(content(), /2 configured accounts/);
    await sweep();
    assert.equal(calls, 3);
    assert.equal(control("native-smb-revocation-impact"), undefined);
    assert.ok(control("native-smb-recovery"));
    assert.ok(control("native-smb-expired"));
  } finally {
    m.app.unmount();
  }
});

test("SMB keeps static recovery when rechecks fail or are hidden and ignores retired timers", async () => {
  let calls = 0,
    i = 0;
  let release: (r: unknown) => void = () => {},
    oldSignal: AbortSignal | undefined;
  const timerCallbacks: (() => void)[] = [];
  const cfg = {
    enabled: true,
    readOnly: true,
    signingRequired: true,
    share: "happy",
    address: "127.0.0.1:14445",
  };
  const host = harness(
    async () => {
      throw Error("unexpected request");
    },
    undefined,
    {
      globals: {
        Date: { now: () => 10000 },
        performance: { now: () => 0 },
        setTimeout(fn: () => void) {
          timerCallbacks.push(fn);
          return ++i;
        },
        clearTimeout() {},
      },
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async (_: unknown, signal: AbortSignal) => {
            switch (++calls) {
              case 2:
                throw Error("owned refusal");
              case 3:
                oldSignal = signal;
                return new Promise((ok) => {
                  release = ok;
                });
              case 5:
                return {
                  enabled: false,
                  listening: false,
                  readOnly: false,
                  signingRequired: false,
                };
              default:
                return {
                  ...cfg,
                  listening: false,
                  revocationAffectedAccounts: 3,
                };
            }
          },
        },
      },
    },
  );
  const m = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  const get = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const click = () => get("native-smb-read")!.props.onClick();
  try {
    await click();
    await flush();
    assert.ok(get("native-smb-recovery"));
    await click();
    await flush();
    assert.ok(
      get("native-smb-recovery"),
      "same-owner read failure must not erase instructions",
    );
    assert.equal(get("native-smb-revocation-impact"), undefined);
    const late = click();
    await flush();
    assert.ok(get("native-smb-recovery"));
    host.setVisibility("hidden");
    await flush();
    assert.equal(oldSignal?.aborted, true);
    host.setVisibility("visible");
    await click();
    await flush();
    assert.ok(get("native-smb-revocation-impact"));
    timerCallbacks[0]?.();
    release({ ...cfg, listening: true });
    await late;
    await flush();
    assert.ok(
      get("native-smb-revocation-impact"),
      "retired timer/reply cannot overwrite new snapshot",
    );
    assert.ok(get("native-smb-last-observation"));
    await click();
    await flush();
    assert.equal(get("native-smb-recovery"), undefined);
    assert.equal(calls, 5);
  } finally {
    m.app.unmount();
  }
});

test("definitive SMB status refusal clears the prior observation and recovery guide", async (t) => {
  for (const refusal of ["smb_native_forbidden", "smb_native_not_enabled"]) {
    await t.test(refusal, async () => {
      let calls = 0;
      const configured = {
        enabled: true,
        listening: false,
        address: "127.0.0.1:14445",
        share: "happy",
        readOnly: true,
        signingRequired: true,
        revocationAffectedAccounts: 3,
      };
      const host = harness(
        async () => {
          throw Error("unexpected ambient request");
        },
        undefined,
        {
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => {
                ++calls;
                if (calls === 2) throw Error("smb_native_unavailable");
                if (calls === 3) throw Error(refusal);
                return configured;
              },
            },
          },
        },
      );
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        owner: "a".repeat(64),
        session: "b".repeat(64),
        locale: "en",
      });
      const get = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === id);
      const click = async () => {
        await get("native-smb-read")!.props.onClick();
        await flush();
      };
      try {
        await click();
        assert.ok(get("native-smb-revocation-impact"));
        assert.ok(get("native-smb-last-observation"));
        assert.ok(get("native-smb-recovery"));
        await click();
        assert.ok(
          get("native-smb-recovery"),
          "transient failures keep safe guidance",
        );
        await click();
        assert.ok(
          !get("native-smb-recovery"),
          "definitive refusal clears prior recovery guidance",
        );
        assert.ok(
          !get("native-smb-last-observation"),
          "definitive refusal clears prior timestamp",
        );
        assert.ok(!get("native-smb-revocation-impact"));
        assert.ok(host.nodes().some((n) => n.props.role === "alert"));
        assert.equal(calls, 3);
        await click();
        assert.ok(
          get("native-smb-recovery"),
          "fresh authorized verification can show guidance again",
        );
        assert.equal(calls, 4);
      } finally {
        mounted.app.unmount();
      }
    });
  }
});

test("SMB temporary retirement requires a fresh review, survives pending without retry, and forgets another owner's account", async () => {
  const calls: unknown[] = [];
  const host = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            dedicatedAccountTransports: true,
          }),
          reviewNativeSMBRetirement: async (_who: unknown, account: string) => {
            calls.push(["review", account]);
            return "token";
          },
          executeNativeSMBRetirement: async (
            _who: unknown,
            account: string,
            review: string,
          ) => {
            calls.push(["execute", account, review]);
            return "pending";
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "zh-Hans",
  });
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    const n = row(id);
    assert.ok(n, id);
    await n.props.onClick();
    await flush();
  };
  const type = async (name: string) => {
    row("account")!.props.onInput({ target: { value: name } });
    await flush();
  };
  try {
    assert.equal(row("retire"), undefined);
    await click("read");
    await click("retire");
    await type("alice");
    await click("review");
    assert.deepEqual(calls, [["review", "alice"]]);
    assert.ok(row("confirm"));
    await type("bob");
    assert.equal(row("confirm"), undefined);
    await click("review");
    await click("confirm");
    await flush();
    assert.deepEqual(calls, [
      ["review", "alice"],
      ["review", "bob"],
      ["execute", "bob", "token"],
    ]);
    assert.match(
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" "),
      /等待/,
    );
    mounted.props.session = "c".repeat(64);
    await flush();
    assert.equal(row("account"), undefined);
    assert.equal(row("confirm"), undefined);
  } finally {
    mounted.app.unmount();
  }
});

test("pending and settled use a read-only receipt, not another execute, across status refresh and fresh login", async () => {
  let writes = 0,
    reads = 0,
    reviews = 0;
  const host = harness(
    async () => {
      throw Error("unexpected ambient request");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            dedicatedAccountTransports: true,
          }),
          reviewNativeSMBRetirement: async () => {
            reviews++;
            return "review";
          },
          executeNativeSMBRetirement: async () => {
            writes++;
            return "pending";
          },
          readNativeSMBRetirement: async (
            identity: { session: string },
            account: string,
          ) => {
            assert.equal(account, "alice");
            reads++;
            if (reads === 1) return "pending";
            if (reads === 2) return "settled";
            assert.equal(identity.session, "c".repeat(64));
            return "retry";
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "zh-Hans",
  });
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    const n = row(id);
    assert.ok(n, id);
    await n.props.onClick();
    await flush();
  };
  const enter = async () => {
    row("account")!.props.onInput({ target: { value: "alice" } });
    await flush();
  };
  const content = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await click("read");
    await click("retire");
    await enter();
    await click("review");
    await click("confirm");
    assert.ok(!row("confirm"), "pending must not offer a second execution");
    assert.ok(!row("review"), "pending is a read-only receipt");
    assert.match(content(), /等待/);
    await click("receipt");
    assert.match(content(), /等待/);
    assert.equal(writes, 1);
    await click("read");
    assert.equal(row("account")?.props.value, "alice");
    await click("receipt");
    assert.match(content(), /全部断开/);
    assert.ok(!row("confirm"), "pending must not offer a second execution");
    mounted.props.session = "c".repeat(64);
    await flush();
    assert.equal(row("account"), undefined);
    await click("read");
    await click("retire");
    assert.equal(row("account")?.props.value, "");
    await enter();
    await click("receipt");
    assert.match(content(), /重试/);
    assert.ok(row("review"));
    assert.ok(!row("confirm"), "pending must not offer a second execution");
    assert.deepEqual([writes, reviews, reads], [1, 1, 3]);
  } finally {
    mounted.app.unmount();
  }
});

test("SMB unknown execution stays read-only through listener refresh and lost receipt; refusal clears owner data", async (t) => {
  let writes = 0,
    reviews = 0,
    reads = 0;
  const host = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            share: "team",
            address: "127.0.0.1:14445",
          }),
          reviewNativeSMBRetirement: async () => {
            reviews++;
            if (reviews === 1) throw Error("lost preview");
            return "token";
          },
          executeNativeSMBRetirement: async () => {
            writes++;
            throw Error("lost execution");
          },
          readNativeSMBRetirement: async () => {
            reads++;
            if (reads === 1) return "pending";
            if (reads === 2) throw Error("lost read");
            if (reads === 3) return "settled";
            throw Error("smb_native_forbidden");
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => mounted.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    const n = row(id);
    assert.ok(n, id);
    await n.props.onClick();
    await flush();
  };
  await click("read");
  await click("retire");
  row("account")!.props.onInput({ target: { value: "alice" } });
  await flush();
  const oldReview = row("review")!;
  await click("review");
  assert.ok(row("review"), "a failed preview is safe to retry");
  await click("read");
  assert.ok(row("review"), "refresh cannot invent a disconnect receipt");
  assert.equal(row("account")!.props.value, "alice");
  assert.ok(!row("recheck"));
  assert.ok(
    host
      .nodes()
      .some((n) => n.text?.includes("No disconnect request was sent")),
  );
  assert.deepEqual([writes, reviews, reads], [0, 1, 0]);
  await click("review");
  await click("confirm");
  assert.ok(
    !row("review"),
    "a missing execution result is not a retry instruction",
  );
  await oldReview.props.onClick();
  await flush();
  assert.equal(reviews, 2);
  await click("receipt");
  await click("read");
  assert.ok(!row("review"), "listener status is not a retirement receipt");
  await click("receipt");
  assert.ok(!row("review"), "a lost receipt cannot re-arm the operation");
  await click("receipt");
  assert.ok(!row("review"));
  await click("receipt");
  assert.ok(!row("account"));
  assert.ok(!row("retire"));
  assert.doesNotMatch(
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" "),
    /14445/,
  );
  assert.deepEqual([writes, reviews, reads], [1, 2, 4]);
});

test("SMB keeps account-specific receipt access while switching targets in a single dialog", async (t) => {
  const calls: string[] = [];
  let retry = false;
  const host = harness(
    async () => assert.fail("unexpected transport"),
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            dedicatedAccountTransports: true,
          }),
          reviewNativeSMBRetirement: async (_who: unknown, name: string) => {
            calls.push("review:" + name);
            if (retry) throw Error("lost retry preview");
            return "review-" + name;
          },
          executeNativeSMBRetirement: async (
            _who: unknown,
            name: string,
            review: string,
          ) => {
            assert.equal(review, "review-" + name);
            calls.push("confirm:" + name);
            if (name === "bob") throw Error("lost response");
            return "pending";
          },
          readNativeSMBRetirement: async (_who: unknown, name: string) => {
            calls.push("receipt:" + name);
            return retry ? "retry" : "settled";
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => mounted.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const act = async (id: string) => {
    const node = row(id);
    assert.ok(node, id);
    await node.props.onClick();
    await flush();
  };
  const type = async (value: string) => {
    row("account")!.props.onInput({ target: { value } });
    await flush();
  };
  await act("read");
  await act("retire");
  await type("alice");
  await act("review");
  const staleConfirmation = row("confirm")!.props.onClick;
  await act("confirm");
  await type("bob");
  await type("alice");
  assert.ok(!row("review"), "return to pending must not offer another write");
  await type("bob");
  await act("review");
  await staleConfirmation();
  await flush();
  assert.ok(row("confirm"), "an old confirmation cannot submit the new review");
  await act("confirm");
  await type("alice");
  await type("bob");
  assert.ok(!row("review"), "lost execution stays uncertain");
  const receipts = () =>
    host.nodes().filter((n) => n.props["data-testid"] === "native-smb-recheck");
  assert.equal(receipts().length, 2);
  const first = receipts()[0].props.onClick;
  await first();
  await flush();
  assert.equal(row("account")!.props.value, "alice");
  assert.ok(!row("review"));
  assert.deepEqual(calls, [
    "review:alice",
    "confirm:alice",
    "review:bob",
    "confirm:bob",
    "receipt:alice",
  ]);
  retry = true;
  await receipts()[1].props.onClick();
  await flush();
  assert.equal(row("account")!.props.value, "bob");
  assert.equal(calls.at(-1), "receipt:bob");
  assert.ok(row("review"));
  assert.ok(!row("confirm"));
  await type("alice");
  assert.ok(!row("review"));
  await type("bob");
  assert.ok(!row("review"), "leaving a retry offer requires a fresh receipt");
  await act("receipt");
  await act("review");
  assert.ok(row("review"));
  await act("read");
  assert.ok(!row("review"), "a prior submission still needs a fresh receipt");
  assert.deepEqual(calls.slice(6), ["receipt:bob", "review:bob"]);
  mounted.props.session = "c".repeat(64);
  await flush();
  assert.equal(receipts().length, 0);
  await act("read");
  await act("retire");
  await first();
  await flush();
  assert.equal(row("account")!.props.value, "");
  assert.equal(calls.length, 8);
});

test("SMB explains dedicated account transport before confirmation and after lost or settled receipts", async (t) => {
  let expire!: () => void;
  const calls: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected request");
    },
    undefined,
    {
      globals: {
        setTimeout(fn: () => void, ms: number) {
          if (ms <= 3000) expire = fn;
          return 1;
        },
        clearTimeout() {},
      },
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            encryptionRequired: true,
            share: "team",
            address: "192.168.1.2:14445",
          }),
          reviewNativeSMBRetirement: async () => {
            calls.push("review");
            return "fresh-review";
          },
          executeNativeSMBRetirement: async (
            _who: unknown,
            name: string,
            token: string,
          ) => {
            calls.push(name + ":" + token);
            throw Error("lost receipt");
          },
          readNativeSMBRetirement: async () => {
            calls.push("receipt");
            return "settled";
          },
        },
      },
    },
  );
  const view = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => view.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    await row(id)!.props.onClick();
    await flush();
  };
  await click("read");
  await click("retire");
  row("account")!.props.onInput({ target: { value: "alice" } });
  await flush();
  await click("review");
  expire();
  await flush();
  assert.ok(row("expired"));
  const id = "native-smb-shared-impact";
  const impact = () => host.id(id).text ?? "";
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "fr", "eo", "en"]) {
    view.props.locale = locale;
    await flush();
    assert.equal(row("confirm")!.props["aria-describedby"], id);
    assert.match(impact(), /TCP/);
  }
  assert.deepEqual(calls, ["review"]);
  await click("confirm");
  const content = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.match(content(), /No verified result/);
  assert.match(impact(), /separate TCP connection/);
  assert.equal(row("suspension-help"), undefined);
  assert.ok(!row("confirm") && !row("review"));
  await click("receipt");
  assert.match(content(), /all sessions for this account had ended/);
  assert.match(impact(), /receipt covers only the selected account/);
  if (process.platform === "linux") {
    // Use the actual rendered Bash snippet with a reviewed portable binary
    // outside PATH. The two offline calls must use the same chosen program.
    const dir = mkdtempSync(join(tmpdir(), "happy-smb-persist-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const bin = join(dir, "reviewed happy");
    const other = join(dir, "happy");
    const link = join(dir, "linked");
    symlinkSync(bin, link);
    writeFileSync(other, "#!/bin/bash\necho unexpected\nexit 3\n", {
      mode: 0o700,
    });
    writeFileSync(
      bin,
      [
        "#!/bin/bash",
        "IFS= read -r target && [[ $target == alice ]] || exit 4",
        '[[ "$*" != *alice* ]] || exit 5',
        'echo "$1"',
        'if [[ $1 == smb-profile-stage-suspension ]]; then exit "$STAGE"; fi',
        "[[ $1 == smb-profile-check && $4 == --profile=/app/next.candidate.json ]]",
      ].join("\n"),
      { mode: 0o700 },
    );
    const command = row("suspension-command")!.text!;
    const run = (binary: string, stage = "0") =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", command], {
        encoding: "utf8",
        input: "alice\n",
        env: {
          PATH: dir + ":/usr/bin:/bin",
          HAPPY_BIN: binary,
          SMB_ACTIVE_PROFILE: "/app/current.json",
          SMB_ACTIVE_SHA256: "b".repeat(64),
          SMB_NEW_CANDIDATE: "next.candidate.json",
          HAPPY_APP_DATA: "/data",
          HAPPY_HTTPS_LISTEN: "127.0.0.1:8443",
          STAGE: stage,
        },
      });
    const ok = run(bin);
    assert.equal(
      ok.stdout,
      "smb-profile-stage-suspension\nsmb-profile-check\n",
    );
    assert.equal(ok.status, 0, ok.stderr);
    const failed = run(bin, "2");
    assert.notEqual(failed.status, 0);
    assert.equal(failed.stdout, "smb-profile-stage-suspension\n");
    for (const invalid of ["", "happy", dir, link, join(dir, "missing")]) {
      const result = run(invalid);
      assert.notEqual(result.status, 0);
      assert.equal(result.stdout, "");
    }
  }
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "fr", "eo", "en"]) {
    view.props.locale = locale;
    await flush();
    assert.ok(row("suspension-help"));
    assert.match(row("suspension-binary")!.text!, /HAPPY_BIN/);
    assert.match(row("suspension-binary")!.text!, /happy\.service/);
    assert.match(content(), /suspendedAccounts/);
    assert.match(content(), /suspended_account_verified=true/);
    const command = row("suspension-command")!.text ?? "";
    assert.match(command, /--require-dedicated-account-transports/);
    assert.match(command, /--require-suspended-account-stdin/);
    assert.match(
      command,
      /smb-profile-stage-suspension --profile="\$SMB_ACTIVE_PROFILE"/,
    );
    assert.match(command, /--reviewed-profile-sha256="\$SMB_ACTIVE_SHA256"/);
    assert.match(
      command,
      /--candidate="\$SMB_NEW_CANDIDATE" --confirm-offline-candidate &&/,
    );
    assert.match(
      command,
      /--profile="\$\{SMB_ACTIVE_PROFILE%\/\*\}\/\$SMB_NEW_CANDIDATE"/,
    );
    assert.equal(command.match(/IFS= read -r /g)?.length, 1);
    assert.equal(
      command.match(/builtin printf '%s\\n' "\$happy_smb_target" \|/g)?.length,
      2,
    );
    assert.ok(
      command.indexOf("smb-profile-stage-suspension") <
        command.indexOf("smb-profile-check"),
    );
    assert.doesNotMatch(
      command,
      /\$SMB_PROFILE|\$REVIEWED_SHA256|--smb-native-profile|sha256sum/,
    );
    assert.match(content(), /smb_suspension_candidate_staged/);
    assert.match(content(), /SMB_ACTIVE_PROFILE/);
    assert.match(content(), /SMB_ACTIVE_SHA256/);
    assert.match(content(), /SMB_NEW_CANDIDATE/);
    // After a restart a previous candidate may be the source. Never
    // choose the next name from the source, account, or an old default.
    assert.equal(command.match(/\$SMB_NEW_CANDIDATE/g)?.length, 2);
    assert.doesNotMatch(command, /\.candidate\.json|SMB_NEW_CANDIDATE=|\s>+/);
    assert.doesNotMatch(command, /alice|fresh-review|restart|sudo/);
  }
  row("account")!.props.onInput({ target: { value: "bob" } });
  await flush();
  assert.equal(row("suspension-help"), undefined);
  await click("recheck");
  assert.ok(row("suspension-help"));
  view.props.owner = "c".repeat(64);
  await flush();
  assert.equal(row("suspension-help"), undefined);
  assert.doesNotMatch(content(), /alice/);
  assert.deepEqual(calls, [
    "review",
    "alice:fresh-review",
    "receipt",
    "receipt",
  ]);
});

test("SMB checks the age of the unsent review on click, not just on timer delivery", async (t) => {
  let wall = 2000000000000,
    mono = 0,
    previews = 0,
    executes = 0,
    receipts = 0;
  const timers: { run: () => void; delay: number }[] = [];
  let finish!: () => void;
  const host = harness(
    async () => assert.fail("unexpected transport"),
    undefined,
    {
      globals: {
        Date: { now: () => wall },
        performance: { now: () => mono },
        setTimeout(run: () => void, delay: number) {
          if (delay > 3000) timers.push({ run, delay });
          return timers.length;
        },
        clearTimeout() {},
      },
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            dedicatedAccountTransports: true,
          }),
          reviewNativeSMBRetirement: async () => {
            previews++;
            if (previews === 1) wall += 7000;
            // The issuer clock differs from the browser. The stamp belongs to the server.
            return "1700000060." + "a".repeat(64);
          },
          executeNativeSMBRetirement: async () => {
            executes++;
            if (previews !== 3) throw Error("expired review");
            await new Promise<void>((resolve) => {
              finish = resolve;
            });
            throw Error("lost response");
          },
          readNativeSMBRetirement: async () =>
            ++receipts === 1 ? "retry" : "settled",
        },
      },
    },
  );
  const mount = () =>
    host.mount("SMBNativePanel.vue", {
      active: true,
      owner: "a".repeat(64),
      session: "b".repeat(64),
      locale: "en",
    });
  let view = mount();
  t.after(() => view.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    assert.ok(row(id), id);
    await row(id)!.props.onClick();
    await flush();
  };
  await click("read");
  await click("retire");
  row("account")!.props.onInput({ target: { value: "alice" } });
  await flush();
  await click("review");
  wall += 54000;
  await click("confirm");
  assert.equal(
    executes,
    0,
    "a slow preview cannot extend the local confirmation window",
  );
  assert.equal(timers[0].delay, 48000);
  assert.ok(!row("recheck") && row("review"));
  await click("review");
  timers[0].run();
  await flush();
  assert.ok(row("confirm"), "a retired timer cannot cancel a new review");
  mono += 55000;
  await click("confirm");
  assert.equal(executes, 0);
  await click("review");
  const oldClick = row("confirm")!.props.onClick;
  const sent = oldClick();
  await flush();
  assert.equal(executes, 1, "a fresh review works despite clock skew");
  timers.at(-1)!.run();
  await flush();
  finish();
  await sent;
  await flush();
  assert.ok(!row("review") && row("recheck"));
  await click("receipt");
  await click("review");
  wall += 55000;
  await click("confirm");
  assert.ok(
    !row("review") && row("recheck"),
    "retry expiry preserves the original uncertain receipt",
  );
  await click("receipt");
  assert.equal(executes, 1);
  assert.equal(receipts, 2);
  assert.ok(
    host
      .nodes()
      .some((n) => n.text?.includes("all sessions for this account had ended")),
  );
  view.app.unmount();
  view = mount();
  await flush();
  await click("read");
  await click("retire");
  await oldClick();
  timers.at(-1)!.run();
  await flush();
  assert.equal(row("account")!.props.value, "");
  assert.ok(!row("confirm") && !row("recheck"));
  row("account")!.props.onInput({ target: { value: "alice" } });
  await flush();
  await click("receipt");
  assert.deepEqual([previews, executes, receipts], [4, 1, 3]);
});

test("SMB pasted account must remain exact before review, confirmation and receipt", async (t) => {
  const session = "1".repeat(64),
    owner = "2".repeat(64);
  const original = globalThis.fetch;
  const host = harness(async () => {
    throw Error("unexpected request");
  });
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    session,
    owner,
    locale: "en",
  });
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession(session);
  const calls: string[] = [];
  const user = "_" + "a".repeat(28) + "1-_";
  const review = "1900000000." + "3".repeat(64);
  globalThis.fetch = async (url, init) => {
    const route = String(url).split("/").at(-1)!;
    calls.push(route);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    function json(value: unknown, status = 200) {
      const body = JSON.stringify(value);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    }
    if (route === "status")
      return json({
        enabled: true,
        listening: true,
        dedicatedAccountTransports: true,
        readOnly: true,
        signingRequired: true,
        share: "happy",
        address: "192.168.1.4:1445",
        encryptionRequired: true,
      });
    assert.deepEqual(
      JSON.parse(String(init?.body)),
      route === "execute"
        ? { account: user, review, confirmUntilRestart: true }
        : { account: user },
    );
    if (route === "preview") return json({ review });
    return route === "execute"
      ? json({ state: "pending", untilRestart: true }, 202)
      : json({ state: "settled", untilRestart: true });
  };
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  async function click(id: string) {
    assert.ok(node(id), id);
    await node(id)!.props.onClick();
    await flush();
  }
  const paste = async (value: string) => {
    const field = node("account")!;
    let prevented = false;
    field.props.onPaste?.({
      clipboardData: { getData: () => value },
      preventDefault() {
        prevented = true;
      },
    });
    if (!prevented) field.props.onInput({ target: { value } });
    await flush();
    return prevented;
  };
  await click("read");
  await click("retire");

  for (const bad of [
    user + "x",
    "Alice",
    " alice",
    "alice ",
    "-one",
    "1a",
    "a.b",
    "guest",
    "nobody",
    "root",
  ]) {
    await paste(bad);
    assert.equal(node("account")!.props.value, bad);
    assert.equal(node("review")!.props.disabled, true);
    assert.equal(node("receipt")!.props.disabled, true);
    await click("review");
    await click("receipt");
  }
  assert.deepEqual(calls, ["status"]);
  assert.equal(node("account")!.props.maxlength, undefined);
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "fr", "eo", "en"]) {
    mounted.props.locale = locale;
    await flush();
    assert.ok(
      host
        .nodes()
        .some(
          (n) =>
            n.props.id === "native-smb-format" && n.text?.includes("nobody"),
        ),
    );
  }
  await paste("_");
  assert.equal(node("review")!.props.disabled, false);
  await paste(user);
  await click("review");
  const old = node("confirm")!.props.onClick;
  assert.equal(await paste("al\r\nice"), true);
  await old();
  await flush();
  assert.ok(!node("confirm"));
  assert.equal(node("review")!.props.disabled, true);
  assert.deepEqual(calls, ["status", "preview"]);
  await paste(user);
  await click("review");
  await click("confirm");
  await click("receipt");
  assert.deepEqual(calls, [
    "status",
    "preview",
    "preview",
    "execute",
    "receipt",
  ]);
  assert.ok(
    host
      .nodes()
      .some((n) => n.text?.includes("all sessions for this account had ended")),
  );
});

test("SMB remembers only each target’s last explicit receipt, never a retry permission", async (t) => {
  const calls: string[] = [];
  let later = false,
    resolve: () => void = () => {};
  const host = harness(
    async () => assert.fail("unexpected request"),
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            dedicatedAccountTransports: true,
          }),
          reviewNativeSMBRetirement: async (_: unknown, name: string) => {
            calls.push("review:" + name);
            return "new";
          },
          readNativeSMBRetirement: async (_: unknown, name: string) => {
            calls.push(name);
            if (later)
              return new Promise<string>((ok, fail) => {
                resolve = () =>
                  name === "alice"
                    ? fail(Error("lost response"))
                    : ok("settled");
              });
            if (name === "absent") throw Error("unverified");
            return name === "alice"
              ? "settled"
              : name === "bob"
                ? "retry"
                : "pending";
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    owner: "a".repeat(64),
    session: "b".repeat(64),
    locale: "en",
  });
  t.after(() => mounted.app.unmount());
  const rows = (id: string) =>
    host.nodes().filter((n) => n.props["data-testid"] === "native-smb-" + id);
  const click = async (id: string) => {
    assert.ok(rows(id).length, id);
    await rows(id)[0].props.onClick();
    await flush();
  };
  const type = async (value: string) => {
    rows("account")[0].props.onInput({ target: { value } });
    await flush();
  };
  const results = () => rows("last-check").map((n) => n.text);
  await click("read");
  await click("retire");
  for (const account of ["alice", "bob", "claire", "absent"]) {
    await type(account);
    await click("receipt");
  }
  assert.deepEqual(results(), ["Sessions ended", "Retry required", "Pending"]);
  assert.equal(rows("recheck").length, 3);
  assert.deepEqual(calls, ["alice", "bob", "claire", "absent"]);
  await type("bob");
  assert.equal(rows("review").length, 0);
  later = true;
  const check = rows("recheck")[0].props.onClick();
  await flush();
  assert.deepEqual(results(), ["Retry required", "Pending"]);
  resolve();
  await check;
  await flush();
  assert.deepEqual(results(), ["Unverified", "Retry required", "Pending"]);
  await click("read");
  assert.deepEqual(results(), []);
  later = false;
  await type("bob");
  await click("receipt");
  await click("review");
  assert.deepEqual(results(), []);
  await type("alice");
  await click("receipt");
  assert.deepEqual(results(), ["Sessions ended"]);
  later = true;
  const stale = rows("recheck")[1].props.onClick();
  await flush();
  mounted.props.session = "d".repeat(64);
  await flush();
  await click("read");
  await click("retire");
  resolve();
  await stale;
  await flush();
  assert.deepEqual(results(), []);
  assert.equal(rows("recheck").length, 0);
  assert.deepEqual(calls, [
    "alice",
    "bob",
    "claire",
    "absent",
    "alice",
    "bob",
    "review:bob",
    "alice",
    "bob",
  ]);
});

test("SMB data pause uses its own review, confirm and receipts, never a hard disconnect", async (t) => {
  const session = "a".repeat(64),
    owner = "b".repeat(64);
  const review = "1900000000." + "1".repeat(64);
  const calls: {
    url: string;
    body: unknown;
    session: string | null;
    owner: string | null;
  }[] = [];
  let available = false,
    state = "pending",
    lost = false,
    wrong = false;
  const host = harness(async () => assert.fail("unexpected ambient request"));
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    session,
    owner,
    locale: "en",
  });
  const original = globalThis.fetch;
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession(session);
  const node = (key: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + key);
  const page = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const click = async (key: string) => {
    const el = node(key);
    assert.ok(el, key);
    await el.props.onClick();
    await flush();
  };
  const type = async (name: string) => {
    node("data-account")!.props.onInput({ target: { value: name } });
    await flush();
  };
  const json = (value: unknown, status = 200) => {
    const body = JSON.stringify(value);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });
  };
  globalThis.fetch = async (url, init) => {
    const path = String(url);
    if (path === "/api/smb-local/status")
      return json({
        enabled: true,
        listening: true,
        dedicatedAccountTransports: true,
        readOnly: true,
        signingRequired: true,
        address: "192.168.1.4:1445",
        share: "happy",
        encryptionRequired: true,
        ...(available ? { revokeDataAccess: true } : {}),
      });
    const headers = new Headers(init?.headers);
    calls.push({
      url: path,
      body: JSON.parse(String(init?.body)),
      owner: headers.get("X-Happy-Owner"),
      session: headers.get("X-Happy-Session"),
    });
    if (path.endsWith("/preview")) return json({ review });
    if (path.endsWith("/execute") && lost) throw Error("reply lost");
    return json(
      {
        state,
        untilRestart: true,
        ...(wrong ? {} : { operation: "revoke-data-access" }),
      },
      state === "settled" ? 200 : 202,
    );
  };
  await click("read");
  assert.ok(node("retire"));
  assert.equal(node("data-open"), undefined);
  available = true;
  await click("read");
  const oldOpen = node("data-open")!.props.onClick;
  await click("data-open");
  assert.match(page(), /new SMB data operations/);
  assert.match(page(), /already allowed may finish/);
  assert.doesNotMatch(page(), /End all SMB sessions/);
  await type("alice");
  await click("data-review");
  const oldConfirm = node("data-confirm")!.props.onClick;
  const oldReceipt = node("data-receipt")!.props.onClick;
  await type("bob");
  await oldConfirm();
  assert.equal(calls.length, 1);
  await click("data-review");
  await click("data-confirm");
  await oldConfirm();
  assert.match(page(), /Still pending/);
  assert.equal(node("data-review"), undefined);
  state = "settled";
  wrong = true;
  await click("data-receipt");
  assert.match(page(), /pause is unverified/);
  assert.equal(node("data-review"), undefined);
  wrong = false;
  state = "retry";
  await click("data-receipt");
  assert.ok(node("data-review"));
  await click("data-review");
  lost = true;
  await click("data-confirm");
  assert.equal(node("data-review"), undefined);
  state = "settled";
  await click("data-receipt");
  assert.match(page(), /new data operations and logins were blocked/);
  assert.equal(node("suspension-help"), undefined);
  assert.doesNotMatch(page(), /Sessions ended|all sessions .* had ended/);
  const staleRecheck = node("data-recheck")!.props.onClick;
  await click("data-close");
  await click("retire");
  assert.equal(node("account")!.props.value, "");
  node("account")!.props.onInput({ target: { value: "bob" } });
  await flush();
  await oldConfirm();
  await oldReceipt();
  await staleRecheck();
  assert.equal(node("recheck"), undefined);
  await click("close");
  await click("data-open");
  await type("alice");
  await click("data-review");
  const stale = node("data-confirm")!.props.onClick;
  available = false;
  await click("read");
  await oldOpen();
  await stale();
  await flush();
  assert.equal(node("data-account"), undefined);
  assert.equal(node("data-open"), undefined);
  assert.doesNotMatch(page(), /alice|bob/);
  const expected = [
    "preview",
    "preview",
    "execute",
    "receipt",
    "receipt",
    "preview",
    "execute",
    "receipt",
    "preview",
  ];
  assert.deepEqual(
    calls,
    expected.map((route, i) => {
      const account = i === 0 || i === 8 ? "alice" : "bob";
      return {
        url: "/api/smb-local/revoke-data-access/" + route,
        owner,
        session,
        body:
          route === "execute"
            ? { account, review, confirmDataOnlyUntilRestart: true }
            : { account },
      };
    }),
  );
});

test("SMB data-only pending receipt cannot enter a new owner or the hard dialog", async (t) => {
  let settle: (s: string) => void = () => {};
  let observed: AbortSignal | undefined;
  const host = harness(
    async () => assert.fail("unexpected request"),
    undefined,
    {
      imports: {
        "./smb-native-api": {
          readNativeSMBStatus: async () => ({
            enabled: true,
            listening: true,
            dedicatedAccountTransports: true,
            revokeDataAccess: true,
          }),
          readNativeSMBDataAccess: async (
            _: unknown,
            _name: string,
            signal: AbortSignal,
          ) => {
            observed = signal;
            return new Promise<string>((ok) => {
              settle = ok;
            });
          },
        },
      },
    },
  );
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    session: "b".repeat(64),
    owner: "c".repeat(64),
    locale: "zh-Hans",
  });
  t.after(() => mounted.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id)!;
  for (const change of ["close", "owner"]) {
    await row("read").props.onClick();
    await flush();
    await row("data-open").props.onClick();
    await flush();
    row("data-account").props.onInput({ target: { value: "alice" } });
    await flush();
    const pending = row("data-receipt").props.onClick();
    await flush();
    assert.equal(row("data-account").props.disabled, true);
    if (change === "close") await row("data-close").props.onClick();
    else mounted.props.owner = "d".repeat(64);
    await flush();
    assert.equal(observed?.aborted, true);
    if (change === "close") {
      await row("retire").props.onClick();
      await flush();
    }
    settle("settled");
    await pending;
    await flush();
    assert.equal(row("data-account"), undefined);
    assert.equal(row("data-recheck"), undefined);
    assert.doesNotMatch(
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" "),
      /alice|核对时已阻止/,
    );
    if (change === "close") {
      assert.equal(row("account").props.value, "");
      await row("close").props.onClick();
      await flush();
    }
  }
});
for (const interruption of [
  "offline",
  "slow",
  "forbidden",
  "not_enabled",
  "session",
  "owner",
  "capability",
  "stopped",
  "hidden",
]) {
  test(
    "SMB data-only account recovery after a transient listener read: " +
      interruption,
    async (t) => {
      let clock = 1;
      let mode = "live";
      let receipt = "settled";
      const actions: string[] = [];
      const host = harness(
        async () => assert.fail("unexpected request"),
        undefined,
        {
          globals: { performance: { now: () => clock } },
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => {
                if (mode === "offline") throw Error("smb_native_unavailable");
                if (mode === "forbidden" || mode === "not_enabled")
                  throw Error("smb_native_" + mode);
                if (mode === "slow") clock += 3000;
                return {
                  enabled: true,
                  listening: mode !== "stopped",
                  dedicatedAccountTransports: mode !== "stopped",
                  revokeDataAccess: mode !== "capability",
                };
              },
              reviewNativeSMBDataAccess: async (_: unknown, name: string) => {
                actions.push("preview:" + name);
                return "local-review";
              },
              executeNativeSMBDataAccess: async (_: unknown, name: string) => {
                actions.push("execute:" + name);
                return "pending";
              },
              readNativeSMBDataAccess: async (_: unknown, name: string) => {
                actions.push("receipt:" + name);
                if (receipt === "no-current-receipt")
                  throw Error("smb_native_unavailable");
                return receipt;
              },
            },
          },
        },
      );
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        session: "a".repeat(64),
        owner: "b".repeat(64),
        locale: "en",
      });
      t.after(() => mounted.app.unmount());
      const row = (key: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "native-smb-" + key);
      const page = () =>
        host
          .nodes()
          .map((n) => n.text ?? "")
          .join(" ");
      async function click(key: string) {
        const n = row(key);
        assert.ok(n, key);
        assert.notEqual(n.props.disabled, true);
        await n.props.onClick();
        await flush();
      }
      await click("read");
      await click("data-open");
      row("data-account")!.props.onInput({ target: { value: "alice" } });
      await flush();
      await click("data-review");
      const confirm = row("data-confirm")!.props.onClick;
      await click("data-confirm");
      if (interruption !== "slow") {
        await click("data-receipt");
        assert.match(page(), /were blocked/);
      }
      if (interruption === "offline") {
        row("data-account")!.props.onInput({ target: { value: "bob" } });
        await flush();
        await click("data-review");
        await click("data-confirm");
        row("data-account")!.props.onInput({ target: { value: "unsent" } });
        await flush();
        await click("data-review");
      }
      const stale = row("data-recheck")!.props.onClick;
      mode = interruption === "slow" ? "slow" : "offline";
      await click("read");
      assert.ok(!row("data-account"));
      assert.doesNotMatch(page(), /alice|bob|unsent|were blocked/);
      const before = actions.slice();
      if (interruption === "session" || interruption === "owner")
        mounted.props[interruption] = "d".repeat(64);
      else if (interruption === "hidden") {
        host.setVisibility("hidden");
        host.setVisibility("visible");
      } else if (!["offline", "slow"].includes(interruption)) {
        mode = interruption;
        await click("read");
      }
      await flush();
      mode = "live";
      await click("read");
      await stale();
      await confirm();
      await flush();
      assert.deepEqual(actions, before);
      assert.doesNotMatch(page(), /were blocked|Sessions ended/);
      if (!["offline", "slow"].includes(interruption)) {
        assert.ok(!row("data-recheck"));
        assert.doesNotMatch(page(), /alice/);
        assert.ok(row("data-open"));
        return;
      }
      assert.ok(row("data-recheck"));
      assert.equal(row("data-account")!.props.disabled, true);
      assert.doesNotMatch(page(), /unsent/);
      const rows = host
        .nodes()
        .filter((n) => n.props["data-testid"] === "native-smb-data-recheck");
      assert.equal(rows.length, interruption === "offline" ? 2 : 1);
      assert.equal(row("data-account")!.props.value, "alice");
      assert.ok(!row("data-review") && !row("data-confirm") && !row("retire"));
      receipt = "no-current-receipt";
      await click("data-recheck");
      assert.match(page(), /pause is unverified/);
      assert.ok(!row("data-review"));
      receipt = "settled";
      await click("data-recheck");
      assert.match(page(), /were blocked/);
      assert.deepEqual(actions, [...before, "receipt:alice", "receipt:alice"]);
      if (interruption === "offline") {
        receipt = "retry";
        await rows[1]!.props.onClick();
        await flush();
        assert.equal(row("data-account")!.props.value, "bob");
        assert.ok(row("data-review"));
        assert.deepEqual(actions, [
          ...before,
          "receipt:alice",
          "receipt:alice",
          "receipt:bob",
        ]);
      }
      await click("data-close");
      assert.ok(row("retire"));
    },
  );
}

test("SMB dedicated account transport follows the owner status without changing the retirement operation", async (t) => {
  const session = "1".repeat(64),
    owner = "2".repeat(64);
  const original = globalThis.fetch;
  const host = harness(async () => {
    throw Error("unexpected request");
  });
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    session,
    owner,
    locale: "en",
  });
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession(session);
  const calls: string[] = [];
  const user = "_" + "a".repeat(28) + "1-_";
  const review = "1900000000." + "3".repeat(64);
  let dedicated = false;
  let offline = false;
  globalThis.fetch = async (url, init) => {
    const route = String(url).split("/").at(-1)!;
    calls.push(route);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    function json(value: unknown, status = 200) {
      const body = JSON.stringify(value);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    }
    if (route === "status" && offline) throw Error("offline");
    if (route === "status")
      return json({
        enabled: true,
        listening: true,
        readOnly: true,
        signingRequired: true,
        share: "happy",
        address: "192.168.1.4:1445",
        encryptionRequired: true,
        revokeDataAccess: true,
        ...(dedicated ? { dedicatedAccountTransports: true } : {}),
      });
    assert.equal(String(url), "/api/smb-local/retire/" + route);
    assert.deepEqual(
      JSON.parse(String(init?.body)),
      route === "execute"
        ? { account: user, review, confirmUntilRestart: true }
        : { account: user },
    );
    if (route === "preview") return json({ review });
    return route === "execute"
      ? json({ state: "pending", untilRestart: true }, 202)
      : json({ state: "settled", untilRestart: true });
  };
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  async function click(id: string) {
    assert.ok(node(id), id);
    await node(id)!.props.onClick();
    await flush();
  }
  await click("read");
  assert.ok(!node("retire") && node("shared"));
  await click("data-open");
  const impact = () => host.id("native-smb-shared-impact").text ?? "";
  assert.match(impact(), /not forcibly closed/);
  await click("data-close");
  dedicated = true;
  await click("read");
  assert.ok(node("dedicated"));
  const oldOpen = node("retire")!.props.onClick;
  await click("retire");
  node("account")!.props.onInput({ target: { value: user } });
  await flush();
  await click("review");
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "fr", "eo", "en"]) {
    mounted.props.locale = locale;
    await flush();
    assert.match(impact(), /TCP/);
    assert.equal(
      node("confirm")!.props["aria-describedby"],
      "native-smb-shared-impact",
    );
  }
  assert.match(impact(), /separate TCP connection/);
  assert.deepEqual(calls.splice(0), ["status", "status", "preview"]);
  const oldConfirm = node("confirm")!.props.onClick;
  dedicated = false;
  await click("read");
  await oldOpen();
  await oldConfirm();
  await flush();
  assert.ok(!node("retire") && !node("account") && node("data-open"));
  assert.deepEqual(calls.splice(0), ["status"]);
  dedicated = true;
  await click("read");
  await click("retire");
  node("account")!.props.onInput({ target: { value: user } });
  await flush();
  await click("review");
  await oldConfirm();
  assert.deepEqual(calls, ["status", "preview"]);
  await click("confirm");
  const stale = node("recheck")!.props.onClick;
  offline = true;
  await click("read");
  await stale();
  assert.ok(!node("account"));
  offline = false;
  await click("read");
  assert.ok(!node("review") && node("account")!.props.disabled);
  await click("receipt");
  assert.match(impact(), /not split/);
  assert.deepEqual(calls.splice(0), [
    "status",
    "preview",
    "execute",
    "status",
    "status",
    "receipt",
  ]);
  dedicated = false;
  await click("read");
  assert.ok(!node("dedicated"));
  await stale();
  assert.ok(!node("account") && !node("retire") && node("data-open"));
  assert.deepEqual(calls, ["status"]);
  mounted.props.owner = "f".repeat(64);
  await flush();
  assert.ok(!node("account"));
});

for (const change of [
  "same",
  "address",
  "workspace",
  "share",
  "transport",
  "slow mismatch",
  "offline same",
  "offline replacement",
]) {
  test(
    "SMB receipt references stay with the observed listener: " + change,
    async (t) => {
      const data =
        change === "transport" ||
        change === "offline same" ||
        change === "workspace";
      const prefix = data ? "data-" : "";
      let clock = 1;
      let offline = false;
      let replaced = false;
      const reads: string[] = [];
      const host = harness(
        async () => assert.fail("unexpected request"),
        undefined,
        {
          globals: { performance: { now: () => clock } },
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => {
                if (offline) throw Error("smb_native_unavailable");
                const moved = replaced && !change.endsWith("same");
                if (moved && change === "slow mismatch") clock += 3001;
                return {
                  enabled: true,
                  listening: true,
                  readOnly: true,
                  signingRequired: true,
                  share: "happy",
                  revokeDataAccess: true,
                  ...(moved && change === "transport"
                    ? {}
                    : { dedicatedAccountTransports: true }),
                  address:
                    moved &&
                    [
                      "address",
                      "offline replacement",
                      "slow mismatch",
                    ].includes(change)
                      ? "127.0.0.1:14446"
                      : "127.0.0.1:14445",
                  additionalShares:
                    moved && change === "share"
                      ? ["photos", "docs"]
                      : replaced
                        ? ["team", "docs"]
                        : ["docs", "team"],
                  writableWorkspace:
                    moved && change === "workspace" ? "other" : "work",
                };
              },
              readNativeSMBRetirement: async (_: unknown, name: string) => {
                reads.push("hard:" + name);
                return "pending";
              },
              readNativeSMBDataAccess: async (_: unknown, name: string) => {
                reads.push("data:" + name);
                return "pending";
              },
            },
          },
        },
      );
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        owner: "a".repeat(64),
        session: "b".repeat(64),
        locale: "en",
      });
      t.after(() => mounted.app.unmount());
      const row = (key: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "native-smb-" + key);
      const click = async (key: string) => {
        const n = row(key);
        assert.ok(n, key);
        assert.notEqual(n.props.disabled, true);
        await n.props.onClick();
        await flush();
      };
      await click("read");
      await click(data ? "data-open" : "retire");
      for (const value of ["alice", "bob"]) {
        row(prefix + "account")!.props.onInput({ target: { value } });
        await flush();
        await click(prefix + "receipt");
      }
      const original = [...reads];
      const stale = row(prefix + "recheck")!.props.onClick;
      if (change.startsWith("offline")) {
        offline = true;
        await click("read");
        assert.ok(!row(prefix + "account"));
        await stale();
        offline = false;
      }
      replaced = true;
      await click("read");
      if (change === "slow mismatch") {
        replaced = false;
        await click("read");
      }
      if (!change.endsWith("same")) {
        assert.ok(!row(prefix + "recheck"));
        assert.ok(!row(prefix + "account"));
        await click(data ? "data-open" : "retire");
        assert.equal(row(prefix + "account")?.props.value, "");
      }
      await stale();
      await flush();
      assert.deepEqual(reads, original);
      if (change.endsWith("same")) {
        assert.ok(!row(prefix + "review") && !row(prefix + "confirm"));
        await click(prefix + "recheck");
        assert.deepEqual(reads, [
          ...original,
          (data ? "data" : "hard") + ":alice",
        ]);
      }
    },
  );
}

for (const refresh of [
  "typed",
  "reviewed",
  "pause",
  "failed",
  "slow",
  "scope",
  "session",
  "hidden",
  "invalid",
]) {
  test(
    "SMB keeps only an unsent account on a matching refresh: " + refresh,
    async (t) => {
      const pause = refresh === "pause";
      const prefix = pause ? "data-" : "";
      let clock = 0;
      let expire!: () => void;
      let complete!: () => void;
      let refreshed = false;
      const calls: string[] = [];
      const review = async (_: unknown, name: string) => {
        calls.push("review:" + name);
        return "approved-" + calls.length;
      };
      const execute = async (_: unknown, name: string, proof: string) => {
        calls.push("execute:" + name + ":" + proof);
        return "pending";
      };
      const host = harness(
        async () => assert.fail("unexpected transport"),
        undefined,
        {
          globals: {
            performance: { now: () => clock },
            setTimeout(fn: () => void, ms: number) {
              if (ms <= 3000) expire = fn;
              return 1;
            },
            clearTimeout() {},
          },
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => {
                if (refreshed) {
                  await new Promise<void>((resolve) => {
                    complete = resolve;
                  });
                  if (refresh === "failed")
                    throw Error("smb_native_unavailable");
                  if (refresh === "slow") clock += 3000;
                }
                return {
                  enabled: true,
                  listening: true,
                  address: "127.0.0.1:14445",
                  share: "happy",
                  readOnly: true,
                  signingRequired: true,
                  additionalShares: [
                    refreshed && refresh === "scope" ? "other" : "team",
                  ],
                  revokeDataAccess: true,
                  ...(pause ? {} : { dedicatedAccountTransports: true }),
                };
              },
              ...(pause
                ? {
                    reviewNativeSMBDataAccess: review,
                    executeNativeSMBDataAccess: execute,
                  }
                : {
                    reviewNativeSMBRetirement: review,
                    executeNativeSMBRetirement: execute,
                  }),
            },
          },
        },
      );
      const m = host.mount("SMBNativePanel.vue", {
        active: true,
        owner: "a".repeat(64),
        session: "b".repeat(64),
        locale: "en",
      });
      t.after(() => m.app.unmount());
      const row = (key: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "native-smb-" + key);
      const click = async (key: string) => {
        assert.ok(row(key), key);
        await row(key)!.props.onClick();
        await flush();
      };
      await click("read");
      await click(pause ? "data-open" : "retire");
      row(prefix + "account")!.props.onInput({
        target: { value: refresh === "invalid" ? "bad name" : "alice" },
      });
      await flush();
      const previousReview = row(prefix + "review")!.props.onClick;
      if (refresh !== "typed" && refresh !== "invalid")
        await click(prefix + "review");
      const oldConfirm = row(prefix + "confirm")?.props.onClick;
      const before = calls.slice();
      clock += 3000;
      expire();
      await flush();
      assert.ok(row("expired"));
      refreshed = true;
      const pending = click("read");
      await flush();
      assert.ok(!row(prefix + "account"));
      await oldConfirm?.();
      if (refresh === "session") m.props.session = "c".repeat(64);
      if (refresh === "hidden") {
        host.setVisibility("hidden");
        host.setVisibility("visible");
      }
      await flush();
      complete();
      await pending;
      await previousReview();
      await oldConfirm?.();
      await flush();
      assert.deepEqual(calls, before);
      assert.ok(!row(prefix + "recheck") && !row(prefix + "confirm"));
      if (!["typed", "reviewed", "pause"].includes(refresh)) {
        assert.ok(!row(prefix + "account"));
        return;
      }
      assert.equal(row(prefix + "account")?.props.value, "alice");
      await click(prefix + "review");
      await oldConfirm?.();
      await flush();
      assert.deepEqual(calls, [...before, "review:alice"]);
      await click(prefix + "confirm");
      assert.deepEqual(calls, [
        ...before,
        "review:alice",
        "execute:alice:approved-" + (before.length + 1),
      ]);
    },
  );
}

test("SMB paused dedicated account requires an explicit new disconnect confirmation", async (t) => {
  const session = "1".repeat(64),
    owner = "2".repeat(64);
  const original = globalThis.fetch;
  const host = harness(async () => {
    throw Error("unexpected request");
  });
  const mounted = host.mount("SMBNativePanel.vue", {
    active: true,
    session,
    owner,
    locale: "en",
  });
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession(session);
  const calls: string[] = [];
  const user = "_" + "a".repeat(28) + "1-_";
  const review = "after-pause.1900000000." + "3".repeat(64);
  let dedicated = true;
  globalThis.fetch = async (url, init) => {
    const route = String(url).split("/").at(-1)!;
    calls.push(route);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    function json(value: unknown, status = 200) {
      const body = JSON.stringify(value);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    }
    if (route === "status")
      return json({
        enabled: true,
        listening: true,
        readOnly: true,
        signingRequired: true,
        share: "happy",
        address: "192.168.1.4:1445",
        encryptionRequired: true,
        revokeDataAccess: true,
        ...(dedicated ? { dedicatedAccountTransports: true } : {}),
      });
    if (String(url).includes("/revoke-data-access/")) return json({ review });
    assert.equal(String(url), "/api/smb-local/retire/" + route);
    assert.deepEqual(
      JSON.parse(String(init?.body)),
      route === "execute"
        ? { account: user, review, confirmAfterPauseUntilRestart: true }
        : { account: user },
    );
    if (route === "preview") return json({ review });
    return route === "execute"
      ? json({ state: "pending", untilRestart: true }, 202)
      : json({ state: "settled", untilRestart: true });
  };
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  async function click(id: string) {
    assert.ok(node(id), id);
    await node(id)!.props.onClick();
    await flush();
  }
  await click("read");
  await click("data-open");
  node("data-account")!.props.onInput({ target: { value: user } });
  await flush();
  await click("data-review");
  assert.ok(!node("data-confirm"));
  await click("data-close");
  await click("retire");
  node("account")!.props.onInput({ target: { value: user } });
  await flush();
  await click("review");
  assert.ok(node("confirm"));
  const label = () =>
    node("confirm")!
      .children.map((child) => child.text)
      .join("");
  assert.match(label(), /Already paused/);
  mounted.props.locale = "zh-Hans";
  await flush();
  assert.match(label(), /已暂停/);
  const stale = node("confirm")!.props.onClick;
  dedicated = false;
  await click("read");
  await stale();
  assert.ok(!node("confirm") && !node("retire"));
  dedicated = true;
  await click("read");
  await click("retire");
  node("account")!.props.onInput({ target: { value: user } });
  await flush();
  await click("review");
  await stale();
  assert.ok(!calls.includes("execute"));
  await click("confirm");
  assert.ok(node("receipt") && !node("confirm"));
  await click("receipt");
  assert.deepEqual(calls, [
    "status",
    "preview",
    "preview",
    "status",
    "status",
    "preview",
    "execute",
    "receipt",
  ]);
});

for (const mode of [
  "paused",
  "generic",
  "lost",
  "ambiguous",
  "already-upgrading",
  "previous-receipt",
]) {
  test("SMB overlapping pause and disconnect: " + mode, async (t) => {
    const session = "1".repeat(64),
      owner = "2".repeat(64);
    const original = globalThis.fetch;
    const host = harness(async () => {
      throw Error("unexpected request");
    });
    const mounted = host.mount("SMBNativePanel.vue", {
      active: true,
      session,
      owner,
      locale: "en",
    });
    t.after(() => {
      mounted.app.unmount();
      globalThis.fetch = original;
      setExpectedSession("");
    });
    setExpectedSession(session);
    const stamp = "1900000000." + "4".repeat(64);
    const upgrade = "after-pause." + stamp;
    const calls: string[] = [];
    const bodies: unknown[] = [];
    globalThis.fetch = async (url, init) => {
      const route = String(url).split("/").at(-1)!;
      calls.push(route);
      function json(value: unknown, status = 200) {
        const body = JSON.stringify(value);
        return new Response(body, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(body)),
          },
        });
      }
      if (route === "status")
        return json({
          enabled: true,
          listening: true,
          readOnly: true,
          signingRequired: true,
          share: "happy",
          address: "192.168.1.4:1445",
          encryptionRequired: true,
          revokeDataAccess: true,
          dedicatedAccountTransports: true,
        });
      if (route === "receipt" && mode === "previous-receipt")
        return json({ state: "retry", untilRestart: true }, 202);
      if (route === "preview")
        return json({
          review:
            mode === "already-upgrading" || bodies.length ? upgrade : stamp,
        });
      if (route !== "execute") throw Error("unexpected route");
      bodies.push(JSON.parse(String(init?.body)));
      if (bodies.length === 2)
        return json({ state: "pending", untilRestart: true }, 202);
      if (mode === "lost") throw Error("no response");
      return json(
        {
          code:
            mode === "generic"
              ? "smb_retirement_unavailable"
              : "smb_retirement_pause_review_required",
          ...(mode === "ambiguous" ? { state: "pending" } : {}),
        },
        409,
      );
    };
    const node = (id: string) =>
      host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
    async function click(id: string) {
      assert.ok(node(id), id);
      await node(id)!.props.onClick();
      await flush();
    }
    await click("read");
    await click("retire");
    node("account")!.props.onInput({ target: { value: "alice" } });
    await flush();
    if (mode === "previous-receipt") {
      await click("receipt");
      assert.ok(node("recheck"));
      assert.deepEqual(calls.pop(), "receipt");
    }
    await click("review");
    const stale = node("confirm")!.props.onClick;
    await click("confirm");
    await stale();
    await flush();
    assert.deepEqual(calls, ["status", "preview", "execute"]);
    if (mode !== "paused") {
      assert.ok(node("recheck") && !node("review") && !node("confirm"));
      return;
    }
    assert.ok(node("review") && !node("recheck") && !node("confirm"));
    assert.ok(
      host.nodes().some((n) => n.text?.includes("paused after review")),
    );
    await click("read");
    assert.ok(node("review") && !node("recheck"));
    await click("review");
    await stale();
    await flush();
    assert.equal(bodies.length, 1);
    await click("confirm");
    assert.deepEqual(bodies, [
      { account: "alice", review: stamp, confirmUntilRestart: true },
      {
        account: "alice",
        review: upgrade,
        confirmAfterPauseUntilRestart: true,
      },
    ]);
    assert.ok(!node("review") && node("recheck"));
  });
}

for (const mode of [
  "html",
  "wrong-code",
  "malformed",
  "missing-cache",
  "extra",
  "status-proxy",
  "status-refusal",
  "receipt-refusal",
  "session",
]) {
  test(
    "SMB dedicated disconnect: distinguish missing route from proxy 404 " +
      mode,
    async (t) => {
      const original = globalThis.fetch;
      const session = "1".repeat(64);
      const host = harness(async () => assert.fail("unexpected request"));
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        session,
        owner: "2".repeat(64),
        locale: "en",
      });
      setExpectedSession(session);
      t.after(() => {
        mounted.app.unmount();
        globalThis.fetch = original;
        setExpectedSession("");
      });
      const calls: string[] = [];
      const targets: string[] = [];
      let issue = "";
      function response(raw: string, status = 200) {
        return new Response(raw, {
          status,
          headers: {
            "Content-Type": issue === "html" ? "text/html" : "application/json",
            "Content-Length": String(Buffer.byteLength(raw)),
            "Cache-Control": issue === "missing-cache" ? "public" : "no-store",
          },
        });
      }
      let resume = () => {};
      globalThis.fetch = async (url, init) => {
        const route = String(url).split("/").at(-1)!;
        calls.push(route);
        if (init?.body) targets.push(JSON.parse(String(init.body)).account);
        if (issue) {
          if (issue === "session")
            await new Promise<void>((ok) => {
              resume = ok;
            });
          if (issue === "html") return response("<html>Not found</html>", 404);
          if (issue === "malformed") return response("{", 404);
          const code =
            issue === "status-refusal" || issue === "wrong-code"
              ? "smb_native_not_enabled"
              : "smb_retirement_unavailable";
          return response(
            JSON.stringify({ code, ...(issue === "extra" ? { note: 1 } : {}) }),
            404,
          );
        }
        if (route === "status")
          return response(
            JSON.stringify({
              enabled: true,
              listening: true,
              readOnly: true,
              signingRequired: true,
              share: "happy",
              address: "127.0.0.1:1445",
              dedicatedAccountTransports: true,
            }),
          );
        if (route === "preview")
          return response(
            JSON.stringify({ review: "1900000000." + "3".repeat(64) }),
          );
        return response(
          JSON.stringify({ state: "settled", untilRestart: true }),
        );
      };
      const row = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
      async function click(id: string) {
        assert.ok(row(id), id);
        await row(id)!.props.onClick();
        await flush();
      }
      await click("read");
      await click("retire");
      row("account")!.props.onInput({ target: { value: "alice" } });
      await flush();
      await click("review");
      if (mode === "html") issue = mode;
      await click("confirm");
      if (mode !== "html") {
        assert.ok(row("suspension-help"));
        await click("receipt");
        assert.equal(row("last-check")!.text, "Sessions ended");
        issue = mode;
        const check = click(mode.startsWith("status-") ? "read" : "receipt");
        if (mode === "session") {
          await flush();
          mounted.props.session = "5".repeat(64);
          await flush();
          resume();
        }
        await check;
      }
      assert.ok(!row("suspension-help"));
      assert.notEqual(row("last-check")?.text, "Sessions ended");
      if (["wrong-code", "malformed", "missing-cache", "extra"].includes(mode))
        assert.equal(row("last-check")!.text, "Unverified");
      if (mode.endsWith("-refusal") || mode === "session") {
        assert.ok(!row("account") && !row("recheck"));
        return;
      }
      issue = "";
      await click("read");
      assert.ok(row("recheck") && !row("confirm") && !row("review"));
      assert.equal(row("account")!.props.value, "alice");
      await click("recheck");
      assert.ok(row("suspension-help"));
      assert.equal(calls.filter((r) => r === "execute").length, 1);
      assert.equal(calls.filter((r) => r === "preview").length, 1);
      assert.equal(calls.at(-1), "receipt");
      assert.equal(row("last-check")!.text, "Sessions ended");
      assert.ok(targets.every((name) => name === "alice"));
    },
  );
}

for (const data of [false, true]) {
  test(
    "SMB can close offline recovery without resending: " + data,
    async (t) => {
      const calls: string[] = [];
      let offline = false;
      const host = harness(
        async () => {
          throw Error("unexpected request");
        },
        undefined,
        {
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => {
                calls.push("status");
                if (offline) throw Error("smb_native_unavailable");
                return {
                  enabled: true,
                  listening: true,
                  readOnly: true,
                  signingRequired: true,
                  share: "happy",
                  address: "127.0.0.1:14445",
                  revokeDataAccess: true,
                  ...(!data ? { dedicatedAccountTransports: true } : {}),
                };
              },
              readNativeSMBRetirement: async () => {
                calls.push("hard-receipt");
                return "pending";
              },
              readNativeSMBDataAccess: async () => {
                calls.push("data-receipt");
                return "pending";
              },
            },
          },
        },
      );
      const { app } = host.mount("SMBNativePanel.vue", {
        active: true,
        owner: "a".repeat(64),
        session: "b".repeat(64),
        locale: "en",
      });
      t.after(() => app.unmount());
      const row = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
      async function click(id: string) {
        assert.ok(row(id), id);
        await row(id)!.props.onClick();
        await flush();
      }
      const open = data ? "data-open" : "retire";
      const stem = data ? "data-" : "";
      await click("read");
      await click(open);
      row(stem + "account")!.props.onInput({ target: { value: "alice" } });
      await flush();
      await click(stem + "receipt");
      offline = true;
      await click("read");
      assert.ok(
        !row(stem + "account") &&
          !row(stem + "confirm") &&
          !row(stem + "receipt"),
      );
      assert.ok(
        row("offline-close"),
        "offline recovery hides every close button",
      );
      const stale = row("offline-close")!.props.onClick;
      assert.match(
        row("offline-recovery")!.text ||
          row("offline-recovery")!
            .children.map((n) => n.text)
            .join(" "),
        data ? /pause is unverified/ : /No verified result/,
      );
      await click("offline-close");
      assert.ok(
        !row("offline-recovery") && !row("offline-close") && !row(open),
      );
      assert.deepEqual(calls, [
        "status",
        data ? "data-receipt" : "hard-receipt",
        "status",
      ]);
      offline = false;
      await click("read");
      await click(open);
      await stale();
      await flush();
      assert.equal(row(stem + "account")?.props.value, "");
      assert.ok(!row(stem + "recheck"));
    },
  );
}

for (const writable of [false, true]) {
  test(
    "settled hard logout does not offer an incompatible saved-profile restart: " +
      writable,
    async (t) => {
      const calls: string[] = [];
      const host = harness(
        async () => assert.fail("unexpected generic SMB API"),
        undefined,
        {
          origin: "https://management.test",
          imports: {
            "./smb-native-api": {
              readNativeSMBStatus: async () => ({
                enabled: true,
                listening: true,
                readOnly: true,
                signingRequired: true,
                encryptionRequired: true,
                dedicatedAccountTransports: true,
                savedDedicatedLoopback: true,
                ...(writable
                  ? {
                      savedWritableWorkspace: true,
                      writableWorkspace: "fixture-share",
                    }
                  : {}),
                share: "happy",
                address: "127.0.0.1:14445",
              }),
              reviewNativeSMBRetirement: async (
                _who: unknown,
                name: string,
              ) => {
                calls.push("review:" + name);
                return "fresh-review";
              },
              executeNativeSMBRetirement: async (
                _who: unknown,
                name: string,
                token: string,
              ) => {
                calls.push(name + ":" + token);
                return "settled";
              },
              readNativeSMBRetirement: async (_who: unknown, name: string) => {
                calls.push("receipt:" + name);
                return "settled";
              },
            },
          },
        },
      );
      const view = host.mount("SMBNativePanel.vue", {
        active: true,
        owner: "a".repeat(64),
        session: "b".repeat(64),
        locale: "en",
      });
      t.after(() => view.app.unmount());
      const row = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
      async function click(id: string) {
        assert.ok(row(id), id);
        await row(id)!.props.onClick();
        await flush();
      }
      await click("read");
      await click("retire");
      row("account")!.props.onInput({ target: { value: "alice" } });
      await flush();
      await click("review");
      await click("confirm");
      await click("receipt");
      assert.equal(row("last-check")?.text, "Sessions ended");
      assert.deepEqual(calls, [
        "review:alice",
        "alice:fresh-review",
        "receipt:alice",
      ]);
      assert.ok(
        !row("suspension-help"),
        "saved startup cannot consume a staged standalone v2 profile",
      );
    },
  );
}
