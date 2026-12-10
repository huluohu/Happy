import assert from "node:assert/strict";
import test from "node:test";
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
