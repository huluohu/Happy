import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("the owner can enter a saved recovery ID and review a copy independently of the source", async () => {
  const backupId = "a".repeat(64);
  const events: string[] = [];
  const handoffs: string[] = [];
  const fakeURL = {
    createObjectURL: () => "blob:owned-fixture",
    revokeObjectURL: () => {},
  };
  let release: ((value: Blob) => void) | undefined;
  const anchor = {
    href: "",
    download: "",
    rel: "",
    click() {
      handoffs.push(this.download);
    },
  };
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      globals: { URL: fakeURL, document: { createElement: () => anchor } },
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: string) => value === backupId,
          downloadDAVRecovery: () =>
            new Promise<Blob>((resolve) => {
              release = resolve;
            }),
          previewDAVRecovery: async (_a: unknown, _s: unknown, key: string) => {
            events.push(key);
            return {
              backupId,
              name: "原件.bin",
              folder: ["目录"],
              bytes: 1,
              sha256: "c".repeat(64),
            };
          },
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    session: "d".repeat(64),
    owner: "e".repeat(64),
    locale: "zh-Hans",
  });
  const node = (id: string) =>
    host.nodes().find((x) => x.props["data-testid"] === id);
  try {
    assert.equal(node("dav-recovery-preview")?.props.disabled, true);
    assert.equal(node("dav-recovery-download"), undefined);
    node("dav-recovery-id")?.props["onUpdate:modelValue"](backupId);
    await flush();
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    assert.deepEqual(events, [backupId]);
    assert.equal(node("dav-recovery-download")?.props.disabled, false);
    assert.ok(host.nodes().some((x) => x.text === "原件.bin"));
    const first = node("dav-recovery-download")?.props.onClick();
    release?.(new Blob(["x"]));
    await first;
    assert.deepEqual(handoffs, ["原件.bin"]);
    const stale = node("dav-recovery-download")?.props.onClick();
    node("dav-recovery-id")?.props["onUpdate:modelValue"]("b".repeat(64));
    release?.(new Blob(["x"]));
    await stale;
    assert.deepEqual(handoffs, ["原件.bin"]);
    await flush();
    assert.equal(node("dav-recovery-download"), undefined);
  } finally {
    m.app.unmount();
  }
});
