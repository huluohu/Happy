import assert from "node:assert/strict";
import test from "node:test";
import { harness, flush, type N } from "./auth-static-harness.ts";
import { storageCapacityMessages } from "../src/storage-capacity-locales.ts";

const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const sample = {
  schema: 1,
  target: "management_data",
  status: "observed",
  sampledAt: "2026-12-11T10:00:00Z",
  capacity: {
    totalBytes: "4096",
    freeBytes: "3072",
    availableBytes: "2048",
    readOnly: false,
  },
  securityAssessment: "not_performed",
};
for (const [locale, warning] of [
  ["en", "The user-files storage location was not checked."],
  ["zh-Hans", "未检查用户文件所在的存储位置。"],
  ["zh-Hant", "未檢查使用者檔案的儲存位置。"],
  ["lzh-Hant", "未察使用者檔案所貯之處。"],
  [
    "fr",
    "L’emplacement de stockage des fichiers utilisateur n’a pas été vérifié.",
  ],
  ["eo", "La konservoloko de uzantdosieroj ne estis kontrolita."],
] as const) {
  test(`${locale}: local-file estimate always names the observed management root, not user-file mount eligibility`, async (t) => {
    let count = 0;
    const h = harness(async () => assert.fail("no API"));
    const m = h.mount("StorageCapacityView.vue", {
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      identityVersion: 2,
      canRead: true,
      locale,
      request: async () => {
        count++;
        return sample;
      },
    });
    t.after(() => m.app.unmount());
    await flush();
    const chooser = h.id("storage-preflight-file");
    const sizeOnly = {
      size: 1_024,
      arrayBuffer: () => assert.fail("must not read file contents"),
      stream: () => assert.fail("must not open file contents"),
      text: () => assert.fail("must not read file contents"),
    };
    chooser.props.onChange({ currentTarget: { files: [sizeOnly], value: "" } });
    await flush();
    const target = h.id("storage-target");
    assert.equal(target.text, storageCapacityMessages[locale].target);
    const announce = h.id("storage-preflight-result");
    // Accessibility path: the live result itself must retain target context,
    // even without having heard the names of the preceding headings.
    assert.match(text(announce), new RegExp(target.text ?? "missing"));
    assert.match(
      h.id("storage-preflight-help").text ?? "",
      new RegExp(warning),
    );
    assert.equal(count, 1);
  });
}

for (const transition of ["refresh", "owner", "permission"]) {
  test(
    "storage file picker cannot overwrite a newer sample after " + transition,
    async (t) => {
      const h = harness(async () => assert.fail("local estimate only"));
      let reads = 0;
      const m = h.mount("StorageCapacityView.vue", {
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        identityVersion: 2,
        canRead: true,
        locale: "en",
        request: async () => {
          reads++;
          return sample;
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      const previous = h.id("storage-preflight-file").props.onChange;
      if (transition === "owner") m.props.ownerStamp = "c".repeat(64);
      else if (transition === "permission") {
        m.props.canRead = false;
        await flush();
        m.props.canRead = true;
      } else await h.id("storage-refresh").props.onClick();
      await flush();
      assert.equal(reads, 2);
      const current = h.id("storage-preflight-file").props.onChange;
      current({ currentTarget: { files: [{ size: 2049 }], value: "new" } });
      await flush();
      assert.equal(h.id("storage-capacity-shortfall").text, "1 B");
      let touched = false;
      const old = {
        get files() {
          touched = true;
          return [{ size: 8 }];
        },
        value: "old",
      };
      previous({ currentTarget: old });
      await flush();
      assert.equal(old.value, "");
      assert.equal(touched, false, "never inspect a previous selection");
      assert.equal(h.id("storage-capacity-shortfall").text, "1 B");
      assert.equal(reads, 2);
    },
  );
}
