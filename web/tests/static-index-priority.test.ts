import test from "node:test";
import assert from "node:assert/strict";
import type { StaticSitePolicy } from "../src/api.ts";
import {
  moveStaticIndex,
  staticIndexOrder,
} from "../src/static-site-policy.ts";
import { harness, click, flush } from "./auth-static-harness.ts";

const policy: StaticSitePolicy = {
  version: "rebuild-v1",
  cacheMode: "no-store",
  indexFiles: ["home.html", "index.html", "fallback.html"],
  notFoundFile: "404.html",
  directoryListing: false,
};

test("static index priority moves one item without altering original array or other fields", () => {
  assert.deepEqual(moveStaticIndex(policy, 1, -1), [
    "index.html",
    "home.html",
    "fallback.html",
  ]);
  assert.deepEqual(policy.indexFiles, [
    "home.html",
    "index.html",
    "fallback.html",
  ]);
  assert.equal(moveStaticIndex(policy, 0, -1), null);
  assert.equal(
    moveStaticIndex(
      { ...policy, indexFiles: ["same.html", "same.html"] },
      0,
      1,
    ),
    null,
  );
  assert.deepEqual(staticIndexOrder({ ...policy, indexFiles: undefined }), []);
  assert.equal(
    staticIndexOrder({ ...policy, indexFiles: ["dir/home.html"] }),
    null,
  );
});

test("mounted editor reorders explicit existing draft through the existing form update event only", async (t) => {
  let requests = 0;
  const ui = harness(async () => {
    requests++;
    throw Error("unexpected request");
  });
  let next: StaticSitePolicy | undefined;
  const view = ui.mount("StaticSitePolicyEditor.vue", {
    modelValue: structuredClone(policy),
    locale: "en",
    disabled: false,
    tried: false,
    "onUpdate:modelValue": (v: StaticSitePolicy | undefined) => {
      next = v;
    },
  });
  t.after(() => view.app.unmount());
  await flush();
  assert.equal(ui.id("static-index-up-0").props.disabled, true);
  await click(ui.id("static-index-up-1"));
  assert.deepEqual(JSON.parse(JSON.stringify(next)), {
    ...policy,
    indexFiles: ["index.html", "home.html", "fallback.html"],
  });
  assert.deepEqual(view.props.modelValue.indexFiles, policy.indexFiles);
  assert.equal(requests, 0);
});

test("approval summary renders exact immutable before and after, with no effective file guess", async (t) => {
  const ui = harness(
    async () => {
      throw Error("unexpected request");
    },
    undefined,
    { components: ["./ApprovalReview.vue"] },
  );
  const before = {
    name: "site",
    kind: "static",
    target: "",
    staticPolicy: policy,
  };
  const after = {
    ...before,
    staticPolicy: { ...policy, indexFiles: ["fallback.html", "home.html"] },
  };
  const view = ui.mount("ConfigurationReview.vue", {
    plan: {
      before,
      after,
      version: 1,
      expires: "2099-01-01T00:00:00Z",
      operation: "apply",
    },
    locale: "en",
    busy: false,
    uncertain: false,
  });
  t.after(() => view.app.unmount());
  await flush();
  const text = (name: string) =>
    ui
      .nodes()
      .filter((n) => ui.id(name).contains(n))
      .map((n) => n.text ?? "")
      .join(" ");
  assert.match(
    text("review-static-index-before"),
    /home\.html.*index\.html.*fallback\.html/,
  );
  assert.match(text("review-static-index-after"), /fallback\.html.*home\.html/);
  assert.doesNotMatch(text("review-static-index-after"), /index\.html/);
});
