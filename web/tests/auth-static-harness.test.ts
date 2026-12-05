import test from "node:test";
import assert from "node:assert/strict";
import { ref } from "vue";
import { harness, flush } from "./auth-static-harness.ts";

function mountEditor(t: test.TestContext) {
  const h = harness(async () => {
    assert.fail("host characterization must not dispatch a request");
  });
  const view = h.mount("BusinessAuthEditor.vue", {
    modelValue: { version: "rebuild-v1", mode: "basic", excludedPaths: [] },
    kind: "static",
    action: "proxy",
    locale: "en",
    service: "docs",
    enabled: true,
    active: true,
    blocked: false,
    canManage: true,
    context: "owner:session:3:1:0",
  });
  t.after(() => view.app.unmount());
  return h;
}

// The custom host must preserve the DOM semantics used by the actual Vue
// directives and template refs, rather than making App bypass live-node guards.
test("host select exposes the selection written by Vue's native model directive", async (t) => {
  const h = mountEditor(t);
  await flush();
  const select = h.id("business-auth-mode");
  assert.equal(select.selectedIndex, 1);
  assert.equal(select.value, "basic");
  assert.deepEqual(
    select.options!.map((option) => option.selected),
    [false, true, false],
  );
  select.selectedIndex = 2;
  assert.equal(select.value, "session");
  select.value = "none";
  assert.equal(select.selectedIndex, 0);
  select.value = "absent";
  assert.equal(select.selectedIndex, -1);
  assert.equal(select.value, "");
  select.selectedIndex = 99;
  assert.equal(select.selectedIndex, -1);
  assert.equal(select.value, "");
});

test("host inputs retain their DOM identity through Vue refs", async (t) => {
  const h = mountEditor(t);
  await flush();
  const input = h.id("business-auth-username");
  const templateRef = ref(input);
  assert.equal(templateRef.value, input);
  templateRef.value.focus();
  assert.equal(h.focused, "business-auth-username");
});
