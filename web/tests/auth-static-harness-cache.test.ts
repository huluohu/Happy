import assert from "node:assert/strict";
import test from "node:test";
import type { Script } from "node:vm";
import * as Vue from "vue";
import { compileStaticComponent, harness } from "./auth-static-harness.ts";

const specimen = `<script setup lang="ts">
import { ref } from "vue";
import { fixtureSeed } from "./fixture";
const left = ref(fixtureSeed() + ":" + globalThis.fixtureLabel);
const right = ref(1);
</script>
<template><div>{{ left }}{{ right }}</div></template>`;

function evaluate(script: Script, label: string, requireValue: string) {
  const exports: {
    default?: { setup: (props: object, helpers: object) => unknown };
  } = {};
  const sandbox = {
    exports,
    fixtureLabel: label,
    require(name: string) {
      if (name === "vue") return Vue;
      assert.equal(name, "./fixture");
      return { fixtureSeed: () => requireValue };
    },
  };
  script.runInNewContext(sandbox);
  type Exposed = {
    testState: { left: { value: string }; right: { value: number } };
  };
  const exposed: { value?: Exposed } = {};
  assert.ok(exports.default);
  exports.default.setup(
    {},
    {
      expose: (state: Exposed) => {
        exposed.value = state;
      },
    },
  );
  assert.ok(exposed.value);
  return { component: exports.default, state: exposed.value.testState };
}

test("exact compiled inputs are reused; injected fixture contexts and reactive state are not", () => {
  const first = compileStaticComponent("App.vue", specimen, ["left", "right"]);
  const same = compileStaticComponent("App.vue", specimen, ["left", "right"]);
  assert.strictEqual(
    first,
    same,
    "the exact same source must not be recompiled",
  );

  const a = evaluate(first, "A", "one");
  const b = evaluate(same, "B", "two");
  assert.notStrictEqual(a.component, b.component);
  assert.notStrictEqual(a.state.left, b.state.left);
  assert.equal(a.state.left.value, "one:A");
  assert.equal(b.state.left.value, "two:B");
  a.state.right.value = 91;
  assert.equal(b.state.right.value, 1);

  const hostA = harness(async () =>
    assert.fail("component load needs no request"),
  );
  const hostB = harness(async () =>
    assert.fail("component load needs no request"),
  );
  assert.notStrictEqual(
    hostA.component("FRPNativeStatusPanel.vue"),
    hostB.component("FRPNativeStatusPanel.vue"),
  );
});

test("file identity, exact source and exposed binding order distinguish compiled variants", () => {
  const initial = compileStaticComponent("App.vue", specimen, [
    "left",
    "right",
  ]);
  const reversed = compileStaticComponent("App.vue", specimen, [
    "right",
    "left",
  ]);
  const modified = compileStaticComponent(
    "App.vue",
    specimen.replace("ref(1)", "ref(47)"),
    ["left", "right"],
  );
  assert.notStrictEqual(initial, reversed);
  assert.notStrictEqual(initial, modified);
  assert.deepEqual(Object.keys(evaluate(initial, "A", "fixture").state), [
    "left",
    "right",
  ]);
  assert.deepEqual(Object.keys(evaluate(reversed, "B", "fixture").state), [
    "right",
    "left",
  ]);
  assert.equal(evaluate(modified, "C", "fixture").state.right.value, 47);

  const plain = compileStaticComponent("App.vue", specimen);
  assert.notStrictEqual(plain, initial);
  assert.notStrictEqual(plain, compileStaticComponent("Other.vue", specimen));
  assert.strictEqual(plain, compileStaticComponent("App.vue", specimen, []));
});

test("unique fixture source does not grow the compiled cache indefinitely", () => {
  const first = compileStaticComponent("bounded-first.vue", specimen);
  for (let i = 0; i < 12; i++)
    compileStaticComponent(`bounded-${i}.vue`, specimen);
  assert.notStrictEqual(
    compileStaticComponent("bounded-first.vue", specimen),
    first,
  );
});
