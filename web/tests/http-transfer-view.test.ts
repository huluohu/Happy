import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set } from "./auth-static-harness.ts";
import { locales } from "../src/preferences.ts";
import { messages } from "../src/locales.ts";
import { service } from "./http-transfer-fixture.ts";
import { resolveOrbPlacement } from "../src/orb-layout.ts";
test("named native raw editor associates correction text and emits invalidation without requests", async () => {
  const calls: string[] = [],
    invalidations: string[] = [];
  const model = {
    enabled: true,
    totalSeconds: "",
    uploadSeconds: "120",
    responseHeaderSeconds: "15",
  };
  const h = harness(async (path) => {
    calls.push(path);
    return {};
  });
  const v = h.mount("HTTPTransferEditor.vue", {
    model,
    locale: "en",
    disabled: false,
    tried: true,
    onInvalidate: () => invalidations.push("edit"),
  });
  await flush();
  assert.ok(
    h
      .nodes()
      .some((n) => n.type === "legend" && n.text === messages.en.transferTitle),
  );
  assert.equal(h.id("http-transfer-total").props["aria-invalid"], true);
  assert.equal(h.id("http-transfer-total").props.type, "text");
  for (const id of [
    "http-transfer-total",
    "http-transfer-upload",
    "http-transfer-header",
  ]) {
    const n = h.id(id);
    assert.ok(h.nodes().some((x) => x.type === "label" && x.props.for === id));
    for (const desc of n.props["aria-describedby"].split(" ")) h.id(desc);
  }
  await set(h.id("http-transfer-total"), "1e2");
  assert.equal(model.totalSeconds, "1e2");
  await set(h.id("http-transfer-enabled"), false);
  await set(h.id("http-transfer-enabled"), true);
  assert.equal(model.totalSeconds, "1e2");
  assert.equal(invalidations.length, 3);
  assert.deepEqual(calls, []);
  v.props.disabled = true;
  await flush();
  assert.ok(h.nodes().some((n) => n.type === "fieldset" && n.props.disabled));
  v.app.unmount();
});
test("review shows nil addition, removal and every distinct before/after budget in six locales", async () => {
  for (const locale of locales) {
    for (const mode of ["add", "change", "remove"]) {
      const h = harness(async () => ({}));
      const before = {
        ...service(),
        httpTransfer:
          mode === "add"
            ? undefined
            : {
                version: "bounded-v1",
                totalSeconds: 80,
                uploadSeconds: 70,
                responseHeaderSeconds: 9,
              },
      };
      const after = {
        ...service(),
        httpTransfer:
          mode === "remove"
            ? undefined
            : {
                version: "bounded-v1",
                totalSeconds: 130,
                uploadSeconds: 110,
                responseHeaderSeconds: 20,
              },
      };
      const v = h.mount("ConfigurationReview.vue", {
        plan: {
          id: "p",
          actor: "owner",
          version: 3,
          digest: "d".repeat(64),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
          before,
          after,
        },
        locale,
        busy: false,
        uncertain: false,
      });
      await flush();
      for (const [id, p] of [
        ["review-transfer-before", before.httpTransfer],
        ["review-transfer-after", after.httpTransfer],
      ] as const) {
        const text = h.id(id).text!;
        if (!p)
          assert.ok(text.includes(messages[locale].transferLegacy), mode + id);
        else {
          assert.ok(text.includes("bounded-v1"));
          for (const [label, value] of [
            ["transferTotal", p.totalSeconds],
            ["transferUpload", p.uploadSeconds],
            ["transferHeader", p.responseHeaderSeconds],
          ] as const)
            assert.ok(
              text.includes(messages[locale][label] + ": " + value),
              locale + mode + label,
            );
        }
      }
      for (const key of [
        "transferHelp",
        "transferCost",
        "transferRestart",
      ] as const)
        assert.ok(
          h.nodes().some((n) => n.text?.includes(messages[locale][key])),
          locale + key,
        );
      v.app.unmount();
    }
  }
});

test("visible transfer limits join canonical orb avoidance while invalid raw input is preserved", async () => {
  const calls: string[] = [];
  const h = harness(async (path) => {
    calls.push(path);
    return {};
  });
  const v = h.mount("HTTPTransferEditor.vue", {
    model: {
      enabled: true,
      totalSeconds: "1e2",
      uploadSeconds: "120",
      responseHeaderSeconds: "15",
    },
    locale: "en",
    disabled: false,
    tried: true,
  });
  await flush();
  const limits = h.id("http-transfer-limits");
  // Measured by independent full-viewport QA on a84b96b at390×844.
  // The host renderer checks selection/placement contracts, not browser pixels.
  const measuredLimits = {
    left: 33,
    top: 149.9375,
    right: 357,
    bottom: 226.6875,
  };
  const selected = Object.hasOwn(limits.props, "data-orb-avoid");
  const placement = resolveOrbPlacement(
    { edge: "right", y: 174.6875 },
    { left: 0, top: 0, width: 390, height: 844 },
    selected ? [measuredLimits] : [],
  );
  assert.ok(
    placement.mode === "docked" ||
      placement.x + 56 + 8 <= measuredLimits.left ||
      placement.x - 8 >= measuredLimits.right ||
      placement.y + 56 + 8 <= measuredLimits.top ||
      placement.y - 8 >= measuredLimits.bottom,
    "critical transfer limits must participate in the existing orb clearance contract",
  );
  assert.equal(
    selected,
    true,
    "limits must be selected by the canonical [data-orb-avoid] adapter",
  );
  assert.equal(h.id("http-transfer-total").value, "1e2");
  assert.equal(h.id("http-transfer-total").props["aria-invalid"], true);
  assert.equal(
    h.id("http-transfer-total").props["aria-describedby"],
    "http-transfer-limits http-transfer-error",
  );
  assert.deepEqual(calls, []);
  v.app.unmount();
});
