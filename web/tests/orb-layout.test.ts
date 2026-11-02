import test from "node:test";
import assert from "node:assert/strict";
import { resolveOrbPlacement, type OrbRect } from "../src/orb-layout.ts";
const viewport = { left: 0, top: 0, width: 1280, height: 900 };
const controls: OrbRect[] = [
  { left: 0, top: 0, right: 1280, bottom: 48 },
  { left: 1100, top: 76, right: 1234, bottom: 120 },
  { left: 1009, top: 314, right: 1217, bottom: 358 },
  { left: 1220, top: 440, right: 1234, bottom: 880 },
];
function safe(
  result: ReturnType<typeof resolveOrbPlacement>,
  obstacles: OrbRect[],
) {
  if (result.mode === "docked") return;
  for (const r of obstacles)
    assert.ok(
      result.x + 56 + 8 <= r.left ||
        result.x - 8 >= r.right ||
        result.y + 56 + 8 <= r.top ||
        result.y - 8 >= r.bottom,
      "orb intersects protected control/gap",
    );
}
test("default and restored unsafe positions resolve away from toolbar, actions and scrollbars", () => {
  for (const y of [480, 24, -999, 999999, NaN, Infinity]) {
    const r = resolveOrbPlacement({ edge: "right", y }, viewport, controls);
    assert.equal(r.mode, "float");
    safe(r, controls);
    assert.ok(r.y >= 8 && r.y + 56 <= 892);
  }
});
test("requested edge is preserved when possible; alternate edge or normal-flow dock never covers controls", () => {
  const blocked = [{ left: 1100, top: 0, right: 1280, bottom: 900 }];
  assert.equal(
    resolveOrbPlacement({ edge: "right", y: 480 }, viewport, blocked).edge,
    "left",
  );
  assert.equal(
    resolveOrbPlacement({ edge: "right", y: 480 }, viewport, [
      { left: 0, top: 0, right: 1280, bottom: 900 },
    ]).mode,
    "docked",
  );
});
test("keyboard movement traverses an obstructed gap in its requested direction", () => {
  const obstacle = [{ left: 1100, top: 200, right: 1280, bottom: 350 }];
  const down = resolveOrbPlacement(
    { edge: "right", y: 205 },
    viewport,
    obstacle,
    1,
  );
  assert.equal(down.y, 358);
  safe(down, obstacle);
  const up = resolveOrbPlacement(
    { edge: "right", y: 195 },
    viewport,
    obstacle,
    -1,
  );
  assert.equal(up.y, 136);
  safe(up, obstacle);
});
test("short/narrow and offset visual viewport placement stays finite and within the visible viewport", () => {
  for (const width of [120, 320, 390])
    for (const height of [120, 176, 320, 640]) {
      const v = { left: 25, top: 80, width, height };
      const r = resolveOrbPlacement({ edge: "right", y: 999 }, v, []);
      assert.equal(r.mode, "float");
      assert.ok(r.x >= v.left + 8 && r.x + 56 <= v.left + width - 8);
      assert.ok(r.y >= v.top + 8 && r.y + 56 <= v.top + height - 8);
    }
  for (const v of [
    { left: 0, top: 0, width: 60, height: 640 },
    { left: 0, top: 0, width: 320, height: 60 },
    { left: 0, top: 0, width: NaN, height: 640 },
  ])
    assert.equal(
      resolveOrbPlacement({ edge: "left", y: 20 }, v, []).mode,
      "docked",
    );
});
test("exact gaps, malformed obstacle and oversized workload fail safely without mutating intent", () => {
  const intent = { edge: "right" as const, y: 136 };
  const obstacle = [{ left: 1100, top: 200, right: 1280, bottom: 350 }];
  assert.equal(resolveOrbPlacement(intent, viewport, obstacle).y, 136);
  assert.deepEqual(intent, { edge: "right", y: 136 });
  assert.equal(
    resolveOrbPlacement(intent, viewport, [
      { left: NaN, top: 0, right: 1280, bottom: 900 },
    ]).mode,
    "docked",
  );
  assert.equal(
    resolveOrbPlacement(
      intent,
      viewport,
      Array.from({ length: 5001 }, () => obstacle[0]!),
    ).mode,
    "docked",
  );
});

test("keyboard tries the other edge before moving backwards into an earlier gap", () => {
  const result = resolveOrbPlacement(
    { edge: "right", y: 76 },
    viewport,
    [{ left: 1100, top: 100, right: 1280, bottom: 900 }],
    1,
  );
  assert.equal(result.edge, "left");
  assert.equal(result.y, 76);
});

test("deterministic dense layouts never produce a floating overlap or offscreen placement", () => {
  let seed = 92731;
  const random = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  for (let i = 0; i < 1500; i++) {
    const v = {
      left: Math.floor(random() * 20),
      top: Math.floor(random() * 80),
      width: 100 + Math.floor(random() * 1200),
      height: 100 + Math.floor(random() * 800),
    };
    const obstacles = Array.from({ length: Math.floor(random() * 24) }, () => {
      const x = v.left + random() * v.width,
        y = v.top + random() * v.height;
      return {
        left: x,
        top: y,
        right: x + 20 + random() * v.width,
        bottom: y + 20 + random() * 160,
      };
    });
    const r = resolveOrbPlacement(
      { edge: random() < 0.5 ? "left" : "right", y: random() * 1200 - 100 },
      v,
      obstacles,
      Math.floor(random() * 3) - 1,
    );
    if (r.mode === "float") {
      safe(r, obstacles);
      assert.ok(
        r.x >= v.left + 8 &&
          r.x + 56 <= v.left + v.width - 8 &&
          r.y >= v.top + 8 &&
          r.y + 56 <= v.top + v.height - 8,
      );
    }
  }
});

test("docked captured drag overrides static positioning and leaves rest docking unchanged", async () => {
  const { orbPresentation } = await import("../src/orb-layout.ts");
  const dock = { mode: "docked" as const, edge: "right" as const, x: 0, y: 0 };
  assert.deepEqual(orbPresentation(dock, null), {});
  const style = orbPresentation(dock, { x: 140, y: 96 });
  assert.equal(style.position, "fixed");
  assert.equal(style.left, "140px");
  assert.equal(style.top, "96px");
  assert.equal(style.zIndex, "var(--orb-layer)");
  assert.equal(style.margin, "0");
  assert.equal(orbPresentation(null, null).visibility, "hidden");
});
