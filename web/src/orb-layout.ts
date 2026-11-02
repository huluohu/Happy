// Geometry only. Preferences express intent, never an authorization or final DOM position.
export interface OrbRect {
  left: number;
  top: number;
  right: number;
  bottom: number;
}
export interface OrbViewport {
  left: number;
  top: number;
  width: number;
  height: number;
}
export interface OrbIntent {
  edge: "left" | "right";
  y: number;
}
export interface OrbPlacement {
  mode: "float" | "docked";
  edge: "left" | "right";
  x: number;
  y: number;
}
export const orbSize = 56;
export const orbGap = 8;
export const orbObstacleLimit = 5000;
export function resolveOrbPlacement(
  intent: OrbIntent,
  viewport: OrbViewport,
  obstacles: readonly OrbRect[],
  direction = 0,
): OrbPlacement {
  const dock: OrbPlacement = { mode: "docked", edge: intent.edge, x: 0, y: 0 };
  if (
    !Object.values(viewport).every(Number.isFinite) ||
    viewport.width < orbSize + 2 * orbGap ||
    viewport.height < orbSize + 2 * orbGap ||
    obstacles.length > orbObstacleLimit
  )
    return dock;
  if (
    obstacles.some(
      (r) =>
        !Object.values(r).every(Number.isFinite) ||
        r.right < r.left ||
        r.bottom < r.top,
    )
  )
    return dock;
  const min = viewport.top + orbGap,
    max = viewport.top + viewport.height - orbSize - orbGap;
  const preferred = Math.max(
    min,
    Math.min(Number.isFinite(intent.y) ? intent.y : 480, max),
  );
  const inset = Math.min(24, (viewport.width - orbSize) / 2);
  let fallback: OrbPlacement | null = null;
  for (const edge of [
    intent.edge,
    intent.edge === "left" ? "right" : "left",
  ] as const) {
    const x =
      viewport.left +
      (edge === "left" ? inset : viewport.width - inset - orbSize);
    const blocked = obstacles
      .filter(
        (r) =>
          r.right > r.left &&
          r.bottom > r.top &&
          x + orbSize + orbGap > r.left &&
          x - orbGap < r.right,
      )
      .map((r) => [r.top - orbGap - orbSize, r.bottom + orbGap] as const)
      .filter(([a, b]) => a < max && b > min)
      .sort((a, b) => a[0] - b[0]);
    const free: number[] = [];
    let cursor = min;
    for (const [a, b] of blocked) {
      if (a >= cursor)
        free.push(Math.max(cursor, Math.min(preferred, Math.min(a, max))));
      cursor = Math.max(cursor, b);
      if (cursor > max) break;
    }
    if (cursor <= max) free.push(Math.max(cursor, preferred));
    const candidates = free.filter((y) => y >= min && y <= max);
    const directed = candidates.filter((y) =>
      direction > 0 ? y >= preferred : direction < 0 ? y <= preferred : true,
    );
    const byDistance = (a: number, b: number) =>
      Math.abs(a - preferred) - Math.abs(b - preferred) || a - b;
    directed.sort(byDistance);
    if (directed.length) return { mode: "float", edge, x, y: directed[0]! };
    candidates.sort(byDistance);
    if (candidates.length && !fallback)
      fallback = { mode: "float", edge, x, y: candidates[0]! };
  }
  return fallback ?? dock;
}

// Inline position intentionally overrides the rest dock's static positioning
// during an explicit captured gesture. Restoring null returns it to normal flow.
export function orbPresentation(
  placement: OrbPlacement | null,
  captured: { x: number; y: number } | null,
): {
  position?: "fixed";
  left?: string;
  top?: string;
  zIndex?: string;
  margin?: "0";
  visibility?: "hidden";
} {
  if (captured)
    return {
      position: "fixed",
      left: captured.x + "px",
      top: captured.y + "px",
      zIndex: "var(--orb-layer)",
      margin: "0",
    };
  if (!placement) return { visibility: "hidden" };
  return placement.mode === "float"
    ? {
        position: "fixed",
        left: placement.x + "px",
        top: placement.y + "px",
        zIndex: "var(--orb-layer)",
      }
    : {};
}
