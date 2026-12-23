import type { Appearance } from "./preferences";

export type Palette = "jize" | "cangqiu" | "yaolu";
export interface Look {
  palette: Palette;
  mode?: "light" | "dark";
}

/**
 * 霁泽 is the family that follows the light/dark choice; 墨麟 is its dark half.
 * 苍虬 and 瑶鹿 are whole palettes, dark and light, so the choice does not apply.
 */
export function lookOf(appearance: Appearance): Look {
  if (appearance.brand === "cangqiu")
    return { palette: "cangqiu", mode: "dark" };
  if (appearance.brand === "yaolu") return { palette: "yaolu", mode: "light" };
  if (appearance.brand === "molin") return { palette: "jize", mode: "dark" };
  if (appearance.theme === "system") return { palette: "jize" };
  return { palette: "jize", mode: appearance.theme };
}

/** Sets the look on the document element, where the design tokens read it. */
export function applyLook(root: HTMLElement, appearance: Appearance): void {
  const look = lookOf(appearance);
  root.dataset.palette = look.palette;
  if (look.mode) root.dataset.mode = look.mode;
  else delete root.dataset.mode;
}
