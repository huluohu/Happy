import {
  nextTick,
  onMounted,
  onUnmounted,
  shallowRef,
  watch,
  type Ref,
} from "vue";
import {
  orbObstacleLimit,
  resolveOrbPlacement,
  type OrbIntent,
  type OrbPlacement,
  type OrbRect,
} from "./orb-layout";

// One canonical geometry adapter; no query, identity or automatic reflow enters storage.
export function useOrbAvoidance(
  preference: () => OrbIntent,
  enabled: () => boolean,
  layoutKey: () => unknown,
  orb: Ref<HTMLButtonElement | undefined>,
  captured: () => boolean = () => false,
) {
  const placement = shallowRef<OrbPlacement | null>(null);
  let frame = 0,
    alive = false,
    allowUndock = true,
    direction = 0;
  let mutations: MutationObserver | undefined,
    sizes: ResizeObserver | undefined;
  const selector =
    'button,input,select,textarea,a[href],summary,label,h1,h2,h3,.console-heading,.navigation-brand-row,[tabindex],[role="button"],[role="menu"],[role="dialog"],[role="alert"],[data-orb-avoid],.console-topbar,.inventory-panel-heading,.assistant-panel';
  function rect(element: Element): OrbRect | null {
    if (
      element === orb.value ||
      orb.value?.contains(element) ||
      !element.getClientRects().length
    )
      return null;
    const style = getComputedStyle(element);
    if (style.visibility === "hidden" || style.display === "none") return null;
    const r = element.getBoundingClientRect();
    return r.width > 0 && r.height > 0
      ? { left: r.left, top: r.top, right: r.right, bottom: r.bottom }
      : null;
  }
  function measure() {
    frame = 0;
    if (!alive || !enabled()) {
      placement.value = null;
      return;
    }
    // A captured gesture owns its temporary position. The same safe resolver
    // resumes on release/cancel; dock geometry stays fixed while dragging.
    if (captured()) return;
    // Stable flow docking avoids scroll/resize feedback caused by its own added row.
    if (placement.value?.mode === "docked" && !allowUndock) return;
    allowUndock = false;
    const viewport = window.visualViewport;
    const bounds = {
      left: viewport?.offsetLeft ?? 0,
      top: viewport?.offsetTop ?? 0,
      width: Math.min(
        viewport?.width ?? innerWidth,
        document.documentElement.clientWidth,
      ),
      height: viewport?.height ?? innerHeight,
    };
    const elements = document.querySelectorAll(selector);
    let obstacles: OrbRect[] = [];
    if (elements.length > orbObstacleLimit)
      obstacles = [
        {
          left: bounds.left,
          top: bounds.top,
          right: bounds.left + bounds.width,
          bottom: bounds.top + bounds.height,
        },
      ];
    else
      for (const element of Array.from(elements)) {
        if (
          element instanceof HTMLElement &&
          element.tabIndex < 0 &&
          document.activeElement !== element &&
          element.hasAttribute("tabindex") &&
          !element.matches(selector.replace(",[tabindex]", ""))
        )
          continue;
        const r = rect(element);
        if (r) obstacles.push(r);
      }
    // Canonical internally scrolling surfaces must keep their actual scrollbar operable.
    for (const element of Array.from(
      document.querySelectorAll<HTMLElement>(
        ".table-scroll,.grouped-navigation nav,.assistant-panel,[data-orb-scroll]",
      ),
    )) {
      const r = rect(element);
      if (!r) continue;
      const scaleX = (r.right - r.left) / (element.offsetWidth || 1),
        scaleY = (r.bottom - r.top) / (element.offsetHeight || 1);
      if (element.scrollHeight > element.clientHeight + 1) {
        const width =
          Math.max(8, element.offsetWidth - element.clientWidth) * scaleX;
        obstacles.push({
          left: r.right - width,
          top: r.top,
          right: r.right,
          bottom: r.bottom,
        });
      }
      if (element.scrollWidth > element.clientWidth + 1) {
        const height =
          Math.max(8, element.offsetHeight - element.clientHeight) * scaleY;
        obstacles.push({
          left: r.left,
          top: r.bottom - height,
          right: r.right,
          bottom: r.bottom,
        });
      }
    }
    const next = resolveOrbPlacement(
      preference(),
      bounds,
      obstacles,
      direction,
    );
    direction = 0;
    const previous = placement.value;
    if (
      !previous ||
      previous.mode !== next.mode ||
      previous.edge !== next.edge ||
      previous.x !== next.x ||
      previous.y !== next.y
    ) {
      placement.value = next;
      if (next.mode === "docked" && document.activeElement === orb.value)
        void nextTick(() =>
          orb.value?.scrollIntoView({ block: "nearest", inline: "nearest" }),
        );
    }
  }
  function requestLayout(releaseDock = false, moveDirection?: number) {
    if (releaseDock) allowUndock = true;
    if (moveDirection !== undefined) direction = moveDirection;
    if (alive && !frame) frame = requestAnimationFrame(measure);
  }
  const reflow = () => requestLayout(true, 0),
    scroll = () => requestLayout();
  const focusChanged = (event: FocusEvent) =>
    requestLayout(event.target !== orb.value);
  watch(
    () => [preference().edge, preference().y, enabled(), layoutKey()],
    () => void nextTick(() => requestLayout(true)),
    { flush: "post" },
  );
  onMounted(() => {
    alive = true;
    mutations = new MutationObserver((records) => {
      if (
        records.some(
          (record) =>
            record.target !== orb.value && !orb.value?.contains(record.target),
        )
      )
        requestLayout(true);
    });
    mutations.observe(document.documentElement, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: [
        "class",
        "style",
        "hidden",
        "open",
        "inert",
        "disabled",
        "aria-expanded",
      ],
    });
    if (typeof ResizeObserver !== "undefined") {
      sizes = new ResizeObserver(() => requestLayout());
      sizes.observe(document.documentElement);
      sizes.observe(document.body);
    }
    document.addEventListener("focusin", focusChanged);
    window.addEventListener("resize", reflow);
    document.addEventListener("scroll", scroll, true);
    window.visualViewport?.addEventListener("resize", reflow);
    window.visualViewport?.addEventListener("scroll", scroll);
    document.fonts?.addEventListener("loadingdone", reflow);
    requestLayout(true);
  });
  onUnmounted(() => {
    alive = false;
    cancelAnimationFrame(frame);
    mutations?.disconnect();
    sizes?.disconnect();
    document.removeEventListener("focusin", focusChanged);
    window.removeEventListener("resize", reflow);
    document.removeEventListener("scroll", scroll, true);
    window.visualViewport?.removeEventListener("resize", reflow);
    window.visualViewport?.removeEventListener("scroll", scroll);
    document.fonts?.removeEventListener("loadingdone", reflow);
  });
  return { placement, requestLayout };
}
