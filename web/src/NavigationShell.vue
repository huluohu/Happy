<script setup lang="ts">
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  provide,
  reactive,
  ref,
  watch,
} from "vue";
import {
  destinations,
  ownerManagementDestination,
  groups,
  readNavigation,
  revealGroup,
  revealScrollTop,
  focusIndex,
  drawerTabBoundary,
  type GroupId,
} from "./navigation-model";
import { messages } from "./locales";
import type { Locale } from "./preferences";
import NavigationIcon from "./NavigationIcon.vue";
const props = defineProps<{
  route: string;
  locale: Locale;
  logo: string;
  canManageAccounts: boolean;
  canManageMCPGrants?: boolean;
}>();
const emit = defineEmits<{
  collapsed: [value: boolean];
  navigate: [value: string];
}>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
let saved: string | null = null;
try {
  saved = localStorage.getItem("happy.reference-navigation");
} catch {
  /* Optional visual preference. */
}
const prefs = reactive(readNavigation(saved));
const narrow = ref(false),
  open = ref(false),
  aside = ref<HTMLElement>(),
  scrollArea = ref<HTMLElement>(),
  trigger = ref<HTMLButtonElement>();
const visibleDestinations = computed(() =>
  destinations.filter(
    (d) =>
      (!ownerManagementDestination(d.id) || props.canManageAccounts) &&
      (d.id !== "mcp" || props.canManageMCPGrants === true),
  ),
);
const activeGroup = computed(
  () => visibleDestinations.value.find((d) => d.id === props.route)?.group,
);
const pinned = (group: GroupId) => !rail.value && activeGroup.value === group;
const expanded = (group: GroupId) =>
  !rail.value && (pinned(group) || prefs.expanded.includes(group));
const rail = computed(() => prefs.collapsed && !narrow.value);
watch(
  prefs,
  () => {
    emit("collapsed", prefs.collapsed);
    try {
      localStorage.setItem("happy.reference-navigation", JSON.stringify(prefs));
    } catch {
      /* Optional visual preference. */
    }
  },
  { deep: true, immediate: true },
);
watch(
  () => [props.route, rail.value],
  () => {
    close(false);
    revealCurrent();
  },
  { immediate: true },
);
watch(
  activeGroup,
  (group) => {
    if (group) prefs.expanded = revealGroup(prefs.expanded, props.route);
  },
  { immediate: true },
);
async function revealCurrent() {
  await nextTick();
  const container = scrollArea.value;
  const current = container?.querySelector<HTMLElement>(
    '[aria-current="page"]',
  );
  if (!container || !current?.getClientRects().length) return;
  const frame = container.getBoundingClientRect(),
    item = current.getBoundingClientRect();
  container.scrollTop = revealScrollTop(
    container.scrollTop,
    frame.top + 8,
    frame.bottom - 8,
    item.top,
    item.bottom,
  );
}
function toggle(group: GroupId) {
  if (rail.value) {
    prefs.collapsed = false;
    if (!prefs.expanded.includes(group)) prefs.expanded.push(group);
    return;
  }
  if (pinned(group)) return;
  prefs.expanded = prefs.expanded.includes(group)
    ? prefs.expanded.filter((g) => g !== group)
    : [...prefs.expanded, group];
}
let previousOverflow: string | null = null;
let drawerEpoch = 0;
let inactive: { element: HTMLElement; value: boolean }[] = [];
function restore() {
  if (previousOverflow !== null) {
    document.body.style.overflow = previousOverflow;
    previousOverflow = null;
  }
  for (const item of inactive) item.element.inert = item.value;
  inactive = [];
}
function close(restoreFocus = true) {
  if (!open.value) return;
  const epoch = ++drawerEpoch;
  open.value = false;
  restore();
  if (restoreFocus)
    nextTick(() => {
      if (epoch === drawerEpoch && !open.value) trigger.value?.focus();
    });
}
// Account actions can be deferred by an unsaved file. Restore the main
// surface before dispatch so its confirmation can take and return focus.
provide("happy-dismiss-account-drawer", () => {
  if (!open.value) return;
  close(false);
  trigger.value?.focus();
});
async function show() {
  if (open.value || !narrow.value) return;
  const epoch = ++drawerEpoch;
  const current = () => open.value && epoch === drawerEpoch;
  previousOverflow = document.body.style.overflow;
  document.body.style.overflow = "hidden";
  open.value = true;
  await nextTick();
  if (!current()) return;
  const shell = aside.value?.parentElement;
  if (shell)
    for (const el of Array.from(shell.children))
      if (
        el !== aside.value &&
        el instanceof HTMLElement &&
        !el.classList.contains("navigation-scrim")
      ) {
        inactive.push({ element: el, value: el.inert });
        el.inert = true;
      }
  await revealCurrent();
  if (!current()) return;
  const initialFocus =
    aside.value?.querySelector<HTMLElement>('[aria-current="page"]') ??
    aside.value?.querySelector<HTMLButtonElement>("button");
  initialFocus?.focus({ preventScroll: true });
}
function keyboard(event: KeyboardEvent) {
  if (event.isComposing) return;
  if (
    (event.target as HTMLElement).closest(".account-entry") &&
    ["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)
  )
    return;
  const active = document.activeElement as HTMLElement;
  if (open.value && event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    close();
    return;
  }
  if (open.value && event.key === "Tab") {
    const candidates = Array.from(
      aside.value?.querySelectorAll<HTMLElement>(
        'button, a[href], input:not([type="hidden"]), select, textarea, summary, [tabindex], [contenteditable="true"]',
      ) ?? [],
    ).filter(
      (el) =>
        el.getClientRects().length &&
        !el.matches(":disabled") &&
        !el.closest("[inert]") &&
        getComputedStyle(el).visibility === "visible",
    );
    // Roving account menu items can be focused by arrows, but tabindex=-1
    // excludes them from the browser's normal sequential drawer stops.
    const target = drawerTabBoundary(
      candidates.map((el) => el.tabIndex >= 0),
      candidates.indexOf(active),
      event.shiftKey,
    );
    if (target !== null) {
      event.preventDefault();
      candidates[target]?.focus();
    }
    return;
  }
  if (["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) {
    const items = Array.from(
      aside.value?.querySelectorAll<HTMLElement>("button, a[href]") ?? [],
    ).filter((el) => el.getClientRects().length && !el.matches(":disabled"));
    event.preventDefault();
    items[focusIndex(items.indexOf(active), items.length, event.key)]?.focus();
  }
}
let media: MediaQueryList;
function resize() {
  narrow.value = media.matches;
  if (!narrow.value) close();
}
onMounted(() => {
  media = window.matchMedia("(max-width: 760px)");
  resize();
  revealCurrent();
  media.addEventListener("change", resize);
});
onUnmounted(() => {
  media?.removeEventListener("change", resize);
  close(false);
});
</script>
<template>
  <button
    ref="trigger"
    class="navigation-mobile-trigger"
    :aria-label="t('navOpen')"
    :aria-expanded="open"
    aria-controls="main-navigation"
    @click="show"
  >
    <NavigationIcon name="menu" />{{ t("navLabel") }}
  </button>
  <div
    v-if="open"
    class="navigation-scrim"
    aria-hidden="true"
    @click="close()"
  />
  <aside
    ref="aside"
    id="main-navigation"
    class="navigation grouped-navigation"
    :class="{ 'navigation-rail': rail, 'navigation-open': open }"
    :role="narrow && open ? 'dialog' : undefined"
    :aria-modal="narrow && open ? 'true' : undefined"
    :aria-label="t('navLabel')"
    @keydown="keyboard"
  >
    <div class="navigation-brand-row">
      <div class="brand">
        <img :src="logo" alt="" width="32" height="32" /><span v-if="!rail"
          ><strong>Happy</strong><small>大喜</small></span
        >
      </div>
      <button
        v-if="narrow"
        class="navigation-toggle"
        :aria-label="t('navClose')"
        @click="close()"
      >
        <NavigationIcon name="close" /></button
      ><button
        v-else
        class="navigation-toggle"
        :title="t(rail ? 'navExpand' : 'navCollapse')"
        :aria-label="t(rail ? 'navExpand' : 'navCollapse')"
        @click="prefs.collapsed = !prefs.collapsed"
      >
        <NavigationIcon name="collapse" />
      </button>
    </div>

    <nav ref="scrollArea" :aria-label="t('navLabel')">
      <div v-for="group in groups" :key="group.id" class="navigation-group">
        <button
          class="navigation-group-toggle"
          :class="{ 'active-group': rail && activeGroup === group.id }"
          :aria-label="t(group.label)"
          :aria-expanded="expanded(group.id)"
          :aria-disabled="pinned(group.id) ? 'true' : undefined"
          :aria-description="
            pinned(group.id) ? t('navCurrentGroup') : undefined
          "
          :title="pinned(group.id) ? t('navCurrentGroup') : undefined"
          :aria-controls="'nav-group-' + group.id"
          @click="toggle(group.id)"
        >
          <NavigationIcon :name="group.icon" /><span v-if="!rail">{{
            t(group.label)
          }}</span
          ><NavigationIcon
            v-if="!rail"
            name="chevron"
            class="navigation-chevron"
            :class="{ 'is-expanded': expanded(group.id) }"
          /><span v-if="rail" class="navigation-tooltip">{{
            t(group.label)
          }}</span>
        </button>
        <ul :id="'nav-group-' + group.id" v-show="expanded(group.id)">
          <li
            v-for="destination in visibleDestinations.filter(
              (d) => d.group === group.id,
            )"
            :key="destination.id"
          >
            <button
              class="navigation-destination"
              :aria-current="route === destination.id ? 'page' : undefined"
              :class="{ active: route === destination.id }"
              @click="
                emit('navigate', destination.id);
                close();
              "
            >
              <NavigationIcon :name="destination.icon" /><span
                class="navigation-label"
                >{{ t(destination.label) }}</span
              ><span
                v-if="destination.module"
                class="navigation-module"
                :title="
                  t(
                    destination.status === 'partial'
                      ? 'navPartial'
                      : 'navNotImplemented',
                  )
                "
                >{{
                  destination.status === "unimplemented"
                    ? t("navNotImplemented")
                    : destination.module
                }}</span
              >
            </button>
          </li>
        </ul>
      </div>
    </nav>
    <button
      v-if="canManageAccounts"
      class="navigation-account-link"
      :class="{ active: route === 'accounts' }"
      @click="
        emit('navigate', 'accounts');
        close();
      "
    >
      <NavigationIcon name="key" /><span v-if="!rail">{{ t("accounts") }}</span>
    </button>
    <div class="navigation-footer"><slot /></div>
  </aside>
</template>
