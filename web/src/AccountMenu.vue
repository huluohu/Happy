<script setup lang="ts">
import {
  computed,
  inject,
  nextTick,
  onMounted,
  onUnmounted,
  ref,
  watch,
} from "vue";
import { api, APIError } from "./api";
import {
  accountPosition,
  accountInitial,
  menuIndex,
  parseAccount,
  type AccountProfile,
} from "./account-model";
import { ReadEpoch } from "./request-gate";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  sessionStamp: string;
  routeKey: string;
  signOutDisabled: boolean;
  canManagePasskeys: boolean;
}>();
const emit = defineEmits<{
  preferences: [];
  profile: [];
  accounts: [];
  sessions: [];
  passkeys: [];
  signout: [];
  unauthorized: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const root = ref<HTMLElement>(),
  trigger = ref<HTMLButtonElement>(),
  popup = ref<HTMLElement>(),
  heading = ref<HTMLElement>();
const view = ref<"closed" | "menu" | "session">("closed"),
  profile = ref<AccountProfile | null>(null),
  reading = ref(false),
  error = ref(false);
const position = ref({ top: "0px", right: "12px", maxHeight: "80vh" });
const role = computed(() =>
  profile.value
    ? t(
        profile.value.identity.role === "owner"
          ? "accountOwner"
          : "accountViewer",
      )
    : t(reading.value ? "accountLoading" : "accountUnverified"),
);
const label = computed(
  () =>
    profile.value?.identity.label ??
    t(error.value ? "accountUnavailable" : "accountLoading"),
);
const gate = new ReadEpoch();
let alive = true,
  timer: ReturnType<typeof setTimeout> | undefined;
function expire() {
  profile.value = null;
  view.value = "closed";
  emit("unauthorized");
}
async function load() {
  if (reading.value) return;
  const focusedAtStart = document.activeElement;
  const preserveMenuFocus =
    view.value === "menu" && !!popup.value?.contains(focusedAtStart);
  const epoch = gate.begin();
  reading.value = true;
  try {
    const result = parseAccount(await api<unknown>("account/me"));
    if (!alive || !gate.accepts(epoch)) return;
    if (timer) clearTimeout(timer);
    if (Date.parse(result.session.expiresAt) <= Date.now()) {
      expire();
      return;
    }
    if (result.session.stamp !== props.sessionStamp) {
      expire();
      return;
    }
    error.value = false;
    profile.value = result;
    timer = setTimeout(
      () => {
        if (alive) expire();
      },
      Date.parse(result.session.expiresAt) - Date.now(),
    );
  } catch (e) {
    if (!alive || !gate.accepts(epoch)) return;
    profile.value = null;
    error.value = true;
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
  } finally {
    if (alive && gate.accepts(epoch)) {
      reading.value = false;
      await nextTick();
      place();
      if (
        preserveMenuFocus &&
        view.value === "menu" &&
        !focusedAtStart?.isConnected &&
        document.activeElement === document.body
      )
        items()[0]?.focus();
    }
  }
}
function place() {
  if (view.value === "closed" || !trigger.value || !popup.value) return;
  const rect = trigger.value.getBoundingClientRect();
  if (rect.bottom < 0 || rect.top > window.innerHeight) {
    close();
    return;
  }
  const naturalHeight =
    popup.value.scrollHeight +
    popup.value.offsetHeight -
    popup.value.clientHeight;
  const placed = accountPosition(rect, naturalHeight, {
    width: window.innerWidth,
    height: window.innerHeight,
  });
  position.value = {
    top: placed.top + "px",
    right: placed.right + "px",
    maxHeight: placed.maxHeight + "px",
  };
}
function close(restore = false) {
  view.value = "closed";
  if (restore) trigger.value?.focus();
}
function items() {
  return Array.from(
    popup.value?.querySelectorAll<HTMLButtonElement>(
      '[role="menuitem"]:not(:disabled):not([aria-disabled="true"])',
    ) ?? [],
  );
}
async function open(last = false) {
  view.value = "menu";
  await nextTick();
  place();
  const buttons = items();
  buttons[last ? buttons.length - 1 : 0]?.focus();
}
function toggle() {
  if (view.value === "closed") void open();
  else close(true);
}
async function session() {
  view.value = "session";
  await nextTick();
  place();
  heading.value?.focus();
}
function keyboard(event: KeyboardEvent) {
  if (event.key === "Escape" && view.value !== "closed") {
    event.preventDefault();
    event.stopImmediatePropagation();
    close(true);
    return;
  }
  if (view.value !== "menu" || !popup.value?.contains(document.activeElement))
    return;
  if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
    event.preventDefault();
    const buttons = items();
    buttons[
      menuIndex(
        buttons.indexOf(document.activeElement as HTMLButtonElement),
        buttons.length,
        event.key,
      )
    ]?.focus();
  }
}
function outside(event: PointerEvent) {
  if (view.value !== "closed" && !root.value?.contains(event.target as Node))
    close();
}
function focusOutside(event: FocusEvent) {
  if (event.relatedTarget && !root.value?.contains(event.relatedTarget as Node))
    close();
}
const dismissDrawer = inject<() => void>(
  "happy-dismiss-account-drawer",
  () => {},
);
function leaveMenu(restore = false) {
  close(restore);
  dismissDrawer();
}
function preferences() {
  leaveMenu();
  emit("preferences");
}
function personalProfile() {
  leaveMenu();
  emit("profile");
}
function accounts() {
  leaveMenu();
  emit("accounts");
}
const canOpenPasskeys = computed(
  () =>
    props.canManagePasskeys &&
    profile.value?.identity.kind === "local-account" &&
    profile.value.capabilities.profileEdit &&
    profile.value.session.stamp === props.sessionStamp,
);
function passkeys() {
  if (!alive || view.value !== "menu" || !canOpenPasskeys.value) return;
  leaveMenu();
  emit("passkeys");
}
function signout() {
  if (props.signOutDisabled) return;
  leaveMenu(true);
  emit("signout");
}
const expiry = computed(() =>
  profile.value
    ? new Intl.DateTimeFormat(formatLocale(props.locale), {
        dateStyle: "medium",
        timeStyle: "short",
      }).format(new Date(profile.value.session.expiresAt))
    : "",
);
watch(
  () => props.routeKey,
  () => close(),
);
watch(
  () => props.locale,
  async () => {
    await nextTick();
    place();
  },
);
onMounted(() => {
  void load();
  document.addEventListener("pointerdown", outside, true);
  document.addEventListener("keydown", keyboard, true);
  window.addEventListener("resize", place);
  window.addEventListener("scroll", place, true);
});
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  if (timer) clearTimeout(timer);
  document.removeEventListener("pointerdown", outside, true);
  document.removeEventListener("keydown", keyboard, true);
  window.removeEventListener("resize", place);
  window.removeEventListener("scroll", place, true);
});
</script>
<template>
  <div ref="root" class="account-entry" @focusout="focusOutside">
    <button
      id="account-trigger"
      ref="trigger"
      class="account-trigger"
      :aria-label="t('accountMenu') + ': ' + label"
      aria-haspopup="menu"
      :aria-expanded="view !== 'closed'"
      :aria-controls="view !== 'closed' ? 'account-popover' : undefined"
      @click="toggle"
      @keydown.down.prevent="open()"
      @keydown.up.prevent="open(true)"
    >
      <span class="account-avatar" aria-hidden="true">{{
        accountInitial(profile?.identity.label ?? "")
      }}</span
      ><span class="account-trigger-copy"
        ><strong :title="label">{{ label }}</strong
        ><small
          >{{
            profile?.identity.username ? profile.identity.username + " · " : ""
          }}{{ role
          }}{{
            profile?.identity.scoped ? " · " + t("accountScoped") : ""
          }}</small
        ></span
      ><svg
        class="account-chevron"
        width="14"
        height="14"
        viewBox="0 0 20 20"
        fill="none"
        stroke="currentColor"
        stroke-width="1.6"
        aria-hidden="true"
      >
        <path d="m5 8 5 5 5-5" />
      </svg>
    </button>
    <section
      v-if="view !== 'closed'"
      id="account-popover"
      ref="popup"
      class="account-popover"
      :style="position"
      :role="view === 'session' ? 'dialog' : undefined"
      :aria-modal="view === 'session' ? false : undefined"
      :aria-labelledby="
        view === 'session' ? 'account-session-heading' : undefined
      "
    >
      <template v-if="view === 'menu'">
        <div class="account-summary">
          <strong>{{ label }}</strong
          ><span
            >{{
              profile?.identity.username
                ? profile.identity.username + " · "
                : ""
            }}{{ role
            }}<span v-if="profile?.identity.kind === 'bootstrap-token'">
              · {{ t("accountBootstrap") }}</span
            ><span v-if="profile?.identity.scoped">
              · {{ t("accountScoped") }}</span
            ></span
          >
        </div>
        <p v-if="error" class="account-read-error" role="status">
          {{ t("account_profile_failed") }}
        </p>
        <div role="menu" :aria-label="t('accountMenu')">
          <button
            v-if="error"
            class="account-action"
            role="menuitem"
            tabindex="-1"
            :aria-disabled="reading"
            @click="load"
          >
            {{ reading ? t("pending") : t("accountRetry") }}
          </button>
          <button
            v-if="profile?.capabilities.profileEdit"
            class="account-action"
            role="menuitem"
            tabindex="-1"
            @click="personalProfile"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <circle cx="10" cy="6.5" r="3" />
              <path d="M4 17v-2a6 6 0 0 1 12 0v2" /></svg
            >{{ t("profile") }}
          </button>
          <button
            v-if="canOpenPasskeys"
            class="account-action"
            role="menuitem"
            tabindex="-1"
            @click="passkeys"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <circle cx="6.5" cy="8" r="3.5" />
              <path d="M10 8h8m-2 0v3m-3-3v2" /></svg
            >{{ t("navPasskey") }}
          </button>
          <button
            v-if="profile?.capabilities.accountsManage"
            class="account-action"
            role="menuitem"
            tabindex="-1"
            @click="accounts"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <circle cx="7" cy="6" r="3" />
              <path
                d="M2 17v-2a5 5 0 0 1 10 0v2M13 3a3 3 0 0 1 0 6m1 3a4 4 0 0 1 4 4v1"
              /></svg
            >{{ t("accounts") }}
          </button>
          <button
            class="account-action"
            role="menuitem"
            tabindex="-1"
            @click="preferences"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <path d="M3 5h14M3 10h14M3 15h14M7 3v4M13 8v4M8 13v4" /></svg
            >{{ t("accountPreferences") }}
          </button>
          <button
            v-if="profile"
            class="account-action"
            role="menuitem"
            tabindex="-1"
            @click="session"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <circle cx="10" cy="10" r="7" />
              <path d="M10 6v4l3 2" /></svg
            >{{ t("accountCurrentSession") }}
          </button>
          <div class="account-signout">
            <button
              class="account-action"
              role="menuitem"
              tabindex="-1"
              :disabled="signOutDisabled"
              :aria-describedby="
                signOutDisabled ? 'account-signout-help' : undefined
              "
              @click="signout"
            >
              <svg
                width="18"
                height="18"
                viewBox="0 0 20 20"
                fill="none"
                stroke="currentColor"
                stroke-width="1.5"
                aria-hidden="true"
              >
                <path d="M8 4H4v12h4M8 10h9m-3-3 3 3-3 3" /></svg
              >{{ t("signOut") }}
            </button>
          </div>
        </div>
        <p
          v-if="signOutDisabled"
          id="account-signout-help"
          class="account-help"
        >
          {{ t("accountLogoutHeld") }}
        </p>
      </template>
      <template v-else>
        <div class="account-panel-heading">
          <h2 id="account-session-heading" ref="heading" tabindex="-1">
            {{ t("accountCurrentSession") }}
          </h2>
          <button
            class="account-close"
            :aria-label="t('accountClose')"
            @click="close(true)"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              aria-hidden="true"
            >
              <path d="m5 5 10 10M15 5 5 15" />
            </svg>
          </button>
        </div>
        <dl v-if="profile" class="account-session-data">
          <dt>{{ t("accountIdentity") }}</dt>
          <dd>
            {{ profile.identity.label
            }}<span v-if="profile.identity.username">
              · {{ profile.identity.username }}</span
            >
          </dd>
          <dt>{{ t("accountRole") }}</dt>
          <dd>{{ role }}</dd>
          <dt>{{ t("accountExpires") }}</dt>
          <dd>
            <time :datetime="profile.session.expiresAt">{{ expiry }}</time>
          </dd>
        </dl>
        <p class="account-help">
          {{
            t(
              profile?.identity.kind === "bootstrap-token"
                ? "accountBootstrapHelp"
                : "accountLocalHelp",
            )
          }}
        </p>
        <p class="account-help">{{ t("accountSessionStorageHelp") }}</p>
        <button
          v-if="profile?.capabilities.sessionsManage"
          class="account-back"
          @click="
            leaveMenu();
            emit('sessions');
          "
        >
          {{ t("sessions") }}
        </button>
        <button class="account-back" @click="open()">
          {{ t("accountBack") }}
        </button>
      </template>
    </section>
  </div>
</template>
