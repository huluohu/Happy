<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import { APIError } from "./api";
import { messages } from "./locales";
import { ReadEpoch } from "./request-gate";
import { browserPasskeys } from "./passkey-browser";
import {
  decodePasskeyMode,
  decodePasskeyAssertion,
  type PasskeyTransport,
  type PasskeyBrowserAdapter,
} from "./passkey-model";
import { passkeyObject } from "./passkey-codec";
import { passkeyMessages, type PasskeyMessageKey } from "./passkey-locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  blocked: boolean;
  intentEpoch: string | number;
  request: PasskeyTransport;
  browser?: PasskeyBrowserAdapter;
}>();
const emit = defineEmits<{
  authenticated: [string | number];
  uncertain: [string | number];
  "check-session": [string | number];
  pending: [boolean];
  error: [string];
}>();
const t = (k: PasskeyMessageKey) => passkeyMessages[props.locale][k];
const username = ref(""),
  available = ref(false),
  reading = ref(false),
  busy = ref(false),
  phase = ref<"browserPrompt" | "submitting" | null>(null),
  error = ref<PasskeyMessageKey | null>(null),
  uncertain = ref(false),
  composing = ref(false);
const gate = new ReadEpoch();
let alive = true,
  controller: AbortController | undefined,
  attempt = "",
  sent = false;
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    uncertain.value ||
    !available.value,
);
const current = (ticket: number, epoch: string | number) =>
  alive && props.active && props.intentEpoch === epoch && gate.accepts(ticket);
function report(e: unknown) {
  const code =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "passkey_browser_failed";
  error.value =
    code === "passkey_browser_unavailable"
      ? "browserUnavailable"
      : code === "passkey_browser_cancelled"
        ? "browserCancelled"
        : "failure";
  emit("error", code);
}
async function cancelKnown(id: string) {
  if (!id) return;
  try {
    await props.request("login-cancel", { attemptId: id });
  } catch {
    /* bounded server expiry remains authoritative */
  }
}
async function load() {
  if (!props.active || reading.value || busy.value) return;
  const ticket = gate.begin(),
    epoch = props.intentEpoch;
  controller?.abort();
  controller = new AbortController();
  reading.value = true;
  error.value = null;
  try {
    const v = await props.request("mode", undefined, controller.signal);
    if (current(ticket, epoch))
      available.value = decodePasskeyMode(v).available;
  } catch (e) {
    if (current(ticket, epoch)) {
      available.value = false;
      if (!(e instanceof APIError && e.code === "passkey_transport_denied"))
        report(e);
    }
  } finally {
    if (current(ticket, epoch)) reading.value = false;
  }
}
async function begin() {
  if (held.value || composing.value) return;
  const name = username.value.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{2,47}$/.test(name)) {
    error.value = "invalid";
    await nextTick();
    document.getElementById("passkey-login-username")?.focus();
    return;
  }
  const ticket = gate.begin(),
    epoch = props.intentEpoch;
  controller?.abort();
  const flow = new AbortController();
  controller = flow;
  busy.value = true;
  sent = false;
  phase.value = null;
  error.value = null;
  let ownAttempt = "",
    ownSent = false;
  try {
    const browser = props.browser ?? browserPasskeys();
    const v = await props.request(
      "login-begin",
      { username: name },
      flow.signal,
    );
    if (!current(ticket, epoch)) return;
    const a = decodePasskeyAssertion(v, window.location.origin);
    ownAttempt = a.id;
    attempt = a.id;
    phase.value = "browserPrompt";
    const response = await browser.get(a, flow.signal);
    if (!current(ticket, epoch) || flow.signal.aborted) return;
    const result = await props.request(
      "login-finish",
      { attemptId: a.id, response },
      flow.signal,
      () => {
        if (!current(ticket, epoch) || flow.signal.aborted || props.blocked)
          throw Error("passkey_not_dispatched");
        ownSent = true;
        sent = true;
        phase.value = "submitting";
      },
    );
    if (!current(ticket, epoch)) return;
    const body = passkeyObject(result, ["ok"]);
    if (body.ok !== true) throw Error("passkey_invalid");
    ownAttempt = "";
    attempt = "";
    emit("authenticated", epoch);
  } catch (e) {
    if (current(ticket, epoch)) {
      if (ownSent) {
        uncertain.value = true;
        emit("uncertain", epoch);
      } else report(e);
    }
  } finally {
    // Only this flow owns its cancellation. A stale finalizer must never
    // read/clear the next flow's shared display pointer.
    if (ownAttempt && !ownSent) void cancelKnown(ownAttempt);
    if (current(ticket, epoch)) {
      attempt = "";
      busy.value = false;
      phase.value = null;
    }
  }
}
async function cancel() {
  if (sent) return;
  const id = attempt;
  attempt = "";
  gate.invalidate();
  controller?.abort();
  busy.value = false;
  reading.value = false;
  phase.value = null;
  error.value = "browserCancelled";
  if (id) void cancelKnown(id);
  await nextTick();
  if (props.active && document.activeElement === document.body)
    document.getElementById("passkey-login-begin")?.focus();
}
watch(busy, (v) => emit("pending", v));
watch(
  () => [props.active, props.intentEpoch],
  (_value, oldScope) => {
    if (oldScope && oldScope[1] !== props.intentEpoch) username.value = "";
    const old = attempt,
      wasSent = sent;
    gate.invalidate();
    controller?.abort();
    attempt = "";
    sent = false;
    available.value = false;
    reading.value = busy.value = uncertain.value = false;
    phase.value = null;
    error.value = null;
    if (old && !wasSent) void cancelKnown(old);
    if (props.active) void load();
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  controller?.abort();
  if (attempt && !sent) void cancelKnown(attempt);
  attempt = "";
  emit("pending", false);
});
</script>
<template>
  <section
    v-if="active"
    class="passkey-login"
    aria-labelledby="passkey-login-heading"
    :aria-busy="busy || reading"
  >
    <h3 id="passkey-login-heading">{{ t("loginTitle") }}</h3>
    <p class="caption">{{ t("boundary") }}</p>
    <p v-if="error" role="alert" class="feedback danger">{{ t(error) }}</p>
    <p role="status" aria-live="polite">
      {{ reading ? t("loading") : phase ? t(phase) : "" }}
    </p>
    <p v-if="!reading && !available">{{ t("unavailable") }}</p>
    <form v-if="available" novalidate @submit.prevent="begin">
      <label for="passkey-login-username">{{ t("username") }}</label
      ><input
        id="passkey-login-username"
        v-model="username"
        autocomplete="username"
        autocapitalize="none"
        :spellcheck="false"
        maxlength="48"
        :disabled="busy || blocked || uncertain"
        :aria-invalid="error === 'invalid'"
        @compositionstart="composing = true"
        @compositionend="composing = false"
      />
      <div class="actions">
        <button
          id="passkey-login-begin"
          type="button"
          :disabled="held"
          @click="begin"
        >
          {{ t("signIn") }}</button
        ><button
          v-if="busy && !sent"
          id="passkey-login-cancel"
          type="button"
          @click="cancel"
        >
          {{ messages[locale].cancel }}
        </button>
      </div>
    </form>
    <template v-if="uncertain"
      ><p class="danger" role="alert">{{ t("loginUnknown") }}</p>
      <button
        id="passkey-login-check"
        type="button"
        :disabled="blocked || busy"
        @click="emit('check-session', intentEpoch)"
      >
        {{ t("checkSession") }}
      </button></template
    >
    <button
      v-if="!busy && !uncertain"
      type="button"
      :disabled="reading || blocked"
      @click="load"
    >
      {{ t("refresh") }}
    </button>
  </section>
</template>
<style scoped>
.passkey-login {
  border-top: 1px solid var(--hairline);
  margin-top: 20px;
  padding-top: 16px;
}
</style>
