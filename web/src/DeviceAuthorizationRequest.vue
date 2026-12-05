<script setup lang="ts">
import { ref, computed, watch, onUnmounted, nextTick } from "vue";
import { browserPasskeys } from "./passkey-browser";
import type { PasskeyBrowserAdapter, PasskeyProof } from "./passkey-model";
import {
  decodeDeviceMode,
  decodeDeviceRegistration,
  decodeDeviceProofChallenge,
  decodeDeviceRequestStatus,
  type DeviceStatus,
  type DeviceTransport,
} from "./device-identity-model";
import {
  deviceIdentityMessages,
  type DeviceMessageKey,
} from "./device-identity-locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  blocked: boolean;
  intentEpoch: string | number;
  currentIntent: () => string | number | null;
  request: DeviceTransport;
  browser?: PasskeyBrowserAdapter;
}>();
const emit = defineEmits<{ pending: [boolean] }>();
const t = (k: DeviceMessageKey) => deviceIdentityMessages[props.locale][k];
const username = ref(""),
  label = ref(""),
  available = ref(false),
  busy = ref(false),
  composing = ref(false),
  requestId = ref(""),
  status = ref<DeviceStatus | null>(null),
  message = ref<DeviceMessageKey | null>(null),
  checking = ref(false);
let requestExpires = "",
  comparison: { code: string; keyDigest: string } | null = null;
let alive = true,
  epoch = 0,
  controller: AbortController | null = null,
  expiryTimer: ReturnType<typeof setTimeout> | undefined,
  checkTimer: ReturnType<typeof setTimeout> | undefined;
const live = (id: number, intent: string | number) =>
  alive &&
  props.active &&
  props.intentEpoch === intent &&
  props.currentIntent() === intent &&
  id === epoch;
const current = () =>
  props.active && props.currentIntent() === props.intentEpoch;
const held = computed(
  () => !current() || props.blocked || busy.value || !available.value,
);
const terminal = computed(
  () =>
    status.value?.state === "approved" || status.value?.state === "cancelled",
);
function clear() {
  epoch++;
  controller?.abort();
  controller = null;
  clearTimeout(expiryTimer);
  clearTimeout(checkTimer);
  username.value = "";
  label.value = "";
  status.value = null;
  requestExpires = "";
  comparison = null;
  requestId.value = "";
  available.value = false;
  busy.value = false;
  checking.value = false;
  message.value = null;
  emit("pending", false);
}
function run() {
  controller?.abort();
  controller = new AbortController();
  busy.value = true;
  message.value = null;
  return { id: ++epoch, intent: props.intentEpoch, signal: controller.signal };
}
function remember(v: DeviceStatus) {
  const initial = requestExpires === "";
  if (
    (!initial && v.expires !== requestExpires) ||
    (status.value?.state === "ready" && v.state === "pending") ||
    (comparison !== null &&
      v.state === "ready" &&
      (v.code !== comparison.code || v.keyDigest !== comparison.keyDigest))
  )
    throw Error("device_response_invalid");
  if (v.state === "ready" && comparison === null)
    comparison = { code: v.code!, keyDigest: v.keyDigest! };
  requestExpires = v.expires;
  status.value = v;
  message.value = null;
  if (v.state === "approved" || v.state === "cancelled") {
    clearTimeout(expiryTimer);
    if (v.state === "cancelled") requestId.value = "";
    emit("pending", false);
    return;
  }
  emit("pending", true);
  const expire = () => {
    epoch++;
    controller?.abort();
    busy.value = false;
    status.value = null;
    requestId.value = "";
    requestExpires = "";
    comparison = null;
    message.value = "expired";
    emit("pending", false);
  };
  const delay = Date.parse(requestExpires) - Date.now();
  if (delay <= 0) expire();
  // Never renew this original monotonic timer on prove/poll, including after a
  // wall-clock rollback. The server's original absolute expiry stays authoritative.
  else if (initial)
    expiryTimer = setTimeout(expire, Math.min(delay, 2147483647));
}

async function load() {
  if (!current() || props.blocked || busy.value) return;
  const own = run();
  try {
    const value = decodeDeviceMode(
      await props.request("mode", undefined, own.signal),
    );
    if (live(own.id, own.intent)) available.value = value.available;
  } catch {
    if (live(own.id, own.intent)) {
      available.value = false;
      message.value = "failure";
    }
  } finally {
    if (live(own.id, own.intent)) busy.value = false;
  }
}
async function begin() {
  if (held.value || requestId.value || composing.value) return;
  const name = username.value.trim().toLowerCase();
  if (
    !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(name) ||
    Array.from(label.value).length < 1 ||
    Array.from(label.value).length > 64 ||
    /[\p{C}]/u.test(label.value)
  ) {
    message.value = "invalid";
    await nextTick();
    document
      .getElementById(
        !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(name)
          ? "device-request-username"
          : "device-request-label",
      )
      ?.focus();
    return;
  }
  status.value = null;
  requestExpires = "";
  comparison = null;
  const own = run();
  let proof: PasskeyProof | null;
  emit("pending", true);
  try {
    const browser = props.browser ?? browserPasskeys();
    const first = await props.request(
      "request/begin",
      { username: name, label: label.value },
      own.signal,
    );
    if (!live(own.id, own.intent)) return;
    const registration = decodeDeviceRegistration(
      first,
      window.location.origin,
    );
    if (Date.parse(registration.expires) <= Date.now()) throw Error("expired");
    requestId.value = registration.requestId;
    remember({
      requestId: registration.requestId,
      state: "pending",
      expires: registration.expires,
    });
    message.value = "browser";
    proof = await browser.create(registration.registration, own.signal);
    if (!live(own.id, own.intent) || props.blocked) return;
    const credential = proof.id;
    const next = await props.request(
      "request/register",
      { requestId: registration.requestId, response: proof },
      own.signal,
    );
    proof = null;
    if (!live(own.id, own.intent)) return;
    const challenge = decodeDeviceProofChallenge(
      next,
      registration.requestId,
      window.location.origin,
    );
    if (
      challenge.expires !== registration.expires ||
      Date.parse(challenge.expires) <= Date.now() ||
      challenge.assertion.options.publicKey.allowCredentials.length !== 1 ||
      challenge.assertion.options.publicKey.allowCredentials[0]!.id !==
        credential
    )
      throw Error("device_invalid");
    proof = await browser.get(challenge.assertion, own.signal);
    if (!live(own.id, own.intent) || props.blocked) return;
    if (proof.id !== credential) throw Error("device_invalid");
    const value = await props.request(
      "request/prove",
      { requestId: registration.requestId, response: proof },
      own.signal,
    );
    proof = null;
    if (live(own.id, own.intent)) {
      const result = decodeDeviceRequestStatus(value, registration.requestId);
      if (result.expires !== registration.expires || result.state !== "ready")
        throw Error("device_invalid");
      remember(result);
    }
  } catch {
    if (live(own.id, own.intent)) message.value = "failure";
  } finally {
    // eslint-disable-next-line no-useless-assignment -- Drop temporary browser proof references at the ceremony boundary.
    proof = null;
    if (live(own.id, own.intent)) {
      busy.value = false;
      if (!requestId.value) emit("pending", false);
    }
  }
}
async function inspect(cancel = false) {
  if (
    !current() ||
    props.blocked ||
    !requestId.value ||
    terminal.value ||
    (!cancel && (busy.value || checking.value))
  )
    return;
  const target = requestId.value,
    own = run();
  try {
    const value = await props.request(
      cancel ? "request/cancel" : "request/status",
      { requestId: target },
      own.signal,
    );
    if (live(own.id, own.intent)) {
      const result = decodeDeviceRequestStatus(value, target);
      if (
        (!cancel && result.state === "cancelled") ||
        (cancel && result.state !== "approved" && result.state !== "cancelled")
      )
        throw Error("device_invalid");
      remember(result);
    }
  } catch {
    if (live(own.id, own.intent)) message.value = "failure";
  } finally {
    if (live(own.id, own.intent)) {
      busy.value = false;
      if (!cancel) {
        checking.value = true;
        clearTimeout(checkTimer);
        checkTimer = setTimeout(() => {
          checking.value = false;
        }, 1000);
      }
    }
  }
}
watch(
  [() => props.active, () => props.intentEpoch, () => props.currentIntent()],
  () => {
    clear();
    if (current()) void load();
  },
  { immediate: true, flush: "sync" },
);
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) {
      epoch++;
      controller?.abort();
      busy.value = false;
    }
  },
  { flush: "sync" },
);
onUnmounted(() => {
  alive = false;
  clear();
});
</script>
<template>
  <section class="surface" :aria-label="t('candidateTitle')">
    <h2>{{ t("candidateTitle") }}</h2>
    <p>{{ t("boundary") }}</p>
    <p role="status">
      {{
        busy
          ? t("browser")
          : message
            ? t(message)
            : status?.state === "ready"
              ? t("ready")
              : status
                ? t(status.state)
                : !available
                  ? t("unavailable")
                  : ""
      }}
    </p>
    <form
      v-if="!requestId"
      id="device-request-form"
      novalidate
      @submit.prevent="begin"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <label for="device-request-username">{{ t("username") }}</label
      ><input
        id="device-request-username"
        v-model="username"
        autocomplete="username"
        :disabled="held"
        :aria-invalid="message === 'invalid'"
        aria-describedby="device-request-help"
      />
      <label for="device-request-label">{{ t("label") }}</label
      ><input
        id="device-request-label"
        v-model="label"
        maxlength="128"
        :disabled="held"
        :aria-invalid="message === 'invalid'"
        aria-describedby="device-request-help"
      />
      <p id="device-request-help">{{ t("invalid") }}</p>
      <button id="device-request-begin" class="primary" :disabled="held">
        {{ t("begin") }}
      </button>
    </form>
    <dl v-if="status?.state === 'ready'">
      <dt>{{ t("code") }}</dt>
      <dd>
        <code>{{ status.code }}</code>
      </dd>
      <dt>{{ t("keyDigest") }}</dt>
      <dd>
        <code>{{ status.keyDigest }}</code>
      </dd>
      <dt>{{ t("requestExpires") }}</dt>
      <dd>
        <time>{{ status.expires }}</time>
      </dd>
    </dl>
    <div v-if="requestId && !terminal" class="actions">
      <button
        id="device-request-check"
        :disabled="held || checking"
        @click="inspect()"
      >
        {{ t("check") }}</button
      ><button
        id="device-request-cancel"
        :disabled="!current() || blocked"
        @click="inspect(true)"
      >
        {{ t("cancel") }}
      </button>
    </div>
  </section>
</template>
