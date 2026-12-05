<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import { parseAuthMode } from "./login-model";
import { ReadEpoch } from "./request-gate";
import { messages } from "./locales";
import { oidcMessages, type OIDCMessageKey } from "./oidc-locales";
import {
  parseOIDCAuthorization,
  parseOIDCLoginProviders,
  type OIDCAuthorization,
  type OIDCLoginProvider,
} from "./oidc-model";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  blocked: boolean;
  intentEpoch: string | number;
}>();
const emit = defineEmits<{ authorized: [string]; error: [string] }>();
const t = (key: OIDCMessageKey) => oidcMessages[props.locale][key];
const common = (key: keyof typeof messages.en) => messages[props.locale][key];
const providers = ref<OIDCLoginProvider[]>([]),
  selected = ref(""),
  reading = ref(false),
  busy = ref(false),
  authorization = ref<OIDCAuthorization | null>(null),
  error = ref(""),
  notice = ref<"cancelled" | "cancelUnknown" | "opening" | "">("");
const gate = new ReadEpoch();
let alive = true,
  departed = false,
  controller: AbortController | null = null;
const provider = computed(() =>
  providers.value.find((p) => p.providerID === selected.value),
);
const current = (epoch: string | number, ticket: number) =>
  alive && props.active && props.intentEpoch === epoch && gate.accepts(ticket);
async function request<T>(
  path: string,
  body: unknown | undefined,
  epoch: string | number,
  ticket: number,
  signal?: AbortSignal,
) {
  return authenticationTransaction(
    async () => {
      if (path === "begin") {
        // Logout retires the previous intent. Qualify a new one without
        // asking the operator to reload, within the same auth transition.
        const mode = parseAuthMode(
          await api<unknown>("auth/mode", undefined, signal),
        );
        if (!current(epoch, ticket) || props.blocked || signal?.aborted)
          throw new Error("authentication_superseded");
        if (mode !== "local-account") throw new APIError("auth_mode_changed");
      }
      return api<T>("oidc/" + path, body, signal);
    },
    () => current(epoch, ticket),
  );
}
async function cancelKnown(value: OIDCAuthorization) {
  try {
    const result = await authenticationTransaction(() =>
      api<{ cancelled: boolean }>("oidc/cancel", { state: value.state }),
    );
    return result?.cancelled === true;
  } catch {
    return false;
  }
}
async function load() {
  if (!props.active || props.blocked || reading.value) return;
  const ticket = gate.begin(),
    epoch = props.intentEpoch;
  reading.value = true;
  error.value = "";
  try {
    const value = await request<unknown>("providers", undefined, epoch, ticket);
    if (!current(epoch, ticket)) return;
    providers.value = parseOIDCLoginProviders(value);
    if (!providers.value.some((p) => p.providerID === selected.value))
      selected.value = providers.value[0]?.providerID ?? "";
  } catch (e) {
    if (current(epoch, ticket)) {
      providers.value = [];
      error.value =
        e instanceof APIError ? e.code : "oidc_authentication_failed";
      emit("error", error.value);
    }
  } finally {
    if (current(epoch, ticket)) reading.value = false;
  }
}
async function begin() {
  if (
    props.blocked ||
    busy.value ||
    reading.value ||
    authorization.value ||
    !provider.value
  )
    return;
  const target = { ...provider.value },
    ticket = gate.begin(),
    epoch = props.intentEpoch;
  controller?.abort();
  controller = new AbortController();
  busy.value = true;
  departed = false;
  error.value = "";
  notice.value = "";
  try {
    const value = await request<unknown>(
      "begin",
      { providerId: target.providerID },
      epoch,
      ticket,
      controller.signal,
    );
    const parsed = parseOIDCAuthorization(value, target);
    if (!current(epoch, ticket)) {
      await cancelKnown(parsed);
      return;
    }
    authorization.value = parsed;
  } catch (e) {
    if (current(epoch, ticket)) {
      error.value =
        e instanceof APIError ? e.code : "oidc_authentication_failed";
      emit("error", error.value);
    }
  } finally {
    if (current(epoch, ticket)) busy.value = false;
  }
}
async function cancel() {
  if (departed) return;
  const value = authorization.value,
    epoch = props.intentEpoch;
  const ticket = gate.begin();
  controller?.abort();
  authorization.value = null;
  busy.value = false;
  reading.value = false;
  notice.value = "";
  error.value = "";
  if (value) {
    busy.value = true;
    const confirmed = await cancelKnown(value);
    if (current(epoch, ticket)) {
      notice.value = confirmed ? "cancelled" : "cancelUnknown";
      busy.value = false;
    }
  } else notice.value = "cancelUnknown";
}
function continueFlow() {
  if (
    !alive ||
    !props.active ||
    props.blocked ||
    busy.value ||
    departed ||
    !authorization.value
  )
    return;
  if (Date.parse(authorization.value.expiresAt) <= Date.now()) {
    void cancel();
    return;
  }
  departed = true;
  notice.value = "opening";
  emit("authorized", authorization.value.url);
}
watch(
  () => [props.active, props.intentEpoch],
  (_value, old) => {
    const previous = authorization.value,
      oldEpoch = old?.[1] as string | number | undefined;
    gate.invalidate();
    controller?.abort();
    authorization.value = null;
    providers.value = [];
    busy.value = false;
    reading.value = false;
    error.value = "";
    notice.value = "";
    if (previous && !departed && oldEpoch !== undefined)
      void cancelKnown(previous);
    departed = false;
    if (props.active) void load();
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(() => {
  const value = authorization.value;
  alive = false;
  gate.invalidate();
  controller?.abort();
  authorization.value = null;
  if (value && !departed) void cancelKnown(value);
});
</script>
<template>
  <section
    v-if="active"
    class="oidc-login"
    aria-labelledby="oidc-login-heading"
    :aria-busy="reading || busy"
  >
    <h3 id="oidc-login-heading">{{ t("title") }}</h3>
    <p class="caption">{{ t("signInHelp") }}</p>
    <p v-if="error" class="feedback danger" role="alert">{{ t("failed") }}</p>
    <p role="status" aria-live="polite">
      {{ reading || busy ? common("pending") : notice ? t(notice) : "" }}
    </p>
    <p v-if="!reading && !providers.length">{{ t("noLoginProviders") }}</p>
    <template v-if="providers.length">
      <label for="oidc-login-provider">{{ t("providers") }}</label
      ><select
        id="oidc-login-provider"
        v-model="selected"
        :disabled="blocked || reading || busy || !!authorization"
      >
        <option
          v-for="item in providers"
          :key="item.providerID"
          :value="item.providerID"
        >
          {{ item.providerID }} · {{ item.issuer }}
        </option>
      </select>
      <p v-if="provider" class="caption">
        <span>{{ t("issuer") }}: </span><code>{{ provider.issuer }}</code>
      </p>
      <div class="actions">
        <button
          v-if="!authorization"
          id="oidc-login-begin"
          type="button"
          :disabled="blocked || busy || reading || !provider"
          @click="begin"
        >
          {{ t("begin") }}</button
        ><button
          v-else
          id="oidc-login-continue"
          type="button"
          class="primary"
          :disabled="blocked || busy || notice === 'opening'"
          @click="continueFlow"
        >
          {{ t("continue") }}</button
        ><button
          v-if="busy || authorization"
          id="oidc-login-cancel"
          type="button"
          :disabled="notice === 'opening'"
          @click="cancel"
        >
          {{ t("cancel") }}
        </button>
      </div>
    </template>
    <button
      v-if="error || (!reading && !providers.length)"
      type="button"
      :disabled="blocked || busy || reading"
      @click="load"
    >
      {{ common("refresh") }}
    </button>
  </section>
</template>
<style scoped>
.oidc-login {
  border-top: 1px solid var(--hairline);
  margin-top: 20px;
  padding-top: 16px;
}
.oidc-login code {
  overflow-wrap: anywhere;
}
</style>
