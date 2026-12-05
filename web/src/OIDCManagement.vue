<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from "vue";
import { api, APIError, authenticationTransaction, type State } from "./api";
import { receiptEvidence, type ReceiptEvidence } from "./receipt-proof";
import ApprovalReview from "./ApprovalReview.vue";
import { SessionReadGate } from "./session-read-gate";
import { ReadEpoch } from "./request-gate";
import { messages, type MessageKey } from "./locales";
import { oidcMessages, type OIDCMessageKey } from "./oidc-locales";
import { pageSlice } from "./navigation-model";
import type { Locale } from "./preferences";
import type { AccountsState } from "./account-access-model";
import {
  discoveryEndpoint,
  mappingPayload,
  oidcJobOutcome,
  oidcDefiniteRejection,
  oidcPinLines,
  OIDCInputError,
  parseOIDCConfiguration,
  parseOIDCPlan,
  providerPayload,
  sameOIDCContext,
  type OIDCConfiguration,
  type OIDCConfig,
  type OIDCMapping,
  type OIDCMappingDraft,
  type OIDCPlan,
  type OIDCProvider,
  type OIDCProviderDraft,
  type OIDCSessionContext,
} from "./oidc-model";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
  accounts: AccountsState | null;
  currentContext: () => OIDCSessionContext;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  evidence: [ReceiptEvidence];
  rejected: [ReceiptEvidence, string];
  result: [ReceiptEvidence, unknown];
  refresh: [];
  unauthorized: [OIDCSessionContext];
}>();
const t = (key: OIDCMessageKey) => oidcMessages[props.locale][key];
const common = (key: MessageKey) => messages[props.locale][key];
const emptyConfig = (): OIDCConfig => ({
  providerID: "",
  issuer: "",
  clientID: "",
  redirectURI:
    (typeof window !== "undefined" ? (window.location.origin ?? "") : "") +
    "/api/oidc/callback",
  authorizationEndpoint: "",
  tokenEndpoint: "",
  jwksURI: "",
  algorithms: ["RS256"],
  clientAuth: "none",
  requireResponseIssuer: false,
});
const configuration = ref<OIDCConfiguration | null>(null),
  loadedConfigVersion = ref<number | null>(null),
  reading = ref(false),
  busy = ref(false),
  plan = ref<OIDCPlan | null>(null),
  uncertain = ref(false),
  error = ref(""),
  invalidField = ref(""),
  notice = ref(""),
  mode = ref<"provider" | "mapping">("provider"),
  selectedProvider = ref(""),
  password = ref(""),
  showPassword = ref(false),
  discoveryIPs = ref(""),
  tokenIPs = ref(""),
  keyIPs = ref(""),
  enabled = ref(false),
  mappingPage = ref(1);
const config = reactive(emptyConfig()),
  mapping = reactive<OIDCMappingDraft>({
    providerId: "",
    subject: "",
    accountId: "",
    revoke: false,
  });
const readGate = new SessionReadGate(),
  previewGate = new ReadEpoch();
let alive = true,
  key = "",
  baseline = "",
  filling = false,
  focusEpoch = 0,
  loadSequence = 0;
const context = (): OIDCSessionContext => ({
  sessionStamp: props.state.sessionStamp ?? "",
  ownerStamp: props.state.ownerStamp ?? "",
  identityVersion: props.state.identityVersion ?? 0,
});
const allowed = computed(
  () =>
    props.state.canManageAccounts === true &&
    !!props.state.identityVersion &&
    !!props.state.sessionStamp &&
    !!props.state.ownerStamp,
);
const current = (c: OIDCSessionContext) =>
  alive &&
  props.active &&
  allowed.value &&
  sameOIDCContext(c, context()) &&
  sameOIDCContext(c, props.currentContext());
const savedProvider = computed(() => {
  if (
    reading.value ||
    mode.value !== "provider" ||
    !current(context()) ||
    loadedConfigVersion.value !== props.state.version
  )
    return undefined;
  return configuration.value?.providers.find(
    (provider) => provider.config.providerID === selectedProvider.value,
  );
});
const held = computed(
  () =>
    !props.active ||
    !allowed.value ||
    props.blocked ||
    props.state.writeBlocked ||
    busy.value ||
    reading.value ||
    uncertain.value ||
    !configuration.value,
);
const locked = computed(() => held.value || !!plan.value);
const draftKey = () =>
  JSON.stringify({
    mode: mode.value,
    config,
    discoveryIPs: discoveryIPs.value,
    tokenIPs: tokenIPs.value,
    keyIPs: keyIPs.value,
    enabled: enabled.value,
    mapping,
  });
const dirty = computed(() => !!baseline && draftKey() !== baseline);
const mappingRows = computed(() =>
  pageSlice(configuration.value?.mappings ?? [], mappingPage.value, 20),
);
const mappingAccounts = computed(() =>
  props.accounts !== null &&
  props.accounts.identityVersion === props.state.identityVersion
    ? props.accounts.accounts.filter((a) => !a.disabled && !a.deleted)
    : [],
);
const failureText = computed(() =>
  error.value === "profile_password_required"
    ? common("profile_password_required")
    : error.value === "oidc_invalid"
      ? t("invalid")
      : t("failed"),
);
function clearSecret() {
  password.value = "";
  showPassword.value = false;
}
function invalidate() {
  previewGate.invalidate();
  if (!uncertain.value) plan.value = null;
  error.value = "";
  invalidField.value = "";
}
function resetBaseline() {
  baseline = draftKey();
}
function fillProvider(provider?: OIDCProvider) {
  filling = true;
  Object.assign(config, provider?.config ?? emptyConfig());
  config.algorithms = [...(provider?.config.algorithms ?? ["RS256"])];
  selectedProvider.value = provider?.config.providerID ?? "";
  enabled.value = provider?.enabled ?? false;
  discoveryIPs.value = (
    provider?.pins[discoveryEndpoint(provider.config.issuer)] ?? []
  ).join("\n");
  tokenIPs.value = (provider?.pins[provider.config.tokenEndpoint] ?? []).join(
    "\n",
  );
  keyIPs.value = (provider?.pins[provider.config.jwksURI] ?? []).join("\n");
  clearSecret();
  filling = false;
  invalidate();
  resetBaseline();
}
function selectProvider() {
  if (locked.value) return;
  fillProvider(
    configuration.value?.providers.find(
      (p) => p.config.providerID === selectedProvider.value,
    ),
  );
}
function newProvider() {
  if (locked.value) return;
  mode.value = "provider";
  fillProvider();
  void nextTick(() => document.getElementById("oidc-provider-id")?.focus());
}
function editMapping(value: OIDCMapping) {
  if (locked.value) return;
  filling = true;
  mode.value = "mapping";
  Object.assign(mapping, {
    providerId: value.providerId,
    subject: value.subject,
    accountId: value.accountId,
    revoke: false,
  });
  clearSecret();
  filling = false;
  invalidate();
  resetBaseline();
  void nextTick(() => document.getElementById("oidc-subject")?.focus());
}
function report(e: unknown, c: OIDCSessionContext) {
  if (!current(c)) return;
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "oidc_invalid";
  if (e instanceof OIDCInputError) invalidField.value = e.field;
  if (error.value === "unauthorized") emit("unauthorized", c);
}
function request<T>(
  path: string,
  c: OIDCSessionContext,
  body?: unknown,
  beforeDispatch?: () => void,
) {
  return authenticationTransaction(
    () => {
      beforeDispatch?.();
      return api<T>("oidc/" + path, body);
    },
    () => current(c),
  );
}
async function load() {
  if (
    !props.active ||
    !allowed.value ||
    reading.value ||
    busy.value ||
    plan.value
  )
    return;
  const c = context(),
    version = props.state.version,
    sequence = ++loadSequence;
  reading.value = true;
  error.value = "";
  await readGate.run(
    () => request<unknown>("configuration", c),
    (value) => {
      if (!current(c) || props.state.version !== version) return;
      const next = parseOIDCConfiguration(value);
      configuration.value = next;
      loadedConfigVersion.value = version;
      if (!dirty.value) {
        fillProvider(
          next.providers.find(
            (p) => p.config.providerID === selectedProvider.value,
          ) ?? next.providers[0],
        );
        if (!mapping.providerId)
          mapping.providerId = next.providers[0]?.config.providerID ?? "";
        resetBaseline();
      }
      reading.value = false;
    },
    (e) => {
      if (!current(c)) return;
      configuration.value = null;
      reading.value = false;
      report(e, c);
    },
  );
  if (sequence === loadSequence) reading.value = false;
}
function providerDraft(): OIDCProviderDraft {
  const pins: Record<string, string[]> = {};
  for (const [endpoint, raw] of [
    [discoveryEndpoint(config.issuer), discoveryIPs.value],
    [config.tokenEndpoint, tokenIPs.value],
    [config.jwksURI, keyIPs.value],
  ]) {
    const list = oidcPinLines(raw!);
    if (
      pins[endpoint!] &&
      JSON.stringify(pins[endpoint!]) !== JSON.stringify(list)
    )
      throw new OIDCInputError("pins");
    pins[endpoint!] = list;
  }
  return {
    config: { ...config, algorithms: [...config.algorithms] },
    pins,
    enabled: enabled.value,
  };
}
async function preview() {
  if (held.value || plan.value) return;
  const c = context(),
    snapshot = configuration.value!,
    version = props.state.version,
    identity = props.state.identityVersion ?? 0,
    kind = mode.value;
  error.value = notice.value = invalidField.value = "";
  let draft: OIDCProviderDraft | OIDCMappingDraft, payload: unknown;
  try {
    if (kind === "provider") {
      draft = providerDraft();
      payload = providerPayload(draft, password.value);
      if (
        enabled.value &&
        config.clientAuth === "client_secret_basic" &&
        !snapshot.credentialResolverAvailable
      )
        throw new Error("oidc_credential_unavailable");
    } else {
      draft = { ...mapping };
      payload = mappingPayload(
        draft,
        password.value,
        snapshot.providers,
        mappingAccounts.value,
      );
    }
  } catch (e) {
    report(e, c);
    showPassword.value = false;
    await nextTick();
    document
      .getElementById(fieldID(invalidField.value) || "oidc-current-password")
      ?.focus();
    return;
  }
  const ticket = previewGate.begin(),
    stamp = draftKey();
  busy.value = true;
  showPassword.value = false;
  try {
    const value = await request<unknown>(
      kind === "provider" ? "provider-preview" : "mapping-preview",
      c,
      payload,
    );
    if (
      !alive ||
      !allowed.value ||
      !sameOIDCContext(c, context()) ||
      !previewGate.accepts(ticket) ||
      props.state.version !== version ||
      stamp !== draftKey()
    )
      return;
    plan.value = parseOIDCPlan(value, draft, kind, snapshot, version, identity);
    key = crypto.randomUUID();
    await nextTick();
    if (current(c)) document.getElementById("oidc-review")?.focus();
  } catch (e) {
    if (previewGate.accepts(ticket)) report(e, c);
  } finally {
    if (payload && typeof payload === "object" && "currentPassword" in payload)
      payload.currentPassword = "";
    if (alive) {
      clearSecret();
      busy.value = false;
    }
  }
}
function fieldID(field: string) {
  return (
    {
      providerID: "oidc-provider-id",
      issuer: "oidc-issuer",
      clientID: "oidc-client-id",
      redirectURI: "oidc-redirect",
      authorizationEndpoint: "oidc-authorization",
      tokenEndpoint: "oidc-token",
      jwksURI: "oidc-keys",
      pins: "oidc-discovery-ips",
      algorithms: "oidc-algorithms",
      clientAuth: "oidc-client-auth",
      subject: "oidc-subject",
      accountId: "oidc-account",
    }[field] ?? ""
  );
}
function focusLease() {
  const node = document.getElementById("oidc-review");
  return { owned: !!node?.contains(document.activeElement), epoch: focusEpoch };
}
async function restoreFocus(
  lease: ReturnType<typeof focusLease>,
  id: string,
  c: OIDCSessionContext,
) {
  await nextTick();
  if (
    current(c) &&
    lease.owned &&
    lease.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function execute() {
  if (held.value || !plan.value) return;
  const c = context(),
    approval = plan.value,
    focus = focusLease();
  busy.value = true;
  error.value = "";
  const evidence = receiptEvidence({
    module: "oidc",
    planId: approval.id,
    digest: approval.digest,
    operation: approval.operation,
    version: approval.version,
    identityVersion: approval.identityVersion,
    ownerStamp: c.ownerStamp,
  });
  let completed = false,
    submitted = false;
  try {
    const value = await request<unknown>(
      "execute",
      c,
      {
        planId: approval.id,
        key,
        confirm: true,
      },
      () => {
        submitted = true;
        emit("evidence", evidence);
        emit("receipt", approval.id);
      },
    );
    if (!current(c)) {
      if (alive && submitted) uncertain.value = true;
      return;
    }
    const outcome = oidcJobOutcome(approval, value);
    if (outcome === "unknown") {
      uncertain.value = true;
      error.value = "outcome_unknown";
    } else {
      emit("result", evidence, value);
      plan.value = null;
      emit("receipt", "");
      notice.value = outcome;
      completed = true;
      resetBaseline();
      emit("refresh");
    }
  } catch (e) {
    if (!submitted) return; // queue invalidation before dispatch has no side effect
    if (!current(c)) {
      if (alive) uncertain.value = true;
      return;
    }
    if (e instanceof APIError && oidcDefiniteRejection(e.code)) {
      plan.value = null;
      emit("rejected", evidence, e.code);
      emit("receipt", "");
    } else {
      uncertain.value = true;
    }
    // A definite 401 is known not to have reached commit. Drop that attempted
    // tuple before unauthorized synchronously captures the outgoing workspace.
    report(e, c);
    emit("refresh");
  } finally {
    if (alive) {
      busy.value = false;
      clearSecret();
      if (completed) {
        await restoreFocus(focus, "oidc-heading", c);
        await load();
      }
    }
  }
}
async function cancel() {
  if (props.blocked || busy.value || !plan.value || uncertain.value) return;
  const c = context(),
    approval = plan.value,
    focus = focusLease();
  busy.value = true;
  let completed = false;
  try {
    await request("cancel-change", c, { planId: approval.id });
    if (current(c)) {
      plan.value = null;
      completed = true;
    }
  } catch (e) {
    report(e, c);
  } finally {
    if (alive) {
      busy.value = false;
      clearSecret();
      if (completed) await restoreFocus(focus, "oidc-current-password", c);
    }
  }
}
function focusChanged() {
  focusEpoch++;
}
watch(
  [busy, uncertain, plan],
  () => emit("mutation-state", busy.value, uncertain.value, !!plan.value),
  { immediate: true },
);
watch(
  () => [
    config,
    discoveryIPs.value,
    tokenIPs.value,
    keyIPs.value,
    enabled.value,
    mapping,
    mode.value,
  ],
  () => {
    if (!filling) {
      invalidate();
      clearSecret();
    }
  },
  { deep: true, flush: "sync" },
);
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
    () => props.state.canManageAccounts,
  ],
  () => {
    readGate.invalidate();
    loadSequence++;
    previewGate.invalidate();
    clearSecret();
    if (!uncertain.value) plan.value = null;
    if (!props.active || !allowed.value) {
      configuration.value = null;
      reading.value = false;
      if (!uncertain.value) plan.value = null;
      return;
    }
    configuration.value = null;
    reading.value = false;
    void load();
  },
  { immediate: true, flush: "sync" },
);
watch(
  () => props.active,
  () => {
    readGate.invalidate();
    loadSequence++;
    clearSecret();
    reading.value = false;
    // A hidden approval remains owned by this unchanged session. Never execute
    // automatically, discard its ID, or mint a replacement on navigation.
    if (props.active && allowed.value && !plan.value) void load();
  },
  { flush: "sync" },
);
watch(
  () => props.state.version,
  () => {
    readGate.invalidate();
    loadSequence++;
    reading.value = false;
    invalidate();
    clearSecret();
    if (props.active && !uncertain.value) void load();
  },
);
watch(
  () => props.state.jobs,
  () => {
    if (!uncertain.value || !plan.value || !current(context())) return;
    const approval = plan.value;
    const matches = props.state.jobs.filter((j) => j.planId === approval.id);
    if (matches.length !== 1) return;
    try {
      const outcome = oidcJobOutcome(approval, matches[0], true);
      if (outcome !== "unknown") {
        uncertain.value = false;
        plan.value = null;
        error.value = "";
        notice.value = outcome;
        emit("receipt", "");
        emit("refresh");
      }
    } catch {
      /* malformed or unrelated rows cannot resolve this approval */
    }
  },
);
watch(
  [() => props.state.sessionStamp, () => props.state.ownerStamp],
  () => {
    filling = true;
    Object.assign(config, emptyConfig());
    config.algorithms = ["RS256"];
    selectedProvider.value = "";
    discoveryIPs.value = tokenIPs.value = keyIPs.value = "";
    Object.assign(mapping, {
      providerId: "",
      subject: "",
      accountId: "",
      revoke: false,
    });
    enabled.value = false;
    plan.value = null;
    uncertain.value = false;
    clearSecret();
    filling = false;
    resetBaseline();
  },
  { flush: "sync" },
);
onUnmounted(() => {
  alive = false;
  readGate.invalidate();
  previewGate.invalidate();
  clearSecret();
  document.removeEventListener("focusin", focusChanged);
});
// The shared focus lease avoids moving focus after a newer user action.
if (typeof document !== "undefined")
  document.addEventListener("focusin", focusChanged);
</script>
<template>
  <div class="oidc-management">
    <section
      class="surface"
      :aria-busy="busy || reading"
      aria-labelledby="oidc-heading"
    >
      <div class="service-editor-heading" data-orb-avoid>
        <h2 id="oidc-heading" tabindex="-1">{{ t("title") }}</h2>
        <button
          v-if="allowed"
          id="oidc-refresh"
          type="button"
          :disabled="busy || reading || !!plan"
          @click="load"
        >
          {{ common("refresh") }}
        </button>
      </div>
      <p data-orb-avoid>{{ t("help") }}</p>
      <p class="caption" data-orb-avoid>{{ t("future") }}</p>
      <p v-if="!allowed" role="status">{{ t("readonly") }}</p>
      <template v-else>
        <p
          v-show="error"
          id="oidc-error"
          class="feedback danger"
          role="alert"
          data-orb-avoid
        >
          {{ uncertain ? t("unknown") : failureText }}
        </p>
        <p role="status" aria-live="polite" data-orb-avoid>
          {{
            busy || reading
              ? common("pending")
              : notice
                ? common(notice === "succeeded" ? "succeeded" : "failed")
                : ""
          }}
        </p>
        <p v-if="!configuration && !reading" role="status">{{ t("failed") }}</p>
        <template v-if="configuration">
          <p id="oidc-resolver-status" class="caption" data-orb-avoid>
            {{
              t(
                configuration.credentialResolverAvailable
                  ? "resolverPresent"
                  : "resolverAbsent",
              )
            }}
            {{ t("secretHelp") }}
          </p>
          <div class="fields">
            <div>
              <label for="oidc-mode">{{ t("title") }}</label
              ><select id="oidc-mode" v-model="mode" :disabled="locked">
                <option value="provider">{{ t("providers") }}</option>
                <option value="mapping">{{ t("mappings") }}</option>
              </select>
            </div>
          </div>
          <form novalidate @submit.prevent="preview">
            <fieldset :disabled="locked">
              <template v-if="mode === 'provider'">
                <div class="actions">
                  <div>
                    <label for="oidc-provider-select">{{
                      t("providers")
                    }}</label
                    ><select
                      id="oidc-provider-select"
                      v-model="selectedProvider"
                      @change="selectProvider"
                    >
                      <option value="">{{ t("newProvider") }}</option>
                      <option
                        v-for="provider in configuration.providers"
                        :key="provider.config.providerID"
                        :value="provider.config.providerID"
                      >
                        {{ provider.config.providerID }}
                      </option>
                    </select>
                  </div>
                  <button
                    id="oidc-new-provider"
                    type="button"
                    @click="newProvider"
                  >
                    {{ t("newProvider") }}
                  </button>
                </div>
                <section
                  v-if="savedProvider"
                  id="oidc-saved-provider-status"
                  class="technical-wrap"
                  aria-labelledby="oidc-saved-provider-heading"
                  data-orb-avoid
                >
                  <h3 id="oidc-saved-provider-heading">
                    {{ t("savedProvider") }}
                  </h3>
                  <p>
                    OpenID Connect ·
                    <code>{{ savedProvider.config.providerID }}</code> ·
                    {{ common("version") }} {{ savedProvider.revision }} ·
                    {{
                      t(
                        savedProvider.enabled
                          ? "savedEnabled"
                          : "savedDisabled",
                      )
                    }}
                    ·
                    {{
                      t(
                        savedProvider.config.clientAuth === "none"
                          ? "publicClient"
                          : "confidentialClient",
                      )
                    }}
                  </p>
                  <p
                    v-if="
                      savedProvider.enabled &&
                      savedProvider.config.clientAuth ===
                        'client_secret_basic' &&
                      !configuration.credentialResolverAvailable
                    "
                    id="oidc-saved-resolver-block"
                  >
                    {{ t("savedResolverBlock") }}
                  </p>
                  <p class="caption">{{ t("savedProviderBoundary") }}</p>
                </section>
                <p v-if="!configuration.providers.length" class="caption">
                  {{ t("emptyProviders") }}
                </p>
                <div class="fields">
                  <div>
                    <label for="oidc-provider-id">{{ t("providerID") }}</label
                    ><input
                      id="oidc-provider-id"
                      v-model="config.providerID"
                      :readonly="!!selectedProvider"
                      maxlength="48"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'providerID'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-issuer">{{ t("issuer") }}</label
                    ><input
                      id="oidc-issuer"
                      v-model="config.issuer"
                      :readonly="!!selectedProvider"
                      maxlength="2048"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'issuer'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-client-id">{{ t("clientID") }}</label
                    ><input
                      id="oidc-client-id"
                      v-model="config.clientID"
                      maxlength="512"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'clientID'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-redirect">{{ t("redirect") }}</label
                    ><input
                      id="oidc-redirect"
                      v-model="config.redirectURI"
                      readonly
                      maxlength="2048"
                      spellcheck="false"
                    />
                  </div>
                  <div>
                    <label for="oidc-authorization">{{
                      t("authorization")
                    }}</label
                    ><input
                      id="oidc-authorization"
                      v-model="config.authorizationEndpoint"
                      maxlength="2048"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'authorizationEndpoint'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-token">{{ t("token") }}</label
                    ><input
                      id="oidc-token"
                      v-model="config.tokenEndpoint"
                      maxlength="2048"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'tokenEndpoint'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-keys">{{ t("keys") }}</label
                    ><input
                      id="oidc-keys"
                      v-model="config.jwksURI"
                      maxlength="2048"
                      autocomplete="off"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'jwksURI'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-client-auth">{{ t("clientAuth") }}</label
                    ><select id="oidc-client-auth" v-model="config.clientAuth">
                      <option value="none">{{ t("publicClient") }}</option>
                      <option value="client_secret_basic">
                        {{ t("confidentialClient") }}
                      </option>
                    </select>
                  </div>
                </div>
                <p id="oidc-pin-help" class="caption">{{ t("pinHelp") }}</p>
                <div class="fields">
                  <div>
                    <label for="oidc-discovery-ips">{{
                      t("discoveryPins")
                    }}</label
                    ><code class="oidc-wrap">{{
                      discoveryEndpoint(config.issuer)
                    }}</code
                    ><textarea
                      id="oidc-discovery-ips"
                      v-model="discoveryIPs"
                      rows="3"
                      style="resize: none"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'pins'"
                      aria-describedby="oidc-pin-help oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-token-ips">{{ t("tokenPins") }}</label
                    ><textarea
                      id="oidc-token-ips"
                      v-model="tokenIPs"
                      rows="3"
                      style="resize: none"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'pins'"
                      aria-describedby="oidc-pin-help oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-key-ips">{{ t("keyPins") }}</label
                    ><textarea
                      id="oidc-key-ips"
                      v-model="keyIPs"
                      rows="3"
                      style="resize: none"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'pins'"
                      aria-describedby="oidc-pin-help oidc-error"
                    />
                  </div>
                </div>
                <fieldset id="oidc-algorithms">
                  <legend>{{ t("algorithms") }}</legend>
                  <label
                    v-for="algorithm in ['RS256', 'ES256', 'EdDSA']"
                    :key="algorithm"
                    class="check"
                    ><input
                      v-model="config.algorithms"
                      type="checkbox"
                      :value="algorithm"
                    />{{ algorithm }}</label
                  >
                </fieldset>
                <label class="check"
                  ><input
                    v-model="config.requireResponseIssuer"
                    type="checkbox"
                  />{{ t("issuerRequired") }}</label
                ><label class="check"
                  ><input
                    id="oidc-enabled"
                    v-model="enabled"
                    type="checkbox"
                  />{{ t("enabled") }}</label
                >
              </template>
              <template v-else>
                <p>{{ t("mappingHelp") }}</p>
                <div class="fields">
                  <div>
                    <label for="oidc-mapping-provider">{{
                      t("providers")
                    }}</label
                    ><select
                      id="oidc-mapping-provider"
                      v-model="mapping.providerId"
                    >
                      <option value="">—</option>
                      <option
                        v-for="provider in configuration.providers"
                        :key="provider.config.providerID"
                        :value="provider.config.providerID"
                      >
                        {{ provider.config.providerID }} ·
                        {{ provider.config.issuer }}
                      </option>
                    </select>
                  </div>
                  <div>
                    <label for="oidc-subject">{{ t("subject") }}</label
                    ><input
                      id="oidc-subject"
                      v-model="mapping.subject"
                      maxlength="255"
                      autocomplete="off"
                      autocapitalize="none"
                      spellcheck="false"
                      :aria-invalid="invalidField === 'subject'"
                      aria-describedby="oidc-error"
                    />
                  </div>
                  <div>
                    <label for="oidc-account">{{ t("account") }}</label
                    ><select
                      id="oidc-account"
                      v-model="mapping.accountId"
                      :disabled="mapping.revoke"
                      :aria-invalid="invalidField === 'accountId'"
                      aria-describedby="oidc-error"
                    >
                      <option value="">—</option>
                      <option
                        v-for="account in mappingAccounts"
                        :key="account.id"
                        :value="account.id"
                      >
                        {{ account.displayName }} · {{ account.username }} ·
                        {{ account.role }} · {{ account.id }}
                      </option>
                    </select>
                  </div>
                </div>
                <label class="check"
                  ><input v-model="mapping.revoke" type="checkbox" />{{
                    t("revoke")
                  }}</label
                >
              </template>
              <div class="fields">
                <div>
                  <label for="oidc-current-password">{{
                    common("credentialYourPassword")
                  }}</label
                  ><input
                    id="oidc-current-password"
                    v-model="password"
                    :type="showPassword ? 'text' : 'password'"
                    autocomplete="current-password"
                    maxlength="1024"
                  />
                </div>
              </div>
              <button
                type="button"
                :aria-pressed="showPassword"
                @click="showPassword = !showPassword"
              >
                {{
                  common(showPassword ? "authHidePassword" : "authShowPassword")
                }}</button
              ><button
                id="oidc-preview"
                type="button"
                class="primary"
                @click="preview"
              >
                {{ common("preview") }}
              </button>
            </fieldset>
          </form>
        </template>
      </template>
    </section>
    <ApprovalReview
      v-if="plan"
      :locale="locale"
      :busy="held"
      :uncertain="uncertain"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="plan.identityVersion"
      review-id="oidc-review"
      @execute="execute"
      @cancel="cancel"
    >
      <template #impact
        ><p class="danger" data-orb-avoid>{{ t("impact") }}</p>
        <p>{{ t("secretHelp") }}</p></template
      >
      <template #diff
        ><div v-for="side in ['before', 'after'] as const" :key="side">
          <h3>{{ common(side) }}</h3>
          <template v-if="plan.providerAfter"
            ><template
              v-if="
                side === 'before' ? plan.providerBefore : plan.providerAfter
              "
              ><dl class="oidc-values">
                <template
                  v-for="[label, value] in Object.entries(
                    (side === 'before'
                      ? plan.providerBefore
                      : plan.providerAfter)!.config,
                  )"
                  :key="label"
                  ><dt>{{ label }}</dt>
                  <dd>
                    <code>{{
                      Array.isArray(value) ? value.join(", ") : String(value)
                    }}</code>
                  </dd></template
                >
                <dt>{{ t("enabled") }}</dt>
                <dd>
                  {{
                    (side === "before"
                      ? plan.providerBefore
                      : plan.providerAfter)!.enabled
                  }}
                </dd>
                <template
                  v-for="[endpoint, ips] in Object.entries(
                    (side === 'before'
                      ? plan.providerBefore
                      : plan.providerAfter)!.pins,
                  )"
                  :key="endpoint"
                  ><dt>
                    <code>{{ endpoint }}</code>
                  </dt>
                  <dd>
                    <code>{{ ips.join(", ") }}</code>
                  </dd></template
                >
              </dl></template
            >
            <p v-else>—</p></template
          ><template v-else
            ><template
              v-if="side === 'before' ? plan.mappingBefore : plan.mappingAfter"
              ><dl class="oidc-values">
                <template
                  v-for="[label, value] in Object.entries(
                    (side === 'before'
                      ? plan.mappingBefore
                      : plan.mappingAfter)!,
                  )"
                  :key="label"
                  ><dt>{{ label }}</dt>
                  <dd>
                    <code>{{ value }}</code>
                  </dd></template
                >
              </dl></template
            >
            <p v-else>—</p></template
          >
        </div></template
      >
      <template #recovery
        ><p v-if="uncertain" class="danger">{{ t("unknown") }}</p>
        <button v-if="uncertain" type="button" @click="emit('refresh')">
          {{ common("refresh") }}
        </button></template
      >
    </ApprovalReview>
    <section
      v-if="allowed && configuration"
      class="surface"
      aria-labelledby="oidc-mappings-heading"
    >
      <h3 id="oidc-mappings-heading">{{ t("mappings") }}</h3>
      <p v-if="!configuration.mappings.length">{{ t("emptyMappings") }}</p>
      <div v-else class="table-scroll" data-orb-scroll>
        <table>
          <thead>
            <tr>
              <th>{{ t("issuer") }}</th>
              <th>{{ t("subject") }}</th>
              <th>{{ t("account") }}</th>
              <th>{{ common("status") }}</th>
              <th>{{ t("edit") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="link in mappingRows.rows" :key="link.id">
              <td>
                <code>{{ link.issuer }}</code>
              </td>
              <td>
                <code>{{ link.subject }}</code>
              </td>
              <td>
                <code>{{ link.accountId }}</code>
              </td>
              <td>
                {{
                  common(link.enabled ? "accountEnabled" : "accountDisabled")
                }}
              </td>
              <td>
                <button
                  type="button"
                  :disabled="locked"
                  @click="editMapping(link)"
                >
                  {{ t("edit") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="mappingRows.pages > 1" class="actions">
        <button
          type="button"
          :disabled="mappingRows.page <= 1 || locked"
          @click="mappingPage = mappingRows.page - 1"
        >
          {{ common("layoutPrevious") }}</button
        ><span
          >{{ mappingRows.start }}–{{ mappingRows.end }} /
          {{ mappingRows.total }}</span
        ><button
          type="button"
          :disabled="mappingRows.page >= mappingRows.pages || locked"
          @click="mappingPage = mappingRows.page + 1"
        >
          {{ common("layoutNext") }}
        </button>
      </div>
    </section>
  </div>
</template>
<style scoped>
.oidc-values {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--space-2, 8px);
}
.oidc-values dt {
  color: var(--muted);
}
.oidc-values dd {
  margin: 0 0 8px;
  min-width: 0;
  overflow-wrap: anywhere;
}
.oidc-values code,
.oidc-wrap {
  overflow-wrap: anywhere;
  white-space: normal;
}
.oidc-wrap {
  display: block;
}
</style>
