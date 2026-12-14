<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { api, APIError, type State } from "./api";
import { ProfileGate, type ProfileAccount } from "./profile-model";
import {
  credentialPayload,
  credentialOutcome,
  parseCredentialPlan,
  type CredentialDraft,
  type CredentialPlan,
} from "./account-credential-model";
import {
  confirmsAccountCancellation,
  type AccountsState,
} from "./account-access-model";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { creationScopeCopy } from "./account-scope-refresh-locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
  mode: "create" | "password";
  accounts: AccountsState | null;
  target: ProfileAccount | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  refresh: [];
  unauthorized: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const username = ref(""),
  displayName = ref(""),
  role = ref<"owner" | "viewer">("viewer"),
  scoped = ref(true),
  createDisabled = ref(false),
  serviceNames = ref<string[]>([]),
  currentPassword = ref(""),
  newPassword = ref(""),
  confirmPassword = ref(""),
  showPasswords = ref(false),
  busy = ref(false),
  uncertain = ref(""),
  sessionEnded = ref(false),
  plan = ref<CredentialPlan | null>(null),
  error = ref(""),
  notice = ref("");
// A removed name can reappear in a later catalogue. Its old selection
// is not a review of the replacement, even if the spelling matches.
const removedServices = ref<string[]>([]);
const recheckScope = computed(
  () => props.mode === "create" && removedServices.value.length > 0,
);
const gate = new ProfileGate();
let submitted: CredentialPlan | null = null;
let alive = true,
  key = "",
  clearing = false,
  uncertainEndsCurrent = false,
  focusEpoch = 0;
const held = computed(
  () =>
    !props.active ||
    sessionEnded.value ||
    props.blocked ||
    busy.value ||
    !!uncertain.value ||
    props.state.writeBlocked ||
    props.state.canManageAccounts !== true ||
    props.accounts?.canWriteCredentials !== true ||
    props.accounts.identityVersion !== props.state.identityVersion ||
    (props.mode === "password" && !props.target),
);
const locked = computed(() => held.value || !!plan.value);
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : "account_credential_failed",
  ),
);
function draft(): CredentialDraft {
  return props.mode === "password"
    ? { operation: "password", targetId: props.target?.id ?? "" }
    : {
        operation: "create",
        username: username.value,
        displayName: displayName.value,
        role: role.value,
        scoped: scoped.value,
        serviceNames: scoped.value ? [...serviceNames.value] : [],
        disabled: createDisabled.value,
      };
}
const draftKey = () =>
  JSON.stringify({
    draft: draft(),
    policy: props.accounts?.passwordPolicy?.fingerprint,
    target: props.mode === "password" ? props.target : null,
  });
function clearSecrets() {
  clearing = true;
  currentPassword.value = newPassword.value = confirmPassword.value = "";
  showPasswords.value = false;
  clearing = false;
}
function invalidate() {
  gate.invalidate();
  if (!uncertain.value && !submitted) plan.value = null;
}
watch(
  () => props.state.services.map((service) => service.name),
  (names) => {
    const removed = serviceNames.value.filter((name) => !names.includes(name));
    if (!removed.length) return;
    removedServices.value = [
      ...new Set([...removedServices.value, ...removed]),
    ];
    if (props.mode === "create") {
      invalidate();
      clearSecrets();
    }
  },
);
function clearRemovedServices() {
  if (locked.value || !recheckScope.value) return;
  serviceNames.value = serviceNames.value.filter(
    (name) => !removedServices.value.includes(name),
  );
  removedServices.value = [];
  clearSecrets();
  invalidate();
}
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error && e.message in messages.en
        ? e.message
        : "account_credential_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function focusChanged(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    owned: !!document
      .getElementById("credential-review")
      ?.contains(document.activeElement),
    epoch: focusEpoch,
  };
}
async function restoreFocus(f: ReturnType<typeof lease>, id: string) {
  await nextTick();
  if (
    alive &&
    props.active &&
    f.owned &&
    f.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function preview() {
  if (
    held.value ||
    plan.value ||
    recheckScope.value ||
    !props.accounts?.passwordPolicy
  )
    return;
  error.value = notice.value = "";
  const metadata = draft();
  let payload: ReturnType<typeof credentialPayload>;
  try {
    payload = credentialPayload(
      metadata,
      currentPassword.value,
      newPassword.value,
      confirmPassword.value,
      props.state.services.map((s) => s.name),
    );
  } catch (e) {
    report(e);
    showPasswords.value = false;
    return;
  }
  const ticket = gate.begin(
      props.state.version,
      props.state.identityVersion ?? 0,
      draftKey(),
    ),
    policy = props.accounts.passwordPolicy.fingerprint,
    target = props.target
      ? { ...props.target, serviceNames: [...props.target.serviceNames] }
      : null;
  busy.value = true;
  showPasswords.value = false;
  try {
    const value = await api<unknown>("account/credential-preview", payload);
    if (
      !alive ||
      !gate.accepts(
        ticket,
        props.state.version,
        props.state.identityVersion ?? 0,
        draftKey(),
      )
    )
      return;
    plan.value = parseCredentialPlan(
      value,
      metadata,
      target,
      ticket.version,
      ticket.identityVersion,
      policy,
    );
    key = crypto.randomUUID();
    await nextTick();
    if (props.active) document.getElementById("credential-review")?.focus();
  } catch (e) {
    if (
      alive &&
      gate.accepts(
        ticket,
        props.state.version,
        props.state.identityVersion ?? 0,
        draftKey(),
      )
    )
      report(
        e instanceof APIError && e.code === "connection_unknown"
          ? new APIError("account_credential_failed")
          : e,
      );
  } finally {
    if (alive) {
      clearSecrets();
      busy.value = false;
    }
  }
}
const discardLabel: Record<Locale, string> = {
  "zh-Hans": "放弃未提交修改",
  "zh-Hant": "放棄未提交的變更",
  "lzh-Hant": "棄未呈之改",
  en: "Discard unsubmitted changes",
  fr: "Abandonner les modifications non soumises",
  eo: "Forĵeti nesenditajn ŝanĝojn",
};
const canDiscardCreation = computed(
  () =>
    props.mode === "create" &&
    !locked.value &&
    (!!username.value ||
      !!displayName.value ||
      role.value !== "viewer" ||
      !scoped.value ||
      createDisabled.value ||
      serviceNames.value.length > 0 ||
      removedServices.value.length > 0 ||
      !!currentPassword.value ||
      !!newPassword.value ||
      !!confirmPassword.value ||
      showPasswords.value),
);
// This is a local draft reset only, never a substitute for cancelling a review.
async function discardCreation(event: MouseEvent) {
  const button = document.getElementById("credential-discard-creation");
  if (
    !alive ||
    !button ||
    event.target !== button ||
    !canDiscardCreation.value ||
    submitted
  )
    return;
  const focus = { owned: document.activeElement === button, epoch: focusEpoch };
  invalidate();
  key = "";
  error.value = "";
  resetCreationDraft();
  await restoreFocus(focus, "credential-username");
}
function resetCreationDraft() {
  username.value = displayName.value = "";
  role.value = "viewer";
  scoped.value = true;
  createDisabled.value = false;
  serviceNames.value = [];
  removedServices.value = [];
  clearSecrets();
}
function settle(result: "succeeded" | "failed", endsCurrent: boolean) {
  const completedCreation =
    submitted?.operation === "identity.create" && result === "succeeded";
  submitted = null;
  uncertain.value = "";
  uncertainEndsCurrent = false;
  plan.value = null;
  error.value = "";
  notice.value = result;
  if (completedCreation) resetCreationDraft();
  const reauthenticate = result === "succeeded" && endsCurrent;
  if (reauthenticate) sessionEnded.value = true;
  emit("receipt", "");
  if (reauthenticate) emit("unauthorized");
  return reauthenticate;
}
function recordUncertain(id: string, endsCurrent: boolean, code: string) {
  // A refresh can receive the exact original job while execute is pending.
  const observed = submitted
    ? credentialOutcome(submitted, props.state.jobs)
    : "unknown";
  if (observed !== "unknown") return settle(observed, endsCurrent);
  uncertainEndsCurrent = endsCurrent;
  uncertain.value = id;
  error.value = code;
  return false;
}
async function execute() {
  if (held.value || !plan.value) return;
  const approval = plan.value,
    focus = lease(),
    endsCurrent =
      approval.operation === "identity.password" &&
      approval.after.id === approval.actor;
  let completed = false;
  submitted = approval;
  busy.value = true;
  error.value = "";
  emit("receipt", approval.id);
  try {
    const job = await api<unknown>("account/credential-execute", {
      planId: approval.id,
      key,
      confirm: true,
    });
    if (!alive) return;
    const result = credentialOutcome(approval, [job]);
    if (result === "unknown") {
      if (recordUncertain(approval.id, endsCurrent, "outcome_unknown")) return;
    } else {
      completed = true;
      if (settle(result, endsCurrent)) return;
    }
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    ) {
      if (recordUncertain(approval.id, endsCurrent, error.value)) return;
    } else {
      submitted = null;
      plan.value = null;
      emit("receipt", "");
    }
    emit("refresh");
  } finally {
    if (alive) {
      clearSecrets();
      busy.value = false;
      if (completed && !sessionEnded.value)
        await restoreFocus(focus, "credential-heading");
    }
  }
}
async function cancel() {
  if (held.value || !plan.value) return;
  const focus = lease(),
    approval = plan.value;
  const { sessionStamp, ownerStamp } = props.state;
  const sameReview = () =>
    alive &&
    props.state.canManageAccounts === true &&
    props.state.sessionStamp === sessionStamp &&
    props.state.ownerStamp === ownerStamp &&
    plan.value === approval;
  let completed = false;
  busy.value = true;
  error.value = "";
  try {
    const reply = await api<unknown>("account/credential-cancel", {
      planId: approval.id,
    });
    if (!sameReview()) return;
    if (!confirmsAccountCancellation(reply))
      throw new APIError("connection_unknown");
    plan.value = null;
    completed = true;
  } catch (e) {
    if (!sameReview()) return;
    if (e instanceof APIError && e.code === "plan_missing") {
      plan.value = null;
      completed = true;
    } else report(e);
  } finally {
    if (alive) {
      clearSecrets();
      busy.value = false;
      if (completed)
        await restoreFocus(
          focus,
          props.mode === "create"
            ? "credential-username"
            : "credential-new-password",
        );
    }
  }
}
watch(
  [busy, uncertain, plan],
  () => emit("mutation-state", busy.value, !!uncertain.value, !!plan.value),
  { immediate: true },
);
watch(
  [currentPassword, newPassword, confirmPassword],
  () => {
    if (!clearing) invalidate();
  },
  { flush: "sync" },
);
watch(
  [username, displayName, role, scoped, serviceNames, createDisabled],
  invalidate,
  {
    deep: true,
  },
);
watch(
  [
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.target?.revision,
    () => props.accounts?.passwordPolicy?.fingerprint,
  ],
  () => {
    invalidate();
    clearSecrets();
  },
);
watch([() => props.mode, () => props.target?.id], () => {
  invalidate();
  clearSecrets();
  error.value = notice.value = "";
});
watch(
  () => props.active,
  (active) => {
    if (!active) {
      clearSecrets();
      invalidate();
    }
  },
);
watch(
  () => props.state.jobs,
  () => {
    if (!uncertain.value || !submitted) return;
    const result = credentialOutcome(submitted, props.state.jobs);
    if (result !== "unknown" && !settle(result, uncertainEndsCurrent))
      emit("refresh");
  },
);
onMounted(() => document.addEventListener("focusin", focusChanged));
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  clearSecrets();
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <div>
    <section class="surface" v-if="accounts?.canWriteCredentials">
      <h2 id="credential-heading" tabindex="-1">
        {{ t(mode === "create" ? "accountCreate" : "accountPasswordChange") }}
      </h2>
      <p>{{ t("credentialSecretHelp") }}</p>
      <p v-if="mode === 'password' && target">
        {{ target.displayName }} · <code>{{ target.username }}</code>
      </p>
      <p v-if="error" class="feedback danger" role="alert">{{ errorText }}</p>
      <p role="status" aria-live="polite">
        {{
          busy
            ? t("pending")
            : notice
              ? t(notice in messages.en ? (notice as MessageKey) : "unknown")
              : ""
        }}
      </p>
      <details v-if="accounts.passwordPolicy">
        <summary>{{ t("credentialPolicyReady") }}</summary>
        <p>
          {{ accounts.passwordPolicy.source }} ·
          {{ accounts.passwordPolicy.license }}
        </p>
        <code>{{ accounts.passwordPolicy.fingerprint }}</code>
        <p class="caption">{{ t("credentialPolicyDeclaration") }}</p>
      </details>
      <form novalidate @submit.prevent="preview">
        <fieldset :disabled="locked">
          <div class="fields">
            <template v-if="mode === 'create'">
              <div>
                <label for="credential-username">{{ t("authUsername") }}</label
                ><input
                  id="credential-username"
                  v-model="username"
                  autocomplete="off"
                  autocapitalize="none"
                  spellcheck="false"
                  maxlength="48"
                />
                <p class="caption">{{ t("credentialUsernameHelp") }}</p>
              </div>
              <div>
                <label for="credential-display-name">{{
                  t("profileDisplayName")
                }}</label
                ><input
                  id="credential-display-name"
                  v-model="displayName"
                  maxlength="160"
                />
              </div>
              <div>
                <label for="credential-role">{{ t("accountRole") }}</label
                ><select id="credential-role" v-model="role">
                  <option value="viewer">{{ t("accountViewer") }}</option>
                  <option value="owner">{{ t("accountOwner") }}</option>
                </select>
                <label class="check">
                  <input
                    id="credential-create-disabled"
                    v-model="createDisabled"
                    type="checkbox"
                  />
                  {{ t("credentialCreateDisabled") }}
                </label>
              </div>
              <div>
                <div v-if="recheckScope" role="status">
                  <p>{{ creationScopeCopy[locale].changed }}</p>
                  <button
                    type="button"
                    id="credential-clear-removed"
                    @click="clearRemovedServices"
                  >
                    {{ creationScopeCopy[locale].clear }}
                  </button>
                </div>
                <label class="check"
                  ><input
                    v-model="scoped"
                    :disabled="recheckScope"
                    type="checkbox"
                  />{{ t("credentialScoped") }}</label
                ><label
                  v-if="scoped && !recheckScope"
                  for="credential-services"
                  >{{ t("accountAccessScope") }}</label
                ><select
                  v-if="scoped && !recheckScope"
                  id="credential-services"
                  v-model="serviceNames"
                  multiple
                  :size="Math.min(4, Math.max(1, state.services.length))"
                >
                  <option
                    v-for="service in state.services"
                    :key="service.name"
                    :value="service.name"
                  >
                    {{ service.name }}
                  </option>
                </select>
                <p class="caption">{{ t("credentialScopeHelp") }}</p>
              </div>
            </template>
            <div>
              <label for="credential-new-password">{{
                t("credentialNewPassword")
              }}</label
              ><input
                id="credential-new-password"
                v-model="newPassword"
                :type="showPasswords ? 'text' : 'password'"
                autocomplete="new-password"
                maxlength="1024"
              />
              <p class="caption">{{ t("credentialPasswordHelp") }}</p>
            </div>
            <div>
              <label for="credential-confirm-password">{{
                t("credentialConfirmPassword")
              }}</label
              ><input
                id="credential-confirm-password"
                v-model="confirmPassword"
                :type="showPasswords ? 'text' : 'password'"
                autocomplete="new-password"
                maxlength="1024"
              />
            </div>
            <div>
              <label for="credential-current-password">{{
                t("credentialYourPassword")
              }}</label
              ><input
                id="credential-current-password"
                v-model="currentPassword"
                :type="showPasswords ? 'text' : 'password'"
                autocomplete="current-password"
                maxlength="1024"
              />
            </div>
          </div>
          <label class="check"
            ><input v-model="showPasswords" type="checkbox" />{{
              t("authShowPassword")
            }}</label
          ><button class="primary" :disabled="recheckScope">
            {{ t("preview") }}
          </button>
        </fieldset>
        <button
          v-if="canDiscardCreation"
          id="credential-discard-creation"
          type="button"
          class="secondary"
          @click="discardCreation"
        >
          {{ discardLabel[locale] }}
        </button>
      </form>
    </section>
    <ApprovalReview
      v-if="plan"
      :locale="locale"
      :busy="held"
      :uncertain="!!uncertain"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="plan.identityVersion"
      review-id="credential-review"
      @execute="execute"
      @cancel="cancel"
    >
      <template #impact
        ><p class="danger">
          {{
            t(
              plan.operation === "identity.create"
                ? "credentialCreateImpact"
                : "credentialPasswordImpact",
            )
          }}
        </p>
        <p
          v-if="plan.after.role === 'owner' && !plan.after.scoped"
          class="danger"
        >
          {{ t("credentialGlobalOwnerWarning") }}
        </p></template
      >
      <template #diff
        ><div>
          <h3>{{ t("before") }}</h3>
          <p>
            {{
              plan.before ? plan.before.displayName : t("credentialNoAccount")
            }}
          </p>
          <code v-if="plan.before">{{ plan.before.username }}</code>
        </div>
        <div>
          <h3>{{ t("after") }}</h3>
          <p>
            {{ plan.after.displayName }} ·
            <code>{{ plan.after.username }}</code>
          </p>
          <p>
            {{
              t(plan.after.role === "owner" ? "accountOwner" : "accountViewer")
            }}
            ·
            {{ t(plan.after.disabled ? "accountDisabled" : "accountEnabled") }}
          </p>
          <p>
            {{
              plan.after.role === "owner" && !plan.after.scoped
                ? t("accountAccessAllServices")
                : plan.after.serviceNames.join(", ") ||
                  t("accountAccessNoServices")
            }}
          </p>
          <p>{{ t("credentialSecretHidden") }}</p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("credentialUnknownHelp") }}</p></template
      >
    </ApprovalReview>
  </div>
</template>
