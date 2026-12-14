<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { api, APIError, type State } from "./api";
import { ReadEpoch } from "./request-gate";
import { ProfileGate, type ProfileAccount } from "./profile-model";
import {
  confirmsAccountCancellation,
  scopePayload,
  accessEditReceipt,
  type AccessEditReceipt,
  parseScopePlan,
  type ScopePlan,
  accessPayload,
  parseAccessPlan,
  parseAccountsState,
  type AccountsState,
  type AccessPlan,
} from "./account-access-model";
import ApprovalReview from "./ApprovalReview.vue";
import AccountCredentialView from "./AccountCredentialView.vue";
import { accountEditReceiptCopy } from "./account-edit-receipt-locales";
import {
  accountScopeRefreshCopy,
  creationScopeCopy,
} from "./account-scope-refresh-locales";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  refresh: [];
  unauthorized: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const receiptCopy = computed(() => accountEditReceiptCopy[props.locale]);
const scopeCopy = computed(() => accountScopeRefreshCopy[props.locale]);
const data = ref<AccountsState | null>(null),
  selected = ref(""),
  role = ref<"owner" | "viewer">("viewer"),
  disabled = ref(false),
  password = ref(""),
  showPassword = ref(false),
  busy = ref(false),
  reading = ref(false),
  listUnavailable = ref(false),
  newerRows = ref<ProfileAccount[] | null>(null),
  error = ref(""),
  notice = ref(""),
  scopeRebased = ref(false),
  auditReceipt = ref(""),
  copyResult = ref<"" | "copied" | "manual">(""),
  plan = ref<AccessPlan | ScopePlan | null>(null),
  uncertain = ref("");
const editMode = ref<"access" | "scope" | "create" | "password">("access");
const scoped = ref(false),
  serviceNames = ref<string[]>([]);
const removedServices = ref<string[]>([]);
const needsScopeReview = computed(
  () =>
    editMode.value === "scope" &&
    scoped.value &&
    removedServices.value.length > 0,
);
const credentialPending = ref(false),
  credentialUnknown = ref(false),
  credentialAwaiting = ref(false);
function credentialState(
  pending: boolean,
  unknown: boolean,
  awaiting: boolean,
) {
  credentialPending.value = pending;
  credentialUnknown.value = unknown;
  credentialAwaiting.value = awaiting;
}
// A row or editor switch is not a substitute for cancelling an approval.
const reviewOpen = computed(() => !!plan.value || credentialAwaiting.value);
function openAuthority(mode: "access" | "scope") {
  if (held.value || reviewOpen.value) return;
  editMode.value = mode;
  password.value = "";
  showPassword.value = false;
}
async function openCredential(mode: "create" | "password") {
  if (held.value || reviewOpen.value || !data.value?.canWriteCredentials)
    return;
  invalidate();
  password.value = "";
  showPassword.value = false;
  editMode.value = mode;
  await nextTick();
  if (props.active && editMode.value === mode)
    document.getElementById("credential-heading")?.focus();
}
const current = computed(() =>
  data.value?.accounts.find((a) => a.id === selected.value),
);
const readGate = new ReadEpoch(),
  previewGate = new ProfileGate();
let alive = true,
  submitted = false,
  key = "",
  focusEpoch = 0,
  managementEpoch = 0,
  newestListVersion = 0;
const draftKey = () =>
  JSON.stringify([
    selected.value,
    editMode.value,
    role.value,
    disabled.value,
    scoped.value,
    serviceNames.value,
  ]);
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    credentialPending.value ||
    credentialUnknown.value ||
    busy.value ||
    reading.value ||
    listUnavailable.value ||
    !!uncertain.value ||
    props.state.writeBlocked ||
    props.state.canManageAccounts !== true ||
    !current.value ||
    data.value?.identityVersion !== props.state.identityVersion,
);
const errorText = computed(() =>
  error.value === "identity_unchanged"
    ? scopeCopy.value.unchanged
    : t(
        error.value in messages.en
          ? (error.value as MessageKey)
          : "account_access_failed",
      ),
);
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error && e.message in messages.en
        ? e.message
        : "account_access_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function invalidate() {
  previewGate.invalidate();
  if (!uncertain.value && !submitted) plan.value = null;
}
function focusChanged(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function focusLease() {
  return {
    owned: !!document
      .getElementById("access-review")
      ?.contains(document.activeElement),
    epoch: focusEpoch,
  };
}
async function restoreFocus(lease: ReturnType<typeof focusLease>, id: string) {
  await nextTick();
  if (
    alive &&
    props.active &&
    lease.owned &&
    lease.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
function sameNames(left: string[], right: string[]) {
  return (
    left.length === right.length && left.every((name, i) => name === right[i])
  );
}
function missingNames(names: string[]) {
  const available = new Set(props.state.services.map((s) => s.name));
  return names.filter((name) => !available.has(name));
}
// A service which disappears and later returns under the same name is not
// a selection the operator has made again. Retain that fact for this draft.
watch(
  () => props.state.services.map((s) => s.name),
  () => {
    const missing = missingNames(serviceNames.value);
    if (!missing.length) return;
    removedServices.value = [
      ...new Set([...removedServices.value, ...missing]),
    ];
    if (needsScopeReview.value) {
      password.value = "";
      showPassword.value = false;
      invalidate();
    }
  },
  { flush: "sync" },
);
const clearRemoved = computed(() => {
  const displayed = removedServices.value;
  return () => {
    if (
      displayed !== removedServices.value ||
      held.value ||
      plan.value ||
      !needsScopeReview.value
    )
      return;
    serviceNames.value = serviceNames.value.filter(
      (name) => !displayed.includes(name),
    );
    removedServices.value = [];
    password.value = "";
    showPassword.value = false;
    invalidate();
  };
});
function syncAuthorityDraft(a: ProfileAccount) {
  role.value = a.role;
  disabled.value = a.disabled;
  scoped.value = a.scoped;
  serviceNames.value = [...a.serviceNames];
  removedServices.value = missingNames(serviceNames.value);
  password.value = "";
  showPassword.value = false;
}
function draftDiffers(a: ProfileAccount) {
  return (
    role.value !== a.role ||
    disabled.value !== a.disabled ||
    scoped.value !== a.scoped ||
    !sameNames(serviceNames.value, a.serviceNames)
  );
}
function choose(a: ProfileAccount) {
  if (
    reviewOpen.value ||
    busy.value ||
    uncertain.value ||
    credentialPending.value ||
    credentialUnknown.value
  )
    return;
  editMode.value = "access";
  selected.value = a.id;
  syncAuthorityDraft(a);
  scopeRebased.value = false;
  error.value = notice.value = auditReceipt.value = "";
  invalidate();
}
function chooseVisible(a: ProfileAccount) {
  if (held.value || !data.value?.accounts.includes(a)) return;
  choose(a);
}
async function read() {
  if (!props.active || props.state.canManageAccounts !== true) return;
  const request = readGate.begin();
  const session = props.state.sessionStamp;
  const owner = props.state.ownerStamp;
  const currentRead = () =>
    alive &&
    props.active &&
    props.state.canManageAccounts === true &&
    session === props.state.sessionStamp &&
    owner === props.state.ownerStamp &&
    readGate.accepts(request);
  reading.value = true;
  newerRows.value = null;
  if (!uncertain.value) error.value = "";
  try {
    const value = parseAccountsState(await api<unknown>("account/list"));
    if (!currentRead()) return;
    // A second old reply matching a lagging workspace is still stale.
    if (!value.accounts.length || value.identityVersion < newestListVersion)
      throw new Error("account_access_failed");
    newestListVersion = value.identityVersion;
    // A completed edit may return its newer list before the global refresh.
    // Show it read-only, without replacing the draft's comparison baseline.
    if (value.identityVersion > (props.state.identityVersion ?? 0))
      newerRows.value = value.accounts;
    if (value.identityVersion !== props.state.identityVersion)
      throw new Error("account_access_failed");
    listUnavailable.value = false;
    const previous = current.value;
    data.value = value;
    const chosen = value.accounts.find((a) => a.id === selected.value);
    if (!chosen && value.accounts[0]) choose(value.accounts[0]);
    else if (
      chosen &&
      previous &&
      (chosen.role !== previous.role ||
        chosen.disabled !== previous.disabled ||
        chosen.scoped !== previous.scoped ||
        !sameNames(chosen.serviceNames, previous.serviceNames))
    ) {
      if (draftDiffers(previous) && !submitted && !uncertain.value)
        scopeRebased.value = true;
      syncAuthorityDraft(chosen);
      invalidate();
    }
  } catch (e) {
    if (currentRead()) {
      // Keep the non-secret draft for a matching reread, not as evidence
      // that the old list or its pending approval is still current.
      listUnavailable.value = true;
      password.value = "";
      showPassword.value = false;
      invalidate();
      report(e);
    }
  } finally {
    if (alive && readGate.accepts(request)) reading.value = false;
  }
}
async function refresh() {
  emit("refresh");
  await read();
}
async function preview() {
  if (
    held.value ||
    reviewOpen.value ||
    !current.value ||
    needsScopeReview.value
  )
    return;
  error.value = notice.value = auditReceipt.value = "";
  let payload:
    | ReturnType<typeof accessPayload>
    | ReturnType<typeof scopePayload>;
  try {
    payload =
      editMode.value === "scope"
        ? scopePayload(
            selected.value,
            scoped.value,
            scoped.value ? serviceNames.value : [],
            password.value,
            props.state.services.map((s) => s.name),
          )
        : accessPayload(
            selected.value,
            role.value,
            disabled.value,
            password.value,
          );
    if (
      payload.operation === "access"
        ? current.value.role === payload.role &&
          current.value.disabled === payload.disabled
        : current.value.scoped === payload.scoped &&
          sameNames(current.value.serviceNames, payload.serviceNames)
    ) {
      error.value = "identity_unchanged";
      password.value = "";
      showPassword.value = false;
      return;
    }
    scopeRebased.value = false;
  } catch (e) {
    report(e);
    return;
  }
  const before = current.value,
    request = previewGate.begin(
      props.state.version,
      props.state.identityVersion ?? 0,
      draftKey(),
    );
  busy.value = true;
  showPassword.value = false;
  try {
    const value = await api<unknown>(
      `account/${payload.operation}-preview`,
      payload,
    );
    if (
      !alive ||
      !previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        draftKey(),
      )
    )
      return;
    plan.value =
      payload.operation === "scope"
        ? parseScopePlan(
            value,
            before,
            payload.scoped,
            payload.serviceNames,
            request.version,
            request.identityVersion,
          )
        : parseAccessPlan(
            value,
            before,
            payload.role,
            payload.disabled,
            request.version,
            request.identityVersion,
          );
    key = crypto.randomUUID();
    await nextTick();
    if (props.active) document.getElementById("access-review")?.focus();
  } catch (e) {
    if (
      alive &&
      previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        draftKey(),
      )
    )
      report(
        e instanceof APIError && e.code === "connection_unknown"
          ? new APIError("account_access_failed")
          : e,
      );
  } finally {
    if (alive) {
      password.value = "";
      showPassword.value = false;
      busy.value = false;
    }
  }
}
async function copyRecentJob() {
  const receipt = auditReceipt.value;
  if (!receipt || !props.active || !props.state.canManageAccounts) return;
  copyResult.value = "";
  let result: "copied" | "manual" = "manual";
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(receipt);
      result = "copied";
    }
  } catch {
    // Keep the visible ID selectable when clipboard permission is unavailable.
  }
  if (alive && props.active && auditReceipt.value === receipt)
    copyResult.value = result;
}
watch(auditReceipt, () => (copyResult.value = ""), { flush: "sync" });
async function settleAccessEdit(
  approval: AccessPlan | ScopePlan,
  receipt: AccessEditReceipt,
) {
  uncertain.value = "";
  plan.value = null;
  error.value = "";
  notice.value = receipt.status;
  auditReceipt.value = receipt.id;
  emit("receipt", "");
  if (receipt.status === "succeeded" && approval.after.id === approval.actor) {
    emit("unauthorized");
    return true;
  }
  await read();
  const a = data.value?.accounts.find((a) => a.id === selected.value);
  if (
    alive &&
    a &&
    !listUnavailable.value &&
    data.value?.identityVersion === props.state.identityVersion
  ) {
    syncAuthorityDraft(a);
  }
  return false;
}
function holdUnknown(approval: AccessPlan | ScopePlan, code: string) {
  // The matching job may already be present before the execute reply fails.
  const receipt = accessEditReceipt(approval, props.state.jobs);
  if (receipt) return settleAccessEdit(approval, receipt);
  uncertain.value = approval.id;
  error.value = code;
  return Promise.resolve(false);
}
function managementLease() {
  const { sessionStamp, ownerStamp } = props.state;
  const epoch = managementEpoch;
  return () =>
    alive &&
    props.state.canManageAccounts === true &&
    managementEpoch === epoch &&
    props.state.sessionStamp === sessionStamp &&
    props.state.ownerStamp === ownerStamp;
}
async function execute() {
  if (held.value || !plan.value || needsScopeReview.value) return;
  const approval = plan.value,
    lease = focusLease(),
    currentManagement = managementLease();
  let completed = false;
  busy.value = true;
  submitted = true;
  error.value = "";
  emit("receipt", approval.id);
  try {
    const job = await api<unknown>(
      `account/${approval.operation === "identity.scope" ? "scope" : "access"}-execute`,
      { planId: approval.id, key, confirm: true },
    );
    if (!currentManagement()) return;
    const receipt = accessEditReceipt(approval, [job]);
    if (receipt) {
      completed = true;
      if (await settleAccessEdit(approval, receipt)) return;
    } else if (await holdUnknown(approval, "outcome_unknown")) return;
    if (currentManagement()) emit("refresh");
  } catch (e) {
    if (!currentManagement()) return;
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    ) {
      if (await holdUnknown(approval, error.value)) return;
    } else {
      plan.value = null;
      emit("receipt", "");
    }
    if (currentManagement()) emit("refresh");
  } finally {
    submitted = false;
    if (alive) {
      busy.value = false;
      if (completed && currentManagement())
        await restoreFocus(lease, "access-heading");
    }
  }
}
async function cancel() {
  if (
    !props.active ||
    !props.state.canManageAccounts ||
    props.blocked ||
    busy.value ||
    !plan.value ||
    uncertain.value
  )
    return;
  const lease = focusLease(),
    currentManagement = managementLease(),
    returnTarget =
      plan.value.operation === "identity.scope"
        ? "access-scoped"
        : "access-role";
  const approval = plan.value;
  const sameReview = () => currentManagement() && plan.value === approval;
  let completed = false;
  busy.value = true;
  error.value = "";
  try {
    const reply = await api<unknown>(
      `account/${approval.operation === "identity.scope" ? "scope" : "access"}-cancel`,
      { planId: approval.id },
    );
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
      busy.value = false;
      if (completed && currentManagement())
        await restoreFocus(lease, returnTarget);
    }
  }
}
watch(
  [
    busy,
    uncertain,
    plan,
    credentialPending,
    credentialUnknown,
    credentialAwaiting,
  ],
  () =>
    emit(
      "mutation-state",
      busy.value || credentialPending.value,
      !!uncertain.value || credentialUnknown.value,
      !!plan.value || credentialAwaiting.value,
    ),
  { immediate: true },
);
watch([selected, role, disabled, scoped, serviceNames, editMode], invalidate, {
  deep: true,
});
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.canManageAccounts,
  ],
  () => {
    managementEpoch++;
    newestListVersion = 0;
    readGate.invalidate();
    previewGate.invalidate();
    if (submitted || uncertain.value) emit("receipt", "");
    data.value = null;
    listUnavailable.value = false;
    newerRows.value = null;
    selected.value = "";
    serviceNames.value = [];
    removedServices.value = [];
    editMode.value = "access";
    plan.value = null;
    password.value = "";
    showPassword.value = false;
    uncertain.value = error.value = notice.value = auditReceipt.value = "";
    scopeRebased.value = false;
    reading.value = false;
    if (props.active && props.state.canManageAccounts) void read();
  },
);
watch([() => props.state.version, () => props.state.identityVersion], () => {
  invalidate();
  password.value = "";
  showPassword.value = false;
  if (props.active) void read();
});
watch(
  () => props.active,
  (active) => {
    if (!active) {
      readGate.invalidate();
      reading.value = false;
      password.value = "";
      showPassword.value = false;
      invalidate();
    } else void read();
  },
);
watch(
  () => props.state.jobs,
  () => {
    if (!plan.value || !uncertain.value || !props.state.canManageAccounts)
      return;
    const receipt = accessEditReceipt(plan.value, props.state.jobs);
    if (receipt) void settleAccessEdit(plan.value, receipt);
  },
);
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  if (props.active) void read();
});
onUnmounted(() => {
  alive = false;
  readGate.invalidate();
  previewGate.invalidate();
  password.value = "";
  showPassword.value = false;
  data.value = null;
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <div>
    <section v-if="state.canManageAccounts" class="surface">
      <h2 id="access-heading" tabindex="-1">{{ t("accounts") }}</h2>
      <p>{{ t("accountAccessIntro") }}</p>
      <div class="actions">
        <button
          :disabled="held || reviewOpen || !data?.canWriteCredentials"
          @click="openCredential('create')"
        >
          {{ t("accountCreate") }}</button
        ><button
          :disabled="held || reviewOpen || !data?.canWriteCredentials"
          @click="openCredential('password')"
        >
          {{ t("accountPasswordChange") }}</button
        ><button
          v-if="editMode === 'create' || editMode === 'password'"
          :disabled="held || reviewOpen"
          @click="openAuthority('access')"
        >
          {{ t("accountAccessEdit") }}
        </button>
      </div>
      <p v-if="data && !data.canWriteCredentials" class="caption">
        {{ t("credentialPolicyMissing") }}
      </p>
      <p v-if="scopeRebased" class="feedback" role="status">
        {{ scopeCopy.rebased }}
      </p>
      <p v-if="error" class="feedback danger" role="alert">{{ errorText }}</p>
      <p role="status" aria-live="polite">
        {{
          reading
            ? t("pending")
            : notice
              ? t(notice in messages.en ? (notice as MessageKey) : "unknown")
              : ""
        }}
      </p>
      <div v-if="auditReceipt">
        <p class="caption technical-wrap">
          {{ t("jobId") }}:
          <code id="access-audit-receipt">{{ auditReceipt }}</code>
        </p>
        <p id="access-recent-job-help" class="caption">
          {{ receiptCopy.hint }}
        </p>
        <button
          id="access-copy-recent-job"
          type="button"
          aria-describedby="access-recent-job-help"
          @click="copyRecentJob"
        >
          {{ receiptCopy.copy }}
        </button>
        <p class="caption" role="status" aria-live="polite">
          {{ copyResult ? receiptCopy[copyResult] : "" }}
        </p>
      </div>
      <button :disabled="busy || reading" @click="refresh">
        {{ t("refresh") }}
      </button>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("authUsername") }}</th>
              <th>{{ t("profileDisplayName") }}</th>
              <th>{{ t("accountRole") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("accountAccessScope") }}</th>
              <th>{{ t("accountAccessEdit") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in newerRows ?? data?.accounts ?? []" :key="a.id">
              <td>
                <code>{{ a.username }}</code>
              </td>
              <td>{{ a.displayName }}</td>
              <td>
                {{ t(a.role === "owner" ? "accountOwner" : "accountViewer") }}
              </td>
              <td>
                {{ t(a.disabled ? "accountDisabled" : "accountEnabled") }}
              </td>
              <td>
                {{
                  a.role === "owner" && !a.scoped
                    ? t("accountAccessAllServices")
                    : a.serviceNames.join(", ") || t("accountAccessNoServices")
                }}
              </td>
              <td>
                <button
                  :disabled="reviewOpen || held"
                  :aria-pressed="selected === a.id"
                  @click="chooseVisible(a)"
                >
                  {{ t("accountAccessEdit") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div
        v-if="current && (editMode === 'access' || editMode === 'scope')"
        class="actions"
      >
        <button
          :disabled="held || !!plan"
          :aria-pressed="editMode === 'access'"
          @click="openAuthority('access')"
        >
          {{ t("accountAccessEdit") }}
        </button>
        <button
          :disabled="held || !!plan"
          :aria-pressed="editMode === 'scope'"
          @click="openAuthority('scope')"
        >
          {{ t("accountScopeEdit") }}
        </button>
      </div>
      <form
        v-if="current && (editMode === 'access' || editMode === 'scope')"
        novalidate
        @submit.prevent="preview"
      >
        <h3>
          {{ current.displayName }} · <code>{{ current.username }}</code>
        </h3>
        <fieldset :disabled="held || !!plan">
          <template v-if="editMode === 'access'">
            <label for="access-role">{{ t("accountRole") }}</label
            ><select id="access-role" v-model="role" :disabled="held">
              <option value="owner">{{ t("accountOwner") }}</option>
              <option value="viewer">{{ t("accountViewer") }}</option>
            </select>
            <label class="check"
              ><input v-model="disabled" type="checkbox" :disabled="held" />{{
                t("accountDisabled")
              }}</label
            >
          </template>
          <template v-else>
            <div v-if="needsScopeReview && !plan" role="status">
              <p>{{ scopeCopy.removed }}</p>
              <p class="technical-wrap">
                <bdi>{{ removedServices.join(", ") }}</bdi>
              </p>
              <button
                id="access-clear-removed"
                type="button"
                :disabled="held"
                :onClick="clearRemoved"
              >
                {{ creationScopeCopy[locale].clear }}
              </button>
            </div>
            <label class="check"
              ><input
                id="access-scoped"
                v-model="scoped"
                type="checkbox"
                :disabled="needsScopeReview"
              />{{ t("credentialScoped") }}</label
            >
            <label v-if="scoped && !needsScopeReview" for="access-services">{{
              t("accountAccessScope")
            }}</label>
            <select
              v-if="scoped && !needsScopeReview"
              id="access-services"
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
            <p v-if="!scoped" class="caption">
              {{
                t(
                  current.role === "owner"
                    ? "accountAccessAllServices"
                    : "accountAccessNoServices",
                )
              }}
            </p>
          </template>
          <label for="access-password">{{ t("profileCurrentPassword") }}</label
          ><input
            id="access-password"
            v-model="password"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="current-password"
            :disabled="held || needsScopeReview"
            maxlength="1024"
          />
          <label class="check"
            ><input v-model="showPassword" type="checkbox" :disabled="held" />{{
              t("authShowPassword")
            }}</label
          >
          <button
            class="primary"
            :disabled="held || !!plan || needsScopeReview"
          >
            {{ t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <AccountCredentialView
      :active="active && (editMode === 'create' || editMode === 'password')"
      v-show="editMode === 'create' || editMode === 'password'"
      :mode="editMode === 'password' ? 'password' : 'create'"
      :accounts="listUnavailable ? null : data"
      :target="current ?? null"
      :locale="locale"
      :state="state"
      :blocked="blocked || busy || !!uncertain || reading || listUnavailable"
      @mutation-state="credentialState"
      @receipt="emit('receipt', $event)"
      @refresh="refresh"
      @unauthorized="emit('unauthorized')"
    />
    <ApprovalReview
      v-if="plan && state.canManageAccounts"
      :locale="locale"
      :busy="held"
      :uncertain="!!uncertain"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="plan.identityVersion"
      review-id="access-review"
      @execute="execute"
      @cancel="cancel"
    >
      <template #impact
        ><p class="danger">{{ t("accountAccessImpact") }}</p>
        <p>
          {{ plan.before.displayName }} ·
          <code>{{ plan.before.username }}</code>
        </p></template
      >
      <template #diff
        ><div>
          <h3>{{ t("before") }}</h3>
          <p>
            {{
              t(plan.before.role === "owner" ? "accountOwner" : "accountViewer")
            }}
            ·
            {{ t(plan.before.disabled ? "accountDisabled" : "accountEnabled") }}
          </p>
          <p>
            {{ t("accountAccessScope") }}:
            {{
              t(
                plan.before.scoped
                  ? "credentialScoped"
                  : plan.before.role === "owner"
                    ? "accountAccessAllServices"
                    : "accountAccessNoServices",
              )
            }}
          </p>
          <p>
            {{
              plan.before.role === "owner" && !plan.before.scoped
                ? t("accountAccessAllServices")
                : plan.before.serviceNames.join(", ") ||
                  t("accountAccessNoServices")
            }}
          </p>
        </div>
        <div>
          <h3>{{ t("after") }}</h3>
          <p>
            {{
              t(plan.after.role === "owner" ? "accountOwner" : "accountViewer")
            }}
            ·
            {{ t(plan.after.disabled ? "accountDisabled" : "accountEnabled") }}
          </p>
          <p>
            {{ t("accountAccessScope") }}:
            {{
              t(
                plan.after.scoped
                  ? "credentialScoped"
                  : plan.after.role === "owner"
                    ? "accountAccessAllServices"
                    : "accountAccessNoServices",
              )
            }}
          </p>
          <p v-if="plan.after.scoped">
            {{
              plan.after.serviceNames.join(", ") || t("accountAccessNoServices")
            }}
          </p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("profileRecovery") }}</p>
        <p v-if="uncertain" class="caption technical-wrap">
          {{ t("review") }}:
          <code id="access-original-plan">{{ plan.id }}</code>
        </p></template
      >
    </ApprovalReview>
  </div>
</template>
