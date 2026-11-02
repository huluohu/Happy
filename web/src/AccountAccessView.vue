<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { api, APIError, type State } from "./api";
import { ReadEpoch } from "./request-gate";
import {
  ProfileGate,
  profileOutcome,
  type ProfileAccount,
} from "./profile-model";
import {
  scopePayload,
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
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
import { resolveOutcome } from "./outcome";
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
const data = ref<AccountsState | null>(null),
  selected = ref(""),
  role = ref<"owner" | "viewer">("viewer"),
  disabled = ref(false),
  password = ref(""),
  showPassword = ref(false),
  busy = ref(false),
  reading = ref(false),
  error = ref(""),
  notice = ref(""),
  plan = ref<AccessPlan | ScopePlan | null>(null),
  uncertain = ref("");
const editMode = ref<"access" | "scope" | "create" | "password">("access");
const scoped = ref(false),
  serviceNames = ref<string[]>([]);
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
async function openCredential(mode: "create" | "password") {
  if (
    !props.active ||
    busy.value ||
    uncertain.value ||
    credentialPending.value ||
    credentialUnknown.value
  )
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
  key = "",
  focusEpoch = 0;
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
    !!uncertain.value ||
    props.state.writeBlocked ||
    props.state.canManageAccounts !== true ||
    !current.value ||
    data.value?.identityVersion !== props.state.identityVersion,
);
const errorText = computed(() =>
  t(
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
  if (!uncertain.value) plan.value = null;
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
function choose(a: ProfileAccount) {
  if (
    busy.value ||
    uncertain.value ||
    credentialPending.value ||
    credentialUnknown.value
  )
    return;
  editMode.value = "access";
  selected.value = a.id;
  role.value = a.role;
  disabled.value = a.disabled;
  scoped.value = a.scoped;
  serviceNames.value = [...a.serviceNames];
  password.value = "";
  showPassword.value = false;
  error.value = notice.value = "";
  invalidate();
}
async function read() {
  if (props.state.canManageAccounts !== true) return;
  const request = readGate.begin();
  reading.value = true;
  if (!uncertain.value) error.value = "";
  try {
    const value = parseAccountsState(await api<unknown>("account/list"));
    if (!alive || !readGate.accepts(request)) return;
    data.value = value;
    const chosen = value.accounts.find((a) => a.id === selected.value);
    if (!chosen && value.accounts[0]) choose(value.accounts[0]);
  } catch (e) {
    if (alive && readGate.accepts(request)) report(e);
  } finally {
    if (alive && readGate.accepts(request)) reading.value = false;
  }
}
async function refresh() {
  emit("refresh");
  await read();
}
async function preview() {
  if (held.value || !current.value) return;
  error.value = notice.value = "";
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
      payload.operation === "access" &&
      current.value.role === role.value &&
      current.value.disabled === disabled.value
    )
      throw new Error("identity_unchanged");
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
async function execute() {
  if (held.value || !plan.value) return;
  const approval = plan.value,
    lease = focusLease();
  let completed = false;
  busy.value = true;
  error.value = "";
  emit("receipt", approval.id);
  try {
    const job = await api<unknown>(
      `account/${approval.operation === "identity.scope" ? "scope" : "access"}-execute`,
      {
        planId: approval.id,
        key,
        confirm: true,
      },
    );
    if (!alive) return;
    const outcome = profileOutcome(approval.id, job);
    if (outcome === "unknown") {
      uncertain.value = approval.id;
      error.value = "outcome_unknown";
    } else {
      notice.value = outcome;
      plan.value = null;
      emit("receipt", "");
      completed = true;
      if (outcome === "succeeded" && approval.after.id === approval.actor) {
        emit("unauthorized");
        return;
      }
      await read();
      const a = data.value?.accounts.find((a) => a.id === selected.value);
      if (a) {
        role.value = a.role;
        disabled.value = a.disabled;
        scoped.value = a.scoped;
        serviceNames.value = [...a.serviceNames];
      }
    }
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    if (e instanceof APIError && e.code === "unauthorized") emit("receipt", "");
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    )
      uncertain.value = approval.id;
    else {
      plan.value = null;
      emit("receipt", "");
    }
    emit("refresh");
  } finally {
    if (alive) {
      busy.value = false;
      if (completed) await restoreFocus(lease, "access-heading");
    }
  }
}
async function cancel() {
  if (props.blocked || busy.value || !plan.value || uncertain.value) return;
  const lease = focusLease(),
    returnTarget =
      plan.value.operation === "identity.scope"
        ? "access-scoped"
        : "access-role";
  let completed = false;
  busy.value = true;
  try {
    await api(
      `account/${plan.value.operation === "identity.scope" ? "scope" : "access"}-cancel`,
      { planId: plan.value.id },
    );
    if (alive) {
      plan.value = null;
      completed = true;
    }
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (completed) await restoreFocus(lease, returnTarget);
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
      password.value = "";
      showPassword.value = false;
      invalidate();
    } else void read();
  },
);
watch(
  () => props.state.jobs,
  () => {
    if (!uncertain.value) return;
    const result = resolveOutcome(uncertain.value, props.state.jobs);
    if (result !== "unknown") {
      uncertain.value = "";
      plan.value = null;
      notice.value = result;
      error.value = "";
      emit("receipt", "");
      void read();
    }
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
          :disabled="held || !data?.canWriteCredentials"
          @click="openCredential('create')"
        >
          {{ t("accountCreate") }}</button
        ><button
          :disabled="held || !data?.canWriteCredentials"
          @click="openCredential('password')"
        >
          {{ t("accountPasswordChange") }}</button
        ><button
          v-if="editMode === 'create' || editMode === 'password'"
          :disabled="held"
          @click="editMode = 'access'"
        >
          {{ t("accountAccessEdit") }}
        </button>
      </div>
      <p v-if="data && !data.canWriteCredentials" class="caption">
        {{ t("credentialPolicyMissing") }}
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
            <tr v-for="a in data?.accounts ?? []" :key="a.id">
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
                  :disabled="
                    busy ||
                    !!uncertain ||
                    credentialPending ||
                    credentialUnknown
                  "
                  :aria-pressed="selected === a.id"
                  @click="choose(a)"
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
          @click="
            editMode = 'access';
            password = '';
            showPassword = false;
          "
        >
          {{ t("accountAccessEdit") }}
        </button>
        <button
          :disabled="held || !!plan"
          :aria-pressed="editMode === 'scope'"
          @click="
            editMode = 'scope';
            password = '';
            showPassword = false;
          "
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
            <label class="check"
              ><input id="access-scoped" v-model="scoped" type="checkbox" />{{
                t("credentialScoped")
              }}</label
            >
            <label v-if="scoped" for="access-services">{{
              t("accountAccessScope")
            }}</label>
            <select
              v-if="scoped"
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
            :disabled="held"
            maxlength="1024"
          />
          <label class="check"
            ><input v-model="showPassword" type="checkbox" :disabled="held" />{{
              t("authShowPassword")
            }}</label
          >
          <button class="primary" :disabled="held || !!plan">
            {{ t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <AccountCredentialView
      :active="active && (editMode === 'create' || editMode === 'password')"
      v-show="editMode === 'create' || editMode === 'password'"
      :mode="editMode === 'password' ? 'password' : 'create'"
      :accounts="data"
      :target="current ?? null"
      :locale="locale"
      :state="state"
      :blocked="blocked || busy || !!uncertain || reading"
      @mutation-state="credentialState"
      @receipt="emit('receipt', $event)"
      @refresh="refresh"
      @unauthorized="emit('unauthorized')"
    />
    <ApprovalReview
      v-if="plan"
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
        ><p>{{ t("profileRecovery") }}</p></template
      >
    </ApprovalReview>
  </div>
</template>
