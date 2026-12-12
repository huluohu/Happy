<script setup lang="ts">
import { computed, ref, watch, onUnmounted, nextTick } from "vue";
import {
  api,
  APIError,
  authenticationTransaction,
  type BusinessAuthPolicy,
  type BusinessAuthStage,
  type Plan,
  type Spec,
} from "./api";
import {
  businessAuthError,
  businessAuthUsersError,
  type BusinessAuthUserDraft,
} from "./business-auth-model";
import { messages, type MessageKey } from "./locales";
import type { WebDAVResource } from "./webdav-model";
import type { Locale } from "./preferences";
const props = defineProps<{
  modelValue?: BusinessAuthPolicy;
  kind: Spec["kind"];
  action?: string;
  locale: Locale;
  service: string;
  enabled: boolean;
  active: boolean;
  blocked: boolean;
  canManage: boolean;
  context: string;
  authority?: string;
  current?: () => boolean;
  tried?: boolean;
  reviewPlanId?: string;
  webdavResources?: WebDAVResource[];
}>();
const emit = defineEmits<{
  "update:modelValue": [BusinessAuthPolicy | undefined];
  unauthorized: [];
  invalidate: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const blank = (key: string): BusinessAuthUserDraft => ({
  key,
  username: "",
  password: "",
  show: false,
});
const users = ref<BusinessAuthUserDraft[]>([blank("0")]);
const busy = ref(false),
  staging = ref(false),
  error = ref(""),
  errorMessage = ref<MessageKey>("businessAuthCredentialHelp");
let sequence = 0,
  generation = 0,
  alive = true,
  clearing = false;
type Operation = {
  controller: AbortController;
  phase: "stage" | "preview";
  clear: () => void;
  names: readonly string[];
};
let pending: Operation | null = null;
let staged:
  | (BusinessAuthStage & {
      authority?: string;
      owns: () => boolean;
      owner: Operation;
    })
  | null = null;
// Username-only approval evidence stays in this component and is never emitted.
const review = ref<{
  names: readonly string[];
  planId: string;
  stageId: string;
  epoch: number;
  context: string;
  authority?: string;
  owns: () => boolean;
} | null>(null);
const visibleReview = computed(() => {
  const r = review.value;
  return r &&
    r.planId === props.reviewPlanId &&
    r.epoch === generation &&
    r.context === props.context &&
    r.authority === props.authority &&
    r.owns() &&
    props.active &&
    !props.blocked &&
    staged?.id === r.stageId
    ? r
    : null;
});
// Mirror webdavRetireMissingSubjects for the owner's visible bindings only.
// Never project new account names or secret material out of this component.
const webdavImpact = computed(() => {
  const r = visibleReview.value;
  if (!r || props.kind !== "webdav" || !props.webdavResources) return null;
  const present = new Set(r.names);
  return props.webdavResources
    .filter((resource) => resource.service === props.service)
    .map((resource) => {
      const active = resource.subjects.filter((u) => !u.retired);
      const retiring = active.filter(
        (u) =>
          !present.has(u.username) ||
          (u.readOnlyFor && !present.has(u.readOnlyFor)),
      );
      return {
        resourceID: resource.resourceID,
        usable: !resource.blocked && active.length > retiring.length,
        retiring,
      };
    });
});
const composing = ref(false);
const held = computed(
  () => !props.active || props.blocked || !props.canManage || busy.value,
);
const mode = computed({
  get: () => props.modelValue?.mode ?? "none",
  set: (value: string) =>
    emit(
      "update:modelValue",
      value === "none"
        ? undefined
        : {
            version: "rebuild-v1",
            mode: value as "basic" | "session",
            excludedPaths: [...(props.modelValue?.excludedPaths ?? [])],
          },
    ),
});
const excluded = computed({
  get: () => (props.modelValue?.excludedPaths ?? []).join("\n"),
  set: (value: string) => {
    if (props.modelValue)
      emit("update:modelValue", {
        ...props.modelValue,
        excludedPaths: value === "" ? [] : value.split("\n"),
      });
  },
});
function fieldId(key: string, field: string) {
  return `business-auth-${field}${key === "0" ? "" : "-" + key}`;
}
function clearSecrets(replace = false) {
  clearing = true;
  for (const user of users.value) {
    user.username = user.password = "";
    user.show = false;
  }
  if (replace) users.value = [blank("0")];
  clearing = false;
}
function discard(
  id: string,
  authority: string | undefined,
  owns: () => boolean,
) {
  const current = () =>
    props.authority === authority && owns() && !props.blocked;
  void nextTick()
    .then(() => {
      if (!id || !current()) return;
      return authenticationTransaction(
        () => api("http/auth/discard", { stageId: id }),
        current,
      );
    })
    .catch(() => {});
}
function reset(discardStage = true, replace = true) {
  generation++;
  const oldPending = pending;
  pending = null;
  oldPending?.clear();
  if (oldPending) oldPending.names = [];
  oldPending?.controller.abort();
  busy.value = staging.value = false;
  clearSecrets(replace);
  review.value = null;
  error.value = "";
  const old = staged;
  staged = null;
  if (discardStage && old) discard(old.id, old.authority, old.owns);
}
function submitted() {
  reset(false);
}
function cancelStaging(): boolean {
  if (!pending || pending.phase !== "stage" || !staging.value) return false;
  reset();
  error.value = "businessAuthStagingCancelled";
  errorMessage.value = "businessAuthStagingCancelled";
  emit("invalidate");
  return true;
}
function focusField(field: string, epoch = generation) {
  const context = props.context;
  void nextTick().then(() => {
    if (
      alive &&
      props.active &&
      !props.blocked &&
      epoch === generation &&
      context === props.context
    )
      document.getElementById(field)?.focus();
  });
}
function invalid(field: string, message: MessageKey, focus: boolean): false {
  error.value = field;
  errorMessage.value = message;
  if (focus) focusField(field);
  return false;
}
function validate(focus = true): boolean {
  if (held.value || composing.value || !props.modelValue || !props.enabled)
    return false;
  const field = businessAuthError(props.modelValue, props.kind, props.action);
  if (field) return invalid(field, "business_auth_policy_invalid", focus);
  const problem = businessAuthUsersError(users.value);
  if (problem)
    return invalid(
      problem.field === "users"
        ? "business-auth-add"
        : fieldId(users.value[problem.index]!.key, problem.field),
      (
        {
          count: "businessAuthUsersCountError",
          duplicate: "businessAuthDuplicate",
          username: "businessAuthUsernameError",
          password: "businessAuthPasswordError",
        } as const
      )[problem.code],
      focus,
    );
  error.value = "";
  return true;
}
function addUser() {
  if (held.value || users.value.length >= 8) return;
  const row = blank(String(++sequence));
  users.value.push(row);
  focusField(fieldId(row.key, "username"));
}
function removeUser(key: string) {
  if (held.value || users.value.length <= 1) return;
  const index = users.value.findIndex((u) => u.key === key);
  if (index < 0) return;
  const old = users.value[index]!;
  // Release the removed row's own references before removing it.
  old.username = old.password = "";
  old.show = false;
  users.value.splice(index, 1);
  focusField(
    fieldId(
      users.value[Math.min(index, users.value.length - 1)]!.key,
      "username",
    ),
  );
}
function matchingPlan(plan: Plan, spec: Spec, count: number) {
  return (
    plan &&
    typeof plan.id === "string" &&
    plan.id !== "" &&
    plan.cancelled === false &&
    Number.isFinite(Date.parse(plan.expires)) &&
    Date.parse(plan.expires) > Date.now() &&
    plan.after?.name === spec.name &&
    plan.after.enabled === true &&
    plan.after.httpAuth?.version === spec.httpAuth?.version &&
    plan.after.httpAuth?.mode === spec.httpAuth?.mode &&
    JSON.stringify(plan.after.httpAuth?.excludedPaths ?? []) ===
      JSON.stringify(spec.httpAuth?.excludedPaths ?? []) &&
    Number.isInteger(plan.businessAuthUserCount) &&
    plan.businessAuthUserCount === count &&
    count >= 1 &&
    count <= 8
  );
}
async function preview(spec: Spec, focus = true): Promise<Plan | null> {
  if (!spec.enabled || !validate(focus)) {
    await nextTick();
    return null;
  }
  const body = {
    service: props.service,
    users: Array.from(users.value, (u) => ({
      username: u.username,
      password: u.password,
    })),
  };
  reset(true, false);
  const epoch = generation,
    context = props.context,
    authority = props.authority,
    owns = props.current ?? (() => props.authority === authority);
  const operation: Operation = {
    controller: new AbortController(),
    phase: "stage",
    names: Object.freeze(body.users.map((u) => u.username)),
    clear: () => {
      for (const user of body.users) user.username = user.password = "";
      body.users = [];
    },
  };
  pending = operation;
  busy.value = staging.value = true;
  const current = () =>
    alive &&
    pending === operation &&
    owns() &&
    props.active &&
    !props.blocked &&
    props.canManage &&
    props.context === context &&
    epoch === generation;
  let acquired: BusinessAuthStage | null = null;
  try {
    acquired = await authenticationTransaction(() => {
      try {
        return api<BusinessAuthStage>(
          "http/auth/stage",
          body,
          operation.controller.signal,
        );
      } finally {
        operation.clear();
      }
    }, current);
    if (
      !acquired ||
      !/^[a-f0-9]{48}$/.test(acquired.id) ||
      !Number.isFinite(Date.parse(acquired.expires)) ||
      Date.parse(acquired.expires) <= Date.now()
    )
      throw new Error("invalid_stage");
    if (!current()) {
      discard(acquired.id, authority, owns);
      return null;
    }
    operation.phase = "preview";
    staging.value = false;
    staged = { ...acquired, authority, owns, owner: operation };
    const plan = await authenticationTransaction(
      () => api<Plan>("http/auth/preview", { spec, stageId: acquired!.id }),
      current,
    );
    if (!current()) {
      discard(acquired.id, authority, owns);
      return null;
    }
    if (!matchingPlan(plan, spec, operation.names.length))
      throw new Error("invalid_auth_plan");
    review.value = {
      names: operation.names,
      planId: plan.id,
      stageId: acquired.id,
      epoch,
      context,
      authority,
      owns,
    };
    return plan;
  } catch (e) {
    if (acquired) discard(acquired.id, authority, owns);
    if (staged?.owner === operation) staged = null;
    if (current()) {
      review.value = null;
      error.value = "businessAuthFailed";
      errorMessage.value = "businessAuthFailed";
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
    return null;
  } finally {
    operation.clear();
    operation.names = [];
    if (pending === operation) {
      pending = null;
      busy.value = staging.value = false;
    }
  }
}
watch(
  () => [
    props.context,
    props.authority,
    props.service,
    props.kind,
    props.action,
    props.active,
    props.blocked,
    props.canManage,
    props.enabled,
    props.modelValue,
  ],
  () => reset(),
  { deep: true, flush: "sync" },
);
const visibleError = computed(
  () =>
    error.value ||
    (props.tried
      ? businessAuthError(props.modelValue, props.kind, props.action)
      : ""),
);
watch(
  () => users.value.map((u) => [u.key, u.username, u.password]),
  () => {
    if (clearing) return;
    generation++;
    error.value = "";
    review.value = null;
    const old = staged;
    staged = null;
    if (old) discard(old.id, old.authority, old.owns);
    emit("invalidate");
  },
  { deep: true, flush: "sync" },
);
onUnmounted(() => {
  reset();
  emit("invalidate");
  alive = false;
});
defineExpose({
  webdavImpact,
  preview,
  validate,
  reset,
  submitted,
  staging: computed(() => staging.value),
  dirty: computed(() =>
    users.value.some((user) => !!user.username || !!user.password),
  ),
  cancelStaging,
});
</script>
<template>
  <div>
    <fieldset
      class="network-fields"
      :disabled="held"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <legend>{{ t("businessAuth") }}</legend>
      <label for="business-auth-mode">{{ t("businessAuthMode") }}</label>
      <select
        id="business-auth-mode"
        v-model="mode"
        :aria-invalid="visibleError === 'business-auth-mode'"
        aria-describedby="business-auth-help business-auth-error"
      >
        <option v-if="kind !== 'webdav'" value="none">{{ t("none") }}</option>
        <option value="basic">HTTP Basic</option>
        <option v-if="kind !== 'webdav'" value="session">
          {{ t("businessAuthSession") }}
        </option>
      </select>
      <p id="business-auth-help" class="caption" data-orb-avoid>
        {{ t("businessAuthHelp") }}
      </p>
      <template v-if="modelValue">
        <label v-if="kind !== 'webdav'" for="business-auth-excluded">{{
          t("businessAuthExcluded")
        }}</label>
        <textarea
          v-if="kind !== 'webdav'"
          id="business-auth-excluded"
          v-model="excluded"
          class="resize-none"
          rows="3"
          spellcheck="false"
          :aria-invalid="visibleError === 'business-auth-excluded'"
          aria-describedby="business-auth-error"
        />
        <template v-if="enabled && canManage">
          <p class="caption" data-orb-avoid>{{ t("businessAuthUsersHelp") }}</p>
          <p class="caption" data-orb-avoid>
            {{ t("businessAuthReplacement") }}
          </p>
          <div
            v-for="(user, index) in users"
            :key="user.key"
            class="business-auth-row"
          >
            <p>{{ t("businessAuthVisitor") }} {{ index + 1 }}</p>
            <div class="fields">
              <div>
                <label :for="fieldId(user.key, 'username')"
                  >{{ t("authUsername") }} {{ index + 1 }}</label
                >
                <input
                  :id="fieldId(user.key, 'username')"
                  v-model="user.username"
                  autocomplete="username"
                  autocapitalize="none"
                  spellcheck="false"
                  :aria-invalid="visibleError === fieldId(user.key, 'username')"
                  aria-describedby="business-auth-credential-help business-auth-error"
                />
              </div>
              <div>
                <label :for="fieldId(user.key, 'password')"
                  >{{ t("authPassword") }} {{ index + 1 }}</label
                >
                <input
                  :id="fieldId(user.key, 'password')"
                  v-model="user.password"
                  :type="user.show ? 'text' : 'password'"
                  autocomplete="new-password"
                  :aria-invalid="visibleError === fieldId(user.key, 'password')"
                  aria-describedby="business-auth-credential-help business-auth-error"
                />
              </div>
            </div>
            <div class="actions">
              <button
                :id="fieldId(user.key, 'show')"
                type="button"
                :aria-pressed="user.show"
                :aria-label="
                  t(user.show ? 'authHidePassword' : 'authShowPassword') +
                  ' ' +
                  (index + 1)
                "
                @click="user.show = !user.show"
              >
                {{ t(user.show ? "authHidePassword" : "authShowPassword") }}
              </button>
              <button
                :id="fieldId(user.key, 'remove')"
                type="button"
                :disabled="users.length <= 1"
                aria-describedby="business-auth-users-limits"
                @click="removeUser(user.key)"
              >
                {{ t("businessAuthRemove") }} {{ index + 1 }}
              </button>
            </div>
          </div>
          <button
            id="business-auth-add"
            type="button"
            :disabled="users.length >= 8"
            aria-describedby="business-auth-users-limits"
            @click="addUser"
          >
            {{ t("businessAuthAdd") }}
          </button>
          <p id="business-auth-users-limits" class="caption" data-orb-avoid>
            {{ t("businessAuthUsersLimits") }}
          </p>
          <p id="business-auth-credential-help" class="caption" data-orb-avoid>
            {{ t("businessAuthCredentialHelp") }}
          </p>
        </template>
        <p class="caption" data-orb-avoid>
          {{ t("businessAuthCountUnavailable") }}
        </p>
        <p class="caption" data-orb-avoid>{{ t("businessAuthLifecycle") }}</p>
        <p class="caption" data-orb-avoid>{{ t("businessAuthCache") }}</p>
      </template>
      <p
        id="business-auth-error"
        :role="visibleError ? 'alert' : undefined"
        class="danger"
      >
        {{
          visibleError
            ? t(
                visibleError === "business-auth-mode" ||
                  visibleError === "business-auth-excluded"
                  ? "business_auth_policy_invalid"
                  : errorMessage,
              )
            : ""
        }}
      </p>
    </fieldset>
    <section
      v-if="visibleReview"
      id="business-auth-local-review"
      aria-labelledby="business-auth-review-help"
      data-orb-avoid
    >
      <p id="business-auth-review-help">
        {{
          t("businessAuthReviewNames").replace(
            "{count}",
            String(visibleReview.names.length),
          )
        }}
      </p>
      <ol id="business-auth-review-names">
        <li
          v-for="name in visibleReview.names"
          :key="name"
          class="technical-wrap"
        >
          {{ name }}
        </li>
      </ol>
    </section>
  </div>
</template>
