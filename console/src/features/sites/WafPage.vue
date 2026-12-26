<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import {
  cancelWAF,
  emptyPolicy,
  fetchWAFState,
  executeWAF,
  methods,
  operators,
  phasesFor,
  policyProblems,
  previewWAF,
  stageWAF,
  variables,
  wafProblem,
  type WAFException,
  type WAFPolicy,
  type WAFReview,
  type WAFState,
} from "./waf/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const {
  data,
  isPending: servicesPending,
  error: servicesError,
} = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["waf"] });
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);

// A binding needs a plain proxying HTTP service: no transfer budget, no
// websocket, no fixed reply, no redirect.
const eligible = computed(() =>
  (data.value?.services ?? [])
    .filter(
      (spec) =>
        spec.kind === "http" &&
        (spec.httpAction === undefined ||
          spec.httpAction === null ||
          spec.httpAction === "proxy") &&
        spec.httpTransfer === undefined &&
        spec.webSocket !== true,
    )
    .map((spec) => String(spec.name)),
);

const service = ref("");
const chosen = computed(() => service.value.trim());

const stateQuery = useQuery({
  queryKey: ["waf", chosen],
  queryFn: () => fetchWAFState(chosen.value),
  refetchInterval: 15_000,
  retry: false,
  // A ref, not a snapshot: the query opens once a service is picked.
  enabled: computed(() => writable.value && chosen.value !== ""),
});
const state = computed(() => stateQuery.data.value as WAFState | undefined);
const stateError = computed(() => stateQuery.error.value);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const statusTone = (status: string) => {
  switch (status) {
    case "active":
      return "ok" as const;
    case "unconfigured":
    case "disabled":
    case "stopped":
      return "muted" as const;
    case "approval_required":
    case "recovery_required":
    case "restart_locked":
    case "orphan_locked":
      return "warn" as const;
    default:
      return "muted" as const;
  }
};

// ---- the policy editor ---------------------------------------------------------

const editorOpen = ref(false);
const editorProblem = ref("");
const policy = ref<WAFPolicy>(emptyPolicy());
const intent = ref<"enable" | "rollback" | null>(null);
const rollbackRevision = ref(0);

function openEditor(kind: "enable" | "rollback"): void {
  const current = state.value;
  intent.value = kind;
  rollbackRevision.value = 0;
  // A rollback does not edit the policy; it points at a stored revision.
  policy.value =
    kind === "rollback" || !current || !current.enabled
      ? emptyPolicy()
      : emptyPolicy();
  editorProblem.value = "";
  editorOpen.value = true;
}

function addRule(): void {
  policy.value.rules.push({
    id: nextRuleID(),
    phase: 1,
    variable: "REQUEST_URI",
    operator: "contains",
    pattern: "",
  });
}
function nextRuleID(): number {
  const ids = policy.value.rules.map((rule) => rule.id);
  let id = 1000;
  while (ids.includes(id)) id += 1;
  return id;
}

const shownProblems = computed(() =>
  intent.value === "rollback" ? [] : policyProblems(policy.value),
);

const problemText = computed(() =>
  shownProblems.value.map((key) => t(`sites.waf.problem.${key}`)).join(" "),
);

function removeRule(index: number): void {
  policy.value.rules.splice(index, 1);
}

function addException(): void {
  policy.value.exceptions.push({
    method: "GET",
    path: "",
    ruleIDs: [],
    reason: "",
  });
}
function removeException(index: number): void {
  policy.value.exceptions.splice(index, 1);
}
const exceptionIDs = (exception: WAFException) => exception.ruleIDs.join(", ");
function setExceptionIDs(exception: WAFException, raw: string): void {
  exception.ruleIDs = raw
    .split(",")
    .map((part) => Number(part.trim()))
    .filter((id) => Number.isInteger(id) && id > 0);
}
// ---- the flow --------------------------------------------------------------------

const review = ref<{
  planId: string;
  kind: "enable" | "disable" | "rollback";
  review?: WAFReview;
} | null>(null);
const reviewProblem = ref("");
const stagedId = ref("");

function dismissEditor(): void {
  editorOpen.value = false;
  // A stage simply expires on its own; nothing to cancel.
  stagedId.value = "";
}

async function submitEditor(): Promise<void> {
  const current = state.value;
  if (!current || busy.value) return;
  if (intent.value === "rollback") {
    if (!rollbackRevision.value) {
      editorProblem.value = t("sites.waf.problem.revision");
      return;
    }
    await askPreview({
      kind: "rollback",
      rollbackRevision: rollbackRevision.value,
    });
    return;
  }
  const wire: WAFPolicy = {
    ...policy.value,
    rules: policy.value.rules.map((rule) => ({
      ...rule,
      id: Number(rule.id),
      phase: Number(rule.phase),
      pattern: rule.pattern || undefined,
    })),
    exceptions: policy.value.exceptions.map((exception) => ({
      ...exception,
      ruleIDs: exception.ruleIDs.map((id) => Number(id)),
    })),
    maxRequestBytes: Number(policy.value.maxRequestBytes),
    maxResponseBytes: Number(policy.value.maxResponseBytes),
    maxHeaderBytes: Number(policy.value.maxHeaderBytes),
    maxConcurrent: Number(policy.value.maxConcurrent),
    timeoutMillis: Number(policy.value.timeoutMillis),
  };
  const problems = policyProblems(wire);
  if (problems.length > 0) {
    editorProblem.value = problems
      .map((key) => t(`sites.waf.problem.${key}`))
      .join(" ");
    return;
  }
  editorProblem.value = "";
  busy.value = true;
  try {
    const stage = await stageWAF(current.service, current.version, wire);
    stagedId.value = stage.id;
    await askPreview({ kind: "enable", stageId: stage.id });
  } catch (e) {
    editorProblem.value = t(wafProblem(e));
  } finally {
    busy.value = false;
  }
}

async function askPreview(input: {
  kind: "enable" | "disable" | "rollback";
  stageId?: string;
  rollbackRevision?: number;
}): Promise<void> {
  const current = state.value;
  if (!current) return;
  busy.value = true;
  try {
    const plan = await previewWAF({
      service: current.service,
      version: current.version,
      enabled: input.kind !== "disable",
      stageId: input.stageId,
      rollbackRevision: input.rollbackRevision,
    });
    review.value = { planId: plan.id, kind: input.kind, review: plan.waf };
    editorOpen.value = false;
  } catch (e) {
    editorProblem.value = t(wafProblem(e));
  } finally {
    busy.value = false;
  }
}

async function disable(): Promise<void> {
  if (!state.value || busy.value) return;
  editorProblem.value = "";
  await askPreview({ kind: "disable" });
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    await executeWAF(current.planId);
    review.value = null;
    stagedId.value = "";
    notice.value = { tone: "notice", text: t("sites.waf.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(wafProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void cancelWAF(current.planId).catch(() => undefined);
  stagedId.value = "";
}

const reviewTitle = computed(() =>
  review.value
    ? t(`sites.waf.review.${review.value.kind}Title`, {
        service: state.value?.service ?? "",
      })
    : "",
);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("sites.waf.title") }}</template>
    <template #description>{{ t("sites.waf.description") }}</template>
  </PageHeader>

  <AppAlert v-if="servicesError" tone="error">{{
    t("common.error.generic")
  }}</AppAlert>
  <p v-else-if="servicesPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!writable" class="text-[13px] text-muted">
      {{ t("sites.waf.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <AppField
        v-slot="{ id }"
        :label="t('sites.waf.pick')"
        :hint="t('sites.waf.pickHint')"
      >
        <AppInput
          :id="id"
          v-model="service"
          name="waf-service"
          list="waf-services"
          autocomplete="off"
          autocapitalize="off"
          :spellcheck="false"
          class="font-mono"
          :disabled="!writable"
        />
        <datalist id="waf-services">
          <option v-for="name in eligible" :key="name" :value="name" />
        </datalist>
      </AppField>
    </AppCard>

    <template v-if="chosen">
      <AppAlert v-if="stateError" tone="error">{{
        t(wafProblem(stateError))
      }}</AppAlert>
      <p
        v-else-if="stateQuery.isPending.value"
        role="status"
        class="text-sm text-muted"
      >
        {{ t("common.loading") }}
      </p>

      <template v-else-if="state">
        <AppCard
          :title="t('sites.waf.state.title', { service: state.service })"
        >
          <template #badge>
            <AppStatus :tone="statusTone(state.status)">
              {{ t(`sites.waf.status.${state.status}`, state.status) }}
            </AppStatus>
          </template>
          <div class="grid gap-2 px-5 py-4 text-[13px] sm:grid-cols-2">
            <p>
              {{ t("sites.waf.state.requests") }}:
              <span class="tnum">{{ state.requests }}</span>
              · {{ t("sites.waf.state.blocked") }}:
              <span class="tnum">{{ state.blocked }}</span>
            </p>
            <p>
              {{ t("sites.waf.state.revision") }}:
              <span class="tnum font-mono">{{ state.revision }}</span>
            </p>
            <p v-if="state.last?.matches.length">
              {{ t("sites.waf.state.last") }}:
              {{ state.last.matches.map((m) => `#${m.ruleID}`).join("、") }}
            </p>
            <p v-if="state.restartLocked" class="text-warn">
              {{ t("sites.waf.state.restartLocked") }}
            </p>
          </div>
          <div
            v-if="writable && !state.restartLocked"
            class="flex flex-wrap justify-end gap-x-3 border-t border-hair px-5 py-3"
          >
            <AppButton v-if="state.enabled" variant="primary" @click="disable">
              {{ t("sites.waf.disable") }}
            </AppButton>
            <template v-else>
              <AppButton variant="primary" @click="openEditor('enable')">
                <AppIcon name="plus" />
                {{ t("sites.waf.enable") }}
              </AppButton>
              <AppButton
                v-if="state.versions.length > 0"
                @click="openEditor('rollback')"
              >
                {{ t("sites.waf.rollback") }}
              </AppButton>
            </template>
          </div>
        </AppCard>

        <AppCard
          v-if="state.versions.length"
          :title="t('sites.waf.history.title')"
        >
          <ul class="grid gap-1 px-5 py-4 text-[13px]">
            <li
              v-for="entry in state.versions"
              :key="entry.revision"
              class="flex items-center justify-between gap-3 py-1"
            >
              <span class="tnum font-mono">r{{ entry.revision }}</span>
              <span class="font-mono text-xs text-muted">{{
                entry.digest.slice(0, 12)
              }}</span>
            </li>
          </ul>
        </AppCard>
      </template>
    </template>
    <AppEmptyState v-else-if="!chosen">{{
      t("sites.waf.pickFirst")
    }}</AppEmptyState>

    <!-- the policy editor -->
    <AppDialog
      :open="editorOpen"
      :title="
        intent === 'rollback'
          ? t('sites.waf.editor.rollbackTitle')
          : t('sites.waf.editor.title')
      "
      :description="t('sites.waf.editor.description')"
      :close="t('common.cancel')"
      size="lg"
      :busy="busy"
      @update:open="!$event && dismissEditor()"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
        <template v-if="intent === 'enable'">
          <AppField v-slot="{ id }" :label="t('sites.waf.editor.mode')">
            <AppSelect
              :id="id"
              v-model="policy.mode"
              name="waf-mode"
              :label="t('sites.waf.editor.mode')"
              fill
            >
              <option value="detect">{{ t("sites.waf.mode.detect") }}</option>
              <option value="enforce">
                {{ t("sites.waf.mode.enforce") }}
              </option>
            </AppSelect>
          </AppField>

          <fieldset class="grid gap-3">
            <legend class="text-[13px] font-medium">
              {{ t("sites.waf.editor.rules") }}
              <span class="font-normal text-muted">{{
                t("sites.waf.editor.rulesHint")
              }}</span>
            </legend>
            <div
              v-for="(rule, index) in policy.rules"
              :key="index"
              class="grid gap-2 rounded-card border border-hair p-3 sm:grid-cols-[90px_110px_minmax(0,1fr)_140px_minmax(0,1fr)_auto] sm:items-end"
            >
              <AppField :label="t('sites.waf.rule.id')">
                <AppInput
                  v-model.number="rule.id"
                  name="waf-rule-id"
                  inputmode="numeric"
                  autocomplete="off"
                  class="tnum font-mono"
                />
              </AppField>
              <AppField :label="t('sites.waf.rule.phase')">
                <AppSelect
                  :model-value="String(rule.phase)"
                  name="waf-rule-phase"
                  :label="t('sites.waf.rule.phase')"
                  fill
                  @update:model-value="rule.phase = Number($event)"
                >
                  <option
                    v-for="phase in phasesFor(rule.variable)"
                    :key="phase"
                    :value="phase"
                  >
                    {{ phase }}
                  </option>
                </AppSelect>
              </AppField>
              <AppField :label="t('sites.waf.rule.variable')">
                <AppSelect
                  v-model="rule.variable"
                  name="waf-rule-variable"
                  :label="t('sites.waf.rule.variable')"
                  fill
                  @update:model-value="
                    (event: unknown) =>
                      (rule.phase = phasesFor(String(event))[0] ?? 1)
                  "
                >
                  <option v-for="v in variables" :key="v" :value="v">
                    {{ v }}
                  </option>
                </AppSelect>
              </AppField>
              <AppField :label="t('sites.waf.rule.operator')">
                <AppSelect
                  v-model="rule.operator"
                  name="waf-rule-operator"
                  :label="t('sites.waf.rule.operator')"
                  fill
                  @update:model-value="
                    (event: unknown) => {
                      if (['detectSQLi', 'detectXSS'].includes(String(event)))
                        rule.pattern = '';
                    }
                  "
                >
                  <option v-for="o in operators" :key="o" :value="o">
                    {{ o }}
                  </option>
                </AppSelect>
              </AppField>
              <AppField :label="t('sites.waf.rule.pattern')">
                <AppInput
                  v-model="rule.pattern"
                  name="waf-rule-pattern"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                  :disabled="
                    ['detectSQLi', 'detectXSS'].includes(rule.operator)
                  "
                />
              </AppField>
              <AppButton
                :aria-label="t('sites.waf.rule.remove')"
                @click="removeRule(index)"
              >
                <AppIcon name="x" />
              </AppButton>
            </div>
            <div>
              <AppButton type="button" @click="addRule">
                <AppIcon name="plus" />
                {{ t("sites.waf.rule.add") }}
              </AppButton>
            </div>
          </fieldset>

          <fieldset class="grid gap-3">
            <legend class="text-[13px] font-medium">
              {{ t("sites.waf.editor.exceptions") }}
            </legend>
            <div
              v-for="(exception, index) in policy.exceptions"
              :key="index"
              class="grid gap-2 rounded-card border border-hair p-3 sm:grid-cols-[110px_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-end"
            >
              <AppField :label="t('sites.waf.exception.method')">
                <AppSelect
                  v-model="exception.method"
                  name="waf-exc-method"
                  :label="t('sites.waf.exception.method')"
                  fill
                >
                  <option v-for="m in methods" :key="m" :value="m">
                    {{ m }}
                  </option>
                </AppSelect>
              </AppField>
              <AppField :label="t('sites.waf.exception.path')">
                <AppInput
                  v-model="exception.path"
                  name="waf-exc-path"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField :label="t('sites.waf.exception.ruleIDs')">
                <AppInput
                  :model-value="exceptionIDs(exception)"
                  name="waf-exc-ids"
                  autocomplete="off"
                  class="tnum font-mono"
                  @update:model-value="
                    (event: unknown) =>
                      setExceptionIDs(exception, String(event))
                  "
                />
              </AppField>
              <AppField :label="t('sites.waf.exception.reason')">
                <AppInput
                  v-model="exception.reason"
                  name="waf-exc-reason"
                  autocomplete="off"
                />
              </AppField>
              <AppButton
                :aria-label="t('sites.waf.exception.remove')"
                @click="removeException(index)"
              >
                <AppIcon name="x" />
              </AppButton>
            </div>
            <div>
              <AppButton type="button" @click="addException">
                <AppIcon name="plus" />
                {{ t("sites.waf.exception.add") }}
              </AppButton>
            </div>
          </fieldset>

          <fieldset class="grid gap-3 sm:grid-cols-3">
            <legend class="text-[13px] font-medium">
              {{ t("sites.waf.editor.budgets") }}
            </legend>
            <AppField :label="t('sites.waf.budget.request')">
              <AppInput
                v-model.number="policy.maxRequestBytes"
                name="waf-budget-request"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
            <AppField :label="t('sites.waf.budget.response')">
              <AppInput
                v-model.number="policy.maxResponseBytes"
                name="waf-budget-response"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
            <AppField :label="t('sites.waf.budget.header')">
              <AppInput
                v-model.number="policy.maxHeaderBytes"
                name="waf-budget-header"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
            <AppField :label="t('sites.waf.budget.concurrent')">
              <AppInput
                v-model.number="policy.maxConcurrent"
                name="waf-budget-concurrent"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
            <AppField :label="t('sites.waf.budget.timeout')">
              <AppInput
                v-model.number="policy.timeoutMillis"
                name="waf-budget-timeout"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
          </fieldset>
        </template>

        <template v-else>
          <AppField v-slot="{ id }" :label="t('sites.waf.editor.rollbackPick')">
            <AppSelect
              :id="id"
              :model-value="rollbackRevision ? String(rollbackRevision) : ''"
              name="waf-rollback"
              :label="t('sites.waf.editor.rollbackPick')"
              fill
              @update:model-value="rollbackRevision = Number($event)"
            >
              <option value="" disabled>
                {{ t("sites.waf.editor.rollbackChoose") }}
              </option>
              <option
                v-for="entry in state?.versions ?? []"
                :key="entry.revision"
                :value="entry.revision"
              >
                r{{ entry.revision }} · {{ entry.digest.slice(0, 12) }}
              </option>
            </AppSelect>
          </AppField>
        </template>

        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <p v-else-if="shownProblems.length" class="text-xs text-muted">
          {{ problemText }}
        </p>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="dismissEditor">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            intent === "rollback"
              ? t("sites.waf.review.rollback")
              : t("sites.waf.review.stage")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the server's own review of the binding -->
    <AppDialog
      :open="review !== null"
      :title="reviewTitle"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && dismissReview()"
    >
      <div v-if="review?.review" class="grid gap-2 text-sm">
        <p>
          {{ t("sites.waf.review.mode") }}:
          {{ t(`sites.waf.mode.${review.review.mode}`, review.review.mode) }}
        </p>
        <p>
          {{ t("sites.waf.review.rules") }}: {{ review.review.rules }} ·
          {{ t("sites.waf.review.exceptions") }}:
          {{ review.review.exceptions }}
        </p>
        <p class="font-mono text-xs text-muted">
          {{ review.review.digest.slice(0, 16) }}
        </p>
        <AppAlert v-if="review.review.restartRestore" tone="notice">
          {{ t("sites.waf.review.restartRestore") }}
        </AppAlert>
        <p v-if="review.kind === 'disable'" class="text-muted">
          {{ t("sites.waf.review.disableBody") }}
        </p>
        <p v-else-if="review.kind === 'rollback'" class="text-muted">
          {{ t("sites.waf.review.rollbackBody") }}
        </p>
      </div>
      <AppAlert v-if="reviewProblem" tone="error" class="mt-4">{{
        reviewProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissReview">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyReview">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>
  </template>
</template>
