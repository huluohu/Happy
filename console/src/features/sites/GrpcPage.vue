<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import AppTextarea from "../../components/ui/AppTextarea.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { serviceState } from "../overview/model";
import {
  cancelService,
  executeService,
  previewService,
} from "../services/model";
import type { ServicePlan } from "../services/model";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  draftOf,
  draftProblems,
  grpcProblem,
  grpcServices,
  newGRPCDraft,
  parseGRPCService,
  payload,
  probeHealth,
  type Field,
  type GRPCDraft,
  type GRPCService,
  type HealthStatus,
} from "./grpc/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);
const configVersion = computed(() => data.value?.version ?? 0);

const rules = computed(() => {
  const runtime = data.value?.runtime ?? {};
  return grpcServices({ services: data.value?.services ?? [] }).map(
    (service) => ({
      service,
      runtime: runtime[service.name] ?? "",
    }),
  );
});

const columns = computed<Column[]>(() => [
  { key: "name", label: t("sites.grpc.column.name"), truncate: true },
  {
    key: "version",
    label: t("sites.grpc.column.version"),
    width: "190px",
    phone: false,
  },
  {
    key: "route",
    label: t("sites.grpc.column.route"),
    width: "210px",
    phone: false,
  },
  { key: "state", label: t("sites.grpc.column.state"), width: "120px" },
  { key: "enabled", label: t("sites.grpc.column.enabled"), width: "100px" },
  {
    key: "actions",
    label: t("sites.grpc.column.actions"),
    width: "150px",
    phone: false,
  },
]);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the review -----------------------------------------------------------------

const review = ref<{ plan: ServicePlan; name: string } | null>(null);
const reviewChanges = ref<{ field: string; before: string; after: string }[]>(
  [],
);
const reviewProblem = ref("");

const changeText = (field: string, value: string): string => {
  if (value === "") return "";
  if (field === "version") return t(`sites.grpc.version.${value}`);
  if (field === "enabled")
    return value === "on"
      ? t("sites.grpc.change.on")
      : t("sites.grpc.change.off");
  return value;
};

async function reviewChange(
  draft: GRPCDraft,
  original: GRPCService | null,
): Promise<string> {
  try {
    const plan = await previewService(payload(draft, original ?? undefined));
    const after = parseGRPCService(plan.after);
    const was = plan.before ? parseGRPCService(plan.before) : null;
    reviewChanges.value = [
      ...(was
        ? []
        : [
            {
              field: t("sites.grpc.change.name"),
              before: "",
              after: after.name,
            },
          ]),
      {
        field: t("sites.grpc.change.listen"),
        before: was?.listen ?? "",
        after: after.listen,
      },
      {
        field: t("sites.grpc.change.target"),
        before: was?.target ?? "",
        after: after.target,
      },
      {
        field: t("sites.grpc.change.version"),
        before: was ? t(`sites.grpc.version.${was.grpc.version}`) : "",
        after: t(`sites.grpc.version.${after.grpc.version}`),
      },
      {
        field: t("sites.grpc.change.enabled"),
        before: was ? changeText("enabled", was.enabled ? "on" : "off") : "",
        after: changeText("enabled", after.enabled ? "on" : "off"),
      },
    ].filter((row) => row.before !== row.after || row.after !== "");
    review.value = { plan, name: after.name };
    return "";
  } catch (e) {
    return grpcProblem(e);
  }
}

let before: GRPCService | null = null;

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executeService(current.plan);
    review.value = null;
    notice.value = { tone: "notice", text: t("sites.grpc.result.applied") };
    if (job.status === "unknown")
      notice.value = { tone: "notice", text: t("sites.grpc.result.unknown") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(grpcProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void cancelService(current.plan.id).catch(() => undefined);
}

async function toggle(service: GRPCService, enabled: boolean): Promise<void> {
  if (busy.value || enabled === service.enabled) return;
  busy.value = true;
  notice.value = null;
  before = service;
  try {
    const reason = await reviewChange(
      { ...draftOf(service), enabled },
      service,
    );
    if (reason) notice.value = { tone: "error", text: t(reason) };
  } finally {
    busy.value = false;
  }
}

// ---- the editor -------------------------------------------------------------------

const editorOpen = ref(false);
const editor = ref<{ draft: GRPCDraft; original: GRPCService | null } | null>(
  null,
);
const editorAttempted = ref(false);
const editorProblem = ref("");
const editorTitle = computed(() =>
  editor.value?.original
    ? t("sites.grpc.editTitle", { name: editor.value.original.name })
    : t("sites.grpc.createTitle"),
);

function openEditor(service: GRPCService | null): void {
  before = service;
  editor.value = {
    draft: service ? draftOf(service) : newGRPCDraft(),
    original: service,
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
}

const takenNames = computed(() =>
  (data.value?.services ?? []).map((service) => String(service.name)),
);

const shownProblems = computed(() =>
  editorAttempted.value && editor.value
    ? draftProblems(
        editor.value.draft,
        takenNames.value,
        editor.value.original?.name,
      )
    : {},
);
const problemOf = (field: Field) => {
  const key = shownProblems.value[field];
  return key ? t(`sites.grpc.problem.${key}`) : undefined;
};
const problemSummary = computed(() =>
  Object.values(shownProblems.value)
    .map((key) => t(`sites.grpc.problem.${key}`))
    .join(" "),
);

const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const left = a as Record<string, unknown>;
  const right = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  return [...keys].every(
    (key) =>
      left[key] === undefined ||
      right[key] === undefined ||
      same(left[key], right[key]),
  );
};

async function submitEditor(): Promise<void> {
  const state = editor.value;
  if (!state || busy.value) return;
  editorAttempted.value = true;
  const found = draftProblems(
    state.draft,
    takenNames.value,
    state.original?.name,
  );
  if (Object.keys(found).length > 0) {
    editorProblem.value = "";
    return;
  }
  if (
    state.original &&
    same(payload(state.draft, state.original), state.original.spec)
  ) {
    editorOpen.value = false;
    return;
  }
  busy.value = true;
  try {
    const reason = await reviewChange(state.draft, state.original);
    if (reason) editorProblem.value = t(reason);
    else editorOpen.value = false;
  } finally {
    busy.value = false;
  }
}

// ---- the health probe ---------------------------------------------------------------

const probing = ref("");
const health = ref<Record<string, { status?: HealthStatus; text: string }>>({});

async function probe(service: GRPCService): Promise<void> {
  if (busy.value || probing.value) return;
  probing.value = service.name;
  try {
    const status = await probeHealth({
      name: service.name,
      version: configVersion.value,
    });
    health.value[service.name] = {
      status,
      text: t(`sites.grpc.health.${status}`, status),
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(grpcProblem(e)) };
  } finally {
    probing.value = "";
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("sites.grpc.title") }}</template>
    <template #description>{{ t("sites.grpc.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor(null)">
        <AppIcon name="plus" />
        {{ t("sites.grpc.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("sites.grpc.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <template v-if="rules.length" #badge>
        <span class="count">{{ rules.length }}</span>
      </template>
      <AppTable
        v-if="rules.length"
        :label="t('sites.grpc.title')"
        :columns="columns"
        :rows="rules"
        :row-key="(row: (typeof rules)[number]) => row.service.name"
        :titles="{ name: (row: (typeof rules)[number]) => row.service.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.service.name
          }}</span>
          <span class="block text-xs text-muted">
            {{ row.service.grpc.serviceRoutes?.length ?? 0 }}
            {{ t("sites.grpc.routes") }}
          </span>
          <span class="phone-only mt-1 text-xs text-muted">
            <span class="whitespace-nowrap font-mono">{{
              row.service.listen
            }}</span>
            <span aria-hidden="true"> → </span>
            <span class="whitespace-nowrap font-mono">{{
              row.service.target
            }}</span>
          </span>
        </template>
        <template #cell-version="{ row }">
          {{ t(`sites.grpc.version.${row.service.grpc.version}`) }}
        </template>
        <template #cell-route="{ row }">
          <span
            class="block max-w-full truncate font-mono text-[13px]"
            :title="`${row.service.listen} → ${row.service.target}`"
          >
            {{ `${row.service.listen} → ${row.service.target}` }}
          </span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus
            :tone="
              serviceState({
                name: row.service.name,
                kind: 'grpc',
                enabled: row.service.enabled,
                runtime: row.runtime,
                needsAttention: row.service.enabled
                  ? row.runtime !== 'listening'
                  : row.runtime !== 'stopped' && row.runtime !== '',
              }).tone
            "
          >
            {{
              t(
                `overview.state.${
                  serviceState({
                    name: row.service.name,
                    kind: "grpc",
                    enabled: row.service.enabled,
                    runtime: row.runtime,
                    needsAttention: row.service.enabled
                      ? row.runtime !== "listening"
                      : row.runtime !== "stopped" && row.runtime !== "",
                  }).label
                }`,
              )
            }}
          </AppStatus>
          <span
            v-if="health[row.service.name]?.text"
            class="block text-xs text-muted"
          >
            {{ health[row.service.name]?.text }}
          </span>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.service.enabled"
            :label="t('sites.grpc.switch', { name: row.service.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row.service, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <button
              type="button"
              class="linkbtn"
              :disabled="probing === row.service.name"
              @click="probe(row.service)"
            >
              {{ t("sites.grpc.probe") }}
            </button>
            <button
              v-if="writable"
              type="button"
              class="linkbtn"
              @click="openEditor(row.service)"
            >
              {{ t("sites.grpc.edit") }}
            </button>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("sites.grpc.empty") }}</AppEmptyState>
    </AppCard>

    <!-- create or edit a gRPC proxy -->
    <AppDialog
      v-model:open="editorOpen"
      :title="editorTitle"
      :description="t('sites.grpc.editorDescription')"
      :close="t('common.cancel')"
      size="lg"
      :busy="busy"
      @update:open="!$event && (editor = null)"
    >
      <form
        v-if="editor"
        class="grid gap-4"
        novalidate
        @submit.prevent="submitEditor"
      >
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.name')"
            :error="problemOf('name')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.name"
              name="grpc-name"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField v-slot="{ id }" :label="t('sites.grpc.field.version')">
            <AppSelect
              :id="id"
              v-model="editor.draft.version"
              name="grpc-version"
              :label="t('sites.grpc.field.version')"
              fill
            >
              <option value="loopback-h2-v1">
                {{ t("sites.grpc.version.loopback-h2-v1") }}
              </option>
              <option value="private-upstream-h2-v1">
                {{ t("sites.grpc.version.private-upstream-h2-v1") }}
              </option>
            </AppSelect>
          </AppField>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.listenPort')"
            :error="problemOf('listenPort')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.listenPort"
              name="grpc-listen-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.targetPort')"
            :error="problemOf('targetPort')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.targetPort"
              name="grpc-target-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.maxRPCSeconds')"
            :error="problemOf('maxRPCSeconds')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.maxRPCSeconds"
              name="grpc-rpc-seconds"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.maxConcurrentRPCs')"
            :error="problemOf('maxConcurrentRPCs')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.maxConcurrentRPCs"
              name="grpc-concurrent"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <AppField
          v-if="editor.draft.version === 'private-upstream-h2-v1'"
          v-slot="{ id, describedBy, invalid }"
          :label="t('sites.grpc.field.upstreamCIDR')"
          :hint="t('sites.grpc.hint.upstreamCIDR')"
          :error="problemOf('upstreamCIDR')"
        >
          <AppInput
            :id="id"
            v-model="editor.draft.upstreamCIDR"
            name="grpc-upstream-cidr"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.serverName')"
            :error="problemOf('serverName')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.serverName"
              name="grpc-server-name"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField v-slot="{ id }" :label="t('sites.grpc.field.httpHost')">
            <div class="flex items-center gap-3">
              <AppCheckbox v-model="editor.draft.frontendProtocol">
                {{ t("sites.grpc.field.frontendProtocol") }}
              </AppCheckbox>
            </div>
            <AppInput
              v-if="editor.draft.frontendProtocol"
              :id="id"
              v-model="editor.draft.httpHost"
              name="grpc-http-host"
              autocomplete="off"
              :spellcheck="false"
              class="mt-2 font-mono"
            />
          </AppField>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('sites.grpc.field.rootPEM')"
          :hint="t('sites.grpc.hint.rootPEM')"
        >
          <AppTextarea
            :id="id"
            v-model="editor.draft.rootPEM"
            name="grpc-root-pem"
            class="font-mono text-xs"
            :rows="4"
          />
        </AppField>

        <fieldset class="grid gap-3">
          <legend class="text-[13px] font-medium">
            {{ t("sites.grpc.routes") }}
            <span class="font-normal text-muted">{{
              t("sites.grpc.hint.routes")
            }}</span>
          </legend>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.grpc.field.primaryService')"
            :hint="t('sites.grpc.hint.primaryService')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.primaryService"
              name="grpc-primary-service"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <div
            v-for="(route, index) in editor.draft.routes"
            :key="index"
            class="grid gap-2 rounded-card border border-hair p-3 sm:grid-cols-[minmax(0,1fr)_170px_minmax(0,1fr)_auto] sm:items-end"
          >
            <AppField :label="t('sites.grpc.route.service')">
              <AppInput
                v-model="route.service"
                name="grpc-route-service"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField :label="t('sites.grpc.route.target')">
              <AppInput
                v-model="route.target"
                name="grpc-route-target"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField :label="t('sites.grpc.route.serverName')">
              <AppInput
                v-model="route.serverName"
                name="grpc-route-server-name"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppButton
              :aria-label="t('sites.grpc.route.remove')"
              @click="editor.draft.routes.splice(index, 1)"
            >
              <AppIcon name="x" />
            </AppButton>
          </div>
          <div>
            <AppButton
              type="button"
              @click="
                editor.draft.routes.push({
                  service: '',
                  target: '127.0.0.1:',
                  serverName: editor.draft.serverName,
                })
              "
            >
              <AppIcon name="plus" />
              {{ t("sites.grpc.route.add") }}
            </AppButton>
          </div>
        </fieldset>

        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <p
          v-else-if="editorAttempted && Object.keys(shownProblems).length"
          class="text-xs text-muted"
        >
          {{ problemSummary }}
        </p>
        <div class="mt-1 flex items-center justify-between gap-2">
          <div class="flex items-center gap-3">
            <AppCheckbox v-model="editor.draft.enabled">
              {{ t("sites.grpc.field.enabled") }}
            </AppCheckbox>
          </div>
          <div class="flex justify-end gap-2">
            <AppButton :disabled="busy" @click="editorOpen = false">{{
              t("common.cancel")
            }}</AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">{{
              t("common.save")
            }}</AppButton>
          </div>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before a proxy is stored -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review
          ? t(`sites.grpc.review.${before ? 'edit' : 'create'}Title`, {
              name: review.name,
            })
          : ''
      "
      :description="t('sites.grpc.review.body')"
      :changes="reviewChanges"
      :labels="{}"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
</template>

<style scoped>
.count {
  margin-left: 8px;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--raised);
  font-size: 12px;
  font-weight: 500;
  color: var(--count);
}
</style>
