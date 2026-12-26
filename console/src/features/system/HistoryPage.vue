<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  accessLogProblem,
  cancelPolicy,
  executePolicy,
  fetchAccessLogState,
  previewPolicy,
  queryAccessLog,
  type AccessLogEntry,
  type AccessLogQuery,
} from "./history/model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const stateQuery = useQuery({
  queryKey: ["access-log-state"],
  queryFn: fetchAccessLogState,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const state = computed(() => stateQuery.data.value);
const stateError = computed(() => stateQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["access-log-state"] });
  await queryClient.invalidateQueries({ queryKey: ["access-log"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the query ------------------------------------------------------------------

const filters = ref({
  service: "",
  statusClass: "" as string,
});
const pages = ref<AccessLogEntry[][]>([]);
const cursors = ref<(string | undefined)[]>([undefined]);
const queryBusy = ref(false);
const queryProblem = ref("");

const entries = computed(() => pages.value.flat());
const canGoNext = computed(() => cursors.value.at(-1) !== undefined);

async function loadPage(
  cursor: string | undefined,
  append: boolean,
): Promise<void> {
  if (queryBusy.value) return;
  queryBusy.value = true;
  queryProblem.value = "";
  try {
    const query: AccessLogQuery = { limit: 50 };
    if (cursor) query.cursor = cursor;
    if (filters.value.service.trim())
      query.service = filters.value.service.trim();
    if (filters.value.statusClass)
      query.statusClass = Number(filters.value.statusClass);
    const page = await queryAccessLog(query);
    if (append) {
      pages.value.push(page.entries);
      cursors.value.push(page.nextCursor);
    } else {
      pages.value = [page.entries];
      cursors.value = [page.nextCursor];
    }
  } catch (e) {
    queryProblem.value = t(accessLogProblem(e));
  } finally {
    queryBusy.value = false;
  }
}

function firstPage(): void {
  cursors.value = [undefined];
  pages.value = [];
  void loadPage(undefined, false);
}

function nextPage(): void {
  const cursor = cursors.value.at(-1);
  if (cursor) void loadPage(cursor, true);
}

const columns = computed<Column[]>(() => [
  { key: "at", label: t("system.history.column.at"), width: "170px" },
  { key: "service", label: t("system.history.column.service"), truncate: true },
  { key: "method", label: t("system.history.column.method"), width: "90px" },
  { key: "status", label: t("system.history.column.status"), width: "90px" },
  {
    key: "duration",
    label: t("system.history.column.duration"),
    width: "110px",
    phone: false,
  },
]);

const statusTone = (status: number) =>
  status < 400
    ? ("ok" as const)
    : status < 500
      ? ("warn" as const)
      : ("bad" as const);

// ---- the retention policy -------------------------------------------------------

const editing = ref<{
  enabled: boolean;
  retentionHours: string;
  maxEntries: string;
} | null>(null);
const editProblem = ref("");
const review = ref<{
  planId: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");

function openPolicy(): void {
  const policy = state.value?.policy;
  if (!policy) return;
  editing.value = {
    enabled: policy.enabled,
    retentionHours: String(policy.retentionHours),
    maxEntries: String(policy.maxEntries),
  };
  editProblem.value = "";
}

async function submitPolicy(): Promise<void> {
  const d = editing.value;
  if (!d || busy.value) return;
  const hours = Number(d.retentionHours);
  const max = Number(d.maxEntries);
  if (
    !Number.isInteger(hours) ||
    hours < 1 ||
    !Number.isInteger(max) ||
    max < 1
  ) {
    editProblem.value = t("system.history.error.numbers");
    return;
  }
  busy.value = true;
  editProblem.value = "";
  try {
    const state = stateQuery.data.value;
    const plan = await previewPolicy(state?.version ?? 0, {
      enabled: d.enabled,
      retentionHours: hours,
      maxEntries: max,
    });
    review.value = {
      planId: plan.id,
      changes: [
        {
          field: "enabled",
          before: state?.policy.enabled ? "on" : "off",
          after: d.enabled ? "on" : "off",
        },
        {
          field: "retention",
          before: String(state?.policy.retentionHours ?? ""),
          after: d.retentionHours,
        },
        {
          field: "max",
          before: String(state?.policy.maxEntries ?? ""),
          after: d.maxEntries,
        },
      ],
    };
    editing.value = null;
  } catch (e) {
    editProblem.value = t(accessLogProblem(e));
  } finally {
    busy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    await executePolicy(current.planId);
    review.value = null;
    notice.value = { tone: "notice", text: t("system.history.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(accessLogProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelPolicy(current.planId).catch(() => undefined);
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.history.title") }}</template>
    <template #description>{{ t("system.history.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openPolicy">
        {{ t("system.history.policy") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="stateError && writable" tone="error">
    {{ t(accessLogProblem(stateError)) }}
  </AppAlert>
  <p
    v-else-if="stateQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && state">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('system.history.policyTitle')">
      <div class="grid gap-2 px-5 py-4 text-[13px]">
        <div class="flex items-center gap-2">
          <AppStatus :tone="state.policy.enabled ? 'ok' : 'muted'">
            {{
              state.policy.enabled
                ? t("system.history.enabled")
                : t("system.history.disabled")
            }}
          </AppStatus>
          <span class="text-muted">
            {{ t("system.history.retained") }}: {{ state.retained }}
            <template v-if="state.dropped">
              · {{ t("system.history.dropped") }}: {{ state.dropped }}
            </template>
          </span>
        </div>
        <p class="text-muted">
          {{
            t("system.history.retention", {
              hours: state.policy.retentionHours,
              max: state.policy.maxEntries,
            })
          }}
        </p>
      </div>
    </AppCard>

    <AppCard :title="t('system.history.query')">
      <template #badge>
        <span class="count">{{ entries.length }}</span>
      </template>
      <div class="flex flex-wrap items-end gap-3 px-5 pt-4">
        <AppField v-slot="{ id }" :label="t('system.history.field.service')">
          <AppInput
            :id="id"
            v-model="filters.service"
            name="log-service"
            autocomplete="off"
            spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.status')">
          <AppSelect
            :id="id"
            v-model="filters.statusClass"
            name="log-status"
            :label="t('system.history.field.status')"
            fill
          >
            <option value="">—</option>
            <option value="2">2xx</option>
            <option value="3">3xx</option>
            <option value="4">4xx</option>
            <option value="5">5xx</option>
          </AppSelect>
        </AppField>
        <AppButton :loading="queryBusy" @click="firstPage">
          {{ t("system.history.search") }}
        </AppButton>
      </div>
      <AppAlert v-if="queryProblem" tone="error" class="mx-5 mt-3">{{
        queryProblem
      }}</AppAlert>
      <AppTable
        v-if="entries.length"
        class="pt-2"
        :label="t('system.history.query')"
        :columns="columns"
        :rows="entries"
        :row-key="(row: AccessLogEntry) => row.id"
        :titles="{ service: (row: AccessLogEntry) => row.service }"
        :sortable="['at']"
      >
        <template #cell-at="{ row }">
          <span class="tnum text-[13px]">{{
            row.at.slice(0, 19).replace("T", " ")
          }}</span>
        </template>
        <template #cell-service="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">{{
            row.service
          }}</span>
        </template>
        <template #cell-method="{ row }">
          <span class="text-[13px]">{{ row.method }}</span>
        </template>
        <template #cell-status="{ row }">
          <AppStatus :tone="statusTone(row.status)">
            {{ row.status }}
          </AppStatus>
        </template>
        <template #cell-duration="{ row }">
          <span class="tnum text-[13px]">{{ row.durationMs }} ms</span>
        </template>
      </AppTable>
      <p v-else-if="!queryBusy" class="px-5 py-4 text-[13px] text-muted">
        {{ t("system.history.empty") }}
      </p>
      <div
        v-if="canGoNext || pages.length > 1"
        class="flex justify-end border-t border-hair px-5 py-3"
      >
        <AppButton v-if="canGoNext" :loading="queryBusy" @click="nextPage">
          {{ t("system.history.next") }}
        </AppButton>
      </div>
    </AppCard>

    <!-- the retention policy editor -->
    <AppDialog
      v-if="editing"
      :open="editing !== null"
      :title="t('system.history.policyTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (editing = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitPolicy">
        <div class="flex items-center gap-3">
          <AppSwitch
            v-model="editing.enabled"
            :label="t('system.history.enabled')"
          />
          <span class="text-[13px]">{{ t("system.history.enabled") }}</span>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('system.history.field.retentionHours')"
        >
          <AppInput
            :id="id"
            v-model="editing.retentionHours"
            name="log-hours"
            inputmode="numeric"
            class="tnum font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.maxEntries')">
          <AppInput
            :id="id"
            v-model="editing.maxEntries"
            name="log-max"
            inputmode="numeric"
            class="tnum font-mono"
          />
        </AppField>
        <AppAlert v-if="editProblem" tone="error">{{ editProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="editing = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('system.history.reviewTitle')"
      :description="t('system.history.reviewBody')"
      :changes="review?.changes ?? []"
      :labels="{
        enabled: t('system.history.enabled'),
        retention: t('system.history.field.retentionHours'),
        max: t('system.history.field.maxEntries'),
      }"
      :values="{
        on: t('system.history.on'),
        off: t('system.history.disabled'),
      }"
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
