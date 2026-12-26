<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { executionKey } from "../../app/api";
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
import {
  cancelService,
  executeService,
  previewService,
  serviceProblem,
} from "../services/model";
import { useServices } from "../services/useServices";
import {
  accessLogProblem,
  cancelPolicy,
  executePolicy,
  fetchAccessLogState,
  policyReceipt,
  previewPolicy,
  queryAccessLog,
  type AccessLogEntry,
  type AccessLogQuery,
} from "./history/model";
import {
  auditProblem,
  exportAudit,
  exportAuditAll,
  fetchHistoryState,
  momentUTC,
  queryAudit,
  type AuditEntry,
  type AuditFilter,
  type JobView,
} from "./history/audit";

const { t, locale } = useI18n();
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

const resultTone = (status: string) =>
  status === "succeeded"
    ? "ok"
    : status === "failed"
      ? "bad"
      : status === "running"
        ? "warn"
        : "muted";

const auditColumns = computed<Column[]>(() => [
  { key: "at", label: t("system.history.column.at"), width: "160px" },
  { key: "service", label: t("system.history.column.service"), truncate: true },
  {
    key: "action",
    label: t("system.history.column.action"),
    truncate: true,
    phone: false,
  },
  { key: "status", label: t("system.history.column.result"), width: "130px" },
  {
    key: "actor",
    label: t("system.history.column.actor"),
    width: "140px",
    phone: false,
  },
]);

const jobColumns = computed<Column[]>(() => [
  { key: "at", label: t("system.history.column.at"), width: "160px" },
  { key: "service", label: t("system.history.column.service"), truncate: true },
  {
    key: "operation",
    label: t("system.history.column.action"),
    truncate: true,
    phone: false,
  },
  { key: "status", label: t("system.history.column.result"), width: "170px" },
]);

// ---- which record is open --------------------------------------------------------

type Tab = "access" | "audit" | "jobs";
const tab = ref<Tab>("access");

// ---- the audit record ------------------------------------------------------------

const auditFilters = ref({
  service: "",
  action: "",
  status: "",
  from: "",
  until: "",
});
const auditLimit = ref("25");
const auditEntries = ref<AuditEntry[]>([]);
const auditCursor = ref<string | null>(null);
const auditStack = ref<(string | null)[]>([]);
const auditBusy = ref(false);
const auditProblemText = ref("");
const auditAt = ref("");

async function runAudit(cursor?: string, back?: boolean): Promise<void> {
  if (auditBusy.value) return;
  auditBusy.value = true;
  auditProblemText.value = "";
  try {
    const filter: AuditFilter = {
      ...(auditFilters.value.service.trim()
        ? { service: auditFilters.value.service.trim() }
        : {}),
      ...(auditFilters.value.action.trim()
        ? { action: auditFilters.value.action.trim() }
        : {}),
      ...(auditFilters.value.status
        ? { status: auditFilters.value.status }
        : {}),
      ...(auditFilters.value.from
        ? { from: momentUTC(auditFilters.value.from) }
        : {}),
      ...(auditFilters.value.until
        ? { until: momentUTC(auditFilters.value.until) }
        : {}),
    };
    const page = await queryAudit(
      filter,
      Number(auditLimit.value) || 25,
      cursor,
    );
    auditEntries.value = page.entries;
    auditAt.value = page.snapshotAt;
    auditCursor.value = page.nextCursor ?? null;
    if (!back) auditStack.value.push(cursor ?? null);
  } catch (e) {
    auditProblemText.value = t(auditProblem(e));
  } finally {
    auditBusy.value = false;
  }
}

function auditFirst(): void {
  auditStack.value = [];
  void runAudit();
}

function auditNext(): void {
  if (auditCursor.value) void runAudit(auditCursor.value);
}

function auditBack(): void {
  if (auditStack.value.length < 2) return;
  auditStack.value.pop();
  const previous = auditStack.value[auditStack.value.length - 1]!;
  auditStack.value.pop();
  void runAudit(previous, true);
}

function auditExport(all: boolean, format: "markdown" | "csv"): void {
  const filter: AuditFilter = {
    ...(auditFilters.value.service.trim()
      ? { service: auditFilters.value.service.trim() }
      : {}),
    ...(auditFilters.value.action.trim()
      ? { action: auditFilters.value.action.trim() }
      : {}),
    ...(auditFilters.value.status ? { status: auditFilters.value.status } : {}),
    ...(auditFilters.value.from
      ? { from: momentUTC(auditFilters.value.from) }
      : {}),
    ...(auditFilters.value.until
      ? { until: momentUTC(auditFilters.value.until) }
      : {}),
  };
  const ask = all
    ? exportAuditAll(filter, locale.value, format)
    : exportAudit(filter, Number(auditLimit.value) || 25, locale.value, format);
  void ask
    .then((file) => {
      const url = URL.createObjectURL(new Blob([file.content]));
      const link = document.createElement("a");
      link.href = url;
      link.download =
        file.filename || `happy-audit.${format === "csv" ? "csv" : "md"}`;
      link.click();
      URL.revokeObjectURL(url);
    })
    .catch((e) => {
      notice.value = { tone: "error", text: t(auditProblem(e)) };
    });
}

// ---- the jobs and the snapshots --------------------------------------------------

const stateHistoryQuery = useQuery({
  queryKey: ["history-state"],
  queryFn: fetchHistoryState,
  refetchInterval: 60_000,
  retry: false,
  enabled: computed(() => writable.value && tab.value === "jobs"),
});
const historyState = computed(() => stateHistoryQuery.data.value);
const jobRows = computed<JobView[]>(() =>
  [...(historyState.value?.jobs ?? [])].sort((a, b) =>
    b.at.localeCompare(a.at),
  ),
);
const snapshots = computed(() =>
  [...(historyState.value?.snapshots ?? [])].sort(
    (a, b) => b.version - a.version,
  ),
);
const openSnapshot = ref<number | null>(null);

const snapshotServices = (version: number): Record<string, unknown>[] =>
  snapshots.value.find((s) => s.version === version)?.services ?? [];

/** Puts one snapshot service back: reviewed like any change, then committed. */
async function restoreSnapshot(
  service: Record<string, unknown>,
): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  try {
    const plan = await previewService(service);
    reviewKind.value = "restore";
    review.value = {
      planId: plan.id,
      key: executionKey(),
      changes: [
        {
          field: t("system.history.column.action"),
          before: t("system.history.snapshotNow"),
          after: t("system.history.snapshotRestore", {
            version: String(openSnapshot.value ?? 0),
          }),
        },
        {
          field: t("system.history.column.service"),
          before: "",
          after: String(service.name ?? ""),
        },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(serviceProblem(e)) };
  } finally {
    busy.value = false;
  }
}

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
const reviewKind = ref<"policy" | "restore">("policy");
const review = ref<{
  planId: string;
  /** The key the ask will be confirmed with. */
  key: string;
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
  reviewKind.value = "policy";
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
      key: executionKey(),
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
    if (reviewKind.value === "restore") {
      await executeService({ id: current.planId } as never);
      review.value = null;
      notice.value = {
        tone: "notice",
        text: t("system.history.result.applied"),
      };
      await queryClient.invalidateQueries({ queryKey: ["history-state"] });
      await refresh();
    } else {
      const job = await executePolicy(current.planId, current.key);
      // An answer that went missing is read back by the key it was asked with.
      const settled =
        job.status === "unknown"
          ? await policyReceipt(current.planId, current.key)
          : job;
      review.value = null;
      notice.value =
        settled.status === "succeeded"
          ? { tone: "notice", text: t("system.history.result.applied") }
          : { tone: "error", text: t("common.error.generic") };
      await refresh();
    }
  } catch (e) {
    reviewProblem.value = t(
      reviewKind.value === "restore" ? serviceProblem(e) : accessLogProblem(e),
    );
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  const kind = reviewKind.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value) {
    if (kind === "restore")
      void cancelService(current.planId).catch(() => undefined);
    else void cancelPolicy(current.planId).catch(() => undefined);
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.history.title") }}</template>
    <template #description>{{ t("system.history.description") }}</template>
    <template v-if="writable && tab === 'access'" #actions>
      <AppButton variant="primary" @click="openPolicy">
        {{ t("system.history.policy") }}
      </AppButton>
    </template>
  </PageHeader>

  <!-- the three records this page holds -->
  <div v-if="writable" class="tabs" role="tablist">
    <button
      v-for="one in [
        { key: 'access', label: t('system.history.tab.access') },
        { key: 'audit', label: t('system.history.tab.audit') },
        { key: 'jobs', label: t('system.history.tab.jobs') },
      ]"
      :key="one.key"
      type="button"
      role="tab"
      :aria-selected="tab === one.key"
      :class="{ active: tab === one.key }"
      @click="tab = one.key"
    >
      {{ one.label }}
    </button>
  </div>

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

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

  <template v-if="writable && tab === 'access' && state">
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
            :spellcheck="false"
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
  </template>

  <!-- the audit record -->
  <template v-if="writable && tab === 'audit'">
    <AppCard :title="t('system.history.auditTitle')">
      <template #badge>
        <span class="count">{{ auditEntries.length }}</span>
      </template>
      <div class="flex flex-wrap items-end gap-3 px-5 pt-4">
        <AppField v-slot="{ id }" :label="t('system.history.field.service')">
          <AppInput
            :id="id"
            v-model="auditFilters.service"
            name="audit-service"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.action')">
          <AppInput
            :id="id"
            v-model="auditFilters.action"
            name="audit-action"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.status')">
          <AppSelect
            :id="id"
            v-model="auditFilters.status"
            name="audit-status"
            :label="t('system.history.field.status')"
            fill
          >
            <option value="">—</option>
            <option value="succeeded">succeeded</option>
            <option value="failed">failed</option>
            <option value="running">running</option>
            <option value="unknown">unknown</option>
          </AppSelect>
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.from')">
          <AppInput
            :id="id"
            v-model="auditFilters.from"
            name="audit-from"
            type="datetime-local"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.until')">
          <AppInput
            :id="id"
            v-model="auditFilters.until"
            name="audit-until"
            type="datetime-local"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.history.field.limit')">
          <AppSelect
            :id="id"
            v-model="auditLimit"
            name="audit-limit"
            :label="t('system.history.field.limit')"
            fill
          >
            <option value="25">25</option>
            <option value="50">50</option>
            <option value="100">100</option>
          </AppSelect>
        </AppField>
        <AppButton :loading="auditBusy" @click="auditFirst">
          {{ t("system.history.search") }}
        </AppButton>
      </div>
      <AppAlert v-if="auditProblemText" tone="error" class="mx-5 mt-3">{{
        auditProblemText
      }}</AppAlert>
      <AppTable
        v-if="auditEntries.length"
        class="pt-2"
        :label="t('system.history.auditTitle')"
        :columns="auditColumns"
        :rows="auditEntries"
        :row-key="(row: AuditEntry) => row.id"
        :titles="{ service: (row: AuditEntry) => row.service }"
        :sortable="['at']"
      >
        <template #cell-at="{ row }">
          <span class="tnum text-[13px]">{{
            row.at.slice(0, 19).replace("T", " ")
          }}</span>
        </template>
        <template #cell-service="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">{{
            row.service || "—"
          }}</span>
        </template>
        <template #cell-action="{ row }">
          <span class="font-mono text-[13px]">{{ row.action }}</span>
        </template>
        <template #cell-status="{ row }">
          <AppStatus :tone="resultTone(row.status)">
            {{ row.status }}
          </AppStatus>
        </template>
        <template #cell-actor="{ row }">
          <span class="text-[13px]">{{ row.actor }}</span>
        </template>
      </AppTable>
      <p v-else-if="!auditBusy" class="px-5 py-4 text-[13px] text-muted">
        {{ t("system.history.auditEmpty") }}
      </p>
      <div
        class="flex flex-wrap items-center justify-between gap-2 border-t border-hair px-5 py-3"
      >
        <span class="text-xs text-muted">
          {{
            auditAt
              ? t("system.history.snapshotAt", {
                  time: auditAt.slice(0, 19).replace("T", " "),
                })
              : ""
          }}
        </span>
        <div class="flex flex-wrap items-center gap-2">
          <AppButton
            v-if="auditStack.length > 1"
            size="sm"
            :loading="auditBusy"
            @click="auditBack"
          >
            {{ t("system.history.back") }}
          </AppButton>
          <AppButton
            v-if="auditCursor"
            size="sm"
            :loading="auditBusy"
            @click="auditNext"
          >
            {{ t("system.history.next") }}
          </AppButton>
          <AppButton
            size="sm"
            :disabled="!auditEntries.length"
            @click="auditExport(false, 'markdown')"
          >
            {{ t("system.history.exportMd") }}
          </AppButton>
          <AppButton
            size="sm"
            :disabled="!auditEntries.length"
            @click="auditExport(false, 'csv')"
          >
            {{ t("system.history.exportCsv") }}
          </AppButton>
          <AppButton size="sm" @click="auditExport(true, 'markdown')">
            {{ t("system.history.exportAllMd") }}
          </AppButton>
          <AppButton size="sm" @click="auditExport(true, 'csv')">
            {{ t("system.history.exportAllCsv") }}
          </AppButton>
        </div>
      </div>
    </AppCard>
  </template>

  <!-- the jobs, and the versions they left behind -->
  <template v-if="writable && tab === 'jobs'">
    <p
      v-if="stateHistoryQuery.isPending.value"
      role="status"
      class="text-sm text-muted"
    >
      {{ t("common.loading") }}
    </p>
    <AppAlert v-else-if="stateHistoryQuery.error.value" tone="error">
      {{ t("common.error.generic") }}
    </AppAlert>
    <template v-else>
      <AppCard :title="t('system.history.jobsTitle')">
        <template #badge>
          <span class="count">{{ jobRows.length }}</span>
        </template>
        <AppTable
          v-if="jobRows.length"
          class="pt-2"
          :label="t('system.history.jobsTitle')"
          :columns="jobColumns"
          :rows="jobRows"
          :row-key="(row: JobView) => row.id"
          :sortable="['at']"
        >
          <template #cell-at="{ row }">
            <span class="tnum text-[13px]">{{
              row.at.slice(0, 19).replace("T", " ")
            }}</span>
          </template>
          <template #cell-service="{ row }">
            <span class="block max-w-full truncate font-mono text-[13px]">{{
              row.service || "—"
            }}</span>
          </template>
          <template #cell-operation="{ row }">
            <span class="font-mono text-[13px]">{{
              row.operation || "—"
            }}</span>
          </template>
          <template #cell-status="{ row }">
            <AppStatus :tone="resultTone(row.status)">
              {{ row.status }}
              <template v-if="row.code"> · {{ row.code }}</template>
            </AppStatus>
          </template>
        </AppTable>
        <p v-else class="px-5 py-4 text-[13px] text-muted">
          {{ t("system.history.jobsEmpty") }}
        </p>
      </AppCard>

      <AppCard :title="t('system.history.snapshotsTitle')">
        <template #badge>
          <span class="count">{{ snapshots.length }}</span>
        </template>
        <p class="px-5 pt-4 text-[13px] text-muted">
          {{ t("system.history.snapshotsBody") }}
        </p>
        <ul class="grid px-5 pb-4 pt-2">
          <li
            v-for="snapshot in snapshots.slice(0, 10)"
            :key="snapshot.version"
            class="flex flex-wrap items-center gap-3 border-b border-hair py-2 text-[13px] last:border-b-0"
          >
            <span class="tnum font-medium">v{{ snapshot.version }}</span>
            <span class="text-muted">
              {{
                t("system.history.snapshotServices", {
                  n: snapshot.services.length,
                })
              }}
            </span>
            <span class="flex-1" />
            <AppButton
              size="sm"
              @click="
                openSnapshot =
                  openSnapshot === snapshot.version ? null : snapshot.version
              "
            >
              {{
                openSnapshot === snapshot.version
                  ? t("system.history.hide")
                  : t("system.history.load")
              }}
            </AppButton>
          </li>
        </ul>
        <div
          v-if="openSnapshot !== null"
          class="border-t border-hair px-5 py-4"
        >
          <ul class="grid gap-1">
            <li
              v-for="service in snapshotServices(openSnapshot)"
              :key="String(service.name)"
              class="flex flex-wrap items-center gap-2 text-[13px]"
            >
              <span class="font-mono">{{ service.name }}</span>
              <span class="text-muted">{{ service.kind || "—" }}</span>
              <span class="flex-1" />
              <AppButton
                size="sm"
                :disabled="busy"
                @click="restoreSnapshot(service)"
              >
                {{ t("system.history.restore") }}
              </AppButton>
            </li>
          </ul>
          <p
            v-if="!snapshotServices(openSnapshot).length"
            class="text-[13px] text-muted"
          >
            {{ t("system.history.snapshotEmpty") }}
          </p>
        </div>
      </AppCard>
    </template>
  </template>

  <template v-if="writable && tab === 'access' && state"> </template>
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
    :title="
      reviewKind === 'restore'
        ? t('system.history.restoreTitle')
        : t('system.history.reviewTitle')
    "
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

<style scoped>
.tabs {
  display: flex;
  gap: 6px;
  margin-bottom: 4px;
}
.tabs button {
  padding: 6px 14px;
  border: 1px solid var(--hair);
  border-radius: 999px;
  background: transparent;
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
}
.tabs button:hover {
  background: var(--raised);
}
.tabs button.active {
  background: var(--raised);
  border-color: transparent;
  color: var(--ink);
}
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
