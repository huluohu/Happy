<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { formatMoment, clockFor } from "../overview/model";
import ChangeReviewDialog from "./ChangeReviewDialog.vue";
import {
  bulkStoppable,
  bulkStopProblem,
  bulkStopReceipts,
  bulkStopOver,
  cancelBulkStop,
  cancelService,
  executeService,
  exportProblem,
  exportServiceConfig,
  kindRoute,
  previewBulkStop,
  previewService,
  readBulkStop,
  serviceProblem,
  startBulkStop,
  type BulkStopReceipt,
  type BulkStopReview,
  type BulkStopStatus,
  type StoredSpec,
} from "./model";
import { useServices } from "./useServices";

/**
 * Every service the instance holds, whatever kind, in one table. The
 * per-kind pages still own the editing; this page answers "what is there,
 * what is it doing", stops many at once, and carries the configuration out.
 */

const { t, locale } = useI18n();
const queryClient = useQueryClient();
const { data: services, isPending } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);
const list = computed(() => services.value?.services ?? []);
const version = computed(() => services.value?.version ?? 0);

// ---- what the table shows -------------------------------------------------------

const search = ref("");
const kindFilter = ref("");
const stateFilter = ref("");

const kindOf = (s: StoredSpec): string =>
  typeof s.kind === "string" && s.kind ? s.kind : "other";
const kinds = computed(() => [...new Set(list.value.map(kindOf))].sort());

const shown = computed(() =>
  list.value.filter((s) => {
    if (
      search.value &&
      !s.name.toLowerCase().includes(search.value.toLowerCase())
    )
      return false;
    if (kindFilter.value && kindOf(s) !== kindFilter.value) return false;
    if (stateFilter.value === "on" && !s.enabled) return false;
    if (stateFilter.value === "off" && s.enabled) return false;
    return true;
  }),
);

const runtimeOf = (s: StoredSpec) => services.value?.runtime[s.name] ?? "";
const labelOf = (s: StoredSpec) => kindLabel(s.kind);
const viewRoute = (s: StoredSpec) => kindRoute(s.kind);
const stateOf = (s: StoredSpec) => {
  if (runtimeOf(s) === "failed") return "failed";
  if (runtimeOf(s) === "starting" || runtimeOf(s) === "stopping")
    return "changing";
  if (!s.enabled) return "disabled";
  if (runtimeOf(s) === "running") return "running";
  return "idle";
};
const stateTone = (state: string) =>
  state === "running"
    ? "ok"
    : state === "failed"
      ? "bad"
      : state === "changing"
        ? "warn"
        : "muted";

const clock = computed(() => clockFor(locale.value, new Date()));
const kindLabel = (kind: unknown) =>
  t(
    `services.kind.${typeof kind === "string" && kind ? kind : "other"}`,
    String(kind),
  );

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- selection -------------------------------------------------------------------

/** Only the kinds the instance stops in batches can be selected at all. */
// Only a kind the instance stops in batches, and still running, can be
// picked: a disabled service has nothing to stop, and the instance refuses
// a batch that names one.
const selectable = computed(() =>
  shown.value.filter((s) => bulkStoppable(s.kind) && s.enabled === true),
);
const selected = ref(new Set<string>());
const allSelected = computed(
  () =>
    selectable.value.length > 0 &&
    selectable.value.every((s) => selected.value.has(s.name)),
);
function selectAll(checked: boolean): void {
  selected.value = checked
    ? new Set(selectable.value.map((s) => s.name))
    : new Set();
}
function selectOne(name: string, checked: boolean): void {
  const next = new Set(selected.value);
  if (checked) next.add(name);
  else next.delete(name);
  selected.value = next;
}

// What the list no longer offers cannot stay picked.
watch(list, () => {
  const offered = new Set(selectable.value.map((s) => s.name));
  for (const name of [...selected.value])
    if (!offered.has(name)) selected.value.delete(name);
});

// ---- enabling and disabling one service ------------------------------------------

const review = ref<{
  plan: Awaited<ReturnType<typeof previewService>>;
  name: string;
  enabled: boolean;
} | null>(null);
const reviewProblem = ref("");

async function toggle(s: StoredSpec, enabled: boolean): Promise<void> {
  if (busy.value || s.enabled === enabled) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewService({ ...s, enabled });
    review.value = { plan, name: s.name, enabled };
  } catch (e) {
    notice.value = { tone: "error", text: t(serviceProblem(e)) };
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
    await executeService(current.plan);
    review.value = null;
    notice.value = { tone: "notice", text: t("services.result.applied") };
    await refresh();
  } catch (e) {
    try {
      await cancelService(current.plan.id);
    } catch {
      // the plan expires on its own
    }
    reviewProblem.value = t(serviceProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelService(current.plan.id).catch(() => undefined);
}

// ---- stopping many at once -------------------------------------------------------

const bulkPhase = ref<"review" | "running" | "done">("review");
// The run's own open state: a list that refreshes underneath must not close
// the receipts the reader is looking at.
const bulkOpen = ref(false);
const bulkProblem = ref("");
const bulkReview = ref<BulkStopReview | null>(null);
const bulkStatus = ref<BulkStopStatus | null>(null);
const receipts = ref<BulkStopReceipt[]>([]);

const selectedNames = computed(() =>
  list.value
    .filter((s) => selected.value.has(s.name))
    .map((s) => s.name)
    .sort(),
);

function openBulk(): void {
  if (selectedNames.value.length === 0 || busy.value) return;
  bulkOpen.value = true;
  bulkPhase.value = "review";
  bulkProblem.value = "";
  bulkReview.value = null;
  bulkStatus.value = null;
  receipts.value = [];
  void prepareBulk();
}

async function prepareBulk(): Promise<void> {
  busy.value = true;
  bulkProblem.value = "";
  try {
    bulkReview.value = await previewBulkStop(
      selectedNames.value,
      version.value,
    );
  } catch (e) {
    // Nothing to review: the page keeps the reason and the dialog goes.
    bulkProblem.value = "";
    notice.value = { tone: "error", text: t(bulkStopProblem(e)) };
    closeBulk();
  } finally {
    busy.value = false;
  }
}

function itemState(state: string): string {
  return t(`services.bulk.item.${state}`, state);
}

async function confirmBulk(): Promise<void> {
  const current = bulkReview.value;
  if (!current || busy.value) return;
  busy.value = true;
  bulkProblem.value = "";
  try {
    bulkStatus.value = await startBulkStop(current.batchId, current.digest);
    bulkPhase.value = "running";
    pollBulk();
  } catch (e) {
    bulkProblem.value = t(bulkStopProblem(e));
  } finally {
    busy.value = false;
  }
}

let timer: number | undefined;

function pollBulk(): void {
  window.clearTimeout(timer);
  timer = window.setTimeout(() => void checkBulk(), 1_500);
}

async function checkBulk(): Promise<void> {
  const batch = bulkReview.value;
  if (!batch || bulkPhase.value !== "running") return;
  try {
    const status = await readBulkStop(batch.batchId);
    bulkStatus.value = status;
    if (bulkStopOver(status.state)) await finishBulk();
    else pollBulk();
  } catch (e) {
    // A poll that fails once is not a failed run; the next one decides.
    if (bulkPhase.value === "running") pollBulk();
    else bulkProblem.value = t(bulkStopProblem(e));
  }
}

async function finishBulk(): Promise<void> {
  const batch = bulkReview.value;
  if (!batch) return;
  try {
    receipts.value = await bulkStopReceipts(
      batch.items.map((item) => ({
        name: item.name,
        childPlanId: item.childPlanId,
      })),
    );
  } catch {
    // The table above already says how each item ended.
  }
  bulkPhase.value = "done";
  await refresh();
}

async function stopBulk(): Promise<void> {
  const batch = bulkReview.value;
  if (!batch || busy.value) return;
  busy.value = true;
  try {
    await cancelBulkStop(batch.batchId);
  } catch (e) {
    bulkProblem.value = t(bulkStopProblem(e));
  } finally {
    busy.value = false;
  }
}

function closeBulk(): void {
  window.clearTimeout(timer);
  bulkOpen.value = false;
  bulkPhase.value = "review";
  bulkReview.value = null;
  bulkStatus.value = null;
  receipts.value = [];
  bulkProblem.value = "";
  selected.value = new Set();
}

const bulkExpiry = computed(() =>
  bulkReview.value ? formatMoment(bulkReview.value.expiresAt, clock.value) : "",
);

onBeforeUnmount(() => window.clearTimeout(timer));

// ---- carrying the configuration out ---------------------------------------------

const exporting = ref(false);
const exportScope = ref<"all" | "selected">("all");
const exportTrouble = ref("");

const exportNames = computed(() =>
  exportScope.value === "selected"
    ? selectedNames.value
    : list.value.map((s) => s.name).sort(),
);

async function runExport(): Promise<void> {
  if (busy.value || exportNames.value.length === 0) return;
  busy.value = true;
  exportTrouble.value = "";
  try {
    const file = await exportServiceConfig(version.value, exportNames.value);
    const url = URL.createObjectURL(new Blob([file.content]));
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename || "happy-services.json";
    link.click();
    URL.revokeObjectURL(url);
    notice.value = {
      tone: "notice",
      text: t("services.export.done", { filename: file.filename }),
    };
    exporting.value = false;
  } catch (e) {
    exportTrouble.value = t(exportProblem(e));
  } finally {
    busy.value = false;
  }
}

const columns = computed<Column[]>(() => [
  { key: "pick", label: "", width: "36px" },
  { key: "name", label: t("services.column.name"), truncate: true },
  { key: "route", label: t("services.column.route"), truncate: true },
  { key: "state", label: t("services.column.state"), width: "140px" },
  {
    key: "actions",
    label: t("services.column.actions"),
    width: "140px",
    phone: false,
  },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("services.page.title") }}</template>
    <template #description>{{ t("services.page.description") }}</template>
    <template v-if="writable && list.length" #actions>
      <AppButton :disabled="selected.size === 0 || busy" @click="openBulk">
        {{ t("services.page.bulk") }}
      </AppButton>
      <AppButton variant="primary" @click="exporting = true">
        {{ t("services.page.export") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <p v-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else>
    <AppCard :title="t('services.page.title')">
      <template #badge>
        <span class="count tnum">{{ shown.length }}</span>
      </template>
      <div class="filters px-5 pt-4">
        <AppField v-slot="{ id }" :label="t('services.page.search')">
          <AppInput
            :id="id"
            v-model="search"
            name="services-search"
            :placeholder="t('services.page.search')"
            autocomplete="off"
          />
        </AppField>
        <AppSelect
          v-model="kindFilter"
          name="services-kind"
          :label="t('services.page.kind')"
          fill
        >
          <option value="">{{ t("services.filter.all") }}</option>
          <option v-for="kind in kinds" :key="kind" :value="kind">
            {{ kindLabel(kind) }}
          </option>
        </AppSelect>
        <AppSelect
          v-model="stateFilter"
          name="services-state"
          :label="t('services.page.state')"
          fill
        >
          <option value="">{{ t("services.filter.all") }}</option>
          <option value="on">{{ t("services.filter.on") }}</option>
          <option value="off">{{ t("services.filter.off") }}</option>
        </AppSelect>
      </div>

      <div
        v-if="selectable.length"
        class="flex items-center justify-between px-5 pb-1 pt-2 text-[13px]"
      >
        <AppCheckbox
          :model-value="allSelected"
          name="services-select-all"
          @update:model-value="selectAll($event)"
        >
          {{ t("services.page.selectAll") }}
        </AppCheckbox>
        <span class="text-muted tnum">
          {{ t("services.page.selectedCount", { n: selected.size }) }}
        </span>
      </div>
      <AppTable
        v-if="shown.length"
        class="pt-2"
        :label="t('services.page.title')"
        :columns="columns"
        :rows="shown"
        :row-key="(row: StoredSpec) => row.name"
        :titles="{ name: (row: StoredSpec) => row.name }"
      >
        <template #cell-pick="{ row }">
          <AppCheckbox
            v-if="bulkStoppable(row.kind)"
            :model-value="selected.has(row.name)"
            :name="`services-pick-${row.name}`"
            @update:model-value="selectOne(row.name, $event)"
          >
            <span class="sr-only">{{
              t("services.page.select", { name: row.name })
            }}</span>
          </AppCheckbox>
        </template>
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate text-[13px] font-medium">
            {{ row.name }}
          </span>
          <span class="block max-w-full truncate text-xs text-muted">
            {{ labelOf(row) }}
          </span>
        </template>
        <template #cell-route="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">
            {{ row.listen }}
          </span>
          <span
            v-if="row.target"
            class="block max-w-full truncate font-mono text-xs text-muted"
          >
            → {{ row.target }}
          </span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateTone(stateOf(row))">
            {{ t(`services.state.${stateOf(row)}`) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex items-center gap-1.5">
            <AppSwitch
              :model-value="row.enabled === true"
              :label="
                t(row.enabled === true ? 'common.disable' : 'common.enable')
              "
              :disabled="busy"
              @update:model-value="toggle(row, $event === true)"
            />
            <RouterLink
              v-if="viewRoute(row)"
              class="linkbtn"
              :to="{ name: viewRoute(row) }"
            >
              {{ t("services.page.view") }}
            </RouterLink>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        list.length ? t("services.page.noMatch") : t("services.page.empty")
      }}</AppEmptyState>
    </AppCard>
  </template>

  <!-- one service's change, reviewed as everywhere -->
  <ChangeReviewDialog
    :open="review !== null"
    :title="
      review
        ? t(
            review.enabled
              ? 'services.review.enableTitle'
              : 'services.review.disableTitle',
            { name: review.name },
          )
        : ''
    "
    :description="t('services.review.body')"
    :changes="
      review
        ? [
            {
              field: t('services.column.state'),
              before: t(
                review.enabled
                  ? 'services.state.disabled'
                  : 'services.state.on',
              ),
              after: t(
                review.enabled
                  ? 'services.state.on'
                  : 'services.state.disabled',
              ),
            },
          ]
        : []
    "
    :labels="{}"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />

  <!-- stopping many: the review, the run, the receipts -->
  <AppDialog
    v-if="bulkOpen"
    :open="true"
    :title="t('services.bulk.title')"
    :close="t(bulkPhase === 'done' ? 'common.close' : 'common.cancel')"
    size="lg"
    :busy="busy"
    @update:open="!$event && !busy && closeBulk()"
  >
    <!-- what would stop -->
    <div v-if="bulkPhase === 'review'" class="grid gap-4">
      <p v-if="bulkReview" class="text-sm">
        {{ t("services.bulk.lead", { n: bulkReview.items.length }) }}
      </p>
      <AppAlert v-if="bulkProblem" tone="error">{{ bulkProblem }}</AppAlert>
      <template v-if="bulkReview">
        <ul class="max-h-48 overflow-y-auto rounded-card border border-hair">
          <li
            v-for="item in bulkReview.items"
            :key="item.name"
            class="flex items-center justify-between gap-3 border-b border-hair px-4 py-2 text-[13px] last:border-b-0"
          >
            <span class="font-medium">{{ item.name }}</span>
            <span class="text-muted">{{ kindLabel(item.kind) }}</span>
          </li>
        </ul>
        <div class="grid gap-1 rounded-card bg-raised px-4 py-3 text-[13px]">
          <p>{{ t("services.bulk.semantics") }}</p>
          <p>{{ t("services.bulk.restart") }}</p>
          <p>{{ t("services.bulk.capacity") }}</p>
        </div>
        <p class="text-xs text-muted">
          {{ t("services.bulk.until", { until: bulkExpiry }) }}
        </p>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="closeBulk">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton variant="danger" :loading="busy" @click="confirmBulk">
            {{ t("services.bulk.confirm", { n: bulkReview.items.length }) }}
          </AppButton>
        </div>
      </template>
      <p v-else role="status" class="text-sm text-muted">
        {{ t("common.loading") }}
      </p>
    </div>

    <!-- how it goes -->
    <div v-else-if="bulkPhase === 'running'" class="grid gap-4" role="status">
      <AppStatus tone="warn">
        {{ t(`services.bulk.batch.${bulkStatus?.state ?? "prepared"}`) }}
      </AppStatus>
      <p v-if="bulkStatus?.cancelRequested" class="text-sm text-muted">
        {{ t("services.bulk.cancelRequested") }}
      </p>
      <ul class="grid gap-1">
        <li
          v-for="item in bulkStatus?.items ?? []"
          :key="item.name"
          class="flex items-center justify-between gap-3 text-[13px]"
        >
          <span>{{ item.name }}</span>
          <AppStatus
            :tone="
              item.state === 'succeeded'
                ? 'ok'
                : item.state === 'failed'
                  ? 'bad'
                  : item.state === 'running'
                    ? 'warn'
                    : 'muted'
            "
          >
            {{ itemState(item.state) }}
          </AppStatus>
        </li>
      </ul>
      <AppAlert v-if="bulkProblem" tone="error">{{ bulkProblem }}</AppAlert>
      <div class="flex justify-end">
        <AppButton
          :disabled="busy || bulkStatus?.cancelRequested"
          @click="stopBulk"
        >
          {{ t("services.bulk.stopRun") }}
        </AppButton>
      </div>
    </div>

    <!-- what became of each -->
    <div v-else class="grid gap-4">
      <AppStatus tone="ok">
        {{ t(`services.bulk.batch.${bulkStatus?.state ?? "completed"}`) }}
      </AppStatus>
      <ul class="grid gap-1">
        <li
          v-for="(item, index) in bulkStatus?.items ?? []"
          :key="item.name"
          class="flex items-center justify-between gap-3 text-[13px]"
        >
          <span>{{ item.name }}</span>
          <span class="flex items-center gap-2">
            <AppStatus
              :tone="
                item.state === 'succeeded'
                  ? 'ok'
                  : item.state === 'failed'
                    ? 'bad'
                    : 'muted'
              "
            >
              {{ itemState(item.state) }}
            </AppStatus>
            <span v-if="receipts[index]" class="text-xs text-muted">
              {{
                receipts[index]!.observation === "receipt"
                  ? t("services.bulk.receipt.seen")
                  : t("services.bulk.receipt.unresolved")
              }}
            </span>
          </span>
        </li>
      </ul>
      <div class="flex justify-end">
        <AppButton variant="primary" @click="closeBulk">{{
          t("common.close")
        }}</AppButton>
      </div>
    </div>
  </AppDialog>

  <!-- the configuration, carried out -->
  <AppDialog
    v-if="exporting"
    :open="exporting"
    :title="t('services.export.title')"
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && !busy && (exporting = false)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="runExport">
      <p class="text-sm">{{ t("services.export.body") }}</p>
      <AppField :label="t('services.export.scope')">
        <AppSelect
          v-model="exportScope"
          name="services-export-scope"
          :label="t('services.export.scope')"
          fill
        >
          <option value="all">{{ t("services.export.all") }}</option>
          <option value="selected" :disabled="selected.size === 0">
            {{ t("services.export.selected", { n: selected.size }) }}
          </option>
        </AppSelect>
      </AppField>
      <p class="text-xs text-muted tnum">
        {{ t("services.export.count", { n: exportNames.length }) }}
      </p>
      <AppAlert v-if="exportTrouble" tone="error">{{ exportTrouble }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="exporting = false">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="primary" :loading="busy">
          {{ t("services.export.run") }}
        </AppButton>
      </div>
    </form>
  </AppDialog>
</template>

<style scoped>
.filters {
  display: grid;
  gap: 12px;
  grid-template-columns: 1fr;
}
@media (min-width: 640px) {
  .filters {
    grid-template-columns: minmax(0, 1fr) 180px 180px;
  }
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
.linkbtn {
  color: var(--accent-text);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.linkbtn:hover {
  text-decoration: underline;
}
</style>
