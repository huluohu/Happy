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
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelSchedule,
  executeSchedule,
  fetchSchedules,
  previewSchedule,
  scheduleProblem,
} from "./schedules/model";
import type { ScheduleItem } from "./schedules/model";

const { t, locale } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const schedulesQuery = useQuery({
  queryKey: ["schedules"],
  queryFn: fetchSchedules,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const state = computed(() => schedulesQuery.data.value);
const stateError = computed(() => schedulesQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["schedules"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "name", label: t("automation.schedules.column.name"), truncate: true },
  {
    key: "service",
    label: t("automation.schedules.column.service"),
    width: "150px",
    phone: false,
  },
  {
    key: "condition",
    label: t("automation.schedules.column.state"),
    width: "120px",
  },
  {
    key: "actions",
    label: t("automation.schedules.column.actions"),
    width: "100px",
  },
]);

const editProblem = ref("");

// ---- create and edit through the preview→execute contract ----

const editorOpen = ref(false);
const editor = ref({
  name: "",
  service: "",
  enabled: true,
  mode: "interval" as "interval" | "daily" | "cron",
  zone: "Asia/Shanghai",
  everySeconds: "300",
  at: "09:00",
  expression: "",
  until: "",
});
const editorOriginal = ref<string | null>(null);
const editorRevision = ref(0);
const editorInstanceId = ref<string | null>(null);

const editorProblems = computed(() => {
  const found: string[] = [];
  const d = editor.value;
  if (!d) return found;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name)) found.push("name");
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.service))
    found.push("service");
  if (d.mode === "interval") {
    const n = Number(d.everySeconds);
    if (!Number.isInteger(n) || n < 10 || n > 86400) found.push("interval");
  }
  if (d.mode === "daily" && !/^\d{2}:\d{2}$/.test(d.at)) found.push("at");
  if (d.mode === "cron" && !d.expression) found.push("expression");
  const until = new Date(d.until);
  if (Number.isNaN(until.getTime())) {
    found.push("until");
  } else if (
    until.getTime() <= Date.now() ||
    until.getTime() > Date.now() + 7 * 86400000
  ) {
    found.push("until");
  }
  return found;
});

// A problem names the field it belongs to; the alert spells the fields out in
// the reader's language instead of the internal key.
const problemField: Record<string, string> = {
  name: "name",
  service: "service",
  interval: "everySeconds",
  at: "at",
  expression: "expression",
  until: "until",
};
const editorProblemText = computed(() =>
  new Intl.ListFormat(locale.value, {
    style: "narrow",
    type: "conjunction",
  }).format(
    editorProblems.value.map((k) =>
      t("automation.schedules.field." + (problemField[k] ?? k)),
    ),
  ),
);

const untilLocal = (value: string): string => {
  const d = new Date(value);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
};

function openCreate(): void {
  editor.value = {
    name: "",
    service: "",
    enabled: true,
    mode: "interval",
    zone: "Asia/Shanghai",
    everySeconds: "300",
    at: "09:00",
    expression: "",
    until: untilLocal(new Date(Date.now() + 86400000).toISOString()),
  };
  editorOriginal.value = null;
  editorRevision.value = 0;
  editorInstanceId.value = null;
  editorOpen.value = true;
  editProblem.value = "";
}

function openEdit(item: ScheduleItem): void {
  editor.value = {
    name: item.spec.name,
    service: item.spec.service,
    enabled: item.spec.enabled,
    mode: item.spec.timing.mode as "interval" | "daily" | "cron",
    zone: item.spec.timing.zone,
    everySeconds:
      item.spec.timing.everySeconds !== undefined
        ? String(item.spec.timing.everySeconds)
        : "",
    at: item.spec.timing.at ?? "",
    expression: item.spec.timing.expression ?? "",
    until: untilLocal(item.spec.until),
  };
  editorOriginal.value = item.spec.name;
  editorRevision.value = item.revision;
  editorInstanceId.value = item.instanceId ?? null;
  editorOpen.value = true;
  editProblem.value = "";
}

const review = ref<{
  planId: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("automation.schedules.change.name"),
  service: t("automation.schedules.change.service"),
  mode: t("automation.schedules.change.mode"),
}));

async function submitEditor(): Promise<void> {
  const d = editor.value;
  if (!d || busy.value) return;
  if (editorProblems.value.length > 0) {
    editProblem.value = "";
    return;
  }
  busy.value = true;
  editProblem.value = "";
  try {
    const timing: Record<string, unknown> = { mode: d.mode, zone: d.zone };
    if (d.mode === "interval") timing.everySeconds = Number(d.everySeconds);
    if (d.mode === "daily") timing.at = d.at;
    if (d.mode === "cron") timing.expression = d.expression;
    const plan = await previewSchedule({
      version: state.value?.version ?? 0,
      spec: {
        name: d.name,
        type: "service_status",
        service: d.service,
        enabled: d.enabled,
        timing: timing as unknown as ScheduleItem["spec"]["timing"],
        until: new Date(d.until).toISOString(),
      },
    });
    review.value = {
      planId: plan.id,
      changes: [
        { field: "name", before: editorOriginal.value ?? "", after: d.name },
        { field: "service", before: "", after: d.service },
        { field: "mode", before: "", after: d.mode },
      ],
    };
    editorOpen.value = false;
  } catch (e) {
    editProblem.value = t(scheduleProblem(e));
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
    await executeSchedule(current.planId);
    review.value = null;
    notice.value = {
      tone: "notice",
      text: t("automation.schedules.result.applied"),
    };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(scheduleProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelSchedule(current.planId).catch(() => undefined);
}

async function remove(item: ScheduleItem): Promise<void> {
  if (busy.value || !services.value) return;
  busy.value = true;
  editProblem.value = "";
  try {
    const { removePreview, executeRemoval } = await import("./schedules/model");
    const plan = await removePreview({
      version: state.value?.version ?? 0,
      name: item.spec.name,
      revision: item.revision,
      instanceId: item.instanceId ?? null,
    });
    await executeRemoval(plan.id);
    notice.value = {
      tone: "notice",
      text: t("automation.schedules.result.removed"),
    };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(scheduleProblem(e)) };
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("automation.schedules.title") }}</template>
    <template #description>{{
      t("automation.schedules.description")
    }}</template>
  </PageHeader>

  <AppAlert v-if="stateError && writable" tone="error">
    {{ t(scheduleProblem(stateError)) }}
  </AppAlert>
  <p
    v-else-if="schedulesQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && state">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('automation.schedules.items')">
      <template #actions>
        <AppButton variant="primary" @click="openCreate">
          {{ t("automation.schedules.create") }}
        </AppButton>
      </template>
      <template v-if="state.items.length" #badge>
        <span class="count">{{ state.items.length }}</span>
      </template>
      <AppTable
        v-if="state.items.length"
        :label="t('automation.schedules.items')"
        :columns="columns"
        :rows="state.items"
        :row-key="(row: ScheduleItem) => row.spec.name"
        :titles="{ name: (row: ScheduleItem) => row.spec.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.spec.name
          }}</span>
          <span class="block text-xs text-muted">
            {{
              t(
                `automation.schedules.mode.${row.spec.timing.mode}`,
                row.spec.timing.mode,
              )
            }}
          </span>
        </template>
        <template #cell-service="{ row }">
          <span class="font-mono text-[13px]">{{ row.spec.service }}</span>
        </template>
        <template #cell-condition="{ row }">
          <AppStatus
            :tone="
              row.condition === 'scheduled'
                ? 'ok'
                : row.condition === 'running'
                  ? 'warn'
                  : 'muted'
            "
          >
            {{
              t(
                `automation.schedules.condition.${row.condition}`,
                row.condition,
              )
            }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <AppButton
              v-if="row.condition !== 'running'"
              :loading="busy"
              @click="openEdit(row)"
            >
              {{ t("automation.schedules.edit") }}
            </AppButton>
            <AppButton
              v-if="row.condition !== 'running'"
              variant="danger"
              :loading="busy"
              @click="remove(row)"
            >
              {{ t("automation.schedules.remove") }}
            </AppButton>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        t("automation.schedules.empty")
      }}</AppEmptyState>
      <p class="border-t border-hair px-5 py-3 text-xs text-muted">
        {{ t("automation.schedules.legacyNote") }}
      </p>
    </AppCard>
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("automation.schedules.readonly") }}
  </p>

  <!-- the create/edit dialog -->
  <AppDialog
    v-if="editor"
    :open="editorOpen"
    :title="
      editorOriginal
        ? t('automation.schedules.editTitle', { name: editorOriginal })
        : t('automation.schedules.createTitle')
    "
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && (editorOpen = false)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
      <AppField v-slot="{ id }" :label="t('automation.schedules.field.name')">
        <AppInput
          :id="id"
          v-model="editor.name"
          name="sched-name"
          autocomplete="off"
          :spellcheck="false"
        />
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('automation.schedules.field.service')"
      >
        <AppInput
          :id="id"
          v-model="editor.service"
          name="sched-service"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('automation.schedules.field.mode')">
        <AppSelect
          :id="id"
          v-model="editor.mode"
          name="sched-mode"
          :label="t('automation.schedules.field.mode')"
          fill
        >
          <option value="interval">
            {{ t("automation.schedules.mode.interval") }}
          </option>
          <option value="daily">
            {{ t("automation.schedules.mode.daily") }}
          </option>
          <option value="cron">
            {{ t("automation.schedules.mode.cron") }}
          </option>
        </AppSelect>
      </AppField>
      <AppField
        v-if="editor.mode === 'interval'"
        v-slot="{ id }"
        :label="t('automation.schedules.field.everySeconds')"
      >
        <AppInput
          :id="id"
          v-model="editor.everySeconds"
          name="sched-every"
          inputmode="numeric"
          autocomplete="off"
          class="tnum font-mono"
        />
      </AppField>
      <AppField
        v-if="editor.mode === 'daily'"
        v-slot="{ id }"
        :label="t('automation.schedules.field.at')"
      >
        <AppInput
          :id="id"
          v-model="editor.at"
          name="sched-at"
          autocomplete="off"
          class="font-mono"
          placeholder="09:00"
        />
      </AppField>
      <AppField
        v-if="editor.mode === 'cron'"
        v-slot="{ id }"
        :label="t('automation.schedules.field.expression')"
      >
        <AppInput
          :id="id"
          v-model="editor.expression"
          name="sched-cron"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('automation.schedules.field.until')"
        :hint="t('automation.schedules.hint.until')"
      >
        <AppInput
          :id="id"
          v-model="editor.until"
          name="sched-until"
          type="datetime-local"
          autocomplete="off"
          class="font-mono"
        />
      </AppField>
      <AppAlert v-if="editProblem" tone="error">{{ editProblem }}</AppAlert>
      <AppAlert v-if="editorProblems.length" tone="error">
        {{
          t("automation.schedules.error.fields", { fields: editorProblemText })
        }}
      </AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="editorOpen = false">{{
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
    :title="t('automation.schedules.review.title')"
    :description="t('automation.schedules.review.body')"
    :changes="review?.changes ?? []"
    :labels="reviewLabels"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />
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
