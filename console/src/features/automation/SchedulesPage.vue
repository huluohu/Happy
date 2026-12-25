<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import { fetchSchedules, scheduleProblem } from "./schedules/model";
import type { ScheduleItem } from "./schedules/model";

const { t } = useI18n();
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
          <AppButton
            v-if="row.condition !== 'running'"
            variant="danger"
            :loading="busy"
            @click="remove(row)"
          >
            {{ t("automation.schedules.remove") }}
          </AppButton>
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
