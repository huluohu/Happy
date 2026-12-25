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
import {
  fetchGrants,
  mcpProblem,
  revokeGrant,
  type MCPGrantList,
} from "./mcp/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const grantsQuery = useQuery({
  queryKey: ["mcp-grants"],
  queryFn: fetchGrants,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const grants = computed(
  () => grantsQuery.data.value as MCPGrantList | undefined,
);
const grantsError = computed(() => grantsQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["mcp-grants"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "names", label: t("automation.mcp.column.names"), truncate: true },
  { key: "status", label: t("automation.mcp.column.status"), width: "130px" },
  { key: "actions", label: t("automation.mcp.column.actions"), width: "120px" },
]);

const active = computed(() =>
  (grants.value?.items ?? []).filter((grant) => grant.status === "active"),
);

async function revoke(grantId: string): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  try {
    await revokeGrant({ grantId });
    notice.value = { tone: "notice", text: t("automation.mcp.result.revoked") };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(mcpProblem(e)) };
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("automation.mcp.title") }}</template>
    <template #description>{{ t("automation.mcp.description") }}</template>
  </PageHeader>

  <AppAlert v-if="grantsError && writable" tone="error">
    {{ t(mcpProblem(grantsError)) }}
  </AppAlert>
  <p
    v-else-if="grantsQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && grants">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
    <AppAlert v-if="!grants.available" tone="notice">
      {{ t(`automation.mcp.reason.${grants.reason}`, grants.reason ?? "") }}
    </AppAlert>

    <AppCard v-else :title="t('automation.mcp.grants')">
      <template v-if="active.length" #badge>
        <span class="count">{{ active.length }}</span>
      </template>
      <AppTable
        v-if="active.length"
        :label="t('automation.mcp.grants')"
        :columns="columns"
        :rows="active"
        :row-key="(row: (typeof active)[number]) => row.id"
        :titles="{
          names: (row: (typeof active)[number]) => row.names.join('、'),
        }"
        :sortable="['names']"
      >
        <template #cell-names="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">
            {{ row.names.join("、") }}
          </span>
        </template>
        <template #cell-status>
          <AppStatus tone="ok">{{
            t("automation.mcp.status.active")
          }}</AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <AppButton variant="danger" :loading="busy" @click="revoke(row.id)">
            {{ t("automation.mcp.revoke") }}
          </AppButton>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("automation.mcp.empty") }}</AppEmptyState>
    </AppCard>
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("automation.mcp.readonly") }}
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
