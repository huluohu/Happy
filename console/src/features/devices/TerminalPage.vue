<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery } from "@tanstack/vue-query";
import { ApiError } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import { request } from "../../app/api";

const { t } = useI18n();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

interface TerminalSession {
  id: string;
  profile: string;
  phase: string;
}

interface TerminalStatus {
  available: boolean;
  profiles: { name: string }[];
  sessions: TerminalSession[];
  remaining: number;
}

const statusQuery = useQuery({
  queryKey: ["terminal"],
  queryFn: async () => {
    return request<unknown>("/api/terminal/status", {
      method: "POST",
      body: {},
    }).then((value) => {
      if (
        typeof value !== "object" ||
        value === null ||
        typeof (value as Record<string, unknown>).available !== "boolean" ||
        !Array.isArray((value as Record<string, unknown>).sessions)
      ) {
        throw new ApiError(400, "terminal_invalid");
      }
      const v = value as Record<string, unknown>;
      return {
        available: v.available as boolean,
        profiles: Array.isArray(v.profiles)
          ? (v.profiles as unknown[]).map((p) => ({
              name:
                typeof (p as Record<string, unknown>).name === "string"
                  ? (p as Record<string, string>).name
                  : "",
            }))
          : [],
        sessions: (v.sessions as unknown[]).map((s) => {
          const row = s as Record<string, unknown>;
          return {
            id: typeof row.id === "string" ? row.id : "",
            profile: typeof row.profile === "string" ? row.profile : "",
            phase: typeof row.phase === "string" ? row.phase : "",
          };
        }),
        remaining: typeof v.remaining === "number" ? v.remaining : 0,
      } satisfies TerminalStatus;
    });
  },
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed(
  () => statusQuery.data.value as TerminalStatus | undefined,
);
const statusError = computed(() => statusQuery.error.value);

function terminalProblem(error: unknown): string {
  if (error instanceof ApiError && error.code === "terminal_transport_denied")
    return "devices.terminal.error.tls_required";
  if (error instanceof ApiError && error.code === "network_error")
    return "common.error.network";
  return "common.error.generic";
}

const tlsOrigin = computed(() => window.location.protocol === "https:");

const columns = computed<Column[]>(() => [
  {
    key: "profile",
    label: t("devices.terminal.column.profile"),
    truncate: true,
  },
  {
    key: "id",
    label: t("devices.terminal.column.id"),
    width: "220px",
    phone: false,
  },
  { key: "phase", label: t("devices.terminal.column.state"), width: "120px" },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("devices.terminal.title") }}</template>
    <template #description>{{ t("devices.terminal.description") }}</template>
  </PageHeader>

  <AppAlert v-if="statusError && writable" tone="error">
    {{ t(terminalProblem(statusError)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && status">
    <AppAlert v-if="!tlsOrigin" tone="notice">
      {{ t("devices.terminal.httpsRequired") }}
    </AppAlert>

    <AppCard :title="t('devices.terminal.sessions')">
      <template #badge>
        <span class="count">{{ status.sessions.length }}</span>
      </template>
      <AppTable
        v-if="status.sessions.length"
        :label="t('devices.terminal.sessions')"
        :columns="columns"
        :rows="status.sessions"
        :row-key="(row: TerminalSession) => row.id"
        :titles="{ profile: (row: TerminalSession) => row.profile }"
      >
        <template #cell-profile="{ row }">
          <span class="font-mono text-[13px]">{{ row.profile }}</span>
        </template>
        <template #cell-id="{ row }">
          <span class="font-mono text-xs">{{ row.id.slice(0, 12) }}…</span>
        </template>
        <template #cell-phase="{ row }">
          <AppStatus
            :tone="
              row.phase === 'ready'
                ? 'ok'
                : row.phase === 'closed'
                  ? 'muted'
                  : 'warn'
            "
          >
            {{ t(`devices.terminal.phase.${row.phase}`, row.phase) }}
          </AppStatus>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("devices.terminal.empty") }}</AppEmptyState>
      <p class="border-t border-hair px-5 py-3 text-xs text-muted">
        {{ t("devices.terminal.remaining", { count: status.remaining }) }}
      </p>
    </AppCard>
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("devices.terminal.readonly") }}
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
