<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import {
  fetchStorageCapacity,
  formatBytes,
  storageProblem,
  type StorageReport,
} from "./storage/model";

const { t } = useI18n();

const { data: services, isPending: servicesPending } = useServices();
// The report names the management data volume; only an owner may read it.
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const reportQuery = useQuery({
  queryKey: ["storage"],
  queryFn: fetchStorageCapacity,
  refetchInterval: 60_000,
  retry: false,
  enabled: computed(() => writable.value),
});
const report = computed(
  () => reportQuery.data.value as StorageReport | undefined,
);
const reportError = computed(() => reportQuery.error.value);

async function refresh(): Promise<void> {
  await reportQuery.refetch();
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.storage.title") }}</template>
    <template #description>{{ t("files.storage.description") }}</template>
    <template #actions>
      <AppButton
        :disabled="!writable || reportQuery.isFetching.value"
        @click="refresh"
      >
        {{ t("files.storage.refresh") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="!writable && !servicesPending" tone="notice">
    {{ t("files.storage.readonly") }}
  </AppAlert>
  <AppAlert v-else-if="reportError" tone="error">
    {{ t(storageProblem(reportError)) }}
  </AppAlert>
  <p
    v-else-if="reportQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <AppCard v-else-if="report" :title="t('files.storage.target')">
    <template #badge>
      <AppStatus
        :tone="
          report.status === 'observed'
            ? 'ok'
            : report.status === 'unsupported'
              ? 'muted'
              : 'bad'
        "
      >
        {{ t(`files.storage.status.${report.status}`, report.status) }}
      </AppStatus>
    </template>
    <div class="grid gap-2 px-5 py-4 text-[13px]">
      <p class="text-muted">{{ t("files.storage.targetNote") }}</p>
      <p class="text-muted">
        {{ t("files.storage.sampledAt") }}: {{ report.sampledAt }}
      </p>
      <template v-if="report.capacity">
        <dl class="mt-2 grid gap-x-6 gap-y-2 sm:grid-cols-2">
          <div class="flex justify-between gap-3">
            <dt class="text-muted">{{ t("files.storage.total") }}</dt>
            <dd class="tnum">{{ formatBytes(report.capacity.totalBytes) }}</dd>
          </div>
          <div class="flex justify-between gap-3">
            <dt class="text-muted">{{ t("files.storage.free") }}</dt>
            <dd class="tnum">{{ formatBytes(report.capacity.freeBytes) }}</dd>
          </div>
          <div class="flex justify-between gap-3">
            <dt class="text-muted">{{ t("files.storage.available") }}</dt>
            <dd class="tnum">
              {{ formatBytes(report.capacity.availableBytes) }}
            </dd>
          </div>
          <div class="flex justify-between gap-3">
            <dt class="text-muted">{{ t("files.storage.readOnly") }}</dt>
            <dd>
              {{
                report.capacity.readOnly
                  ? t("files.storage.readOnlyYes")
                  : t("files.storage.readOnlyNo")
              }}
            </dd>
          </div>
        </dl>
      </template>
      <p v-else-if="report.reason" class="text-muted">
        {{ t(`files.storage.reason.${report.reason}`, report.reason) }}
      </p>
    </div>
  </AppCard>
</template>
