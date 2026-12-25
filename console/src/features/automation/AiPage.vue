<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery } from "@tanstack/vue-query";
import AppCard from "../../components/ui/AppCard.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { request } from "../../app/api";
import { useServices } from "../services/useServices";

const { t } = useI18n();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const localAI = useQuery({
  queryKey: ["ai-local"],
  queryFn: () =>
    request<{ available: boolean }>("/api/assistant/local/descriptor"),
  retry: false,
  enabled: writable,
});
const cloudAI = useQuery({
  queryKey: ["ai-cloud"],
  queryFn: () =>
    request<{ available: boolean }>("/api/assistant/cloud/descriptor"),
  retry: false,
  enabled: writable,
});
</script>

<template>
  <PageHeader>
    <template #title>{{ t("automation.ai.title") }}</template>
    <template #description>{{ t("automation.ai.description") }}</template>
  </PageHeader>

  <p v-if="!writable" class="text-[13px] text-muted">
    {{ t("automation.ai.readonly") }}
  </p>

  <div v-else class="grid gap-4 sm:grid-cols-2">
    <AppCard :title="t('automation.ai.local.title')">
      <template #badge>
        <AppStatus
          v-if="!localAI.isPending.value"
          :tone="localAI.data.value?.available ? 'ok' : 'muted'"
        >
          {{
            localAI.data.value?.available
              ? t("automation.ai.local.available")
              : t("automation.ai.local.unavailable")
          }}
        </AppStatus>
        <span v-else class="text-xs text-muted">{{ t("common.loading") }}</span>
      </template>
      <p class="px-5 py-4 text-[13px] text-muted">
        {{ t("automation.ai.description") }}
      </p>
    </AppCard>
    <AppCard :title="t('automation.ai.cloud.title')">
      <template #badge>
        <AppStatus
          v-if="!cloudAI.isPending.value"
          :tone="cloudAI.data.value?.available ? 'ok' : 'muted'"
        >
          {{
            cloudAI.data.value?.available
              ? t("automation.ai.cloud.available")
              : t("automation.ai.cloud.unavailable")
          }}
        </AppStatus>
        <span v-else class="text-xs text-muted">{{ t("common.loading") }}</span>
      </template>
      <p class="px-5 py-4 text-[13px] text-muted">
        {{ t("automation.ai.description") }}
      </p>
    </AppCard>
  </div>
</template>
