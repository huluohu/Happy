<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelDocker,
  dockerProblem,
  executeDocker,
  fetchDockerStatus,
  previewDocker,
  type DockerStatus,
  type DockerTarget,
} from "./docker/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const statusQuery = useQuery({
  queryKey: ["docker"],
  queryFn: fetchDockerStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed(
  () => statusQuery.data.value as DockerStatus | undefined,
);
const statusError = computed(() => statusQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["docker"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const targets = computed<DockerTarget[]>(
  () => status.value?.descriptor?.targets ?? [],
);
const target = ref("");
const targetName = computed(() => target.value || targets.value[0]?.Name || "");

const running = computed(() => {
  const receipts = status.value?.receipts ?? [];
  const latest = receipts[0];
  return latest?.after?.running ?? false;
});

const review = ref<{
  planId: string;
  operation: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  target: t("devices.docker.change.target"),
  action: t("devices.docker.change.action"),
}));
const reviewValues = computed<Record<string, string>>(() => ({
  start: t("devices.docker.action.start"),
  stop: t("devices.docker.action.stop"),
}));

async function ask(operation: "docker.start" | "docker.stop"): Promise<void> {
  if (busy.value || !status.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewDocker({
      operation,
      target: targetName.value,
      version: status.value.version,
    });
    review.value = {
      planId: plan.id,
      operation,
      changes: [
        { field: "target", before: "", after: plan.target },
        {
          field: "action",
          before: "",
          after: operation.replace("docker.", ""),
        },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(dockerProblem(e)) };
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
    await executeDocker(current.planId);
    review.value = null;
    notice.value = { tone: "notice", text: t("devices.docker.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(dockerProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelDocker(current.planId).catch(() => undefined);
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("devices.docker.title") }}</template>
    <template #description>{{ t("devices.docker.description") }}</template>
  </PageHeader>

  <AppAlert v-if="statusError && writable" tone="error">
    {{ t(dockerProblem(statusError)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && status">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppAlert
      v-if="status.blocked || status.runtime === 'restart_locked'"
      tone="notice"
    >
      {{ t("devices.docker.blocked") }}
    </AppAlert>

    <AppCard :title="t('devices.docker.target.title')">
      <template v-if="targets.length" #badge>
        <AppStatus :tone="running ? 'ok' : 'muted'">
          {{
            running ? t("devices.docker.running") : t("devices.docker.stopped")
          }}
        </AppStatus>
      </template>
      <div v-if="targets.length" class="grid gap-4 px-5 py-4">
        <AppSelect
          v-if="targets.length > 1"
          v-model="target"
          name="docker-target"
          :label="t('devices.docker.target.pick')"
          fill
        >
          <option v-for="t2 in targets" :key="t2.Name" :value="t2.Name">
            {{ t2.Name }}
          </option>
        </AppSelect>
        <div class="flex flex-wrap justify-end gap-x-3">
          <AppButton
            v-if="!running"
            variant="primary"
            :loading="busy"
            @click="ask('docker.start')"
          >
            {{ t("devices.docker.action.start") }}
          </AppButton>
          <AppButton
            v-else
            variant="danger"
            :loading="busy"
            @click="ask('docker.stop')"
          >
            {{ t("devices.docker.action.stop") }}
          </AppButton>
        </div>
      </div>
      <AppEmptyState v-else>{{ t("devices.docker.empty") }}</AppEmptyState>
    </AppCard>

    <AppCard v-if="status.receipts.length" :title="t('devices.docker.history')">
      <ul class="grid gap-1 px-5 py-4 text-[13px]">
        <li
          v-for="(entry, index) in status.receipts"
          :key="index"
          class="flex items-center justify-between gap-3 py-1"
        >
          <span>{{ entry.target }}</span>
          <AppStatus
            :tone="
              entry.job.status === 'succeeded'
                ? 'ok'
                : entry.job.status === 'failed'
                  ? 'bad'
                  : 'muted'
            "
          >
            {{ t(`devices.docker.job.${entry.job.status}`, entry.job.status) }}
          </AppStatus>
        </li>
      </ul>
    </AppCard>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('devices.docker.review.title')"
      :description="t('devices.docker.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("devices.docker.readonly") }}
  </p>
</template>
