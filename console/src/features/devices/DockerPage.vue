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
  inspectDocker,
  statsDocker,
  type DockerSnapshotResult,
  type DockerStats,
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

// ---- the container's inspection and one resource sample ---------------------------

const detail = ref<{
  inspect: DockerSnapshotResult | null;
  stats: DockerStats | null;
} | null>(null);
const detailBusy = ref(false);
const detailProblem = ref("");

async function openDetail(): Promise<void> {
  if (detailBusy.value || !targetName.value) return;
  detailBusy.value = true;
  detailProblem.value = "";
  detail.value = { inspect: null, stats: null };
  try {
    const inspect = await inspectDocker(targetName.value);
    let stats: DockerStats | null = null;
    if (inspect.running) {
      try {
        stats = await statsDocker(targetName.value);
      } catch {
        stats = null;
      }
    }
    detail.value = { inspect, stats };
  } catch (e) {
    detailProblem.value = t(dockerProblem(e));
    detail.value = null;
  } finally {
    detailBusy.value = false;
  }
}

const bytes = (value: number | undefined): string => {
  if (value === undefined) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let out = value;
  let unit = 0;
  while (out >= 1024 && unit < units.length - 1) {
    out /= 1024;
    unit++;
  }
  return `${out.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
};

const cpuPercent = (hundredths: number | undefined): string =>
  hundredths === undefined ? "—" : `${(hundredths / 100).toFixed(2)}%`;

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
            v-if="targets.length"
            :loading="detailBusy"
            @click="openDetail"
          >
            {{ t("devices.docker.detail") }}
          </AppButton>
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

    <AppCard v-if="detail" :title="t('devices.docker.detailTitle')">
      <AppAlert v-if="detailProblem" tone="error" class="mx-5 mt-4">{{
        detailProblem
      }}</AppAlert>
      <div v-else class="grid gap-1 px-5 py-4 text-[13px]">
        <p v-if="detail.inspect">
          <span class="text-muted"
            >{{ t("devices.docker.field.status") }}:</span
          >
          {{ detail.inspect.status }}
          <span v-if="detail.inspect.running" class="text-muted">
            · {{ t("devices.docker.field.binding") }}:
            <span class="font-mono">{{ detail.inspect.binding }}</span>
          </span>
        </p>
        <p v-if="detail.inspect">
          <span class="text-muted">{{ t("devices.docker.field.image") }}:</span>
          <span class="font-mono text-xs">{{ detail.inspect.imageId }}</span>
        </p>
        <p v-if="detail.inspect">
          <span class="text-muted"
            >{{ t("devices.docker.field.observed") }}:</span
          >
          {{ detail.inspect.observedAt?.slice(0, 19).replace("T", " ") }}
        </p>
        <template v-if="detail.stats">
          <p>
            <span class="text-muted"
              >{{ t("devices.docker.field.memory") }}:</span
            >
            {{ bytes(detail.stats.memoryUsageBytes) }}
            <span v-if="detail.stats.memoryLimitBytes" class="text-muted">
              / {{ bytes(detail.stats.memoryLimitBytes) }}</span
            >
            · {{ t("devices.docker.field.cpu") }}:
            {{ cpuPercent(detail.stats.cpuPercentHundredths) }}
            · {{ t("devices.docker.field.pids") }}:
            {{ detail.stats.pids ?? "—" }}
          </p>
          <p>
            <span class="text-muted"
              >{{ t("devices.docker.field.network") }}:</span
            >
            ↑ {{ bytes(detail.stats.networkTxBytes) }} · ↓
            {{ bytes(detail.stats.networkRxBytes) }}
            <span class="text-muted">
              · {{ t("devices.docker.field.block") }}:
              {{ bytes(detail.stats.blockReadBytes) }}</span
            >
          </p>
        </template>
      </div>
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
