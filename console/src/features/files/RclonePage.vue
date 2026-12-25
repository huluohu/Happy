<script setup lang="ts">
import { computed, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import { fetchVault, type VaultItem, type VaultSnapshot } from "./vault/model";
import {
  cancelJob,
  cancelReview,
  downloadResult,
  executeCopy,
  fetchCapability,
  fetchProgress,
  previewCopy,
  reconcileJob,
  rcloneProblem,
  type RcloneCapability,
  type RcloneProgress,
} from "./rclone/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const capabilityQuery = useQuery({
  queryKey: ["rclone-capability"],
  queryFn: fetchCapability,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const capability = computed(
  () => capabilityQuery.data.value as RcloneCapability | undefined,
);
const capabilityError = computed(() => capabilityQuery.error.value);

const vaultQuery = useQuery({
  queryKey: ["vault"],
  queryFn: fetchVault,
  retry: false,
  enabled: writable,
});
const items = computed(
  () => (vaultQuery.data.value as VaultSnapshot | undefined)?.items ?? [],
);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["rclone-capability"] });
  await queryClient.invalidateQueries({ queryKey: ["vault"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const source = ref("");
const filtered = computed(() =>
  items.value.filter(
    (item) => !item.trashed && item.name.includes(source.value.trim()),
  ),
);

// ---- the review ----------------------------------------------------------------

const review = ref<{
  reviewId: string;
  name: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("files.rclone.change.name"),
}));

async function askCopy(item: VaultItem): Promise<void> {
  if (busy.value || !item) return;
  busy.value = true;
  notice.value = null;
  try {
    const asked = await previewCopy({
      version: services.value?.version ?? 0,
      file: {
        fileId: item.id,
        revision: item.revision,
        sha256: item.sha256,
      },
    });
    review.value = {
      reviewId: asked.id,
      name: item.name,
      changes: [{ field: "name", before: "", after: item.name }],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(rcloneProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- the running job --------------------------------------------------------------

const job = ref<RcloneProgress | null>(null);
const jobProblem = ref("");
const reconciled = ref<{ matches: boolean; status: string } | null>(null);
let timer: ReturnType<typeof setInterval> | null = null;

function stopPolling(): void {
  if (timer !== null) {
    clearInterval(timer);
    timer = null;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const answer = (await executeCopy(current.reviewId)) as {
      rclone?: { componentJobId?: string };
    };
    review.value = null;
    const jobId = answer.rclone?.componentJobId ?? "";
    if (jobId) {
      job.value = {
        jobId,
        status: "running",
        bytes: 0,
        transfers: 0,
        checks: 0,
        errors: 0,
      };
      reconciled.value = null;
      stopPolling();
      timer = setInterval(async () => {
        try {
          job.value = await fetchProgress(jobId);
          if (
            job.value.status !== "running" &&
            job.value.status !== "pending"
          ) {
            stopPolling();
          }
        } catch (e) {
          jobProblem.value = t(rcloneProblem(e));
          stopPolling();
        }
      }, 1500);
    }
    notice.value = { tone: "notice", text: t("files.rclone.result.started") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(rcloneProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void cancelReview(current.reviewId).catch(() => undefined);
}

async function reconcile(): Promise<void> {
  const current = job.value;
  if (!current || busy.value) return;
  busy.value = true;
  jobProblem.value = "";
  try {
    const result = await reconcileJob(current.jobId);
    reconciled.value = {
      matches: result.matches,
      status: result.observationStatus,
    };
  } catch (e) {
    jobProblem.value = t(rcloneProblem(e));
  } finally {
    busy.value = false;
  }
}

async function download(): Promise<void> {
  const current = job.value;
  if (!current || busy.value) return;
  busy.value = true;
  jobProblem.value = "";
  try {
    const file = await downloadResult(current.jobId);
    const url = URL.createObjectURL(
      new Blob([file.bytes], { type: "application/octet-stream" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename || "rclone-result";
    link.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    jobProblem.value = t(rcloneProblem(e));
  } finally {
    busy.value = false;
  }
}

onUnmounted(stopPolling);

const columns = computed<Column[]>(() => [
  { key: "name", label: t("files.vault.column.name"), truncate: true },
  { key: "actions", label: t("files.rclone.column.actions"), width: "140px" },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.rclone.title") }}</template>
    <template #description>{{ t("files.rclone.description") }}</template>
  </PageHeader>

  <AppAlert v-if="capabilityError && writable" tone="error">
    {{ t(rcloneProblem(capabilityError)) }}
  </AppAlert>
  <p
    v-else-if="capabilityQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && capability">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('files.rclone.component.title')">
      <template #badge>
        <AppStatus :tone="capability.available ? 'ok' : 'muted'">
          {{
            capability.available
              ? t("files.rclone.component.available")
              : t("files.rclone.component.missing")
          }}
        </AppStatus>
      </template>
      <div v-if="capability.component" class="grid gap-1 px-5 py-4 text-[13px]">
        <p>
          {{ t("files.rclone.component.version") }}:
          <span class="font-mono">{{ capability.component.version }}</span>
        </p>
        <p class="text-muted">
          {{ t("files.rclone.component.backends") }}:
          {{ capability.component.backends.join("、") }}
        </p>
        <p class="text-muted">
          {{ t("files.rclone.component.crypt") }}:
          {{
            capability.cryptAvailable
              ? t("files.storage.readOnlyYes")
              : capability.cryptBlockedReason || t("files.storage.readOnlyNo")
          }}
        </p>
      </div>
    </AppCard>

    <AppCard :title="t('files.rclone.copy.title')">
      <div class="px-5 pt-4">
        <AppField v-slot="{ id }" :label="t('files.rclone.pick')">
          <AppSelect
            :id="id"
            v-model="source"
            name="rclone-source"
            :label="t('files.rclone.pick')"
            fill
          >
            <option value="">
              {{ t("files.rclone.pickAll") }}
            </option>
            <option
              v-for="item in items.filter((i: VaultItem) => !i.trashed)"
              :key="item.id"
              :value="item.name"
            >
              {{ item.name }}
            </option>
          </AppSelect>
        </AppField>
      </div>

      <AppTable
        v-if="filtered.length"
        class="pt-2"
        :label="t('files.rclone.copy.title')"
        :columns="columns"
        :rows="filtered"
        :row-key="(row: VaultItem) => row.id"
        :titles="{ name: (row: VaultItem) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
        </template>
        <template #cell-actions="{ row }">
          <AppButton :disabled="busy" @click="askCopy(row)">
            {{ t("files.rclone.copy.title") }}
          </AppButton>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("files.vault.empty") }}</AppEmptyState>
    </AppCard>

    <!-- the running job -->
    <AppCard v-if="job" :title="t('files.rclone.job.title')">
      <template #badge>
        <AppStatus
          :tone="
            job.status === 'succeeded'
              ? 'ok'
              : job.status === 'failed'
                ? 'bad'
                : 'warn'
          "
        >
          {{ t(`files.rclone.job.status.${job.status}`, job.status) }}
        </AppStatus>
      </template>
      <div class="grid gap-2 px-5 py-4 text-[13px]">
        <p>
          {{ t("files.rclone.job.bytes") }}:
          <span class="tnum">{{ job.bytes }}</span>
          · {{ t("files.rclone.job.transfers") }}:
          <span class="tnum">{{ job.transfers }}</span>
          · {{ t("files.rclone.job.errors") }}:
          <span class="tnum">{{ job.errors }}</span>
        </p>
        <p v-if="reconciled" class="text-muted">
          {{ t("files.rclone.job.reconciled", { status: reconciled.status }) }}
        </p>
        <AppAlert v-if="jobProblem" tone="error">{{ jobProblem }}</AppAlert>
        <div class="mt-1 flex flex-wrap justify-end gap-x-3">
          <AppButton
            v-if="!['running', 'pending'].includes(job.status)"
            @click="reconcile"
          >
            {{ t("files.rclone.job.reconcile") }}
          </AppButton>
          <AppButton
            v-if="job.status === 'running'"
            variant="danger"
            @click="cancelJob(job.jobId)"
          >
            {{ t("common.cancel") }}
          </AppButton>
          <AppButton
            v-if="job.status === 'succeeded'"
            variant="primary"
            @click="download"
          >
            {{ t("files.rclone.job.download") }}
          </AppButton>
        </div>
      </div>
    </AppCard>

    <!-- the one step before bytes move to the destination -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review ? t('files.rclone.review.title', { name: review.name }) : ''
      "
      :description="t('files.rclone.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
  <p v-else class="text-[13px] text-muted">{{ t("files.rclone.readonly") }}</p>
</template>
