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
  browseFolder,
  cancelDLNA,
  dlnaProblem,
  executeDLNA,
  fetchDLNAStatus,
  stopPreview,
  type DLNAFolderView,
  type DLNAStatus,
} from "./dlna/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const statusQuery = useQuery({
  queryKey: ["dlna"],
  queryFn: fetchDLNAStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed(() => statusQuery.data.value as DLNAStatus | undefined);
const statusError = computed(() => statusQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["dlna"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const saved = computed(() => status.value?.services ?? []);

const stopReview = ref<{ planId: string; name: string } | null>(null);
const stopProblem = ref("");

async function askStop(name: string): Promise<void> {
  const current = status.value;
  const service = saved.value.find((s) => s.name === name);
  if (!current || !service || busy.value) return;
  busy.value = true;
  stopProblem.value = "";
  try {
    const plan = await stopPreview({ name, version: current.version });
    stopReview.value = { planId: plan.id, name };
  } catch (e) {
    notice.value = { tone: "error", text: t(dlnaProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function applyStop(): Promise<void> {
  const current = stopReview.value;
  if (!current || busy.value) return;
  busy.value = true;
  stopProblem.value = "";
  try {
    const service = saved.value.find((s) => s.name === current.name);
    await executeDLNA(current.planId, service?.revision ? "" : "");
    stopReview.value = null;
    notice.value = { tone: "notice", text: t("devices.dlna.result.stopped") };
    await refresh();
  } catch (e) {
    stopProblem.value = t(dlnaProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissStop(): void {
  const current = stopReview.value;
  stopReview.value = null;
  stopProblem.value = "";
  if (current && !busy.value)
    void cancelDLNA(current.planId).catch(() => undefined);
}

// The folder browser shows what the media players would see.
const folderId = ref("root");
const folderQuery = useQuery({
  queryKey: ["dlna-folder", folderId],
  queryFn: () => browseFolder(folderId.value),
  retry: false,
  enabled: writable,
});
const folder = computed(
  () => folderQuery.data.value as DLNAFolderView | undefined,
);
const folderError = computed(() => folderQuery.error.value);

const folderColumns = computed<Column[]>(() => [
  { key: "name", label: t("files.folders.column.name"), truncate: true },
  { key: "size", label: t("files.folders.column.size"), width: "110px" },
]);

interface FolderRow {
  id: string;
  name: string;
  bytes: number;
  isFolder: boolean;
}

const folderRows = computed<FolderRow[]>(() => {
  if (!folder.value) return [];
  const dirs = folder.value.children.map((c) => ({
    id: c.id,
    name: c.name,
    bytes: 0,
    isFolder: true,
  }));
  const files = folder.value.items.map((i) => ({
    id: i.id,
    name: i.name,
    bytes: i.bytes,
    isFolder: false,
  }));
  return [...dirs, ...files];
});
</script>

<template>
  <PageHeader>
    <template #title>{{ t("devices.dlna.title") }}</template>
    <template #description>{{ t("devices.dlna.description") }}</template>
  </PageHeader>

  <AppAlert v-if="statusError && writable" tone="error">
    {{ t(dlnaProblem(statusError)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('devices.dlna.services')">
      <template v-if="saved.length" #badge>
        <span class="count">{{ saved.length }}</span>
      </template>
      <AppTable
        v-if="saved.length"
        :label="t('devices.dlna.services')"
        :columns="[
          { key: 'name', label: t('devices.dlna.column.name'), truncate: true },
          {
            key: 'address',
            label: t('devices.dlna.column.address'),
            width: '220px',
            phone: false,
          },
          {
            key: 'state',
            label: t('devices.dlna.column.state'),
            width: '130px',
          },
          {
            key: 'actions',
            label: t('devices.dlna.column.actions'),
            width: '100px',
          },
        ]"
        :rows="saved"
        :row-key="(row: (typeof saved)[number]) => row.name"
        :titles="{ name: (row: (typeof saved)[number]) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
        </template>
        <template #cell-address="{ row }">
          <span class="font-mono text-xs">{{ row.address || "—" }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus
            :tone="row.enabled && row.runtime === 'listening' ? 'ok' : 'muted'"
          >
            {{ t(`files.ftp.runtime.${row.runtime}`, row.runtime) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <AppButton
            v-if="row.enabled"
            variant="danger"
            :loading="busy"
            @click="askStop(row.name)"
          >
            {{ t("devices.dlna.stop") }}
          </AppButton>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("devices.dlna.empty") }}</AppEmptyState>
    </AppCard>

    <AppCard :title="t('devices.dlna.folder.title')">
      <div class="flex flex-wrap items-center gap-x-2 px-5 pt-4 text-[13px]">
        <button type="button" class="linkbtn" @click="folderId = 'root'">
          {{ t("files.folders.root") }}
        </button>
        <span v-if="folder" aria-hidden="true" class="text-faint"
          >/ {{ folder.current.name }}</span
        >
      </div>
      <AppAlert v-if="folderError" tone="error" class="mx-5">
        {{ t(dlnaProblem(folderError)) }}
      </AppAlert>
      <AppTable
        v-if="folder && (folder.children.length || folder.items.length)"
        class="pt-2"
        :label="t('devices.dlna.folder.title')"
        :columns="folderColumns"
        :rows="folderRows"
        :row-key="(row: FolderRow) => row.id"
        :titles="{ name: (row: FolderRow) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="row.isFolder"
            type="button"
            class="linkbtn"
            @click="folderId = row.id"
          >
            {{ row.name }}
          </button>
          <span v-else>{{ row.name }}</span>
        </template>
        <template #cell-size="{ row }">
          <span v-if="!row.isFolder" class="tnum text-[13px]"
            >{{ row.bytes }} B</span
          >
          <span v-else class="text-muted">—</span>
        </template>
      </AppTable>
      <AppEmptyState v-else-if="folder">{{
        t("files.folders.empty")
      }}</AppEmptyState>
      <p v-if="folder?.excluded" class="px-5 pb-3 text-xs text-muted">
        {{ t("devices.dlna.folder.excluded", { count: folder.excluded }) }}
      </p>
    </AppCard>

    <AppDialog
      :open="stopReview !== null"
      :title="t('devices.dlna.stopTitle', { name: stopReview?.name ?? '' })"
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && dismissStop()"
    >
      <p class="text-sm">{{ t("devices.dlna.stopBody") }}</p>
      <AppAlert v-if="stopProblem" tone="error" class="mt-4">{{
        stopProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissStop">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyStop">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>
  </template>
  <p v-else class="text-[13px] text-muted">{{ t("devices.dlna.readonly") }}</p>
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
