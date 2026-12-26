<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { request } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { fetchVault, type VaultItem } from "../files/vault/model";
import {
  browseFolder,
  cancelDLNA,
  DLNA_MIMES,
  dlnaProblem,
  executeDLNA,
  fetchDLNAStatus,
  guessMIME,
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

const stopReview = ref<{ planId: string; digest: string; name: string } | null>(
  null,
);

// ---- starting a service: fields, media intake, review --------------------------

const startForm = ref({
  name: "",
  friendlyName: "Happy media",
  httpListen: "127.0.0.1:23020",
  allowedClients: "127.0.0.1/32",
});
const deviceId = ref("");
const showStart = ref(false);
const startProblem = ref("");

// The share speaks about concrete files: everything picked comes from the one
// folder on view, vault files carry no folder at all.
const pickFolderId = ref("root");
const pickQuery = useQuery({
  queryKey: ["dlna-pick", pickFolderId],
  queryFn: () => browseFolder(pickFolderId.value),
  retry: false,
  enabled: writable,
});
const vaultQuery = useQuery({
  queryKey: ["dlna-vault"],
  queryFn: fetchVault,
  retry: false,
  enabled: writable,
});
// The vault's own media serves the root level; registered folders take over
// once the owner steps into one, when the instance has enrolled any.
const vaultMedia = computed(() =>
  ((vaultQuery.data.value?.items ?? []) as VaultItem[])
    .filter(
      (item) =>
        !item.trashed &&
        DLNA_MIMES.includes(
          guessMIME(item.name) as (typeof DLNA_MIMES)[number],
        ),
    )
    .map((item) => ({
      id: item.id,
      name: item.name,
      revision: item.revision,
      sha256: item.sha256,
    })),
);
const pick = computed(() => pickQuery.data.value as DLNAFolderView | undefined);
const pickError = computed(() =>
  pickFolderId.value === "root"
    ? vaultQuery.error.value
    : pickQuery.error.value,
);
const picked = ref<Set<string>>(new Set());

function openStart(): void {
  startForm.value = {
    name: "",
    friendlyName: "Happy media",
    httpListen: "127.0.0.1:23020",
    allowedClients: "127.0.0.1/32",
  };
  deviceId.value =
    typeof crypto.randomUUID === "function" ? crypto.randomUUID() : "";
  pickFolderId.value = "root";
  picked.value = new Set();
  startProblem.value = "";
  showStart.value = true;
}

const pickRows = computed(() => {
  if (pickFolderId.value === "root")
    return vaultMedia.value.map((item) => ({
      id: item.id,
      name: item.name,
      isFolder: false,
    }));
  if (!pick.value) return [];
  return [
    ...pick.value.children.map((c) => ({
      id: c.id,
      name: c.name,
      isFolder: true,
    })),
    ...pick.value.items.map((i) => ({
      id: i.id,
      name: i.name,
      isFolder: false,
    })),
  ];
});

function togglePick(id: string): void {
  const next = new Set(picked.value);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  picked.value = next;
}

const pickable = computed(() => {
  if (pickFolderId.value === "root") return vaultMedia.value.length > 0;
  return !!pick.value && !pick.value.overLimit && pick.value.items.length > 0;
});

const shareScope = computed(() => {
  const view = pick.value;
  if (!view || picked.value.size === 0) return null;
  if (pickFolderId.value === "root") return null;
  const folderId = view.current.id === "root" ? "" : view.current.id;
  const whole = folderId !== "" && picked.value.size === view.items.length;
  if (folderId !== "" && !whole)
    return {
      mode: "exact-members",
      folderId,
      folderRevision: view.current.revision,
    };
  return null;
});

const pickedCount = computed(() => picked.value.size);

async function submitStart(): Promise<void> {
  const atRoot = pickFolderId.value === "root";
  const view = pick.value;
  if ((!atRoot && !view) || busy.value || !deviceId.value) return;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(startForm.value.name)) {
    startProblem.value = t("devices.dlna.error.invalid");
    return;
  }
  if (picked.value.size === 0 || (!atRoot && view!.overLimit)) {
    startProblem.value = t("devices.dlna.error.picked");
    return;
  }
  busy.value = true;
  startProblem.value = "";
  try {
    const byId = new Map(
      pickFolderId.value === "root"
        ? vaultMedia.value.map((i) => [i.id, i])
        : view!.items.map((i) => [i.id, i]),
    );
    const folderId = atRoot ? "" : view!.current.id;
    const selections = [...picked.value].map((id) => {
      const item = byId.get(id)!;
      return {
        ...(folderId ? { folderId } : {}),
        fileId: item.id,
        revision: item.revision,
        sha256: item.sha256,
        title: item.name,
        mime: guessMIME(item.name),
      };
    });
    const allowed = startForm.value.allowedClients
      .split(/[,\s]+/)
      .map((cidr) => cidr.trim())
      .filter(Boolean);
    const draft = {
      name: startForm.value.name,
      version: status.value?.version ?? 0,
      selections,
      ...(shareScope.value ? { folderScope: shareScope.value } : {}),
      config: {
        Network: null,
        ApprovedNetworkDigest: "",
        DeviceID: deviceId.value,
        FriendlyName: startForm.value.friendlyName,
        HTTPListen: startForm.value.httpListen,
        AdvertiseURL: "",
        ApprovedShareID: "",
        ApprovedDigest: "",
        AllowedClients: allowed,
        EventTargets: null,
        SSDP: null,
        Limits: {
          MaxSnapshotBytes: 0,
          MaxItems: 0,
          MaxConcurrent: 0,
          MaxSOAPBytes: 0,
          RequestTimeout: 0,
          IdleTimeout: 0,
        },
      },
    };
    const response = (await request<unknown>("/api/dlna/preview", {
      method: "POST",
      body: draft,
    })) as Record<string, unknown>;
    const planId = response.id as string;
    const digest = response.digest as string;
    startReview.value = {
      planId,
      digest,
      name: startForm.value.name,
      media: picked.value.size,
      listen: startForm.value.httpListen,
    };
    showStart.value = false;
  } catch (e) {
    startProblem.value = t(dlnaProblem(e));
  } finally {
    busy.value = false;
  }
}

const startReview = ref<{
  planId: string;
  digest: string;
  name: string;
  media: number;
  listen: string;
} | null>(null);
const startReviewProblem = ref("");

async function applyStart(): Promise<void> {
  const current = startReview.value;
  if (!current || busy.value) return;
  busy.value = true;
  startReviewProblem.value = "";
  try {
    await executeDLNA(current.planId, current.digest);
    startReview.value = null;
    notice.value = { tone: "notice", text: t("devices.dlna.result.started") };
    await refresh();
  } catch (e) {
    startReviewProblem.value = t(dlnaProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissStart(): void {
  startReview.value = null;
  startReviewProblem.value = "";
}

const stopProblem = ref("");

async function askStop(name: string): Promise<void> {
  const current = status.value;
  const service = saved.value.find((s) => s.name === name);
  if (!current || !service || busy.value) return;
  busy.value = true;
  stopProblem.value = "";
  try {
    const plan = await stopPreview({ name, version: current.version });
    stopReview.value = { planId: plan.id, digest: plan.digest, name };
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
    await executeDLNA(current.planId, current.digest);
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
      <template #actions>
        <AppButton variant="primary" :loading="busy" @click="openStart">
          {{ t("devices.dlna.start") }}
        </AppButton>
      </template>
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
      v-if="showStart"
      :open="showStart"
      :title="t('devices.dlna.startTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (showStart = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitStart">
        <AppField v-slot="{ id }" :label="t('devices.dlna.field.name')">
          <AppInput
            :id="id"
            v-model="startForm.name"
            name="dlna-name"
            autocomplete="off"
            :spellcheck="false"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('devices.dlna.field.friendlyName')">
          <AppInput
            :id="id"
            v-model="startForm.friendlyName"
            name="dlna-friendly"
            autocomplete="off"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('devices.dlna.field.listen')">
          <AppInput
            :id="id"
            v-model="startForm.httpListen"
            name="dlna-listen"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('devices.dlna.field.allowedClients')"
          :hint="t('devices.dlna.hint.clients')"
        >
          <AppInput
            :id="id"
            v-model="startForm.allowedClients"
            name="dlna-clients"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>

        <!-- the media: pick files in the folder on view -->
        <div class="grid gap-2">
          <div class="flex flex-wrap items-center gap-x-2 text-[13px]">
            <span class="font-medium">{{ t("devices.dlna.field.media") }}</span>
            <button
              type="button"
              class="linkbtn"
              @click="pickFolderId = 'root'"
            >
              {{ t("files.folders.root") }}
            </button>
            <span v-if="pick" aria-hidden="true" class="text-faint"
              >/ {{ pick.current.name }}</span
            >
            <span v-if="pickedCount" class="tnum text-muted">
              {{ t("devices.dlna.picked", { count: pickedCount }) }}
            </span>
          </div>
          <AppAlert v-if="pickError" tone="error">{{
            t(dlnaProblem(pickError))
          }}</AppAlert>
          <div
            v-if="pickRows.length"
            class="max-h-56 overflow-y-auto rounded-control border border-line"
          >
            <ul class="grid">
              <li
                v-for="row in pickRows"
                :key="row.id"
                class="flex items-center gap-2 border-b border-hair px-3 py-2 last:border-b-0 text-[13px]"
              >
                <button
                  v-if="row.isFolder"
                  type="button"
                  class="linkbtn"
                  @click="
                    pickFolderId = row.id;
                    picked = new Set();
                  "
                >
                  {{ row.name }}
                </button>
                <template v-else>
                  <input
                    :id="'pick-' + row.id"
                    type="checkbox"
                    class="accent-accent"
                    :checked="picked.has(row.id)"
                    @change="togglePick(row.id)"
                  />
                  <label
                    :for="'pick-' + row.id"
                    class="min-w-0 flex-1 cursor-pointer truncate"
                  >
                    {{ row.name }}
                  </label>
                  <span
                    v-if="
                      !DLNA_MIMES.includes(
                        guessMIME(row.name) as (typeof DLNA_MIMES)[number],
                      )
                    "
                    class="text-xs text-muted"
                    >{{ t("devices.dlna.unsupported") }}</span
                  >
                </template>
              </li>
            </ul>
          </div>
          <p
            v-else-if="
              pickFolderId !== 'root' ? !!pick : vaultQuery.isSuccess.value
            "
            class="text-[13px] text-muted"
          >
            {{ t("files.folders.empty") }}
          </p>
          <p
            v-if="pickFolderId !== 'root' && pick?.overLimit"
            class="text-xs text-muted"
          >
            {{ t("devices.dlna.overLimit") }}
          </p>
        </div>

        <AppAlert v-if="startProblem" tone="error">{{ startProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="showStart = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton
            type="submit"
            variant="primary"
            :loading="busy"
            :disabled="!pickable"
            >{{ t("common.save") }}</AppButton
          >
        </div>
      </form>
    </AppDialog>

    <!-- the review before a service is stored -->
    <ChangeReviewDialog
      :open="startReview !== null"
      :title="
        startReview
          ? t('devices.dlna.reviewTitle', { name: startReview.name })
          : ''
      "
      :description="t('devices.dlna.reviewBody')"
      :changes="[
        { field: 'name', before: '', after: startReview?.name ?? '' },
        {
          field: 'media',
          before: '',
          after: String(startReview?.media ?? 0),
        },
        { field: 'listen', before: '', after: startReview?.listen ?? '' },
      ]"
      :labels="{
        name: t('devices.dlna.field.name'),
        media: t('devices.dlna.field.media'),
        listen: t('devices.dlna.field.listen'),
      }"
      :values="{}"
      :busy="busy"
      :problem="startReviewProblem"
      @update:open="!$event && dismissStart()"
      @apply="applyStart"
    />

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
