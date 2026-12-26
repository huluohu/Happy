<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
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
import {
  confirmConnect,
  disconnectOneDrive,
  downloadReviewed,
  exportFolder,
  fetchOneDriveList,
  fetchOneDriveStatus,
  fetchSchedule,
  fetchUploadStatus,
  importEntry,
  narrowSchedule,
  openLocalFolder,
  readReview,
  saveBlob,
  scheduleAction,
  startConnect,
  uploadAction,
  type OneDriveEntry,
  type ReadReview,
} from "./onedrive/model";

/**
 * Microsoft OneDrive Personal, read-only: the account's files browsed here,
 * carried out, and put back into the vault; the vault's own files pushed
 * to OneDrive under a separate create-only consent; the schedules that do
 * either on their own. Microsoft's consent pages are where the account
 * speaks; everything this page sends is checked against what the instance
 * asked for.
 */

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

async function refreshAll(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["onedrive-status"] });
  await queryClient.invalidateQueries({ queryKey: ["onedrive-upload"] });
  await queryClient.invalidateQueries({ queryKey: ["onedrive-schedule"] });
}

const statusQuery = useQuery({
  queryKey: ["onedrive-status"],
  queryFn: fetchOneDriveStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed(() => statusQuery.data.value);

const uploadQuery = useQuery({
  queryKey: ["onedrive-upload"],
  queryFn: fetchUploadStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const upload = computed(() => uploadQuery.data.value);

const scheduleQuery = useQuery({
  queryKey: ["onedrive-schedule"],
  queryFn: () => fetchSchedule(false),
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const schedule = computed(() => scheduleQuery.data.value);

// ---- the read side: connect, then browse -----------------------------------------

const connectError = ref("");
const connectBusy = ref(false);
const consentHref = ref("");

async function startConnectFlow(): Promise<void> {
  if (connectBusy.value) return;
  connectBusy.value = true;
  connectError.value = "";
  try {
    const link = await startConnect();
    consentHref.value = link;
    // Microsoft speaks to the account in its own window; the instance
    // finishes when the callback lands.
    window.open(link, "_blank", "noopener");
    await queryClient.invalidateQueries({ queryKey: ["onedrive-status"] });
  } catch {
    connectError.value = t("files.onedrive.error.connect");
  } finally {
    connectBusy.value = false;
  }
}

async function confirmFlow(): Promise<void> {
  if (connectBusy.value) return;
  connectBusy.value = true;
  connectError.value = "";
  try {
    await confirmConnect();
    notice.value = { tone: "notice", text: t("files.onedrive.connected") };
    await refreshAll();
  } catch {
    connectError.value = t("files.onedrive.error.confirm");
  } finally {
    connectBusy.value = false;
  }
}

async function disconnectFlow(): Promise<void> {
  if (connectBusy.value) return;
  connectBusy.value = true;
  connectError.value = "";
  try {
    await disconnectOneDrive();
    path.value = [];
    entries.value = [];
    notice.value = { tone: "notice", text: t("files.onedrive.disconnected") };
    await refreshAll();
  } catch {
    connectError.value = t("files.onedrive.error.request");
  } finally {
    connectBusy.value = false;
  }
}

// ---- browsing the account's files ------------------------------------------------

const path = ref<{ id: string; name: string }[]>([]);
const entries = ref<OneDriveEntry[]>([]);
const listBusy = ref(false);
const listProblem = ref("");
const review = ref<ReadReview | null>(null);

const here = computed(() => path.value.at(-1)?.id ?? "");

async function browse(
  target: { id: string; name: string } | null,
): Promise<void> {
  if (listBusy.value) return;
  listBusy.value = true;
  listProblem.value = "";
  try {
    const list = await fetchOneDriveList(target?.id ?? "");
    entries.value = list;
    if (target) path.value.push(target);
    review.value = null;
  } catch {
    listProblem.value = t("files.onedrive.error.request");
  } finally {
    listBusy.value = false;
  }
}

function up(): void {
  const gone = path.value.pop();
  void browse(gone ? null : null);
  // The listing above already shows the parent after one step back.
}

async function download(entry: OneDriveEntry): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const current = review.value ?? (await readReview(here.value));
    if (!current) throw new Error("download_unavailable");
    review.value = current;
    const file = await downloadReviewed(current, entry);
    saveBlob(file.blob, file.name);
    notice.value = { tone: "notice", text: t("files.onedrive.saved") };
  } catch {
    notice.value = { tone: "error", text: t("files.onedrive.error.download") };
  } finally {
    busy.value = false;
  }
}

async function exportHere(): Promise<void> {
  if (busy.value || !entries.value.length) return;
  busy.value = true;
  notice.value = null;
  try {
    const file = await exportFolder(here.value, entries.value);
    saveBlob(file.blob, file.filename);
    notice.value = { tone: "notice", text: t("files.onedrive.saved") };
  } catch {
    notice.value = { tone: "error", text: t("files.onedrive.error.export") };
  } finally {
    busy.value = false;
  }
}

// ---- carrying an entry back into the vault ---------------------------------------

const importing = ref<{
  entry: OneDriveEntry;
  sourceFolder: string;
  parent: string;
} | null>(null);
const importListing = ref<Awaited<ReturnType<typeof openLocalFolder>> | null>(
  null,
);
const importAnswer = ref("");
const importBusy = ref(false);

async function reopenImportFolder(): Promise<void> {
  const input = importing.value;
  if (!input || importBusy.value) return;
  importBusy.value = true;
  try {
    importListing.value = await openLocalFolder(input.parent);
  } catch {
    importAnswer.value = t("files.onedrive.error.import");
  } finally {
    importBusy.value = false;
  }
}

function target():
  | {
      parent: string;
      parentRevision: number;
      version: number;
      generation: number;
    }
  | undefined {
  const current = importListing.value?.current;
  if (
    !current ||
    typeof current.revision !== "number" ||
    typeof current.version !== "number" ||
    typeof current.generation !== "number"
  )
    return undefined;
  return {
    parent: current.id,
    parentRevision: current.revision,
    version: current.version,
    generation: current.generation,
  };
}

async function openImport(entry: OneDriveEntry): Promise<void> {
  if (importBusy.value) return;
  importBusy.value = true;
  importAnswer.value = "";
  try {
    const listing = await openLocalFolder("root");
    importListing.value = listing;
    importing.value = { entry, sourceFolder: here.value, parent: "root" };
  } catch {
    notice.value = { tone: "error", text: t("files.onedrive.error.import") };
  } finally {
    importBusy.value = false;
  }
}

async function importStep(commit: boolean): Promise<void> {
  const input = importing.value;
  const bound = target();
  if (!input || !bound || importBusy.value) return;
  importBusy.value = true;
  importAnswer.value = "";
  try {
    const answer = await importEntry(
      commit,
      input.entry,
      input.sourceFolder,
      bound,
      "",
    );
    if (answer.status === "exists") {
      importAnswer.value = t("files.onedrive.import.exists");
      return;
    }
    if (!commit) {
      importAnswer.value = t("files.onedrive.import.previewed");
      return;
    }
    importing.value = null;
    importListing.value = null;
    notice.value = { tone: "notice", text: t("files.onedrive.import.stored") };
  } catch {
    importAnswer.value = t("files.onedrive.error.import");
  } finally {
    importBusy.value = false;
  }
}

// ---- the write side: the vault pushed out ----------------------------------------

const picked = ref<File | null>(null);
const uploadBusy = ref(false);
const uploadProblem = ref("");
const uploadReview = ref<{
  reviewId: string;
  name: string;
  sha256: string;
} | null>(null);

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement;
  picked.value = input.files?.[0] ?? null;
}

async function uploadStep(
  action: "connect" | "advance" | "commit" | "cancel" | "disconnect",
): Promise<void> {
  if (uploadBusy.value) return;
  uploadBusy.value = true;
  uploadProblem.value = "";
  try {
    const step = await uploadAction(action);
    if (!("phase" in step)) throw new Error("onedrive_invalid");
    if (step.authorizationUrl) {
      const link = new URL(step.authorizationUrl);
      window.open(link.href, "_blank", "noopener");
    }
    await queryClient.invalidateQueries({ queryKey: ["onedrive-upload"] });
    if (action === "commit" || action === "disconnect") {
      notice.value = { tone: "notice", text: t("sites.tls.result.applied") };
    }
  } catch {
    uploadProblem.value = t("files.onedrive.error.upload");
  } finally {
    uploadBusy.value = false;
  }
}

async function uploadPreview(): Promise<void> {
  if (!picked.value || uploadBusy.value) return;
  uploadBusy.value = true;
  uploadProblem.value = "";
  try {
    const answer = await uploadAction("preview", picked.value);
    if (!("reviewId" in answer)) throw new Error("onedrive_invalid");
    uploadReview.value = {
      reviewId: answer.reviewId,
      name: answer.name,
      sha256: answer.sha256,
    };
  } catch {
    uploadProblem.value = t("files.onedrive.error.upload");
  } finally {
    uploadBusy.value = false;
  }
}

async function uploadCommit(): Promise<void> {
  const review = uploadReview.value;
  if (!review || uploadBusy.value) return;
  uploadBusy.value = true;
  uploadProblem.value = "";
  try {
    const step = await uploadAction("commit", {
      reviewId: review.reviewId,
      confirm: true,
    });
    if ("phase" in step && step.phase === "connected") {
      uploadReview.value = null;
      picked.value = null;
      notice.value = { tone: "notice", text: t("files.onedrive.saved") };
      await refreshAll();
    }
  } catch {
    uploadProblem.value = t("files.onedrive.error.upload");
  } finally {
    uploadBusy.value = false;
  }
}

// ---- the schedules ----------------------------------------------------------------

const scheduleBusy = ref(false);

async function scheduleToggle(action: "start" | "stop"): Promise<void> {
  if (scheduleBusy.value) return;
  scheduleBusy.value = true;
  try {
    await scheduleAction(false, action);
    await queryClient.invalidateQueries({ queryKey: ["onedrive-schedule"] });
  } catch {
    notice.value = { tone: "error", text: t("files.onedrive.error.request") };
  } finally {
    scheduleBusy.value = false;
  }
}

async function narrowTo(entry: OneDriveEntry): Promise<void> {
  if (!entry.folder || scheduleBusy.value) return;
  scheduleBusy.value = true;
  try {
    await narrowSchedule(entry.id);
    notice.value = { tone: "notice", text: t("files.onedrive.narrowed") };
    await refreshAll();
  } catch {
    notice.value = { tone: "error", text: t("files.onedrive.error.request") };
  } finally {
    scheduleBusy.value = false;
  }
}

onBeforeUnmount(() => {
  // Nothing here outlives the page; Microsoft's window is the account's own.
});

const columns = computed<Column[]>(() => [
  { key: "name", label: t("files.onedrive.column.name"), truncate: true },
  {
    key: "size",
    label: t("files.onedrive.column.size"),
    width: "120px",
    phone: false,
  },
  { key: "actions", label: "", width: "220px", align: "end" },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.onedrive.title") }}</template>
    <template #description>{{ t("files.onedrive.description") }}</template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

  <p
    v-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && status">
    <!-- the account -->
    <AppCard :title="t('files.onedrive.connection')">
      <template #badge>
        <AppStatus
          :tone="status.connected ? 'ok' : status.available ? 'warn' : 'muted'"
        >
          {{
            !status.available
              ? t("files.onedrive.notOffered")
              : status.connected
                ? t("files.onedrive.connectedShort")
                : t("files.onedrive.disconnectedShort")
          }}
        </AppStatus>
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("files.onedrive.consentNote") }}
      </p>
      <AppAlert v-if="connectError" tone="error" class="mx-5 mt-3">{{
        connectError
      }}</AppAlert>
      <div class="flex flex-wrap items-center justify-end gap-2 px-5 py-4">
        <template v-if="status.available">
          <AppButton
            v-if="
              !status.connected &&
              !status.awaitingCallback &&
              !status.readyToConfirm
            "
            variant="primary"
            :loading="connectBusy"
            @click="startConnectFlow"
          >
            {{ t("files.onedrive.connect") }}
          </AppButton>
          <AppStatus v-if="status.awaitingCallback" tone="warn">
            {{ t("files.onedrive.awaiting") }}
          </AppStatus>
          <AppButton
            v-if="status.readyToConfirm || status.awaitingCallback"
            variant="primary"
            :loading="connectBusy"
            @click="confirmFlow"
          >
            {{ t("files.onedrive.confirm") }}
          </AppButton>
          <AppButton
            v-if="status.connected"
            :disabled="connectBusy"
            @click="disconnectFlow"
          >
            {{ t("files.onedrive.disconnect") }}
          </AppButton>
        </template>
        <AppStatus v-if="!status.available" tone="muted">
          {{ t("files.onedrive.notOffered") }}
        </AppStatus>
      </div>
    </AppCard>

    <!-- the account's files -->
    <AppCard v-if="status.connected" :title="t('files.onedrive.files')">
      <template #badge>
        <span class="count tnum">{{ entries.length }}</span>
      </template>
      <div class="flex flex-wrap items-center gap-2 px-5 pt-4">
        <AppButton
          size="sm"
          :disabled="listBusy || path.length === 0"
          @click="up"
        >
          {{ t("files.onedrive.up") }}
        </AppButton>
        <span class="font-mono text-[13px] text-muted">
          {{
            path.length
              ? path.map((p) => p.name).join(" / ")
              : t("files.onedrive.root")
          }}
        </span>
        <span class="flex-1" />
        <AppButton
          size="sm"
          :disabled="listBusy || !entries.length || busy"
          @click="exportHere"
        >
          {{ t("files.onedrive.export") }}
        </AppButton>
        <AppButton
          size="sm"
          :loading="listBusy"
          @click="browse(here ? { id: here, name: path.at(-1)!.name } : null)"
        >
          {{ t("common.refresh") }}
        </AppButton>
      </div>
      <AppAlert v-if="listProblem" tone="error" class="mx-5 mt-3">{{
        listProblem
      }}</AppAlert>
      <AppTable
        v-if="entries.length"
        class="pt-2"
        :label="t('files.onedrive.files')"
        :columns="columns"
        :rows="entries"
        :row-key="(row: OneDriveEntry) => row.id"
        :titles="{ name: (row: OneDriveEntry) => row.name }"
      >
        <template #cell-name="{ row }">
          <button
            v-if="row.folder"
            type="button"
            class="linkbtn font-medium"
            :disabled="listBusy"
            @click="browse(row)"
          >
            {{ row.name }}/
          </button>
          <span v-else class="block max-w-full truncate text-[13px]">{{
            row.name
          }}</span>
        </template>
        <template #cell-size="{ row }">
          <span class="tnum text-[13px] text-muted">{{
            row.folder ? "—" : row.size
          }}</span>
        </template>
        <template #cell-actions="{ row }">
          <span class="flex flex-wrap justify-end gap-1">
            <button
              v-if="!row.folder"
              type="button"
              class="linkbtn"
              :disabled="busy || !row.revision"
              @click="download(row)"
            >
              {{ t("files.onedrive.download") }}
            </button>
            <button
              v-if="!row.folder && row.revision"
              type="button"
              class="linkbtn"
              :disabled="importBusy"
              @click="openImport(row)"
            >
              {{ t("files.onedrive.importHere") }}
            </button>
            <button
              v-if="row.folder"
              type="button"
              class="linkbtn"
              :disabled="scheduleBusy"
              @click="narrowTo(row)"
            >
              {{ t("files.onedrive.narrow") }}
            </button>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else-if="!listBusy">
        {{ t("files.onedrive.empty") }}
      </AppEmptyState>
    </AppCard>

    <!-- the vault pushed out -->
    <AppCard :title="t('files.onedrive.upload')">
      <template #badge>
        <AppStatus
          :tone="
            upload?.phase === 'connected'
              ? 'ok'
              : upload?.available
                ? 'warn'
                : 'muted'
          "
        >
          {{
            !upload?.available
              ? t("files.onedrive.notOffered")
              : t(`files.onedrive.uploadPhase.${upload.phase}`, upload.phase)
          }}
        </AppStatus>
      </template>
      <AppAlert v-if="uploadProblem" tone="error" class="mx-5 mt-4">{{
        uploadProblem
      }}</AppAlert>
      <div v-if="upload?.available" class="grid gap-4 px-5 py-4">
        <div class="flex flex-wrap justify-end gap-2">
          <AppButton
            v-if="upload.phase === 'idle'"
            variant="primary"
            :loading="uploadBusy"
            @click="uploadStep('connect')"
          >
            {{ t("files.onedrive.uploadConnect") }}
          </AppButton>
          <AppButton
            v-if="upload.phase === 'read' || upload.phase === 'write'"
            :loading="uploadBusy"
            @click="uploadStep('advance')"
          >
            {{ t("files.onedrive.uploadAdvance") }}
          </AppButton>
          <AppButton
            v-if="upload.phase !== 'idle'"
            :disabled="uploadBusy"
            @click="uploadStep('disconnect')"
          >
            {{ t("files.onedrive.disconnect") }}
          </AppButton>
        </div>
        <template v-if="upload.phase === 'connected' && upload.ready">
          <p class="text-[13px] text-muted">
            {{ t("files.onedrive.uploadNote", { bytes: upload.maximumBytes }) }}
          </p>
          <AppField v-slot="{ id }" :label="t('files.onedrive.uploadFile')">
            <input
              :id="id"
              type="file"
              class="text-[13px]"
              @change="pickFile"
            />
          </AppField>
          <div class="flex flex-wrap items-center justify-end gap-2">
            <AppButton
              v-if="!uploadReview"
              :disabled="!picked || uploadBusy"
              :loading="uploadBusy"
              @click="uploadPreview"
            >
              {{ t("files.onedrive.uploadPreview") }}
            </AppButton>
          </div>
          <div
            v-if="uploadReview"
            class="grid gap-2 rounded-card bg-raised px-4 py-3 text-[13px]"
          >
            <p>{{ uploadReview.name }}</p>
            <p class="break-all font-mono text-xs text-muted">
              {{ uploadReview.sha256 }}
            </p>
            <div class="flex justify-end gap-2">
              <AppButton :disabled="uploadBusy" @click="uploadStep('cancel')">
                {{ t("common.cancel") }}
              </AppButton>
              <AppButton
                variant="primary"
                :loading="uploadBusy"
                @click="uploadCommit"
              >
                {{ t("files.onedrive.uploadCommit") }}
              </AppButton>
            </div>
          </div>
        </template>
        <AppStatus v-else-if="upload?.available" tone="muted">
          {{ t("files.onedrive.uploadIdle") }}
        </AppStatus>
      </div>
      <AppStatus v-else tone="muted" class="px-5 py-4">
        {{ t("files.onedrive.notOffered") }}
      </AppStatus>
    </AppCard>

    <!-- the schedules -->
    <AppCard v-if="schedule?.available" :title="t('files.onedrive.schedule')">
      <template #badge>
        <AppStatus :tone="schedule?.running ? 'ok' : 'muted'">
          {{
            schedule?.running
              ? t("files.onedrive.scheduleRunning")
              : t("files.onedrive.scheduleStopped")
          }}
        </AppStatus>
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("files.onedrive.scheduleNote") }}
      </p>
      <div class="flex flex-wrap items-center justify-end gap-2 px-5 py-4">
        <AppButton
          v-if="!schedule?.running"
          variant="primary"
          :disabled="scheduleBusy || !status.scheduleFolder"
          @click="scheduleToggle('start')"
        >
          {{ t("files.onedrive.scheduleStart") }}
        </AppButton>
        <AppButton
          v-else
          :disabled="scheduleBusy"
          @click="scheduleToggle('stop')"
        >
          {{ t("files.onedrive.scheduleStop") }}
        </AppButton>
      </div>
    </AppCard>

    <!-- carrying one entry back -->
    <AppDialog
      v-if="importing"
      :open="importing !== null"
      :title="t('files.onedrive.importTitle', { name: importing.entry.name })"
      :close="t('common.cancel')"
      size="md"
      :busy="importBusy"
      @update:open="!$event && !importBusy && (importing = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="importStep(false)">
        <p class="text-sm">{{ t("files.onedrive.importBody") }}</p>
        <AppField
          v-slot="{ id }"
          :label="t('files.onedrive.importParent')"
          :hint="t('files.onedrive.importParentHint')"
        >
          <AppInput
            :id="id"
            v-model="importing.parent"
            name="import-parent"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppButton size="sm" :disabled="importBusy" @click="reopenImportFolder">
          {{ t("files.onedrive.importOpen") }}
        </AppButton>
        <p v-if="importListing" class="text-[13px] text-muted">
          {{
            t("files.onedrive.importListing", {
              n: importListing.children.length,
              revision: importListing.current.revision,
            })
          }}
        </p>
        <AppAlert v-if="importAnswer" tone="notice">{{
          importAnswer
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="importBusy" @click="importing = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="importBusy">
            {{ t("files.onedrive.importPreview") }}
          </AppButton>
          <AppButton
            v-if="importAnswer"
            variant="primary"
            :loading="importBusy"
            @click="importStep(true)"
          >
            {{ t("files.onedrive.importCommit") }}
          </AppButton>
        </div>
      </form>
    </AppDialog>
  </template>
  <p v-else-if="writable" class="text-[13px] text-muted">
    {{ t("common.error.generic") }}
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
.linkbtn {
  color: var(--accent-text);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.linkbtn:hover {
  text-decoration: underline;
}
</style>
