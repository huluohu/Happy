<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../../components/ui/AppAlert.vue";
import AppButton from "../../../components/ui/AppButton.vue";
import AppCheckbox from "../../../components/ui/AppCheckbox.vue";
import AppCard from "../../../components/ui/AppCard.vue";
import AppDialog from "../../../components/ui/AppDialog.vue";
import AppField from "../../../components/ui/AppField.vue";
import AppInput from "../../../components/ui/AppInput.vue";
import AppStatus from "../../../components/ui/AppStatus.vue";
import AppSwitch from "../../../components/ui/AppSwitch.vue";
import AppTextarea from "../../../components/ui/AppTextarea.vue";
import ChangeReviewDialog from "../../services/ChangeReviewDialog.vue";
import { ApiError } from "../../../app/api";
import { useServices } from "../../services/useServices";
import {
  deleteEntry as deleteEntryIn,
  makeFolder as makeFolderIn,
  renameEntry,
  uploadFile as uploadFileIn,
  writeAuthority,
  fetchWriteStatus,
} from "./write";
import {
  applySync,
  fetchSyncReady,
  downloadRecovery,
  previewRecovery,
  previewSync,
  restoreRecovery,
  saveBlob,
} from "./sync";
import {
  activateSource,
  cancelSourcePlan,
  commitSource,
  davSourceProblem,
  fetchCatalog,
  fetchSourceStatus,
  forgetSource,
  previewSource,
  type SourceCatalog,
  type SourcePlan,
  type SourceStatus,
} from "./model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const statusQuery = useQuery({
  queryKey: ["dav-source"],
  queryFn: fetchSourceStatus,
  retry: false,
  enabled: writable,
});
// The instance answers 404 while it was started without the source registry:
// a feature that is off, not a failure.
const notEnabled = computed(
  () =>
    statusQuery.error.value instanceof ApiError &&
    statusQuery.error.value.code === "dav_registry_not_enabled",
);
const status = computed(
  () => statusQuery.data.value as SourceStatus | undefined,
);

const catalogQuery = useQuery({
  queryKey: ["dav-catalog"],
  queryFn: fetchCatalog,
  retry: false,
  enabled: computed(() => writable.value && status.value?.configured === true),
});
const catalog = computed(
  () => catalogQuery.data.value as SourceCatalog | undefined,
);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["dav-source"] });
  await queryClient.invalidateQueries({ queryKey: ["dav-catalog"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- adding a source ---------------------------------------------------------

const draft = ref<{
  collection: string;
  caPEM: string;
  privateLan: boolean;
  privateIP: string;
} | null>(null);
const draftProblem = ref("");
const review = ref<SourcePlan | null>(null);
const reviewProblem = ref("");
const reviewCatalog = ref<SourceCatalog | null>(null);

function openAdd(): void {
  draft.value = {
    collection: "",
    caPEM: "",
    privateLan: false,
    privateIP: "",
  };
  draftProblem.value = "";
}

async function submitDraft(): Promise<void> {
  const d = draft.value;
  if (!d || busy.value) return;
  if (!/^https:\/\/[\w.-]+(?::\d{1,5})?\/[\w./-]*$/.test(d.collection)) {
    draftProblem.value = t("files.davsource.error.input");
    return;
  }
  if (!d.caPEM.includes("-----BEGIN CERTIFICATE-----")) {
    draftProblem.value = t("files.davsource.error.ca");
    return;
  }
  busy.value = true;
  draftProblem.value = "";
  try {
    const live = status.value?.configured ? (catalog.value ?? null) : null;
    const plan = await previewSource(
      {
        collection: d.collection,
        caPEM: d.caPEM,
        privateLan: d.privateLan,
        privateIP: d.privateLan ? d.privateIP : undefined,
      },
      live,
    );
    review.value = plan;
    reviewCatalog.value = live;
    draft.value = null;
  } catch (e) {
    draftProblem.value = t(davSourceProblem(e));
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
    await commitSource(current.id, reviewCatalog.value);
    review.value = null;
    notice.value = {
      tone: "notice",
      text: t("files.davsource.result.applied"),
    };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(davSourceProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && reviewCatalog.value && !busy.value)
    void cancelSourcePlan(current.id).catch(() => undefined);
}

// ---- switching and forgetting --------------------------------------------------

const busySource = ref("");

async function activate(id: string): Promise<void> {
  if (busySource.value) return;
  busySource.value = id;
  try {
    await activateSource({
      sourceId: id,
      revision: catalog.value?.revision ?? 0,
    });
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(davSourceProblem(e)) };
  } finally {
    busySource.value = "";
  }
}

async function forget(id: string): Promise<void> {
  if (busySource.value) return;
  busySource.value = id;
  try {
    await forgetSource({
      sourceId: id,
      revision: catalog.value?.revision ?? 0,
    });
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(davSourceProblem(e)) };
  } finally {
    busySource.value = "";
  }
}

// ---- writing into the bound source ------------------------------------------------

const writeStatus = ref<{
  bound: boolean;
  sourceId: string;
  maxBytes: number;
} | null>(null);
const writeBusy = ref(false);
const writeProblem = ref("");
const writeNotice = ref("");
const mkdirName = ref("");
const picked = ref<File | null>(null);
const renameFrom = ref("");
const renameTo = ref("");
const deleteName = ref("");
const ifMatch = ref("");

const syncReady = ref(false);

watch(
  writable,
  (allowed) => {
    if (!allowed) return;
    fetchWriteStatus()
      .then((value) => (writeStatus.value = value))
      .catch(
        () => (writeStatus.value = { bound: false, sourceId: "", maxBytes: 0 }),
      );
    // The sync rides its own engine (the reader and writer credential
    // directories), not the write card's single bound writer.
    fetchSyncReady().then((value) => (syncReady.value = value));
  },
  { immediate: true },
);

function writeFail(e: unknown, fallback: string): void {
  writeProblem.value = t(
    e instanceof Error &&
      [
        "files_forbidden",
        "files_busy",
        "files_invalid",
        "dav_source_revision_changed",
        "dav_mkdir_exists",
        "dav_upload_exists",
        "dav_upload_changed",
        "dav_upload_size",
        "dav_rename_conflict",
        "dav_source_recovery_full",
        "dav_source_recovery_unavailable",
        "dav_write_disabled",
        "dav_delete_unconfirmed",
      ].includes(e.message)
      ? `files.davsource.davwrite.error.${e.message}`
      : fallback,
  );
}

async function makeFolder(): Promise<void> {
  if (writeBusy.value || !writeStatus.value?.bound) return;
  const name = mkdirName.value.trim();
  if (!name) return;
  writeBusy.value = true;
  writeProblem.value = "";
  try {
    const authority = writeAuthority();
    await makeFolderIn(authority, writeStatus.value.sourceId, [], name);
    writeNotice.value = t("files.davsource.davwrite.made");
    mkdirName.value = "";
  } catch (e) {
    writeFail(e, "files.davsource.davwrite.error.failed");
  } finally {
    writeBusy.value = false;
  }
}

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement;
  picked.value = input.files?.[0] ?? null;
}

async function upload(): Promise<void> {
  const file = picked.value;
  if (writeBusy.value || !file || !writeStatus.value?.bound) return;
  writeBusy.value = true;
  writeProblem.value = "";
  try {
    const authority = writeAuthority();
    await uploadFileIn(
      authority,
      writeStatus.value.sourceId,
      [],
      file,
      writeStatus.value.maxBytes,
    );
    writeNotice.value = t("files.davsource.davwrite.pushed");
    picked.value = null;
  } catch (e) {
    writeFail(e, "files.davsource.davwrite.error.failed");
  } finally {
    writeBusy.value = false;
  }
}

async function renameEntryHere(): Promise<void> {
  if (writeBusy.value || !renameFrom.value.trim() || !renameTo.value.trim())
    return;
  writeBusy.value = true;
  writeProblem.value = "";
  try {
    const authority = writeAuthority();
    await renameEntry(authority, {
      sourceId: writeStatus.value!.sourceId,
      folder: [],
      from: renameFrom.value.trim(),
      to: renameTo.value.trim(),
      ifMatch: ifMatch.value || '"console"',
    });
    writeNotice.value = t("files.davsource.davwrite.renamed");
    renameFrom.value = "";
    renameTo.value = "";
  } catch (e) {
    writeFail(e, "files.davsource.davwrite.error.failed");
  } finally {
    writeBusy.value = false;
  }
}

async function removeEntry(): Promise<void> {
  if (writeBusy.value || !deleteName.value.trim()) return;
  writeBusy.value = true;
  writeProblem.value = "";
  try {
    const authority = writeAuthority();
    await deleteEntryIn(authority, {
      sourceId: writeStatus.value!.sourceId,
      folder: [],
      name: deleteName.value.trim(),
      ifMatch: ifMatch.value || '"console"',
    });
    writeNotice.value = t("files.davsource.davwrite.deleted");
    deleteName.value = "";
  } catch (e) {
    writeFail(e, "files.davsource.davwrite.error.failed");
  } finally {
    writeBusy.value = false;
  }
}

// ---- the sync between two collections ---------------------------------------

const syncForm = ref({
  from: "",
  to: "",
  folder: "",
  bidirectional: false,
  recursive: true,
});
const syncPlan = ref<{
  id: string;
  missing: number;
  subdirectories: number;
  conflicts: number;
  bidirectional: boolean;
  reverseMissing: number;
} | null>(null);
const syncBusy = ref(false);
const syncProblem = ref("");
const syncNotice = ref("");

async function runSyncPreview(): Promise<void> {
  if (syncBusy.value) return;
  const f = syncForm.value;
  if (!f.from.trim() || !f.to.trim()) return;
  syncBusy.value = true;
  syncProblem.value = "";
  syncNotice.value = "";
  try {
    const folder = f.folder.trim()
      ? f.folder.trim().split("/").filter(Boolean)
      : [];
    const plan = await previewSync({
      from: f.from.trim(),
      to: f.to.trim(),
      sourceFolder: folder,
      targetFolder: [],
      bidirectional: f.bidirectional,
      recursive: f.recursive,
      preserveConflict: false,
      conflictName: "",
      conflictIntoTarget: "",
      conflictIntoSource: "",
    });
    syncPlan.value = {
      id: plan.id,
      missing: plan.missing.length,
      subdirectories: plan.subdirectories,
      conflicts: plan.conflicts,
      bidirectional: plan.bidirectional,
      reverseMissing: plan.reverseMissing.length,
    };
  } catch (e) {
    syncProblem.value =
      e instanceof Error && e.message === "dav_sync_disabled"
        ? t("files.davsource.sync.disabled")
        : t("files.davsource.sync.error");
  } finally {
    syncBusy.value = false;
  }
}

async function runSyncApply(): Promise<void> {
  const plan = syncPlan.value;
  if (!plan || syncBusy.value) return;
  syncBusy.value = true;
  syncProblem.value = "";
  try {
    const receipt = await applySync(plan.id);
    syncNotice.value =
      receipt.state === "applied"
        ? t("files.davsource.sync.applied", { n: receipt.copied.length })
        : t("files.davsource.sync.state", { state: receipt.state });
    syncPlan.value = null;
  } catch (e) {
    syncProblem.value =
      e instanceof Error && e.message.startsWith("dav_sync_")
        ? t("files.davsource.sync.state", { state: e.message.slice(9) })
        : t("files.davsource.sync.error");
  } finally {
    syncBusy.value = false;
  }
}

function dismissSync(): void {
  syncPlan.value = null;
}

// ---- the recovery of a deleted file -------------------------------------------

const recoveryId = ref("");
const recoveryBusy = ref(false);
const recoveryPreview = ref<Awaited<ReturnType<typeof previewRecovery>> | null>(
  null,
);
const recoveryProblem = ref("");
const recoveryNotice = ref("");

async function openRecovery(): Promise<void> {
  if (recoveryBusy.value || !recoveryId.value.trim()) return;
  recoveryBusy.value = true;
  recoveryProblem.value = "";
  recoveryPreview.value = null;
  try {
    recoveryPreview.value = await previewRecovery(recoveryId.value.trim());
  } catch (e) {
    recoveryProblem.value =
      e instanceof Error && e.message === "dav_source_recovery_unavailable"
        ? t("files.davsource.recovery.unavailable")
        : t("files.davsource.sync.error");
  } finally {
    recoveryBusy.value = false;
  }
}

async function downloadRecoveryFile(): Promise<void> {
  const preview = recoveryPreview.value;
  if (!preview || recoveryBusy.value) return;
  recoveryBusy.value = true;
  try {
    const blob = await downloadRecovery(preview.backupId, preview);
    saveBlob(blob, preview.name);
  } catch {
    recoveryProblem.value = t("files.davsource.sync.error");
  } finally {
    recoveryBusy.value = false;
  }
}

async function restoreHere(): Promise<void> {
  const preview = recoveryPreview.value;
  if (!preview || recoveryBusy.value) return;
  recoveryBusy.value = true;
  recoveryProblem.value = "";
  try {
    await restoreRecovery(preview);
    recoveryNotice.value = t("files.davsource.recovery.restored", {
      name: preview.name,
    });
    recoveryPreview.value = null;
    recoveryId.value = "";
  } catch {
    recoveryProblem.value = t("files.davsource.recovery.rejected");
  } finally {
    recoveryBusy.value = false;
  }
}
</script>

<template>
  <AppCard :title="t('files.davsource.title')">
    <AppAlert v-if="notice" :tone="notice.tone" class="mx-5 mt-4">{{
      notice.text
    }}</AppAlert>

    <p
      v-if="statusQuery.isPending.value && writable"
      role="status"
      class="px-5 py-4 text-[13px] text-muted"
    >
      {{ t("common.loading") }}
    </p>

    <template v-else-if="writable">
      <!-- The instance was started without the source registry. That alone
           is not the whole answer: where it binds its writers offline (the
           registered source), the writing, sync and recovery cards below
           still stand; only a registry-off instance with no writer shows
           the plain note. -->
      <p
        v-if="notEnabled && !writeStatus?.bound"
        class="px-5 py-4 text-[13px] text-muted"
      >
        {{ t("files.davsource.notEnabled") }}
      </p>

      <template v-else-if="status">
        <div class="grid gap-3 px-5 py-4 text-[13px]">
          <div class="flex flex-wrap items-center gap-2">
            <AppStatus :tone="status.configured ? 'ok' : 'muted'">
              {{
                status.configured
                  ? t("files.davsource.configured")
                  : t("files.davsource.unconfigured")
              }}
            </AppStatus>
            <span v-if="status.privateLan" class="text-muted">
              {{ t("files.davsource.privateLan") }}
            </span>
            <span class="flex-1" />
            <AppButton variant="primary" :loading="busy" @click="openAdd">
              {{ t("files.davsource.add") }}
            </AppButton>
          </div>
          <p v-if="status.configured" class="font-mono text-xs">
            {{ status.collection }}
            <span class="text-muted">
              · {{ t("files.davsource.ca") }}
              {{ status.caSha256?.slice(0, 16) }}</span
            >
          </p>
          <p v-else class="text-muted">
            {{ t("files.davsource.explain") }}
          </p>
        </div>

        <!-- the catalog: every source on file, one of them in use -->
        <ul v-if="catalog?.sources.length" class="grid border-t border-hair">
          <li
            v-for="source in catalog.sources"
            :key="source.id"
            class="flex flex-wrap items-center gap-2 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
          >
            <AppStatus v-if="source.id === catalog.active" tone="ok">
              {{ t("files.davsource.active") }}
            </AppStatus>
            <span class="font-mono">{{ source.collection }}</span>
            <span class="text-muted">
              {{ t("files.davsource.ca") }}
              {{ source.caSha256.slice(0, 16) }}
            </span>
            <span class="flex-1" />
            <button
              v-if="source.id !== catalog.active"
              type="button"
              class="linkbtn"
              :disabled="busySource !== ''"
              @click="activate(source.id)"
            >
              {{ t("files.davsource.activate") }}
            </button>
            <button
              type="button"
              class="linkbtn"
              :disabled="
                busySource !== '' ||
                (!catalog.editable && source.id !== catalog.active)
              "
              @click="forget(source.id)"
            >
              {{ t("files.davsource.forget") }}
            </button>
          </li>
        </ul>
      </template>

      <!-- writing into the bound source -->
      <div v-if="writeStatus" class="grid gap-3 border-t border-hair px-5 pt-4">
        <div class="flex flex-wrap items-center gap-2">
          <AppStatus :tone="writeStatus.bound ? 'ok' : 'muted'">
            {{
              writeStatus.bound
                ? t("files.davsource.davwrite.bound")
                : t("files.davsource.davwrite.disabled")
            }}
          </AppStatus>
          <span v-if="writeStatus.bound" class="tnum text-xs text-muted">
            {{
              t("files.davsource.davwrite.limit", {
                bytes: writeStatus.maxBytes,
              })
            }}
          </span>
        </div>
        <AppAlert v-if="writeProblem" tone="error">{{ writeProblem }}</AppAlert>
        <AppAlert v-if="writeNotice" tone="notice">{{ writeNotice }}</AppAlert>
        <template v-if="writeStatus.bound">
          <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.newFolder')"
            >
              <AppInput
                :id="id"
                v-model="mkdirName"
                name="dav-mkdir-name"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppButton
              class="sm:w-fit"
              :disabled="writeBusy || !mkdirName.trim()"
              @click="makeFolder"
            >
              {{ t("files.davsource.davwrite.mkdir") }}
            </AppButton>
          </div>
          <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.file')"
            >
              <input
                :id="id"
                type="file"
                class="text-[13px]"
                @change="pickFile"
              />
            </AppField>
            <AppButton
              class="sm:w-fit"
              :disabled="writeBusy || !picked"
              @click="upload"
            >
              {{ t("files.davsource.davwrite.upload") }}
            </AppButton>
          </div>
          <div class="grid gap-3 sm:grid-cols-3 sm:items-end">
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.etag')"
            >
              <AppInput
                :id="id"
                v-model="ifMatch"
                name="dav-etag"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.renameFrom')"
            >
              <AppInput
                :id="id"
                v-model="renameFrom"
                name="dav-rename-from"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.renameTo')"
            >
              <AppInput
                :id="id"
                v-model="renameTo"
                name="dav-rename-to"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
          </div>
          <div class="flex justify-end">
            <AppButton
              :disabled="writeBusy || !renameFrom.trim() || !renameTo.trim()"
              @click="renameEntryHere"
            >
              {{ t("files.davsource.davwrite.rename") }}
            </AppButton>
          </div>
          <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.davwrite.deleteName')"
            >
              <AppInput
                :id="id"
                v-model="deleteName"
                name="dav-delete-name"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppButton
              class="sm:w-fit"
              :disabled="writeBusy || !deleteName.trim()"
              @click="removeEntry"
            >
              {{ t("files.davsource.davwrite.delete") }}
            </AppButton>
          </div>
          <p class="text-xs text-muted">
            {{ t("files.davsource.davwrite.explain") }}
          </p>
        </template>
        <p v-else class="text-xs text-muted">
          {{ t("files.davsource.davwrite.disabledNote") }}
        </p>
      </div>

      <!-- the sync between two collections -->
      <div v-if="syncReady" class="grid gap-3 border-t border-hair px-5 pt-4">
        <p class="text-[13px] font-medium">
          {{ t("files.davsource.sync.title") }}
        </p>
        <AppAlert v-if="syncProblem" tone="error">{{ syncProblem }}</AppAlert>
        <AppAlert v-if="syncNotice" tone="notice">{{ syncNotice }}</AppAlert>
        <template v-if="!syncPlan">
          <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
            <AppField v-slot="{ id }" :label="t('files.davsource.sync.from')">
              <AppInput
                :id="id"
                v-model="syncForm.from"
                name="sync-from"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField v-slot="{ id }" :label="t('files.davsource.sync.to')">
              <AppInput
                :id="id"
                v-model="syncForm.to"
                name="sync-to"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
          </div>
          <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
            <AppField
              v-slot="{ id }"
              :label="t('files.davsource.sync.folder')"
              :hint="t('files.davsource.sync.folderHint')"
            >
              <AppInput
                :id="id"
                v-model="syncForm.folder"
                name="sync-folder"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <div class="flex flex-wrap items-center gap-4 pb-1">
              <AppCheckbox v-model="syncForm.bidirectional">
                {{ t("files.davsource.sync.bidirectional") }}
              </AppCheckbox>
              <AppCheckbox v-model="syncForm.recursive">
                {{ t("files.davsource.sync.recursive") }}
              </AppCheckbox>
            </div>
          </div>
          <div class="flex justify-end">
            <AppButton
              :disabled="
                syncBusy || !syncForm.from.trim() || !syncForm.to.trim()
              "
              :loading="syncBusy"
              @click="runSyncPreview"
            >
              {{ t("files.davsource.sync.preview") }}
            </AppButton>
          </div>
        </template>
        <template v-else>
          <p class="text-[13px]">
            {{
              t("files.davsource.sync.planBody", {
                missing: syncPlan.missing,
                dirs: syncPlan.subdirectories,
                conflicts: syncPlan.conflicts,
              })
            }}
          </p>
          <p
            v-if="syncPlan.bidirectional && syncPlan.reverseMissing > 0"
            class="text-[13px]"
          >
            {{
              t("files.davsource.sync.planReverse", {
                reverse: syncPlan.reverseMissing,
              })
            }}
          </p>
          <div class="flex justify-end gap-2">
            <AppButton :disabled="syncBusy" @click="dismissSync">{{
              t("common.cancel")
            }}</AppButton>
            <AppButton
              variant="primary"
              :loading="syncBusy"
              @click="runSyncApply"
            >
              {{ t("files.davsource.sync.apply") }}
            </AppButton>
          </div>
        </template>
      </div>

      <!-- the recovery of a deleted file -->
      <div
        v-if="writeStatus?.bound"
        class="grid gap-3 border-t border-hair px-5 pt-4"
      >
        <p class="text-[13px] font-medium">
          {{ t("files.davsource.recovery.title") }}
        </p>
        <AppAlert v-if="recoveryProblem" tone="error">{{
          recoveryProblem
        }}</AppAlert>
        <AppAlert v-if="recoveryNotice" tone="notice">{{
          recoveryNotice
        }}</AppAlert>
        <div class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
          <AppField
            v-slot="{ id }"
            :label="t('files.davsource.recovery.id')"
            :hint="t('files.davsource.recovery.idHint')"
          >
            <AppInput
              :id="id"
              v-model="recoveryId"
              name="recovery-id"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <AppButton
            :disabled="recoveryBusy || !recoveryId.trim()"
            :loading="recoveryBusy"
            @click="openRecovery"
          >
            {{ t("files.davsource.recovery.open") }}
          </AppButton>
        </div>
        <div
          v-if="recoveryPreview"
          class="grid gap-2 rounded-card bg-raised px-4 py-3 text-[13px]"
        >
          <p class="font-medium">{{ recoveryPreview.name }}</p>
          <p class="tnum text-xs text-muted">
            {{
              t("files.davsource.recovery.bytes", {
                bytes: recoveryPreview.bytes,
              })
            }}
          </p>
          <p class="break-all font-mono text-xs text-muted">
            {{ recoveryPreview.sha256 }}
          </p>
          <div class="flex flex-wrap justify-end gap-2">
            <AppButton
              size="sm"
              :disabled="recoveryBusy"
              @click="downloadRecoveryFile"
            >
              {{ t("files.davsource.recovery.download") }}
            </AppButton>
            <AppButton
              v-if="recoveryPreview.canRestore"
              size="sm"
              variant="primary"
              :disabled="recoveryBusy"
              @click="restoreHere"
            >
              {{ t("files.davsource.recovery.restore") }}
            </AppButton>
            <AppStatus v-else tone="muted">
              {{ t("files.davsource.recovery.notRestorable") }}
            </AppStatus>
          </div>
        </div>
      </div>
    </template>
  </AppCard>

  <!-- the draft: where the files come from -->
  <AppDialog
    v-if="draft"
    :open="draft !== null"
    :title="t('files.davsource.addTitle')"
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && (draft = null)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitDraft">
      <AppField
        v-slot="{ id }"
        :label="t('files.davsource.field.collection')"
        :hint="t('files.davsource.hint.collection')"
      >
        <AppInput
          :id="id"
          v-model="draft.collection"
          name="dav-collection"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('files.davsource.field.ca')"
        :hint="t('files.davsource.hint.ca')"
      >
        <AppTextarea
          :id="id"
          v-model="draft.caPEM"
          name="dav-ca"
          :rows="5"
          :spellcheck="false"
          autocomplete="off"
          class="font-mono"
        />
      </AppField>
      <div class="flex items-center gap-3">
        <AppSwitch
          v-model="draft.privateLan"
          :label="t('files.davsource.field.privateLan')"
        />
        <span class="text-[13px]">{{
          t("files.davsource.field.privateLan")
        }}</span>
      </div>
      <AppField
        v-if="draft.privateLan"
        v-slot="{ id }"
        :label="t('files.davsource.field.privateIP')"
        :hint="t('files.davsource.hint.privateIP')"
      >
        <AppInput
          :id="id"
          v-model="draft.privateIP"
          name="dav-private-ip"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppAlert v-if="draftProblem" tone="error">{{ draftProblem }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="draft = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="primary" :loading="busy">{{
          t("common.save")
        }}</AppButton>
      </div>
    </form>
  </AppDialog>

  <ChangeReviewDialog
    :open="review !== null"
    :title="t('files.davsource.reviewTitle')"
    :description="t('files.davsource.reviewBody')"
    :changes="[
      {
        field: 'collection',
        before: '',
        after: review?.collection ?? '',
      },
      {
        field: 'ca',
        before: '',
        after: review?.caSha256?.slice(0, 16) ?? '',
      },
    ]"
    :labels="{
      collection: t('files.davsource.field.collection'),
      ca: t('files.davsource.ca'),
    }"
    :values="{}"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />
</template>

<style scoped>
.linkbtn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin: -4px -6px;
  padding: 4px 6px;
  border-radius: 6px;
  color: var(--muted);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.linkbtn:hover {
  background: var(--raised);
  color: var(--ink);
}
</style>
