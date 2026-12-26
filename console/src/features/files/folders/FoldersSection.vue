<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../../components/ui/AppAlert.vue";
import AppButton from "../../../components/ui/AppButton.vue";
import AppCard from "../../../components/ui/AppCard.vue";
import AppDialog from "../../../components/ui/AppDialog.vue";
import AppEmptyState from "../../../components/ui/AppEmptyState.vue";
import AppField from "../../../components/ui/AppField.vue";
import AppIcon from "../../../components/ui/AppIcon.vue";
import AppInput from "../../../components/ui/AppInput.vue";
import AppTable, { type Column } from "../../../components/ui/AppTable.vue";
import {
  createFolder,
  downloadFolderFile,
  fetchFolders,
  foldersProblem,
  renameFile,
  renameFolder,
  trashFile,
  uploadToFolder,
  type FolderItem,
  type FolderListing,
} from "./model";

const { t } = useI18n();
const queryClient = useQueryClient();

const writable = computed(() => true);

const path = ref<{ id: string; name: string }[]>([]);
const current = computed(() =>
  path.value.length === 0
    ? "root"
    : (path.value[path.value.length - 1]?.id ?? "root"),
);

const listingQuery = useQuery({
  queryKey: ["folders", current],
  queryFn: () => fetchFolders(current.value),
  refetchInterval: 30_000,
  retry: false,
});
const listing = computed(
  () => listingQuery.data.value as FolderListing | undefined,
);
const listingError = computed(() => listingQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["folders"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

function fail(e: unknown): void {
  notice.value = { tone: "error", text: t(foldersProblem(e)) };
}

function open(child: { id: string; name: string }): void {
  path.value = [...path.value, { id: child.id, name: child.name }];
}

const columns = computed<Column[]>(() => [
  { key: "name", label: t("files.folders.column.name"), truncate: true },
  { key: "size", label: t("files.folders.column.size"), width: "110px" },
  {
    key: "actions",
    label: t("files.folders.column.actions"),
    width: "220px",
  },
]);

const dirRows = computed(() =>
  (listing.value?.children ?? []).map((child) => ({ child })),
);
const fileRows = computed(() =>
  (listing.value?.items ?? []).map((item) => ({ item })),
);

// ---- the dialogs -----------------------------------------------------------------

const dialog = ref<{
  kind: "folder" | "rename-folder" | "rename-file" | "upload";
  target?: { id: string; name?: string; revision?: number };
} | null>(null);
const dialogName = ref("");
const dialogFile = ref<File | null>(null);
const dialogProblem = ref("");
const dialogBusy = ref(false);

function openDialog(
  kind: "folder" | "rename-folder" | "rename-file" | "upload",
  target?: { id: string; name?: string; revision?: number },
): void {
  dialog.value = { kind, target };
  dialogName.value = target?.name ?? "";
  dialogFile.value = null;
  dialogProblem.value = "";
}

const namePattern = /^[^/\\%?#<>:"|]{1,128}$/;

async function submitDialog(): Promise<void> {
  const current = listing.value;
  const open = dialog.value;
  if (!current || !open || dialogBusy.value) return;
  if (open.kind !== "upload" && !namePattern.test(dialogName.value)) {
    dialogProblem.value = t("files.folders.error.name_invalid");
    return;
  }
  dialogBusy.value = true;
  dialogProblem.value = "";
  const concurrency = {
    version: current.version,
    generation: current.generation,
  };
  try {
    if (open.kind === "folder") {
      await createFolder({
        parent: current.current.id,
        parentRevision: current.current.revision,
        name: dialogName.value,
        ...concurrency,
      });
    } else if (open.kind === "rename-folder" && open.target) {
      await renameFolder({
        parent: current.current.parent,
        folder: open.target.id,
        name: dialogName.value,
        parentRevision: 0,
        folderRevision: open.target.revision ?? 0,
        ...concurrency,
      });
      path.value = path.value.slice(0, -1);
    } else if (open.kind === "rename-file" && open.target) {
      await renameFile({
        parent: current.current.id,
        fileId: open.target.id,
        name: dialogName.value,
        parentRevision: current.current.revision,
        fileRevision: open.target.revision ?? 0,
        ...concurrency,
      });
    } else if (open.kind === "upload") {
      const file = dialogFile.value;
      if (!file) {
        dialogProblem.value = t("files.vault.error.file_missing");
        dialogBusy.value = false;
        return;
      }
      await uploadToFolder(
        {
          parent: current.current.id,
          name: file.name,
          parentRevision: current.current.revision,
          ...concurrency,
        },
        await file.arrayBuffer(),
      );
    }
    dialog.value = null;
    notice.value = { tone: "notice", text: t("files.folders.result.applied") };
    await refresh();
  } catch (e) {
    dialogProblem.value = t(foldersProblem(e));
  } finally {
    dialogBusy.value = false;
  }
}

async function removeFile(item: FolderItem): Promise<void> {
  const current = listing.value;
  if (!current || busy.value) return;
  busy.value = true;
  try {
    await trashFile({
      parent: current.current.id,
      fileId: item.id,
      parentRevision: current.current.revision,
      fileRevision: item.revision,
      version: current.version,
      generation: current.generation,
    });
    await refresh();
  } catch (e) {
    fail(e);
  } finally {
    busy.value = false;
  }
}

async function download(item: FolderItem): Promise<void> {
  if (busy.value || !listing.value) return;
  busy.value = true;
  try {
    const file = await downloadFolderFile({
      parent: listing.value.current.id,
      fileId: item.id,
      revision: item.revision,
      sha256: item.sha256,
    });
    const url = URL.createObjectURL(
      new Blob([file.bytes], { type: "application/octet-stream" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename || item.name;
    link.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    fail(e);
  } finally {
    busy.value = false;
  }
}

async function pickFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  dialogFile.value = input.files?.[0] ?? null;
  dialogProblem.value = "";
}
</script>

<template>
  <AppCard :title="t('files.folders.title')">
    <template #badge>
      <AppButton @click="refresh">
        {{ t("files.folders.refresh") }}
      </AppButton>
    </template>

    <div
      class="flex flex-wrap items-center gap-x-2 gap-y-1 px-5 pt-4 text-[13px]"
    >
      <button type="button" class="linkbtn" @click="path = []">
        {{ t("files.folders.root") }}
      </button>
      <template v-for="(step, index) in path" :key="step.id">
        <span aria-hidden="true" class="text-faint">/</span>
        <button
          type="button"
          class="linkbtn"
          @click="path = path.slice(0, index + 1)"
        >
          {{ step.name }}
        </button>
      </template>
    </div>

    <AppAlert v-if="listingError" tone="error">
      {{ t(foldersProblem(listingError)) }}
    </AppAlert>
    <p
      v-else-if="listingQuery.isPending.value"
      role="status"
      class="px-5 py-3 text-sm text-muted"
    >
      {{ t("common.loading") }}
    </p>

    <template v-else-if="listing">
      <div class="flex flex-wrap gap-x-4 px-5 pt-3">
        <AppButton v-if="writable" @click="openDialog('folder')">
          <AppIcon name="plus" />
          {{ t("files.folders.createFolder") }}
        </AppButton>
        <AppButton v-if="writable" @click="openDialog('upload')">
          <AppIcon name="plus" />
          {{ t("files.folders.upload") }}
        </AppButton>
      </div>

      <p
        v-if="
          listing.current.id !== 'root' && listing.current.parent && path.length
        "
        class="px-5 pt-3 text-[13px] text-muted"
      >
        {{ t("files.folders.inFolder", { name: listing.current.name }) }}
      </p>

      <AppTable
        v-if="dirRows.length || fileRows.length"
        :label="t('files.folders.title')"
        :columns="columns"
        :rows="[...dirRows, ...fileRows]"
        :row-key="
          (row: (typeof dirRows)[number] | (typeof fileRows)[number]) =>
            'child' in row ? row.child.id : row.item.id
        "
        :titles="{
          name: (row: (typeof dirRows)[number] | (typeof fileRows)[number]) =>
            'child' in row ? row.child.name : row.item.name,
        }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="'child' in row"
            type="button"
            class="block max-w-full truncate rounded-control text-left font-medium hover:text-accent-text focus-visible:outline-none"
            @click="open(row.child)"
          >
            <AppIcon name="folder" class="mr-1 inline size-4" />
            {{ row.child.name }}
          </button>
          <span v-else class="block max-w-full truncate">{{
            row.item.name
          }}</span>
        </template>
        <template #cell-size="{ row }">
          <span v-if="'item' in row" class="tnum text-[13px]">
            {{ row.item.bytes > 0 ? `${row.item.bytes} B` : "—" }}
          </span>
          <span v-else class="text-[13px] text-muted">—</span>
        </template>
        <template #cell-actions="{ row }">
          <div v-if="'item' in row" class="flex flex-wrap gap-x-3">
            <button type="button" class="linkbtn" @click="download(row.item)">
              {{ t("files.vault.download") }}
            </button>
            <button
              v-if="writable"
              type="button"
              class="linkbtn"
              @click="
                openDialog('rename-file', {
                  id: row.item.id,
                  name: row.item.name,
                  revision: row.item.revision,
                })
              "
            >
              {{ t("files.vault.rename") }}
            </button>
            <button
              v-if="writable"
              type="button"
              class="linkbtn danger"
              @click="removeFile(row.item)"
            >
              {{ t("files.vault.trash") }}
            </button>
          </div>
          <div v-else class="flex flex-wrap gap-x-3">
            <button
              v-if="writable"
              type="button"
              class="linkbtn"
              @click="
                openDialog('rename-folder', {
                  id: row.child.id,
                  name: row.child.name,
                  revision: row.child.revision,
                })
              "
            >
              {{ t("files.vault.rename") }}
            </button>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("files.folders.empty") }}</AppEmptyState>
    </template>

    <!-- one small dialog for the library's own edits -->
    <AppDialog
      :open="dialog !== null"
      :title="
        dialog
          ? t(`files.folders.dialog.${dialog.kind}`, {
              name: dialog.target?.name ?? '',
            })
          : ''
      "
      :close="t('common.cancel')"
      size="md"
      :busy="dialogBusy"
      @update:open="!$event && (dialog = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitDialog">
        <AppField
          v-if="dialog?.kind !== 'upload'"
          v-slot="{ id, describedBy, invalid }"
          :label="t('files.folders.field.name')"
          :error="dialogProblem"
        >
          <AppInput
            :id="id"
            v-model="dialogName"
            name="folders-name"
            autocomplete="off"
            :spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField v-else v-slot="{ id }" :label="t('files.vault.field.file')">
          <AppInput
            :id="id"
            type="file"
            name="folders-file"
            @change="pickFile"
          />
        </AppField>
        <AppAlert
          v-if="dialogProblem && dialog?.kind === 'upload'"
          tone="error"
        >
          {{ dialogProblem }}
        </AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="dialogBusy" @click="dialog = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="dialogBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>
  </AppCard>
</template>
