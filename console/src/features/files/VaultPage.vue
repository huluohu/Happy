<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { ApiError } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import FoldersSection from "./folders/FoldersSection.vue";
import DavSourceSection from "./davsource/DavSourceSection.vue";
import {
  cancelPlan,
  cancelStage,
  downloadFile,
  executeMutation,
  fetchVault,
  initializeCancel,
  initializeExecute,
  initializeReceipt,
  initializePreview,
  previewMutation,
  stageFile,
  vaultProblem,
  type VaultItem,
  type VaultPlan,
} from "./vault/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const vaultQuery = useQuery({
  queryKey: ["vault"],
  queryFn: fetchVault,
  refetchInterval: 30_000,
  retry: false,
  // Every signed-in member may look; the actions stay gated.
  enabled: true,
});
const vault = computed(() => vaultQuery.data.value);
const vaultError = computed(() => vaultQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["vault"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// A vault the instance has never initialized answers 409: the store itself
// is created first, through the same review as everything else.
const needsInit = computed(
  () =>
    vaultError.value instanceof ApiError &&
    (vaultError.value as ApiError).code === "files_conflict",
);
const initBusy = ref(false);
const initPlan = ref<{ id: string; storeId: string; digest: string } | null>(
  null,
);
const initProblem = ref("");

async function startInit(): Promise<void> {
  if (initBusy.value) return;
  initBusy.value = true;
  initProblem.value = "";
  try {
    const plan = await initializePreview(services.value?.version ?? 0);
    initPlan.value = {
      id: plan.id,
      storeId: plan.storeId,
      digest: plan.digest,
    };
  } catch (e) {
    initProblem.value = t(vaultProblem(e));
  } finally {
    initBusy.value = false;
  }
}

async function applyInit(): Promise<void> {
  const plan = initPlan.value;
  if (!plan || initBusy.value) return;
  initBusy.value = true;
  initProblem.value = "";
  try {
    const key = `k-${crypto.randomUUID().replaceAll("-", "").slice(0, 32)}`;
    const job = await initializeExecute(plan.id, key);
    const settled =
      job.status === "unknown" ? await initializeReceipt(plan.id) : job;
    initPlan.value = null;
    notice.value =
      settled.status === "succeeded"
        ? { tone: "notice", text: t("files.vault.result.applied") }
        : {
            tone: "error",
            text: t(vaultProblem(new ApiError(400, settled.code))),
          };
    await refresh();
  } catch (e) {
    initProblem.value = t(vaultProblem(e));
  } finally {
    initBusy.value = false;
  }
}

function dismissInit(): void {
  const plan = initPlan.value;
  initPlan.value = null;
  if (plan && !initBusy.value)
    void initializeCancel(plan.id).catch(() => undefined);
}

const filters = ["active", "trash"] as const;
type Filter = (typeof filters)[number];
const filter = ref<Filter>("active");
const search = ref("");

const rows = computed(() => {
  const words = search.value.trim().toLowerCase();
  return (vault.value?.items ?? [])
    .filter((item) => item.trashed === (filter.value === "trash"))
    .filter((item) => !words || item.name.toLowerCase().includes(words));
});

const columns = computed<Column[]>(() => [
  { key: "name", label: t("files.vault.column.name"), truncate: true },
  { key: "size", label: t("files.vault.column.size"), width: "110px" },
  {
    key: "sha",
    label: t("files.vault.column.sha"),
    width: "170px",
    phone: false,
  },
  {
    key: "actions",
    label: t("files.vault.column.actions"),
    width: "210px",
  },
]);

const shortSHA = (sha256: string) =>
  `${sha256.slice(0, 10)}…${sha256.slice(-4)}`;
const sizeText = (bytes: number) => {
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
};

// ---- the review ----------------------------------------------------------------

const review = ref<{
  plan: VaultPlan;
  name: string;
  changes: { field: string; before: string; after: string }[];
  stageId?: string;
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("files.vault.change.name"),
  trash: t("files.vault.change.trash"),
}));
const reviewValues = computed<Record<string, string>>(() => ({
  trash: t("files.vault.trash"),
  keep: t("files.vault.keep"),
}));

async function askReview(
  plan: VaultPlan,
  changes: { field: string; before: string; after: string }[],
  stageId?: string,
): Promise<void> {
  review.value = { plan, name: plan.after.name, changes, stageId };
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const receipt = await executeMutation(
      current.plan.id,
      `k-${crypto.randomUUID().replaceAll("-", "").slice(0, 32)}`,
    );
    if (current.stageId)
      await cancelStage(current.stageId).catch(() => undefined);
    review.value = null;
    notice.value = {
      tone: receipt.status === "unknown" ? "notice" : "notice",
      text: t(
        receipt.status === "unknown"
          ? "files.vault.result.unknown"
          : "files.vault.result.applied",
      ),
    };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(vaultProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) {
    void cancelPlan(current.plan.id).catch(() => undefined);
    if (current.stageId)
      void cancelStage(current.stageId).catch(() => undefined);
  }
}

// ---- upload ----------------------------------------------------------------------

const uploadOpen = ref(false);
const uploadFile = ref<File | null>(null);
const uploadStaged = ref("");
const uploadProblem = ref("");
const uploadBusy = ref(false);

function openUpload(): void {
  uploadFile.value = null;
  uploadStaged.value = "";
  uploadProblem.value = "";
  uploadOpen.value = true;
}

async function pickFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  uploadFile.value = input.files?.[0] ?? null;
  uploadStaged.value = "";
  uploadProblem.value = "";
}

async function submitUpload(): Promise<void> {
  if (uploadBusy.value || busy.value) return;
  uploadProblem.value = "";
  const file = uploadFile.value;
  if (!file) {
    uploadProblem.value = t("files.vault.error.file_missing");
    return;
  }
  const limit = vault.value?.limits.fileBytes ?? 0;
  if (limit && file.size > limit) {
    uploadProblem.value = t("files.vault.error.size");
    return;
  }
  uploadBusy.value = true;
  try {
    const bytes = await file.arrayBuffer();
    const stage = await stageFile(file.name, bytes);
    const plan = await previewMutation({
      operation: "publish",
      version: vault.value?.version ?? 0,
      stageId: stage.id,
    });
    uploadOpen.value = false;
    await askReview(
      plan,
      [
        { field: "name", before: "", after: plan.after.name },
        { field: "trash", before: "", after: "keep" },
      ],
      stage.id,
    );
  } catch (e) {
    uploadProblem.value = t(vaultProblem(e));
  } finally {
    uploadBusy.value = false;
  }
}

// ---- rename / trash / restore / download -------------------------------------------

const renameOpen = ref(false);
const renameTarget = ref<VaultItem | null>(null);
const renameName = ref("");
const renameProblem = ref("");

function openRename(item: VaultItem): void {
  renameTarget.value = item;
  renameName.value = item.name;
  renameProblem.value = "";
  renameOpen.value = true;
}

async function submitRename(): Promise<void> {
  const item = renameTarget.value;
  if (!item || busy.value) return;
  if (!renameName.value || renameName.value === item.name) {
    renameOpen.value = false;
    return;
  }
  busy.value = true;
  renameProblem.value = "";
  try {
    const plan = await previewMutation({
      operation: "rename",
      version: vault.value?.version ?? 0,
      fileId: item.id,
      revision: item.revision,
      name: renameName.value,
    });
    renameOpen.value = false;
    await askReview(plan, [
      { field: "name", before: item.name, after: plan.after.name },
    ]);
  } catch (e) {
    renameProblem.value = t(vaultProblem(e));
  } finally {
    busy.value = false;
  }
}

async function trash(item: VaultItem): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewMutation({
      operation: "trash",
      version: vault.value?.version ?? 0,
      fileId: item.id,
      revision: item.revision,
    });
    await askReview(plan, [{ field: "trash", before: "keep", after: "trash" }]);
  } catch (e) {
    notice.value = { tone: "error", text: t(vaultProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function restore(item: VaultItem): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewMutation({
      operation: "restore",
      version: vault.value?.version ?? 0,
      fileId: item.id,
      revision: item.revision,
    });
    await askReview(plan, [{ field: "trash", before: "trash", after: "keep" }]);
  } catch (e) {
    notice.value = { tone: "error", text: t(vaultProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function download(item: VaultItem): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const file = await downloadFile(item);
    const url = URL.createObjectURL(
      new Blob([file.bytes], { type: "application/octet-stream" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename || item.name;
    link.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    notice.value = { tone: "error", text: t(vaultProblem(e)) };
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.vault.title") }}</template>
    <template #description>{{ t("files.vault.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openUpload">
        <AppIcon name="plus" />
        {{ t("files.vault.upload") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="vaultError && !needsInit" tone="error">{{
    t(vaultProblem(vaultError))
  }}</AppAlert>
  <p
    v-else-if="vaultQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <AppCard
    v-else-if="needsInit && writable"
    :title="t('files.vault.init.title')"
  >
    <div class="grid gap-3 px-5 py-4 text-[13px]">
      <p class="text-muted">{{ t("files.vault.init.body") }}</p>
      <div v-if="initPlan" class="grid gap-1">
        <p>
          {{ t("files.vault.init.store") }}:
          <span class="font-mono">{{ initPlan.storeId }}</span>
        </p>
        <p class="font-mono text-xs text-muted">
          {{ initPlan.digest.slice(0, 16) }}
        </p>
        <AppAlert v-if="initProblem" tone="error">{{ initProblem }}</AppAlert>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton :disabled="initBusy" @click="dismissInit">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton variant="primary" :loading="initBusy" @click="applyInit">
            {{ t("common.apply") }}
          </AppButton>
        </div>
      </div>
      <div v-else class="flex justify-end">
        <AppButton variant="primary" :loading="initBusy" @click="startInit">
          {{ t("files.vault.init.start") }}
        </AppButton>
      </div>
    </div>
  </AppCard>
  <p v-else-if="needsInit && !writable" class="text-[13px] text-muted">
    {{ t("files.vault.init.readonly") }}
  </p>

  <template v-else-if="vault">
    <p v-if="!writable" class="text-[13px] text-muted">
      {{ t("files.vault.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <div class="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
        <div
          role="group"
          :aria-label="t('files.vault.filter.label')"
          class="inline-flex rounded-control border border-line bg-canvas p-0.5"
        >
          <button
            v-for="choice in filters"
            :key="choice"
            type="button"
            class="tnum h-8 rounded-[6px] px-3 text-[13px] text-muted transition-colors hover:text-ink"
            :class="filter === choice && 'bg-raised font-medium text-ink'"
            :aria-pressed="filter === choice"
            @click="filter = choice"
          >
            {{ t(`files.vault.filter.${choice}`) }}
          </button>
        </div>
        <div class="relative w-full sm:w-64">
          <label for="vault-search" class="sr-only">{{
            t("files.vault.search")
          }}</label>
          <AppIcon
            name="search"
            class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
          />
          <AppInput
            id="vault-search"
            v-model="search"
            type="search"
            name="vault-search"
            :placeholder="t('files.vault.search')"
            class="w-full pl-9"
          />
        </div>
      </div>

      <AppTable
        v-if="rows.length"
        :label="t('files.vault.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: VaultItem) => row.id"
        :titles="{ name: (row: VaultItem) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
        </template>
        <template #cell-size="{ row }">
          <span class="tnum text-[13px]">{{ sizeText(row.bytes) }}</span>
        </template>
        <template #cell-sha="{ row }">
          <span class="font-mono text-xs" :title="row.sha256">{{
            shortSHA(row.sha256)
          }}</span>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <button type="button" class="linkbtn" @click="download(row)">
              {{ t("files.vault.download") }}
            </button>
            <template v-if="writable && !row.trashed">
              <button type="button" class="linkbtn" @click="openRename(row)">
                {{ t("files.vault.rename") }}
              </button>
              <button type="button" class="linkbtn danger" @click="trash(row)">
                {{ t("files.vault.trash") }}
              </button>
            </template>
            <button
              v-if="writable && row.trashed"
              type="button"
              class="linkbtn"
              @click="restore(row)"
            >
              {{ t("files.vault.restore") }}
            </button>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        (vault.items ?? []).length
          ? t("files.vault.emptySearch")
          : t("files.vault.empty")
      }}</AppEmptyState>
      <p class="border-t border-hair px-5 py-3 text-xs text-muted">
        {{
          t("files.vault.limits", {
            files: vault.limits.ownerFiles,
            size: sizeText(vault.limits.fileBytes),
          })
        }}
      </p>
    </AppCard>

    <!-- the enrolled folder library: real directories on disk -->
    <FoldersSection />

    <DavSourceSection />

    <!-- upload: bytes staged before a review opens -->
    <AppDialog
      v-model:open="uploadOpen"
      :title="t('files.vault.uploadTitle')"
      :description="t('files.vault.uploadDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="uploadBusy"
      @update:open="!$event && (uploadOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitUpload">
        <AppField v-slot="{ id }" :label="t('files.vault.field.file')">
          <AppInput :id="id" type="file" name="vault-file" @change="pickFile" />
        </AppField>
        <AppAlert v-if="uploadProblem" tone="error">{{
          uploadProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="uploadBusy" @click="uploadOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="uploadBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- rename -->
    <AppDialog
      v-model:open="renameOpen"
      :title="t('files.vault.renameTitle')"
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && (renameOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitRename">
        <AppField v-slot="{ id }" :label="t('files.vault.field.name')">
          <AppInput
            :id="id"
            v-model="renameName"
            name="vault-rename"
            autocomplete="off"
            :spellcheck="false"
          />
        </AppField>
        <AppAlert v-if="renameProblem" tone="error">{{
          renameProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="renameOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before bytes move -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review ? t('files.vault.review.title', { name: review.name }) : ''
      "
      :description="t('files.vault.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
</template>
