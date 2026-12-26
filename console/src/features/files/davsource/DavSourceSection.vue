<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../../components/ui/AppAlert.vue";
import AppButton from "../../../components/ui/AppButton.vue";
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

watch(
  writable,
  (allowed) => {
    if (!allowed) return;
    fetchWriteStatus()
      .then((value) => (writeStatus.value = value))
      .catch(
        () => (writeStatus.value = { bound: false, sourceId: "", maxBytes: 0 }),
      );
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
      ? `files.davwrite.error.${e.message}`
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
    writeFail(e, "files.davwrite.error.failed");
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
    writeFail(e, "files.davwrite.error.failed");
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
    writeFail(e, "files.davwrite.error.failed");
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
    writeFail(e, "files.davwrite.error.failed");
  } finally {
    writeBusy.value = false;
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
      <!-- the instance was started without the source registry -->
      <p v-if="notEnabled" class="px-5 py-4 text-[13px] text-muted">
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

        <!-- writing into the bound source -->
        <div
          v-if="writeStatus"
          class="grid gap-3 border-t border-hair px-5 pt-4"
        >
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
          <AppAlert v-if="writeProblem" tone="error">{{
            writeProblem
          }}</AppAlert>
          <AppAlert v-if="writeNotice" tone="notice">{{
            writeNotice
          }}</AppAlert>
          <template v-if="writeStatus.bound">
            <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
              <AppField v-slot="{ id }" :label="t('files.davwrite.newFolder')">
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
              <AppField v-slot="{ id }" :label="t('files.davwrite.file')">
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
              <AppField v-slot="{ id }" :label="t('files.davwrite.etag')">
                <AppInput
                  :id="id"
                  v-model="ifMatch"
                  name="dav-etag"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField v-slot="{ id }" :label="t('files.davwrite.renameFrom')">
                <AppInput
                  :id="id"
                  v-model="renameFrom"
                  name="dav-rename-from"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField v-slot="{ id }" :label="t('files.davwrite.renameTo')">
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
              <AppField v-slot="{ id }" :label="t('files.davwrite.deleteName')">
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
      </template>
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
