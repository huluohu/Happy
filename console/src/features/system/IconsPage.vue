<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { ApiError, executionKey } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelIcon,
  executeIcon,
  fetchIcons,
  iconImageUrl,
  iconsProblem,
  previewIcon,
  receiptIcon,
  type IconItem,
} from "./icons/model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
// /api/services does not carry canManageIcons; the icon endpoints themselves
// answer icon_forbidden when the library is missing, so the plain owner gate
// controls visibility and the card renders an empty library in that case.
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const iconsQuery = useQuery({
  queryKey: ["icons"],
  queryFn: fetchIcons,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const icons = computed(() => iconsQuery.data.value);
const live = computed(() =>
  (icons.value?.items ?? []).filter((i) => !i.deleted),
);
// Removed icons stay restorable until the storage really drops them.
const removed = computed(() =>
  (icons.value?.items ?? []).filter((i) => i.deleted),
);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["icons"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the editor -----------------------------------------------------------------

const editor = ref<{
  operation: "import" | "update" | "delete";
  id?: string;
  name: string;
  tags: string;
  file: File | null;
} | null>(null);
const editProblem = ref("");
const review = ref<{
  planId: string;
  /** The key this plan will be confirmed with; its receipt answers to it. */
  key: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");

function openAdd(): void {
  editor.value = { operation: "import", name: "", tags: "", file: null };
  editProblem.value = "";
}

function openEdit(item: IconItem): void {
  editor.value = {
    operation: "update",
    id: item.id,
    name: item.name,
    tags: item.tags.join(", "),
    file: null,
  };
  editProblem.value = "";
}

function openDelete(item: IconItem): void {
  editor.value = {
    operation: "delete",
    id: item.id,
    name: item.name,
    tags: "",
    file: null,
  };
  editProblem.value = "";
}

// Bringing a removed icon back skips the editor: it is one review.
async function openRestore(item: IconItem): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  editProblem.value = "";
  try {
    const plan = await previewIcon(
      { operation: "restore", id: item.id },
      icons.value?.version ?? 0,
    );
    review.value = {
      planId: plan.id,
      key: executionKey(),
      changes: [
        {
          field: "operation",
          before: "",
          after: t("system.icons.operation.restore"),
        },
        { field: "name", before: "", after: item.name },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(iconsProblem(e)) };
  } finally {
    busy.value = false;
  }
}

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement;
  const d = editor.value;
  if (d) d.file = input.files?.[0] ?? null;
}

async function submitEditor(): Promise<void> {
  const d = editor.value;
  if (!d || busy.value) return;
  busy.value = true;
  editProblem.value = "";
  try {
    let data: ArrayBuffer | undefined;
    if (d.file) data = await d.file.arrayBuffer();
    if (d.operation !== "delete" && !d.name.trim()) {
      editProblem.value = t("system.icons.error.name");
      busy.value = false;
      return;
    }
    if (d.operation === "import" && !data) {
      editProblem.value = t("system.icons.error.file");
      busy.value = false;
      return;
    }
    // A removal is the id alone; the dialog's name is only for reading.
    const draft =
      d.operation === "delete"
        ? { operation: d.operation, id: d.id }
        : {
            operation: d.operation,
            id: d.id,
            name: d.name.trim(),
            tags: d.tags
              .split(/[,，]/)
              .map((tag) => tag.trim())
              .filter(Boolean),
            ...(data ? { data } : {}),
          };
    const plan = await previewIcon(draft, icons.value?.version ?? 0);
    review.value = {
      planId: plan.id,
      key: executionKey(),
      changes: [
        {
          field: "operation",
          before: "",
          after: t(`system.icons.operation.${d.operation}`),
        },
        { field: "name", before: "", after: d.name.trim() },
      ],
    };
    editor.value = null;
  } catch (e) {
    editProblem.value = t(iconsProblem(e));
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
    const job = await executeIcon(current.planId, current.key);
    const settled =
      job.status === "unknown"
        ? await receiptIcon(current.planId, current.key)
        : job;
    review.value = null;
    notice.value =
      settled.status === "succeeded"
        ? { tone: "notice", text: t("system.icons.result.applied") }
        : {
            tone: "error",
            text: t(iconsProblem(new ApiError(400, settled.code))),
          };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(iconsProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelIcon(current.planId).catch(() => undefined);
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.icons.title") }}</template>
    <template #description>{{ t("system.icons.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openAdd">
        {{ t("system.icons.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <p
    v-if="iconsQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <AppCard v-else-if="writable && icons" :title="t('system.icons.library')">
    <template v-if="live.length" #badge>
      <span class="count">{{ live.length }}</span>
    </template>
    <AppAlert v-if="icons.blocked" tone="notice" class="mx-5 mt-4">
      {{ t("system.icons.blocked") }}
    </AppAlert>
    <ul v-if="live.length" class="grid">
      <li
        v-for="item in live"
        :key="item.id"
        class="flex flex-wrap items-center gap-3 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
      >
        <img
          :src="iconImageUrl(item.id, item.hash)"
          :alt="item.name"
          class="h-8 w-8 rounded object-contain"
        />
        <span class="font-medium">{{ item.name }}</span>
        <span v-if="item.builtin" class="text-muted">
          {{ t("system.icons.builtin") }}
        </span>
        <span
          v-for="tag in item.tags"
          :key="tag"
          class="rounded-full bg-raised px-2 py-0.5 text-xs text-muted"
        >
          {{ tag }}
        </span>
        <span class="flex-1" />
        <button
          v-if="!item.builtin"
          type="button"
          class="linkbtn"
          :disabled="busy"
          @click="openEdit(item)"
        >
          {{ t("system.icons.edit") }}
        </button>
        <button
          v-if="!item.builtin"
          type="button"
          class="linkbtn"
          :disabled="busy"
          @click="openDelete(item)"
        >
          {{ t("system.icons.delete") }}
        </button>
      </li>
    </ul>
    <AppEmptyState v-else>{{ t("system.icons.empty") }}</AppEmptyState>

    <template v-if="removed.length">
      <p
        class="mt-4 border-t border-hair px-5 pt-4 text-xs font-medium uppercase tracking-wide text-muted"
      >
        {{ t("system.icons.trashTitle") }}
      </p>
      <ul class="grid">
        <li
          v-for="item in removed"
          :key="item.id"
          class="flex flex-wrap items-center gap-3 border-b border-hair px-5 py-3 text-[13px] text-muted last:border-b-0"
        >
          <span class="font-medium line-through">{{ item.name }}</span>
          <span class="flex-1" />
          <button
            type="button"
            class="linkbtn"
            :disabled="busy"
            @click="openRestore(item)"
          >
            {{ t("system.icons.restore") }}
          </button>
        </li>
      </ul>
    </template>
  </AppCard>

  <!-- the editor -->
  <AppDialog
    v-if="editor"
    :open="editor !== null"
    :title="
      editor.operation === 'delete'
        ? t('system.icons.deleteTitle')
        : editor.operation === 'update'
          ? t('system.icons.editTitle')
          : t('system.icons.addTitle')
    "
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && (editor = null)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
      <template v-if="editor.operation !== 'delete'">
        <AppField v-slot="{ id }" :label="t('system.icons.field.name')">
          <AppInput
            :id="id"
            v-model="editor.name"
            name="icon-name"
            autocomplete="off"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('system.icons.field.tags')"
          :hint="t('system.icons.hint.tags')"
        >
          <AppInput
            :id="id"
            v-model="editor.tags"
            name="icon-tags"
            autocomplete="off"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('system.icons.field.file')"
          :hint="t('system.icons.hint.file')"
        >
          <input :id="id" type="file" class="text-[13px]" @change="pickFile" />
        </AppField>
      </template>
      <p v-else class="text-sm">
        {{ t("system.icons.deleteBody", { name: editor.name }) }}
      </p>
      <AppAlert v-if="editProblem" tone="error">{{ editProblem }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="editor = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="primary" :loading="busy">{{
          editor.operation === "delete" ? t("common.apply") : t("common.save")
        }}</AppButton>
      </div>
    </form>
  </AppDialog>

  <ChangeReviewDialog
    :open="review !== null"
    :title="t('system.icons.reviewTitle')"
    :description="t('system.icons.reviewBody')"
    :changes="review?.changes ?? []"
    :labels="{
      operation: t('system.icons.field.operation'),
      name: t('system.icons.field.name'),
    }"
    :values="{}"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />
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
