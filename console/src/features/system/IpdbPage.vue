<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useQueryClient } from "@tanstack/vue-query";
import { useServices } from "../services/useServices";
import {
  cancelIPDatabase,
  executeIPDatabase,
  ipdbProblem,
  previewIPDatabase,
  resolveAddress,
  type IPDBResolution,
} from "./ipdb/model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

// The rows are shaped here so the template never needs a type cast: a cast
// with type arguments reads as a tag to an HTML parser, and the template is
// parsed as HTML.
const databases = computed(() =>
  (services.value?.services ?? [])
    .filter((spec) => spec.kind === "ipdb")
    .map((spec) => {
      const meta = isRecord(spec.ipdb) ? spec.ipdb : {};
      const format = typeof meta.format === "string" ? meta.format : "";
      const bytes =
        typeof meta.bytes === "number" && Number.isFinite(meta.bytes)
          ? `${meta.bytes} ${t("system.ipdb.bytes")}`
          : "";
      return {
        name: String(spec.name),
        enabled: spec.enabled === true,
        detail: [format, bytes].filter(Boolean).join(" · "),
      };
    }),
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the resolution -------------------------------------------------------------

const address = ref("");
const resolution = ref<IPDBResolution | null>(null);
const resolveBusy = ref(false);
const resolveProblem = ref("");

async function submitResolve(): Promise<void> {
  if (resolveBusy.value) return;
  resolveBusy.value = true;
  resolveProblem.value = "";
  try {
    resolution.value = await resolveAddress(address.value.trim());
  } catch (e) {
    resolveProblem.value = t(ipdbProblem(e));
  } finally {
    resolveBusy.value = false;
  }
}

// ---- the upload -----------------------------------------------------------------

const editor = ref<{
  name: string;
  priority: string;
  source: string;
  license: string;
  file: File | null;
} | null>(null);
const editProblem = ref("");
const review = ref<{
  planId: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");

function openUpload(): void {
  editor.value = {
    name: "",
    priority: "10",
    source: "",
    license: "",
    file: null,
  };
  editProblem.value = "";
}

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement;
  const editorDraft = editor.value;
  if (editorDraft) editorDraft.file = input.files?.[0] ?? null;
}

async function submitUpload(): Promise<void> {
  const d = editor.value;
  if (!d || busy.value) return;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name) || !d.file) {
    editProblem.value = t("system.ipdb.error.invalid");
    return;
  }
  busy.value = true;
  editProblem.value = "";
  try {
    const data = await d.file.arrayBuffer();
    const plan = await previewIPDatabase({
      name: d.name,
      priority: Number(d.priority) || 10,
      source: d.source,
      license: d.license,
      data,
    });
    review.value = {
      planId: plan.id,
      changes: [
        { field: "name", before: "", after: d.name },
        { field: "bytes", before: "", after: String(data.byteLength) },
        { field: "source", before: "", after: d.source || "—" },
      ],
    };
    editor.value = null;
  } catch (e) {
    editProblem.value = t(ipdbProblem(e));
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
    await executeIPDatabase(current.planId);
    review.value = null;
    notice.value = { tone: "notice", text: t("system.ipdb.result.applied") };
    // The upload replaces a service; every reader of the services view redraws.
    await queryClient.invalidateQueries({ queryKey: ["services"] });
  } catch (e) {
    reviewProblem.value = t(ipdbProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelIPDatabase(current.planId).catch(() => undefined);
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.ipdb.title") }}</template>
    <template #description>{{ t("system.ipdb.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openUpload">
        {{ t("system.ipdb.upload") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

  <AppCard :title="t('system.ipdb.resolve')">
    <form
      class="grid gap-4 px-5 py-4"
      novalidate
      @submit.prevent="submitResolve"
    >
      <AppField
        v-slot="{ id }"
        :label="t('system.ipdb.field.address')"
        :hint="t('system.ipdb.hint.address')"
      >
        <AppInput
          :id="id"
          v-model="address"
          name="ipdb-address"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppAlert v-if="resolveProblem" tone="error">{{
        resolveProblem
      }}</AppAlert>
      <div class="flex justify-end">
        <AppButton type="submit" variant="primary" :loading="resolveBusy">
          {{ t("system.ipdb.resolveAction") }}
        </AppButton>
      </div>
    </form>
    <div v-if="resolution" class="border-t border-hair px-5 py-4 text-[13px]">
      <p>
        <span class="text-muted">{{ t("system.ipdb.matched") }}:</span>
        <AppStatus :tone="resolution.matched ? 'ok' : 'muted'">
          {{ resolution.matched ? t("system.ipdb.yes") : t("system.ipdb.no") }}
        </AppStatus>
        <template v-if="resolution.region">
          · {{ t("system.ipdb.region") }}: {{ resolution.region }}
        </template>
      </p>
      <p
        v-for="step in resolution.steps"
        :key="step.name"
        class="font-mono text-xs text-muted"
      >
        {{ step.name }} ({{ step.priority }}): {{ step.status }}
      </p>
    </div>
  </AppCard>

  <AppCard :title="t('system.ipdb.databases')">
    <template v-if="databases.length" #badge>
      <span class="count">{{ databases.length }}</span>
    </template>
    <ul v-if="databases.length" class="grid">
      <li
        v-for="spec in databases"
        :key="spec.name"
        class="flex flex-wrap items-center gap-2 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
      >
        <span class="font-medium font-mono">{{ spec.name }}</span>
        <AppStatus :tone="spec.enabled ? 'ok' : 'muted'">
          {{
            spec.enabled ? t("system.ipdb.deployed") : t("system.ipdb.stopped")
          }}
        </AppStatus>
        <span v-if="spec.detail" class="text-muted">{{ spec.detail }}</span>
        <span class="flex-1" />
      </li>
    </ul>
    <AppEmptyState v-else>{{ t("system.ipdb.empty") }}</AppEmptyState>
  </AppCard>

  <!-- the upload dialog -->
  <AppDialog
    v-if="editor"
    :open="editor !== null"
    :title="t('system.ipdb.uploadTitle')"
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && (editor = null)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitUpload">
      <AppField v-slot="{ id }" :label="t('system.ipdb.field.name')">
        <AppInput
          :id="id"
          v-model="editor.name"
          name="ipdb-name"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('system.ipdb.field.priority')">
        <AppInput
          :id="id"
          v-model="editor.priority"
          name="ipdb-priority"
          inputmode="numeric"
          class="tnum font-mono"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('system.ipdb.field.source')">
        <AppInput
          :id="id"
          v-model="editor.source"
          name="ipdb-source"
          autocomplete="off"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('system.ipdb.field.license')">
        <AppInput
          :id="id"
          v-model="editor.license"
          name="ipdb-license"
          autocomplete="off"
        />
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('system.ipdb.field.file')"
        :hint="t('system.ipdb.hint.file')"
      >
        <input :id="id" type="file" class="text-[13px]" @change="pickFile" />
      </AppField>
      <AppAlert v-if="editProblem" tone="error">{{ editProblem }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="editor = null">{{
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
    :title="t('system.ipdb.reviewTitle')"
    :description="t('system.ipdb.reviewBody')"
    :changes="review?.changes ?? []"
    :labels="{
      name: t('system.ipdb.field.name'),
      bytes: t('system.ipdb.bytes'),
      source: t('system.ipdb.field.source'),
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
</style>
