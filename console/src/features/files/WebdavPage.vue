<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  fetchResources,
  initializeCancel,
  initializeExecute,
  previewInitialize,
  webdavManagementProblem,
  type WebDAVResource,
} from "./webdav/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);
const configVersion = computed(() => services.value?.version ?? 0);

const resourcesQuery = useQuery({
  queryKey: ["webdav"],
  queryFn: fetchResources,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const resources = computed(() => resourcesQuery.data.value?.resources ?? []);
const resourcesError = computed(() => resourcesQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["webdav"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "service", label: t("files.webdav.column.service"), truncate: true },
  {
    key: "id",
    label: t("files.webdav.column.id"),
    width: "200px",
    phone: false,
  },
  {
    key: "subjects",
    label: t("files.webdav.column.subjects"),
    truncate: true,
    phone: false,
  },
  { key: "state", label: t("files.webdav.column.state"), width: "130px" },
]);

const stateOf = (resource: WebDAVResource) =>
  resource.blocked
    ? { tone: "bad" as const }
    : resource.status === "started"
      ? { tone: "ok" as const }
      : { tone: "muted" as const };

// ---- the initialization review ------------------------------------------------

const review = ref<{
  planId: string;
  digest: string;
  service: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  service: t("files.webdav.change.service"),
  id: t("files.webdav.column.id"),
  users: t("files.webdav.change.users"),
}));
const reviewValues = computed<Record<string, string>>(() => ({}));

async function submitInit(): Promise<void> {
  const open = init.value;
  if (!open || busy.value) return;
  initBusy.value = true;
  initProblem.value = "";
  try {
    const plan = await previewInitialize({
      version: configVersion.value,
      service: open.service,
      users: open.users,
    });
    review.value = {
      planId: plan.id,
      digest: plan.digest,
      service: plan.service,
      changes: [
        { field: "service", before: "", after: plan.service },
        { field: "id", before: "", after: plan.resourceID },
        { field: "users", before: "", after: open.users.join("、") },
      ],
    };
    init.value = null;
  } catch (e) {
    initProblem.value = t(webdavManagementProblem(e));
  } finally {
    initBusy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    await initializeExecute(current.planId);
    review.value = null;
    notice.value = { tone: "notice", text: t("files.webdav.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(webdavManagementProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void initializeCancel(current.planId).catch(() => undefined);
}

// ---- the initialize form --------------------------------------------------------

const init = ref<{ service: string; users: string[] } | null>(null);
const initBusy = ref(false);
const initProblem = ref("");

function openInit(): void {
  init.value = { service: "", users: [] };
  initProblem.value = "";
}

async function submitInitForm(): Promise<void> {
  const open = init.value;
  if (!open || initBusy.value) return;
  if (!open.service.trim() || open.users.length === 0) {
    initProblem.value = t("files.webdav.error.invalid");
    return;
  }
  await submitInit();
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.webdav.title") }}</template>
    <template #description>{{ t("files.webdav.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openInit">
        <AppIcon name="plus" />
        {{ t("files.webdav.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="resourcesError && writable" tone="error">
    {{ t(webdavManagementProblem(resourcesError)) }}
  </AppAlert>
  <p
    v-else-if="resourcesQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('files.webdav.resources')">
      <template v-if="resources.length" #badge>
        <span class="count">{{ resources.length }}</span>
      </template>
      <AppTable
        v-if="resources.length"
        :label="t('files.webdav.resources')"
        :columns="columns"
        :rows="resources"
        :row-key="(row: WebDAVResource) => row.resourceID"
        :titles="{ service: (row: WebDAVResource) => row.service }"
        :sortable="['service']"
      >
        <template #cell-service="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.service
          }}</span>
          <span v-if="row.code" class="block text-xs text-muted">{{
            row.code
          }}</span>
        </template>
        <template #cell-id="{ row }">
          <span class="font-mono text-xs">{{ row.resourceID }}</span>
        </template>
        <template #cell-subjects="{ row }">
          <span class="block max-w-full truncate text-[13px]">
            {{
              row.subjects
                .filter((subject) => !subject.retired)
                .map((subject) => subject.username)
                .join("、") || "—"
            }}
          </span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row).tone">
            {{ t(`files.webdav.state.${row.status}`, row.status) }}
          </AppStatus>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("files.webdav.empty") }}</AppEmptyState>
    </AppCard>

    <!-- initialize: name the service and its writers -->
    <AppDialog
      v-if="init"
      :open="true"
      :title="t('files.webdav.initTitle')"
      :description="t('files.webdav.initDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="initBusy"
      @update:open="!$event && (init = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitInitForm">
        <AppField v-slot="{ id }" :label="t('files.webdav.field.service')">
          <AppInput
            :id="id"
            v-model="init.service"
            name="webdav-service"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('files.webdav.field.users')"
          :hint="t('files.webdav.hint.users')"
        >
          <AppInput
            :id="id"
            :model-value="init.users.join('、')"
            name="webdav-users"
            autocomplete="off"
            spellcheck="false"
            @update:model-value="
              init.users = String($event)
                .split(/[、,\s]+/)
                .map((name) => name.trim())
                .filter(Boolean)
            "
          />
        </AppField>
        <AppAlert v-if="initProblem" tone="error">{{ initProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="initBusy" @click="init = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="initBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before a service is stored -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review
          ? t('files.webdav.review.title', { service: review.service })
          : ''
      "
      :description="t('files.webdav.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("files.webdav.readonly") }}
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
</style>
