<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { executionKey } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import ExternalMcpCard from "./mcp/ExternalMcpCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppField from "../../components/ui/AppField.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import {
  cancelGrant,
  executeGrant,
  grantReceipt,
  fetchGrants,
  mcpProblem,
  previewGrant,
  revokeGrant,
  type MCPGrantList,
  type MCPCredential,
} from "./mcp/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const grantsQuery = useQuery({
  queryKey: ["mcp-grants"],
  queryFn: fetchGrants,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const grants = computed(
  () => grantsQuery.data.value as MCPGrantList | undefined,
);
const grantsError = computed(() => grantsQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["mcp-grants"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "names", label: t("automation.mcp.column.names"), truncate: true },
  { key: "status", label: t("automation.mcp.column.status"), width: "130px" },
  { key: "actions", label: t("automation.mcp.column.actions"), width: "120px" },
]);

const active = computed(() =>
  (grants.value?.items ?? []).filter((grant) => grant.status === "active"),
);

async function revoke(grantId: string): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  try {
    await revokeGrant({ grantId });
    notice.value = { tone: "notice", text: t("automation.mcp.result.revoked") };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(mcpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- issuing one authorization ---------------------------------------------------

const issuing = ref(false);
const draft = ref<{ names: string[]; ttlSeconds: string } | null>(null);
const draftProblem = ref("");
const review = ref<{
  planId: string;
  key: string;
  names: string[];
  ttlSeconds: number;
} | null>(null);
const reviewProblem = ref("");
const credential = ref<MCPCredential | null>(null);
const copied = ref(false);

const shareable = computed(() =>
  (services.value?.services ?? []).map((spec) => String(spec.name)),
);

function openIssue(): void {
  draft.value = { names: [], ttlSeconds: "300" };
  draftProblem.value = "";
  issuing.value = true;
}

const ttlLabel = (seconds: number) =>
  t("automation.mcp.ttl.minutes", { count: Math.round(seconds / 60) });

async function submitDraft(): Promise<void> {
  const d = draft.value;
  if (!d || busy.value) return;
  if (d.names.length < 1 || d.names.length > 32) {
    draftProblem.value = t("automation.mcp.error.picked");
    return;
  }
  busy.value = true;
  draftProblem.value = "";
  try {
    const plan = await previewGrant({
      version: services.value?.version ?? 0,
      names: [...d.names].sort(),
      ttlSeconds: Number(d.ttlSeconds),
    });
    review.value = {
      planId: plan.id,
      key: executionKey(),
      names: plan.names,
      ttlSeconds: plan.ttlSeconds,
    };
    issuing.value = false;
  } catch (e) {
    draftProblem.value = t(mcpProblem(e));
  } finally {
    busy.value = false;
  }
}

async function applyIssue(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const first = await executeGrant(current.planId, current.key);
    // A lost answer is read back by the key the ask was confirmed with.
    const outcome =
      first.grantId === ""
        ? await grantReceipt(current.planId, current.key)
        : first;
    review.value = null;
    credential.value = outcome.credential;
    notice.value = { tone: "notice", text: t("automation.mcp.result.issued") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(mcpProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissIssue(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelGrant(current.planId).catch(() => undefined);
}

async function copyToken(): Promise<void> {
  const c = credential.value;
  if (!c) return;
  await navigator.clipboard.writeText(JSON.stringify(c));
  copied.value = true;
  setTimeout(() => (copied.value = false), 2000);
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("automation.mcp.title") }}</template>
    <template #description>{{ t("automation.mcp.description") }}</template>
    <template v-if="writable && grants?.available" #actions>
      <AppButton variant="primary" :loading="busy" @click="openIssue">
        {{ t("automation.mcp.issue") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="grantsError && writable" tone="error">
    {{ t(mcpProblem(grantsError)) }}
  </AppAlert>
  <p
    v-else-if="grantsQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && grants">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
    <AppAlert v-if="!grants.available" tone="notice">
      {{ t(`automation.mcp.reason.${grants.reason}`, grants.reason ?? "") }}
    </AppAlert>

    <AppCard v-else :title="t('automation.mcp.grants')">
      <template v-if="active.length" #badge>
        <span class="count">{{ active.length }}</span>
      </template>
      <AppTable
        v-if="active.length"
        :label="t('automation.mcp.grants')"
        :columns="columns"
        :rows="active"
        :row-key="(row: (typeof active)[number]) => row.id"
        :titles="{
          names: (row: (typeof active)[number]) => row.names.join('、'),
        }"
        :sortable="['names']"
      >
        <template #cell-names="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">
            {{ row.names.join("、") }}
          </span>
        </template>
        <template #cell-status>
          <AppStatus tone="ok">{{
            t("automation.mcp.status.active")
          }}</AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <AppButton variant="danger" :loading="busy" @click="revoke(row.id)">
            {{ t("automation.mcp.revoke") }}
          </AppButton>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("automation.mcp.empty") }}</AppEmptyState>
    </AppCard>

    <!-- the issuance draft: pick the services the client may read -->
    <AppDialog
      v-if="draft"
      :open="issuing"
      :title="t('automation.mcp.issueTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (draft = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitDraft">
        <AppField
          v-slot="{ id }"
          :label="t('automation.mcp.field.services')"
          :hint="t('automation.mcp.hint.services')"
        >
          <div
            :id="id"
            class="grid max-h-48 gap-1 overflow-y-auto rounded-control border border-line p-3"
          >
            <label
              v-for="name in shareable"
              :key="name"
              class="flex items-center gap-2 text-[13px]"
            >
              <AppCheckbox
                :model-value="draft.names.includes(name)"
                @update:model-value="
                  $event
                    ? draft.names.push(name)
                    : (draft.names = draft.names.filter((n) => n !== name))
                "
              />
              <span class="font-mono">{{ name }}</span>
            </label>
          </div>
        </AppField>
        <AppField v-slot="{ id }" :label="t('automation.mcp.field.ttl')">
          <AppSelect
            :id="id"
            v-model="draft.ttlSeconds"
            name="mcp-ttl"
            :label="t('automation.mcp.field.ttl')"
            fill
          >
            <option :value="60">{{ ttlLabel(60) }}</option>
            <option :value="300">{{ ttlLabel(300) }}</option>
            <option :value="600">{{ ttlLabel(600) }}</option>
          </AppSelect>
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
      :title="t('automation.mcp.issueTitle')"
      :description="t('automation.mcp.issueBody')"
      :changes="[
        {
          field: 'names',
          before: '',
          after: review?.names.join('、') ?? '',
        },
        {
          field: 'ttl',
          before: '',
          after: review ? ttlLabel(review.ttlSeconds) : '',
        },
      ]"
      :labels="{
        names: t('automation.mcp.field.services'),
        ttl: t('automation.mcp.field.ttl'),
      }"
      :values="{}"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissIssue()"
      @apply="applyIssue"
    />

    <!-- the one-time credential -->
    <AppDialog
      v-if="credential"
      :open="credential !== null"
      :title="t('automation.mcp.credentialTitle')"
      :close="t('common.close')"
      size="md"
      @update:open="!$event && (credential = null)"
    >
      <div class="grid gap-4">
        <p class="text-[13px] text-muted">
          {{ t("automation.mcp.credentialOnce") }}
        </p>
        <div class="grid gap-1 font-mono text-[13px]">
          <span
            >{{ t("automation.mcp.field.endpoint") }}:
            {{ credential.endpoint }}</span
          >
          <span class="break-all">{{ credential.token }}</span>
        </div>
        <div class="flex justify-end gap-2">
          <AppButton variant="primary" @click="copyToken">
            {{ copied ? t("automation.mcp.copied") : t("automation.mcp.copy") }}
          </AppButton>
          <AppButton @click="credential = null">{{
            t("common.close")
          }}</AppButton>
        </div>
      </div>
    </AppDialog>
  </template>

  <!-- the external server is started separately; its card answers on its own -->
  <ExternalMcpCard v-if="writable" />
  <p v-else class="text-[13px] text-muted">
    {{ t("automation.mcp.readonly") }}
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
