<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import {
  cancelPrepare,
  executePrepare,
  fetchTunnelState,
  previewPrepare,
  tunnelProblem,
  tunnelSources,
  type PrepareReview,
  type TunnelService,
} from "./cloudflaretunnel/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const tunnelQuery = useQuery({
  queryKey: ["cloudflared"],
  queryFn: fetchTunnelState,
  refetchInterval: 30_000,
  retry: false,
});
const {
  data: tunnelData,
  isPending: tunnelPending,
  error: tunnelError,
} = tunnelQuery;
const services = useServices();
const {
  data: serviceData,
  isPending: servicesPending,
  error: servicesError,
} = services;

async function refresh(): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ["cloudflared"] }),
    queryClient.invalidateQueries({ queryKey: ["services"] }),
  ]);
}

const writable = computed(
  () => !!serviceData.value?.canWrite && !serviceData.value.writeBlocked,
);
const version = computed(() => serviceData.value?.version ?? 0);
const rows = computed<TunnelService[]>(() => tunnelData.value?.services ?? []);
// A tunnel routes to a plain-HTTP service on this machine's loopback.
const sources = computed(() =>
  tunnelSources(serviceData.value?.services ?? []),
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- creating a tunnel service ----------------------------------------------

const editorOpen = ref(false);
const editorAttempted = ref(false);
const editorProblem = ref("");
const draft = ref({ name: "", sourceService: "", tunnelID: "", hostname: "" });

function openEditor(): void {
  draft.value = { name: "", sourceService: "", tunnelID: "", hostname: "" };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
}

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const uuidPattern =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

export interface DraftProblems {
  name?: string;
  source?: string;
  tunnel?: string;
  hostname?: string;
}

function draftProblems(): DraftProblems {
  const found: DraftProblems = {};
  if (!namePattern.test(draft.value.name)) found.name = "name_invalid";
  else if (
    rows.value.some((service) => service.name === draft.value.name) ||
    (serviceData.value?.services ?? []).some(
      (spec) => spec.name === draft.value.name,
    )
  ) {
    found.name = "name_taken";
  }
  if (!draft.value.sourceService) found.source = "source_required";
  const id = draft.value.tunnelID.toLowerCase();
  if (!uuidPattern.test(id) || id === "00000000-0000-0000-0000-000000000000")
    found.tunnel = "tunnel_invalid";
  else draft.value.tunnelID = id;
  const labels = draft.value.hostname.split(".");
  if (
    !draft.value.hostname ||
    draft.value.hostname.length > 253 ||
    !labels.every((part) => labelPattern.test(part)) ||
    (labels.length === 4 &&
      labels.every((part) => /^\d+$/.test(part) && Number(part) <= 255))
  ) {
    found.hostname = "hostname_invalid";
  }
  return found;
}

const shownProblems = computed(() =>
  editorAttempted.value ? draftProblems() : {},
);
const problemOfField = (field: keyof DraftProblems) => {
  const key = shownProblems.value[field];
  return key ? t(`network.cloudflaretunnel.problem.${key}`) : undefined;
};

const review = ref<PrepareReview | null>(null);
const reviewProblem = ref("");

async function submitEditor(): Promise<void> {
  if (busy.value) return;
  editorAttempted.value = true;
  const found = draftProblems();
  if (Object.keys(found).length > 0) return;
  busy.value = true;
  editorProblem.value = "";
  try {
    review.value = await previewPrepare(
      { ...draft.value, tunnelID: draft.value.tunnelID.toLowerCase() },
      version.value,
    );
  } catch (e) {
    editorProblem.value = t(tunnelProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  if (current && !busy.value)
    void cancelPrepare(current.id).catch(() => undefined);
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    await executePrepare(current);
    review.value = null;
    editorOpen.value = false;
    notice.value = {
      tone: "notice",
      text: t("network.cloudflaretunnel.result.applied"),
    };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(tunnelProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- the review's wording ---------------------------------------------------

const reviewRows = computed(() => {
  const current = review.value;
  if (!current) return [];
  const def = current.definition;
  return [
    { field: "name", before: "", after: current.name },
    { field: "source", before: "", after: current.sourceService },
    { field: "hostname", before: "", after: def.hostname },
    { field: "tunnel", before: "", after: def.tunnelID },
    { field: "origin", before: "", after: `${def.origin} (${def.originHost})` },
  ];
});
const changeLabels = computed<Record<string, string>>(() => ({
  name: t("network.cloudflaretunnel.change.name"),
  source: t("network.cloudflaretunnel.change.source"),
  hostname: t("network.cloudflaretunnel.change.hostname"),
  tunnel: t("network.cloudflaretunnel.change.tunnel"),
  origin: t("network.cloudflaretunnel.change.origin"),
}));

// ---- the table --------------------------------------------------------------

const columns = computed<Column[]>(() => [
  {
    key: "name",
    label: t("network.cloudflaretunnel.column.name"),
    truncate: true,
  },
  {
    key: "hostname",
    label: t("network.cloudflaretunnel.column.hostname"),
    width: "190px",
  },
  {
    key: "source",
    label: t("network.cloudflaretunnel.column.source"),
    width: "120px",
    phone: false,
  },
  {
    key: "tunnel",
    label: t("network.cloudflaretunnel.column.tunnel"),
    width: "280px",
    phone: false,
  },
  {
    key: "status",
    label: t("network.cloudflaretunnel.column.status"),
    width: "120px",
  },
]);

// Slots of a component lose the template's narrowing, so the card reads
// these instead of the query's data ref directly.
const state = computed(() => tunnelData.value);
const componentReady = computed(() => state.value?.componentAvailable === true);
const componentVersion = computed(() => state.value?.component.version ?? "");
const componentPlatform = computed(() => state.value?.component.platform ?? "");
const componentSHA = computed(() => state.value?.component.sha256 ?? "");

const runtimeOf = (service: TunnelService) => {
  if (service.blockedReason)
    return { tone: "warn" as const, label: "changing" };
  switch (service.runtime) {
    case "not_connected":
    case "closed":
      return { tone: "muted" as const, label: "disabled" };
    case "unavailable":
      return { tone: "bad" as const, label: "failed" };
    case "unknown":
      return { tone: "warn" as const, label: "unknown" };
  }
  return { tone: "warn" as const, label: service.runtime || "unknown" };
};
const runtimeText = (service: TunnelService) => {
  const state = runtimeOf(service);
  return t(`overview.state.${state.label}`, state.label);
};

const shortTunnel = (id: string) => `${id.slice(0, 8)}…${id.slice(-4)}`;
</script>

<template>
  <PageHeader>
    <template #title>{{ t("network.cloudflaretunnel.title") }}</template>
    <template #description>{{
      t("network.cloudflaretunnel.description")
    }}</template>
    <template v-if="writable" #actions>
      <AppButton
        variant="primary"
        :disabled="!componentReady"
        @click="openEditor"
      >
        <AppIcon name="plus" />
        {{ t("network.cloudflaretunnel.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="tunnelError || servicesError" tone="error">
    {{ t("common.error.generic") }}
  </AppAlert>
  <p
    v-else-if="tunnelPending || servicesPending"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="tunnelData && serviceData">
    <p v-if="!writable" class="text-[13px] text-muted">
      {{ t("network.cloudflaretunnel.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('network.cloudflaretunnel.component.title')">
      <template v-if="componentReady" #badge>
        <AppStatus tone="ok">{{
          t("network.cloudflaretunnel.component.ready")
        }}</AppStatus>
      </template>
      <template v-else #badge>
        <AppStatus tone="muted">{{
          t("network.cloudflaretunnel.component.absent")
        }}</AppStatus>
      </template>
      <div class="px-5 py-4 text-[13px] text-muted">
        <template v-if="componentReady">
          <p>
            {{ t("network.cloudflaretunnel.component.version") }}:
            <span class="font-mono">{{ componentVersion }}</span>
            ·
            {{ t("network.cloudflaretunnel.component.platform") }}:
            <span class="font-mono">{{ componentPlatform }}</span>
          </p>
          <p class="mt-1">
            {{ t("network.cloudflaretunnel.component.sha") }}:
            <span class="font-mono text-xs">{{ componentSHA }}</span>
          </p>
        </template>
        <p v-else>{{ t("network.cloudflaretunnel.component.absentBody") }}</p>
      </div>
    </AppCard>

    <AppCard :title="t('network.cloudflaretunnel.services.title')">
      <template v-if="rows.length" #badge>
        <span class="count">{{ rows.length }}</span>
      </template>
      <AppTable
        v-if="rows.length"
        :label="t('network.cloudflaretunnel.services.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: TunnelService) => row.name"
        :titles="{ name: (row: TunnelService) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
          <span class="phone-only mt-1 block text-xs text-muted">
            <span class="font-mono">{{ row.definition.hostname }}</span>
            <span class="font-mono">{{
              " · " + shortTunnel(row.definition.tunnelID)
            }}</span>
          </span>
        </template>
        <template #cell-hostname="{ row }">
          <span class="font-mono text-[13px]">{{
            row.definition.hostname
          }}</span>
        </template>
        <template #cell-source="{ row }">
          <span class="text-[13px] text-muted">{{ row.sourceService }}</span>
        </template>
        <template #cell-tunnel="{ row }">
          <span class="font-mono text-xs" :title="row.definition.tunnelID">{{
            shortTunnel(row.definition.tunnelID)
          }}</span>
        </template>
        <template #cell-status="{ row }">
          <AppStatus :tone="runtimeOf(row).tone">{{
            runtimeText(row)
          }}</AppStatus>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        t("network.cloudflaretunnel.services.empty")
      }}</AppEmptyState>
    </AppCard>

    <!-- create a tunnel service -->
    <AppDialog
      v-model:open="editorOpen"
      :title="t('network.cloudflaretunnel.createTitle')"
      :description="t('network.cloudflaretunnel.editorDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (editorOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.cloudflaretunnel.field.name')"
          :error="problemOfField('name')"
        >
          <AppInput
            :id="id"
            v-model="draft.name"
            name="tunnel-name"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.cloudflaretunnel.field.source')"
          :hint="t('network.cloudflaretunnel.hint.source')"
          :error="problemOfField('source')"
        >
          <AppSelect
            :id="id"
            v-model="draft.sourceService"
            name="tunnel-source"
            :label="t('network.cloudflaretunnel.field.source')"
            fill
            :described-by="describedBy"
            :invalid="invalid"
          >
            <option value="" disabled>
              {{ t("network.cloudflaretunnel.field.sourceChoose") }}
            </option>
            <option
              v-for="source in sources"
              :key="source.name"
              :value="source.name"
            >
              {{ source.name }} · {{ source.hostname }}
            </option>
          </AppSelect>
        </AppField>
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.cloudflaretunnel.field.tunnel')"
          :error="problemOfField('tunnel')"
        >
          <AppInput
            :id="id"
            v-model="draft.tunnelID"
            name="tunnel-id"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            class="font-mono text-[13px]"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.cloudflaretunnel.field.hostname')"
          :error="problemOfField('hostname')"
        >
          <AppInput
            :id="id"
            v-model="draft.hostname"
            name="tunnel-hostname"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            class="font-mono"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="editorOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before a tunnel service is stored -->
    <AppDialog
      :open="review !== null"
      :title="t('network.cloudflaretunnel.review.title')"
      :description="t('network.cloudflaretunnel.review.body')"
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && dismissReview()"
    >
      <div
        v-if="review"
        class="grid grid-cols-[minmax(72px,auto)_minmax(0,1fr)] items-baseline gap-x-3 gap-y-2 text-sm"
        :aria-label="t('network.cloudflaretunnel.review.title')"
      >
        <template v-for="row in reviewRows" :key="row.field">
          <span class="text-muted">{{ changeLabels[row.field] }}</span>
          <span class="truncate font-medium" :title="row.after">{{
            row.after
          }}</span>
        </template>
      </div>
      <AppAlert v-if="reviewProblem" tone="error" class="mt-4">{{
        reviewProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissReview">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyReview">
          {{ t("network.cloudflaretunnel.review.apply") }}
        </AppButton>
      </div>
    </AppDialog>
  </template>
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
.phone-only {
  display: none;
}
@container page (max-width: 560px) {
  .phone-only {
    display: block;
    overflow-wrap: anywhere;
  }
}
</style>
