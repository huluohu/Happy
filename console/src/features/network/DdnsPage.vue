<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQueryClient } from "@tanstack/vue-query";
import { ApiError } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { serviceState } from "../overview/model";
import {
  cancelService,
  executeService,
  previewService,
  serviceProblem,
  type ServiceJob,
} from "../services/model";
import ChangeReviewDialog, {
  type Change,
} from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  ddnsProblem,
  changesOfRecords,
  draftOfRecord,
  draftProblems,
  newRecord,
  parseRecord,
  payload,
  records,
  type DDNSRecord,
  type Field,
  type Provider,
  type RecordDraft,
} from "./ddns/model";
import {
  cancelCheck,
  checkStatus,
  discardCheckReview,
  enableCheck,
  executeCloudflareUpdate,
  cloudflareReceipt,
  cloudflareReadCurrent,
  prepareCheck,
  previewCloudflareUpdate,
  syncFixture,
  verifyFixture,
  type CheckReview,
  type CheckStatus,
  type CloudflareReview,
} from "./ddns/ops";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const list = computed<DDNSRecord[]>(() => {
  const state = data.value;
  if (!state) return [];
  return records({
    version: state.version,
    appliedVersion: state.appliedVersion,
    writeBlocked: state.writeBlocked,
    canWrite: state.canWrite,
    privateNetworkBlocked: state.privateNetworkBlocked,
    canConfigurePrivateNetwork: state.canConfigurePrivateNetwork,
    services: state.services,
    runtime: state.runtime,
    httpDiagnostics: state.httpDiagnostics,
  });
});
const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);

const providerName = (provider: Provider) =>
  t(`network.ddns.provider.${provider}`);

// ---- notices ----------------------------------------------------------------

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
// A sync that succeeded can be read back once; the job id waits here.
const verifyCandidate = ref<{ name: string; jobId: string } | null>(null);
const verifying = ref(false);

function problemOf(error: unknown): string {
  return t(ddnsProblem(error));
}

async function readBackSync(job: ServiceJob): Promise<void> {
  if (job.status !== "succeeded") return;
  verifyCandidate.value = { name: job.service, jobId: job.id };
  notice.value = { tone: "notice", text: t("network.ddns.sync.done") };
}

async function verifySync(): Promise<void> {
  const candidate = verifyCandidate.value;
  if (!candidate || verifying.value) return;
  verifying.value = true;
  try {
    const job = await verifyFixture(candidate.jobId);
    if (job.status === "succeeded")
      notice.value = { tone: "notice", text: t("network.ddns.sync.verified") };
    else if (job.status === "failed")
      notice.value = {
        tone: "error",
        text: t("network.ddns.sync.verifyFailed"),
      };
    else
      notice.value = {
        tone: "notice",
        text: t("network.ddns.sync.verifyUnknown"),
      };
    verifyCandidate.value = null;
  } catch (e) {
    notice.value = { tone: "error", text: problemOf(e) };
  } finally {
    verifying.value = false;
  }
}

// ---- switching a record on or off ------------------------------------------

const busy = ref(false);

type Kind = "create" | "edit" | "enable" | "disable";
const review = ref<{
  plan: { id: string };
  kind: Kind;
  name: string;
  list: Change[];
} | null>(null);
const reviewProblem = ref("");
const changeLabels = computed<Record<string, string>>(() => ({
  name: t("network.ddns.change.name"),
  provider: t("network.ddns.change.provider"),
  endpoint: t("network.ddns.change.endpoint"),
  domain: t("network.ddns.change.domain"),
  address: t("network.ddns.change.address"),
  ttl: t("network.ddns.change.ttl"),
  enabled: t("network.ddns.change.enabled"),
  credentialRef: t("network.ddns.change.credentialRef"),
  recordName: t("network.ddns.change.recordName"),
  content: t("network.ddns.change.content"),
}));
const changeValues = computed<Record<string, string>>(() => ({
  on: t("network.ddns.change.on"),
  off: t("network.ddns.change.off"),
  fixture: providerName("fixture"),
  cloudflare: providerName("cloudflare"),
}));

async function submitRecord(
  draft: RecordDraft,
  original: DDNSRecord | null,
): Promise<string> {
  try {
    const plan = await previewService(payload(draft, original ?? undefined));
    const after = parseRecord(plan.after);
    const before = plan.before ? parseRecord(plan.before) : null;
    const list = changesOfRecords(before, after);
    const switched = list.length === 1 && list[0]?.field === "enabled";
    review.value = {
      plan,
      kind: !before
        ? "create"
        : switched
          ? after.enabled
            ? "enable"
            : "disable"
          : "edit",
      name: after.name,
      list,
    };
    return "";
  } catch (e) {
    return serviceProblem(e);
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const plan = current.plan as Awaited<ReturnType<typeof previewService>>;
    const job = await executeService(plan);
    review.value = null;
    notice.value =
      job.status === "succeeded"
        ? { tone: "notice", text: t("network.ddns.result.applied") }
        : job.status === "unknown"
          ? { tone: "notice", text: t("network.ddns.result.unknown") }
          : { tone: "error", text: t("network.ddns.result.failed") };
    await refresh();
  } catch (e) {
    reviewProblem.value = problemOf(e);
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void cancelService(current.plan.id).catch(() => undefined);
}

async function toggle(record: DDNSRecord, enabled: boolean): Promise<void> {
  if (busy.value || enabled === record.enabled) return;
  busy.value = true;
  notice.value = null;
  try {
    const reason = await submitRecord(
      { ...draftOfRecord(record), enabled },
      record,
    );
    if (reason) notice.value = { tone: "error", text: t(reason) };
  } finally {
    busy.value = false;
  }
}

// ---- the record form --------------------------------------------------------

const editorOpen = ref(false);
const editor = ref<{ draft: RecordDraft; original: DDNSRecord | null } | null>(
  null,
);
const editorAttempted = ref(false);
const editorProblem = ref("");
const editorTitle = computed(() =>
  editor.value?.original
    ? t("network.ddns.editTitle", { name: editor.value.original.name })
    : t("network.ddns.createTitle"),
);

function openEditor(
  record: DDNSRecord | null,
  provider: Provider = "fixture",
): void {
  editor.value = {
    draft: record ? draftOfRecord(record) : newRecord(provider),
    original: record,
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
}

function chooseProvider(provider: string): void {
  if (!editor.value || editor.value.original) return;
  const chosen = provider as Provider;
  if (editor.value.draft.provider !== chosen)
    editor.value = { ...editor.value, draft: newRecord(chosen) };
}

const management = `127.0.0.1:${
  window.location.port || (window.location.protocol === "https:" ? "443" : "80")
}`;
const takenNames = computed(() =>
  (data.value?.services ?? []).map((s) => s.name),
);

const shownProblems = computed(() =>
  editorAttempted.value && editor.value
    ? draftProblems(
        editor.value.draft,
        takenNames.value,
        management,
        editor.value.original?.name,
      )
    : {},
);
const problemOfField = (field: Field) => {
  const key = shownProblems.value[field];
  return key ? t(`network.ddns.problem.${key}`) : undefined;
};

const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const left = a as Record<string, unknown>;
  const right = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  return [...keys].every(
    (key) =>
      left[key] === undefined ||
      right[key] === undefined ||
      same(left[key], right[key]),
  );
};

async function submitEditor(): Promise<void> {
  const state = editor.value;
  if (!state || busy.value) return;
  editorAttempted.value = true;
  const found = draftProblems(
    state.draft,
    takenNames.value,
    management,
    state.original?.name,
  );
  if (Object.keys(found).length > 0) return;
  if (
    state.original &&
    same(payload(state.draft, state.original), state.original.spec)
  ) {
    editorOpen.value = false;
    return;
  }
  busy.value = true;
  try {
    const reason = await submitRecord(state.draft, state.original);
    if (reason) editorProblem.value = t(reason);
    else editorOpen.value = false;
  } finally {
    busy.value = false;
  }
}

// ---- the test provider's one-off sync --------------------------------------

const syncConfirm = ref<{
  record: DDNSRecord;
  plan: Awaited<ReturnType<typeof syncFixture>>;
} | null>(null);
const syncProblem = ref("");

async function askSync(record: DDNSRecord): Promise<void> {
  if (busy.value || record.provider !== "fixture") return;
  busy.value = true;
  notice.value = null;
  verifyCandidate.value = null;
  try {
    const plan = await syncFixture(record.name);
    syncConfirm.value = { record, plan };
  } catch (e) {
    notice.value = { tone: "error", text: problemOf(e) };
  } finally {
    busy.value = false;
  }
}

async function applySync(): Promise<void> {
  const state = syncConfirm.value;
  if (!state || busy.value) return;
  busy.value = true;
  syncProblem.value = "";
  try {
    const job = await executeService(state.plan);
    syncConfirm.value = null;
    await refresh();
    if (job.status === "succeeded") {
      await readBackSync(job);
      if (!verifyCandidate.value)
        notice.value = { tone: "notice", text: t("network.ddns.sync.done") };
    } else if (job.status === "unknown")
      notice.value = { tone: "notice", text: t("network.ddns.sync.unknown") };
    else {
      const reason = new ApiError(0, job.code);
      notice.value = {
        tone: "error",
        text: t("network.ddns.sync.failed") + " " + t(serviceProblem(reason)),
      };
    }
  } catch (e) {
    syncProblem.value = problemOf(e);
  } finally {
    busy.value = false;
  }
}

function dismissSync(): void {
  const state = syncConfirm.value;
  if (!state) return;
  syncConfirm.value = null;
  if (!busy.value) void cancelService(state.plan.id).catch(() => undefined);
}

// ---- the Cloudflare update --------------------------------------------------

const cloudflareConfirm = ref<{
  record: DDNSRecord;
  review: CloudflareReview;
} | null>(null);
const cloudflareProblem = ref("");

async function askCloudflareUpdate(record: DDNSRecord): Promise<void> {
  if (busy.value || record.provider !== "cloudflare") return;
  busy.value = true;
  notice.value = null;
  try {
    const review = await previewCloudflareUpdate(record.name);
    cloudflareConfirm.value = { record, review };
  } catch (e) {
    notice.value = { tone: "error", text: problemOf(e) };
  } finally {
    busy.value = false;
  }
}

async function applyCloudflare(): Promise<void> {
  const state = cloudflareConfirm.value;
  if (!state || busy.value) return;
  busy.value = true;
  cloudflareProblem.value = "";
  try {
    const review = state.review;
    let job: ServiceJob;
    try {
      job = await executeCloudflareUpdate(review);
    } catch (e) {
      // A lost reply is answered by the same key, never a second update.
      if (e instanceof ApiError && e.code === "network_error")
        job = await cloudflareReceipt(review);
      else throw e;
    }
    cloudflareConfirm.value = null;
    await refresh();
    if (job.status === "succeeded") {
      const readback = await cloudflareReadCurrent(job.id);
      notice.value = readback.matchesTarget
        ? {
            tone: "notice",
            text: t("network.ddns.cloudflare.updated", {
              address: readback.content,
            }),
          }
        : {
            tone: "error",
            text: t("network.ddns.cloudflare.mismatch", {
              address: readback.content,
            }),
          };
    } else if (job.status === "unknown")
      notice.value = {
        tone: "notice",
        text: t("network.ddns.cloudflare.unknown"),
      };
    else
      notice.value = {
        tone: "error",
        text:
          t("network.ddns.sync.failed") +
          " " +
          t(serviceProblem(new ApiError(0, job.code))),
      };
  } catch (e) {
    cloudflareProblem.value = problemOf(e);
  } finally {
    busy.value = false;
  }
}

function dismissCloudflare(): void {
  cloudflareConfirm.value = null;
}

// ---- the automatic read check ----------------------------------------------

const checkDialog = ref<{
  record: DDNSRecord;
  review: CheckReview | null;
  status: CheckStatus | null;
} | null>(null);
const checkProblem = ref("");
const checkBusy = ref(false);
let checkTimer: ReturnType<typeof setInterval> | undefined;

async function openCheck(record: DDNSRecord): Promise<void> {
  if (checkBusy.value) return;
  checkBusy.value = true;
  checkProblem.value = "";
  checkDialog.value = { record, review: null, status: null };
  const poll = () =>
    void (async () => {
      try {
        const status = await checkStatus(record);
        if (checkDialog.value?.record === record)
          checkDialog.value.status = status;
      } catch {
        // The dialog shows the problem instead; polling keeps the dialog honest.
      }
    })();
  await poll();
  // A prepared review is one offer; the status is refreshed while it is open.
  checkTimer = setInterval(poll, 15_000);
  try {
    if (checkDialog.value.status?.state === "scheduled") {
      // Nothing to prepare: a check is already scheduled.
    } else {
      checkDialog.value.review = await prepareCheck(record);
    }
  } catch (e) {
    checkProblem.value = problemOf(e);
  } finally {
    checkBusy.value = false;
  }
}

onBeforeUnmount(() => clearInterval(checkTimer));

function closeCheck(): void {
  clearInterval(checkTimer);
  checkDialog.value = null;
}

async function admitCheck(): Promise<void> {
  const state = checkDialog.value;
  if (!state?.review || checkBusy.value) return;
  checkBusy.value = true;
  checkProblem.value = "";
  try {
    await enableCheck(state.review);
    state.status = await checkStatus(state.record);
    state.review = null;
  } catch (e) {
    checkProblem.value = problemOf(e);
  } finally {
    checkBusy.value = false;
  }
}

async function dropCheck(): Promise<void> {
  const state = checkDialog.value;
  if (!state?.review || checkBusy.value) return;
  checkBusy.value = true;
  try {
    await discardCheckReview(state.record, state.review);
    closeCheck();
  } catch (e) {
    checkProblem.value = problemOf(e);
    checkBusy.value = false;
  }
}

async function stopCheck(): Promise<void> {
  const state = checkDialog.value;
  if (!state?.status?.scheduleId || checkBusy.value) return;
  checkBusy.value = true;
  try {
    await cancelCheck(
      state.record,
      state.status.scheduleId,
      state.status.dueUTC,
    );
    state.status = await checkStatus(state.record);
  } catch (e) {
    checkProblem.value = problemOf(e);
  } finally {
    checkBusy.value = false;
  }
}

// ---- the table --------------------------------------------------------------

const columns = computed<Column[]>(() => [
  { key: "name", label: t("network.ddns.column.name"), truncate: true },
  {
    key: "provider",
    label: t("network.ddns.column.provider"),
    width: "120px",
    phone: false,
  },
  // On a phone the route moves under the name; the wide columns step aside.
  {
    key: "points",
    label: t("network.ddns.column.points"),
    width: "190px",
    phone: false,
  },
  {
    key: "address",
    label: t("network.ddns.column.address"),
    width: "150px",
    phone: false,
  },
  { key: "status", label: t("network.ddns.column.status"), width: "96px" },
  { key: "enabled", label: t("network.ddns.column.enabled"), width: "64px" },
  {
    key: "actions",
    label: t("network.ddns.column.actions"),
    width: "150px",
    align: "end",
    phone: false,
  },
]);

type Row = { record: DDNSRecord; runtime: string };
const rows = computed<Row[]>(() =>
  list.value.map((record) => ({
    record,
    runtime: data.value?.runtime[record.name] ?? "",
  })),
);
const stateOf = (record: DDNSRecord, runtime: string) =>
  serviceState({
    name: record.name,
    kind: "ddns",
    enabled: record.enabled,
    runtime,
    needsAttention: record.enabled
      ? runtime !== "ddns_fixture_configured" &&
        runtime !== "ddns_cloudflare_locked"
      : runtime !== "stopped" && runtime !== "",
  });
</script>

<template>
  <PageHeader>
    <template #title>{{ t("network.ddns.title") }}</template>
    <template #description>{{ t("network.ddns.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor(null, 'fixture')">
        <AppIcon name="plus" />
        {{ t("network.ddns.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("network.ddns.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">
      {{ notice.text }}
      <button
        v-if="verifyCandidate"
        type="button"
        class="linkbtn"
        :disabled="verifying"
        @click="verifySync"
      >
        {{ t("network.ddns.sync.verify") }}
      </button>
    </AppAlert>

    <AppCard>
      <AppTable
        v-if="rows.length"
        :label="t('network.ddns.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: Row) => row.record.name"
        :titles="{ name: (row: Row) => row.record.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="writable"
            type="button"
            class="block max-w-full truncate rounded-control text-left font-medium hover:text-accent-text focus-visible:outline-none"
            :aria-label="`${t('network.ddns.edit')} ${row.record.name}`"
            @click="openEditor(row.record)"
          >
            {{ row.record.name }}
          </button>
          <span v-else class="block max-w-full truncate font-medium">{{
            row.record.name
          }}</span>
          <span class="phone-only mt-1 block text-xs text-muted">
            {{ providerName(row.record.provider) }} · {{ row.record.summary }}
            <template v-if="row.record.address">
              → {{ row.record.address }}</template
            >
          </span>
        </template>
        <template #cell-provider="{ row }">
          <span class="text-[13px] text-muted">{{
            providerName(row.record.provider)
          }}</span>
        </template>
        <template #cell-points="{ row }">
          <span class="font-mono text-[13px]">{{
            row.record.domain || row.record.summary
          }}</span>
        </template>
        <template #cell-address="{ row }">
          <span class="font-mono text-[13px]">{{
            row.record.address || "—"
          }}</span>
        </template>
        <template #cell-status="{ row }">
          <AppStatus :tone="stateOf(row.record, row.runtime).tone">
            {{ t(`overview.state.${stateOf(row.record, row.runtime).label}`) }}
          </AppStatus>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.record.enabled"
            :label="t('network.ddns.switch', { name: row.record.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row.record, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <span class="flex flex-wrap justify-end gap-x-1 gap-y-1 py-1">
            <button
              v-if="
                writable &&
                row.record.provider === 'fixture' &&
                row.record.enabled
              "
              type="button"
              class="linkbtn"
              :disabled="busy"
              @click="askSync(row.record)"
            >
              {{ t("network.ddns.sync.now") }}
            </button>
            <button
              v-if="
                writable &&
                row.record.provider === 'cloudflare' &&
                row.record.enabled
              "
              type="button"
              class="linkbtn"
              :disabled="busy"
              @click="askCloudflareUpdate(row.record)"
            >
              {{ t("network.ddns.cloudflare.now") }}
            </button>
            <!-- The scheduled check reads DNS through the record's Cloudflare credential. -->
            <button
              v-if="row.record.provider === 'cloudflare'"
              type="button"
              class="linkbtn"
              :disabled="checkBusy"
              @click="openCheck(row.record)"
            >
              {{ t("network.ddns.check.open") }}
            </button>
            <button
              v-if="writable"
              type="button"
              class="linkbtn"
              @click="openEditor(row.record)"
            >
              <AppIcon name="pencil" />
              {{ t("network.ddns.edit") }}
            </button>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("network.ddns.empty") }}</AppEmptyState>
    </AppCard>

    <!-- create or edit a record -->
    <AppDialog
      v-model:open="editorOpen"
      :title="editorTitle"
      :description="t('network.ddns.editorDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (editor = null)"
    >
      <form
        v-if="editor"
        class="grid gap-4"
        novalidate
        @submit.prevent="submitEditor"
      >
        <AppField v-slot="{ id }" :label="t('network.ddns.field.provider')">
          <AppSelect
            :id="id"
            :model-value="editor.draft.provider"
            :label="t('network.ddns.field.provider')"
            fill
            :disabled="!!editor.original"
            @update:model-value="chooseProvider($event)"
          >
            <option value="fixture">{{ providerName("fixture") }}</option>
            <option value="cloudflare">{{ providerName("cloudflare") }}</option>
          </AppSelect>
        </AppField>
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.ddns.field.name')"
          :error="problemOfField('name')"
        >
          <AppInput
            :id="id"
            v-model="editor.draft.name"
            name="ddns-name"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>

        <template v-if="editor.draft.provider === 'fixture'">
          <p class="text-[13px] text-muted">
            {{ t("network.ddns.fixtureNote") }}
          </p>
          <fieldset class="grid gap-4 sm:grid-cols-[minmax(0,1fr)_140px]">
            <legend class="sr-only">
              {{ t("network.ddns.field.endpoint") }}
            </legend>
            <AppField
              v-slot="{ id }"
              :label="t('network.ddns.field.endpointHost')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.endpointHost"
                name="ddns-endpoint-host"
                class="font-mono"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.ddns.field.endpointPort')"
              :error="problemOfField('endpointPort')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.endpointPort"
                name="ddns-endpoint-port"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </fieldset>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.ddns.field.domain')"
            :error="problemOfField('domain')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.domain"
              name="ddns-domain"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <fieldset class="grid gap-4 sm:grid-cols-2">
            <legend class="sr-only">
              {{ t("network.ddns.field.address") }}
            </legend>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.ddns.field.ipv4')"
              :error="problemOfField('address')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.ipv4"
                name="ddns-ipv4"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.ddns.field.ipv6')"
              :error="problemOfField('address')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.ipv6"
                name="ddns-ipv6"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </fieldset>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.ddns.field.ttl')"
            :error="problemOfField('ttl')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.ttl"
              name="ddns-ttl"
              inputmode="numeric"
              autocomplete="off"
              class="tnum"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </template>

        <template v-else>
          <p class="text-[13px] text-muted">
            {{ t("network.ddns.cloudflareNote") }}
          </p>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.ddns.field.credentialRef')"
            :error="problemOfField('credentialRef')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.credentialRef"
              name="ddns-credential"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <fieldset class="grid gap-4 sm:grid-cols-2">
            <legend class="sr-only">
              {{ t("network.ddns.field.recordIDs") }}
            </legend>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.ddns.field.zoneId')"
              :error="problemOfField('zoneId')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.zoneId"
                name="ddns-zone-id"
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
              :label="t('network.ddns.field.recordId')"
              :error="problemOfField('recordId')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.recordId"
                name="ddns-record-id"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                class="font-mono text-[13px]"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </fieldset>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.ddns.field.recordName')"
            :error="problemOfField('recordName')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.recordName"
              name="ddns-record-name"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <div class="grid gap-4 sm:grid-cols-[160px_minmax(0,1fr)]">
            <AppField
              v-slot="{ id }"
              :label="t('network.ddns.field.recordType')"
            >
              <AppSelect
                :id="id"
                v-model="editor.draft.recordType"
                :label="t('network.ddns.field.recordType')"
                fill
              >
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
              </AppSelect>
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.ddns.field.content')"
              :error="problemOfField('content')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.content"
                name="ddns-content"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </div>
        </template>
        <AppCheckbox v-model="editor.draft.enabled" name="ddns-enabled">
          {{ t("network.ddns.field.enabled") }}
        </AppCheckbox>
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

    <!-- the one step before a record change is applied -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review?.kind === 'create'
          ? t('network.ddns.review.createTitle')
          : review?.kind === 'enable'
            ? t('network.ddns.review.enableTitle', { name: review.name })
            : review?.kind === 'disable'
              ? t('network.ddns.review.disableTitle', { name: review.name })
              : t('network.ddns.review.editTitle', { name: review?.name ?? '' })
      "
      :changes="review?.list ?? []"
      :labels="changeLabels"
      :values="changeValues"
      :busy="busy"
      :problem="reviewProblem"
      @apply="applyReview"
      @update:open="!$event && dismissReview()"
    />

    <!-- sync the test provider's record now -->
    <AppDialog
      :open="syncConfirm !== null"
      :title="
        t('network.ddns.sync.title', { name: syncConfirm?.record.name ?? '' })
      "
      :description="t('network.ddns.sync.body')"
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && dismissSync()"
    >
      <p class="text-sm text-muted">
        {{
          t("network.ddns.sync.record", {
            domain: syncConfirm?.record.domain ?? "",
          })
        }}
      </p>
      <AppAlert v-if="syncProblem" tone="error" class="mt-4">{{
        syncProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissSync">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applySync">
          {{ t("network.ddns.sync.confirm") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- update the Cloudflare record now -->
    <AppDialog
      :open="cloudflareConfirm !== null"
      :title="
        t('network.ddns.cloudflare.title', {
          name: cloudflareConfirm?.record.name ?? '',
        })
      "
      :description="t('network.ddns.cloudflare.body')"
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && dismissCloudflare()"
    >
      <div v-if="cloudflareConfirm" class="text-sm">
        <p class="text-muted">
          {{
            t("network.ddns.cloudflare.readAt", {
              name: cloudflareConfirm.record.recordName,
            })
          }}
        </p>
        <p v-if="cloudflareConfirm.review.noOp" class="mt-2">
          {{
            t("network.ddns.cloudflare.noOp", {
              address: cloudflareConfirm.review.after,
            })
          }}
        </p>
        <p v-else class="mt-2 font-mono">
          {{ cloudflareConfirm.review.before || "?" }} →
          {{ cloudflareConfirm.review.after }}
        </p>
      </div>
      <AppAlert v-if="cloudflareProblem" tone="error" class="mt-4">{{
        cloudflareProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissCloudflare">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton
          variant="primary"
          :loading="busy"
          :disabled="cloudflareConfirm?.review.noOp"
          @click="applyCloudflare"
        >
          {{ t("network.ddns.cloudflare.confirm") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- the automatic read check -->
    <AppDialog
      :open="checkDialog !== null"
      :title="
        t('network.ddns.check.title', { name: checkDialog?.record.name ?? '' })
      "
      :close="t('common.close')"
      size="md"
      :busy="checkBusy"
      @update:open="!$event && closeCheck()"
    >
      <div v-if="checkDialog" class="grid gap-3 text-sm">
        <p class="text-muted">{{ t("network.ddns.check.explain") }}</p>
        <template v-if="checkDialog.status">
          <p>
            {{ t("network.ddns.check.state") }}:
            {{
              t(
                `network.ddns.check.state_${checkDialog.status.state}`,
                checkDialog.status.state,
              )
            }}
          </p>
          <p
            v-if="
              checkDialog.status.state === 'scheduled' &&
              checkDialog.status.dueUTC
            "
          >
            {{
              t("network.ddns.check.due", { time: checkDialog.status.dueUTC })
            }}
          </p>
          <p v-if="checkDialog.status.completedUTC">
            {{
              t("network.ddns.check.completed", {
                time: checkDialog.status.completedUTC,
              })
            }}:
            <span class="font-mono">{{
              checkDialog.status.recordContent
            }}</span>
          </p>
          <p v-if="checkDialog.status.state === 'scheduled'">
            <AppButton :disabled="checkBusy" @click="stopCheck">{{
              t("network.ddns.check.cancel")
            }}</AppButton>
          </p>
        </template>
        <template v-if="checkDialog.review">
          <div class="rounded-control border border-line bg-canvas p-3">
            <p>
              {{
                t("network.ddns.check.offer", {
                  record: checkDialog.review.recordName,
                  type: checkDialog.review.recordType,
                  time: checkDialog.review.dueUTC,
                })
              }}
            </p>
          </div>
          <AppAlert v-if="checkProblem" tone="error">{{
            checkProblem
          }}</AppAlert>
          <div class="flex justify-end gap-2">
            <AppButton :disabled="checkBusy" @click="dropCheck">{{
              t("network.ddns.check.discard")
            }}</AppButton>
            <AppButton
              variant="primary"
              :loading="checkBusy"
              @click="admitCheck"
            >
              {{ t("network.ddns.check.enable") }}
            </AppButton>
          </div>
        </template>
        <AppAlert
          v-else-if="checkProblem && !checkDialog.review"
          tone="error"
          >{{ checkProblem }}</AppAlert
        >
      </div>
    </AppDialog>
  </template>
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
