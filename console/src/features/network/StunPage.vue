<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQueryClient } from "@tanstack/vue-query";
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
import { ApiError } from "../../app/api";
import { serviceState } from "../overview/model";
import {
  cancelService,
  executeService,
  previewService,
} from "../services/model";
import ChangeReviewDialog, {
  type Change,
} from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import { serviceProblem } from "../services/model";
import { stunProblem } from "./stun/problem";
import {
  changesOfStuns,
  draftOfStun,
  draftProblems,
  newStun,
  parseStun,
  payload,
  stuns,
  type Field,
  type Stun,
  type StunDraft,
} from "./stun/model";
import {
  executeProbe,
  probeResult,
  previewProbe,
  type StunObservation,
} from "./stun/ops";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const list = computed<Stun[]>(() => {
  const state = data.value;
  if (!state) return [];
  return stuns({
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

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- switching a configuration on or off ------------------------------------

type Kind = "create" | "edit" | "enable" | "disable";
const review = ref<{
  plan: Awaited<ReturnType<typeof previewService>>;
  kind: Kind;
  name: string;
  list: Change[];
} | null>(null);
const reviewProblem = ref("");
const changeLabels = computed<Record<string, string>>(() => ({
  name: t("network.stun.change.name"),
  server: t("network.stun.change.server"),
  transport: t("network.stun.change.transport"),
  timeoutMs: t("network.stun.change.timeoutMs"),
  attempts: t("network.stun.change.attempts"),
  enabled: t("network.stun.change.enabled"),
}));
const changeValues = computed<Record<string, string>>(() => ({
  on: t("network.stun.change.on"),
  off: t("network.stun.change.off"),
  UDP: "UDP",
  TCP: "TCP",
}));

async function submitRecord(
  draft: StunDraft,
  original: Stun | null,
): Promise<string> {
  try {
    const plan = await previewService(payload(draft, original ?? undefined));
    const after = parseStun(plan.after);
    const before = plan.before ? parseStun(plan.before) : null;
    const list = changesOfStuns(before, after);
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
    const job = await executeService(current.plan);
    review.value = null;
    notice.value =
      job.status === "succeeded"
        ? { tone: "notice", text: t("network.stun.result.applied") }
        : job.status === "unknown"
          ? { tone: "notice", text: t("network.stun.result.unknown") }
          : { tone: "error", text: t("network.stun.result.failed") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(stunProblem(e));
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

async function toggle(stun: Stun, enabled: boolean): Promise<void> {
  if (busy.value || enabled === stun.enabled) return;
  busy.value = true;
  notice.value = null;
  try {
    const reason = await submitRecord({ ...draftOfStun(stun), enabled }, stun);
    if (reason) notice.value = { tone: "error", text: t(reason) };
  } finally {
    busy.value = false;
  }
}

// ---- the configuration form -------------------------------------------------

const editorOpen = ref(false);
const editor = ref<{ draft: StunDraft; original: Stun | null } | null>(null);
const editorAttempted = ref(false);
const editorProblem = ref("");
const editorTitle = computed(() =>
  editor.value?.original
    ? t("network.stun.editTitle", { name: editor.value.original.name })
    : t("network.stun.createTitle"),
);

function openEditor(stun: Stun | null): void {
  editor.value = {
    draft: stun ? draftOfStun(stun) : newStun(),
    original: stun,
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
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
  return key ? t(`network.stun.problem.${key}`) : undefined;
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

// ---- the probe --------------------------------------------------------------

// The mapping this session saw before, so a new probe can be compared with it.
const previous = ref<Record<string, StunObservation>>({});
const probe = ref<{
  record: Stun;
  plan: Awaited<ReturnType<typeof previewProbe>>;
} | null>(null);
const probeProblem = ref("");
const probeJob = ref<StunObservation | null>(null);
const probeJobId = ref("");
let probeTimer: ReturnType<typeof setInterval> | undefined;
const probingName = ref("");

async function askProbe(stun: Stun): Promise<void> {
  if (busy.value || !stun.enabled) return;
  busy.value = true;
  notice.value = null;
  probeJob.value = null;
  try {
    const plan = await previewProbe(stun.name);
    probe.value = { record: stun, plan };
  } catch (e) {
    notice.value = { tone: "error", text: t(stunProblem(e)) };
  } finally {
    busy.value = false;
  }
}

function stopPolling(): void {
  clearInterval(probeTimer);
  probeTimer = undefined;
}

onBeforeUnmount(stopPolling);

async function runProbe(): Promise<void> {
  const state = probe.value;
  if (!state || busy.value) return;
  busy.value = true;
  probeProblem.value = "";
  try {
    const job = await executeProbe(state.plan);
    probe.value = null;
    if (job.status === "failed") {
      const reason = new ApiError(0, job.code);
      notice.value = {
        tone: "error",
        text: t("network.stun.probe.failed") + " " + t(stunProblem(reason)),
      };
      return;
    }
    probingName.value = state.record.name;
    probeJobId.value = job.id;
    // The probe takes at most timeout × attempts plus overhead; ask until it ends.
    probeTimer = setInterval(() => void pollProbe(), 700);
    await pollProbe();
  } catch (e) {
    probeProblem.value = t(stunProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissProbe(): void {
  const state = probe.value;
  probe.value = null;
  if (state && !busy.value)
    void cancelService(state.plan.id).catch(() => undefined);
}

async function pollProbe(): Promise<void> {
  const name = probingName.value;
  if (!name) return stopPolling();
  try {
    const observation = await probeResult(probeJobId.value);
    probeJob.value = observation;
    if (observation.status === "running") return;
    stopPolling();
    probingName.value = "";
    if (observation.status === "succeeded") {
      const before = previous.value[name];
      previous.value[name] = observation;
      notice.value = {
        tone: "notice",
        text: !before
          ? t("network.stun.probe.first", { address: observation.mapped })
          : before.mapped === observation.mapped
            ? t("network.stun.probe.same", { address: observation.mapped })
            : t("network.stun.probe.changed", {
                before: before.mapped,
                after: observation.mapped,
              }),
      };
    } else if (observation.status === "unknown") {
      notice.value = { tone: "notice", text: t("network.stun.probe.unknown") };
    } else {
      const reason = new ApiError(0, observation.code);
      notice.value = {
        tone: "error",
        text: t("network.stun.probe.failed") + " " + t(stunProblem(reason)),
      };
    }
  } catch (e) {
    stopPolling();
    probingName.value = "";
    notice.value = { tone: "error", text: t(stunProblem(e)) };
  }
}

// ---- the table --------------------------------------------------------------

const columns = computed<Column[]>(() => [
  { key: "name", label: t("network.stun.column.name"), truncate: true },
  // On a phone the server moves under the name; the column steps aside.
  {
    key: "server",
    label: t("network.stun.column.server"),
    width: "170px",
    phone: false,
  },
  {
    key: "transport",
    label: t("network.stun.column.transport"),
    width: "88px",
    phone: false,
  },
  { key: "status", label: t("network.stun.column.status"), width: "96px" },
  { key: "enabled", label: t("network.stun.column.enabled"), width: "64px" },
  {
    key: "actions",
    label: t("network.stun.column.actions"),
    width: "110px",
    align: "end",
    phone: false,
  },
]);

type Row = { stun: Stun; runtime: string };
const rows = computed<Row[]>(() =>
  list.value.map((stun) => ({
    stun,
    runtime: data.value?.runtime[stun.name] ?? "",
  })),
);
const stateOf = (stun: Stun, runtime: string) =>
  serviceState({
    name: stun.name,
    kind: "stun",
    enabled: stun.enabled,
    runtime,
    needsAttention: stun.enabled
      ? runtime !== "stun_configured"
      : runtime !== "stopped" && runtime !== "",
  });
</script>

<template>
  <PageHeader>
    <template #title>{{ t("network.stun.title") }}</template>
    <template #description>{{ t("network.stun.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor(null)">
        <AppIcon name="plus" />
        {{ t("network.stun.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("network.stun.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <AppTable
        v-if="rows.length"
        :label="t('network.stun.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: Row) => row.stun.name"
        :titles="{ name: (row: Row) => row.stun.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="writable"
            type="button"
            class="block max-w-full truncate rounded-control text-left font-medium hover:text-accent-text focus-visible:outline-none"
            :aria-label="`${t('network.stun.edit')} ${row.stun.name}`"
            @click="openEditor(row.stun)"
          >
            {{ row.stun.name }}
          </button>
          <span v-else class="block max-w-full truncate font-medium">{{
            row.stun.name
          }}</span>
          <span class="phone-only mt-1 block text-xs text-muted">
            <span class="font-medium">{{
              row.stun.transport.toUpperCase()
            }}</span>
            <span class="font-mono">{{ " " + row.stun.server }}</span>
          </span>
        </template>
        <template #cell-server="{ row }">
          <span class="font-mono text-[13px]">{{ row.stun.server }}</span>
        </template>
        <template #cell-transport="{ row }">{{
          row.stun.transport.toUpperCase()
        }}</template>
        <template #cell-status="{ row }">
          <AppStatus :tone="stateOf(row.stun, row.runtime).tone">
            {{ t(`overview.state.${stateOf(row.stun, row.runtime).label}`) }}
          </AppStatus>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.stun.enabled"
            :label="t('network.stun.switch', { name: row.stun.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row.stun, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <span class="flex flex-wrap justify-end gap-x-1 gap-y-1 py-1">
            <button
              v-if="writable && row.stun.enabled"
              type="button"
              class="linkbtn"
              :disabled="busy"
              @click="askProbe(row.stun)"
            >
              {{ t("network.stun.probe.now") }}
            </button>
            <button
              v-if="writable"
              type="button"
              class="linkbtn"
              @click="openEditor(row.stun)"
            >
              <AppIcon name="pencil" />
              {{ t("network.stun.edit") }}
            </button>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("network.stun.empty") }}</AppEmptyState>
    </AppCard>

    <!-- create or edit a configuration -->
    <AppDialog
      v-model:open="editorOpen"
      :title="editorTitle"
      :description="t('network.stun.editorDescription')"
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
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.stun.field.name')"
          :error="problemOfField('name')"
        >
          <AppInput
            :id="id"
            v-model="editor.draft.name"
            name="stun-name"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <fieldset class="grid gap-4 sm:grid-cols-[minmax(0,1fr)_140px]">
          <legend class="sr-only">{{ t("network.stun.field.server") }}</legend>
          <AppField v-slot="{ id }" :label="t('network.stun.field.host')">
            <AppSelect
              :id="id"
              v-model="editor.draft.host"
              :label="t('network.stun.field.host')"
              fill
            >
              <option value="127.0.0.1">127.0.0.1</option>
              <option value="::1">::1</option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.stun.field.port')"
            :error="problemOfField('port')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.port"
              name="stun-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </fieldset>
        <AppField v-slot="{ id }" :label="t('network.stun.field.transport')">
          <AppSelect
            :id="id"
            v-model="editor.draft.transport"
            :label="t('network.stun.field.transport')"
            fill
          >
            <option value="udp">UDP</option>
            <option value="tcp">TCP</option>
          </AppSelect>
        </AppField>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.stun.field.timeoutMs')"
            :hint="t('network.stun.hint.timeoutMs')"
            :error="problemOfField('timeoutMs')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.timeoutMs"
              name="stun-timeout"
              inputmode="numeric"
              autocomplete="off"
              class="tnum"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.stun.field.attempts')"
            :hint="
              editor.draft.transport === 'tcp'
                ? t('network.stun.hint.attemptsTcp')
                : t('network.stun.hint.attempts')
            "
            :error="problemOfField('attempts')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.attempts"
              name="stun-attempts"
              inputmode="numeric"
              autocomplete="off"
              class="tnum"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <AppCheckbox v-model="editor.draft.enabled" name="stun-enabled">
          {{ t("network.stun.field.enabled") }}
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

    <!-- the one step before a configuration change is applied -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review?.kind === 'create'
          ? t('network.stun.review.createTitle')
          : review?.kind === 'enable'
            ? t('network.stun.review.enableTitle', { name: review.name })
            : review?.kind === 'disable'
              ? t('network.stun.review.disableTitle', { name: review.name })
              : t('network.stun.review.editTitle', { name: review?.name ?? '' })
      "
      :changes="review?.list ?? []"
      :labels="changeLabels"
      :values="changeValues"
      :busy="busy"
      :problem="reviewProblem"
      @apply="applyReview"
      @update:open="!$event && dismissReview()"
    />

    <!-- send one binding request now -->
    <AppDialog
      :open="probe !== null"
      :title="t('network.stun.probe.title', { name: probe?.record.name ?? '' })"
      :description="
        t('network.stun.probe.body', {
          server: probe?.record.server ?? '',
          transport: (probe?.record.transport ?? 'udp').toUpperCase(),
        })
      "
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && dismissProbe()"
    >
      <AppAlert v-if="probeProblem" tone="error">{{ probeProblem }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissProbe">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="runProbe">
          {{ t("network.stun.probe.confirm") }}
        </AppButton>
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
