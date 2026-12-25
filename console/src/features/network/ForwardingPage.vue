<script setup lang="ts">
import { computed, ref } from "vue";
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
  type ServicePlan,
} from "../services/model";
import ChangeReviewDialog, {
  type Change,
} from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  changes,
  defaultLimits,
  draftOf,
  draftProblems,
  forwardings,
  loopbackHosts,
  newDraft,
  payload,
  parseForwarding,
  type Field,
  type Forwarding,
  type ForwardingDraft,
  type Protocol,
} from "./forwarding/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const rules = computed(() => {
  const runtime = data.value?.runtime ?? {};
  return forwardings({
    version: 0,
    appliedVersion: 0,
    writeBlocked: false,
    canWrite: true,
    privateNetworkBlocked: false,
    canConfigurePrivateNetwork: true,
    services: data.value?.services ?? [],
    runtime,
    httpDiagnostics: {},
  }).map((rule) => ({ rule, runtime: runtime[rule.name] ?? "" }));
});
// An unrestricted owner may change the rules unless the instance cannot write.
const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);
// Private-network rules need the deployment's approval to be free as well;
// an editor only opens for an unrestricted owner, so false here means blocked.
const canConfigurePrivate = computed(
  () => writable.value && !!data.value?.canConfigurePrivateNetwork,
);

// ---- finding a rule ---------------------------------------------------------

const filters = ["all", "running", "off", "attention"] as const;
type Filter = (typeof filters)[number];
const filter = ref<Filter>("all");
const search = ref("");

// A rule is where its configuration says it should be, or it needs a look.
const inFilter = (rule: Forwarding, runtime: string, chosen: Filter) => {
  const state = serviceState({
    name: rule.name,
    kind: rule.protocol,
    enabled: rule.enabled,
    runtime,
    needsAttention: rule.enabled
      ? runtime !== "listening"
      : runtime !== "stopped" && runtime !== "",
  });
  if (chosen === "all") return true;
  if (chosen === "attention")
    return state.tone === "bad" || state.tone === "warn";
  if (chosen === "running") return state.tone === "ok";
  return state.tone === "muted";
};

const rows = computed(() => {
  const words = search.value.trim().toLowerCase();
  return rules.value.filter(
    ({ rule, runtime }) =>
      inFilter(rule, runtime, filter.value) &&
      (!words ||
        [rule.name, rule.listen, rule.target].some((value) =>
          value.toLowerCase().includes(words),
        )),
  );
});
const counts = computed(() => {
  const found: Record<Filter, number> = {
    all: 0,
    running: 0,
    off: 0,
    attention: 0,
  };
  for (const { rule, runtime } of rules.value) {
    for (const chosen of filters)
      if (inFilter(rule, runtime, chosen)) found[chosen] += 1;
  }
  return found;
});

type Row = { rule: Forwarding; runtime: string };

const stateOf = (rule: Forwarding, runtime: string) =>
  serviceState({
    name: rule.name,
    kind: rule.protocol,
    enabled: rule.enabled,
    runtime,
    needsAttention: rule.enabled
      ? runtime !== "listening"
      : runtime !== "stopped" && runtime !== "",
  });

const columns = computed<Column[]>(() => [
  { key: "name", label: t("network.forwarding.column.name"), truncate: true },
  {
    key: "protocol",
    label: t("network.forwarding.column.protocol"),
    width: "64px",
    phone: false,
  },
  {
    key: "listen",
    label: t("network.forwarding.column.listen"),
    width: "156px",
    // On a phone the route moves under the name; the wide endpoint columns step aside.
    phone: false,
  },
  {
    key: "target",
    label: t("network.forwarding.column.target"),
    width: "156px",
    phone: false,
  },
  {
    key: "status",
    label: t("network.forwarding.column.status"),
    width: "96px",
  },
  {
    key: "enabled",
    label: t("network.forwarding.column.enabled"),
    width: "64px",
  },
  {
    key: "actions",
    label: t("network.forwarding.column.actions"),
    width: "88px",
    align: "end",
    phone: false,
  },
]);

// An address breaks before its port on a phone, never inside the host.
const parts = (endpoint: string) => {
  const cut = endpoint.lastIndexOf(":");
  return cut < 0
    ? [endpoint, ""]
    : [endpoint.slice(0, cut), endpoint.slice(cut)];
};

// ---- changing a rule --------------------------------------------------------

const busy = ref(false);
// How the last change ended, until the reader moves on.
const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);

type Kind = "create" | "edit" | "enable" | "disable";
const review = ref<{
  plan: ServicePlan;
  kind: Kind;
  name: string;
  listen: string;
  list: Change[];
} | null>(null);
const reviewProblem = ref("");

const reviewTitle = computed(() => {
  const current = review.value;
  if (!current) return "";
  switch (current.kind) {
    case "create":
      return t("network.forwarding.review.createTitle");
    case "edit":
      return t("network.forwarding.review.editTitle", { name: current.name });
    case "enable":
      return t("network.forwarding.review.enableTitle", { name: current.name });
    default:
      return t("network.forwarding.review.disableTitle", {
        name: current.name,
      });
  }
});
const reviewBody = computed(() => {
  const current = review.value;
  if (current?.kind === "enable")
    return t("network.forwarding.review.enableBody", {
      listen: current.listen,
    });
  if (current?.kind === "disable")
    return t("network.forwarding.review.disableBody", {
      listen: current.listen,
    });
  return "";
});
const changeLabels = computed<Record<string, string>>(() => ({
  name: t("network.forwarding.change.name"),
  protocol: t("network.forwarding.change.protocol"),
  listen: t("network.forwarding.change.listen"),
  target: t("network.forwarding.change.target"),
  network: t("network.forwarding.change.network"),
  enabled: t("network.forwarding.change.enabled"),
  maxConnections: t("network.forwarding.change.maxConnections"),
  idleSeconds: t("network.forwarding.change.idleSeconds"),
  maxSessions: t("network.forwarding.change.maxSessions"),
}));
const changeValues = computed<Record<string, string>>(() => ({
  on: t("network.forwarding.change.on"),
  off: t("network.forwarding.change.off"),
  tcp: "TCP",
  udp: "UDP",
}));

/** Asks the server to review a change; a refusal comes back as the reason to show. */
async function reviewChange(
  draft: ForwardingDraft,
  original: Forwarding | null,
): Promise<string> {
  try {
    const plan = await previewService(payload(draft, original ?? undefined));
    const after = parseForwarding(plan.after);
    const before = plan.before ? parseForwarding(plan.before) : null;
    const list = changes(before, after);
    // A rule that only switches on or off is asked about in those words.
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
      listen: after.listen,
      list,
    };
    return "";
  } catch (e) {
    return serviceProblem(e);
  }
}

function resultOf(job: ServiceJob): { tone: "error" | "notice"; text: string } {
  if (job.status === "succeeded")
    return { tone: "notice", text: t("network.forwarding.result.applied") };
  if (job.status === "running")
    return { tone: "notice", text: t("network.forwarding.result.applying") };
  if (job.status === "unknown")
    return { tone: "notice", text: t("network.forwarding.result.unknown") };
  // A failure names its reason when the server's words for it are known.
  const reason = serviceProblem(new ApiError(0, job.code));
  return {
    tone: "error",
    text:
      t("network.forwarding.result.failed") +
      (reason.startsWith("services.error.") ? " " + t(reason) : ""),
  };
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executeService(current.plan);
    review.value = null;
    notice.value = resultOf(job);
    await refresh();
  } catch (e) {
    reviewProblem.value = t(serviceProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  // The plan is dropped on the server too, best effort; it would expire anyway.
  if (!busy.value) void cancelService(current.plan.id).catch(() => undefined);
}

async function toggle(rule: Forwarding, enabled: boolean): Promise<void> {
  if (busy.value || enabled === rule.enabled) return;
  busy.value = true;
  notice.value = null;
  try {
    const reason = await reviewChange({ ...draftOf(rule), enabled }, rule);
    if (reason) notice.value = { tone: "error", text: t(reason) };
  } finally {
    busy.value = false;
  }
}

// ---- the form ---------------------------------------------------------------

const editorOpen = ref(false);
const editor = ref<{
  draft: ForwardingDraft;
  original: Forwarding | null;
} | null>(null);
const editorAttempted = ref(false);
const editorProblem = ref("");
const editorTitle = computed(() =>
  editor.value?.original
    ? t("network.forwarding.editTitle", { name: editor.value.original.name })
    : t("network.forwarding.createTitle"),
);

function openEditor(rule: Forwarding | null): void {
  editor.value = { draft: rule ? draftOf(rule) : newDraft(), original: rule };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
}

// The console's own address: a rule may not listen on it or forward to it.
const management = `127.0.0.1:${
  window.location.port || (window.location.protocol === "https:" ? "443" : "80")
}`;
const takenNames = computed(() =>
  (data.value?.services ?? []).map((service) => service.name),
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
const problemOf = (field: Field) => {
  const key = shownProblems.value[field];
  return key ? t(`network.forwarding.problem.${key}`) : undefined;
};

/**
 * Moving a rule between the loopback and the deployment network clears the
 * addresses that cannot follow: the other side spells them differently.
 */
function setPrivate(on: boolean): void {
  const draft = editor.value?.draft;
  if (!draft || draft.private === on) return;
  draft.private = on;
  if (on) {
    if (loopbackHosts.includes(draft.listenHost as "127.0.0.1"))
      draft.listenHost = "";
    if (loopbackHosts.includes(draft.targetHost as "127.0.0.1"))
      draft.targetHost = "";
  } else {
    if (!loopbackHosts.includes(draft.listenHost as "127.0.0.1"))
      draft.listenHost = "127.0.0.1";
    if (!loopbackHosts.includes(draft.targetHost as "127.0.0.1"))
      draft.targetHost = "127.0.0.1";
    draft.sources = "";
    draft.networkTarget = "";
  }
}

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
  if (Object.keys(found).length > 0) {
    editorProblem.value = "";
    return;
  }
  if (
    state.original &&
    same(payload(state.draft, state.original), state.original.spec)
  ) {
    editorOpen.value = false;
    return;
  }
  busy.value = true;
  try {
    const reason = await reviewChange(state.draft, state.original);
    if (reason) editorProblem.value = t(reason);
    else editorOpen.value = false;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("network.forwarding.title") }}</template>
    <template #description>{{ t("network.forwarding.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor(null)">
        <AppIcon name="plus" />
        {{ t("network.forwarding.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("network.forwarding.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <div class="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
        <div
          role="group"
          :aria-label="t('network.forwarding.filter.label')"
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
            {{ t(`network.forwarding.filter.${choice}`) }}
            <span v-if="choice !== 'all'" class="ml-1 text-xs">{{
              counts[choice]
            }}</span>
          </button>
        </div>
        <div class="relative w-full sm:w-64">
          <label for="forwarding-search" class="sr-only">{{
            t("network.forwarding.search")
          }}</label>
          <AppIcon
            name="search"
            class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
          />
          <AppInput
            id="forwarding-search"
            v-model="search"
            type="search"
            name="forwarding-search"
            :placeholder="t('network.forwarding.search')"
            class="w-full pl-9"
          />
        </div>
      </div>

      <AppTable
        v-if="rows.length"
        :label="t('network.forwarding.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: Row) => row.rule.name"
        :titles="{ name: (row: Row) => row.rule.name }"
        :sortable="['name', 'protocol', 'listen']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="writable"
            type="button"
            class="block max-w-full truncate rounded-control text-left font-medium hover:text-accent-text focus-visible:outline-none"
            :aria-label="`${t('network.forwarding.edit')} ${row.rule.name}`"
            @click="openEditor(row.rule)"
          >
            {{ row.rule.name }}
          </button>
          <span v-else class="block max-w-full truncate font-medium">{{
            row.rule.name
          }}</span>
          <span v-if="row.rule.network" class="block text-xs text-muted">
            {{ t("network.forwarding.privateNetwork") }}
          </span>
          <span class="phone-only mt-1 block text-xs text-muted">
            <span class="font-medium">{{
              row.rule.protocol.toUpperCase()
            }}</span>
            <span class="font-mono"> {{ row.rule.listen }}</span>
            <span aria-hidden="true"> → </span>
            <span class="font-mono">{{ row.rule.target }}</span>
          </span>
        </template>
        <template #cell-protocol="{ row }">{{
          row.rule.protocol.toUpperCase()
        }}</template>
        <template #cell-listen="{ row }">
          <span class="font-mono text-[13px]"
            >{{ parts(row.rule.listen)[0] }}<wbr />{{
              parts(row.rule.listen)[1]
            }}</span
          >
        </template>
        <template #cell-target="{ row }">
          <span class="font-mono text-[13px]"
            >{{ parts(row.rule.target)[0] }}<wbr />{{
              parts(row.rule.target)[1]
            }}</span
          >
        </template>
        <template #cell-status="{ row }">
          <AppStatus :tone="stateOf(row.rule, row.runtime).tone">
            {{ t(`overview.state.${stateOf(row.rule, row.runtime).label}`) }}
          </AppStatus>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.rule.enabled"
            :label="t('network.forwarding.switch', { name: row.rule.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row.rule, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <button
            v-if="writable"
            type="button"
            class="linkbtn"
            @click="openEditor(row.rule)"
          >
            <AppIcon name="pencil" />
            {{ t("network.forwarding.edit") }}
          </button>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        rules.length
          ? t("network.forwarding.emptySearch")
          : t("network.forwarding.empty")
      }}</AppEmptyState>
    </AppCard>

    <!-- create or edit a rule -->
    <AppDialog
      v-model:open="editorOpen"
      :title="editorTitle"
      :description="t('network.forwarding.editorDescription')"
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
          :label="t('network.forwarding.field.name')"
          :hint="t('network.forwarding.hint.name')"
          :error="problemOf('name')"
        >
          <AppInput
            :id="id"
            v-model="editor.draft.name"
            name="forwarding-name"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('network.forwarding.field.protocol')"
        >
          <AppSelect
            :id="id"
            :model-value="editor.draft.protocol"
            :label="t('network.forwarding.field.protocol')"
            fill
            @update:model-value="editor.draft.protocol = $event as Protocol"
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </AppSelect>
        </AppField>
        <!-- The deployment network: rules there name who may connect. -->
        <div class="flex flex-col gap-1">
          <div class="flex items-center gap-3">
            <AppSwitch
              :model-value="editor.draft.private"
              :label="t('network.forwarding.field.private')"
              :disabled="!canConfigurePrivate"
              @update:model-value="setPrivate($event)"
            />
            <span class="text-[13px]">{{
              t("network.forwarding.field.private")
            }}</span>
          </div>
          <p v-if="!canConfigurePrivate" class="text-xs text-muted">
            {{ t("network.forwarding.privateBlocked") }}
          </p>
          <p v-else-if="editor.draft.private" class="text-xs text-muted">
            {{ t("network.forwarding.hint.privateOn") }}
          </p>
        </div>
        <fieldset v-if="editor.draft.private" class="grid gap-4">
          <legend class="sr-only">
            {{ t("network.forwarding.field.private") }}
          </legend>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.sources')"
            :hint="t('network.forwarding.hint.sources')"
            :error="problemOf('sources')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.sources"
              name="forwarding-sources"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.networkTarget')"
            :hint="t('network.forwarding.hint.networkTarget')"
            :error="problemOf('networkTarget')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.networkTarget"
              name="forwarding-network-target"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </fieldset>
        <fieldset class="grid gap-4 sm:grid-cols-2">
          <legend class="sr-only">
            {{ t("network.forwarding.field.listenHost") }}
          </legend>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.listenHost')"
            :error="problemOf('listenHost')"
          >
            <AppInput
              v-if="editor.draft.private"
              :id="id"
              v-model="editor.draft.listenHost"
              name="forwarding-listen-host"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
            <AppSelect
              v-else
              :id="id"
              v-model="editor.draft.listenHost"
              :label="t('network.forwarding.field.listenHost')"
              fill
            >
              <option v-for="host in loopbackHosts" :key="host" :value="host">
                {{ host }}
              </option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.listenPort')"
            :error="problemOf('listenPort')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.listenPort"
              name="forwarding-listen-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </fieldset>
        <fieldset class="grid gap-4 sm:grid-cols-2">
          <legend class="sr-only">
            {{ t("network.forwarding.field.targetHost") }}
          </legend>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.targetHost')"
            :error="problemOf('targetHost')"
          >
            <AppInput
              v-if="editor.draft.private"
              :id="id"
              v-model="editor.draft.targetHost"
              name="forwarding-target-host"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
            <AppSelect
              v-else
              :id="id"
              v-model="editor.draft.targetHost"
              :label="t('network.forwarding.field.targetHost')"
              fill
            >
              <option v-for="host in loopbackHosts" :key="host" :value="host">
                {{ host }}
              </option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.forwarding.field.targetPort')"
            :error="problemOf('targetPort')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.targetPort"
              name="forwarding-target-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </fieldset>
        <fieldset class="grid gap-4 sm:grid-cols-2">
          <legend class="mb-2 text-[13px] font-medium text-muted">
            {{ t("network.forwarding.field.limits") }}
            <span class="font-normal">{{
              t("network.forwarding.hint.limits")
            }}</span>
          </legend>
          <template v-if="editor.draft.protocol === 'tcp'">
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.forwarding.field.maxConnections')"
              :hint="
                t('network.forwarding.hint.maxConnections', {
                  default: defaultLimits.tcp.maxConnections,
                })
              "
              :error="problemOf('maxConnections')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.maxConnections"
                name="forwarding-max-connections"
                inputmode="numeric"
                autocomplete="off"
                :placeholder="String(defaultLimits.tcp.maxConnections)"
                class="tnum"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.forwarding.field.idleSeconds')"
              :hint="
                t('network.forwarding.hint.idleSeconds', {
                  default: defaultLimits.tcp.idleSeconds,
                })
              "
              :error="problemOf('idleSeconds')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.idleSeconds"
                name="forwarding-idle-seconds"
                inputmode="numeric"
                autocomplete="off"
                :placeholder="String(defaultLimits.tcp.idleSeconds)"
                class="tnum"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </template>
          <template v-else>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.forwarding.field.idleSeconds')"
              :hint="
                t('network.forwarding.hint.idleSeconds', {
                  default: defaultLimits.udp.idleSeconds,
                })
              "
              :error="problemOf('idleSeconds')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.idleSeconds"
                name="forwarding-idle-seconds"
                inputmode="numeric"
                autocomplete="off"
                :placeholder="String(defaultLimits.udp.idleSeconds)"
                class="tnum"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('network.forwarding.field.maxSessions')"
              :hint="
                t('network.forwarding.hint.maxSessions', {
                  default: defaultLimits.udp.maxSessions,
                })
              "
              :error="problemOf('maxSessions')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.maxSessions"
                name="forwarding-max-sessions"
                inputmode="numeric"
                autocomplete="off"
                :placeholder="String(defaultLimits.udp.maxSessions)"
                class="tnum"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </template>
        </fieldset>
        <AppCheckbox v-model="editor.draft.enabled" name="forwarding-enabled">
          {{ t("network.forwarding.field.enabled") }}
        </AppCheckbox>
        <AppAlert v-if="editor.original?.network" tone="notice">
          {{ t("network.forwarding.privateNetworkHint") }}
        </AppAlert>
        <p v-if="problemOf('form')" role="alert" class="text-[13px] text-bad">
          {{ problemOf("form") }}
        </p>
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

    <!-- the one step before a change is applied -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="reviewTitle"
      :description="reviewBody"
      :changes="review?.list ?? []"
      :labels="changeLabels"
      :values="changeValues"
      :busy="busy"
      :problem="reviewProblem"
      @apply="applyReview"
      @update:open="!$event && dismissReview()"
    />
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
/* On a phone the route moves under the name and its columns step aside. */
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
