<script setup lang="ts">
import { computed, ref } from "vue";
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
import AppTextarea from "../../components/ui/AppTextarea.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { serviceState } from "../overview/model";
import {
  cancelService,
  executeService,
  previewService,
  serviceProblem,
  type ServicePlan,
} from "../services/model";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  advancedProblems,
  discardAuthStage,
  newAuthUser,
  parseAdvanced,
  previewWithAuthStage,
  stageAuthUsers,
  type AdvancedDraft,
} from "./web/advanced/model";
import {
  changes,
  draftOf,
  draftProblems,
  newSiteDraft,
  parseWebService,
  payload,
  webServices,
  type Field,
  type SiteAction,
  type SiteDraft,
  type WebService,
} from "./web/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);

const rules = computed(() => {
  const runtime = data.value?.runtime ?? {};
  const diagnostics = data.value?.httpDiagnostics ?? {};
  return webServices({
    services: data.value?.services ?? [],
  }).map((site) => ({
    site,
    runtime: runtime[site.name] ?? "",
    diagnostic: diagnostics[site.name],
  }));
});

// A site is where its configuration says it should be, or it needs a look.
const filters = ["all", "running", "off", "attention"] as const;
type Filter = (typeof filters)[number];
const filter = ref<Filter>("all");
const search = ref("");

const inFilter = (site: WebService, runtime: string, chosen: Filter) => {
  const state = serviceState({
    name: site.name,
    kind: site.kind,
    enabled: site.enabled,
    runtime,
    needsAttention: site.enabled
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
    ({ site, runtime }) =>
      inFilter(site, runtime, filter.value) &&
      (!words ||
        [site.name, site.listen, site.target, site.httpHost].some((value) =>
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
  for (const { site, runtime } of rules.value) {
    for (const chosen of filters)
      if (inFilter(site, runtime, chosen)) found[chosen] += 1;
  }
  return found;
});

const stateOf = (site: WebService, runtime: string) =>
  serviceState({
    name: site.name,
    kind: site.kind,
    enabled: site.enabled,
    runtime,
    needsAttention: site.enabled
      ? runtime !== "listening"
      : runtime !== "stopped" && runtime !== "",
  });

// The last thing the front end saw of this service's traffic.
const diagText = (diagnostic?: {
  code?: string;
  status?: number;
  requests?: number;
  rejected?: number;
  failures?: number;
}): { tone: "ok" | "muted" | "warn" | "bad"; text: string } => {
  if (!diagnostic)
    return { tone: "muted", text: t("sites.web.diag.no_traffic") };
  const code = diagnostic.code || "no_traffic";
  const key = `sites.web.diag.${code}`;
  const translated = t(key, code);
  const tone =
    code.startsWith("upstream_") || diagnostic.failures
      ? ("bad" as const)
      : code === "no_traffic" || code === "stopped"
        ? ("muted" as const)
        : ("warn" as const);
  return { tone, text: translated };
};

const columns = computed<Column[]>(() => [
  { key: "name", label: t("sites.web.column.name"), truncate: true },
  {
    key: "host",
    label: t("sites.web.column.host"),
    width: "190px",
    phone: false,
  },
  {
    key: "route",
    label: t("sites.web.column.route"),
    width: "210px",
    phone: false,
  },
  { key: "state", label: t("sites.web.column.state"), width: "130px" },
  { key: "enabled", label: t("sites.web.column.enabled"), width: "100px" },
  {
    key: "actions",
    label: t("sites.web.column.actions"),
    width: "100px",
    phone: false,
  },
]);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the review ---------------------------------------------------------------

const review = ref<{
  plan: ServicePlan;
  name: string;
  kind: "create" | "edit";
  /** The credential stage the plan was bound to; dropped once the change ends. */
  stageId?: string;
} | null>(null);
const reviewProblem = ref("");
const reviewChanges = ref<{ field: string; before: string; after: string }[]>(
  [],
);

async function reviewChange(
  draft: SiteDraft,
  original: WebService | null,
  advanced?: AdvancedDraft,
): Promise<string> {
  try {
    const spec = payload(draft, original ?? undefined, advanced);
    // An enabled service that checks credentials needs them staged first; the
    // plan is then bound to that stage. A disabled one keeps its policy
    // without credentials, so the plain review still answers.
    if (advanced?.auth.enabled && draft.enabled) {
      const users = advanced.auth.users.filter(
        (u) => u.username.trim() && u.password,
      );
      const stageId = await stageAuthUsers(draft.name, users);
      try {
        return await reviewPlan(
          await previewWithAuthStage(spec, stageId),
          stageId,
        );
      } catch (e) {
        await discardAuthStage(stageId).catch(() => undefined);
        return serviceProblem(e);
      }
    }
    return await reviewPlan(await previewService(spec));
  } catch (e) {
    return serviceProblem(e);
  }
}

async function reviewPlan(
  plan: ServicePlan,
  stageId?: string,
): Promise<string> {
  const after = parseWebService(plan.after);
  const before = plan.before ? parseWebService(plan.before) : null;
  reviewChanges.value = changes(before, after).map((change) => ({
    field: t(`sites.web.change.${change.field}`, change.field),
    before: changeText(change.field, change.before),
    after: changeText(change.field, change.after),
  }));
  review.value = {
    plan,
    kind: before ? "edit" : "create",
    name: after.name,
    ...(stageId ? { stageId } : {}),
  };
  return "";
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executeService(current.plan);
    review.value = null;
    if (current.stageId)
      void discardAuthStage(current.stageId).catch(() => undefined);
    notice.value = {
      tone: "notice",
      text: t("sites.web.result.applied"),
    };
    if (job.status === "unknown")
      notice.value = { tone: "notice", text: t("sites.web.result.unknown") };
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
  if (current.stageId)
    void discardAuthStage(current.stageId).catch(() => undefined);
  if (!busy.value) void cancelService(current.plan.id).catch(() => undefined);
}

async function toggle(site: WebService, enabled: boolean): Promise<void> {
  if (busy.value || enabled === site.enabled) return;
  // Turning credentials on needs the users typed in the editor first.
  if (enabled && site.spec.httpAuth) {
    notice.value = { tone: "error", text: t("sites.web.authNeedsEditor") };
    return;
  }
  busy.value = true;
  notice.value = null;
  try {
    const reason = await reviewChange({ ...draftOf(site), enabled }, site);
    if (reason) notice.value = { tone: "error", text: t(reason) };
  } finally {
    busy.value = false;
  }
}

// ---- the editor ---------------------------------------------------------------

const editorOpen = ref(false);
const editor = ref<{
  draft: SiteDraft;
  advanced: AdvancedDraft;
  original: WebService | null;
} | null>(null);
const editorAttempted = ref(false);
const editorProblem = ref("");
const editorTitle = computed(() =>
  editor.value?.original
    ? t("sites.web.editTitle", { name: editor.value.original.name })
    : t("sites.web.createTitle"),
);

function openEditor(site: WebService | null): void {
  editor.value = {
    draft: site ? draftOf(site) : newSiteDraft(),
    advanced: parseAdvanced((site?.spec ?? { name: "" }) as never),
    original: site,
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  editorOpen.value = true;
}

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
function addAuthUser(): void {
  const users = editor.value?.advanced.auth.users;
  if (users && users.length < 8) users.push(newAuthUser());
}

function removeAuthUser(at: number): void {
  const users = editor.value?.advanced.auth.users;
  if (users && users.length > 1) users.splice(at, 1);
}

function toggleCorsMethod(method: string, checked: boolean): void {
  if (!editor.value) return;
  const set = new Set(editor.value.advanced.cors.methods);
  if (checked) set.add(method);
  else set.delete(method);
  editor.value.advanced.cors.methods = [...set];
}

const problemOf = (field: Field) => {
  const key = shownProblems.value[field];
  return key ? t(`sites.web.problem.${key}`) : undefined;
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
    const advancedFound = advancedProblems(state.advanced);
    if (Object.keys(advancedFound).length > 0) {
      editorProblem.value = Object.values(advancedFound)
        .map((key) => t(`sites.web.advProblem.${key}`, key))
        .join(" ");
      return;
    }
    const reason = await reviewChange(
      state.draft,
      state.original,
      state.advanced,
    );
    if (reason) editorProblem.value = t(reason);
    else editorOpen.value = false;
  } finally {
    busy.value = false;
  }
}

const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("sites.web.change.name"),
  kind: t("sites.web.change.kind"),
  listen: t("sites.web.change.listen"),
  target: t("sites.web.change.target"),
  action: t("sites.web.change.action"),
  httpHost: t("sites.web.change.httpHost"),
  pathPrefix: t("sites.web.change.pathPrefix"),
  upstreamTLS: t("sites.web.change.upstreamTLS"),
  webSocket: t("sites.web.change.webSocket"),
  redirect: t("sites.web.change.redirect"),
  text: t("sites.web.change.text"),
  site: t("sites.web.change.site"),
  plaintext: t("sites.web.change.plaintext"),
  enabled: t("sites.web.change.enabled"),
}));
/** A change's raw value, in the words its own field uses. */
function changeText(field: string, value: string): string {
  if (value === "") return "";
  switch (field) {
    case "enabled":
      return value === "on"
        ? t("sites.web.change.on")
        : t("sites.web.change.off");
    case "kind":
      return t(`sites.web.kind.${value}`);
    case "action":
      return t(`sites.web.action.${value}`);
    case "plaintext":
      return t(`sites.web.plaintext.${value}`);
    default:
      return value;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("sites.web.title") }}</template>
    <template #description>{{ t("sites.web.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor(null)">
        <AppIcon name="plus" />
        {{ t("sites.web.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("sites.web.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <div class="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
        <div
          role="group"
          :aria-label="t('sites.web.filter.label')"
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
            {{ t(`sites.web.filter.${choice}`) }}
            <span v-if="choice !== 'all'" class="ml-1 text-xs">{{
              counts[choice]
            }}</span>
          </button>
        </div>
        <div class="relative w-full sm:w-64">
          <label for="site-search" class="sr-only">{{
            t("sites.web.search")
          }}</label>
          <AppIcon
            name="search"
            class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
          />
          <AppInput
            id="site-search"
            v-model="search"
            type="search"
            name="site-search"
            :placeholder="t('sites.web.search')"
            class="w-full pl-9"
          />
        </div>
      </div>

      <AppTable
        v-if="rows.length"
        :label="t('sites.web.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: (typeof rows)[number]) => row.site.name"
        :titles="{ name: (row: (typeof rows)[number]) => row.site.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <button
            v-if="writable"
            type="button"
            class="block max-w-full truncate rounded-control text-left font-medium hover:text-accent-text focus-visible:outline-none"
            :aria-label="`${t('sites.web.edit')} ${row.site.name}`"
            @click="openEditor(row.site)"
          >
            {{ row.site.name }}
          </button>
          <span v-else class="block max-w-full truncate font-medium">{{
            row.site.name
          }}</span>
          <span class="block text-xs text-muted">{{
            row.site.kind === "static"
              ? t("sites.web.kind.static")
              : t(`sites.web.action.${row.site.action}`)
          }}</span>
          <span
            v-if="row.site.advanced.length"
            class="block text-xs text-muted"
          >
            {{ t("sites.web.preserved") }}:
            {{ row.site.advanced.join("、") }}
          </span>
          <span class="phone-only mt-1 text-xs text-muted">
            <span class="whitespace-nowrap font-mono">{{
              row.site.listen
            }}</span>
            <span v-if="row.site.target" aria-hidden="true"> → </span>
            <span class="whitespace-nowrap font-mono">{{
              row.site.target
            }}</span>
          </span>
        </template>
        <template #cell-host="{ row }">
          <span class="font-mono text-[13px]">{{
            row.site.httpHost || "—"
          }}</span>
        </template>
        <template #cell-route="{ row }">
          <span class="font-mono text-[13px]">{{
            row.site.kind === "static"
              ? `${t("sites.web.kind.static")} · ${row.site.site}`
              : row.site.action === "text"
                ? t("sites.web.action.text")
                : row.site.target
          }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row.site, row.runtime).tone">
            {{ t(`overview.state.${stateOf(row.site, row.runtime).label}`) }}
          </AppStatus>
          <span class="block text-xs text-muted">{{
            diagText(row.diagnostic).text
          }}</span>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.site.enabled"
            :label="t('sites.web.switch', { name: row.site.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row.site, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <button
            v-if="writable"
            type="button"
            class="linkbtn"
            @click="openEditor(row.site)"
          >
            <AppIcon name="pencil" />
            {{ t("sites.web.edit") }}
          </button>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        rules.length ? t("sites.web.emptySearch") : t("sites.web.empty")
      }}</AppEmptyState>
    </AppCard>

    <!-- create or edit a site -->
    <AppDialog
      v-model:open="editorOpen"
      :title="editorTitle"
      :description="t('sites.web.editorDescription')"
      :close="t('common.cancel')"
      size="lg"
      :busy="busy"
      @update:open="!$event && (editor = null)"
    >
      <form
        v-if="editor"
        class="grid gap-4"
        novalidate
        @submit.prevent="submitEditor"
      >
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.name')"
            :error="problemOf('name')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.name"
              name="site-name"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.listenPort')"
            :error="problemOf('listenPort')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.listenPort"
              name="site-listen-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <AppField v-slot="{ id }" :label="t('sites.web.field.kind')">
          <AppSelect
            :id="id"
            :model-value="editor.draft.kind"
            :label="t('sites.web.field.kind')"
            fill
            :disabled="!!editor.original"
            @update:model-value="
              editor.draft.kind = $event as 'http' | 'static'
            "
          >
            <option value="http">{{ t("sites.web.kind.http") }}</option>
            <option value="static">{{ t("sites.web.kind.static") }}</option>
          </AppSelect>
        </AppField>
        <template v-if="editor.draft.kind === 'http'">
          <AppField v-slot="{ id }" :label="t('sites.web.field.action')">
            <AppSelect
              :id="id"
              :model-value="editor.draft.action"
              :label="t('sites.web.field.action')"
              fill
              @update:model-value="editor.draft.action = $event as SiteAction"
            >
              <option value="proxy">{{ t("sites.web.action.proxy") }}</option>
              <option value="redirect">
                {{ t("sites.web.action.redirect") }}
              </option>
              <option value="text">{{ t("sites.web.action.text") }}</option>
            </AppSelect>
          </AppField>
        </template>

        <!-- proxy: the upstream and its transport -->
        <template
          v-if="editor.draft.kind === 'http' && editor.draft.action === 'proxy'"
        >
          <fieldset class="grid gap-4 sm:grid-cols-2">
            <legend class="sr-only">{{ t("sites.web.field.target") }}</legend>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('sites.web.field.targetHost')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.targetHost"
                name="site-target-host"
                autocomplete="off"
                autocapitalize="off"
                :spellcheck="false"
                class="font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('sites.web.field.targetPort')"
              :error="problemOf('targetPort')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.targetPort"
                name="site-target-port"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </fieldset>
          <div class="grid gap-4 sm:grid-cols-2">
            <AppField
              v-slot="{ id }"
              :label="t('sites.web.field.upstreamScheme')"
            >
              <AppSelect
                :id="id"
                v-model="editor.draft.upstreamScheme"
                name="site-upstream-scheme"
                :label="t('sites.web.field.upstreamScheme')"
                fill
              >
                <option value="http">http</option>
                <option value="https">https</option>
              </AppSelect>
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('sites.web.field.tlsServerName')"
              :error="problemOf('tlsServerName')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.tlsServerName"
                name="site-tls-server-name"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
                :disabled="editor.draft.upstreamScheme !== 'https'"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </div>
          <AppField
            v-if="editor.draft.upstreamScheme === 'https'"
            v-slot="{ id }"
            :label="t('sites.web.field.tlsRootPEM')"
            :hint="t('sites.web.hint.tlsRootPEM')"
          >
            <AppTextarea
              :id="id"
              v-model="editor.draft.tlsRootPEM"
              name="site-tls-roots"
              class="font-mono text-xs"
              :rows="4"
            />
          </AppField>
          <div class="grid gap-4 sm:grid-cols-2">
            <AppField
              v-slot="{ id }"
              :label="t('sites.web.field.forwardHeaders')"
            >
              <AppSelect
                :id="id"
                v-model="editor.draft.forwardHeaders"
                name="site-forward-headers"
                :label="t('sites.web.field.forwardHeaders')"
                fill
              >
                <option value="strip">
                  {{ t("sites.web.forwardHeaders.strip") }}
                </option>
                <option value="socket-v1">
                  {{ t("sites.web.forwardHeaders.socket") }}
                </option>
              </AppSelect>
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('sites.web.field.wsSeconds')"
              :hint="t('sites.web.hint.wsSeconds')"
              :error="problemOf('wsSeconds')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.webSocketMaxSeconds"
                name="site-ws-seconds"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </div>
          <div class="flex flex-col gap-1">
            <div class="flex items-center gap-3">
              <AppCheckbox v-model="editor.draft.webSocket">
                {{ t("sites.web.field.webSocket") }}
              </AppCheckbox>
            </div>
            <div class="flex items-center gap-3">
              <AppCheckbox v-model="editor.draft.preserveHost">
                {{ t("sites.web.field.preserveHost") }}
              </AppCheckbox>
            </div>
          </div>
        </template>

        <!-- redirect -->
        <template
          v-if="
            editor.draft.kind === 'http' && editor.draft.action === 'redirect'
          "
        >
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.redirectURL')"
            :hint="t('sites.web.hint.redirectURL')"
            :error="problemOf('redirectURL')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.redirectURL"
              name="site-redirect-url"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <div class="grid gap-4 sm:grid-cols-2">
            <AppField
              v-slot="{ id }"
              :label="t('sites.web.field.redirectStatus')"
            >
              <AppSelect
                :id="id"
                :model-value="String(editor.draft.redirectStatus)"
                name="site-redirect-status"
                :label="t('sites.web.field.redirectStatus')"
                fill
                @update:model-value="
                  editor.draft.redirectStatus = Number($event)
                "
              >
                <option
                  v-for="s in [301, 302, 303, 307, 308]"
                  :key="s"
                  :value="s"
                >
                  {{ s }}
                </option>
              </AppSelect>
            </AppField>
            <AppField
              v-slot="{ id }"
              :label="t('sites.web.field.redirectQuery')"
            >
              <AppSelect
                :id="id"
                v-model="editor.draft.redirectQuery"
                name="site-redirect-query"
                :label="t('sites.web.field.redirectQuery')"
                fill
              >
                <option value="drop">{{ t("sites.web.query.drop") }}</option>
                <option value="preserve">
                  {{ t("sites.web.query.preserve") }}
                </option>
              </AppSelect>
            </AppField>
          </div>
          <fieldset class="grid gap-4 sm:grid-cols-2">
            <legend class="sr-only">
              {{ t("sites.web.hint.redirectTarget") }}
            </legend>
            <AppField v-slot="{ id }" :label="t('sites.web.field.targetHost')">
              <AppInput
                :id="id"
                v-model="editor.draft.targetHost"
                name="site-redirect-host"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField
              v-slot="{ id, describedBy, invalid }"
              :label="t('sites.web.field.targetPort')"
              :error="problemOf('targetPort')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.targetPort"
                name="site-redirect-port"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
                :described-by="describedBy"
                :invalid="invalid"
              />
            </AppField>
          </fieldset>
        </template>

        <!-- text reply -->
        <template
          v-if="editor.draft.kind === 'http' && editor.draft.action === 'text'"
        >
          <AppField v-slot="{ id }" :label="t('sites.web.field.textStatus')">
            <AppSelect
              :id="id"
              :model-value="String(editor.draft.textStatus)"
              name="site-text-status"
              :label="t('sites.web.field.textStatus')"
              fill
              @update:model-value="editor.draft.textStatus = Number($event)"
            >
              <option
                v-for="s in [200, 400, 403, 404, 410, 429, 500, 502, 503, 504]"
                :key="s"
                :value="s"
              >
                {{ s }}
              </option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.textBody')"
            :hint="t('sites.web.hint.textBody')"
            :error="problemOf('textBody')"
          >
            <AppTextarea
              :id="id"
              v-model="editor.draft.textBody"
              name="site-text-body"
              class="font-mono text-xs"
              :rows="6"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </template>

        <!-- static site -->
        <AppField
          v-if="editor.draft.kind === 'static'"
          v-slot="{ id, describedBy, invalid }"
          :label="t('sites.web.field.site')"
          :hint="t('sites.web.hint.site')"
          :error="problemOf('site')"
        >
          <AppInput
            :id="id"
            v-model="editor.draft.site"
            name="site-id"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            class="font-mono"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>

        <!-- the static site's own policy -->
        <template v-if="editor.draft.kind === 'static'">
          <AppCheckbox v-model="editor.draft.staticPolicy.on">
            {{ t("sites.web.staticPolicy.on") }}
          </AppCheckbox>
          <div v-if="editor.draft.staticPolicy.on" class="grid gap-3 pl-1">
            <AppField
              v-slot="{ id }"
              :label="t('sites.web.staticPolicy.indexFiles')"
              :hint="t('sites.web.staticPolicy.indexHint')"
              :error="problemOf('staticPolicy')"
            >
              <AppInput
                :id="id"
                v-model="editor.draft.staticPolicy.indexFiles"
                name="static-index-files"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <div class="grid gap-3 sm:grid-cols-2">
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.staticPolicy.notFound')"
                :hint="t('sites.web.staticPolicy.notFoundHint')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.draft.staticPolicy.notFoundFile"
                  name="static-not-found"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.staticPolicy.spa')"
                :hint="t('sites.web.staticPolicy.spaHint')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.draft.staticPolicy.spaFallback"
                  name="static-spa"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
            </div>
            <p v-if="problemOf('staticPolicy')" class="text-[13px] text-bad">
              {{ t("sites.web.problem.static_policy_invalid") }}
            </p>
            <AppCheckbox v-model="editor.draft.staticPolicy.directoryListing">
              {{ t("sites.web.staticPolicy.listing") }}
            </AppCheckbox>
            <AppField :label="t('sites.web.staticPolicy.cacheMode')">
              <AppSelect
                v-model="editor.draft.staticPolicy.cacheMode"
                name="static-cache-mode"
                :label="t('sites.web.staticPolicy.cacheMode')"
                fill
              >
                <option value="revalidate">
                  {{ t("sites.web.staticPolicy.cacheRevalidate") }}
                </option>
                <option value="no-store">
                  {{ t("sites.web.staticPolicy.cacheNoStore") }}
                </option>
              </AppSelect>
            </AppField>
          </div>
        </template>

        <!-- the response headers an http service adds -->
        <template
          v-if="
            editor.draft.kind === 'http' &&
            (editor.draft.action === 'proxy' || editor.draft.action === 'text')
          "
        >
          <div class="flex items-center justify-between gap-2">
            <p class="text-[13px] font-medium">
              {{ t("sites.web.headers.title") }}
            </p>
            <AppButton
              size="sm"
              :disabled="editor.draft.responseHeaders.length >= 8"
              @click="
                editor.draft.responseHeaders.push({ name: '', value: '' })
              "
            >
              {{ t("sites.web.headers.add") }}
            </AppButton>
          </div>
          <div
            v-for="(row, index) in editor.draft.responseHeaders"
            :key="index"
            class="grid items-start gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)_auto]"
          >
            <AppInput
              v-model="row.name"
              :name="`header-name-${index}`"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :placeholder="t('sites.web.headers.namePlaceholder')"
            />
            <AppInput
              v-model="row.value"
              :name="`header-value-${index}`"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :placeholder="t('sites.web.headers.valuePlaceholder')"
            />
            <AppButton
              size="sm"
              class="sm:self-start"
              @click="editor.draft.responseHeaders.splice(index, 1)"
            >
              {{ t("sites.web.headers.remove") }}
            </AppButton>
          </div>
          <p
            class="text-xs text-muted"
            :class="problemOf('responseHeaders') && 'text-bad'"
          >
            {{
              problemOf("responseHeaders")
                ? t("sites.web.problem.invalid_response_header_policy")
                : t("sites.web.headers.hint")
            }}
          </p>
        </template>

        <!-- host routing, shared by every shape -->
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.httpHost')"
            :hint="t('sites.web.hint.httpHost')"
            :error="problemOf('httpHost')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.httpHost"
              name="site-http-host"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.web.field.pathPrefix')"
            :error="problemOf('pathPrefix')"
          >
            <AppInput
              :id="id"
              v-model="editor.draft.pathPrefix"
              name="site-path-prefix"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <div class="flex items-center gap-3">
          <AppCheckbox v-model="editor.draft.stripPrefix">
            {{ t("sites.web.field.stripPrefix") }}
          </AppCheckbox>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField v-slot="{ id }" :label="t('sites.web.field.plaintext')">
            <AppSelect
              :id="id"
              v-model="editor.draft.plaintextMode"
              name="site-plaintext"
              :label="t('sites.web.field.plaintext')"
              fill
            >
              <option value="">{{ t("sites.web.plaintext.none") }}</option>
              <option value="inherit">
                {{ t("sites.web.plaintext.inherit") }}
              </option>
              <option value="redirect">
                {{ t("sites.web.plaintext.redirect") }}
              </option>
              <option value="deny">{{ t("sites.web.plaintext.deny") }}</option>
            </AppSelect>
          </AppField>
          <AppField
            v-if="
              editor.draft.plaintextMode &&
              editor.draft.plaintextMode !== 'deny'
            "
            v-slot="{ id }"
            :label="t('sites.web.field.plaintextQuery')"
          >
            <AppSelect
              :id="id"
              v-model="editor.draft.plaintextQuery"
              name="site-plaintext-query"
              :label="t('sites.web.field.plaintextQuery')"
              fill
            >
              <option value="preserve">
                {{ t("sites.web.query.preserve") }}
              </option>
              <option value="drop">{{ t("sites.web.query.drop") }}</option>
            </AppSelect>
          </AppField>
        </div>
        <p v-if="editor.original?.advanced.length" class="text-xs text-muted">
          {{ t("sites.web.preservedHint") }}
          {{ editor.original.advanced.join("、") }}
        </p>
        <!-- Advanced: CORS, transfer, backend pool, DNS, business auth -->
        <details class="rounded-card border border-hair px-4 py-3">
          <summary class="text-[13px] font-medium cursor-pointer">
            {{ t("sites.web.advanced.title") }}
          </summary>
          <div class="grid gap-5 pt-4">
            <!-- cross-origin requests -->
            <AppCheckbox v-model="editor.advanced.cors.enabled">
              {{ t("sites.web.advanced.corsOn") }}
            </AppCheckbox>
            <div v-if="editor.advanced.cors.enabled" class="grid gap-3 pl-1">
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.corsOrigins')"
                :hint="t('sites.web.advanced.corsOriginsHint')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.cors.origins"
                  name="adv-cors-origins"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.corsRequest')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.cors.requestHeaders"
                  name="adv-cors-request"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.corsExpose')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.cors.exposeHeaders"
                  name="adv-cors-expose"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField :label="t('sites.web.advanced.corsMethods')">
                <div class="flex flex-wrap gap-3">
                  <AppCheckbox
                    v-for="m in [
                      'GET',
                      'HEAD',
                      'POST',
                      'PUT',
                      'PATCH',
                      'DELETE',
                      'OPTIONS',
                    ]"
                    :key="m"
                    :model-value="
                      editor?.advanced?.cors?.methods?.includes(m) ?? false
                    "
                    @update:model-value="toggleCorsMethod(m, $event)"
                  >
                    {{ m }}
                  </AppCheckbox>
                </div>
              </AppField>
            </div>

            <!-- how long one transfer may take -->
            <div class="grid gap-3 sm:grid-cols-3 sm:gap-3">
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.transfer')"
                :hint="t('sites.web.advanced.transferHint')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.transfer.totalSeconds"
                  name="adv-transfer-total"
                  inputmode="numeric"
                  autocomplete="off"
                  class="tnum font-mono"
                  :placeholder="t('sites.web.advanced.transferHint')"
                />
              </AppField>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.transferUpload')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.transfer.uploadSeconds"
                  name="adv-transfer-upload"
                  inputmode="numeric"
                  autocomplete="off"
                  class="tnum font-mono"
                />
              </AppField>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.transferHeader')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.transfer.responseHeaderSeconds"
                  name="adv-transfer-header"
                  inputmode="numeric"
                  autocomplete="off"
                  class="tnum font-mono"
                />
              </AppField>
            </div>

            <!-- several targets behind one listen -->
            <AppCheckbox v-model="editor.advanced.pool.enabled">
              {{ t("sites.web.advanced.poolOn") }}
            </AppCheckbox>
            <div v-if="editor.advanced.pool.enabled" class="grid gap-3 pl-1">
              <div class="grid gap-3 sm:grid-cols-2 sm:gap-3">
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.poolMode')"
                >
                  <AppSelect
                    :id="id"
                    v-model="editor.advanced.pool.mode"
                    name="adv-pool-mode"
                    :label="t('sites.web.advanced.poolMode')"
                    fill
                  >
                    <option value="primary">
                      {{ t("sites.web.advanced.poolPrimary") }}
                    </option>
                    <option value="priority">
                      {{ t("sites.web.advanced.poolPriority") }}
                    </option>
                    <option value="round-robin">
                      {{ t("sites.web.advanced.poolRoundRobin") }}
                    </option>
                  </AppSelect>
                </AppField>
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.poolHealth')"
                >
                  <AppInput
                    :id="id"
                    v-model="editor.advanced.pool.healthPath"
                    name="adv-pool-health"
                    autocomplete="off"
                    :spellcheck="false"
                    class="font-mono"
                  />
                </AppField>
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.poolInterval')"
                >
                  <AppInput
                    :id="id"
                    v-model="editor.advanced.pool.intervalSeconds"
                    name="adv-pool-interval"
                    inputmode="numeric"
                    autocomplete="off"
                    class="tnum font-mono"
                  />
                </AppField>
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.poolTimeout')"
                >
                  <AppInput
                    :id="id"
                    v-model="editor.advanced.pool.timeoutMillis"
                    name="adv-pool-timeout"
                    inputmode="numeric"
                    autocomplete="off"
                    class="tnum font-mono"
                  />
                </AppField>
              </div>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.poolTargets')"
                :hint="t('sites.web.advanced.poolTargetsHint')"
              >
                <AppTextarea
                  :id="id"
                  v-model="editor.advanced.pool.targets"
                  name="adv-pool-targets"
                  :rows="3"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
            </div>

            <!-- the resolver the target's name is looked up with -->
            <div class="grid gap-3 sm:grid-cols-2 sm:gap-3">
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.dnsResolver')"
                :hint="t('sites.web.advanced.dnsHint')"
              >
                <AppInput
                  :id="id"
                  v-model="editor.advanced.dns.resolver"
                  name="adv-dns-resolver"
                  autocomplete="off"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <AppField
                v-if="editor.advanced.dns.resolver"
                v-slot="{ id }"
                :label="t('sites.web.advanced.dnsFamily')"
              >
                <AppSelect
                  :id="id"
                  v-model="editor.advanced.dns.family"
                  name="adv-dns-family"
                  :label="t('sites.web.advanced.dnsFamily')"
                  fill
                >
                  <option value="">
                    {{ t("sites.web.advanced.dnsAuto") }}
                  </option>
                  <option value="ipv4">
                    {{ t("sites.web.advanced.dnsIPv4") }}
                  </option>
                  <option value="ipv6">
                    {{ t("sites.web.advanced.dnsIPv6") }}
                  </option>
                  <option value="dual">
                    {{ t("sites.web.advanced.dnsDual") }}
                  </option>
                </AppSelect>
              </AppField>
            </div>

            <!-- the service's own users, checked before the route answers -->
            <AppCheckbox v-model="editor.advanced.auth.enabled">
              {{ t("sites.web.advanced.authOn") }}
            </AppCheckbox>
            <div v-if="editor.advanced.auth.enabled" class="grid gap-3 pl-1">
              <div class="grid gap-3 sm:grid-cols-2 sm:gap-3">
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.authMode')"
                >
                  <AppSelect
                    :id="id"
                    v-model="editor.advanced.auth.mode"
                    name="adv-auth-mode"
                    :label="t('sites.web.advanced.authMode')"
                    fill
                  >
                    <option value="basic">
                      {{ t("sites.web.advanced.authBasic") }}
                    </option>
                    <option value="session">
                      {{ t("sites.web.advanced.authSession") }}
                    </option>
                  </AppSelect>
                </AppField>
              </div>
              <AppField
                v-slot="{ id }"
                :label="t('sites.web.advanced.authExcluded')"
                :hint="t('sites.web.advanced.authExcludedHint')"
              >
                <AppTextarea
                  :id="id"
                  v-model="editor.advanced.auth.excludedPaths"
                  name="adv-auth-excluded"
                  :rows="2"
                  :spellcheck="false"
                  class="font-mono"
                />
              </AppField>
              <p class="text-[13px] font-medium">
                {{ t("sites.web.advanced.authUsers") }}
              </p>
              <div
                v-for="(user, index) in editor.advanced.auth.users"
                :key="index"
                class="grid items-start gap-2 sm:grid-cols-[1fr_1fr_auto]"
              >
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.authUsername')"
                >
                  <AppInput
                    :id="id"
                    v-model="user.username"
                    :name="`adv-auth-user-${index}`"
                    autocomplete="off"
                    :spellcheck="false"
                  />
                </AppField>
                <AppField
                  v-slot="{ id }"
                  :label="t('sites.web.advanced.authPassword')"
                >
                  <AppInput
                    :id="id"
                    v-model="user.password"
                    :name="`adv-auth-pass-${index}`"
                    type="password"
                    autocomplete="new-password"
                  />
                </AppField>
                <AppButton
                  class="sm:self-end"
                  size="sm"
                  :disabled="editor.advanced.auth.users.length <= 1"
                  @click="removeAuthUser(index)"
                >
                  {{ t("sites.web.advanced.authRemoveUser") }}
                </AppButton>
              </div>
              <div>
                <AppButton
                  size="sm"
                  :disabled="editor.advanced.auth.users.length >= 8"
                  @click="addAuthUser"
                >
                  {{ t("sites.web.advanced.authAddUser") }}
                </AppButton>
              </div>
              <p class="text-xs text-muted">
                {{ t("sites.web.advanced.authNote") }}
              </p>
            </div>
          </div>
        </details>
        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <div class="mt-1 flex items-center justify-between gap-2">
          <div class="flex items-center gap-3">
            <AppCheckbox v-model="editor.draft.enabled">
              {{ t("sites.web.field.enabled") }}
            </AppCheckbox>
          </div>
          <div class="flex justify-end gap-2">
            <AppButton :disabled="busy" @click="editorOpen = false">{{
              t("common.cancel")
            }}</AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">{{
              t("common.save")
            }}</AppButton>
          </div>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before a site is stored -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review
          ? t(`sites.web.review.${review.kind}Title`, { name: review.name })
          : ''
      "
      :description="t('sites.web.review.body')"
      :changes="reviewChanges"
      :labels="reviewLabels"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
</template>

<style scoped></style>
