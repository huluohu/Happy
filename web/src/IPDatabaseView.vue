<script setup lang="ts">
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  watch,
} from "vue";
import {
  api,
  APIError,
  type State,
  type Plan,
  type Spec,
  type IPDBLookup,
  type IPDBResolution,
  type Job,
} from "./api";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
import { resolveOutcome } from "./outcome";
import {
  IPDBReadEpoch,
  IPDBPreviewGate,
  comparisonIPDBAddress,
  comparisonIPDBInputs,
} from "./ipdb-model";
import { ipdbHistory } from "./ipdb-history";
import ConfigurationReview from "./ConfigurationReview.vue";
import { pageSlice } from "./navigation-model";
import NavigationIcon from "./NavigationIcon.vue";
const props = defineProps<{
  state: State;
  locale: Locale;
  blocked: boolean;
  active: boolean;
}>();
const emit = defineEmits<{
  refresh: [];
  unauthorized: [];
  receipt: [id: string];
  "mutation-state": [pending: boolean, unknown: boolean, awaiting: boolean];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const databases = computed(() =>
  props.state.services.filter((s) => s.kind === "ipdb"),
);
const filterInput = ref<HTMLInputElement>();
const filter = ref(""),
  page = ref(1);
const filtered = computed(() =>
  databases.value.filter((s) =>
    s.name.toLocaleLowerCase().includes(filter.value.toLocaleLowerCase()),
  ),
);
const paging = computed(() => pageSlice(filtered.value, page.value, 10));
const enabledCount = computed(
  () => databases.value.filter((s) => s.enabled).length,
);
const familyCount = computed(
  () =>
    new Set(databases.value.map((s) => s.database?.family).filter(Boolean))
      .size,
);
watch(filter, () => {
  page.value = 1;
});
const draft = reactive({ name: "", source: "", license: "", priority: 0 });
const file = ref<File | null>(null),
  plan = ref<Plan | null>(null),
  busy = ref(false),
  error = ref(""),
  notice = ref(""),
  uncertain = ref("");
const query = reactive({
  name: "",
  address: "",
  compare: false,
  addresses: "",
});
const priorityDraft = reactive<Record<string, number>>(Object.create(null));
function selectedPriority(s: Spec) {
  return priorityDraft[s.name] ?? s.ipdbPriority ?? 0;
}
function priorityOwner(s: Spec) {
  const priority = selectedPriority(s);
  // Only committed, enabled databases compete within the same address family.
  if (!priority) return;
  return databases.value.find(
    (row) =>
      row.enabled &&
      row.name !== s.name &&
      row.database?.family === s.database?.family &&
      row.ipdbPriority === priority,
  )?.name;
}
function previewActivation(s: Spec) {
  const priority = selectedPriority(s);
  if (s.enabled || priority === (s.ipdbPriority ?? 0) || priorityOwner(s))
    return;
  return prepare(
    { ...s, enabled: true, ipdbPriority: priority },
    false,
    "ipdb-enable-order-preview-" + s.name,
  );
}
const restoreDraft = reactive({ name: "", version: "" });
const history = computed(() => ipdbHistory(props.state, restoreDraft.name));
const previewEpoch = new IPDBPreviewGate();
const importEpoch = new IPDBReadEpoch();
const approvalFocusScope = new IPDBReadEpoch();
const approvalAuthority = new IPDBReadEpoch();
const reviewCurrent = ref(false);
let submitting = false;
let focusEpoch = 0;
let approvalFocus: {
  planId: string;
  launcher: string;
  target: HTMLElement;
  scope: number;
} | null = null;
function focusChanged(event: FocusEvent) {
  if (event.target !== document.body) focusEpoch++;
}
const approvalScope = [
  () => props.active,
  () => props.state.version,
  () => props.state.identityVersion,
  () => props.state.sessionStamp,
  () => props.state.ownerStamp,
  () => props.state.canWrite,
  () => props.state.writeBlocked,
];
watch(
  approvalScope,
  () => {
    approvalAuthority.invalidate();
    reviewCurrent.value = false;
    if (!submitting && !uncertain.value) plan.value = null;
  },
  { flush: "sync" },
);
watch(
  [draft, file, ...approvalScope],
  () => {
    importEpoch.invalidate();
    approvalFocusScope.invalidate();
    approvalFocus = null;
  },
  { deep: true, flush: "sync" },
);
const results = ref<IPDBResolution[]>([]),
  queryBusy = ref(false);
const epoch = new IPDBReadEpoch();
let lookupRequest: AbortController | null = null;
let alive = true,
  key = "",
  reader: FileReader | null = null;
const errorText = computed(() =>
  error.value in messages.en
    ? t(error.value as MessageKey)
    : t("ipdb_request_failed"),
);
watch(
  [busy, uncertain, plan],
  () => emit("mutation-state", busy.value, !!uncertain.value, !!plan.value),
  { immediate: true },
);
function report(e: unknown) {
  error.value = e instanceof APIError ? e.code : "ipdb_request_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
watch(
  [draft, file, priorityDraft, restoreDraft],
  () => {
    if (!uncertain.value) {
      previewEpoch.invalidate();
      plan.value = null;
    }
  },
  { deep: true },
);
function invalidateLookup() {
  epoch.invalidate();
  lookupRequest?.abort();
  lookupRequest = null;
  results.value = [];
  queryBusy.value = false;
}
watch(
  query,
  () => {
    invalidateLookup();
    if (
      error.value === "ipdb_compare_invalid" ||
      error.value === "ipdb_compare_stale"
    )
      error.value = "";
  },
  { deep: true, flush: "sync" },
);
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked && query.compare) invalidateLookup();
  },
  { flush: "sync" },
);
watch(
  [
    () => props.active,
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
  ],
  invalidateLookup,
  { flush: "sync" },
);
watch(
  () => props.state.jobs,
  () => {
    if (!uncertain.value) return;
    const outcome = resolveOutcome(uncertain.value, props.state.jobs);
    if (outcome !== "unknown") {
      uncertain.value = "";
      plan.value = null;
      notice.value = outcome;
      error.value = "";
    }
  },
);
watch(
  () => restoreDraft.name,
  () => {
    restoreDraft.version = "";
  },
);
watch([() => props.state.version, () => props.state.identityVersion], () => {
  previewEpoch.invalidate();
  if (!busy.value && !uncertain.value) plan.value = null;
  for (const name of Object.keys(priorityDraft)) delete priorityDraft[name];
});
watch(busy, (pending) => {
  if (
    !pending &&
    !uncertain.value &&
    plan.value &&
    plan.value.version !== props.state.version
  )
    plan.value = null;
});
function selectFile(event: Event) {
  file.value = (event.target as HTMLInputElement).files?.[0] ?? null;
}
function readFile(selected: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const currentReader = new FileReader();
    reader = currentReader;
    const release = () => {
      if (reader === currentReader) reader = null;
    };
    currentReader.onerror = currentReader.onabort = () => {
      release();
      reject(new APIError("ipdb_request_failed"));
    };
    currentReader.onload = () => {
      release();
      resolve(String(currentReader.result ?? "").split(",")[1] ?? "");
    };
    currentReader.readAsDataURL(selected);
  });
}
const importTried = ref(false),
  queryTried = ref(false);
const validName = computed(() =>
  /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(draft.name),
);
const validSource = computed(
  () =>
    !!draft.source.trim() &&
    draft.source.trim() === draft.source &&
    draft.source.length <= 256,
);
const validLicense = computed(
  () =>
    !!draft.license.trim() &&
    draft.license.trim() === draft.license &&
    draft.license.length <= 256,
);
const validFile = computed(
  () =>
    !!file.value &&
    file.value.size >= 524544 &&
    file.value.size <= 16 * 1024 * 1024,
);
async function prepare(
  spec?: Spec,
  restore = false,
  launcher = restore ? "ipdb-restore-preview" : "ipdb-import-preview",
) {
  if (
    !props.active ||
    props.blocked ||
    busy.value ||
    uncertain.value ||
    props.state.writeBlocked ||
    props.state.canWrite !== true
  )
    return;
  error.value = "";
  notice.value = "";
  plan.value = null;
  if (!spec && !restore) {
    importTried.value = true;
    if (!validName.value || !validSource.value || !validLicense.value) {
      error.value = "ipdb_invalid";
      await nextTick();
      document
        .getElementById(
          !validName.value
            ? "ipdb-name"
            : !validSource.value
              ? "ipdb-source"
              : "ipdb-license",
        )
        ?.focus();
      return;
    }
  }
  if (
    !spec &&
    !restore &&
    (!file.value ||
      file.value.size < 524544 ||
      file.value.size > 16 * 1024 * 1024)
  ) {
    error.value = "ipdb_limit";
    await nextTick();
    document.getElementById("ipdb-file")?.focus();
    return;
  }
  const generation = previewEpoch.begin(props.state.version);
  const focusScope = approvalFocusScope.begin();
  const authority = approvalAuthority.begin();
  const target = document.getElementById(launcher);
  const importTicket = !spec && !restore ? importEpoch.begin() : null;
  const current = () =>
    alive &&
    approvalAuthority.accepts(authority) &&
    previewEpoch.accepts(generation, props.state.version) &&
    (importTicket === null || importEpoch.accepts(importTicket));
  busy.value = true;
  try {
    if (
      restore &&
      (!restoreDraft.name ||
        !history.value.some((h) => String(h.version) === restoreDraft.version))
    ) {
      throw new APIError("ipdb_history_missing");
    }
    let prepared: Plan;
    if (restore) {
      prepared = await api<Plan>("ipdb/restore-preview", {
        name: restoreDraft.name,
        version: Number(restoreDraft.version),
      });
    } else if (spec) {
      prepared = await api<Plan>("preview", spec);
    } else {
      const selectedFile = file.value!;
      const submittedDraft = { ...draft };
      const data = await readFile(selectedFile);
      // Reading the browser file is asynchronous. Do not submit it from a
      // previous selection, route, configuration or authenticated owner.
      // props.blocked is not rechecked here: our own pending state sets it.
      if (!current()) return;
      prepared = await api<Plan>("ipdb/preview", { ...submittedDraft, data });
    }
    if (!current() || prepared.version !== props.state.version) return;
    approvalFocus =
      target && approvalFocusScope.accepts(focusScope)
        ? { planId: prepared.id, launcher, target, scope: focusScope }
        : null;
    plan.value = prepared;
    reviewCurrent.value = true;
    key = crypto.randomUUID();
    await nextTick();
    if (current()) document.getElementById("ipdb-review")?.focus();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function execute() {
  if (
    !props.active ||
    !reviewCurrent.value ||
    props.state.writeBlocked ||
    props.state.canWrite !== true ||
    props.blocked ||
    busy.value ||
    !plan.value ||
    uncertain.value
  )
    return;
  busy.value = true;
  error.value = "";
  const id = plan.value.id;
  submitting = true;
  emit("receipt", id);
  try {
    const job = await api<Job>("execute", { planId: id, key, confirm: true });
    if (!alive) return;
    emit("receipt", "");
    notice.value = job.status;
    error.value = job.code ?? "";
    plan.value = null;
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    const code = e instanceof APIError ? e.code : "connection_unknown";
    if (code !== "connection_unknown" && code !== "outcome_unknown")
      emit("receipt", "");
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    ) {
      uncertain.value = id;
    } else {
      plan.value = null;
    }
    emit("refresh");
  } finally {
    submitting = false;
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (
    !props.active ||
    !reviewCurrent.value ||
    props.state.canWrite !== true ||
    props.blocked ||
    !plan.value ||
    busy.value
  )
    return;
  const reviewed = plan.value;
  const id = reviewed.id;
  const launch = approvalFocus?.planId === id ? approvalFocus : null;
  const leased = !!document
    .getElementById("ipdb-review")
    ?.contains(document.activeElement);
  const focus = focusEpoch;
  let closed = false;
  busy.value = true;
  try {
    await api("cancel", { planId: id });
    if (alive) {
      closed = plan.value === reviewed;
      plan.value = null;
      approvalFocus = null;
    }
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) busy.value = false;
  }
  if (!closed || !launch || !leased) return;
  await nextTick();
  const target = document.getElementById(launch.launcher);
  if (
    alive &&
    props.active &&
    !plan.value &&
    approvalFocusScope.accepts(launch.scope) &&
    focus === focusEpoch &&
    document.activeElement === document.body &&
    target === launch.target &&
    target.isConnected &&
    !(target as HTMLButtonElement).disabled &&
    !target.matches?.(":disabled")
  )
    target.focus();
}
async function lookup() {
  if (
    !props.active ||
    queryBusy.value ||
    busy.value ||
    props.blocked ||
    uncertain.value
  )
    return;
  queryTried.value = true;
  const compare = query.compare;
  const addresses = compare
    ? comparisonIPDBInputs(query.addresses)
    : query.address
      ? [query.address]
      : null;
  const selected =
    !!query.name &&
    (!compare ||
      query.name === "@priority" ||
      databases.value.some((db) => db.name === query.name));
  if (!selected || !addresses) {
    invalidateLookup();
    error.value = selected && compare ? "ipdb_compare_invalid" : "ipdb_address";
    await nextTick();
    document
      .getElementById(
        !selected
          ? "ipdb-query-name"
          : compare
            ? "ipdb-compare-addresses"
            : "ipdb-address",
      )
      ?.focus();
    return;
  }
  const generation = epoch.begin();
  const controller = new AbortController();
  lookupRequest = controller;
  const { name } = query;
  const version = props.state.version;
  const current = () => alive && props.active && epoch.accepts(generation);
  queryBusy.value = true;
  results.value = [];
  error.value = "";
  try {
    const resolved: IPDBResolution[] = [];
    for (const address of addresses) {
      if (!current()) return;
      const found =
        name === "@priority"
          ? await api<IPDBResolution>(
              "ipdb/resolve",
              { address },
              controller.signal,
            )
          : await api<IPDBLookup>(
              "ipdb/query",
              { name, address },
              controller.signal,
            );
      if (!current()) return;
      const row =
        "steps" in found
          ? found
          : { ...found, matched: found.region !== "", steps: [] };
      if (
        compare &&
        (row.version !== version ||
          comparisonIPDBAddress(row.address) !== address ||
          (name !== "@priority" && row.name !== name) ||
          !Array.isArray(row.steps) ||
          row.steps.length > 4)
      ) {
        error.value = "ipdb_compare_stale";
        return;
      }
      resolved.push(row);
    }
    if (current()) results.value = resolved;
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (current()) {
      lookupRequest = null;
      queryBusy.value = false;
    }
  }
}
onMounted(() => document.addEventListener("focusin", focusChanged));
onUnmounted(() => {
  alive = false;
  approvalFocus = null;
  document.removeEventListener("focusin", focusChanged);
  previewEpoch.invalidate();
  invalidateLookup();
  reader?.abort();
});
</script>
<template>
  <div class="ipdb-view">
    <p class="caption">{{ t("ipdbHelp") }}</p>
    <p v-if="state.writeBlocked" class="feedback danger" role="alert">
      {{ t("recovery_required") }}
    </p>
    <p v-if="error" id="ipdb-error" class="feedback danger" role="alert">
      {{ errorText }} <code>{{ error }}</code>
    </p>
    <p class="live" role="status" aria-live="polite">
      {{
        busy || queryBusy
          ? t("pending")
          : notice
            ? t(notice in messages.en ? (notice as MessageKey) : "status")
            : ""
      }}
    </p>
    <div class="inventory-stats">
      <div>
        <span>{{ t("layoutCatalog") }}</span
        ><strong>{{ databases.length }}</strong>
      </div>
      <div>
        <span>{{ t("layoutEnabled") }}</span
        ><strong>{{ enabledCount }}</strong>
      </div>
      <div>
        <span>{{ t("layoutFamilies") }}</span
        ><strong>{{ familyCount }}</strong>
      </div>
      <div>
        <span>{{ t("version") }}</span
        ><strong>{{ state.version }}</strong>
      </div>
    </div>
    <section class="surface inventory-query">
      <h2 class="sr-only">{{ t("ipdbQuery") }}</h2>
      <form novalidate @submit.prevent="lookup">
        <div class="fields">
          <div>
            <label for="ipdb-query-name">{{ t("ipdbName") }}</label
            ><select
              id="ipdb-query-name"
              :aria-invalid="queryTried && !query.name"
              v-model="query.name"
              required
            >
              <option value="" disabled>{{ t("ipdbChoose") }}</option>
              <option value="@priority">{{ t("ipdbAutomatic") }}</option>
              <option v-for="s in databases" :key="s.name" :value="s.name">
                {{ s.name }}
              </option>
            </select>
          </div>
          <div v-if="!query.compare">
            <label for="ipdb-address">{{ t("ipdbAddress") }}</label
            ><input
              id="ipdb-address"
              :aria-invalid="
                queryTried &&
                (!query.address ||
                  error === 'ipdb_address' ||
                  error === 'ipdb_family')
              "
              :aria-describedby="error ? 'ipdb-error' : undefined"
              v-model="query.address"
              maxlength="64"
              required
              spellcheck="false"
              autocomplete="off"
            />
          </div>
          <div v-else>
            <label for="ipdb-compare-addresses">{{
              t("ipdbCompareAddresses")
            }}</label>
            <textarea
              id="ipdb-compare-addresses"
              v-model="query.addresses"
              class="resize-none"
              rows="4"
              maxlength="261"
              spellcheck="false"
              autocomplete="off"
              :aria-invalid="error === 'ipdb_compare_invalid'"
              :aria-describedby="
                error ? 'ipdb-compare-help ipdb-error' : 'ipdb-compare-help'
              "
            />
            <p id="ipdb-compare-help" class="muted">
              {{ t("ipdbCompareHelp") }}
            </p>
          </div>
        </div>
        <button
          id="ipdb-compare-toggle"
          type="button"
          :aria-pressed="query.compare"
          @click="query.compare = !query.compare"
        >
          {{ t("ipdbCompare") }}
        </button>
        <button
          :disabled="
            queryBusy || busy || blocked || !!uncertain || !databases.length
          "
        >
          {{ queryBusy ? t("pending") : t("ipdbQuery") }}
        </button>
      </form>
      <label for="database-filter" class="sr-only">{{
        t("layoutSearch")
      }}</label>
      <div class="inventory-search">
        <NavigationIcon name="database" /><input
          ref="filterInput"
          id="database-filter"
          v-model="filter"
          :placeholder="t('layoutSearch')"
        /><button
          v-if="filter"
          :aria-label="t('layoutClear')"
          @click="
            filter = '';
            filterInput?.focus();
          "
        >
          <NavigationIcon name="close" />
        </button>
      </div>
      <div
        v-for="result in results"
        :key="result.address"
        class="feedback"
        role="status"
      >
        <strong>{{ result.region || t("ipdbNotFound") }}</strong>
        <p>
          <code>{{ result.address }}</code> · {{ t("version") }}
          {{ result.version }}
        </p>
        <p v-if="result.name">
          <strong>{{ result.name }}</strong>
        </p>
        <code v-if="result.database">{{ result.database.sha256 }}</code>
        <ol v-if="result.steps.length">
          <li v-for="step in result.steps" :key="step.name">
            <strong>{{ step.priority }} · {{ step.name }}</strong> ·
            {{
              t(
                step.status === "matched"
                  ? "ipdbMatched"
                  : step.status === "empty"
                    ? "ipdbEmptyStep"
                    : "ipdbSkippedDisabled",
              )
            }}
            <code>{{ step.sha256 }}</code>
          </li>
        </ol>
      </div>
    </section>
    <section class="surface inventory-panel">
      <div class="inventory-panel-heading">
        <h2>{{ t("layoutInventory") }}</h2>
        <span class="caption">{{ t("version") }} {{ state.version }}</span>
      </div>
      <div class="table-scroll">
        <table class="inventory-table">
          <thead>
            <tr>
              <th scope="col">{{ t("ipdbName") }}</th>
              <th scope="col">{{ t("layoutFamilies") }}</th>
              <th scope="col">{{ t("ipdbSource") }}</th>
              <th scope="col">{{ t("status") }}</th>
              <th scope="col">{{ t("layoutPriority") }}</th>
              <th scope="col">{{ t("layoutActions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in paging.rows" :key="s.name">
              <td>
                <strong class="inventory-name">{{ s.name }}</strong
                ><small
                  >ip2region XDB ·
                  <span class="technical-value"
                    >{{ s.database?.bytes }} B</span
                  ></small
                >
                <details>
                  <summary>SHA256</summary>
                  <code>{{ s.database?.sha256 }}</code>
                </details>
              </td>
              <td>
                <span class="data-tag">IPv{{ s.database?.family }}</span>
              </td>
              <td class="inventory-source">
                {{ s.database?.source }}<small>{{ s.database?.license }}</small>
              </td>
              <td>
                <span
                  class="state-tag"
                  :class="{ 'is-ready': state.runtime[s.name] === 'ready' }"
                  >{{
                    t(
                      state.runtime[s.name] in messages.en
                        ? (state.runtime[s.name] as MessageKey)
                        : "unknown",
                    )
                  }}</span
                >
              </td>
              <td class="inventory-priority">
                <label class="sr-only" :for="'ipdb-priority-' + s.name">{{
                  t("ipdbPriority")
                }}</label>
                <select
                  :id="'ipdb-priority-' + s.name"
                  :value="selectedPriority(s)"
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true
                  "
                  @change="
                    priorityDraft[s.name] = Number(
                      ($event.target as HTMLSelectElement).value,
                    )
                  "
                >
                  <option :value="0">{{ t("ipdbUnordered") }}</option>
                  <option v-for="n in 4" :key="n" :value="n">{{ n }}</option>
                </select>
                <small
                  v-if="!s.enabled && priorityOwner(s)"
                  :id="'ipdb-order-conflict-' + s.name"
                  role="status"
                >
                  {{ t("ipdbSlotTaken") }}: {{ priorityOwner(s) }}
                </small>
              </td>
              <td class="inventory-actions">
                <button
                  :id="'ipdb-order-preview-' + s.name"
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true
                  "
                  @click="
                    prepare(
                      {
                        ...s,
                        ipdbPriority: selectedPriority(s),
                      },
                      false,
                      'ipdb-order-preview-' + s.name,
                    )
                  "
                >
                  {{ t("ipdbOrderPreview") }}
                </button>
                <button
                  :id="'ipdb-enable-preview-' + s.name"
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true
                  "
                  @click="
                    prepare(
                      { ...s, enabled: !s.enabled },
                      false,
                      'ipdb-enable-preview-' + s.name,
                    )
                  "
                >
                  {{ s.enabled ? t("ipdbDisable") : t("ipdbEnable") }}
                  <template
                    v-if="
                      !s.enabled &&
                      selectedPriority(s) !== (s.ipdbPriority ?? 0)
                    "
                  >
                    · {{ s.ipdbPriority || t("ipdbUnordered") }}
                  </template>
                </button>
                <button
                  v-if="
                    !s.enabled && selectedPriority(s) !== (s.ipdbPriority ?? 0)
                  "
                  :id="'ipdb-enable-order-preview-' + s.name"
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true ||
                    !!priorityOwner(s)
                  "
                  @click="previewActivation(s)"
                >
                  {{ t("ipdbEnableOrder") }} ·
                  {{ selectedPriority(s) || t("ipdbUnordered") }}
                </button>
              </td>
            </tr>
            <tr v-if="!paging.rows.length">
              <td colspan="6" class="inventory-empty">
                {{ t(filter ? "layoutNoResults" : "ipdbInventoryEmpty") }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="inventory-pagination">
        <span>{{ paging.start }}–{{ paging.end }} / {{ paging.total }}</span>
        <div>
          <button
            :disabled="paging.page === 1"
            :aria-label="t('layoutPrevious')"
            @click="page = paging.page - 1"
          >
            ‹</button
          ><span
            >{{ t("layoutPage") }} {{ paging.page }} / {{ paging.pages }}</span
          ><button
            :disabled="paging.page === paging.pages"
            :aria-label="t('layoutNext')"
            @click="page = paging.page + 1"
          >
            ›
          </button>
        </div>
      </div>
    </section>
    <section class="surface">
      <h2>{{ t("ipdbImport") }}</h2>
      <form novalidate @submit.prevent="prepare()">
        <fieldset
          :disabled="
            blocked ||
            busy ||
            !!uncertain ||
            state.writeBlocked ||
            state.canWrite !== true
          "
        >
          <div class="fields">
            <div>
              <label for="ipdb-name">{{ t("ipdbName") }}</label
              ><input
                id="ipdb-name"
                :aria-invalid="importTried && !validName"
                :aria-describedby="error ? 'ipdb-error' : undefined"
                v-model="draft.name"
                maxlength="48"
                required
                pattern="[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}"
                autocomplete="off"
              />
            </div>
            <div>
              <label for="ipdb-file">{{ t("ipdbFile") }}</label
              ><input
                id="ipdb-file"
                :aria-invalid="importTried && !validFile"
                type="file"
                accept=".xdb"
                required
                aria-describedby="ipdb-file-help"
                @change="selectFile"
              />
            </div>
          </div>
          <label for="ipdb-import-priority">{{ t("ipdbPriority") }}</label
          ><select id="ipdb-import-priority" v-model.number="draft.priority">
            <option :value="0">{{ t("ipdbUnordered") }}</option>
            <option v-for="n in 4" :key="n" :value="n">{{ n }}</option>
          </select>
          <p class="caption">{{ t("ipdbOrderHelp") }}</p>
          <p id="ipdb-file-help" class="caption">{{ t("ipdbLimits") }}</p>
          <label for="ipdb-source">{{ t("ipdbSource") }}</label
          ><input
            id="ipdb-source"
            :aria-invalid="importTried && !validSource"
            :aria-describedby="error ? 'ipdb-error' : undefined"
            v-model="draft.source"
            maxlength="256"
            required
            autocomplete="off"
          />
          <label for="ipdb-license">{{ t("ipdbLicense") }}</label
          ><input
            id="ipdb-license"
            :aria-invalid="importTried && !validLicense"
            :aria-describedby="error ? 'ipdb-error' : undefined"
            v-model="draft.license"
            maxlength="256"
            required
            autocomplete="off"
          />
          <p class="caption">{{ t("ipdbDeclaration") }}</p>
          <button id="ipdb-import-preview" class="primary">
            {{ busy ? t("pending") : t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <section class="surface">
      <h2>{{ t("ipdbHistory") }}</h2>
      <p class="caption">{{ t("ipdbRestoreHelp") }}</p>
      <form novalidate @submit.prevent="prepare(undefined, true)">
        <fieldset
          :disabled="
            blocked ||
            busy ||
            !!uncertain ||
            state.writeBlocked ||
            state.canWrite !== true
          "
        >
          <label for="ipdb-restore-name">{{ t("ipdbName") }}</label
          ><select id="ipdb-restore-name" v-model="restoreDraft.name">
            <option value="" disabled>{{ t("ipdbChoose") }}</option>
            <option v-for="s in databases" :key="s.name" :value="s.name">
              {{ s.name }}
            </option>
          </select>
          <label for="ipdb-restore-version">{{ t("version") }}</label
          ><select id="ipdb-restore-version" v-model="restoreDraft.version">
            <option value="" disabled>{{ t("ipdbHistoryChoose") }}</option>
            <option
              v-for="h in history"
              :key="h.version"
              :value="String(h.version)"
            >
              {{ t("version") }} {{ h.version }} ·
              {{ h.spec.database?.sha256.slice(0, 12) }} ·
              {{
                h.spec.enabled
                  ? t("ipdbHistoryEnabled")
                  : t("ipdbHistoryDisabled")
              }}
              ·
              {{ h.spec.ipdbPriority ?? 0 }}
            </option>
          </select>
          <p v-if="restoreDraft.name && !history.length" class="muted">
            {{ t("ipdbHistoryEmpty") }}
          </p>
          <button
            id="ipdb-restore-preview"
            class="primary"
            :disabled="!restoreDraft.name || !restoreDraft.version"
          >
            {{ t("ipdbRestorePreview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <ConfigurationReview
      v-if="plan && reviewCurrent"
      :plan="plan"
      review-id="ipdb-review"
      :locale="locale"
      :busy="busy || blocked"
      :uncertain="!!uncertain"
      @execute="execute"
      @cancel="cancel"
    />
  </div>
</template>
