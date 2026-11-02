<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from "vue";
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
import { IPDBReadEpoch, IPDBPreviewGate } from "./ipdb-model";
import { ipdbHistory } from "./ipdb-history";
import ConfigurationReview from "./ConfigurationReview.vue";
import { pageSlice } from "./navigation-model";
import NavigationIcon from "./NavigationIcon.vue";
const props = defineProps<{ state: State; locale: Locale; blocked: boolean }>();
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
const query = reactive({ name: "", address: "" });
const priorityDraft = reactive<Record<string, number>>({});
const restoreDraft = reactive({ name: "", version: "" });
const history = computed(() => ipdbHistory(props.state, restoreDraft.name));
const previewEpoch = new IPDBPreviewGate();
const result = ref<IPDBResolution | null>(null),
  queryBusy = ref(false);
const epoch = new IPDBReadEpoch();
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
watch(
  query,
  () => {
    epoch.invalidate();
    result.value = null;
    queryBusy.value = false;
  },
  { deep: true },
);
watch([() => props.state.version, () => props.state.identityVersion], () => {
  epoch.invalidate();
  result.value = null;
  queryBusy.value = false;
});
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
    reader = new FileReader();
    reader.onerror = reader.onabort = () =>
      reject(new APIError("ipdb_request_failed"));
    reader.onload = () =>
      resolve(String(reader?.result ?? "").split(",")[1] ?? "");
    reader.readAsDataURL(selected);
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
async function prepare(spec?: Spec, restore = false) {
  if (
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
  busy.value = true;
  try {
    if (
      restore &&
      (!restoreDraft.name ||
        !history.value.some((h) => String(h.version) === restoreDraft.version))
    ) {
      throw new APIError("ipdb_history_missing");
    }
    const prepared = restore
      ? await api<Plan>("ipdb/restore-preview", {
          name: restoreDraft.name,
          version: Number(restoreDraft.version),
        })
      : spec
        ? await api<Plan>("preview", spec)
        : await api<Plan>("ipdb/preview", {
            ...draft,
            data: await readFile(file.value!),
          });
    if (
      !alive ||
      !previewEpoch.accepts(generation, props.state.version) ||
      prepared.version !== props.state.version
    )
      return;
    plan.value = prepared;
    key = crypto.randomUUID();
    await nextTick();
    document.getElementById("ipdb-review")?.focus();
  } catch (e) {
    if (alive && previewEpoch.accepts(generation, props.state.version))
      report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function execute() {
  if (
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
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (
    props.state.canWrite !== true ||
    props.blocked ||
    !plan.value ||
    busy.value
  )
    return;
  busy.value = true;
  try {
    await api("cancel", { planId: plan.value.id });
    if (alive) plan.value = null;
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function lookup() {
  queryTried.value = true;
  if (!query.name || !query.address) {
    epoch.invalidate();
    result.value = null;
    error.value = "ipdb_address";
    await nextTick();
    document
      .getElementById(!query.name ? "ipdb-query-name" : "ipdb-address")
      ?.focus();
    return;
  }
  const generation = epoch.begin();
  queryBusy.value = true;
  result.value = null;
  error.value = "";
  try {
    const found =
      query.name === "@priority"
        ? await api<IPDBResolution>("ipdb/resolve", { address: query.address })
        : await api<IPDBLookup>("ipdb/query", { ...query });
    if (alive && epoch.accepts(generation))
      result.value =
        "steps" in found
          ? found
          : { ...found, matched: found.region !== "", steps: [] };
  } catch (e) {
    if (alive && epoch.accepts(generation)) report(e);
  } finally {
    if (alive && epoch.accepts(generation)) queryBusy.value = false;
  }
}
onUnmounted(() => {
  alive = false;
  previewEpoch.invalidate();
  epoch.invalidate();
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
          <div>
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
        </div>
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
      <div v-if="result" class="feedback" role="status">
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
                  :value="priorityDraft[s.name] ?? s.ipdbPriority ?? 0"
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
              </td>
              <td class="inventory-actions">
                <button
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true
                  "
                  @click="
                    prepare({
                      ...s,
                      ipdbPriority:
                        priorityDraft[s.name] ?? s.ipdbPriority ?? 0,
                    })
                  "
                >
                  {{ t("ipdbOrderPreview") }}
                </button>
                <button
                  :disabled="
                    blocked ||
                    busy ||
                    !!uncertain ||
                    state.writeBlocked ||
                    state.canWrite !== true
                  "
                  @click="prepare({ ...s, enabled: !s.enabled })"
                >
                  {{ s.enabled ? t("ipdbDisable") : t("ipdbEnable") }}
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
          <button class="primary">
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
            class="primary"
            :disabled="!restoreDraft.name || !restoreDraft.version"
          >
            {{ t("ipdbRestorePreview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <ConfigurationReview
      v-if="plan"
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
