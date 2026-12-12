<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from "vue";
import { APIError } from "./api";
import { readLocalServiceConfig } from "./service-config-local";
import {
  parseServiceConfigReport,
  type ServiceConfigReport,
} from "./service-config-wire";
import {
  compareServiceConfigReports,
  type ServiceConfigComparison,
  type ServiceConfigComparisonRow,
} from "./service-config-compare";
import type { Locale } from "./preferences";
import { BlobArtifact } from "./download-artifact";
import {
  exportServiceConfiguration,
  type ServiceConfigArtifact,
} from "./service-config-export-api";
import {
  serviceConfigExportText,
  type ServiceConfigExportMessage,
} from "./service-config-export-locales";
const props = defineProps<{
  names: string[];
  version: number;
  active: boolean;
  context: string;
  currentContext: () => string;
  locale: Locale;
}>();
const emit = defineEmits<{ unauthorized: [] }>();
const t = (key: ServiceConfigExportMessage) =>
  serviceConfigExportText(props.locale, key);
const artifact = shallowRef<ServiceConfigArtifact | null>(null);
const busy = ref(false),
  error = ref<ServiceConfigExportMessage | null>(null),
  url = ref("");
const download = new BlobArtifact();
const generateButton = ref<HTMLButtonElement>();
const clearButton = ref<HTMLButtonElement>();
const fileInput = ref<HTMLInputElement | null>(null);
const comparison = shallowRef<ServiceConfigComparison | null>(null);
const localBusy = ref(false),
  localError = ref(false);
let localGeneration = 0,
  localController: AbortController | null = null;
const statuses = ["equal", "changed", "current-only", "local-only"] as const;
const statusKey = (
  status: (typeof statuses)[number],
): ServiceConfigExportMessage =>
  ({
    equal: "compareEqual",
    changed: "compareChanged",
    "current-only": "compareCurrentOnly",
    "local-only": "compareLocalOnly",
  })[status] as ServiceConfigExportMessage;
const savedFirstInput = ref<HTMLInputElement | null>(null);
const savedSecondInput = ref<HTMLInputElement | null>(null);
const savedInputs = [savedFirstInput, savedSecondInput] as const;
const savedReports = shallowRef<
  [ServiceConfigReport | null, ServiceConfigReport | null]
>([null, null]);
const savedBusy = ref([false, false]);
const savedErrors = ref([false, false]);
const savedDifference = shallowRef<ServiceConfigComparison | null>(null);
const differenceArtifact = new BlobArtifact();
const differenceUrl = ref("");
const differenceError = ref(false);
const prepareButton = ref<HTMLButtonElement>();
const differenceLink = ref<HTMLAnchorElement>();
function discardDifferenceFile() {
  differenceArtifact.clear();
  differenceUrl.value = "";
  differenceError.value = false;
}
watch(savedDifference, discardDifferenceFile, { flush: "sync" });
onUnmounted(discardDifferenceFile);

function prepareDifferenceFile(event: MouseEvent) {
  const result = savedDifference.value;
  if (
    !result ||
    !prepareButton.value ||
    event.target !== prepareButton.value ||
    differenceUrl.value ||
    !props.active ||
    props.currentContext() !== props.context
  )
    return;
  // Only the positions shown below and the decoded schema's top-level keys.
  // The original service names, file metadata and values stay out of the file.
  const summary = {
    format: "happy-service-field-diff",
    formatVersion: 1,
    restorable: false,
    rows: result.rows.map(({ status, fields }, index) => ({
      row: index + 1,
      status:
        status === "current-only"
          ? "first-only"
          : status === "local-only"
            ? "second-only"
            : status,
      fields,
    })),
  };
  differenceError.value = false;
  try {
    differenceArtifact.replace(
      new Blob([JSON.stringify(summary, null, 2) + "\n"], {
        type: "application/json",
      }),
    );
    if (
      result !== savedDifference.value ||
      !props.active ||
      props.currentContext() !== props.context
    ) {
      discardDifferenceFile();
      return;
    }
    differenceUrl.value = differenceArtifact.url;
  } catch {
    discardDifferenceFile();
    differenceError.value = true;
  }
}
function checkDifferenceLink(event: MouseEvent) {
  if (!props.active || props.currentContext() !== props.context) {
    event.preventDefault();
    clearSaved();
    return;
  }
  if (
    !differenceLink.value ||
    event.target !== differenceLink.value ||
    !differenceUrl.value ||
    !savedDifference.value
  )
    event.preventDefault();
}
const savedControllers: [AbortController | null, AbortController | null] = [
  null,
  null,
];
const savedSlots = [0, 1] as const;
const savedCanCompare = computed(
  () =>
    props.active &&
    props.context === props.currentContext() &&
    savedReports.value.every(Boolean) &&
    !savedBusy.value.some(Boolean),
);
function savedStatusKey(
  status: (typeof statuses)[number],
): ServiceConfigExportMessage {
  return status === "current-only"
    ? "savedFirstOnly"
    : status === "local-only"
      ? "savedSecondOnly"
      : statusKey(status);
}
function bindSavedInput(slot: 0 | 1, element: unknown) {
  savedInputs[slot].value = element as HTMLInputElement | null;
}
function putSaved(slot: 0 | 1, report: ServiceConfigReport | null) {
  const pair: [ServiceConfigReport | null, ServiceConfigReport | null] = [
    ...savedReports.value,
  ];
  pair[slot] = report;
  savedReports.value = pair;
}
function clearSaved() {
  for (const slot of savedSlots) {
    savedControllers[slot]?.abort();
    savedControllers[slot] = null;
    const input = savedInputs[slot].value;
    if (input) input.value = "";
  }
  savedBusy.value = [false, false];
  savedErrors.value = [false, false];
  savedReports.value = [null, null];
  savedDifference.value = null;
}
async function selectSaved(slot: 0 | 1, event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (input !== savedInputs[slot].value) return;
  savedControllers[slot]?.abort();
  savedControllers[slot] = null;
  savedBusy.value[slot] = false;
  savedErrors.value[slot] = false;
  putSaved(slot, null);
  savedDifference.value = null;
  const context = props.context;
  if (!file || !props.active || props.currentContext() !== context) return;
  const owned = new AbortController();
  savedControllers[slot] = owned;
  savedBusy.value[slot] = true;
  const current = () =>
    savedControllers[slot] === owned &&
    !owned.signal.aborted &&
    props.active &&
    props.context === context &&
    props.currentContext() === context;
  try {
    const report = await readLocalServiceConfig(file, owned.signal);
    if (current()) putSaved(slot, report);
  } catch {
    if (current()) savedErrors.value[slot] = true;
  } finally {
    if (savedControllers[slot] === owned) {
      savedControllers[slot] = null;
      savedBusy.value[slot] = false;
    }
  }
}
function compareSaved() {
  const [first, second] = savedReports.value;
  if (
    !savedCanCompare.value ||
    !first ||
    !second ||
    props.context !== props.currentContext()
  )
    return;
  // Decoded reports can carry private values. Retain only the existing
  // comparison model's names, statuses and field keys after deriving it.
  savedReports.value = [null, null];
  savedDifference.value = compareServiceConfigReports(first, second);
}
function clearLocal() {
  localGeneration++;
  localController?.abort();
  localController = null;
  localBusy.value = false;
  localError.value = false;
  comparison.value = null;
  if (fileInput.value) fileInput.value.value = "";
}
async function selectLocal(event: Event) {
  const input = event.target as HTMLInputElement;
  if (input !== fileInput.value) {
    input.value = "";
    return;
  }
  const file = input.files?.[0];
  // Clear the native filename immediately, permitting the same file next time.
  input.value = "";
  clearLocal();
  const currentArtifact = artifact.value;
  const context = artifactContext;
  if (
    !file ||
    !currentArtifact ||
    !props.active ||
    context !== props.context ||
    context !== props.currentContext()
  )
    return;
  const epoch = localGeneration,
    artifactEpoch = generation;
  const wallDeadline = Date.now() + 8000,
    monotonicDeadline = performance.now() + 8000;
  const owned = new AbortController();
  localController = owned;
  localBusy.value = true;
  const current = () =>
    localGeneration === epoch &&
    generation === artifactEpoch &&
    artifact.value === currentArtifact &&
    !owned.signal.aborted &&
    props.active &&
    props.context === context &&
    props.currentContext() === context;
  const checkDeadline = () => {
    if (Date.now() >= wallDeadline || performance.now() >= monotonicDeadline)
      throw new Error("Local comparison deadline");
  };
  try {
    const local = await readLocalServiceConfig(file, owned.signal);
    if (!current()) return;
    checkDeadline();
    const currentReport = parseServiceConfigReport(currentArtifact.text);
    checkDeadline();
    const result = compareServiceConfigReports(currentReport, local);
    checkDeadline();
    if (!current()) return;
    comparison.value = result;
  } catch {
    if (current()) localError.value = true;
  } finally {
    if (localGeneration === epoch) {
      localBusy.value = false;
      localController = null;
    }
  }
}
let generation = 0,
  controller: AbortController | null = null,
  artifactContext = "";
const allowed = computed(
  () =>
    props.active &&
    props.names.length > 0 &&
    props.names.length <= 128 &&
    Number.isSafeInteger(props.version) &&
    props.version >= 0,
);
function reset() {
  clearLocal();
  generation++;
  controller?.abort();
  controller = null;
  busy.value = false;
  artifact.value = null;
  artifactContext = "";
  error.value = null;
  download.clear();
  url.value = "";
}
watch(
  () => [
    props.context,
    props.active,
    props.version,
    props.locale,
    JSON.stringify(props.names),
  ],
  () => {
    reset();
    clearSaved();
  },
  { flush: "sync" },
);
onUnmounted(() => {
  reset();
  clearSaved();
});
async function generate() {
  if (!allowed.value || busy.value || props.currentContext() !== props.context)
    return;
  reset();
  const epoch = generation,
    context = props.context;
  const request = Object.freeze({
    version: props.version,
    names: Object.freeze([...props.names].sort()),
  });
  const owned = new AbortController();
  controller = owned;
  busy.value = true;
  const current = () =>
    generation === epoch &&
    !owned.signal.aborted &&
    props.active &&
    props.context === context &&
    props.currentContext() === context;
  try {
    const result = await exportServiceConfiguration(request, owned.signal);
    if (!current()) return;
    download.replace(result.blob);
    if (!current()) {
      download.clear();
      return;
    }
    artifact.value = result;
    artifactContext = context;
    url.value = download.url;
  } catch (cause) {
    if (!current()) return;
    if (cause instanceof APIError && cause.code === "unauthorized") {
      reset();
      emit("unauthorized");
      return;
    }
    const code = cause instanceof APIError ? cause.code : "";
    error.value =
      code === "config_conflict" || code === "identity_conflict"
        ? "changed"
        : code === "service_export_limit"
          ? "limit"
          : code === "service_export_busy" || code === "request_cancelled"
            ? "retry"
            : "error";
  } finally {
    if (generation === epoch) {
      busy.value = false;
      controller = null;
    }
  }
}
function clearReport(event: MouseEvent) {
  if (
    !clearButton.value ||
    event.target !== clearButton.value ||
    !artifact.value ||
    !props.active ||
    artifactContext !== props.context ||
    artifactContext !== props.currentContext()
  )
    return;
  const restoreFocus = document.activeElement === clearButton.value;
  reset();
  if (restoreFocus) generateButton.value?.focus({ preventScroll: true });
}
function downloadClick(event: MouseEvent) {
  if (
    !artifact.value ||
    !props.active ||
    artifactContext !== props.currentContext()
  ) {
    event.preventDefault();
    reset();
  }
}
</script>
<template>
  <section
    id="service-config-export"
    class="surface"
    aria-labelledby="service-config-export-title"
    data-orb-avoid
  >
    <h3 id="service-config-export-title">{{ t("title") }}</h3>
    <p>{{ t("scope") }}: {{ names.length }}</p>
    <details class="service-published">
      <summary>{{ t("details") }}</summary>
      <p class="caption">{{ t("help") }}</p>
      <p class="caption">{{ t("exclusions") }}</p>
    </details>
    <p class="feedback">{{ t("review") }}</p>
    <div class="actions">
      <button
        id="service-config-export-generate"
        ref="generateButton"
        type="button"
        :aria-busy="busy"
        :disabled="!allowed || busy"
        @click="generate"
      >
        {{ t("generate") }}
      </button>
      <button
        v-if="busy"
        id="service-config-export-cancel"
        type="button"
        @click="reset"
      >
        {{ t("cancel") }}
      </button>
      <a
        v-if="artifact && url"
        id="service-config-export-download"
        class="download-link"
        :href="url"
        :download="artifact.filename"
        @click="downloadClick"
        >{{ t("download") }}</a
      >
      <button
        v-if="artifact && url"
        :key="url"
        id="service-config-export-clear"
        ref="clearButton"
        type="button"
        @click="clearReport"
      >
        {{ t("clearReport") }}
      </button>
    </div>
    <p v-if="names.length > 128" class="feedback">{{ t("limit") }}</p>
    <p v-if="busy" role="status">{{ t("pending") }}</p>
    <p v-if="error" class="feedback danger" role="alert">{{ t(error) }}</p>
    <template v-if="artifact">
      <p role="status">{{ t("ready") }}: {{ artifact.bytes }}</p>
      <section aria-labelledby="service-config-compare-title" data-orb-avoid>
        <h4 id="service-config-compare-title">{{ t("compareTitle") }}</h4>
        <p id="service-config-compare-help" class="caption">
          {{ t("compareHelp") }}
        </p>
        <label for="service-config-compare-file">{{ t("compareFile") }}</label>
        <input
          id="service-config-compare-file"
          ref="fileInput"
          type="file"
          accept=".json,application/json"
          :aria-describedby="
            localError
              ? 'service-config-compare-help service-config-compare-error'
              : 'service-config-compare-help'
          "
          :aria-invalid="localError"
          :aria-busy="localBusy"
          @change="selectLocal"
        />
        <div class="actions">
          <button
            id="service-config-compare-clear"
            type="button"
            :disabled="!localBusy && !localError && !comparison"
            @click="clearLocal"
          >
            {{ t("compareClear") }}
          </button>
        </div>
        <p v-if="localBusy" id="service-config-compare-pending" role="status">
          {{ t("comparePending") }}
        </p>
        <p
          v-if="localError"
          id="service-config-compare-error"
          class="feedback danger"
          role="alert"
        >
          {{ t("compareError") }}
        </p>
        <div v-if="comparison" id="service-config-compare-results">
          <p role="status">
            <template v-for="status in statuses" :key="status"
              >{{ t(statusKey(status)) }}:
              {{
                comparison.rows.filter(
                  (row: ServiceConfigComparisonRow) => row.status === status,
                ).length
              }}.
            </template>
          </p>
          <ul>
            <li
              v-for="row in comparison.rows"
              :key="row.name"
              class="technical-wrap"
            >
              <strong>{{ row.name }}</strong
              >: {{ t(statusKey(row.status))
              }}<template v-if="row.fields.length"
                >; {{ t("compareFields") }}:
                {{ row.fields.join(", ") }}</template
              >
            </li>
          </ul>
        </div>
      </section>
      <details class="service-published">
        <summary>{{ t("preview") }}</summary>
        <pre
          id="service-config-export-preview"
          class="service-configuration technical-wrap"
          >{{ artifact.preview }}</pre
        >
      </details>
    </template>
    <details v-if="active" class="service-published" id="service-config-saved">
      <summary>{{ t("savedTitle") }}</summary>
      <p id="service-config-saved-help" class="caption">{{ t("savedHelp") }}</p>
      <div class="fields">
        <div v-for="slot in savedSlots" :key="slot">
          <label
            :for="`service-config-saved-${slot === 0 ? 'first' : 'second'}`"
          >
            {{ t(slot === 0 ? "savedFirst" : "savedSecond") }}
          </label>
          <input
            :id="`service-config-saved-${slot === 0 ? 'first' : 'second'}`"
            :ref="(element: unknown) => bindSavedInput(slot, element)"
            type="file"
            accept=".json,application/json"
            aria-describedby="service-config-saved-help"
            @change="selectSaved(slot, $event)"
          />
          <p v-if="savedBusy[slot]" role="status">{{ t("comparePending") }}</p>
          <p v-else-if="savedErrors[slot]" role="alert">
            {{ t("compareError") }}
          </p>
          <p v-else-if="savedReports[slot]" role="status">
            {{ t("savedReady") }}
          </p>
        </div>
      </div>
      <div class="actions">
        <button
          id="service-config-saved-compare"
          type="button"
          :disabled="!savedCanCompare"
          @click="compareSaved"
        >
          {{ t("savedRun") }}
        </button>
        <button
          id="service-config-saved-clear"
          type="button"
          @click="clearSaved"
        >
          {{ t("compareClear") }}
        </button>
      </div>
      <div v-if="savedDifference" id="service-config-saved-results">
        <p role="status">
          <template v-for="status in statuses" :key="status"
            >{{ t(savedStatusKey(status)) }}:
            {{
              savedDifference.rows.filter(
                (row: ServiceConfigComparisonRow) => row.status === status,
              ).length
            }}.
          </template>
        </p>
        <div class="actions">
          <button
            v-if="!differenceUrl"
            id="service-config-saved-prepare"
            ref="prepareButton"
            type="button"
            @click="prepareDifferenceFile"
          >
            {{ t("savedPrepare") }}
          </button>
          <a
            v-else
            id="service-config-saved-download"
            ref="differenceLink"
            class="download-link"
            :href="differenceUrl"
            download="happy-service-field-diff.json"
            @click="checkDifferenceLink"
            >{{ t("savedDownload") }}</a
          >
          <p v-if="differenceError" role="alert">{{ t("savedFileError") }}</p>
        </div>
        <ol>
          <li
            v-for="row in savedDifference.rows"
            :key="row.name"
            class="technical-wrap"
          >
            <strong>{{ row.name }}</strong
            >: {{ t(savedStatusKey(row.status)) }}
            <template v-if="row.fields.length">
              ; {{ t("compareFields") }}: {{ row.fields.join(", ") }}
            </template>
          </li>
        </ol>
      </div>
    </details>
  </section>
</template>
