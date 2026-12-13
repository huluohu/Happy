<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { APIError } from "./api";
import { SessionReadGate } from "./session-read-gate";
import {
  decodeStorageCapacity,
  formatStorageBytes,
  filesystemOccupancyPercent,
  type StorageCapacityReport,
} from "./storage-capacity-model";
import {
  storageCapacityMessages,
  type StorageCapacityMessageKey,
} from "./storage-capacity-locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  canRead: boolean;
  request: () => Promise<unknown>;
  locale: Locale;
}>();
const emit = defineEmits<{
  "auth-failure": [
    context: { session: string; owner: string; identity: number },
  ];
}>();
const t = (key: StorageCapacityMessageKey) =>
  storageCapacityMessages[props.locale][key];
const gate = new SessionReadGate();
let mounted = true;
type Observed = Extract<StorageCapacityReport, { status: "observed" }>;
const baseline = ref<Observed | null>(null);
const selection = ref<{ count: number; bytes: bigint } | null>(null);
const report = ref<StorageCapacityReport | null>(null),
  reading = ref(false),
  status = ref<
    "reading" | "observed" | "busy" | "error" | "unsupported" | "unavailable"
  >("unavailable");
const allowed = computed(
  () =>
    props.canRead === true &&
    !!props.sessionStamp &&
    !!props.ownerStamp &&
    Number.isSafeInteger(props.identityVersion) &&
    props.identityVersion >= 0,
);
// A native picker can finish after a refresh or an identity change. Bind
// its result to the exact observation, even if the next sample is identical.
const estimateFileCapacity = computed(() => {
  const observed = report.value;
  return (event: Event) => estimate(event, observed);
});
function estimate(event: Event, observed: StorageCapacityReport | null) {
  const input = event.currentTarget as HTMLInputElement;
  if (
    !mounted ||
    !allowed.value ||
    reading.value ||
    report.value?.status !== "observed" ||
    report.value !== observed
  ) {
    input.value = "";
    return;
  }
  selection.value = null;
  try {
    const files = input.files;
    if (!files?.length) return;
    let bytes = 0n;
    for (let i = 0; i < files.length; i++) {
      const size = files[i].size;
      if (!Number.isSafeInteger(size) || size < 0) return;
      bytes += BigInt(size);
    }
    selection.value = { count: files.length, bytes };
  } finally {
    input.value = "";
  }
}
const preflight = computed(() => {
  const current = report.value;
  if (
    !allowed.value ||
    reading.value ||
    !selection.value ||
    current?.status !== "observed"
  )
    return null;
  const { bytes, count } = selection.value;
  const format = new Intl.NumberFormat(formatLocale(props.locale));
  const shortfall = bytes - BigInt(current.capacity.availableBytes);
  return {
    count: format.format(count),
    bytes: format.format(bytes),
    shortfall:
      !current.capacity.readOnly && shortfall > 0n
        ? format.format(shortfall)
        : null,
    status: current.capacity.readOnly
      ? ("preflightReadOnly" as const)
      : shortfall <= 0n
        ? ("preflightFits" as const)
        : ("preflightTooLarge" as const),
  };
});
// Compare the server observation timestamps at full RFC3339Nano precision.
function timeKey(stamp: string) {
  return (
    stamp.slice(0, 19) +
    (stamp.slice(19, -1).split(".")[1] ?? "").padEnd(9, "0")
  );
}
function pinBaseline() {
  if (allowed.value && !reading.value && report.value?.status === "observed")
    baseline.value = {
      ...report.value,
      capacity: { ...report.value.capacity },
    };
}
function clearBaseline() {
  baseline.value = null;
}
const deltaKeys = [
  ["total", "totalBytes"],
  ["free", "freeBytes"],
  ["available", "availableBytes"],
] as const;
const comparison = computed(() => {
  const before = baseline.value;
  const after = report.value;
  if (
    !allowed.value ||
    reading.value ||
    !before ||
    after?.status !== "observed" ||
    before.target !== after.target ||
    timeKey(after.sampledAt) <= timeKey(before.sampledAt)
  )
    return null;
  const number = new Intl.NumberFormat(formatLocale(props.locale));
  return deltaKeys.map(([label, key]) => {
    const change = BigInt(after.capacity[key]) - BigInt(before.capacity[key]);
    const sign = change < 0n ? "−" : change > 0n ? "+" : "";
    return {
      label,
      bytes: sign + number.format(change < 0n ? -change : change),
    };
  });
});
async function refresh() {
  if (!mounted || !allowed.value || reading.value) return;
  const context = {
    session: props.sessionStamp,
    owner: props.ownerStamp,
    identity: props.identityVersion,
  };
  const current = () =>
    mounted &&
    allowed.value &&
    context.session === props.sessionStamp &&
    context.owner === props.ownerStamp &&
    context.identity === props.identityVersion;
  selection.value = null;
  reading.value = true;
  status.value = "reading";
  await gate.run(
    props.request,
    (value) => {
      if (!current()) return;
      const next = decodeStorageCapacity(value);
      if (
        next.status !== "observed" ||
        (baseline.value &&
          (next.target !== baseline.value.target ||
            timeKey(next.sampledAt) < timeKey(baseline.value.sampledAt)))
      )
        clearBaseline();
      report.value = next;
      status.value = next.status;
      reading.value = false;
    },
    (error) => {
      if (!current()) return;
      report.value = null;
      clearBaseline();
      reading.value = false;
      status.value =
        error instanceof APIError && error.code === "storage_capacity_busy"
          ? "busy"
          : "error";
      if (error instanceof APIError && error.code === "unauthorized")
        emit("auth-failure", context);
    },
  );
}
watch(
  () => [
    props.sessionStamp,
    props.ownerStamp,
    props.identityVersion,
    props.canRead,
  ],
  () => {
    gate.invalidate();
    report.value = null;
    selection.value = null;
    clearBaseline();
    reading.value = false;
    status.value = "unavailable";
    if (allowed.value) void refresh();
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(() => {
  mounted = false;
  gate.invalidate();
  report.value = null;
  selection.value = null;
  clearBaseline();
  reading.value = false;
});
const occupancy = computed(() =>
  report.value?.status === "observed"
    ? new Intl.NumberFormat(formatLocale(props.locale), {
        maximumFractionDigits: 2,
      }).format(
        filesystemOccupancyPercent(
          report.value.capacity.totalBytes,
          report.value.capacity.freeBytes,
        ),
      ) + "%"
    : "",
);
</script>
<template>
  <section
    id="storage-capacity"
    class="surface"
    :aria-busy="reading"
    aria-labelledby="storage-heading"
  >
    <div class="service-editor-heading" data-orb-avoid>
      <h2 id="storage-heading">{{ t("title") }}</h2>
      <button
        v-if="allowed"
        id="storage-refresh"
        type="button"
        :disabled="reading"
        @click="refresh"
      >
        {{ t("refresh") }}
      </button>
    </div>
    <h3 id="storage-target" data-orb-avoid>{{ t("target") }}</h3>
    <p id="storage-scope" class="caption" data-orb-avoid>{{ t("scope") }}</p>
    <p v-if="!allowed" id="storage-denied" role="status" data-orb-avoid>
      {{ t("denied") }}
    </p>
    <template v-else>
      <p id="storage-status" role="status" aria-live="polite" data-orb-avoid>
        {{ t(status) }}
      </p>
      <p v-if="report && reading" id="storage-historical" data-orb-avoid>
        {{ t("historical") }}
      </p>
      <div
        v-if="report"
        :id="
          reading
            ? 'storage-previous'
            : report.status === 'observed'
              ? 'storage-current'
              : 'storage-result'
        "
      >
        <p v-if="report.status !== 'observed'" data-orb-avoid>
          {{ t(report.reason) }}
        </p>
        <dl class="proxy-observations" data-orb-avoid>
          <div>
            <dt>{{ t("sampled") }}</dt>
            <dd>
              <time :datetime="report.sampledAt" class="technical-wrap">{{
                report.sampledAt
              }}</time>
            </dd>
          </div>
          <template v-if="report.status === 'observed'">
            <div>
              <dt>{{ t("total") }}</dt>
              <dd id="storage-total">
                {{ formatStorageBytes(report.capacity.totalBytes) }}
              </dd>
            </div>
            <div>
              <dt>{{ t("free") }}</dt>
              <dd id="storage-free">
                {{ formatStorageBytes(report.capacity.freeBytes) }}
              </dd>
            </div>
            <div>
              <dt>{{ t("available") }}</dt>
              <dd id="storage-available">
                {{ formatStorageBytes(report.capacity.availableBytes) }}
              </dd>
            </div>
            <div>
              <dt>{{ t("occupancy") }}</dt>
              <dd id="storage-occupancy">{{ occupancy }}</dd>
            </div>
            <div>
              <dt>{{ t("readOnly") }}</dt>
              <dd id="storage-read-only">
                {{ t(report.capacity.readOnly ? "yes" : "no") }}
              </dd>
            </div>
          </template>
        </dl>
      </div>
      <div
        v-if="allowed && !reading && report?.status === 'observed'"
        data-orb-avoid
      >
        <h3>{{ t("preflightTitle") }}</h3>
        <p id="storage-preflight-help" class="caption">
          {{ t("preflightHelp") }} {{ t("preflightScope") }}
        </p>
        <label for="storage-preflight-file">{{ t("preflightFile") }}</label>
        <input
          id="storage-preflight-file"
          type="file"
          multiple
          aria-describedby="storage-preflight-help"
          v-on="{ change: estimateFileCapacity }"
        />
        <p role="status" class="technical-wrap">
          <span v-if="preflight" id="storage-preflight-result">
            {{ t("target") }} · {{ t("preflightCount") }}:
            <span id="storage-selection-count">{{ preflight.count }}</span> ·
            {{ t("preflightSize") }}: {{ preflight.bytes }} B ·
            {{ t(preflight.status) }}
            <template v-if="preflight.shortfall">
              {{ t("preflightShortfall") }}:
              <span id="storage-capacity-shortfall"
                >{{ preflight.shortfall }} B</span
              >
            </template>
          </span>
        </p>
      </div>
      <div v-if="report?.status === 'observed' || baseline" data-orb-avoid>
        <h3 id="storage-compare-heading">{{ t("comparison") }}</h3>
        <p class="caption">{{ t("comparisonHelp") }}</p>
        <div class="actions">
          <button
            v-if="report?.status === 'observed'"
            id="storage-pin-baseline"
            type="button"
            :disabled="reading"
            @click="pinBaseline"
          >
            {{ t("pinBaseline") }}
          </button>
          <button
            id="storage-clear-baseline"
            type="button"
            :disabled="!baseline"
            @click="clearBaseline"
          >
            {{ t("clearBaseline") }}
          </button>
        </div>
        <p v-if="baseline">
          {{ t("baselineTime") }}:
          <time
            id="storage-baseline-time"
            :datetime="baseline.sampledAt"
            class="technical-wrap"
            >{{ baseline.sampledAt }}</time
          >
        </p>
        <dl
          v-if="comparison"
          id="storage-capacity-deltas"
          class="proxy-observations"
          aria-labelledby="storage-compare-heading"
        >
          <div v-for="item in comparison" :key="item.label">
            <dt>{{ t(item.label) }} ({{ t("deltaBytes") }})</dt>
            <dd :id="'storage-delta-' + item.label" class="technical-wrap">
              {{ item.bytes }}
            </dd>
          </div>
        </dl>
        <p v-else-if="baseline && !reading" role="status">
          {{ t("needLaterSample") }}
        </p>
      </div>
    </template>
  </section>
</template>
