<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, shallowRef, watch } from "vue";
import { APIError, type Spec } from "./api";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
import {
  bulkStopText,
  type BulkStopMessage,
} from "./service-bulk-stop-locales";
import {
  bulkStopAPI,
  type BulkStopReview,
  type BulkStopStatus,
  type BulkStopReceipts,
} from "./service-bulk-stop-api";
const props = defineProps<{
  rows: Spec[];
  version: number;
  identity?: number;
  session: string;
  owner: string;
  active: boolean;
  selectionKey: string;
  individualOnly: boolean;
  enrolled: boolean;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{
  state: [
    value: {
      session: string;
      owner: string;
      identity?: number;
      pending: boolean;
      unknown: boolean;
      awaiting: boolean;
    },
  ];
  unauthorized: [];
}>();
const t = (key: BulkStopMessage) => bulkStopText(props.locale, key);
function reason(code?: string): string {
  if (!code) return "";
  if (code === "capacity" || code === "storage_limit") return t("storage");
  if (code === "deadline") return t("deadline");
  if (code === "version_changed") return messages[props.locale].config_conflict;
  if (code === "cancelled") return t("cancelRequested");
  return code in messages[props.locale]
    ? messages[props.locale][code as MessageKey]
    : t("error");
}
const selected = ref<string[]>([]),
  review = shallowRef<BulkStopReview | null>(null),
  status = shallowRef<BulkStopStatus | null>(null),
  receipts = shallowRef<BulkStopReceipts | null>(null);
const busy = ref(false),
  submitted = ref(false),
  uncertain = ref(false),
  unavailable = ref(false),
  cancelRequested = ref(false),
  error = ref<BulkStopMessage | null>(null),
  expired = ref(false),
  denied = ref(false);
let generation = 0,
  controller: AbortController | null = null,
  timer: ReturnType<typeof setTimeout> | undefined,
  expiry: ReturnType<typeof setTimeout> | undefined;
let observedUntil = 0,
  observedMonotonicUntil = 0;
const terminal = computed(
  () =>
    !!status.value &&
    !["prepared", "running", "unknown"].includes(status.value.state),
);
const held = computed(
  () => busy.value || uncertain.value || (!!review.value && !terminal.value),
);
const selectable = computed(() =>
  props.rows.filter(
    (s) =>
      s.enabled && ["tcp", "udp", "http", "static"].includes(s.kind ?? "tcp"),
  ),
);
const allSelected = computed(
  () =>
    selectable.value.length > 0 &&
    selectable.value.every((s) => selected.value.includes(s.name)),
);
const canSelect = computed(
  () =>
    props.active &&
    props.enrolled &&
    !props.blocked &&
    !review.value &&
    !busy.value,
);
const canApprove = computed(
  () =>
    !!review.value &&
    !submitted.value &&
    !uncertain.value &&
    !expired.value &&
    !busy.value &&
    !props.blocked &&
    props.active &&
    (!status.value || status.value.state === "prepared"),
);
function publish() {
  emit("state", {
    session: props.session,
    owner: props.owner,
    identity: props.identity,
    pending: busy.value || status.value?.state === "running",
    unknown: uncertain.value || status.value?.state === "unknown",
    awaiting:
      !!review.value &&
      !terminal.value &&
      (!submitted.value || status.value?.state === "prepared"),
  });
}
watch([busy, review, status, uncertain, submitted], publish, { flush: "sync" });
function stopTimer() {
  clearTimeout(timer);
  timer = undefined;
}
function invalidate() {
  generation++;
  controller?.abort();
  controller = null;
  stopTimer();
  clearTimeout(expiry);
  busy.value = false;
}
function reset() {
  invalidate();
  selected.value = [];
  review.value = null;
  status.value = null;
  receipts.value = null;
  submitted.value = false;
  uncertain.value = false;
  unavailable.value = false;
  cancelRequested.value = false;
  error.value = null;
  expired.value = false;
  denied.value = false;
  observedUntil = observedMonotonicUntil = 0;
}
watch(() => [props.session, props.owner, props.identity], reset, {
  flush: "sync",
});
watch(
  () => [props.selectionKey, props.active],
  () => {
    selected.value = [];
    if (busy.value && !review.value) invalidate();
    if (!props.active) stopTimer();
    if (review.value && !submitted.value && !busy.value) void cancel();
    else if (props.active) schedule();
  },
  { flush: "sync" },
);
// A batch's own successful items advance this version. Never discard its manifest or re-sign it.
watch(
  () => props.version,
  () => {
    selected.value = [];
    if (review.value && !submitted.value) {
      expired.value = true;
      stopTimer();
    }
  },
  { flush: "sync" },
);
function toggle(name: string) {
  if (!canSelect.value || !selectable.value.some((s) => s.name === name))
    return;
  selected.value = selected.value.includes(name)
    ? selected.value.filter((n) => n !== name)
    : [...selected.value, name];
}
function selectPage() {
  if (!canSelect.value || props.individualOnly) return;
  selected.value = allSelected.value ? [] : selectable.value.map((s) => s.name);
}
function visible() {
  return (
    typeof document === "undefined" || document.visibilityState !== "hidden"
  );
}
function observationExpired() {
  return (
    Date.now() >= observedUntil || performance.now() >= observedMonotonicUntil
  );
}
function schedule() {
  stopTimer();
  if (
    !props.active ||
    !visible() ||
    busy.value ||
    uncertain.value ||
    !submitted.value ||
    status.value?.state !== "running" ||
    observationExpired()
  )
    return;
  timer = setTimeout(() => {
    if (props.active && visible() && !observationExpired()) void check();
  }, 1000);
}
function visibility() {
  if (!visible()) stopTimer();
  else schedule();
}
document.addEventListener("visibilitychange", visibility);
function applyStatus(value: BulkStopStatus) {
  status.value = value;
  cancelRequested.value = value.cancelRequested;
  uncertain.value = value.state === "unknown";
  error.value = null;
  if (value.state === "running") {
    const remaining = Math.max(
      0,
      Math.min(
        30 * 60 * 1000,
        value.deadlineAt ? Date.parse(value.deadlineAt) - Date.now() : Infinity,
      ),
    );
    observedUntil = Math.min(observedUntil || Infinity, Date.now() + remaining);
    observedMonotonicUntil = Math.min(
      observedMonotonicUntil || Infinity,
      performance.now() + remaining,
    );
  }
}
async function request(
  action: (signal: AbortSignal) => Promise<void>,
  mutation = false,
) {
  if (busy.value) return;
  const own = ++generation;
  controller = new AbortController();
  const signal = controller.signal;
  busy.value = true;
  stopTimer();
  error.value = null;
  try {
    await action(signal);
  } catch (e) {
    if (own !== generation) return;
    const code =
      typeof e === "object" && e && "code" in e ? String(e.code) : "";
    error.value =
      code === "bulk_stop_response_invalid"
        ? "invalid"
        : mutation || submitted.value
          ? "unverified"
          : "error";
    if (review.value) {
      status.value = null;
      receipts.value = null;
      uncertain.value = true;
      if (code === "forbidden" || code === "unauthorized") denied.value = true;
      if (code === "bulk_stop_unavailable") {
        unavailable.value = true;
        denied.value = true;
        error.value = "unavailable";
      }
    }
    if (code === "unauthorized") emit("unauthorized");
  } finally {
    if (own === generation) {
      busy.value = false;
      controller = null;
      schedule();
    }
  }
}
async function preview() {
  if (!canSelect.value || !selected.value.length) return;
  const names = [...selected.value],
    version = props.version,
    own = generation + 1;
  await request(async (signal) => {
    const value = await bulkStopAPI.preview(names, version, signal);
    if (own !== generation) return;
    if (version !== props.version || !props.active) {
      return;
    }
    if (
      value.items.some(
        (item) =>
          (props.rows.find((row) => row.name === item.name)?.kind ?? "tcp") !==
          item.kind,
      )
    )
      throw new APIError("bulk_stop_response_invalid");
    review.value = value;
    status.value = null;
    receipts.value = null;
    expired.value = Date.parse(value.expiresAt) <= Date.now();
    clearTimeout(expiry);
    expiry = setTimeout(
      () => {
        expired.value = true;
      },
      Math.max(0, Date.parse(value.expiresAt) - Date.now()),
    );
    await nextTick();
    if (own === generation)
      document.getElementById("bulk-stop-review")?.focus();
  });
}
async function execute() {
  if (!canApprove.value || !review.value) return;
  const manifest = review.value;
  submitted.value = true;
  observedUntil = Date.now() + 30 * 60 * 1000;
  observedMonotonicUntil = performance.now() + 30 * 60 * 1000;
  const own = generation + 1;
  await request(async (signal) => {
    const value = await bulkStopAPI.execute(manifest, signal);
    if (own !== generation) return;
    applyStatus(value);
  }, true);
}
async function check() {
  if (!review.value || busy.value) return;
  const manifest = review.value,
    own = generation + 1;
  await request(async (signal) => {
    const value = await bulkStopAPI.status(manifest, signal);
    if (own !== generation) return;
    unavailable.value = false;
    denied.value = false;
    applyStatus(value);
  });
}
async function cancel() {
  if (!review.value || busy.value || terminal.value) return;
  const manifest = review.value,
    own = generation + 1;
  await request(async (signal) => {
    const value = await bulkStopAPI.cancel(manifest, signal);
    if (own !== generation) return;
    cancelRequested.value = true;
    if ("state" in value) applyStatus(value);
    else {
      status.value = null;
      receipts.value = null;
      denied.value = true;
      uncertain.value = true;
      error.value = "unverified";
    }
  }, true);
}
async function checkReceipts() {
  if (!review.value || busy.value) return;
  const manifest = review.value,
    own = generation + 1;
  await request(async (signal) => {
    const value = await bulkStopAPI.receipts(manifest, signal);
    if (own !== generation) return;
    receipts.value = value;
    uncertain.value = true;
    error.value = "unavailable";
  });
}
function close() {
  if (busy.value || !terminal.value || uncertain.value) return;
  reset();
  void nextTick(() => document.getElementById("bulk-stop-preview")?.focus());
}
// A handoff can clear an unsubmitted selection, never discard a review or receipt.
const canHandoff = computed(
  () => props.enrolled && !props.blocked && !review.value && !busy.value,
);
function clearSelectionForHandoff() {
  if (!canHandoff.value) return false;
  selected.value = [];
  return true;
}
defineExpose({
  selected,
  canSelect,
  toggle,
  canHandoff,
  clearSelectionForHandoff,
});
onUnmounted(() => {
  invalidate();
  document.removeEventListener("visibilitychange", visibility);
});
</script>
<template>
  <section
    v-show="active || held || !!review"
    id="bulk-stop-panel"
    class="surface"
    aria-labelledby="bulk-stop-title"
  >
    <h2 id="bulk-stop-title" tabindex="-1">{{ t("title") }}</h2>
    <p class="caption" data-orb-avoid>{{ t("scope") }}</p>
    <p v-if="!enrolled" role="status">{{ t("identity") }}</p>
    <template v-if="active && !review">
      <p v-if="blocked" role="status">{{ t("blocked") }}</p>
      <p v-if="individualOnly" id="bulk-stop-assistant-scope">
        {{ t("assistantScope") }}
      </p>
      <label v-else
        ><input
          id="bulk-stop-select-page"
          type="checkbox"
          :checked="allSelected"
          :indeterminate="selected.length > 0 && !allSelected"
          :disabled="!canSelect || !selectable.length"
          @change="selectPage"
        />{{ t("select") }}</label
      >

      <p role="status">{{ t("selected") }}: {{ selected.length }}</p>
      <button
        id="bulk-stop-preview"
        type="button"
        :disabled="!canSelect || !selected.length"
        @click="preview"
      >
        {{ t("preview") }}
      </button>
    </template>
    <section
      v-if="review"
      id="bulk-stop-review"
      class="review"
      tabindex="-1"
      :aria-label="t('title')"
    >
      <p data-orb-avoid>{{ t("risk") }}</p>
      <p data-orb-avoid>{{ t("capacity") }}</p>
      <p data-orb-avoid>{{ t("recovery") }}</p>
      <template v-if="!denied">
        <p>{{ t("selected") }}: {{ review.items.length }}</p>
        <p class="technical-wrap">
          {{ review.batchId }} · {{ review.digest }} ·
          {{ review.baseVersion }} · {{ review.expiresAt }}
        </p>
        <ol>
          <li
            v-for="(item, index) in review.items"
            :key="item.childPlanId"
            class="technical-wrap"
          >
            {{ item.name }} · {{ item.kind }} · true → false
            <details>
              <summary>{{ item.childPlanId }}</summary>
              <p>{{ item.beforeDigest }} → {{ item.afterDigest }}</p>
            </details>
            <strong v-if="status">{{ t(status.items[index]!.state) }}</strong>
            <p v-if="status?.items[index]?.code">
              {{ reason(status.items[index]!.code) }}
            </p>
          </li>
        </ol></template
      >
      <ol
        v-if="receipts"
        id="bulk-stop-receipt-results"
        :aria-label="t('receipts')"
      >
        <li
          v-for="item in receipts.items"
          :key="item.childPlanId"
          class="technical-wrap"
        >
          <template v-if="item.observation === 'receipt'"
            >{{ item.name }} · {{ t(item.job.status) }} · {{ item.job.id }} ·
            {{ item.job.version }}
            <p v-if="item.job.code">{{ reason(item.job.code) }}</p></template
          >
          <span v-else>{{ t("unresolved") }}</span>
        </li>
      </ol>
      <p v-if="status" role="status">{{ t(status.state) }}</p>
      <p v-if="status?.code">{{ reason(status.code) }}</p>
      <p v-if="expired && !submitted" role="status">{{ t("expired") }}</p>
      <p v-if="cancelRequested" role="status">{{ t("cancelRequested") }}</p>
      <div class="actions">
        <button
          v-if="!submitted && !terminal"
          id="bulk-stop-approve"
          class="primary"
          type="button"
          :disabled="!canApprove"
          @click="execute"
        >
          {{ t("approve") }}</button
        ><button
          v-if="!terminal"
          id="bulk-stop-cancel"
          type="button"
          :disabled="busy"
          @click="cancel"
        >
          {{ t("cancel") }}</button
        ><button
          id="bulk-stop-check"
          type="button"
          :disabled="busy"
          @click="check"
        >
          {{ t("check") }}</button
        ><button
          v-if="unavailable || uncertain"
          id="bulk-stop-receipts"
          type="button"
          :disabled="busy"
          @click="checkReceipts"
        >
          {{ t("receipts") }}</button
        ><button
          v-if="terminal && !uncertain"
          id="bulk-stop-close"
          type="button"
          :disabled="busy"
          @click="close"
        >
          {{ t("clear") }}
        </button>
      </div>
    </section>
    <p v-if="busy" role="status">{{ t("running") }}</p>
    <p v-if="error" class="feedback danger" role="alert">{{ t(error) }}</p>
  </section>
</template>
