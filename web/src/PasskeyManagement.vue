<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { APIError } from "./api";
import {
  passkeyNotAcceptedProof,
  type PasskeyNotAcceptedProof,
} from "./passkey-api";
import { messages } from "./locales";
import { ReadEpoch } from "./request-gate";
import { browserPasskeys } from "./passkey-browser";
import { passkeyHex as hex, passkeyText } from "./passkey-codec";
import {
  decodePasskeyView,
  decodePasskeyRegistration,
  decodePasskeyPlan,
  decodePasskeyJob,
  decodePasskeyRecovery,
  passkeyRecoveryFromPlan,
  passkeyRecoveryKey,
  discoverPasskeyJob,
  type PasskeyTransport,
  type PasskeyBrowserAdapter,
  type PasskeyView,
  type PasskeyPlan,
  type PasskeyRecovery,
  type PasskeyJob,
} from "./passkey-model";
import { passkeyMessages, type PasskeyMessageKey } from "./passkey-locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  active: boolean;
  canManage: boolean;
  externallyBlocked: boolean;
  sessionStamp: string;
  ownerStamp: string;
  version: number;
  identityVersion: number;
  locale: Locale;
  jobs: unknown[];
  stateReading?: boolean;
  stateFailed?: boolean;
  recoveries: PasskeyRecovery[];
  request: PasskeyTransport;
  browser?: PasskeyBrowserAdapter;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  unresolved: [PasskeyRecovery[]];
  settled: [PasskeyRecovery, PasskeyJob];
  "not-accepted": [PasskeyRecovery, PasskeyNotAcceptedProof];
  refresh: [];
  unauthorized: [{ session: string; owner: string; identity: number }];
}>();
const t = (key: PasskeyMessageKey) => passkeyMessages[props.locale][key];
const view = ref<PasskeyView | null>(null),
  mode = ref<"enroll" | "delete">("enroll"),
  label = ref(""),
  selected = ref(""),
  password = ref(""),
  review = ref<PasskeyPlan | null>(null),
  records = ref<PasskeyRecovery[]>([]),
  reading = ref(false),
  busy = ref(false),
  phase = ref<"browserPrompt" | "submitting" | null>(null),
  error = ref<PasskeyMessageKey | null>(null),
  notice = ref<PasskeyMessageKey | null>(null),
  ambiguous = ref(new Set<string>()),
  invalidEvidence = ref(false),
  composing = ref(false);
const inventoryQuery = ref("");
const inventoryState = ref<"all" | "active" | "inactive">("all");
const inventoryRows = computed(() => {
  const query = inventoryQuery.value.trim().toLowerCase();
  return (view.value?.devices ?? []).filter(
    (device) =>
      (inventoryState.value === "all" ||
        device.active === (inventoryState.value === "active")) &&
      device.label.toLowerCase().includes(query),
  );
});
function resetInventory() {
  inventoryQuery.value = "";
  inventoryState.value = "all";
}
const gate = new ReadEpoch(),
  closed = new Set<string>();
let alive = true,
  controller: AbortController | undefined,
  expiryTimer: ReturnType<typeof setTimeout> | undefined,
  focusEpoch = 0,
  updatingView = false;
const readable = computed(
  () =>
    props.active &&
    props.canManage &&
    hex(props.sessionStamp, 64) &&
    hex(props.ownerStamp, 64) &&
    Number.isSafeInteger(props.identityVersion) &&
    props.identityVersion >= 1,
);
const own = computed(() =>
  readable.value
    ? records.value.filter((e) => e.ownerStamp === props.ownerStamp)
    : [],
);
const chosen = computed(() =>
  view.value?.devices.find((d) => d.id === selected.value),
);
const held = computed(
  () =>
    !readable.value ||
    props.stateFailed ||
    !view.value ||
    props.externallyBlocked ||
    busy.value ||
    reading.value ||
    own.value.length > 0 ||
    invalidEvidence.value,
);
const scope = () => ({
  session: props.sessionStamp,
  owner: props.ownerStamp,
  identity: props.identityVersion,
  version: props.version,
});
const current = (ticket: number, c: ReturnType<typeof scope>) =>
  alive &&
  readable.value &&
  gate.accepts(ticket) &&
  c.session === props.sessionStamp &&
  c.owner === props.ownerStamp &&
  c.identity === props.identityVersion &&
  c.version === props.version;
function clearReview() {
  review.value = null;
  if (expiryTimer !== undefined) clearTimeout(expiryTimer);
  expiryTimer = undefined;
}
function publish() {
  emit(
    "unresolved",
    JSON.parse(
      JSON.stringify(records.value.map((e) => decodePasskeyRecovery(e))),
    ),
  );
}
function report(
  e: unknown,
  c: ReturnType<typeof scope>,
  fallback: PasskeyMessageKey = "failure",
) {
  const code =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "passkey_invalid";
  error.value =
    code === "passkey_browser_unavailable"
      ? "browserUnavailable"
      : code === "passkey_browser_cancelled"
        ? "browserCancelled"
        : fallback;
  if (code === "unauthorized")
    emit("unauthorized", {
      session: c.session,
      owner: c.owner,
      identity: c.identity,
    });
}
function focusChanged(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease(region = "passkey-review") {
  return {
    epoch: focusEpoch,
    owned: !!document.getElementById(region)?.contains(document.activeElement),
  };
}
async function restore(
  f: ReturnType<typeof lease>,
  id: string,
  c: ReturnType<typeof scope>,
) {
  await nextTick();
  if (
    alive &&
    props.active &&
    props.sessionStamp === c.session &&
    props.ownerStamp === c.owner &&
    f.owned &&
    f.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
function discover() {
  const conflicts = new Set<string>();
  const plans = new Map<string, string>();
  let changed = false;
  records.value = records.value.map((e) => {
    const key = passkeyRecoveryKey(e);
    if (e.ownerStamp !== props.ownerStamp) return e;
    const old = plans.get(e.planId);
    if (old && old !== key) {
      conflicts.add(old);
      conflicts.add(key);
    } else plans.set(e.planId, key);
    const found = discoverPasskeyJob(props.jobs, e);
    if (found.ambiguous) conflicts.add(key);
    if (found.jobId && e.jobId === null) {
      changed = true;
      return { ...e, jobId: found.jobId };
    }
    return e;
  });
  ambiguous.value = conflicts;
  if (changed) publish();
}
function mergeEvidence() {
  const all = [...records.value, ...props.recoveries],
    map = new Map<string, PasskeyRecovery>();
  invalidEvidence.value = false;
  for (const value of all) {
    try {
      const e = decodePasskeyRecovery(value),
        key = passkeyRecoveryKey(e);
      if (closed.has(key)) continue;
      const old = map.get(key);
      if (old?.jobId && e.jobId && old.jobId !== e.jobId)
        invalidEvidence.value = true;
      map.set(key, old?.jobId ? old : e);
    } catch {
      invalidEvidence.value = true;
    }
  }
  records.value = [...map.values()];
  discover();
}
function refreshDevices() {
  if (
    !alive ||
    !readable.value ||
    props.stateReading ||
    reading.value ||
    busy.value ||
    review.value
  )
    return;
  // A failed account read closes the device transport. Only the operator
  // requests this session check; a later click reads the device list.
  if (props.stateFailed) emit("refresh");
  else return load();
}
async function load() {
  if (!readable.value || props.stateFailed || reading.value || busy.value)
    return;
  const ticket = gate.begin(),
    c = scope();
  controller?.abort();
  controller = new AbortController();
  reading.value = true;
  error.value = null;
  try {
    const value = await props.request("devices", undefined, controller.signal);
    if (!current(ticket, c)) return;
    const next = decodePasskeyView(value, {
      origin: window.location.origin,
      identityVersion: c.identity,
    });
    updatingView = true;
    view.value = next;
    // A refreshed device book requires an explicit fresh target selection.
    selected.value = "";
    password.value = "";
    updatingView = false;
  } catch (e) {
    if (current(ticket, c)) {
      view.value = null;
      updatingView = true;
      selected.value = "";
      password.value = "";
      updatingView = false;
      if (e instanceof APIError && e.code === "passkey_transport_denied")
        notice.value = "unavailable";
      else report(e, c);
    }
  } finally {
    if (current(ticket, c)) reading.value = false;
  }
}
async function cancelKnown(plan: PasskeyPlan) {
  try {
    await props.request("cancel", { planId: plan.id });
  } catch {
    /* original approval expiry remains authoritative */
  }
}
function retainReview(plan: PasskeyPlan) {
  clearReview();
  review.value = plan;
  expiryTimer = setTimeout(
    () => {
      if (review.value?.id !== plan.id || busy.value) return;
      const f = lease(),
        c = scope();
      clearReview();
      password.value = "";
      error.value = "expired";
      void cancelKnown(plan);
      void restore(f, "passkey-prepare", c);
    },
    Math.max(1, Math.min(121000, Date.parse(plan.expires) - Date.now())),
  );
}
async function selectRemovalTarget(id: string, event: MouseEvent) {
  if (
    held.value ||
    review.value ||
    composing.value ||
    !view.value?.devices.some((d) => d.id === id)
  )
    return;
  const origin = scope();
  const button = event.currentTarget;
  const focus = focusEpoch;
  mode.value = "delete";
  selected.value = id;
  password.value = "";
  await nextTick();
  const now = scope();
  if (
    alive &&
    !held.value &&
    !review.value &&
    mode.value === "delete" &&
    chosen.value?.id === id &&
    focusEpoch === focus &&
    now.session === origin.session &&
    now.owner === origin.owner &&
    now.identity === origin.identity &&
    now.version === origin.version &&
    (document.activeElement === button ||
      document.activeElement === document.body)
  )
    document.getElementById("passkey-password")?.focus();
}
async function prepare() {
  if (held.value || review.value || composing.value) return;
  const selectedDevice = chosen.value,
    operation =
      mode.value === "enroll"
        ? "identity.passkey.enroll"
        : "identity.passkey.delete";
  if (
    !password.value ||
    (mode.value === "enroll" &&
      (!passkeyText(label.value, 1, 64) || !label.value.trim())) ||
    (mode.value === "delete" && !selectedDevice)
  ) {
    error.value = "invalid";
    await nextTick();
    document
      .getElementById(
        !password.value
          ? "passkey-password"
          : mode.value === "enroll"
            ? "passkey-label"
            : "passkey-device",
      )
      ?.focus();
    return;
  }
  const snapshot = view.value!;
  const expected = {
    operation,
    label: mode.value === "enroll" ? label.value : selectedDevice!.label,
    deviceId: mode.value === "delete" ? selectedDevice!.id : undefined,
    origin: mode.value === "enroll" ? snapshot.origin : selectedDevice!.origin,
    rpId: mode.value === "enroll" ? snapshot.rpId : selectedDevice!.rpId,
    version: props.version,
    identityVersion: props.identityVersion,
    passkeyVersion: snapshot.version,
  } as const;
  const secret = password.value;
  password.value = "";
  const ticket = gate.begin(),
    c = scope(),
    flow = new AbortController();
  controller?.abort();
  controller = flow;
  busy.value = true;
  error.value = notice.value = null;
  let attempt = "";
  try {
    let result: unknown;
    if (operation === "identity.passkey.enroll") {
      const browser = props.browser ?? browserPasskeys();
      const value = await props.request(
        "enroll-begin",
        { currentPassword: secret, label: expected.label },
        flow.signal,
      );
      if (!current(ticket, c)) return;
      const creation = decodePasskeyRegistration(value, window.location.origin);
      attempt = creation.id;
      phase.value = "browserPrompt";
      const response = await browser.create(creation, flow.signal);
      if (!current(ticket, c) || flow.signal.aborted) return;
      phase.value = "submitting";
      result = await props.request(
        "enroll-preview",
        { attemptId: creation.id, response },
        flow.signal,
      );
      attempt = "";
    } else {
      result = await props.request(
        "delete-preview",
        { deviceId: selectedDevice!.id, currentPassword: secret },
        flow.signal,
      );
    }
    if (!current(ticket, c)) return;
    const plan = await decodePasskeyPlan(result, expected);
    if (!current(ticket, c)) return;
    if (
      operation === "identity.passkey.enroll" &&
      snapshot.devices.some((d) => d.id === plan.deviceId)
    )
      throw Error("passkey_invalid");
    retainReview(plan);
  } catch (e) {
    if (current(ticket, c)) report(e, c);
  } finally {
    if (attempt)
      void props
        .request("enroll-cancel", { attemptId: attempt })
        .catch(() => {});
    if (current(ticket, c)) {
      busy.value = false;
      phase.value = null;
    }
  }
}
async function cancel() {
  const plan = review.value;
  if (!plan || busy.value) return;
  const f = lease(),
    c = scope(),
    ticket = gate.begin();
  busy.value = true;
  clearReview();
  password.value = "";
  try {
    const value = await props.request("cancel", { planId: plan.id });
    if (!current(ticket, c)) return;
    if (
      !value ||
      typeof value !== "object" ||
      Object.keys(value).length !== 1 ||
      !("cancelled" in value) ||
      value.cancelled !== true
    )
      throw Error("passkey_invalid");
    notice.value = "cancelled";
  } catch (e) {
    if (current(ticket, c)) report(e, c);
  } finally {
    if (current(ticket, c)) {
      busy.value = false;
      await restore(f, "passkey-prepare", c);
    }
  }
}
function updateRecord(e: PasskeyRecovery) {
  const key = passkeyRecoveryKey(e);
  records.value = records.value.map((old) =>
    passkeyRecoveryKey(old) === key ? e : old,
  );
  publish();
}
function adopt(e: PasskeyRecovery, value: unknown): boolean {
  const j = decodePasskeyJob(value, e);
  if (j.status !== "succeeded") {
    notice.value = "unknown";
    return false;
  }
  const key = passkeyRecoveryKey(e);
  closed.add(key);
  emit("settled", decodePasskeyRecovery(e), j);
  records.value = records.value.filter(
    (old) => passkeyRecoveryKey(old) !== key,
  );
  publish();
  notice.value = "confirmed";
  error.value = null;
  emit("refresh");
  return true;
}
function rejectNotAccepted(
  e: PasskeyRecovery,
  err: unknown,
  executionKey: string,
): boolean {
  const key = passkeyRecoveryKey(e),
    matches = records.value.filter((r) => passkeyRecoveryKey(r) === key);
  if (
    matches.length !== 1 ||
    matches[0].jobId !== e.jobId ||
    ambiguous.value.has(key)
  )
    return false;
  const proof = passkeyNotAcceptedProof(err, e, executionKey);
  if (!proof) return false;
  closed.add(key);
  emit("not-accepted", decodePasskeyRecovery(e), proof);
  records.value = records.value.filter((r) => passkeyRecoveryKey(r) !== key);
  publish();
  notice.value = "notAccepted";
  error.value = null;
  emit("refresh");
  return true;
}
async function execute() {
  const plan = review.value;
  if (!plan || held.value) return;
  if (Date.parse(plan.expires) <= Date.now()) {
    clearReview();
    error.value = "expired";
    return;
  }
  const ticket = gate.begin(),
    c = scope(),
    f = lease(),
    flow = new AbortController(),
    e = passkeyRecoveryFromPlan(plan, props.ownerStamp);
  controller?.abort();
  controller = flow;
  busy.value = true;
  error.value = notice.value = null;
  let dispatched = false,
    refresh = false,
    notAccepted = false;
  let stage: "execute" | "receipt" = "execute";
  const key = "k-" + crypto.randomUUID().replaceAll("-", "");
  try {
    const value = await props.request(
      "execute",
      { planId: plan.id, key, confirm: true },
      flow.signal,
      () => {
        if (
          !current(ticket, c) ||
          props.externallyBlocked ||
          flow.signal.aborted ||
          Date.parse(plan.expires) <= Date.now() ||
          (own.value.length && !dispatched)
        )
          throw Error("passkey_not_dispatched");
        if (dispatched) return;
        dispatched = true;
        records.value = [...records.value, e];
        clearReview();
        publish();
      },
    );
    stage = "receipt";
    if (!current(ticket, c)) return;
    if (!dispatched) throw Error("passkey_dispatch_contract");
    const accepted = decodePasskeyJob(value, e),
      bound = { ...e, jobId: accepted.id };
    updateRecord(bound);
    const fresh = await props.request(
      "receipt",
      { jobId: accepted.id },
      flow.signal,
    );
    if (!current(ticket, c)) return;
    refresh = adopt(bound, fresh);
  } catch (err) {
    if (current(ticket, c)) {
      if (dispatched) {
        if (stage === "execute") notAccepted = rejectNotAccepted(e, err, key);
        if (!notAccepted) {
          error.value = "unknownHelp";
          emit("refresh");
        }
      } else {
        clearReview();
        report(err, c, "notSubmitted");
      }
    }
  } finally {
    if (current(ticket, c)) {
      busy.value = false;
      await restore(
        f,
        refresh
          ? "passkey-heading"
          : dispatched && (!notAccepted || own.value.length)
            ? "passkey-receipts-heading"
            : "passkey-prepare",
        c,
      );
      if (refresh || notAccepted) void load();
    }
  }
}
const missingJob = computed(() =>
  own.value.some((e) => !e.jobId || ambiguous.value.has(passkeyRecoveryKey(e))),
);
const canFindOriginal = computed(
  () =>
    readable.value &&
    missingJob.value &&
    !invalidEvidence.value &&
    !props.stateReading &&
    !busy.value &&
    !reading.value &&
    !review.value,
);
function findOriginal() {
  // Public history may only identify the job. Do not replay a key change
  // or treat even a unique public history result as the fresh receipt.
  if (alive && canFindOriginal.value) emit("refresh");
}
async function readReceipt(e: PasskeyRecovery) {
  const key = passkeyRecoveryKey(e);
  if (
    !readable.value ||
    busy.value ||
    reading.value ||
    props.stateFailed ||
    props.stateReading ||
    e.ownerStamp !== props.ownerStamp ||
    !e.jobId ||
    ambiguous.value.has(key)
  )
    return;
  const ticket = gate.begin(),
    c = scope(),
    f = lease("passkey-receipts"),
    flow = new AbortController();
  controller?.abort();
  controller = flow;
  busy.value = true;
  error.value = null;
  let refresh = false;
  try {
    const value = await props.request(
      "receipt",
      { jobId: e.jobId },
      flow.signal,
    );
    if (current(ticket, c)) refresh = adopt(e, value);
  } catch (err) {
    if (current(ticket, c)) report(err, c, "unknownHelp");
  } finally {
    if (current(ticket, c)) {
      busy.value = false;
      if (refresh) {
        await restore(
          f,
          own.value.length ? "passkey-receipts-heading" : "passkey-heading",
          c,
        );
        void load();
      }
    }
  }
}
async function cancelPreparation() {
  if (!busy.value || review.value || own.value.length) return;
  const c = scope(),
    f = lease("passkey-form");
  gate.invalidate();
  controller?.abort();
  password.value = "";
  busy.value = reading.value = false;
  phase.value = null;
  notice.value = "cancelled";
  await restore(f, "passkey-prepare", c);
}
const date = (v: string) =>
  v.startsWith("0001-")
    ? t("never")
    : new Intl.DateTimeFormat(formatLocale(props.locale), {
        dateStyle: "short",
        timeStyle: "medium",
      }).format(new Date(v));
watch(
  () => [mode.value, selected.value, label.value],
  () => {
    if (updatingView) return;
    const old = review.value;
    gate.invalidate();
    controller?.abort();
    clearReview();
    password.value = "";
    busy.value = reading.value = false;
    phase.value = null;
    error.value = notice.value = null;
    if (old) void cancelKnown(old);
  },
  { flush: "sync" },
);
watch(
  () => props.stateFailed,
  (failed) => {
    if (!failed || review.value) return;
    view.value = null;
    updatingView = true;
    selected.value = "";
    password.value = "";
    updatingView = false;
  },
  { flush: "sync" },
);
watch(() => props.recoveries, mergeEvidence, { deep: true, immediate: true });
watch(() => props.jobs, discover, { deep: true });
watch(
  () => [
    props.active,
    props.canManage,
    props.sessionStamp,
    props.ownerStamp,
    props.version,
    props.identityVersion,
  ],
  (_value, oldScope) => {
    const old = review.value;
    gate.invalidate();
    controller?.abort();
    clearReview();
    password.value = "";
    updatingView = true;
    if (
      oldScope &&
      (oldScope[2] !== props.sessionStamp || oldScope[3] !== props.ownerStamp)
    )
      label.value = "";
    selected.value = "";
    updatingView = false;
    view.value = null;
    resetInventory();
    busy.value = reading.value = false;
    phase.value = null;
    error.value = notice.value = null;
    discover();
    if (old) void cancelKnown(old);
    if (readable.value) void load();
  },
  { flush: "sync", immediate: true },
);
watch(
  () => [busy.value, own.value.length, !!review.value],
  () =>
    emit("mutation-state", busy.value, own.value.length > 0, !!review.value),
);
onMounted(() => document.addEventListener("focusin", focusChanged));
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  controller?.abort();
  const old = review.value;
  clearReview();
  password.value = "";
  if (old) void cancelKnown(old);
  document.removeEventListener("focusin", focusChanged);
  emit("mutation-state", false, false, false);
});
</script>
<template>
  <section
    v-if="active"
    class="surface passkey-management"
    aria-labelledby="passkey-heading"
    :aria-busy="busy || reading"
  >
    <h2 id="passkey-heading" tabindex="-1">{{ t("title") }}</h2>
    <p class="caption">{{ t("boundary") }}</p>
    <p v-if="error" class="feedback danger" role="alert">{{ t(error) }}</p>
    <p role="status" aria-live="polite">
      {{
        reading
          ? t("loading")
          : phase
            ? t(phase)
            : busy
              ? t("submitting")
              : notice
                ? t(notice)
                : review
                  ? t("pending")
                  : ""
      }}
    </p>
    <p v-if="invalidEvidence" class="danger" role="alert">
      {{ t("ambiguous") }}
    </p>
    <button
      id="passkey-refresh-devices"
      type="button"
      :disabled="!readable || stateReading || busy || reading || !!review"
      @click="refreshDevices"
    >
      {{ stateFailed ? t("checkSession") : t("refresh") }}
    </button>
    <template v-if="view"
      ><p>
        <code>{{ view.origin }}</code> · {{ view.rpId }}
      </p>
      <p v-if="!view.devices.length">{{ t("noDevices") }}</p>
      <template v-else>
        <div class="actions" data-orb-avoid>
          <label for="passkey-inventory-query">{{ t("inventoryQuery") }}</label>
          <input
            id="passkey-inventory-query"
            v-model="inventoryQuery"
            type="search"
            maxlength="128"
          />
          <label for="passkey-inventory-state">{{ t("inventoryState") }}</label>
          <select id="passkey-inventory-state" v-model="inventoryState">
            <option value="all">{{ t("inventoryAll") }}</option>
            <option value="active">{{ t("active") }}</option>
            <option value="inactive">{{ t("inert") }}</option>
          </select>
          <button
            id="passkey-inventory-reset"
            type="button"
            @click="resetInventory"
          >
            {{ t("inventoryReset") }}
          </button>
        </div>
        <p role="status" aria-live="polite" class="caption">
          <span v-if="!inventoryRows.length" id="passkey-inventory-empty">
            {{ t("inventoryEmpty") }}
          </span>
        </p>
        <ul v-if="inventoryRows.length">
          <li v-for="d in inventoryRows" :key="d.id">
            <strong>{{ d.label }}</strong> ·
            {{ d.active ? t("active") : t("inert") }}
            <p v-if="!d.active" class="caption">
              {{ t("inertHelp") }} <code>{{ d.origin }}</code>
            </p>
            <p class="caption">
              {{ t("backup") }}: {{ d.backupEligible ? t("yes") : t("no") }} ·
              {{ t("backedUp") }}: {{ d.backupState ? t("yes") : t("no") }} ·
              {{ t("created") }}: {{ date(d.created) }} · {{ t("lastUsed") }}:
              {{ date(d.lastUsed) }}
            </p>
            <button
              :id="'passkey-select-remove-' + d.id"
              type="button"
              :aria-label="
                t('selectRemoval') + ': ' + d.label + ' · ' + d.id.slice(0, 8)
              "
              :disabled="held || !!review || composing"
              @click="selectRemovalTarget(d.id, $event)"
            >
              {{ t("selectRemoval") }}
            </button>
          </li>
        </ul>
      </template>
      <form
        id="passkey-form"
        novalidate
        data-orb-avoid
        @submit.prevent="prepare"
      >
        <label for="passkey-action">{{ t("mode") }}</label
        ><select
          id="passkey-action"
          v-model="mode"
          :disabled="held || !!review"
        >
          <option value="enroll">{{ t("enroll") }}</option>
          <option value="delete">{{ t("delete") }}</option>
        </select>
        <template v-if="mode === 'enroll'"
          ><label for="passkey-label">{{ t("label") }}</label
          ><input
            id="passkey-label"
            v-model="label"
            maxlength="128"
            :disabled="held || !!review"
            :aria-invalid="error === 'invalid'"
            @compositionstart="composing = true"
            @compositionend="composing = false"
        /></template>
        <template v-else
          ><label for="passkey-device">{{ t("device") }}</label
          ><select
            id="passkey-device"
            v-model="selected"
            :disabled="held || !!review"
          >
            <option value="">{{ t("chooseDevice") }}</option>
            <option v-for="d in view.devices" :key="d.id" :value="d.id">
              {{ d.label }} · {{ d.id.slice(0, 8) }} ·
              {{ d.active ? t("active") : t("inert") }}
            </option>
          </select>
          <div
            v-if="chosen"
            id="passkey-selected-details"
            class="caption"
            aria-live="polite"
          >
            <p>
              <strong>{{ chosen.label }}</strong> ·
              {{ chosen.active ? t("active") : t("inert") }} ·
              <code class="technical-wrap">{{ chosen.id }}</code>
            </p>
            <p>
              <code>{{ chosen.origin }}</code> · {{ t("created") }}:
              {{ date(chosen.created) }} · {{ t("lastUsed") }}:
              {{ date(chosen.lastUsed) }}
            </p>
            <p>{{ t("selectionOnly") }}</p>
          </div>
        </template>
        <label for="passkey-password">{{ t("password") }}</label
        ><input
          id="passkey-password"
          v-model="password"
          type="password"
          autocomplete="current-password"
          maxlength="1024"
          :disabled="held || !!review"
          aria-describedby="passkey-password-help"
          :aria-invalid="error === 'invalid'"
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <p id="passkey-password-help" class="caption">
          {{ t("passwordHelp") }}
        </p>
        <button
          id="passkey-prepare"
          type="button"
          :disabled="held || !!review"
          @click="prepare"
        >
          {{ t("prepare") }}
        </button>
        <button
          v-if="busy && !review && !own.length"
          type="button"
          @click="cancelPreparation"
        >
          {{ messages[locale].cancel }}
        </button>
      </form>
    </template>
    <p v-else-if="error && !reading && !stateFailed && !stateReading">
      {{ t("unavailable") }}
    </p>
    <ApprovalReview
      v-if="review"
      :locale="locale"
      :busy="busy"
      :uncertain="false"
      :expires="review.expires"
      :version="review.version"
      :identity-version="review.identityVersion"
      review-id="passkey-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p>
          {{
            review.operation === "identity.passkey.enroll"
              ? t("reviewEnroll")
              : t("reviewDelete")
          }}
        </p>
        <p>{{ t("impact") }}</p>
        <p
          v-if="review.operation === 'identity.passkey.delete'"
          id="passkey-remove-session-note"
        >
          {{ t("removeSession") }}
        </p></template
      ><template #diff
        ><p>{{ t("label") }}: {{ review.label }}</p>
        <p>
          {{ t("device") }}: <code>{{ review.deviceId }}</code>
        </p>
        <p>{{ review.origin }} · {{ review.rpId }}</p>
        <p>
          <code>{{ review.keyDigest }}</code>
        </p></template
      ></ApprovalReview
    >
    <section
      v-if="own.length"
      id="passkey-receipts"
      :aria-label="t('readReceipt')"
    >
      <h3 id="passkey-receipts-heading" tabindex="-1">
        {{ t("readReceipt") }}
      </h3>
      <p :class="busy ? 'caption' : 'danger'">
        {{ busy ? t("submitting") : t("unknownHelp") }}
      </p>
      <button
        v-if="missingJob"
        id="passkey-find-original"
        type="button"
        :disabled="!canFindOriginal"
        @click="findOriginal"
      >
        {{ stateReading ? t("loading") : t("findOriginal") }}
      </button>
      <ul>
        <li v-for="(e, index) in own" :key="passkeyRecoveryKey(e)">
          <strong>{{ e.label }}</strong> ·
          <code>{{ e.planId.slice(0, 12) }}</code>
          <p v-if="ambiguous.has(passkeyRecoveryKey(e))" class="danger">
            {{ t("ambiguous") }}
          </p>
          <button
            :id="'passkey-read-' + e.planId + (index ? '-' + index : '')"
            type="button"
            :disabled="
              busy ||
              reading ||
              stateFailed ||
              stateReading ||
              !e.jobId ||
              ambiguous.has(passkeyRecoveryKey(e))
            "
            @click="readReceipt(e)"
          >
            {{ t("readReceipt") }}
          </button>
        </li>
      </ul>
    </section>
  </section>
</template>
<style scoped>
.passkey-management code {
  overflow-wrap: anywhere;
}
.passkey-management li {
  margin-block: 12px;
}
</style>
