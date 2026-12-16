<script setup lang="ts">
import {
  computed,
  reactive,
  ref,
  watch,
  onMounted,
  onUnmounted,
  nextTick,
} from "vue";
import { api, APIError, authenticationTransaction, type State } from "./api";
import {
  ScheduleApproval,
  ScheduleRemovalApproval,
  decodeScheduleList,
  canRemoveSchedule,
  scheduleHistoryIdentity,
  scheduleDraft,
  scheduleField,
  editScheduleExpiry,
  scheduleReasonKey,
  scheduleRuntimeKey,
  scheduleSpec,
  sameSchedule,
  loadSchedule,
  type ScheduleList,
  type ScheduleSpec,
  type SchedulePlan,
  type ScheduleReceipt,
  type ScheduleRecovery,
} from "./schedule-model";
import { ReadEpoch } from "./request-gate";
import { pageSlice } from "./navigation-model";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
  recovery: ScheduleRecovery | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [ScheduleRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
const owner = computed(() => props.state.canManageSchedules === true);
const approval = reactive(new ScheduleApproval());
const removal = reactive(new ScheduleRemovalApproval());
if (props.recovery?.operation === "remove") removal.restore(props.recovery);
else if (props.recovery) approval.restore(props.recovery);
const draft = reactive(scheduleDraft()),
  list = ref<ScheduleList | null>(null),
  busy = ref(false),
  reading = ref(false),
  error = ref(""),
  readError = ref(""),
  notice = ref<false | "saved" | "removed">(false),
  tried = ref(false),
  validationNow = ref(Date.now()),
  selected = ref(""),
  runPage = ref(1),
  runTask = ref(""),
  runStatus = ref("");
const saveReceiptWorkspace = {
  session: props.state.sessionStamp,
  owner: props.state.ownerStamp,
};
const saveReceiptOwner = () =>
  owner.value &&
  props.state.sessionStamp === saveReceiptWorkspace.session &&
  props.state.ownerStamp === saveReceiptWorkspace.owner;
const saveReceiptControl = computed(() => {
  const plan = approval.plan;
  const identity = props.state.identityVersion;
  if (!approval.unknown || !plan || !saveReceiptOwner()) return undefined;
  return () => {
    if (
      saveReceiptOwner() &&
      props.state.identityVersion === identity &&
      approval.plan === plan
    )
      return receipt();
  };
});
let draftRevision = 0;
let recoveryDraft = approval.plan
  ? { plan: approval.plan, revision: draftRevision }
  : null;
watch([draft, selected], () => draftRevision++, { deep: true, flush: "sync" });
const runStatuses = [
  "running",
  "succeeded",
  "skipped",
  "cancelled",
  "unknown",
  "blocked",
] as const;
const taskTable = ref<HTMLDivElement>();
const gate = new ReadEpoch();
let alive = true,
  focusEpoch = 0,
  cancelGeneration = 0;
let cancelOwner: symbol | null = null;
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    approval.unknown ||
    removal.unknown ||
    props.state.writeBlocked ||
    list.value?.status !== "ready" ||
    !owner.value,
);
const field = computed(() =>
  tried.value ? scheduleField(draft, validationNow.value) : null,
);
const runChoices = computed(() => {
  const choices = new Map<string, { name: string; instanceId?: string }>();
  for (const { name, instanceId } of list.value?.runs ?? []) {
    choices.set(scheduleHistoryIdentity(name, instanceId), {
      name,
      instanceId,
    });
  }
  return choices;
});
const filteredRuns = computed(() =>
  (list.value?.runs ?? []).filter(
    (run) =>
      (!runTask.value ||
        runTask.value === scheduleHistoryIdentity(run.name, run.instanceId)) &&
      (!runStatus.value || runStatus.value === run.status),
  ),
);
const runs = computed(() => pageSlice(filteredRuns.value, runPage.value, 10));
watch(
  [runTask, runStatus],
  () => {
    runPage.value = 1;
  },
  { flush: "sync" },
);
const scheduleReadScope = [
  () => props.active,
  () => props.state.identityVersion,
  () => props.state.sessionStamp,
  () => props.state.ownerStamp,
  owner,
] as const;
watch(
  scheduleReadScope,
  (scope, previous) => {
    // A replacement authority must not render the previous snapshot while
    // its first read is waiting for the authentication lock or the network.
    gate.invalidate();
    list.value = null;
    readError.value = "";
    reading.value = false;
    runTask.value = "";
    runStatus.value = "";
    runPage.value = 1;
    if (scope.slice(1).some((value, i) => value !== previous[i + 1])) {
      Object.assign(draft, scheduleDraft());
      selected.value = "";
      tried.value = false;
      error.value = "";
      notice.value = false;
    }
  },
  { flush: "sync" },
);
const saveAuthority = new ReadEpoch();
watch(
  [
    ...scheduleReadScope,
    () => props.state.version,
    () => props.state.writeBlocked,
  ],
  () => saveAuthority.invalidate(),
  { flush: "sync" },
);
const shownError = computed(() => readError.value || error.value);
const errorText = computed(() =>
  t(
    shownError.value === "schedule_receipt_missing"
      ? "scheduleReceiptMissing"
      : shownError.value === "schedule_blocked"
        ? "scheduleBlocked"
        : shownError.value === "schedule_busy"
          ? "scheduleBusy"
          : shownError.value === "schedule_identity_required"
            ? "scheduleIdentity"
            : shownError.value === "invalid_schedule"
              ? "scheduleInvalid"
              : shownError.value in messages.en
                ? (shownError.value as MessageKey)
                : "scheduleFailed",
  ),
);
const date = (s: string) => {
  const value = Date.parse(s);
  return Number.isFinite(value)
    ? new Intl.DateTimeFormat(formatLocale(props.locale), {
        dateStyle: "medium",
        timeStyle: "medium",
      }).format(value)
    : s;
};
// Format the server's next instant in the schedule's zone. The numeric
// offset distinguishes the two occurrences of the same DST-fold wall time.
function nextInScheduleZone(instant: string, zone: string) {
  const value = Date.parse(instant);
  if (!Number.isFinite(value)) return instant;
  const options: Intl.DateTimeFormatOptions = {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "shortOffset",
  };
  const format = (timeZone: string) =>
    new Intl.DateTimeFormat(formatLocale(props.locale), {
      ...options,
      timeZone,
    }).format(value) +
    " · " +
    timeZone;
  try {
    return format(zone);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    // Keep a visible zone if the host lacks the schedule's timezone data.
    return format("UTC");
  }
}
function noNextOccurrence(
  condition?: "disabled" | "scheduled" | "running" | "blocked",
  code?: string,
) {
  const reason = code
    ? t(scheduleReasonKey(code))
    : condition && condition !== "scheduled"
      ? t(("schedule_" + condition) as MessageKey)
      : "";
  return t("scheduleNoNext") + (reason ? " · " + reason : "");
}
const invalid = (name: string) => field.value === name;
const described = (name: string) =>
  invalid(name) ? "schedule-help schedule-error" : "schedule-help";
function request<T>(
  path: string,
  body?: unknown,
  current = () => alive && props.active,
  beforeDispatch?: () => void,
) {
  return authenticationTransaction(() => {
    beforeDispatch?.();
    return api<T>("schedules" + (path ? "/" + path : ""), body);
  }, current);
}
function report(e: unknown, target = error) {
  target.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "scheduleFailed";
  if (target.value === "unauthorized") emit("unauthorized");
}
function focused(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    epoch: focusEpoch,
    owned:
      !!document
        .getElementById("schedule-review")
        ?.contains(document.activeElement) ||
      document.activeElement?.id === "schedule-receipt",
  };
}
async function restore(
  l: ReturnType<typeof lease>,
  id: string,
  current = () => true,
) {
  await nextTick();
  if (
    alive &&
    props.active &&
    current() &&
    l.owned &&
    l.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function read() {
  if (!props.active) return;
  const epoch = gate.begin();
  const current = () => alive && props.active && gate.accepts(epoch);
  reading.value = true;
  readError.value = "";
  try {
    const v = await request<ScheduleList>("", undefined, current);
    if (!current()) return;
    list.value = decodeScheduleList(v);
    if (runTask.value && !runChoices.value.has(runTask.value))
      runTask.value = "";
    runPage.value = runs.value.page;
    return list.value;
  } catch (e) {
    if (current()) {
      // An old ready list is not proof after a failed authoritative reread.
      list.value = null;
      report(e, readError);
    }
  } finally {
    if (current()) reading.value = false;
  }
}
function select(spec: ScheduleSpec, copy = false) {
  if (held.value || removal.plan || approval.plan) return;
  Object.assign(draft, loadSchedule(spec));
  selected.value = copy ? "" : spec.name;
  if (copy) {
    draft.name = "";
    draft.enabled = false;
  }
  tried.value = false;
  error.value = "";
  void nextTick(() => {
    if (!alive || !props.active) return;
    document.getElementById("schedule-name")?.focus();
    if (taskTable.value) taskTable.value.scrollLeft = 0;
  });
}
function fresh() {
  if (held.value || removal.plan || approval.plan) return;
  Object.assign(draft, scheduleDraft());
  selected.value = "";
  tried.value = false;
  error.value = "";
  void nextTick(() => document.getElementById("schedule-name")?.focus());
}
async function preview() {
  if (held.value || removal.plan || approval.plan || !list.value) return;
  validationNow.value = Date.now();
  tried.value = true;
  if (field.value) {
    error.value = "invalid_schedule";
    document.getElementById("schedule-" + field.value)?.focus();
    return;
  }
  const spec = scheduleSpec(draft, validationNow.value);
  const expected = {
    version: list.value.version,
    configVersion: props.state.version,
    spec,
    before:
      list.value.items.find((i) => i.spec.name === spec.name)?.spec ?? null,
  };
  const epoch = gate.begin();
  busy.value = true;
  error.value = "";
  notice.value = false;
  try {
    const p = await request<SchedulePlan>("preview", {
      version: expected.version,
      spec,
    });
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    approval.review(p, crypto.randomUUID(), expected);
    await nextTick();
    document.getElementById("schedule-review")?.focus();
  } catch (e) {
    if (alive && props.active && gate.accepts(epoch)) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (held.value || !approval.plan) return;
  const l = lease(),
    plan = approval.plan,
    key = approval.key,
    identity = props.state.identityVersion,
    version = props.state.version,
    session = props.state.sessionStamp,
    generation = cancelGeneration,
    token = Symbol();
  const sameContext = () =>
    alive &&
    props.active &&
    generation === cancelGeneration &&
    identity === props.state.identityVersion &&
    version === props.state.version &&
    session === props.state.sessionStamp;
  const owns = () => sameContext() && cancelOwner === token;
  const current = () =>
    owns() &&
    approval.plan === plan &&
    approval.key === key &&
    !approval.unknown;
  cancelOwner = token;
  busy.value = true;
  error.value = "";
  let done = false;
  const dismiss = () => {
    approval.clear();
    notice.value = false;
    done = true;
  };
  try {
    await request("cancel", { planId: plan.id }, current);
    if (current()) dismiss();
  } catch (e) {
    if (current()) {
      if (e instanceof APIError && e.code === "plan_missing") dismiss();
      else report(e);
    }
  } finally {
    if (owns()) {
      cancelOwner = null;
      busy.value = false;
      if (done)
        await restore(
          l,
          "schedule-preview",
          () =>
            sameContext() &&
            cancelOwner === null &&
            !approval.plan &&
            !held.value,
        );
    }
  }
}
async function execute() {
  if (held.value || !approval.plan) return;
  let payload;
  try {
    payload = approval.execution();
  } catch (e) {
    report(e);
    if (error.value === "plan_expired") approval.clear();
    return;
  }
  const l = lease(),
    reviewed = approval.plan,
    scope = saveAuthority.begin();
  const sameScope = () =>
    alive &&
    props.active &&
    owner.value &&
    !props.state.writeBlocked &&
    saveAuthority.accepts(scope);
  let dispatched = false;
  const current = () =>
    sameScope() &&
    (dispatched || !props.blocked) &&
    approval.plan === reviewed &&
    approval.key === payload.key;
  busy.value = true;
  error.value = "";
  try {
    const r = await request<ScheduleReceipt>(
      "execute",
      { ...payload, confirm: true },
      current,
      () => {
        // Waiting for the authentication lock is not an execution attempt.
        // Preserve this exact tuple only as the request is about to dispatch.
        dispatched = true;
        recoveryDraft = { plan: reviewed, revision: draftRevision };
        approval.unknown = true;
        emit("recovery", approval.recovery());
        emit("receipt", payload.planId);
      },
    );
    if (!current() || !dispatched) return;
    if (approval.resolve(r)) {
      selected.value = reviewed.after.name;
      recoveryDraft = null;
      emit("recovery", null);
      emit("receipt", "");
      notice.value = "saved";
      await read();
    } else {
      approval.unknown = true;
      error.value = "outcome_unknown";
    }
  } catch (e) {
    if (!current()) return;
    const code =
      e instanceof APIError ? e.code : e instanceof Error ? e.message : "";
    if (
      [
        "forbidden",
        "unauthorized",
        "approval_binding",
        "plan_expired",
        "plan_missing",
        "config_conflict",
        "invalid_key",
        "invalid_schedule",
        "schedule_identity_required",
        "confirmation_required",
        "authentication_superseded",
        "login_unavailable",
      ].includes(code)
    ) {
      approval.clear();
      if (dispatched) {
        emit("recovery", null);
        emit("receipt", "");
      }
    }
    report(e);
  } finally {
    if (alive) {
      if (!dispatched && !sameScope() && approval.plan === reviewed)
        approval.clear();
      busy.value = false;
      await restore(
        l,
        approval.plan ? "schedule-review" : "schedule-preview",
        sameScope,
      );
    }
  }
}
async function receipt() {
  if (
    !approval.unknown ||
    !approval.plan ||
    busy.value ||
    !props.active ||
    !saveReceiptOwner()
  )
    return;
  const l = lease(),
    reviewed = approval.plan,
    key = approval.key,
    guard = recoveryDraft,
    scope = saveAuthority.begin();
  const sameScope = () =>
    alive && props.active && saveReceiptOwner() && saveAuthority.accepts(scope);
  const current = () =>
    sameScope() && approval.plan === reviewed && approval.key === key;
  busy.value = true;
  error.value = "";
  let done = false;
  try {
    const r = await request<ScheduleReceipt>(
      "receipt",
      { planId: reviewed.id, key },
      current,
    );
    if (!current()) return;
    if (approval.resolve(r)) {
      done = true;
      recoveryDraft = null;
      notice.value = "saved";
      emit("recovery", null);
      emit("receipt", "");
      const observed = await read();
      // A receipt proves this save, not that the task ran or that its row
      // still describes the saved revision. Keep independent drafts untouched.
      if (
        sameScope() &&
        guard?.plan === reviewed &&
        guard.revision === draftRevision &&
        observed?.status === "ready" &&
        observed === list.value
      ) {
        const rows = observed.items.filter(
          (i) => i.spec.name === reviewed.after.name,
        );
        const row = rows.length === 1 ? rows[0] : undefined;
        if (
          row &&
          row.revision === r.version &&
          sameSchedule(row.spec, reviewed.after)
        ) {
          Object.assign(draft, loadSchedule(row.spec));
          selected.value = row.spec.name;
          tried.value = false;
        }
      }
    } else error.value = "outcome_unknown";
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l, "schedule-preview", sameScope);
    }
  }
}
// Removal owns a separate operation-bound approval. Never reuse a save tuple.
let removalOwner: symbol | null = null;
let removalReturn = "schedule-heading";
const removalTrigger = (item: ScheduleList["items"][number]) =>
  "schedule-remove-" + item.spec.name + "-" + (item.instanceId ?? "legacy");
function removalContext(write = true) {
  const generation = cancelGeneration,
    token = Symbol();
  removalOwner = token;
  return () =>
    alive &&
    props.active &&
    generation === cancelGeneration &&
    removalOwner === token &&
    (!write || (owner.value && !props.blocked && !props.state.writeBlocked));
}
async function previewRemoval(item: ScheduleList["items"][number]) {
  if (
    held.value ||
    approval.plan ||
    removal.plan ||
    !list.value ||
    !canRemoveSchedule(item, list.value.runs)
  )
    return;
  const expected = {
    version: list.value.version,
    configVersion: props.state.version,
    before: item.spec,
    revision: item.revision,
    instanceId: item.instanceId ?? null,
  };
  const current = removalContext(),
    focus = focusEpoch;
  removalReturn = removalTrigger(item);
  busy.value = true;
  error.value = "";
  notice.value = false;
  try {
    const plan = await request(
      "remove-preview",
      {
        version: expected.version,
        name: item.spec.name,
        revision: item.revision,
        instanceId: expected.instanceId,
      },
      current,
    );
    if (!current()) return;
    removal.review(plan, crypto.randomUUID(), expected);
    await nextTick();
    if (current() && focus === focusEpoch)
      document.getElementById("schedule-review")?.focus();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (current()) {
      busy.value = false;
      removalOwner = null;
    }
  }
}
async function cancelRemoval() {
  if (held.value || !removal.plan) return;
  const current = removalContext(),
    l = lease(),
    plan = removal.plan;
  busy.value = true;
  error.value = "";
  let done = false;
  try {
    await request("remove-cancel", { planId: plan.id }, current);
    if (current()) {
      removal.clear();
      done = true;
    }
  } catch (e) {
    if (current()) {
      if (e instanceof APIError && e.code === "plan_missing") {
        removal.clear();
        done = true;
      } else report(e);
    }
  } finally {
    if (current()) {
      busy.value = false;
      if (done)
        await restore(
          l,
          document.getElementById(removalReturn)
            ? removalReturn
            : "schedule-heading",
          current,
        );
      removalOwner = null;
    }
  }
}
async function executeRemoval() {
  if (held.value || !removal.plan) return;
  let payload;
  try {
    payload = removal.execution();
  } catch (e) {
    report(e);
    if (error.value === "plan_expired") removal.clear();
    return;
  }
  const current = removalContext(),
    l = lease();
  busy.value = true;
  error.value = "";
  try {
    const result = await request(
      "remove-execute",
      { ...payload, confirm: true },
      current,
      () => {
        removal.unknown = true;
        emit("recovery", removal.recovery());
        emit("receipt", payload.planId);
      },
    );
    if (!current()) return;
    if (removal.resolve(result)) {
      emit("recovery", null);
      emit("receipt", "");
      notice.value = "removed";
      await read();
    } else error.value = "outcome_unknown";
  } catch (e) {
    if (current()) {
      // Only these typed endpoint errors are proven to precede clone/save.
      // Missing plans/receipts, invalid keys, auth failures and blocked stores
      // cannot disprove a previous durable result and retain the original tuple.
      if (
        e instanceof APIError &&
        [
          "plan_expired",
          "config_conflict",
          "schedule_not_removable",
          "schedule_missing",
          "schedule_capacity",
          "invalid_input",
        ].includes(e.code)
      ) {
        removal.clear();
        emit("recovery", null);
        emit("receipt", "");
      }
      report(e);
    }
  } finally {
    if (current()) {
      busy.value = false;
      await restore(
        l,
        removal.plan ? "schedule-review" : "schedule-heading",
        current,
      );
      removalOwner = null;
    }
  }
}
async function removalReceipt() {
  if (!removal.unknown || !removal.plan || busy.value || !props.active) return;
  const current = removalContext(false),
    l = lease(),
    payload = { planId: removal.plan.id, key: removal.key };
  busy.value = true;
  error.value = "";
  try {
    const result = await request("remove-receipt", payload, current);
    if (!current()) return;
    if (removal.resolve(result)) {
      emit("recovery", null);
      emit("receipt", "");
      notice.value = "removed";
      await read();
    } else error.value = "outcome_unknown";
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (current()) {
      busy.value = false;
      if (!removal.plan) await restore(l, "schedule-heading", current);
      removalOwner = null;
    }
  }
}
watch(
  [
    busy,
    () => approval.unknown,
    () => approval.plan,
    () => removal.unknown,
    () => removal.plan,
  ],
  () =>
    emit(
      "mutation-state",
      busy.value,
      approval.unknown || removal.unknown,
      !!approval.plan || !!removal.plan,
    ),
  { immediate: true },
);
watch(
  [() => props.blocked, () => props.state.writeBlocked, () => owner.value],
  () => {
    if (removalOwner !== null) {
      removalOwner = null;
      busy.value = false;
    }
    if (!removal.unknown) removal.clear();
  },
  { flush: "sync" },
);
// Cancellation owns only its ordinary review/busy state, never submitted evidence.
// A distinct generation survives read refreshes and rejects leave/return callbacks.
watch(
  [
    () => props.active,
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.state.sessionStamp,
  ],
  () => {
    cancelGeneration++;
    if (removalOwner !== null) {
      removalOwner = null;
      busy.value = false;
    }
    if (!removal.unknown) removal.clear();
    if (cancelOwner !== null) {
      cancelOwner = null;
      if (!approval.unknown) approval.clear();
      busy.value = false;
      error.value = "";
    }
  },
  { flush: "sync" },
);
watch([...scheduleReadScope, () => props.state.version], () => {
  gate.invalidate();
  reading.value = false;
  if (!approval.unknown && !busy.value) approval.clear();
  if (props.active) void read();
});
onMounted(() => {
  document.addEventListener("focusin", focused);
  if (props.active) void read();
});
onUnmounted(() => {
  alive = false;
  cancelGeneration++;
  cancelOwner = null;
  gate.invalidate();
  document.removeEventListener("focusin", focused);
});
</script>
<template>
  <div>
    <section class="surface" data-orb-avoid>
      <h2 id="schedule-heading" tabindex="-1">{{ t("schedule") }}</h2>
      <p>{{ t("schedulePassive") }}</p>
      <p id="schedule-help" class="caption">{{ t("scheduleRules") }}</p>
      <p
        v-if="shownError"
        id="schedule-error"
        class="feedback danger"
        role="alert"
      >
        {{ errorText }}
      </p>
      <p v-if="list?.status === 'blocked'" class="danger" role="alert">
        {{ t("scheduleBlocked") }}
      </p>
      <p role="status" aria-live="polite">
        {{
          busy || reading
            ? t("pending")
            : notice === "saved"
              ? t("scheduleSavedNotRun")
              : notice === "removed"
                ? t("succeeded")
                : ""
        }}
      </p>
      <button :disabled="busy || reading" @click="read">
        {{ t("refresh") }}
      </button>
      <p v-if="list && !list.items.length && !reading">
        {{ t("scheduleEmpty") }}
      </p>
      <div
        ref="taskTable"
        v-if="list?.items.length"
        class="table-scroll"
        :aria-busy="reading"
      >
        <table>
          <thead>
            <tr>
              <th>{{ t("scheduleName") }}</th>
              <th>{{ t("accessService") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("scheduleNext") }}</th>
              <th v-if="owner">{{ t("scheduleSelect") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in list.items"
              :key="scheduleHistoryIdentity(item.spec.name, item.instanceId)"
            >
              <td class="technical-wrap">
                {{ item.spec.name }}
                <p class="caption">
                  {{
                    item.instanceId
                      ? t("scheduleInstance") + ": " + item.instanceId
                      : t("scheduleLegacy")
                  }}
                </p>
              </td>
              <td class="technical-wrap">{{ item.spec.service }}</td>
              <td>
                {{ t(("schedule_" + item.condition) as MessageKey)
                }}<template v-if="item.nextAt && item.code">
                  · {{ t(scheduleReasonKey(item.code)) }}</template
                >
              </td>
              <td>
                <time v-if="item.nextAt" :datetime="item.nextAt">{{
                  nextInScheduleZone(item.nextAt, item.spec.timing.zone)
                }}</time
                ><span v-else>{{
                  noNextOccurrence(item.condition, item.code)
                }}</span>
              </td>
              <td v-if="owner">
                <div class="actions">
                  <button
                    :disabled="held || !!removal.plan || !!approval.plan"
                    @click="select(item.spec)"
                  >
                    {{ t("scheduleSelect") }}</button
                  ><button
                    :disabled="held || !!removal.plan || !!approval.plan"
                    @click="select(item.spec, true)"
                  >
                    {{ t("scheduleCopy") }}
                  </button>
                  <button
                    v-if="!item.spec.enabled"
                    :id="removalTrigger(item)"
                    :disabled="
                      held ||
                      !!approval.plan ||
                      !!removal.plan ||
                      !canRemoveSchedule(item, list.runs)
                    "
                    @click="previewRemoval(item)"
                  >
                    {{ t("scheduleRemove") }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
    <section v-if="owner" class="surface">
      <h3>{{ t("scheduleEdit") }}</h3>
      <p>{{ t("scheduleDraftHelp") }}</p>
      <button
        :disabled="held || !!removal.plan || !!approval.plan"
        @click="fresh"
      >
        {{ t("scheduleNew") }}
      </button>
      <form
        novalidate
        @keydown.enter="$event.isComposing && $event.preventDefault()"
        @submit.prevent="preview"
      >
        <fieldset :disabled="held || !!removal.plan || !!approval.plan">
          <div class="fields">
            <div>
              <label for="schedule-name">{{ t("scheduleName") }}</label
              ><input
                id="schedule-name"
                v-model="draft.name"
                :readonly="!!selected"
                maxlength="48"
                :aria-invalid="invalid('name')"
                :aria-describedby="described('name')"
              />
            </div>
            <div>
              <label for="schedule-service">{{ t("accessService") }}</label
              ><select
                id="schedule-service"
                v-model="draft.service"
                :aria-invalid="invalid('service')"
                :aria-describedby="described('service')"
              >
                <option value="">{{ t("scheduleChooseService") }}</option>
                <option
                  v-for="s in state.services"
                  :key="s.name"
                  :value="s.name"
                >
                  {{ s.name }}
                </option>
              </select>
            </div>
            <div>
              <label for="schedule-mode">{{ t("scheduleTiming") }}</label
              ><select id="schedule-mode" v-model="draft.mode">
                <option value="interval">{{ t("scheduleInterval") }}</option>
                <option value="daily">{{ t("scheduleDaily") }}</option>
                <option value="cron">{{ t("scheduleCron") }}</option>
              </select>
            </div>
            <div>
              <label for="schedule-zone">{{ t("scheduleZone") }}</label
              ><input
                id="schedule-zone"
                v-model="draft.zone"
                maxlength="64"
                :aria-invalid="invalid('zone')"
                :aria-describedby="described('zone')"
              />
            </div>
            <div v-if="draft.mode === 'interval'">
              <label for="schedule-everySeconds">{{
                t("scheduleSeconds")
              }}</label
              ><input
                id="schedule-everySeconds"
                v-model.number="draft.everySeconds"
                type="number"
                min="10"
                max="86400"
                :aria-invalid="invalid('everySeconds')"
                :aria-describedby="described('everySeconds')"
              />
            </div>
            <div v-else-if="draft.mode === 'daily'">
              <label for="schedule-at">{{ t("scheduleAt") }}</label
              ><input
                id="schedule-at"
                v-model="draft.at"
                type="time"
                :aria-invalid="invalid('at')"
                :aria-describedby="described('at')"
              />
            </div>
            <div v-else>
              <label for="schedule-expression">{{
                t("scheduleExpression")
              }}</label>
              <input
                id="schedule-expression"
                v-model="draft.expression"
                maxlength="128"
                spellcheck="false"
                autocomplete="off"
                :aria-invalid="invalid('expression')"
                :aria-describedby="
                  described('expression') + ' schedule-cron-help'
                "
              />
              <p id="schedule-cron-help" class="caption">
                {{ t("scheduleCronHelp") }}
              </p>
            </div>
            <div>
              <label for="schedule-until">{{ t("scheduleUntil") }}</label
              ><input
                id="schedule-until"
                :value="draft.until"
                @input="
                  editScheduleExpiry(
                    draft,
                    ($event.target as HTMLInputElement).value,
                  )
                "
                type="datetime-local"
                :aria-invalid="invalid('until')"
                :aria-describedby="described('until')"
              />
            </div>
          </div>
          <template v-if="draft.mode === 'cron'">
            <p class="caption">{{ t("scheduleCronRules") }}</p>
            <p class="caption">{{ t("scheduleCronStorage") }}</p>
          </template>
          <label class="check"
            ><input v-model="draft.enabled" type="checkbox" />{{
              t("scheduleEnabled")
            }}</label
          ><button id="schedule-preview" class="primary">
            {{ t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <section v-if="approval.unknown || removal.unknown" class="surface">
      <p>{{ t("scheduleRecovery") }}</p>
      <button
        id="schedule-receipt"
        :disabled="busy || !active || (!removal.unknown && !saveReceiptControl)"
        v-on="{ click: removal.unknown ? removalReceipt : saveReceiptControl }"
      >
        {{ t("accessReceipt") }}
      </button>
    </section>
    <ApprovalReview
      v-if="approval.plan"
      :locale="locale"
      :busy="held"
      :uncertain="approval.unknown"
      :expires="approval.plan.expires"
      :version="approval.plan.version"
      review-id="schedule-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p>{{ t("scheduleGrant") }}</p>
        <p v-if="approval.plan.after.timing.mode === 'cron'">
          {{ t("scheduleCronStorage") }}
        </p></template
      ><template #diff
        ><div
          v-for="(s, i) in [approval.plan.before, approval.plan.after]"
          :key="i"
        >
          <h3>{{ t(i === 0 ? "before" : "after") }}</h3>
          <template v-if="s"
            ><p class="technical-wrap">
              {{ s.name }} · {{ s.service }} · service_status
            </p>
            <p>{{ t(s.enabled ? "scheduleEnabled" : "schedule_disabled") }}</p>
            <p>
              {{
                t(
                  s.timing.mode === "interval"
                    ? "scheduleInterval"
                    : s.timing.mode === "cron"
                      ? "scheduleCron"
                      : "scheduleDaily",
                )
              }}:
              {{ s.timing.expression ?? s.timing.everySeconds ?? s.timing.at }}
              ·
              {{ s.timing.zone }}
            </p>
            <p>{{ t("scheduleUntil") }}: {{ date(s.until) }}</p></template
          >
          <p v-else>—</p>
        </div></template
      ><template #recovery
        ><p>{{ t("scheduleRules") }}</p>
        <template v-if="!approval.unknown && approval.estimatedRuns.length">
          <p id="schedule-estimates-label">{{ t("scheduleEstimates") }}</p>
          <ol
            id="schedule-estimated-runs"
            aria-labelledby="schedule-estimates-label"
          >
            <li v-for="instant in approval.estimatedRuns" :key="instant">
              <time :datetime="instant">{{
                nextInScheduleZone(instant, approval.plan.after.timing.zone)
              }}</time>
            </li>
          </ol>
          <p class="caption">{{ t("scheduleEstimatesHelp") }}</p>
        </template>
        <p v-else>
          {{ t("scheduleNext") }}:
          <time v-if="approval.plan.nextAt" :datetime="approval.plan.nextAt">{{
            nextInScheduleZone(
              approval.plan.nextAt,
              approval.plan.after.timing.zone,
            )
          }}</time>
          <span v-else>{{
            noNextOccurrence(
              approval.plan.after.enabled ? undefined : "disabled",
            )
          }}</span>
        </p></template
      ></ApprovalReview
    >
    <ApprovalReview
      v-if="removal.plan"
      :locale="locale"
      :busy="held"
      :uncertain="removal.unknown"
      :expires="removal.plan.expires"
      :version="removal.plan.version"
      review-id="schedule-review"
      :execute-label="t('scheduleRemove')"
      intent="danger"
      @execute="executeRemoval"
      @cancel="cancelRemoval"
    >
      <template #impact
        ><p>{{ t("scheduleRemovalImpact") }}</p>
        <p class="danger">{{ t("scheduleRemovalFormat") }}</p></template
      >
      <template #diff
        ><h3>{{ t("before") }}</h3>
        <p class="technical-wrap">
          {{ removal.plan.before.name }} · {{ removal.plan.before.service }}
        </p>
        <p class="technical-wrap">
          {{
            removal.plan.instanceId
              ? t("scheduleInstance") + ": " + removal.plan.instanceId
              : t("scheduleLegacy")
          }}
        </p>
        <p>{{ t("version") }}: {{ removal.plan.revision }}</p>
        <p>{{ t("schedule_disabled") }}</p></template
      >
      <template #recovery
        ><p>{{ t("scheduleRecovery") }}</p></template
      >
    </ApprovalReview>
    <section class="surface">
      <h3>{{ t("scheduleRuns") }}</h3>
      <p>{{ t("scheduleRunLimit") }}</p>
      <div v-if="list?.runs.length" class="fields">
        <div>
          <label for="schedule-run-task-filter">{{
            t("scheduleRunTaskFilter")
          }}</label>
          <select id="schedule-run-task-filter" v-model="runTask">
            <option value="">{{ t("auditAll") }}</option>
            <option v-for="[key, task] in runChoices" :key="key" :value="key">
              {{ task.name }} · {{ task.instanceId ?? t("scheduleLegacy") }}
            </option>
          </select>
        </div>
        <div>
          <label for="schedule-run-status-filter">{{
            t("scheduleRunStatusFilter")
          }}</label>
          <select id="schedule-run-status-filter" v-model="runStatus">
            <option value="">{{ t("auditAll") }}</option>
            <option v-for="status in runStatuses" :key="status" :value="status">
              {{ t(`schedule_${status}`) }}
            </option>
          </select>
        </div>
      </div>
      <p v-if="list && !reading && !runs.total">
        {{ t(list.runs.length ? "scheduleNoMatchingRuns" : "scheduleNoRuns") }}
      </p>
      <div v-if="runs.rows.length" class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("scheduleName") }}</th>
              <th>{{ t("accessService") }}</th>
              <th scope="col">{{ t("scheduleDueTime") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("scheduleResult") }}</th>
              <th scope="col">{{ t("scheduleObservedTime") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="run in runs.rows" :key="run.id">
              <td class="technical-wrap">
                {{ run.name }}
                <p class="caption">
                  {{
                    run.instanceId
                      ? t("scheduleInstance") + ": " + run.instanceId
                      : t("scheduleLegacy")
                  }}
                </p>
              </td>
              <td class="technical-wrap">{{ run.service }}</td>
              <td class="technical-wrap">
                <time :datetime="run.dueAt">{{ run.dueAt }}</time>
              </td>
              <td>
                {{ t(("schedule_" + run.status) as MessageKey)
                }}<template v-if="run.code">
                  · {{ t(scheduleReasonKey(run.code)) }}</template
                >
              </td>
              <td>
                <template v-if="run.result"
                  >{{ t(scheduleRuntimeKey(run.result.runtime)) }} ·
                  {{ t("version") }} {{ run.result.configVersion }}</template
                ><span v-else>—</span>
              </td>
              <td class="technical-wrap schedule-observed-time">
                <time v-if="run.result" :datetime="run.result.observedAt">{{
                  run.result.observedAt
                }}</time>
                <span v-else>{{ t("scheduleNoObservation") }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="actions">
        <button :disabled="runs.page <= 1" @click="runPage--">
          {{ t("auditPrevious") }}</button
        ><span>{{ runs.start }}–{{ runs.end }} / {{ runs.total }}</span
        ><button :disabled="runs.page >= runs.pages" @click="runPage++">
          {{ t("auditNext") }}
        </button>
      </div>
    </section>
  </div>
</template>
