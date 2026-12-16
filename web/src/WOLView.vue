<script setup lang="ts">
import { computed, reactive, ref, watch, nextTick, onUnmounted } from "vue";
import {
  api,
  APIError,
  type Job,
  type Plan,
  type Spec,
  type State,
  type WOLInterfaceResponse,
  type WOLStage,
} from "./api";
import {
  WOLApproval,
  wolDraft,
  wolPayload,
  wolField,
  sameWOLConfiguration,
  wolReadContext,
  wolReceipt,
  wolDiscover,
  wolHistoricalContext,
  wolInterfaces,
  wolStage,
  wolError,
  wolCancellationOwner,
  wolSameCancellationOwner,
  wolCancelled,
  wolCancellationJobs,
  type WOLReadContext,
  type WOLCancellationOwner,
  type WOLRecovery,
} from "./wol-model";
import {
  serviceReceipt,
  serviceReceiptJob,
  type ServiceReceipt,
} from "./service-receipt";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
import ConfigurationReview from "./ConfigurationReview.vue";
import { pageSlice } from "./navigation-model";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  owner: boolean;
  recovery: WOLRecovery | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [WOLRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
function receiptStatusText(status: Job["status"] | undefined): string {
  switch (status) {
    case "running":
      return t("wolSending");
    case "succeeded":
      return t("wol_socket_accepted");
    case "failed":
      return t("wolNotSent");
    default:
      return t("wolUnknown");
  }
}
const draft = reactive(wolDraft()),
  approval = reactive(new WOLApproval());
const configuration = ref<ServiceReceipt | null>(
  props.recovery?.configuration ?? null,
);
if (props.recovery?.send) approval.restore(props.recovery.send);
const configPlan = ref<Plan | null>(null),
  configurationDraft = ref<Spec | null>(null),
  historyPage = ref(1),
  busy = ref(false),
  reading = ref(false),
  error = ref(""),
  notice = ref<MessageKey | null>(null),
  result = ref<Job | null>(null),
  inspected = ref<Job | null>(null),
  inventory = ref<WOLInterfaceResponse | null>(null),
  review = ref<WOLStage | null>(null),
  ack = ref<WOLStage | null>(null),
  selected = ref<Spec | null>(null),
  staleEdit = ref(false),
  tried = ref(false),
  composing = ref(false),
  expired = ref(false),
  fenced = ref(false);
const cancelOrigin = ref<{
  owner: WOLCancellationOwner;
  context: WOLReadContext;
  observed?: boolean;
} | null>(null);
const canCancelCheck = computed(
  () =>
    !!cancelOrigin.value &&
    !result.value &&
    approval.submitted &&
    !!approval.context &&
    !approval.context.jobId &&
    wolSameCancellationOwner(cancelOrigin.value.owner, props.state),
);
let alive = true,
  generation = 0,
  launcher = "wol-preview",
  key = "",
  timer: ReturnType<typeof setTimeout> | undefined;
const configs = computed(() =>
  props.state.services.filter((s) => s.kind === "wol"),
);
const groupFilter = ref("*");
const groups = computed(() =>
  Array.from(
    new Set(configs.value.flatMap((s) => (s.wol?.group ? [s.wol.group] : []))),
  ).sort(),
);
const filteredConfigs = computed(() =>
  configs.value.filter(
    (s) =>
      groupFilter.value === "*" || (s.wol?.group ?? "") === groupFilter.value,
  ),
);
watch(groups, (visible) => {
  if (
    groupFilter.value &&
    groupFilter.value !== "*" &&
    !visible.includes(groupFilter.value)
  )
    groupFilter.value = "*";
});
const historyJobs = computed(() =>
  props.state.jobs
    .filter((j) => j.operation === "wol.send" && wolHistoricalContext(j))
    .slice()
    .reverse(),
);
const history = computed(() =>
  pageSlice(historyJobs.value, historyPage.value, 20),
);
const jobs = computed(() => history.value.rows);
const plan = computed(() => approval.plan ?? configPlan.value);
const unresolved = computed(
  () =>
    !!configuration.value ||
    (approval.submitted &&
      (!result.value ||
        result.value.status === "running" ||
        result.value.status === "unknown") &&
      !ack.value),
);
const writable = computed(
  () =>
    props.owner &&
    props.state.canWrite === true &&
    !props.state.writeBlocked &&
    !fenced.value,
);
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    !writable.value ||
    busy.value ||
    reading.value ||
    unresolved.value,
);
// Preview is an upsert. The group filter must never hide a name collision.
const nameTaken = computed(
  () =>
    !selected.value && props.state.services.some((s) => s.name === draft.name),
);
const field = computed(() =>
  tried.value ? (nameTaken.value ? "name" : wolField(draft)) : null,
);
const displayError = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : wolError(error.value),
  ),
);
const date = (s: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(s));
function publish() {
  const send = approval.recovery();
  emit(
    "recovery",
    send || configuration.value
      ? {
          send,
          configuration: configuration.value
            ? { ...configuration.value }
            : null,
        }
      : null,
  );
  emit(
    "receipt",
    configuration.value?.planId ??
      (unresolved.value ? (send?.planId ?? "") : ""),
  );
  emit(
    "mutation-state",
    busy.value || result.value?.status === "running",
    unresolved.value && result.value?.status !== "running",
    !!plan.value && !approval.submitted,
  );
}
watch([busy, reading, configuration, result, plan, ack], publish, {
  deep: true,
  immediate: true,
});
// The unknown receipt survives both temporary stages. A suspended tab may
// dispatch a click before it runs the timer, so check at the action too.
function expireUnknownStage() {
  const stage = review.value ?? ack.value;
  if (!stage || wolStage(stage)) return false;
  review.value = null;
  ack.value = null;
  if (approval.submitted) error.value = "wol_ack_expired";
  return true;
}
watch(
  () => review.value ?? ack.value,
  (stage, _, onCleanup) => {
    if (!stage) return;
    let timeout: ReturnType<typeof setTimeout>;
    const check = () => {
      if (!alive || stage !== (review.value ?? ack.value)) return;
      if (expireUnknownStage()) return;
      timeout = setTimeout(
        check,
        Math.min(
          2147483647,
          Math.max(1, Date.parse(stage.expires) - Date.now()),
        ),
      );
    };
    check();
    onCleanup(() => clearTimeout(timeout));
  },
);
function invalidate() {
  generation++;
  if (!approval.submitted) approval.clear();
  configPlan.value = null;
  review.value = null;
  ack.value = null;
  expired.value = false;
  if (timer) clearTimeout(timer);
}
watch(
  draft,
  () => {
    if (!busy.value) invalidate();
  },
  { deep: true, flush: "sync" },
);
watch(
  [() => props.state.version, () => props.state.identityVersion],
  invalidate,
);
watch(
  () => props.active,
  (active) => {
    if (!active) invalidate();
  },
);
watch(
  () => props.owner,
  (owner) => {
    if (!owner) {
      invalidate();
      inventory.value = null;
    }
  },
);
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) invalidate();
  },
);
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
    () => props.state.canManageAccounts,
    () => props.state.canWrite,
    () => props.state.writeBlocked,
    () => props.owner,
  ],
  () => {
    cancelOrigin.value = null;
    inspected.value = null;
    invalidate();
  },
  { flush: "sync" },
);
function report(e: unknown) {
  error.value = e instanceof APIError ? e.code : "wol_request_failed";
  if (["recovery_required", "persistence_uncertain"].includes(error.value))
    fenced.value = true;
  if (error.value === "unauthorized") {
    publish();
    emit("unauthorized");
  }
}
function deviceSnapshot(s: Spec): Spec {
  return { ...s, wol: s.wol ? { ...s.wol } : undefined };
}
function currentSelection() {
  if (!selected.value) return true;
  const original = selected.value;
  const matching = props.state.services.filter((s) => s.name === original.name);
  return (
    !staleEdit.value &&
    matching.length === 1 &&
    sameWOLConfiguration(matching[0], original)
  );
}
// A name can be reused. Once the selected device disappears or changes,
// never silently rebase an open group edit onto the replacement.
watch(
  configs,
  () => {
    if (!selected.value || staleEdit.value || currentSelection()) return;
    staleEdit.value = true;
    if (configPlan.value && configurationDraft.value) {
      invalidate();
      error.value = "config_conflict";
    }
  },
  { deep: true, flush: "sync" },
);
function edit(s: Spec) {
  if (held.value || plan.value || !s.wol) return;
  Object.assign(draft, {
    ...s.wol,
    group: s.wol.group ?? "",
    name: s.name,
    enabled: s.enabled,
  });
  selected.value = deviceSnapshot(s);
  staleEdit.value = false;
  if (error.value === "config_conflict") error.value = "";
  nextTick(() => document.getElementById("wol-mac")?.focus());
}
function fresh() {
  if (held.value || plan.value) return;
  Object.assign(draft, wolDraft());
  selected.value = null;
  staleEdit.value = false;
  if (error.value === "config_conflict") error.value = "";
  tried.value = false;
}
async function refreshInterfaces() {
  if (held.value || plan.value) return;
  reading.value = true;
  inventory.value = null;
  error.value = "";
  const g = generation;
  try {
    const r = wolInterfaces(await api<unknown>("wol/interfaces"));
    if (!r) throw new APIError("wol_receipt_invalid");
    if (alive && g === generation) inventory.value = r;
  } catch (e) {
    if (alive && g === generation) report(e);
  } finally {
    if (alive) reading.value = false;
  }
}
function chooseInterface(index: number) {
  if (held.value || plan.value) return;
  const row = inventory.value?.interfaces[index];
  if (!row) return;
  Object.assign(draft, {
    interfaceName: row.name,
    sourceIPv4: row.sourceIPv4,
    subnetCIDR: row.subnetCIDR,
  });
}
async function prepare(s?: Spec, send = false) {
  if (expireUnknownStage()) return;
  if (
    held.value ||
    plan.value ||
    composing.value ||
    (send && (!s?.enabled || s.kind !== "wol"))
  )
    return;
  if (!s && !send) {
    if (!currentSelection()) {
      error.value = "config_conflict";
      return;
    }
    tried.value = true;
    if (field.value) {
      await nextTick();
      document.getElementById("wol-" + field.value)?.focus();
      return;
    }
  }
  launcher = send ? "wol-send-" + s!.name : "wol-preview";
  error.value = "";
  notice.value = null;
  busy.value = true;
  const g = ++generation;
  try {
    const p = await api<Plan>(
      send ? "wol/send-preview" : "preview",
      send
        ? {
            name: s!.name,
            // The unknown-result frontier follows the MAC, not the profile name.
            ...(ack.value &&
            s!.wol &&
            approval.context?.review.target.config.mac === s!.wol.mac
              ? { acknowledgmentId: ack.value.id }
              : {}),
          }
        : (s ?? wolPayload(draft)),
    );
    if (!alive || g !== generation || !props.active) return;
    if (
      p.version !== props.state.version ||
      p.cancelled ||
      !Number.isFinite(Date.parse(p.expires)) ||
      Date.parse(p.expires) <= Date.now()
    )
      throw new APIError("approval_expired");
    if (send) {
      if (
        !wolReadContext(p, props.state.identityVersion) ||
        p.after.name !== s!.name
      )
        throw new APIError("wol_receipt_invalid");
      approval.review(p, crypto.randomUUID(), props.state.identityVersion);
      result.value = null;
      ack.value = null;
    } else {
      const requested = s ?? wolPayload(draft);
      if (!s && !currentSelection()) throw new APIError("config_conflict");
      const editing = s?.name ?? selected.value?.name;
      const saved = props.state.services.find(
        (row) => row.name === requested.name,
      );
      if (
        p.wol ||
        p.operation !== "wol.configure" ||
        p.identityVersion !== props.state.identityVersion ||
        !sameWOLConfiguration(p.after, requested)
      )
        throw new APIError("wol_receipt_invalid");
      if (
        editing
          ? editing !== requested.name || !sameWOLConfiguration(p.before, saved)
          : saved || p.before !== null
      )
        throw new APIError("config_conflict");
      approval.clear();
      result.value = null;
      configPlan.value = p;
      configurationDraft.value = s ? null : deviceSnapshot(p.after);
      key = crypto.randomUUID();
    }
    expired.value = false;
    timer = setTimeout(
      () => {
        if (approval.submitted || configuration.value) return;
        expired.value = true;
        approval.clear();
        configPlan.value = null;
        key = "";
        review.value = null;
        ack.value = null;
      },
      Math.min(2147483647, Math.max(1, Date.parse(p.expires) - Date.now())),
    );
    await nextTick();
    if (alive && g === generation && props.active)
      document.getElementById("wol-review")?.focus();
  } catch (e) {
    if (alive && g === generation) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      publish();
    }
  }
}
async function execute() {
  if (
    held.value ||
    !plan.value ||
    expired.value ||
    approval.submitted ||
    composing.value
  )
    return;
  const p = plan.value;
  busy.value = true;
  error.value = "";
  review.value = null;
  ack.value = null;
  let body: { planId: string; key: string; confirm: true };
  try {
    body =
      p.operation === "wol.send"
        ? approval.execution()
        : { planId: p.id, key, confirm: true };
    if (p.operation !== "wol.send") {
      configuration.value = serviceReceipt(p);
      configPlan.value = null;
      key = "";
    }
    if (p.operation === "wol.send") {
      const owner = wolCancellationOwner(props.state);
      const context = approval.recovery();
      cancelOrigin.value = owner && context ? { owner, context } : null;
      approval.plan = null;
    }
    if (timer) clearTimeout(timer);
    publish();
    const j = await api<Job>(
      p.operation === "wol.send" ? "wol/send-execute" : "execute",
      body,
    );
    if (!alive) return;
    if (p.operation === "wol.send") {
      if (!approval.accept(j)) throw new APIError("wol_receipt_invalid");
      result.value = j;
    } else {
      acceptConfiguration([j]);
    }
    emit("refresh");
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      publish();
    }
  }
}
function acceptConfiguration(list: Job[]) {
  const j = serviceReceiptJob(configuration.value, list);
  if (!j) return;
  configuration.value!.jobId = j.id;
  configuration.value!.jobAt = j.at;
  if (j.status === "succeeded" || j.status === "failed") {
    if (
      j.status === "succeeded" &&
      configurationDraft.value &&
      j.service === configurationDraft.value.name &&
      draft.name === configurationDraft.value.name
    ) {
      selected.value = configurationDraft.value;
      staleEdit.value = false;
    }
    configurationDraft.value = null;
    configuration.value = null;
    notice.value = j.status === "succeeded" ? "wolSaved" : "wol_request_failed";
  }
}
async function cancel() {
  if (busy.value || approval.submitted || !plan.value) return;
  const id = plan.value.id,
    launch = launcher,
    focus = document.activeElement;
  const ownedFocus =
    focus === document.body ||
    !!document.getElementById("wol-review")?.contains(focus);
  invalidate();
  const g = generation;
  busy.value = true;
  try {
    await api("cancel", { planId: id });
  } catch (e) {
    if (alive && g === generation) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      await nextTick();
      if (
        ownedFocus &&
        g === generation &&
        props.active &&
        (document.activeElement === focus ||
          document.activeElement === document.body)
      )
        document.getElementById(launch)?.focus();
    }
  }
}
// State and the typed result use the same public actor, not the private
// actor from preview. A state candidate is never itself a receipt.
async function readSendResult(c: WOLReadContext, candidate?: Job) {
  const lookup =
    !c.jobId && candidate ? { ...c, jobId: candidate.id, at: candidate.at } : c;
  const actor = candidate?.actor;
  if (
    candidate &&
    (!actor || candidate.id !== lookup.jobId || candidate.at !== lookup.at)
  )
    throw new APIError("wol_receipt_invalid");
  const receipt = wolReceipt(
    lookup,
    await api<unknown>("wol/send-result", { jobId: lookup.jobId }),
  );
  if (!receipt || (candidate && receipt.job.actor !== actor))
    throw new APIError("wol_receipt_invalid");
  return receipt;
}
async function cancelAndCheck() {
  if (
    !canCancelCheck.value ||
    !writable.value ||
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value
  )
    return;
  const origin = cancelOrigin.value!,
    c = approval.context!,
    g = generation;
  const current = () =>
    alive &&
    g === generation &&
    props.active &&
    !props.blocked &&
    writable.value &&
    cancelOrigin.value === origin &&
    approval.context === c &&
    JSON.stringify(c) === JSON.stringify(origin.context) &&
    wolSameCancellationOwner(origin.owner, props.state);
  if (!current()) return;
  const known = props.state.jobs.slice();
  reading.value = true;
  error.value = "";
  try {
    const cancelled = await api<unknown>(
      "cancel",
      { planId: c.planId },
      undefined,
      "wol-cancel",
    );
    if (!current()) return;
    if (!wolCancelled(cancelled)) throw new APIError("wol_receipt_invalid");
    const state = await api<unknown>(
      "state",
      undefined,
      undefined,
      "wol-state",
    );
    if (!current()) return;
    const jobs = wolCancellationJobs(c, origin.owner, state, known);
    if (!jobs || !wolCancellationJobs(c, origin.owner, state, props.state.jobs))
      throw new APIError("wol_receipt_invalid");
    const found = wolDiscover(c, jobs);
    if (found) {
      // A retained intent must use the original sealed typed read, not absence proof.
      origin.observed = true;
      const r = await readSendResult(c, found);
      if (!current()) return;
      if (!approval.accept(r.job)) throw new APIError("wol_receipt_invalid");
      result.value = r.job;
      review.value = r.unknownReview ?? null;
      if (r.job.code === "persistence_uncertain") fenced.value = true;
    } else {
      // Missing after a previously observed admission is conflicting evidence.
      if (origin.observed) throw new APIError("wol_receipt_invalid");
      approval.clear();
      cancelOrigin.value = null;
      review.value = null;
      ack.value = null;
      notice.value = "wolNotAdmitted";
      // Draft is untouched. No receipt, preview or executable approval is created.
    }
    publish();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) {
      reading.value = false;
      publish();
    }
  }
}
async function checkOriginal(j?: Job) {
  if (
    reading.value ||
    busy.value ||
    !props.active ||
    props.state.writeBlocked ||
    fenced.value
  )
    return;
  reading.value = true;
  error.value = "";
  const g = generation;
  try {
    if (j && (configuration.value || j.planId !== approval.context?.planId)) {
      // A history row is not an unresolved send or acknowledgement. Do not
      // replace live context until the exact independent typed read succeeds.
      if (!historyJobs.value.includes(j) || (plan.value && !approval.submitted))
        return;
      const c = wolHistoricalContext(j);
      if (!c) throw new APIError("wol_receipt_invalid");
      inspected.value = null;
      const r = await readSendResult(c, j);
      if (!alive || g !== generation || !props.active) return;
      if (
        !configuration.value &&
        !unresolved.value &&
        writable.value &&
        !props.blocked &&
        r.job.status === "unknown" &&
        r.unknownReview
      ) {
        approval.restore(c);
        approval.accept(r.job);
        cancelOrigin.value = null;
        ack.value = null;
        result.value = r.job;
        review.value = r.unknownReview;
        if (r.job.code === "persistence_uncertain") fenced.value = true;
        publish();
      } else inspected.value = r.job;
      return;
    }
    review.value = null;
    ack.value = null;
    if (configuration.value) {
      const state = await api<State>("state");
      if (alive && g === generation) acceptConfiguration(state.jobs);
      return;
    }
    if (j && j.planId === approval.context?.planId) {
      if (wolDiscover(approval.context, props.state.jobs) !== j)
        throw new APIError("wol_receipt_invalid");
    }
    const c = approval.context;
    if (!c) return;
    let candidate: Job | undefined;
    if (!c.jobId) {
      const state = await api<State>(
        "state",
        undefined,
        undefined,
        "wol-state",
      );
      if (!alive || g !== generation) return;
      const current = props.state;
      if (
        !/^[0-9a-f]{64}$/.test(current.sessionStamp ?? "") ||
        state.sessionStamp !== current.sessionStamp ||
        !/^[0-9a-f]{64}$/.test(current.ownerStamp ?? "") ||
        state.ownerStamp !== current.ownerStamp ||
        !Number.isSafeInteger(current.identityVersion) ||
        (current.identityVersion ?? 0) < 1 ||
        state.identityVersion !== current.identityVersion ||
        state.canManageAccounts !== current.canManageAccounts ||
        state.canWrite !== current.canWrite ||
        state.writeBlocked !== false
      )
        throw new APIError("wol_receipt_invalid");
      const found = wolDiscover(c, state.jobs);
      if (!found) throw new APIError("wol_receipt_invalid");
      if (cancelOrigin.value) cancelOrigin.value.observed = true;
      if (
        j &&
        (found.id !== j.id || found.at !== j.at || found.actor !== j.actor)
      )
        throw new APIError("wol_receipt_invalid");
      candidate = found;
    }
    if (j && result.value && j.actor !== result.value.actor)
      throw new APIError("wol_receipt_invalid");
    const r = await readSendResult(
      c,
      candidate ?? j ?? result.value ?? undefined,
    );
    if (alive && g === generation) {
      if (!approval.accept(r.job)) throw new APIError("wol_receipt_invalid");
      result.value = r.job;
      review.value = writable.value ? (r.unknownReview ?? null) : null;
      if (r.job.code === "persistence_uncertain") fenced.value = true;
      publish();
    }
  } catch (e) {
    if (alive && g === generation) report(e);
  } finally {
    if (alive) reading.value = false;
  }
}
async function acknowledge() {
  if (
    !writable.value ||
    props.blocked ||
    !props.active ||
    busy.value ||
    reading.value ||
    !review.value ||
    expireUnknownStage()
  )
    return;
  busy.value = true;
  const r = review.value;
  review.value = null;
  const g = generation;
  try {
    const a = await api<WOLStage>("wol/unknown-acknowledge", {
      reviewId: r.id,
      confirm: true,
    });
    if (!wolStage(a) || Date.parse(a.expires) > Date.parse(r.expires))
      throw new APIError("wol_receipt_invalid");
    if (alive && g === generation) {
      ack.value = a;
      approval.plan = null;
      publish();
    }
  } catch (e) {
    if (alive && g === generation) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
const cancelRunningSend = computed(() => {
  const job = result.value;
  const context = approval.context;
  const owner = wolCancellationOwner(props.state);
  if (
    job?.status !== "running" ||
    !context ||
    context.planId !== job.planId ||
    context.jobId !== job.id ||
    !owner
  )
    return undefined;
  return () => requestCancel(job, context, owner);
});
async function requestCancel(
  job: Job,
  context: NonNullable<typeof approval.context>,
  owner: WOLCancellationOwner,
) {
  const g = generation;
  const current = () =>
    alive &&
    g === generation &&
    props.active &&
    writable.value &&
    wolSameCancellationOwner(owner, props.state) &&
    result.value === job &&
    job.status === "running" &&
    approval.context === context &&
    context.planId === job.planId &&
    context.jobId === job.id;
  if (!current() || busy.value || reading.value) return;
  busy.value = true;
  try {
    const r = await api<{ jobId: string; cancelRequested: boolean }>(
      "wol/send-cancel",
      { jobId: job.id },
    );
    if (!current()) return;
    if (
      !r ||
      Object.keys(r).length !== 2 ||
      r.jobId !== job.id ||
      typeof r.cancelRequested !== "boolean"
    )
      throw new APIError("wol_receipt_invalid");
    notice.value = r.cancelRequested
      ? "wolCancelRequested"
      : "wolCancelInactive";
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
onUnmounted(() => {
  publish();
  alive = false;
  generation++;
  review.value = null;
  ack.value = null;
  if (timer) clearTimeout(timer);
});
</script>
<template>
  <div class="wol-view">
    <section class="surface">
      <h2>{{ t("navWol") }}</h2>
      <p data-orb-avoid>{{ t("wolBoundary") }}</p>
      <p v-if="!owner" class="muted">{{ t("wolReadonly") }}</p>
      <p v-if="state.writeBlocked || fenced" role="alert" data-orb-avoid>
        {{ t("wolPersistence") }}
      </p>
      <div v-if="groups.length || groupFilter === ''" class="fields">
        <label for="wol-group-filter"
          >{{ t("wolGroup") }}
          <select id="wol-group-filter" v-model="groupFilter">
            <option value="*">{{ t("wolAllGroups") }}</option>
            <option value="">{{ t("wolUngrouped") }}</option>
            <option v-for="group in groups" :key="group" :value="group">
              {{ group }}
            </option>
          </select>
        </label>
      </div>
      <p v-if="!filteredConfigs.length" class="muted">{{ t("empty") }}</p>
      <div v-for="s in filteredConfigs" :key="s.name" class="service-row">
        <div class="technical-wrap">
          <strong>{{ s.name }}</strong>
          <p v-if="s.wol?.group" class="muted">
            {{ t("wolGroup") }}: <bdi>{{ s.wol.group }}</bdi>
          </p>
          <p>
            {{ s.enabled ? t("wolConfigured") : t("wolDisabled") }} ·
            {{ s.wol?.mac }}
          </p>
          <p class="muted">
            {{ s.wol?.interfaceName }} · {{ s.wol?.sourceIPv4 }} ·
            {{ s.wol?.subnetCIDR }} → {{ s.wol?.destinationIPv4 }}:{{
              s.wol?.port
            }}
          </p>
        </div>
        <div class="actions">
          <button
            :id="'wol-edit-' + s.name"
            :disabled="held || !!plan"
            @click="edit(s)"
          >
            {{ t("edit") }}</button
          ><button
            :id="'wol-send-' + s.name"
            :disabled="held || !!plan || !s.enabled"
            @click="prepare(s, true)"
          >
            {{ t("wolSendPreview") }}</button
          ><button
            :disabled="held || !!plan"
            @click="prepare({ ...s, enabled: !s.enabled })"
          >
            {{ s.enabled ? t("wolDisable") : t("wolEnable") }}
          </button>
        </div>
      </div>
    </section>
    <section class="surface">
      <h2>{{ t("wolConfigure") }}</h2>
      <p data-orb-avoid>{{ t("wolSaveHelp") }}</p>
      <button :disabled="held || !!plan" @click="fresh">
        {{ t("wolNew") }}</button
      ><button
        id="wol-interface-refresh"
        :disabled="held || !!plan"
        @click="refreshInterfaces"
      >
        {{ reading ? t("pending") : t("wolRefreshInterfaces") }}
      </button>
      <p v-if="inventory && !inventory.available" role="status">
        {{ t(("wolReason_" + inventory.reason) as MessageKey) }}
      </p>
      <p v-if="!inventory" class="muted">{{ t("wolInterfaceHelp") }}</p>
      <div v-if="inventory?.available" class="fields">
        <label for="wol-interface-choice"
          >{{ t("wolInterface")
          }}<select
            id="wol-interface-choice"
            :disabled="held || !!plan"
            value=""
            @change="
              chooseInterface(
                Number(($event.target as HTMLSelectElement).value),
              )
            "
          >
            <option value="" disabled>{{ t("wolChoose") }}</option>
            <option
              v-for="(row, i) in inventory.interfaces"
              :key="i"
              :value="i"
            >
              {{ row.name }} #{{ row.index }} · {{ row.sourceIPv4 }} ·
              {{ row.subnetCIDR }} ·
              {{ row.canUnicast ? t("wolUnicast") : "" }}
              {{ row.canBroadcast ? t("wolBroadcast") : "" }}
            </option>
          </select></label
        >
      </div>
      <form
        novalidate
        @submit.prevent="prepare()"
        @compositionstart="composing = true"
        @compositionend="composing = false"
      >
        <fieldset :disabled="held || !!plan">
          <div class="fields">
            <label for="wol-name"
              >{{ t("name")
              }}<input
                id="wol-name"
                v-model="draft.name"
                :readonly="!!selected"
                maxlength="48"
                autocomplete="off"
                :aria-invalid="field === 'name'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-group"
              >{{ t("wolGroup") }}
              <input
                id="wol-group"
                v-model="draft.group"
                type="text"
                maxlength="64"
                autocomplete="off"
                :aria-invalid="field === 'group'"
                aria-describedby="wol-group-help wol-field-error"
              />
              <span id="wol-group-help" class="muted">{{
                t("wolGroupHelp")
              }}</span>
            </label>
            <label for="wol-mac"
              >{{ t("wolMAC")
              }}<input
                id="wol-mac"
                v-model="draft.mac"
                autocomplete="off"
                :aria-invalid="field === 'mac'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-interfaceName"
              >{{ t("wolInterface")
              }}<input
                id="wol-interfaceName"
                v-model="draft.interfaceName"
                autocomplete="off"
                :aria-invalid="field === 'interfaceName'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-sourceIPv4"
              >{{ t("wolSource")
              }}<input
                id="wol-sourceIPv4"
                v-model="draft.sourceIPv4"
                autocomplete="off"
                :aria-invalid="field === 'sourceIPv4'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-subnetCIDR"
              >{{ t("wolSubnet")
              }}<input
                id="wol-subnetCIDR"
                v-model="draft.subnetCIDR"
                autocomplete="off"
                :aria-invalid="field === 'subnetCIDR'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-mode"
              >{{ t("wolMode")
              }}<select
                id="wol-mode"
                v-model="draft.mode"
                :aria-invalid="field === 'mode'"
                aria-describedby="wol-input-help wol-field-error"
              >
                <option value="unicast">{{ t("wolUnicast") }}</option>
                <option value="directed-broadcast">
                  {{ t("wolBroadcast") }}
                </option>
              </select></label
            >
            <label for="wol-destinationIPv4"
              >{{ t("wolDestination")
              }}<input
                id="wol-destinationIPv4"
                v-model="draft.destinationIPv4"
                autocomplete="off"
                :aria-invalid="field === 'destinationIPv4'"
                aria-describedby="wol-input-help wol-field-error"
            /></label>
            <label for="wol-port"
              >{{ t("wolPort")
              }}<select
                id="wol-port"
                v-model="draft.port"
                :aria-invalid="field === 'port'"
                aria-describedby="wol-input-help wol-field-error"
              >
                <option :value="9">9</option>
                <option :value="7">7</option>
              </select></label
            >
            <label class="check"
              ><input v-model="draft.enabled" type="checkbox" />{{
                t("wolEnable")
              }}</label
            >
          </div>
          <p id="wol-input-help" data-orb-avoid>{{ t("wolInputHelp") }}</p>
          <p
            id="wol-field-error"
            class="danger"
            :role="field ? 'alert' : undefined"
          >
            {{ field ? t(nameTaken ? "wolNameTaken" : "wol_invalid") : "" }}
          </p>
          <button id="wol-preview" class="primary" type="submit">
            {{ busy ? t("pending") : t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <p v-if="error" role="alert" class="danger" data-orb-avoid>
      {{ displayError }}
    </p>
    <p v-if="notice" role="status">{{ t(notice) }}</p>
    <section
      v-if="approval.submitted || configuration"
      class="surface"
      aria-live="polite"
    >
      <h2>{{ t("wolReceipt") }}</h2>
      <p
        v-if="approval.submitted && approval.context"
        id="wol-original-device"
        class="technical-wrap"
      >
        <bdi>{{ approval.context.service }}</bdi> · {{ t("wolGroup") }}:
        <bdi>{{
          approval.context.review.target.config.group || t("wolUngrouped")
        }}</bdi>
      </p>
      <p class="technical-wrap">
        {{ approval.context?.planId ?? configuration?.planId }}<br />{{
          approval.context?.jobId ?? configuration?.jobId
        }}
      </p>
      <p data-orb-avoid>{{ t("wolUnverified") }}</p>
      <p>{{ receiptStatusText(result?.status) }}</p>
      <p v-if="result?.code">{{ t(wolError(result.code)) }}</p>
      <button
        id="wol-check-original"
        :disabled="busy || reading || state.writeBlocked || fenced"
        @click="checkOriginal()"
      >
        {{ t("wolCheck") }}
      </button>
      <template v-if="canCancelCheck">
        <p data-orb-avoid>{{ t("wolCancelCheckHelp") }}</p>
        <button
          id="wol-cancel-check"
          :disabled="!writable || !active || blocked || busy || reading"
          :aria-busy="reading"
          @click="cancelAndCheck"
        >
          {{ t("wolCancelCheck") }}
        </button>
      </template>
      <p data-orb-avoid>{{ t("wolCancelHelp") }}</p>
      <button
        v-if="cancelRunningSend"
        :disabled="!writable || busy || reading"
        v-on="{ click: cancelRunningSend }"
      >
        {{ t("wolCancelSend") }}
      </button>
      <p v-if="review || ack" data-orb-avoid>{{ t("wolUnknownWarning") }}</p>
      <button
        v-if="review"
        id="wol-acknowledge"
        :disabled="!writable || busy || reading"
        @click="acknowledge"
      >
        {{ t("wolAcknowledge") }}
      </button>
      <p v-if="ack" role="status">{{ t("wolAcknowledged") }}</p>
    </section>
    <p v-if="expired" role="alert">{{ t("approval_expired") }}</p>
    <ConfigurationReview
      v-if="plan && !approval.submitted"
      review-id="wol-review"
      :plan="plan"
      :locale="locale"
      :busy="held || expired"
      :uncertain="false"
      @execute="execute"
      @cancel="cancel"
    />
    <section v-if="inspected" class="surface" aria-live="polite">
      <h2>{{ t("wolReceipt") }}</h2>
      <p class="technical-wrap">{{ inspected.service }} · {{ inspected.id }}</p>
      <p>{{ receiptStatusText(inspected.status) }}</p>
      <p data-orb-avoid>{{ t("wolUnverified") }}</p>
    </section>
    <section
      class="surface"
      aria-labelledby="wol-history-heading"
      aria-describedby="wol-history-device-state"
    >
      <h2 id="wol-history-heading">{{ t("wolHistory") }}</h2>
      <p id="wol-history-device-state" class="muted">
        {{ t("wolHistoryDeviceState") }}
      </p>
      <p v-if="!jobs.length" class="muted">{{ t("empty") }}</p>
      <div v-for="j in jobs" :key="j.id" class="service-row">
        <div class="technical-wrap">
          {{ j.service }} · {{ j.id }}
          <p>
            {{ date(j.at) }} ·
            {{ receiptStatusText(j.status) }}
          </p>
        </div>
        <button
          :id="'wol-read-' + j.id"
          :disabled="busy || reading || state.writeBlocked || fenced || !!plan"
          @click="checkOriginal(j)"
        >
          {{ t("wolCheck") }}
        </button>
      </div>
      <div class="inventory-pagination">
        <span>{{ history.start }}–{{ history.end }} / {{ history.total }}</span>
        <div>
          <button
            id="wol-history-previous"
            :disabled="history.page === 1"
            :aria-label="t('layoutPrevious')"
            @click="historyPage = history.page - 1"
          >
            ‹
          </button>
          <span
            >{{ t("layoutPage") }} {{ history.page }} /
            {{ history.pages }}</span
          >
          <button
            id="wol-history-next"
            :disabled="history.page === history.pages"
            :aria-label="t('layoutNext')"
            @click="historyPage = history.page + 1"
          >
            ›
          </button>
        </div>
      </div>
    </section>
  </div>
</template>
