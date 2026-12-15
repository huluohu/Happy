<script setup lang="ts">
import { ref, computed, watch, onMounted, onUnmounted, nextTick } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { formatLocale, type Locale } from "./preferences";
import { messages } from "./locales";
import { dockerMessages } from "./docker-locales";
import {
  dockerRecordLimit,
  decodeDockerStatus,
  decodeDockerCancelled,
  decodeDockerSnapshot,
  decodeDockerResourceSample,
  decodeDockerReview,
  decodeDockerJob,
  decodeDockerReceipt,
  dockerEvidence,
  dockerEvidenceKey,
  mergeDockerRecovery,
  dockerReceiptMatches,
  withDockerSettlement,
  sameDockerContext,
  type DockerContext,
  type DockerRequest,
  type DockerStatus,
  type DockerSnapshot,
  type DockerResourceSample,
  type DockerReview,
  type DockerEvidence,
  type DockerReceipt,
} from "./docker-model";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  canManage: boolean;
  externallyBlocked: boolean;
  context: DockerContext;
  currentContext: () => DockerContext | null;
  authorityContext?: () => DockerContext | null;
  request: DockerRequest;
  jobs?: unknown[];
  recoveries: unknown;
}>();
const emit = defineEmits<{
  unresolved: [DockerEvidence[]];
  settled: [DockerEvidence, Readonly<DockerReceipt>];
  refresh: [];
  "mutation-state": [pending: boolean, unknown: boolean, awaiting: boolean];
}>();
const t = (k: keyof typeof dockerMessages.en) =>
  dockerMessages[props.locale][k];
const count = (v?: number) =>
  v === undefined
    ? t("resourceMissing")
    : new Intl.NumberFormat(formatLocale(props.locale)).format(v);
const cpu = (v?: number) =>
  v === undefined
    ? t("resourceMissing")
    : new Intl.NumberFormat(formatLocale(props.locale), {
        style: "percent",
        maximumFractionDigits: 2,
      }).format(v / 10_000);

const status = ref<DockerStatus | null>(null),
  statusFresh = ref(false),
  observed = ref<DockerSnapshot | null>(null),
  resources = ref<DockerResourceSample | null>(null),
  resourceError = ref(false),
  review = ref<DockerReview | null>(null),
  selected = ref(""),
  busy = ref(false),
  error = ref<"invalid" | "failed" | "expired" | null>(null),
  invalidRecovery = ref(false),
  checkedDurable = ref(""),
  evidence = ref<DockerEvidence[]>([]),
  targetInput = ref<HTMLSelectElement | null>(null),
  reviewContext = ref<DockerContext | null>(null);
// One write at a time. This copy belongs to the live component only.
let dispatched: { key: string; owner: string; before: DockerSnapshot } | null =
  null;
const epoch = ref(0);
let alive = true,
  controller: AbortController | null = null;
const snapshot = () => ({ ...props.context });
function authority() {
  return props.authorityContext
    ? props.authorityContext()
    : props.currentContext();
}
const visibleAuthority = computed(() => {
  const c = authority();
  return (
    props.active &&
    props.canManage &&
    !!c &&
    sameDockerContext(c, props.context)
  );
});
const visiblePending = computed(() =>
  visibleAuthority.value ? pending.value : [],
);
function live(c: DockerContext) {
  const now = props.currentContext();
  return (
    alive &&
    props.active &&
    props.canManage &&
    !!now &&
    sameDockerContext(c, now)
  );
}
function readScope(c: DockerContext, e: DockerEvidence) {
  return (
    live(c) &&
    e.ownerStamp === c.ownerStamp &&
    e.identityVersion <= c.identityVersion &&
    e.configVersion <= c.configVersion
  );
}
const pending = computed(() =>
  evidence.value.filter((e) => e.ownerStamp === props.context.ownerStamp),
);
// Native status already filters durable records to the current owner and
// identity epoch. Show these as history, not reconstructed local authority.
const durableUnknown = computed(() =>
  visibleAuthority.value && status.value?.blocked
    ? status.value.receipts.filter(
        (r) =>
          r.job.status === "unknown" &&
          r.job.version <= props.context.configVersion &&
          !pending.value.some((e) => e.planId === r.job.planId),
      )
    : [],
);
// A browser reload loses the in-memory capsule. A server-side job can
// still be running even when the daemon's "blocked" (unknown) bit is false.
// Only a fresh, owner-scoped status may show this read-only history.
const historyRows = computed(() =>
  visibleAuthority.value && statusFresh.value && live(snapshot())
    ? (status.value?.receipts ?? [])
        .filter(
          (r) =>
            r.job.status !== "unknown" &&
            !pending.value.some((e) => e.planId === r.job.planId),
        )
        .reverse()
    : [],
);
const serverRunning = computed(() =>
  status.value?.receipts.some((r) => r.job.status === "running"),
);

// Only the job outcome, optional code and verified after-image can change.
// Compare closed, normalized DTOs, never a name or a mutable descriptor.
function continuesRun(previous: DockerReceipt, next: DockerReceipt) {
  return (
    JSON.stringify(previous) ===
    JSON.stringify({
      ...next,
      job: { ...next.job, status: "running", code: undefined },
      after: undefined,
    })
  );
}

// A pinned observation can help the owner diagnose an unresolved change.
// It never replaces the original receipt and cannot unlock a mutation.
function observationAllowed() {
  return (
    live(snapshot()) &&
    !props.externallyBlocked &&
    !invalidRecovery.value &&
    statusFresh.value &&
    status.value?.available === true
  );
}
const observable = computed(() => !busy.value && observationAllowed());
// A dispatched review remains visible as the original intent, not as a
// current observation. Only its pinned target may be re-read while waiting
// for the exact receipt. A draft or an abandoned review still blocks reads.
function originalTarget(e: DockerEvidence) {
  const descriptor = statusFresh.value && status.value?.descriptor;
  if (!descriptor || descriptor.binding !== e.binding) return null;
  const target = descriptor.targets.find((t) => t.Name === e.target);
  const row = status.value?.receipts.find((r) => r.job.planId === e.planId);
  // After re-entry a same-name configuration is not an independent record.
  // Recover only from a fresh, owner-scoped ledger and matching live pins.
  const pin = dispatched?.key === dockerEvidenceKey(e) ? dispatched : null;
  const before = pin?.before ?? row?.before;
  if (
    !before ||
    !target ||
    (pin?.owner ?? row?.job.actor) !== descriptor.ownerId ||
    before.binding !== e.binding ||
    before.target !== e.target ||
    before.securitySHA256 !== e.securitySHA256 ||
    before.stateSHA256 !== e.stateSHA256 ||
    target.SecuritySHA256 !== e.securitySHA256 ||
    target.ContainerID !== before.containerId ||
    target.ImageID !== before.imageId ||
    (row &&
      (row.job.digest !== e.digest ||
        row.job.actor !== descriptor.ownerId ||
        row.job.operation !== e.operation ||
        row.job.version !== e.configVersion ||
        row.moduleVersion !== e.version + 1 ||
        (e.jobId && row.job.id !== e.jobId) ||
        JSON.stringify(row.before) !== JSON.stringify(before)))
  )
    return null;
  return { before, owner: descriptor.ownerId, row };
}
const canInspect = computed(() => {
  if (!observable.value) return false;
  if (
    pending.value.length &&
    !pending.value.some((e) => e.target === selected.value && originalTarget(e))
  )
    return false;
  const r = review.value;
  if (!r) return true;
  return (
    !reviewContext.value &&
    selected.value === r.target &&
    pending.value.some(
      (e) =>
        e.planId === r.id && e.digest === r.digest && e.target === r.target,
    )
  );
});
// Status receipts are owner-filtered; only the module revision counts all records.
const ledgerFull = computed(() => status.value?.version === dockerRecordLimit);
const writable = computed(
  () =>
    observable.value &&
    !ledgerFull.value &&
    !pending.value.length &&
    !status.value?.blocked &&
    !serverRunning.value,
);
function merge(v: unknown) {
  if (v === null || v === undefined) return;
  try {
    evidence.value = mergeDockerRecovery(evidence.value, v);
  } catch {
    invalidRecovery.value = true;
  }
}
merge(props.recoveries);
watch(() => props.recoveries, merge, { deep: true });
function publish() {
  emit(
    "unresolved",
    evidence.value.map((e) => ({ ...e })),
  );
}
function clearObservation() {
  observed.value = null;
  resources.value = null;
  resourceError.value = false;
}
// Only an undispatched approval owns a live reviewContext. Once the
// dispatch hook runs, expiry must not touch its evidence or receipt read.
function expireUnsent(r: DockerReview) {
  if (review.value !== r || !reviewContext.value) return;
  epoch.value++;
  controller?.abort();
  controller = null;
  busy.value = false;
  reviewContext.value = null;
  review.value = null;
  clearObservation();
  error.value = "expired";
}
watch(
  [review, reviewContext],
  ([r, context], _previous, onCleanup) => {
    if (!r || !context) return;
    let timer: ReturnType<typeof setTimeout>;
    const checkDeadline = () => {
      if (review.value !== r || reviewContext.value !== context) return;
      const left = Date.parse(r.expires) - Date.now();
      if (left <= 0) expireUnsent(r);
      else timer = setTimeout(checkDeadline, Math.min(left, 120000));
    };
    onCleanup(() => clearTimeout(timer));
    checkDeadline();
  },
  { flush: "sync" },
);
function invalidate() {
  dispatched = null;
  epoch.value++;
  controller?.abort();
  controller = null;
  busy.value = false;
  status.value = null;
  statusFresh.value = false;
  checkedDurable.value = "";
  clearObservation();
  review.value = null;
  reviewContext.value = null;
  selected.value = "";
  error.value = null;
}
watch(
  () => {
    const scope = authority();
    return [
      props.context.sessionStamp,
      props.context.ownerStamp,
      props.context.identityVersion,
      props.context.configVersion,
      props.active,
      props.canManage,
      scope?.sessionStamp ?? null,
      scope?.ownerStamp ?? null,
      scope?.identityVersion ?? null,
      scope?.configVersion ?? null,
    ] as const;
  },
  (a, b) => {
    if (a.some((v, i) => v !== b[i])) invalidate();
  },
  { flush: "sync" },
);
watch(
  selected,
  () => {
    clearObservation();
    review.value = null;
    reviewContext.value = null;
  },
  { flush: "sync" },
);
watch(
  () =>
    [
      busy.value,
      pending.value.length > 0,
      !!review.value && !!reviewContext.value && pending.value.length === 0,
    ] as const,
  (v) => emit("mutation-state", ...v),
  { immediate: true },
);
function start() {
  controller?.abort();
  controller = new AbortController();
  busy.value = true;
  error.value = null;
  return {
    c: snapshot(),
    n: ++epoch.value,
    signal: controller.signal,
    focus: document.activeElement,
  };
}
function current(a: ReturnType<typeof start>) {
  return a.n === epoch.value && !a.signal.aborted && live(a.c);
}
function check(a: ReturnType<typeof start>, write = false) {
  if (
    !current(a) ||
    (write &&
      (props.externallyBlocked ||
        invalidRecovery.value ||
        pending.value.length > 0 ||
        status.value?.blocked ||
        ledgerFull.value ||
        serverRunning.value))
  )
    throw Error("docker_context_changed");
}
function checkObservation(a: ReturnType<typeof start>) {
  check(a);
  if (!observationAllowed()) throw Error("docker_context_changed");
}
function finish(a: ReturnType<typeof start>) {
  if (a.n === epoch.value) {
    busy.value = false;
    controller = null;
  }
}
async function refresh() {
  if (!live(snapshot()) || busy.value) return;
  const a = start();
  try {
    await readStatus(a);
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    finish(a);
  }
}
async function readStatus(
  a: ReturnType<typeof start>,
  expected?: DockerReceipt,
) {
  checkedDurable.value = "";
  // Revoke the previous observation as soon as its replacement is requested.
  // Cancelling or losing that read cannot make the previous pins current again.
  statusFresh.value = false;
  clearObservation();
  review.value = null;
  reviewContext.value = null;
  const v = await props.request("status", {}, a.c, a.signal, () => check(a));
  if (!current(a)) return;
  const next = decodeDockerStatus(v);
  if (
    // The owner-scoped ledger is append-only. An explicit refresh must
    // not clear a durable hold just because no receipt check triggered it.
    (status.value &&
      (next.version < status.value.version ||
        (status.value.blocked && !next.blocked))) ||
    (expected &&
      (!status.value ||
        pending.value.some((e) => e.planId === expected.job.planId) ||
        !next.receipts.some(
          (row) => JSON.stringify(row) === JSON.stringify(expected),
        ))) ||
    next.receipts.some(
      (r) =>
        r.job.version > a.c.configVersion ||
        (next.descriptor && r.job.actor !== next.descriptor.ownerId),
    ) ||
    status.value?.receipts.some(
      (old) =>
        !next.receipts.some(
          (r) =>
            r.job.id === old.job.id &&
            (old.job.status === "running"
              ? continuesRun(old, r)
              : JSON.stringify(old) === JSON.stringify(r)),
        ),
    )
  )
    throw Error("docker_response_invalid");
  status.value = next;
  statusFresh.value = true;
  // Preserve the operator's target label, not its previous observation.
  const targets = status.value.descriptor?.targets ?? [];
  selected.value =
    targets.find((target) => target.Name === selected.value)?.Name ??
    targets[0]?.Name ??
    "";
  if (expected) checkedDurable.value = expected.job.id;
}
async function inspect() {
  if (
    !canInspect.value ||
    !status.value?.descriptor?.targets.some((t) => t.Name === selected.value)
  )
    return;
  const target = selected.value,
    a = start();
  clearObservation();
  try {
    const v = decodeDockerSnapshot(
      await props.request("inspect", { target }, a.c, a.signal, () =>
        checkObservation(a),
      ),
    );
    if (!current(a) || !observationAllowed()) return;
    const configured = status.value?.descriptor?.targets.find(
      (t) => t.Name === target,
    );
    if (
      selected.value !== target ||
      !configured ||
      v.target !== target ||
      v.binding !== status.value?.descriptor?.binding ||
      v.containerId !== configured.ContainerID ||
      v.imageId !== configured.ImageID ||
      v.securitySHA256 !== configured.SecuritySHA256
    )
      throw Error("docker_response_invalid");
    observed.value = v;
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    finish(a);
  }
}
async function sampleResources() {
  const before = observed.value;
  if (!canInspect.value || !before?.running) return;
  const a = start();
  resources.value = null;
  resourceError.value = false;
  try {
    const v = decodeDockerResourceSample(
      await props.request(
        "stats",
        { target: before.target },
        a.c,
        a.signal,
        () => checkObservation(a),
      ),
    );
    if (!current(a)) return;
    if (
      !observationAllowed() ||
      observed.value !== before ||
      selected.value !== v.target ||
      v.target !== before.target ||
      v.containerId !== before.containerId ||
      v.stateSHA256 !== before.stateSHA256
    )
      throw Error("docker_response_invalid");
    resources.value = v;
  } catch {
    if (current(a)) {
      clearObservation();
      resourceError.value = true;
    }
  } finally {
    finish(a);
  }
}
async function preview() {
  if (
    review.value ||
    !writable.value ||
    !observed.value ||
    !status.value?.available
  )
    return;
  const before = observed.value,
    version = status.value.version,
    operation = before.running ? "docker.stop" : "docker.start",
    a = start();
  try {
    const r = decodeDockerReview(
      await props.request(
        "preview",
        { target: before.target, operation, version },
        a.c,
        a.signal,
        () => check(a, true),
      ),
    );
    if (!current(a)) return;
    // Preview observes the target again. A matching container ID alone
    // does not mean it is still the instance the operator inspected.
    if (
      observed.value !== before ||
      selected.value !== before.target ||
      r.before.stateSHA256 !== before.stateSHA256 ||
      r.before.status !== before.status ||
      r.operation !== operation ||
      r.target !== before.target ||
      r.version !== version ||
      r.configVersion !== a.c.configVersion ||
      r.identityVersion !== a.c.identityVersion ||
      r.before.binding !== before.binding ||
      r.before.securitySHA256 !== before.securitySHA256 ||
      r.before.containerId !== before.containerId ||
      r.before.imageId !== before.imageId ||
      Date.parse(r.expires) <= Date.now()
    )
      throw Error("docker_response_invalid");
    review.value = r;
    reviewContext.value = a.c;
    await nextTick();
    if (current(a) && document.activeElement === a.focus)
      document.getElementById("docker-review")?.focus();
  } catch {
    if (current(a)) {
      clearObservation();
      review.value = null;
      reviewContext.value = null;
      error.value = "invalid";
    }
  } finally {
    finish(a);
  }
}
async function checkDurableReceipt(original: DockerReceipt) {
  const eligible = () =>
    original.job.status === "unknown"
      ? durableUnknown.value.includes(original)
      : !review.value && historyRows.value.includes(original);
  if (busy.value || !live(snapshot()) || !eligible()) return;
  const a = start();
  checkedDurable.value = "";
  try {
    const fresh = decodeDockerReceipt(
      await props.request(
        "receipt",
        { planId: original.job.planId, digest: original.job.digest },
        a.c,
        a.signal,
        () => {
          check(a);
          if (!eligible()) throw Error("docker_context_changed");
        },
      ),
    );
    if (!current(a) || !eligible()) return;
    if (original.job.status === "running" && fresh.job.status !== "running") {
      if (!continuesRun(original, fresh))
        throw Error("docker_receipt_unresolved");
      // A single historical receipt must never lift the server-wide hold.
      // Read the whole owner inventory and require that exact final result.
      await readStatus(a, fresh);
      return;
    }
    // Use the closed decoder's stable projection to check every original
    // receipt field. This path never publishes a settlement or local evidence.
    if (JSON.stringify(fresh) !== JSON.stringify(original))
      throw Error("docker_receipt_unresolved");
    checkedDurable.value = original.job.id;
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    finish(a);
  }
}
async function receipt(e: DockerEvidence) {
  if (busy.value || !readScope(snapshot(), e)) return;
  const original = { ...e },
    a = start();
  try {
    const r = decodeDockerReceipt(
      await props.request(
        "receipt",
        { planId: original.planId, digest: original.digest },
        a.c,
        a.signal,
        () => {
          check(a);
          if (!readScope(a.c, original)) throw Error("docker_context_changed");
        },
      ),
    );
    if (!current(a) || !readScope(a.c, original)) return;
    const pin = originalTarget(original);
    if (
      !pin ||
      pin.owner !== r.job.actor ||
      JSON.stringify(pin.before) !== JSON.stringify(r.before) ||
      (pin.row &&
        !(pin.row.job.status === "running"
          ? continuesRun(pin.row, r)
          : JSON.stringify(pin.row) === JSON.stringify(r))) ||
      !dockerReceiptMatches(original, r)
    )
      throw Error("docker_receipt_unresolved");
    const local = evidence.value.find(
      (x) => dockerEvidenceKey(x) === dockerEvidenceKey(original),
    );
    if (!local || (local.jobId && local.jobId !== r.job.id))
      throw Error("docker_receipt_unresolved");
    withDockerSettlement(original, r, () =>
      emit("settled", { ...original }, r),
    );
    dispatched = null;
    evidence.value = evidence.value.filter(
      (x) => dockerEvidenceKey(x) !== dockerEvidenceKey(original),
    );
    review.value = null;
    clearObservation();
    status.value = null;
    emit("refresh");
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    finish(a);
  }
}
// A delayed approval event belongs only to the plan that rendered it.
const reviewActions = computed(() => {
  const shown = review.value;
  return {
    execute: () => {
      if (shown && review.value === shown) return execute();
    },
    cancel: () => {
      if (shown && review.value === shown) return cancelReview();
    },
  };
});
async function execute() {
  if (
    !writable.value ||
    !review.value ||
    !reviewContext.value ||
    !sameDockerContext(reviewContext.value, snapshot())
  )
    return;
  const r = review.value;
  if (Date.parse(r.expires) <= Date.now()) return expireUnsent(r);
  const e = dockerEvidence(r, snapshot()),
    a = start();
  let sent = false,
    original: DockerEvidence = e;
  const body = {
    planId: r.id,
    digest: r.digest,
    key: crypto.randomUUID() as string,
    confirm: true,
  };
  try {
    const raw = await props.request("execute", body, a.c, a.signal, () => {
      check(a, true);
      if (Date.parse(r.expires) <= Date.now()) {
        expireUnsent(r);
        throw Error("docker_expired");
      }
      const owner = status.value?.descriptor?.ownerId;
      if (!owner) throw Error("docker_context_changed");
      evidence.value = mergeDockerRecovery(evidence.value, [e]);
      dispatched = {
        key: dockerEvidenceKey(e),
        owner,
        before: { ...r.before },
      };
      sent = true;
      // A lost response cannot prove that the engine stayed in its old state.
      clearObservation();
      reviewContext.value = null;
      publish();
    });
    if (!current(a)) return;
    const j = decodeDockerJob(raw);
    if (
      j.planId !== e.planId ||
      j.digest !== e.digest ||
      j.operation !== e.operation ||
      j.service !== e.target ||
      j.version !== e.configVersion
    )
      throw Error("docker_response_invalid");
    original = { ...e, jobId: j.id };
    evidence.value = mergeDockerRecovery(evidence.value, [original]);
    publish();
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    body.key = "";
    finish(a);
  }
  if (sent && current(a)) await receipt(original);
}
// Cancelling a local wait must never turn into a server-side plan
// cancellation or interrupt a later request, including a receipt check.
const cancelPending = computed(() => {
  const n = epoch.value;
  return () => {
    if (!alive || !busy.value || epoch.value !== n) return;
    epoch.value++;
    controller?.abort();
    controller = null;
    busy.value = false;
    clearObservation();
    review.value = null;
    reviewContext.value = null;
  };
});
async function cancelReview() {
  if (busy.value || !review.value) return;
  // Abandoning a plan is final locally even if cancellation is not
  // confirmed. Retain the review for reconciliation, not for execution.
  reviewContext.value = null;
  if (!live(snapshot())) {
    if (visibleAuthority.value) error.value = "failed";
    return;
  }
  const r = review.value,
    a = start();
  try {
    decodeDockerCancelled(
      await props.request("cancel", { planId: r.id }, a.c, a.signal, () =>
        check(a),
      ),
    );
    if (current(a)) {
      review.value = null;
      reviewContext.value = null;
      await nextTick();
      if (current(a) && document.activeElement === a.focus)
        targetInput.value?.focus();
    }
  } catch {
    if (current(a)) error.value = "failed";
  } finally {
    finish(a);
  }
}
onMounted(refresh);
onUnmounted(() => {
  alive = false;
  invalidate();
  emit("mutation-state", false, false, false);
});
</script>
<template>
  <section class="surface" aria-labelledby="docker-title">
    <h2 id="docker-title">{{ t("title") }}</h2>
    <p class="muted">{{ t("boundary") }}</p>
    <p
      v-if="error || invalidRecovery"
      id="docker-error"
      role="alert"
      class="danger"
    >
      {{ t(error ?? "failed") }}
    </p>
    <div class="actions">
      <button :disabled="busy || !active || !canManage" @click="refresh">
        {{ t("refresh") }}</button
      ><button
        v-if="busy"
        :key="epoch"
        id="docker-cancel-pending"
        v-on="{ click: cancelPending }"
      >
        {{ t("cancel") }}
      </button>
    </div>
    <p v-if="status && !status.available">{{ t("disabled") }}</p>
    <p
      v-if="visibleAuthority && statusFresh && status?.available && ledgerFull"
      id="docker-ledger-full"
      role="status"
    >
      {{ t("ledgerFull") }}
    </p>
    <template v-if="status?.available"
      ><label for="docker-target">{{ t("target") }}</label
      ><select
        id="docker-target"
        ref="targetInput"
        v-model="selected"
        :disabled="!observable || !!review"
        :aria-describedby="
          error || invalidRecovery ? 'docker-error' : undefined
        "
      >
        <option
          v-for="target in status.descriptor?.targets"
          :key="target.Name"
          :value="target.Name"
        >
          {{ target.Name }}
        </option>
      </select>
      <dl
        v-if="visibleAuthority && observed && observed.target === selected"
        id="docker-observation"
      >
        <dt>{{ t("observationState") }}</dt>
        <dd id="docker-observed-state">{{ t(observed.status) }}</dd>
        <dt>{{ t("observationContainer") }}</dt>
        <dd>
          <code id="docker-observed-container">{{ observed.containerId }}</code>
        </dd>
        <dt>{{ t("observationImage") }}</dt>
        <dd>
          <code id="docker-observed-image">{{ observed.imageId }}</code>
        </dd>
        <dt>{{ t("observationTime") }}</dt>
        <dd>
          <time id="docker-observed-time" :datetime="observed.observedAt">{{
            observed.observedAt
          }}</time>
        </dd>
      </dl>
      <p v-else>{{ t("unobserved") }}</p>
      <p v-if="resourceError" role="alert">{{ t("resourceError") }}</p>
      <section
        v-if="observed?.running"
        aria-labelledby="docker-resource-heading"
      >
        <h3 id="docker-resource-heading">{{ t("resourceTitle") }}</h3>
        <button
          type="button"
          id="docker-resource-sample"
          :disabled="!canInspect"
          @click="sampleResources"
        >
          {{ t("resourceRead") }}
        </button>
        <dl v-if="resources" role="status">
          <dt>{{ t("resourceCPU") }}</dt>
          <dd>{{ cpu(resources.cpuPercentHundredths) }}</dd>
          <dt>{{ t("engineHealth") }}</dt>
          <dd>
            {{
              t(
                resources.healthStatus === "healthy"
                  ? "engineHealthHealthy"
                  : resources.healthStatus === "unhealthy"
                    ? "engineHealthUnhealthy"
                    : resources.healthStatus === "starting"
                      ? "engineHealthStarting"
                      : "resourceMissing",
              )
            }}
          </dd>
          <dt>{{ t("resourceUsage") }}</dt>
          <dd>{{ count(resources.memoryUsageBytes) }}</dd>
          <dt>{{ t("resourceLimit") }}</dt>
          <dd>{{ count(resources.memoryLimitBytes) }}</dd>
          <dt>{{ t("resourcePids") }}</dt>
          <dd>{{ count(resources.pids) }}</dd>
          <dt>{{ t("resourceNetworkRx") }}</dt>
          <dd>{{ count(resources.networkRxBytes) }}</dd>
          <dt>{{ t("resourceNetworkTx") }}</dt>
          <dd>{{ count(resources.networkTxBytes) }}</dd>
          <dt>{{ t("resourceBlockRead") }}</dt>
          <dd>{{ count(resources.blockReadBytes) }}</dd>
          <dt>{{ t("resourceBlockWrite") }}</dt>
          <dd>{{ count(resources.blockWriteBytes) }}</dd>
          <dt>{{ t("observationTime") }}</dt>
          <dd>
            <time :datetime="resources.sampledAt">{{
              resources.sampledAt
            }}</time>
          </dd>
        </dl>
      </section>
      <div class="actions">
        <button id="docker-inspect" :disabled="!canInspect" @click="inspect">
          {{ t("inspect") }}</button
        ><button
          id="docker-preview"
          :disabled="!writable || !observed || !!review"
          @click="preview"
        >
          {{ t("preview") }}
        </button>
      </div></template
    >
    <p v-if="status?.blocked || pending.length" role="status">
      {{ t("unknown") }}
    </p>
    <div
      v-for="e in visiblePending"
      :key="dockerEvidenceKey(e)"
      class="actions"
    >
      <span
        >{{ e.target }} ·
        {{ t(e.operation === "docker.start" ? "start" : "stop") }}</span
      ><button
        :disabled="busy || !readScope(snapshot(), e)"
        @click="receipt(e)"
      >
        {{ t("verify") }}
      </button>
    </div>
    <div
      v-for="entry in durableUnknown"
      :id="'docker-durable-unknown-' + entry.job.id"
      :key="entry.job.id"
      class="actions"
    >
      <span>
        {{ entry.target }} ·
        {{ t(entry.job.operation === "docker.start" ? "start" : "stop") }} ·
        <time :datetime="entry.job.at">{{ entry.job.at }}</time> ·
        <code>{{ entry.job.id }}</code>
      </span>
      <button
        :id="'docker-durable-check-' + entry.job.id"
        :disabled="busy || !live(snapshot())"
        type="button"
        @click="checkDurableReceipt(entry)"
      >
        {{ t("verify") }}
      </button>
      <p
        v-if="checkedDurable === entry.job.id"
        :id="'docker-durable-checked-' + entry.job.id"
        role="status"
      >
        {{ t("unknownChecked") }}
      </p>
    </div>
    <section v-if="historyRows.length" aria-labelledby="docker-history-title">
      <h3 id="docker-history-title">{{ messages[locale].history }}</h3>
      <div
        v-for="entry in historyRows"
        :key="entry.job.id"
        :id="'docker-history-' + entry.job.id"
      >
        <span
          >{{ entry.target }} ·
          {{ t(entry.job.operation === "docker.start" ? "start" : "stop") }} ·
          {{ messages[locale][entry.job.status] }} ·
          <time :datetime="entry.job.at">{{ entry.job.at }}</time>
        </span>
        <code>{{ entry.job.id }}</code>
        <p>
          {{ t("observationContainer") }}:
          <code>{{ entry.before.containerId }}</code>
        </p>
        <button
          :id="'docker-history-check-' + entry.job.id"
          :disabled="busy || !!review"
          type="button"
          @click="checkDurableReceipt(entry)"
        >
          {{ t("verify") }}
        </button>
        <dl
          v-if="checkedDurable === entry.job.id"
          :id="'docker-history-proof-' + entry.job.id"
          role="status"
        >
          <dt>{{ t("receiptBefore") }}</dt>
          <dd>
            {{ t(entry.before.status) }} ·
            <time :datetime="entry.before.observedAt">{{
              entry.before.observedAt
            }}</time>
          </dd>
          <template v-if="entry.after">
            <dt>{{ t("receiptAfter") }}</dt>
            <dd>
              {{ t(entry.after.status) }} ·
              <time :datetime="entry.after.observedAt">{{
                entry.after.observedAt
              }}</time>
            </dd>
          </template>
        </dl>
      </div>
    </section>
    <ApprovalReview
      v-if="review"
      :key="review.id"
      review-id="docker-review"
      :locale="locale"
      :busy="busy || !writable"
      :execute-blocked="!reviewContext"
      :uncertain="pending.length > 0"
      :expires="review.expires"
      :version="review.configVersion"
      :identity-version="review.identityVersion"
      v-on="reviewActions"
      ><template #impact
        ><p>{{ t("impact") }}</p></template
      ><template #diff
        ><p>
          {{ review.target }} ·
          {{ t(review.operation === "docker.start" ? "start" : "stop") }}
        </p>
        <p id="docker-module-version">
          {{ t("moduleVersion") }}: {{ review.version }}
        </p></template
      ></ApprovalReview
    >
  </section>
</template>

<style scoped>
[id^="docker-history-"] code,
#docker-observation dd {
  margin-inline-start: 0;
  margin-block-end: 0.5rem;
  overflow-wrap: anywhere;
}
</style>
