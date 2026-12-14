<script setup lang="ts">
import {
  computed,
  reactive,
  ref,
  watch,
  nextTick,
  onMounted,
  onUnmounted,
} from "vue";
import {
  api,
  APIError,
  authenticationTransaction,
  type State,
  type Plan,
  type Job,
} from "./api";
import { PreviewGate } from "./request-gate";
import {
  grpcDraft,
  grpcField,
  grpcPayload,
  decodeGrpcSpec,
  decodeGrpcPlan,
  sameGrpcSource,
  grpcCopy,
  grpcCopyDraft,
  grpcContextSame,
  type GrpcSpec,
  type GrpcRecovery,
  type GrpcContext,
} from "./grpc-model";
import {
  serviceReceipt,
  serviceReceiptJob,
  type ServiceReceipt,
} from "./service-receipt";
import { grpcMessages, type GrpcMessageKey } from "./grpc-locales";
import { messages } from "./locales";
import type { Locale } from "./preferences";
import { pageSlice } from "./navigation-model";
import ConfigurationReview from "./ConfigurationReview.vue";
import { checkGRPCUpstream, type GRPCHealth } from "./grpc-health-api";
import { grpcHealthCopy } from "./grpc-health-locales";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  enrolled: boolean;
  readStatus: string;
  recovery: GrpcRecovery | null;
  currentContext: () => GrpcContext;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [GrpcRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: GrpcMessageKey) => grpcMessages[props.locale][k];
const draft = reactive(grpcDraft());
const copiedFrom = ref("");
let copyOrigin: GrpcContext | null = null;
const source = ref<GrpcSpec>();
// The editor owns a decoded snapshot, not a live reference to a reusable name.
const editChanged = ref(false);
function originalStillSaved(original: GrpcSpec) {
  return sameGrpcSource(
    original,
    props.state.services.find((row) => row.name === original.name),
  );
}
const plan = ref<Plan | null>(null),
  receipt = ref<ServiceReceipt | null>(
    props.recovery ? grpcCopy(props.recovery.configuration) : null,
  ),
  result = ref<Job | null>(null),
  busy = ref(false),
  reading = ref(false),
  tried = ref(false),
  composing = ref(false),
  error = ref(false),
  page = ref(1),
  historyPage = ref(1);
const gate = new PreviewGate();
let key = "",
  alive = true,
  generation = 0,
  launcher = "grpc-preview";
let approvalContext: GrpcContext | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;
let focusLease: {
  origin: GrpcContext;
  generation: number;
  launcher: string;
  review: HTMLElement;
  ready: boolean;
} | null = null;

const configs = computed(() =>
  pageSlice(
    props.state.services.filter((s) => s.kind === "grpc"),
    page.value,
    20,
  ),
);
const history = computed(() =>
  pageSlice(
    props.state.snapshots
      .flatMap((s) =>
        s.services
          .filter((x) => x.kind === "grpc")
          .map((x) => ({ version: s.version, spec: x })),
      )
      .reverse(),
    historyPage.value,
    20,
  ),
);
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    !props.enrolled ||
    props.readStatus !== "current" ||
    props.state.canWrite !== true ||
    props.state.writeBlocked ||
    busy.value ||
    reading.value ||
    !!receipt.value,
);
const enableDraftHeld = computed(
  () =>
    editChanged.value ||
    !!copiedFrom.value ||
    JSON.stringify(draft) !== JSON.stringify(grpcDraft(source.value)),
);
const enableHeld = computed(
  () => held.value || !!plan.value || composing.value || enableDraftHeld.value,
);
function copyNameTaken() {
  return (
    !!copiedFrom.value &&
    props.state.services.some((s) => s.name === draft.name)
  );
}
const field = computed(() =>
  tried.value ? (copyNameTaken() ? "name" : grpcField(draft)) : null,
);
function publish() {
  emit(
    "recovery",
    receipt.value ? { configuration: grpcCopy(receipt.value) } : null,
  );
  emit("receipt", receipt.value?.planId ?? "");
  emit(
    "mutation-state",
    busy.value,
    !!receipt.value && !busy.value,
    !!plan.value && !receipt.value,
  );
}
watch([busy, receipt, plan], publish, { deep: true, immediate: true });
function invalidate() {
  gate.invalidate();
  plan.value = null;
  key = "";
  approvalContext = null;
  clearTimeout(timer);
}
watch(draft, invalidate, { deep: true, flush: "sync" });
watch(
  () =>
    props.readStatus === "current" &&
    !!source.value &&
    !originalStillSaved(source.value),
  (changed) => {
    if (!changed) return;
    // Returning to the old bytes does not restore an earlier review.
    editChanged.value = true;
    invalidate();
  },
  { flush: "sync" },
);
watch(
  () => [
    props.state.version,
    props.state.identityVersion,
    props.active,
    props.readStatus,
  ],
  () => {
    invalidate();
  },
  { flush: "sync" },
);
watch(
  () => props.state.jobs,
  () => accept(props.state.jobs),
  { deep: true, immediate: true },
);
function accept(jobs: Job[]) {
  const job = serviceReceiptJob(receipt.value, jobs);
  if (!job || !receipt.value) return false;
  receipt.value.jobId = job.id;
  receipt.value.jobAt = job.at;
  error.value = false;
  result.value = grpcCopy(job);
  if (job.status === "succeeded" || job.status === "failed") {
    receipt.value = null;
    if (focusLease) focusLease.ready = true;
    publish();
    void restoreFocus();
  }
  return true;
}
function live(origin: GrpcContext, executing = false) {
  const c = props.currentContext();
  return (
    alive &&
    origin.version === props.state.version &&
    origin.identity === (props.state.identityVersion ?? 0) &&
    props.active &&
    props.readStatus === "current" &&
    grpcContextSame(origin, c) &&
    (!executing ? !receipt.value : !!receipt.value)
  );
}
function clearCopiedDraft() {
  if (!copiedFrom.value) return;
  copiedFrom.value = "";
  copyOrigin = null;
  source.value = undefined;
  Object.assign(draft, grpcDraft());
  tried.value = false;
}
watch(
  () => {
    const c = props.currentContext();
    return [
      c.session,
      c.owner,
      c.identity,
      c.version,
      c.active,
      c.current,
      c.allowed,
      c.blocked,
      props.active,
      props.readStatus,
    ];
  },
  () => {
    if (
      copyOrigin &&
      (!props.active ||
        props.readStatus !== "current" ||
        !grpcContextSame(copyOrigin, props.currentContext()))
    )
      clearCopiedDraft();
  },
  { flush: "sync" },
);
async function copyToDraft(name: string) {
  if (held.value || plan.value) return;
  const origin = props.currentContext();
  if (!live(origin)) return;
  const current = props.state.services.find((s) => s.name === name);
  const next = grpcCopyDraft(current);
  if (!next) return;
  source.value = undefined;
  editChanged.value = false;
  copiedFrom.value = name;
  copyOrigin = { ...origin };
  Object.assign(draft, next);
  tried.value = false;
  error.value = false;
  result.value = null;
  await nextTick();
  if (copiedFrom.value === name && live(origin))
    document.getElementById("grpc-name")?.focus();
}
function discardCopiedDraft() {
  if (!held.value && !plan.value) clearCopiedDraft();
}
function edit(s?: unknown) {
  if (held.value) return;
  const decoded = s === undefined ? undefined : decodeGrpcSpec(s);
  if (s !== undefined && !decoded) return;
  const current = decoded
    ? props.state.services.find((x) => x.name === decoded.name)
    : undefined;
  if (
    decoded &&
    (!current || !sameGrpcSource(decoded, current) || current.enabled)
  )
    return;
  copiedFrom.value = "";
  copyOrigin = null;
  source.value = decoded ?? undefined;
  editChanged.value = false;
  Object.assign(draft, grpcDraft(decoded ?? undefined));
  tried.value = false;
  error.value = false;
  result.value = null;
}
// A lease belongs to the review that actually held focus, never merely to
// whichever element happens to be blurred when an asynchronous request ends.
function captureFocus(origin: GrpcContext) {
  const review = document.getElementById("grpc-review");
  focusLease = review?.contains(document.activeElement)
    ? { origin: { ...origin }, generation, launcher, review, ready: false }
    : null;
}
function focusChanged(event: FocusEvent) {
  if (
    event.target !== document.body &&
    !focusLease?.review.contains(event.target as Node)
  )
    focusLease = null;
}
function leaseCurrent() {
  if (!focusLease) return false;
  const c = props.currentContext(),
    origin = focusLease.origin;
  return (
    alive &&
    props.active &&
    c.active &&
    generation === focusLease.generation &&
    c.session === origin.session &&
    c.owner === origin.owner &&
    c.identity === origin.identity
  );
}
watch(
  () => {
    const c = props.currentContext();
    return [c.session, c.owner, c.identity, c.active, props.active];
  },
  () => {
    if (!leaseCurrent()) focusLease = null;
  },
  { flush: "sync" },
);
async function restoreFocus() {
  const lease = focusLease;
  await nextTick();
  if (!lease || lease !== focusLease || !leaseCurrent()) return;
  const c = props.currentContext();
  if (
    !lease.ready ||
    busy.value ||
    receipt.value ||
    held.value ||
    !c.current ||
    !c.allowed ||
    c.blocked ||
    document.visibilityState === "hidden"
  )
    return;
  if (
    document.activeElement &&
    document.activeElement !== document.body &&
    !lease.review.contains(document.activeElement)
  ) {
    focusLease = null;
    return;
  }
  for (const id of [lease.launcher, "grpc-new", "grpc-preview"]) {
    const target = document.getElementById(id) as HTMLButtonElement | null;
    if (
      target &&
      !target.disabled &&
      !target.matches?.(":disabled") &&
      target.isConnected !== false &&
      target.getClientRects?.().length !== 0
    ) {
      focusLease = null;
      target.focus();
      return;
    }
  }
}
watch(
  () => props.readStatus,
  () => {
    void restoreFocus();
  },
);
onMounted(() => document.addEventListener("focusin", focusChanged));
async function prepare(toggle?: { name: string; enabled: boolean }) {
  if (
    held.value ||
    composing.value ||
    (!toggle && editChanged.value) ||
    (toggle?.enabled && enableHeld.value)
  )
    return;
  if (!toggle?.enabled) tried.value = true;
  error.value = false;
  const origin = props.currentContext();
  if (!live(origin)) return;
  let request: GrpcSpec;
  let current: GrpcSpec | undefined;
  if (toggle) {
    current =
      decodeGrpcSpec(
        props.state.services.find((s) => s.name === toggle.name),
      ) ?? undefined;
    if (!current || current.enabled === toggle.enabled) return;
    request = grpcCopy(current);
    request.enabled = toggle.enabled;
    launcher = (toggle.enabled ? "grpc-enable-" : "grpc-stop-") + current.name;
  } else {
    if (copyNameTaken() || grpcField(draft)) {
      await nextTick();
      if (props.active) document.getElementById("grpc-" + field.value)?.focus();
      return;
    }
    request = grpcPayload(draft);
    current = source.value
      ? (decodeGrpcSpec(
          props.state.services.find((s) => s.name === source.value!.name),
        ) ?? undefined)
      : undefined;
    if (
      source.value &&
      (!current ||
        current.enabled ||
        current.name !== request.name ||
        !sameGrpcSource(source.value, current))
    )
      return;
    if (!source.value && request.enabled) return;
    launcher = "grpc-preview";
  }
  const ticket = gate.begin(origin.version, origin.identity),
    epoch = ++generation;
  busy.value = true;
  invalidatePlanOnly();
  publish();
  try {
    const value = await authenticationTransaction(
      () => api<unknown>("preview", request),
      () =>
        live(origin) &&
        gate.accepts(
          ticket,
          props.currentContext().version,
          props.currentContext().identity,
        ),
    );
    if (
      !live(origin) ||
      epoch !== generation ||
      !gate.accepts(
        ticket,
        props.currentContext().version,
        props.currentContext().identity,
      )
    )
      return;
    const decoded = decodeGrpcPlan(
      value,
      request,
      current,
      origin.version,
      origin.identity,
    );
    if (!decoded) throw Error("grpc_policy_invalid");
    plan.value = decoded;
    key = crypto.randomUUID();
    approvalContext = origin;
    timer = setTimeout(
      () => {
        if (plan.value && Date.parse(plan.value.expires) <= Date.now())
          invalidate();
      },
      Math.min(
        2147483647,
        Math.max(0, Date.parse(decoded.expires) - Date.now()),
      ),
    );
  } catch (e) {
    if (live(origin) && epoch === generation) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (alive && epoch === generation) {
      busy.value = false;
      publish();
    }
  }
}
function invalidatePlanOnly() {
  plan.value = null;
  key = "";
  approvalContext = null;
  clearTimeout(timer);
}
async function execute() {
  if (held.value || composing.value || !plan.value || !approvalContext || !key)
    return;
  const origin = approvalContext;
  if (!live(origin) || Date.parse(plan.value.expires) <= Date.now()) {
    invalidate();
    return;
  }
  const approved = grpcCopy(plan.value),
    executionKey = key;
  const reviewedEdit =
    source.value && sameGrpcSource(source.value, approved.before)
      ? source.value
      : undefined;
  const saved = () =>
    !reviewedEdit || (!editChanged.value && originalStillSaved(reviewedEdit));
  if (!saved()) {
    invalidate();
    return;
  }
  captureFocus(origin);
  result.value = null;
  receipt.value = serviceReceipt(approved);
  const reservation = receipt.value;
  // Publish before waiting for the shared auth lock. The sole reversible
  // case is a witnessed lock refusal before the execute callback ran.
  let entered = false,
    refused = false,
    preserve = false;
  const mustPreserve = () => {
    const c = props.currentContext();
    return (
      c.session !== origin.session ||
      c.owner !== origin.owner ||
      c.identity !== origin.identity ||
      props.state.sessionStamp !== origin.session ||
      props.state.ownerStamp !== origin.owner ||
      props.state.identityVersion !== origin.identity ||
      props.state.jobs.some((job) => job?.planId === approved.id)
    );
  };
  const stopWatching = watch(
    mustPreserve,
    (seen) => {
      if (seen) preserve = true;
    },
    { immediate: true, flush: "sync" },
  );
  busy.value = true;
  invalidate();
  publish(); // Synchronous detached owner evidence precedes any queued dispatch.
  try {
    const job = await authenticationTransaction(
      () => {
        entered = true;
        return api<Job>("execute", {
          planId: approved.id,
          key: executionKey,
          confirm: true,
        });
      },
      () => {
        const allowed = live(origin, true) && saved();
        refused = !allowed;
        return allowed;
      },
    );
    if (!live(origin, true)) return;
    const matched = serviceReceiptJob(receipt.value, [job]);
    if (matched && receipt.value) {
      receipt.value.jobId = matched.id;
      receipt.value.jobAt = matched.at;
    }
    emit("refresh");
  } catch (e) {
    if (
      alive &&
      refused &&
      !entered &&
      !preserve &&
      !mustPreserve() &&
      receipt.value === reservation &&
      !reservation.jobId &&
      !reservation.jobAt &&
      e &&
      typeof e === "object" &&
      "message" in e &&
      e.message === "authentication_superseded"
    ) {
      receipt.value = null;
      focusLease = null;
    } else if (live(origin, true)) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    stopWatching();
    if (alive) {
      busy.value = false;
      publish();
      await restoreFocus();
    }
  }
}
async function cancel() {
  if (busy.value || !plan.value || !approvalContext) return;
  const p = plan.value,
    origin = approvalContext;
  captureFocus(origin);
  invalidate();
  busy.value = true;
  publish();
  try {
    await authenticationTransaction(
      () => api("cancel", { planId: p.id }),
      () => live(origin),
    );
  } catch (e) {
    if (live(origin)) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (alive) {
      busy.value = false;
      publish();
      if (focusLease) focusLease.ready = true;
      await restoreFocus();
    }
  }
}
const privateFrontend = computed(() => draft.frontendSourceCIDRs.length > 0);
function setPrivateFrontend(event: Event) {
  if (
    held.value ||
    plan.value ||
    source.value ||
    props.state.canConfigurePrivateNetwork !== true
  )
    return;
  const on = (event.target as HTMLInputElement | null)?.checked === true;
  draft.frontendSourceCIDRs = on ? [""] : [];
  draft.frontendProtocol = on ? "https" : "";
  draft.httpHost = "";
}
const frontendPrefixes = computed({
  get: () => draft.frontendSourceCIDRs.join("\n"),
  set: (value: string) => {
    draft.frontendSourceCIDRs = value
      .split(/\r?\n/)
      .map((row) => row.trim())
      .filter(Boolean);
    if (!draft.frontendSourceCIDRs.length) draft.frontendSourceCIDRs = [""];
  },
});
function addServiceRoute() {
  if (draft.serviceRoutes.length < 8 && !held.value && !plan.value)
    draft.serviceRoutes.push({
      service: "",
      target: "",
      serverName: "",
      rootPEM: "",
    });
}
function removeServiceRoute(index: number) {
  if (held.value || plan.value) return;
  draft.serviceRoutes.splice(index, 1);
  if (!draft.serviceRoutes.length) draft.primaryService = "";
}
const healthCopy = computed(() => grpcHealthCopy[props.locale]);
const selectedHealth = reactive<Record<string, string>>(Object.create(null));
watch(
  [
    () => props.active,
    () => props.enrolled,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
    () => props.state.version,
    () => props.state.canProbeGRPCUpstream,
    () => props.state.canWrite,
    () => props.state.writeBlocked,
  ],
  () => {
    for (const name of Object.keys(selectedHealth)) delete selectedHealth[name];
  },
  { flush: "sync" },
);
// A fresh state object is not itself a new route. Preserve an explicit
// selection only for the identical saved service, never a reused name.
watch(
  () => props.state.services,
  (rows, previous) => {
    for (const name of Object.keys(selectedHealth)) {
      const row = rows.find((s) => s.name === name);
      const old = previous.find((s) => s.name === name);
      if (!row || JSON.stringify(row) !== JSON.stringify(old))
        delete selectedHealth[name];
    }
  },
  { flush: "sync" },
);
function setHealthService(name: string, event: Event) {
  const value = (event.target as HTMLSelectElement | null)?.value;
  const current = props.state.services.find((s) => s.name === name)?.grpc;
  if (
    typeof value === "string" &&
    current &&
    (current.primaryService === value ||
      current.serviceRoutes?.some((route) => route.service === value))
  ) {
    forgetHealth();
    selectedHealth[name] = value;
  }
}
// One saved route supplies both the visible endpoint and the service sent
// to the gateway. Never derive an observation from the editable draft.
type HealthEndpoint = {
  service?: string;
  target: string;
  serverName: string;
};
const healthEndpoints = computed(() => {
  const endpoints = new Map<string, HealthEndpoint>();
  if (props.readStatus !== "current") return endpoints;
  for (const row of configs.value.rows) {
    const spec = decodeGrpcSpec(row);
    if (!spec) continue;
    const { primaryService, serviceRoutes, serverName } = spec.grpc;
    const service = selectedHealth[row.name] ?? primaryService;
    if (service === primaryService) {
      endpoints.set(row.name, { service, target: spec.target, serverName });
    } else {
      const route = serviceRoutes?.find((r) => r.service === service);
      if (route)
        endpoints.set(row.name, {
          service,
          target: route.target,
          serverName: route.serverName,
        });
    }
  }
  return endpoints;
});
const health = ref<
  | (HealthEndpoint & {
      name: string;
      status: GRPCHealth | "failed" | "checking";
    })
  | null
>(null);
let healthController: AbortController | null = null;
function forgetHealth() {
  healthController?.abort();
  healthController = null;
  health.value = null;
}
watch(
  () => [
    props.active,
    props.blocked,
    props.enrolled,
    props.readStatus,
    props.state.canProbeGRPCUpstream,
    props.state.version,
    props.state.identityVersion,
    props.state.sessionStamp,
    props.state.ownerStamp,
  ],
  forgetHealth,
  { flush: "sync" },
);
watch(
  () => health.value && props.state.runtime[health.value.name],
  (runtime) => {
    if (health.value && runtime !== "listening") forgetHealth();
  },
  { flush: "sync" },
);
async function probeUpstream(row: State["services"][number]) {
  const name = row.name;
  if (
    row.kind !== "grpc" ||
    !row.enabled ||
    props.state.services.find((s) => s.name === name) !== row ||
    healthController ||
    held.value ||
    props.state.canProbeGRPCUpstream !== true ||
    props.state.runtime[name] !== "listening"
  )
    return;
  const origin = props.currentContext();
  if (
    !live(origin) ||
    origin.session !== props.state.sessionStamp ||
    origin.owner !== props.state.ownerStamp
  )
    return;
  const endpoint = healthEndpoints.value.get(name);
  if (!endpoint) return;
  const controller = new AbortController();
  healthController = controller;
  const checked = { name, ...endpoint };
  health.value = { ...checked, status: "checking" };
  const current = () =>
    healthController === controller &&
    !controller.signal.aborted &&
    grpcContextSame(origin, props.currentContext());
  try {
    const status = await checkGRPCUpstream(
      name,
      origin,
      controller.signal,
      checked.service,
    );
    if (current()) health.value = { ...checked, status };
  } catch (cause) {
    if (current()) {
      health.value = { ...checked, status: "failed" };
      if (cause instanceof Error && cause.message === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (healthController === controller) healthController = null;
  }
}
function check() {
  if (reading.value || busy.value || !receipt.value) return;
  emit("refresh");
}
onUnmounted(() => {
  forgetHealth();
  focusLease = null;
  document.removeEventListener("focusin", focusChanged);
  alive = false;
  generation++;
  invalidate();
  Object.assign(draft, grpcDraft());
});
</script>
<template>
  <section id="grpc-view" class="surface">
    <h2>{{ t("title") }}</h2>
    <p data-orb-avoid>{{ t("access") }}</p>
    <p data-orb-avoid>{{ t("tls") }}</p>
    <p data-orb-avoid>{{ t("effect") }}</p>
    <details>
      <summary>{{ t("details") }}</summary>
      <p>{{ t("protocol") }}</p>
      <p>{{ t("limits") }}</p>
      <p>{{ t("recovery") }}</p>
    </details>
    <p v-if="held && !receipt" role="status">{{ t("blocked") }}</p>
    <p v-if="!configs.rows.length">{{ t("empty") }}</p>
    <p
      v-if="enableDraftHeld && configs.rows.some((s) => !s.enabled)"
      id="grpc-enable-draft-help"
      class="caption"
    >
      {{ t("enableDraft") }}
    </p>
    <div
      v-for="s in configs.rows"
      :key="s.name"
      class="surface technical-wrap"
      :data-grpc-name="s.name"
    >
      <h3>{{ s.name }}</h3>
      <p v-if="healthEndpoints.has(s.name)">
        {{ s.listen }} → {{ healthEndpoints.get(s.name)!.target }}
      </p>
      <p>
        {{ t("enabled") }}: {{ s.enabled }} ·
        {{ state.runtime[s.name] ?? "unknown" }}
      </p>
      <p
        v-if="health?.name === s.name"
        role="status"
        :id="'grpc-health-result-' + s.name"
      >
        {{
          (health.service ? health.service + ": " : "") +
          health.target +
          " · " +
          health.serverName +
          " · " +
          healthCopy[health.status]
        }}
      </p>
      <details>
        <summary>{{ t("details") }}</summary>
        <pre class="technical-wrap">{{ JSON.stringify(s, null, 2) }}</pre>
      </details>
      <div class="actions">
        <label
          v-if="
            s.grpc?.primaryService &&
            state.canProbeGRPCUpstream === true &&
            healthEndpoints.has(s.name) &&
            s.enabled &&
            state.runtime[s.name] === 'listening'
          "
          :for="'grpc-health-service-' + s.name"
        >
          {{ t("routeService") }}
          <select
            :id="'grpc-health-service-' + s.name"
            :value="healthEndpoints.get(s.name)?.service"
            :disabled="held || health?.status === 'checking'"
            @change="setHealthService(s.name, $event)"
          >
            <option :value="s.grpc.primaryService">
              {{ s.grpc.primaryService }}
            </option>
            <option
              v-for="r in s.grpc.serviceRoutes"
              :key="r.service"
              :value="r.service"
            >
              {{ r.service }}
            </option>
          </select>
        </label>
        <button
          v-if="
            state.canProbeGRPCUpstream === true &&
            healthEndpoints.has(s.name) &&
            s.enabled &&
            state.runtime[s.name] === 'listening'
          "
          :id="'grpc-health-' + s.name"
          type="button"
          :disabled="held || health?.status === 'checking'"
          :aria-describedby="
            health?.name === s.name ? 'grpc-health-result-' + s.name : undefined
          "
          @click="probeUpstream(s)"
        >
          {{ healthCopy.check }}
        </button>
        <button
          :id="'grpc-copy-' + s.name"
          type="button"
          :disabled="held || !!plan || !decodeGrpcSpec(s)"
          @click="copyToDraft(s.name)"
        >
          {{ t("copy") }}
        </button>
        <button
          v-if="!s.enabled"
          :id="'grpc-enable-' + s.name"
          type="button"
          :disabled="enableHeld || !decodeGrpcSpec(s)"
          :aria-describedby="
            enableDraftHeld ? 'grpc-enable-draft-help' : undefined
          "
          @click="prepare({ name: s.name, enabled: true })"
        >
          {{ t("enable") }}
        </button>
        <button type="button" :disabled="held || s.enabled" @click="edit(s)">
          {{ t("edit") }}</button
        ><button
          :id="'grpc-stop-' + s.name"
          type="button"
          :disabled="held || !s.enabled"
          @click="prepare({ name: s.name, enabled: false })"
        >
          {{ t("stop") }}
        </button>
      </div>
    </div>
    <div class="actions">
      <button type="button" :disabled="page <= 1" @click="page--">
        {{ messages[locale].layoutPrevious }}</button
      ><span>{{ configs.page }} / {{ configs.pages }}</span
      ><button type="button" :disabled="page >= configs.pages" @click="page++">
        {{ messages[locale].layoutNext }}
      </button>
    </div>
    <button id="grpc-new" type="button" :disabled="held" @click="edit()">
      {{ t("new") }}
    </button>
    <div v-if="copiedFrom" class="surface technical-wrap">
      <p role="status">
        <strong>{{ copiedFrom }}</strong> · {{ t("copyHelp") }}
      </p>
      <button
        type="button"
        :disabled="held || !!plan"
        @click="discardCopiedDraft"
      >
        {{ t("copyDiscard") }}
      </button>
    </div>
    <form
      id="grpc-editor-form"
      novalidate
      @submit.prevent="prepare()"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <div class="fields">
        <label
          v-for="k in [
            'name',
            'listen',
            'target',
            'serverName',
            'maxRPCSeconds',
            'maxConcurrentRPCs',
          ] as const"
          :key="k"
          :for="'grpc-' + k"
          >{{ k
          }}<input
            :id="'grpc-' + k"
            v-model="draft[k]"
            :type="
              k === 'maxRPCSeconds' || k === 'maxConcurrentRPCs'
                ? 'number'
                : 'text'
            "
            :disabled="held || !!plan || (k === 'name' && !!source)"
            :aria-invalid="field === k"
            aria-describedby="grpc-field-help"
        /></label>
        <label for="grpc-rootPEM"
          >rootPEM<textarea
            id="grpc-rootPEM"
            class="resize-none"
            v-model="draft.rootPEM"
            rows="8"
            :disabled="held || !!plan"
            :aria-invalid="field === 'rootPEM'"
            aria-describedby="grpc-field-help"
          />
        </label>
      </div>
      <fieldset
        :disabled="held || !!plan || state.canConfigurePrivateNetwork !== true"
      >
        <legend>{{ t("privateIngress") }}</legend>
        <label for="grpc-private-frontend">
          <input
            id="grpc-private-frontend"
            type="checkbox"
            :checked="privateFrontend"
            :disabled="!!source"
            @change="setPrivateFrontend"
          />
          {{ t("privateIngress") }}
        </label>
        <template v-if="privateFrontend">
          <label for="grpc-httpHost"
            >{{ t("ingressHost") }}
            <input
              id="grpc-httpHost"
              v-model="draft.httpHost"
              placeholder="grpc.example:23001"
              :aria-invalid="field === 'httpHost'"
            />
          </label>
          <label for="grpc-frontendSourceCIDRs"
            >{{ t("ingressSources") }}
            <textarea
              id="grpc-frontendSourceCIDRs"
              v-model="frontendPrefixes"
              rows="3"
              maxlength="160"
              :aria-invalid="field === 'frontendSourceCIDRs'"
            />
          </label>
          <p>{{ t("ingressHelp") }}</p>
        </template>
      </fieldset>
      <fieldset
        id="grpc-serviceRoutes"
        tabindex="-1"
        :disabled="held || !!plan"
      >
        <legend>{{ t("namedRoutes") }}</legend>
        <p>{{ t("namedRouteHelp") }}</p>
        <label v-if="draft.serviceRoutes.length" for="grpc-primaryService">
          {{ t("primaryService") }}
          <input
            id="grpc-primaryService"
            v-model="draft.primaryService"
            maxlength="160"
            :aria-invalid="field === 'primaryService'"
          />
        </label>
        <fieldset v-for="(route, index) in draft.serviceRoutes" :key="index">
          <legend>{{ t("routeService") }} {{ index + 1 }}</legend>
          <label
            >{{ t("routeService") }}
            <input
              :id="'grpc-route-service-' + index"
              v-model="route.service"
              maxlength="160"
            />
          </label>
          <label
            >target
            <input
              :id="'grpc-route-target-' + index"
              v-model="route.target"
              placeholder="127.0.0.1:23003"
            />
          </label>
          <label
            >serverName
            <input
              :id="'grpc-route-name-' + index"
              v-model="route.serverName"
              maxlength="253"
            />
          </label>
          <label
            >rootPEM
            <textarea
              :id="'grpc-route-ca-' + index"
              v-model="route.rootPEM"
              maxlength="16384"
              rows="3"
            />
          </label>
          <button
            :id="'grpc-route-remove-' + index"
            type="button"
            @click="removeServiceRoute(index)"
          >
            {{ t("removeRoute") }}
          </button>
        </fieldset>
        <button
          id="grpc-add-route"
          type="button"
          :disabled="draft.serviceRoutes.length >= 8"
          @click="addServiceRoute"
        >
          {{ t("addRoute") }}
        </button>
      </fieldset>
      <fieldset :disabled="held || !!plan">
        <legend>{{ t("upstreamMode") }}</legend>
        <label for="grpc-version"
          >{{ t("upstreamMode") }}
          <select
            id="grpc-version"
            v-model="draft.version"
            @change="
              draft.version === 'loopback-h2-v1' && (draft.upstreamCIDR = '')
            "
          >
            <option value="loopback-h2-v1">{{ t("upstreamLocal") }}</option>
            <option
              value="private-upstream-h2-v1"
              :disabled="state.canConfigurePrivateNetwork !== true"
            >
              {{ t("upstreamPrivate") }}
            </option>
          </select>
        </label>
        <label
          v-if="draft.version === 'private-upstream-h2-v1'"
          for="grpc-upstreamCIDR"
          >{{ t("upstreamCIDR") }}
          <input
            id="grpc-upstreamCIDR"
            v-model="draft.upstreamCIDR"
            placeholder="192.168.24.0/24"
            maxlength="18"
            :aria-invalid="field === 'upstreamCIDR'"
            aria-describedby="grpc-private-scope-help"
          />
        </label>
        <p
          id="grpc-private-scope-help"
          v-if="draft.version === 'private-upstream-h2-v1'"
        >
          {{ t("upstreamScopeHelp") }}
        </p>
      </fieldset>
      <label for="grpc-enabled"
        ><input
          id="grpc-enabled"
          v-model="draft.enabled"
          type="checkbox"
          :disabled="held || !!plan || !source"
        />{{ t("enabled") }}</label
      >
      <p v-if="editChanged" id="grpc-edit-stale" role="alert">
        {{ t("editChanged") }}
      </p>
      <p id="grpc-field-help" :role="field ? 'alert' : undefined">
        {{ t("invalid") }} <span v-if="field">{{ field }}</span>
      </p>
      <div class="actions">
        <button
          id="grpc-preview"
          type="submit"
          :disabled="held || !!plan || composing || editChanged"
        >
          {{ t("prepare") }}
        </button>
      </div>
    </form>
    <ConfigurationReview
      v-if="plan"
      :plan="plan"
      :locale="locale"
      :busy="busy"
      :uncertain="false"
      review-id="grpc-review"
      @execute="execute"
      @cancel="cancel"
    />
    <p v-if="receipt" role="status">{{ t("unknown") }}</p>
    <button
      v-if="receipt"
      id="grpc-check"
      type="button"
      :disabled="busy"
      @click="check"
    >
      {{ t("check") }}
    </button>
    <p v-if="result" role="status">
      {{
        t(
          result.status === "succeeded"
            ? "success"
            : result.status === "failed"
              ? "failed"
              : "unknown",
        )
      }}
    </p>
    <p v-if="error" role="alert">{{ receipt ? t("unknown") : t("invalid") }}</p>
    <h3>{{ t("history") }}</h3>
    <details v-for="(h, i) in history.rows" :key="i">
      <summary>{{ h.version }} · {{ h.spec.name }}</summary>
      <pre class="technical-wrap">{{ JSON.stringify(h.spec, null, 2) }}</pre>
    </details>
    <div class="actions">
      <button type="button" :disabled="historyPage <= 1" @click="historyPage--">
        {{ messages[locale].layoutPrevious }}</button
      ><span>{{ history.page }} / {{ history.pages }}</span
      ><button
        type="button"
        :disabled="historyPage >= history.pages"
        @click="historyPage++"
      >
        {{ messages[locale].layoutNext }}
      </button>
    </div>
  </section>
</template>
