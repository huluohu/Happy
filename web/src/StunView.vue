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
import {
  api,
  APIError,
  authenticationTransaction,
  type Job,
  type Plan,
  type Spec,
  type State,
} from "./api";
import {
  stunComparison,
  stunDraft,
  stunPayload,
  stunField,
  stunError,
  StunApproval,
  type StunRecovery,
} from "./stun-model";
import { observationHistoryPage } from "./job-history-model";
import ObservationHistoryControls from "./ObservationHistoryControls.vue";
import { PreviewGate } from "./request-gate";
import ConfigurationReview from "./ConfigurationReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  state: State;
  locale: Locale;
  blocked: boolean;
  active: boolean;
  recovery: StunRecovery | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [StunRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
const draft = reactive(stunDraft()),
  approval = reactive(new StunApproval());
if (props.recovery) approval.restore(props.recovery);

// This is only the present view's scope; it is never persisted in a receipt.
function configurationScope(plan: Plan) {
  return {
    planId: plan.id,
    key: approval.key,
    session: props.state.sessionStamp,
    owner: props.state.ownerStamp,
    identity: props.state.identityVersion,
  };
}
let configurationOrigin =
  approval.submitted && approval.plan && !approval.plan.operation
    ? configurationScope(approval.plan)
    : undefined;
function configurationOwned(plan: Plan) {
  const origin = configurationOrigin;
  return !!(
    origin?.session &&
    origin.owner &&
    props.state.canWrite &&
    approval.submitted &&
    approval.plan?.id === plan.id &&
    origin.planId === plan.id &&
    origin.key === approval.key &&
    origin.session === props.state.sessionStamp &&
    origin.owner === props.state.ownerStamp &&
    origin.identity === props.state.identityVersion &&
    !plan.operation &&
    plan.after.kind === "stun"
  );
}
const busy = ref(false),
  reading = ref(false),
  error = ref(""),
  notice = ref<MessageKey | null>(null),
  selected = ref<Spec | null>(null),
  tried = ref(false),
  result = ref<Job | null>(null),
  verifiedReceipts = ref(new Map<string, Job>());
const verifiedReceiptLimit = 128;
const configs = computed(() =>
  props.state.services.filter((s) => s.kind === "stun"),
);
// A submitted probe can settle before its first dashboard row arrives.
// Keep only the latest such receipt; never recreate a running control here.
const earlyTerminal = ref<Job | null>(null);
// Interleaved approved probes may finish before a dashboard read. Keep
// only the two adjacent receipt keys per profile, not another mapping cache.
type GapKey = { key: string; at: number; cancel: () => void };
const comparisonGaps = reactive(new Map<string, GapKey[]>());
function dropGap(service: string) {
  comparisonGaps.get(service)?.forEach((row) => row.cancel());
  comparisonGaps.delete(service);
}
function clearGaps() {
  for (const service of comparisonGaps.keys()) dropGap(service);
}
function freshGap(row: GapKey) {
  const age = Date.now() - row.at;
  return age >= 0 && age < 120_000;
}
function appendGap(service: string, key: string) {
  const previous = comparisonGaps.get(service) ?? [];
  const candidate = previous.at(-1);
  const prior = candidate && freshGap(candidate) ? candidate : undefined;
  for (const row of previous) if (row !== prior) row.cancel();
  comparisonGaps.delete(service);
  if (comparisonGaps.size >= 16) dropGap(comparisonGaps.keys().next().value!);
  const expiry = setTimeout(() => {
    const rows = comparisonGaps.get(service);
    if (!rows) return;
    const left = rows.filter((row) => row.key !== key);
    if (left.length) comparisonGaps.set(service, left);
    else comparisonGaps.delete(service);
  }, 120_000);
  const last = { key, at: Date.now(), cancel: () => clearTimeout(expiry) };
  comparisonGaps.set(service, prior ? [prior, last] : [last]);
}
watch(
  [
    () => props.state.canWrite,
    () => props.state.version,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
  ],
  clearGaps,
  { flush: "sync" },
);
// Once this service's history advances, defer to that history (including
// intervening failures). Other services cannot displace its observations.
watch(
  () => {
    const history = new Map<string, string[]>();
    for (const j of props.state.jobs) {
      if (j.operation !== "stun.binding" || !j.service) continue;
      const rows = history.get(j.service) ?? [];
      rows.push(JSON.stringify([bindingKey(j), j.status, j.version, j.digest]));
      history.set(j.service, rows);
    }
    const snapshots = new Map<string, string>();
    for (const row of configs.value)
      snapshots.set(row.name, JSON.stringify([row, history.get(row.name)]));
    return snapshots;
  },
  (next, prior) => {
    for (const service of comparisonGaps.keys())
      if (!next.has(service) || next.get(service) !== prior.get(service))
        dropGap(service);
  },
  { flush: "sync" },
);
const observedJobs = computed(() => {
  const rows = props.state.jobs.map(withVerifiedReceipt);
  const early = earlyTerminal.value;
  if (early && !rows.some((j) => j.id === early.id)) rows.push(early);
  return rows;
});
const historyService = ref(""),
  historyPage = ref(1);
const history = computed(() =>
  observationHistoryPage(
    observedJobs.value,
    "stun.binding",
    historyService.value,
    historyPage.value,
    approval.submitted ? (approval.plan?.id ?? "") : "",
  ),
);
// A newly settled probe may fall outside the selected service or page.
// Keep only its identity, never a second copy of the mapped address.
const recentBinding = ref("");
const recentReceipt = computed(() => {
  if (!recentBinding.value || !props.state.canWrite) return undefined;
  const receipt = observedJobs.value.find(
    (j) =>
      bindingKey(j) === recentBinding.value &&
      (j.status === "succeeded" || j.status === "failed"),
  );
  if (
    receipt &&
    !history.value.rows.some((j) => j.id === receipt.id) &&
    !history.value.pinned.some((j) => j.id === receipt.id)
  )
    return receipt;
  return undefined;
});
const jobs = computed(() => [
  ...history.value.pinned,
  ...(recentReceipt.value ? [recentReceipt.value] : []),
  ...history.value.rows,
]);
watch(
  [historyService, historyPage],
  () => {
    recentBinding.value = "";
  },
  { flush: "sync" },
);
watch(
  historyService,
  () => {
    historyPage.value = 1;
  },
  { flush: "sync" },
);
const pending = computed(() =>
  observedJobs.value.some(
    (j) => j.operation === "stun.binding" && j.status === "running",
  ),
);
const owner = computed(() => props.state.canWrite === true);
let submittedHere =
  owner.value && approval.submitted ? approval.plan?.id : undefined;
watch(
  owner,
  () => {
    if (!owner.value) configurationOrigin = undefined;
    submittedHere = undefined;
    recentBinding.value = "";
  },
  { flush: "sync" },
);
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    approval.submitted ||
    pending.value ||
    props.state.writeBlocked ||
    !owner.value,
);
const field = computed(() =>
  error.value === "stunNameTaken"
    ? "name"
    : tried.value
      ? stunField(draft)
      : null,
);
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : stunError(error.value),
  ),
);
const gate = new PreviewGate();
const resultGate = new PreviewGate();
let alive = true,
  timer: ReturnType<typeof setTimeout> | undefined,
  focusEpoch = 0,
  launcher = "stun-preview";
const date = (s: string) =>
  Number.isFinite(Date.parse(s))
    ? new Intl.DateTimeFormat(formatLocale(props.locale), {
        dateStyle: "medium",
        timeStyle: "medium",
      }).format(new Date(s))
    : s;
const status = (j: Job): MessageKey =>
  j.status === "running"
    ? "stunRunning"
    : j.status === "succeeded"
      ? "succeeded"
      : j.status === "failed"
        ? "failed"
        : "unknown";
const described = (n: string) =>
  field.value === n ? "stun-help stun-error" : "stun-help";
function report(e: unknown) {
  error.value =
    e instanceof Error
      ? e instanceof APIError
        ? e.code
        : e.message
      : "stunFailed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function focus(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    epoch: focusEpoch,
    owned:
      !!document
        .getElementById("stun-review")
        ?.contains(document.activeElement) ||
      document.activeElement?.id === "stun-receipt",
  };
}
async function restore(l: ReturnType<typeof lease>) {
  await nextTick();
  if (
    alive &&
    props.active &&
    l.owned &&
    l.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(launcher)?.focus();
}
function evidence() {
  emit("recovery", approval.recovery());
  emit("receipt", approval.submitted ? (approval.plan?.id ?? "") : "");
}
function clear() {
  approval.clear();
  emit("recovery", approval.recovery());
  emit("receipt", "");
}
function invalidate() {
  gate.invalidate();
  if (!approval.submitted && !busy.value) approval.clear();
}
function fresh(s?: Spec, copy = false) {
  if (held.value || approval.plan) return;
  Object.assign(
    draft,
    s?.stun
      ? {
          name: copy ? "" : s.name,
          enabled: copy ? false : s.enabled,
          ...s.stun,
          transport: s.stun.transport ?? "udp",
        }
      : stunDraft(),
  );
  selected.value = s && !copy ? snapshot(s) : null;
  tried.value = false;
  error.value = "";
  notice.value = null;
  void nextTick(() => {
    if (alive && props.active) document.getElementById("stun-name")?.focus();
  });
}
function snapshot(s: Spec): Spec {
  return { ...s, stun: s.stun ? { ...s.stun } : undefined };
}
function sameRule(candidate: Spec | null, spec: Spec) {
  return (
    candidate?.kind === "stun" &&
    candidate.name === spec.name &&
    !!candidate.stun &&
    !!spec.stun &&
    candidate.stun.server === spec.stun.server &&
    candidate.stun.timeoutMs === spec.stun.timeoutMs &&
    candidate.stun.attempts === spec.stun.attempts &&
    candidate.stun.transport === spec.stun.transport &&
    candidate.enabled === spec.enabled
  );
}
// Generic configuration is an upsert: a new or copied route must still
// be absent, and editing must retain the one exact original profile.
function routeMatches(
  name: string,
  before: Spec | null,
  services = props.state.services,
) {
  const matches = services.filter((row) => row.name === name);
  return before
    ? matches.length === 1 && sameRule(matches[0]!, before)
    : matches.length === 0;
}
// The panel holds an exact profile selection, never a second mapping cache.
// No timer or network request is associated with opening or closing it.
const comparisonRoute = ref<Spec | null>(null);
function compareProfile(service: Spec) {
  if (
    !props.active ||
    !owner.value ||
    !service.enabled ||
    !routeMatches(service.name, service)
  )
    return;
  comparisonRoute.value =
    comparisonRoute.value?.name === service.name ? null : snapshot(service);
}
watch(
  [
    () => props.active,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
    () => props.state.version,
    owner,
  ],
  () => {
    comparisonRoute.value = null;
  },
  { flush: "sync" },
);
watch(
  () =>
    !comparisonRoute.value ||
    routeMatches(comparisonRoute.value.name, comparisonRoute.value),
  (valid) => {
    if (!valid) comparisonRoute.value = null;
  },
  { flush: "sync" },
);
const comparison = computed(() => {
  const s = comparisonRoute.value;
  if (!s || !props.active || !owner.value || !routeMatches(s.name, s)) return;
  if (approval.submitted && approval.plan?.after.name === s.name)
    return {
      label:
        result.value?.planId === approval.plan.id &&
        result.value.status === "running"
          ? ("stunRunning" as const)
          : ("stunRecovery" as const),
      rows: [],
    };
  const gap = comparisonGaps.get(s.name);
  const end = gap?.at(-1),
    start = gap?.at(-2);
  const last = end && freshGap(end) && verifiedReceipts.value.get(end.key);
  if (last && last.service === s.name) {
    const prior =
      start && freshGap(start) && verifiedReceipts.value.get(start.key);
    if (prior) return stunComparison(s, props.state.version, [prior, last]);
  }
  // A delayed history can omit a failed probe or a success whose short
  // comparison window elapsed. Its absence is not evidence of adjacency.
  // Exclude only the exact success we are already appending as the latest.
  const latest = last || earlyTerminal.value;
  const missing = new Set<string>();
  for (const [key, row] of verifiedReceipts.value)
    if (
      row.service === s.name &&
      row.version === props.state.version &&
      (row.status === "failed" ||
        interruptedReceipt(row) ||
        (row.status === "succeeded" && (!latest || !sameBinding(row, latest))))
    )
      missing.add(key);
  if (missing.size) {
    for (const row of props.state.jobs)
      if (row.service === s.name && row.version === props.state.version)
        missing.delete(bindingKey(row));
    if (missing.size)
      return stunComparison(s, props.state.version, latest ? [latest] : []);
  }
  if (last && last.service === s.name && earlyTerminal.value?.id !== last.id)
    return stunComparison(s, props.state.version, [
      ...observedJobs.value,
      last,
    ]);
  return stunComparison(s, props.state.version, observedJobs.value);
});
function formMatches(plan: Plan) {
  return (
    (plan.before ? sameRule(selected.value, plan.before) : !selected.value) &&
    sameRule(stunPayload(draft, selected.value), plan.after)
  );
}
async function prepare(s?: Spec) {
  if (held.value || approval.plan) return;
  if (!s) {
    tried.value = true;
    if (field.value) {
      error.value = "stun_invalid";
      document.getElementById("stun-" + field.value)?.focus();
      return;
    }
  }
  const spec = s ? snapshot(s) : stunPayload(draft, selected.value),
    before = s ? spec : selected.value,
    { version, sessionStamp, ownerStamp } = props.state,
    identity = props.state.identityVersion ?? 0;
  launcher = s ? "stun-probe-" + s.name : "stun-preview";
  const token = gate.begin(version, identity);
  const stillSelected = () => routeMatches(spec.name, before);
  if (!stillSelected()) {
    error.value = before ? "stunChanged" : "stunNameTaken";
    if (!before) document.getElementById("stun-name")?.focus();
    return;
  }
  const inScope = () =>
    alive &&
    props.active &&
    owner.value &&
    !props.blocked &&
    !props.state.writeBlocked &&
    !pending.value &&
    sessionStamp === props.state.sessionStamp &&
    ownerStamp === props.state.ownerStamp &&
    gate.accepts(
      token,
      props.state.version,
      props.state.identityVersion ?? 0,
    ) &&
    (!s || spec.enabled);
  const current = () => inScope() && stillSelected();
  busy.value = true;
  error.value = "";
  notice.value = null;
  try {
    const p = await authenticationTransaction(
      () =>
        api<Plan>(
          s ? "stun/probe-preview" : "preview",
          s ? { name: spec.name } : spec,
        ),
      current,
    );
    if (!current()) return;
    if (
      p.version !== version ||
      !sameRule(p.after, spec) ||
      (!s && (before ? !sameRule(p.before, before) : p.before !== null)) ||
      !!s !== (p.operation === "stun.binding")
    )
      throw new Error("approval_binding");
    approval.review(p, crypto.randomUUID());
    await nextTick();
    if (current()) document.getElementById("stun-review")?.focus();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (inScope() && !stillSelected())
      error.value = before ? "stunChanged" : "stunNameTaken";
    if (alive) busy.value = false;
  }
}
// Probe jobs keep the reviewed version and digest, including after a
// configuration change. Neither a newer route nor a stale receipt can
// complete or acknowledge the submitted observation.
function matchesProbe(plan: Plan, j: Job) {
  return (
    j.operation === "stun.binding" &&
    j.planId === plan.id &&
    Number.isSafeInteger(plan.version) &&
    j.service === plan.after.name &&
    /^[0-9a-f]{64}$/.test(plan.digest) &&
    j.digest === plan.digest &&
    j.version === plan.version
  );
}
function matchesConfiguration(plan: Plan, j: Job) {
  return (
    !plan.operation &&
    !j.operation &&
    plan.after.kind === "stun" &&
    /^[0-9a-f]{48}$/.test(j.id) &&
    j.planId === plan.id &&
    j.service === plan.after.name &&
    /^[0-9a-f]{64}$/.test(plan.digest) &&
    j.digest === plan.digest &&
    Number.isSafeInteger(plan.version) &&
    j.version === plan.version + 1
  );
}
function accept(j: Job, saved = props.state) {
  if (
    !approval.plan ||
    !j.id ||
    j.planId !== approval.plan.id ||
    j.operation !== approval.plan.operation ||
    (j.operation === "stun.binding" && !matchesProbe(approval.plan, j)) ||
    (approval.jobId && approval.jobId !== j.id)
  )
    return;
  const plan = approval.plan,
    reviewed = plan.after;
  if (
    approval.submitted &&
    reviewed.kind === "stun" &&
    j.operation === "stun.binding" &&
    (j.status === "succeeded" || j.status === "failed") &&
    bindingKey(j) &&
    !props.state.jobs.some((row) => row.id === j.id)
  ) {
    rememberVerifiedReceipt(j);
    earlyTerminal.value = j;
    if (
      owner.value &&
      props.state.sessionStamp &&
      props.state.ownerStamp &&
      submittedHere === plan.id &&
      j.status === "succeeded" &&
      plan.digest === j.digest &&
      plan.version === j.version &&
      props.state.version === j.version &&
      routeMatches(reviewed.name, reviewed)
    )
      appendGap(reviewed.name, bindingKey(j));
    else dropGap(reviewed.name);
  }
  result.value = j;
  const ownProbe =
    submittedHere === approval.plan.id &&
    approval.submitted &&
    owner.value &&
    reviewed.kind === "stun" &&
    j.operation === "stun.binding";
  if (approval.resolve(j)) {
    if (ownProbe) recentBinding.value = bindingKey(j);
    submittedHere = undefined;
    notice.value = status(j);
    error.value = j.code ?? "";
    if (
      j.status === "succeeded" &&
      j.operation !== "stun.binding" &&
      reviewed.name === draft.name
    ) {
      // A later global revision can come from a different profile.
      // Use the exact saved profile and receipt, never a newer revision alone.
      const savedVersion =
        saved.version === j.version ||
        (saved.version > j.version &&
          owner.value &&
          !!props.state.sessionStamp &&
          !!props.state.ownerStamp &&
          j.service === reviewed.name &&
          /^[0-9a-f]{64}$/.test(plan.digest) &&
          j.digest === plan.digest);
      const current =
        (props.state.version === plan.version &&
          routeMatches(reviewed.name, plan.before)) ||
        (savedVersion && routeMatches(reviewed.name, reviewed, saved.services));
      if (current && formMatches(plan)) selected.value = snapshot(reviewed);
      else {
        notice.value = null;
        error.value = "stunChanged";
      }
    }
    emit("recovery", approval.recovery());
    emit("receipt", "");
  } else evidence();
}
async function execute() {
  if (held.value || !approval.plan) return;
  let payload: ReturnType<StunApproval["execution"]>;
  try {
    payload = approval.execution();
  } catch (e) {
    report(e);
    if (error.value === "plan_expired") {
      error.value = "approval_expired";
      clear();
    }
    return;
  }
  const { sessionStamp, ownerStamp, identityVersion } = props.state,
    l = lease(),
    plan = approval.plan,
    probe = plan.operation === "stun.binding",
    queued = gate.begin(plan.version, identityVersion ?? 0);
  let enteredAPI = false;
  const ownsSubmission = () =>
    alive &&
    props.state.sessionStamp === sessionStamp &&
    props.state.ownerStamp === ownerStamp &&
    approval.submitted &&
    approval.plan?.id === payload.planId &&
    approval.key === payload.key;
  const sameSubmission = () =>
    ownsSubmission() && props.state.identityVersion === identityVersion;
  busy.value = true;
  error.value = "";
  if (probe) recentBinding.value = "";
  submittedHere = probe ? plan.id : undefined;
  approval.submitted = true;
  if (!probe) configurationOrigin = configurationScope(plan);
  evidence();
  // Even an incomplete same-plan dashboard row is a reason not to send
  // again. It cannot authorize a receipt read or settle the save.
  const observedConfiguration = () =>
    !probe &&
    observedJobs.value.some(
      (job) => job.planId === plan.id && job.operation === plan.operation,
    );
  try {
    const j = await authenticationTransaction(async () => {
      // Only a never-dispatched request can be released here. An
      // observed job belongs to receipt recovery, not a second execute.
      if (!sameSubmission() || approval.jobId || observedConfiguration())
        return;
      const expires = Date.parse(plan.expires);
      const expired = !Number.isFinite(expires) || Date.now() >= expires;
      if (
        expired ||
        !props.active ||
        !owner.value ||
        props.blocked ||
        props.state.writeBlocked ||
        pending.value ||
        !gate.accepts(queued, props.state.version, identityVersion ?? 0) ||
        !routeMatches(plan.after.name, probe ? plan.after : plan.before) ||
        (probe ? !plan.after.enabled : !formMatches(plan))
      ) {
        clear();
        error.value = expired ? "approval_expired" : "stunChanged";
        return;
      }
      enteredAPI = true;
      return api<Job>(probe ? "stun/probe-execute" : "execute", payload);
    }, sameSubmission);
    if (!j || !sameSubmission()) return;
    const direct = probe && !approval.jobId;
    accept(j);
    if (direct && result.value && sameBinding(result.value, j))
      earlyRun.value = { ...j };
    emit("refresh");
  } catch (e) {
    if (!sameSubmission()) return;
    const code = e instanceof APIError ? e.code : "";
    // Both native execution routes reject an expired approval before
    // creating a job. Never release an already observed receipt or infer
    // expiry from a lost response, consumed approval or elapsed time.
    if (
      code === "approval_expired" &&
      (approval.jobId || observedConfiguration())
    )
      return;
    // Existing jobs win before either pre-admission refusal. Capacity
    // additionally requires the transport's exact first-party 400 envelope.
    const capacity = code === "capacity" || code === "storage_limit";
    if (probe && (code === "cancelled" || capacity)) {
      if (
        capacity &&
        !(e instanceof APIError && "status" in e && e.status === 400)
      )
        return;
      if (
        enteredAPI &&
        props.active &&
        owner.value &&
        gate.accepts(queued, props.state.version, identityVersion ?? 0) &&
        routeMatches(plan.after.name, plan.after) &&
        !approval.jobId &&
        !observedJobs.value.some((row) => row.planId === plan.id)
      ) {
        submittedHere = undefined;
        clear();
        error.value = capacity ? "storage_limit" : "wolNotAdmitted";
      }
      return;
    }
    if (
      [
        "forbidden",
        "unauthorized",
        "approval_binding",
        "plan_expired",
        "approval_expired",
        "plan_missing",
        "config_conflict",
        "invalid_key",
        "stun_invalid",
        "stun_disabled",
        "stun_busy",
        "stun_config_changed",
        "confirmation_required",
        "authentication_superseded",
        "login_unavailable",
      ].includes(code)
    )
      clear();
    report(e);
    emit("refresh");
  } finally {
    // An identity revision can retire the queued confirmation before the
    // authentication lock invokes its callback. No receipt can arrive for
    // that attempt. Never release an observed job or a dispatched request.
    if (
      !enteredAPI &&
      ownsSubmission() &&
      props.state.identityVersion !== identityVersion &&
      !approval.jobId &&
      !observedJobs.value.some((row) => row.planId === payload.planId)
    ) {
      submittedHere = undefined;
      clear();
      error.value = "stunChanged";
    }
    if (alive) {
      busy.value = false;
      await restore(l);
      schedulePoll();
    }
  }
}
async function cancel() {
  const plan = approval.plan;
  if (held.value || !plan || approval.jobId) return;
  const { version, identityVersion, sessionStamp, ownerStamp } = props.state,
    token = gate.begin(version, identityVersion ?? 0),
    l = lease(),
    key = approval.key;
  const unsent = () =>
    alive &&
    approval.plan === plan &&
    approval.key === key &&
    !approval.submitted &&
    !approval.jobId &&
    !observedJobs.value.some((row) => row.planId === plan.id);
  const current = () =>
    unsent() &&
    props.active &&
    owner.value &&
    !props.blocked &&
    !props.state.writeBlocked &&
    !pending.value &&
    sessionStamp === props.state.sessionStamp &&
    ownerStamp === props.state.ownerStamp &&
    gate.accepts(token, props.state.version, props.state.identityVersion ?? 0);
  if (!current()) return;
  busy.value = true;
  error.value = "";
  try {
    const result = await authenticationTransaction(
      () => api<{ status: string }>("cancel", { planId: plan.id }),
      current,
    );
    if (!current()) return;
    if (result?.status !== "cancelled") throw new Error("connection_unknown");
    clear();
  } catch (e) {
    if (!current()) return;
    // An evicted unsent preview needs no execution to leave review.
    // This is never evidence about a submitted probe or its result.
    if (e instanceof APIError && e.code === "plan_missing") clear();
    else report(e);
  } finally {
    if (alive) {
      const stale = unsent() && !current();
      if (stale) approval.clear();
      busy.value = false;
      if (!stale) await restore(l);
    }
  }
}
function bindingKey(job: Job) {
  return job.operation === "stun.binding" && job.service && job.planId && job.id
    ? JSON.stringify([job.operation, job.service, job.planId, job.id])
    : "";
}
function sameBinding(a: Job, b: Job) {
  const key = bindingKey(a);
  return !!key && key === bindingKey(b);
}
function interruptedReceipt(job: Job) {
  return (
    job.status === "unknown" &&
    job.code === "interrupted" &&
    job.stun === undefined &&
    /^[0-9a-f]{48}$/.test(job.id) &&
    /^[0-9a-f]{48}$/.test(job.planId) &&
    /^[0-9a-f]{64}$/.test(job.digest) &&
    Number.isSafeInteger(job.version) &&
    job.version >= 0
  );
}
function rememberVerifiedReceipt(job: Job) {
  const key = bindingKey(job);
  if (!key) return;
  const receipts = verifiedReceipts.value;
  // An interrupted receipt proves it is no longer running, not its result.
  // Do not downgrade an exact succeeded or failed receipt already observed.
  if (interruptedReceipt(job)) {
    const prior = receipts.get(key);
    if (prior && prior.status !== "unknown") return;
    if (job.service) dropGap(job.service);
  }
  receipts.delete(key);
  receipts.set(key, job);
  if (receipts.size > verifiedReceiptLimit) {
    const oldest = receipts.keys().next().value;
    if (oldest) receipts.delete(oldest);
  }
}
function withVerifiedReceipt(job: Job) {
  // The explicit receipt can be fresher than the dashboard's cached state.
  // Interrupted evidence suppresses only stale running controls. It cannot
  // replace durable unknown or terminal history or settle an approval.
  if (job.status !== "running" && job.status !== "unknown") return job;
  const receipt = verifiedReceipts.value.get(bindingKey(job));
  return receipt &&
    (receipt.status !== "unknown" || job.status === "running") &&
    receipt.digest === job.digest &&
    receipt.version === job.version
    ? receipt
    : job;
}
let receiptRead: { id: string | undefined; done: Promise<void> } | undefined;
async function check(job?: Job, stillRequested?: () => boolean) {
  if (!props.active || reading.value) return;
  const id = job?.id ?? approval.jobId,
    l = lease(),
    session = props.state.sessionStamp,
    ownerStamp = props.state.ownerStamp;
  const submittedPlan = approval.plan;
  const configuration = !job && submittedPlan && !submittedPlan.operation;
  if (
    (job && job.operation !== "stun.binding") ||
    (id &&
      !job &&
      (!submittedPlan ||
        (configuration
          ? !configurationOwned(submittedPlan)
          : submittedPlan.operation !== "stun.binding")))
  )
    return;
  // A partial dashboard refresh can hide the original row while this
  // explicit read is in flight. Keep its identity, not a second history row.
  const issued =
    job &&
    owner.value &&
    session &&
    ownerStamp &&
    (job.status === "running" || job.status === "unknown") &&
    props.state.jobs.some((row) => row === job) &&
    /^[0-9a-f]{48}$/.test(job.id) &&
    /^[0-9a-f]{48}$/.test(job.planId) &&
    /^[0-9a-f]{64}$/.test(job.digest) &&
    Number.isSafeInteger(job.version)
      ? {
          key: bindingKey(job),
          digest: job.digest,
          version: job.version,
          status: job.status,
        }
      : null;
  const readVersion = props.state.version,
    identity = props.state.identityVersion,
    historicalProfile =
      issued && !submittedPlan && !stillRequested && job
        ? props.state.services.find(
            (s) => s.name === job.service && s.kind === "stun",
          )
        : undefined,
    historical = historicalProfile && snapshot(historicalProfile);
  // This applies only to returning evidence from a deliberate history read
  // already sent. Never let an old control send after the revision changed.
  const historicalScope = () =>
    !!historical &&
    props.active &&
    owner.value &&
    !props.blocked &&
    !props.state.writeBlocked &&
    session === props.state.sessionStamp &&
    ownerStamp === props.state.ownerStamp &&
    identity === props.state.identityVersion &&
    routeMatches(historical.name, historical);
  let historicalCurrent = historicalScope();
  const stopHistoricalScope = historicalCurrent
    ? watch(
        historicalScope,
        (valid) => {
          if (!valid) historicalCurrent = false;
        },
        { flush: "sync" },
      )
    : undefined;
  const token = resultGate.begin(readVersion, identity ?? 0);
  const current = () =>
    alive &&
    props.active &&
    session === props.state.sessionStamp &&
    ownerStamp === props.state.ownerStamp &&
    resultGate.accepts(
      token,
      props.state.version,
      props.state.identityVersion ?? 0,
    );
  let release!: () => void;
  receiptRead = {
    id,
    done: new Promise<void>((resolve) => {
      release = resolve;
    }),
  };
  reading.value = true;
  approval.verifiedUnknown = null;
  error.value = "";
  try {
    if (id && configuration && submittedPlan) {
      // A generic save is never a Binding. Use the same read-only state
      // route as the dashboard, with the original receipt and owner scope.
      const exactRead = () =>
        current() && configurationOwned(submittedPlan) && approval.jobId === id;
      const saved = await authenticationTransaction(
        () => (exactRead() ? api<State>("state") : Promise.resolve(undefined)),
        exactRead,
      );
      if (!exactRead()) return;
      if (
        !saved ||
        !saved.canWrite ||
        saved.sessionStamp !== session ||
        saved.ownerStamp !== ownerStamp ||
        saved.identityVersion !== props.state.identityVersion ||
        !Number.isSafeInteger(saved.version) ||
        saved.version < props.state.version ||
        saved.version < submittedPlan.version ||
        !Array.isArray(saved.jobs) ||
        !Array.isArray(saved.services)
      )
        throw new Error("outcome_unknown");
      const rows = saved.jobs.filter((row) => row.id === id);
      const row = rows.length === 1 ? rows[0] : undefined;
      if (
        !row ||
        !matchesConfiguration(submittedPlan, row) ||
        (row.status !== "failed" &&
          (row.status !== "succeeded" ||
            saved.version < row.version ||
            !routeMatches(
              submittedPlan.after.name,
              submittedPlan.after,
              saved.services,
            )))
      )
        throw new Error("outcome_unknown");
      const stateAdvanced = saved.version > props.state.version;
      accept(row, saved);
      if (stateAdvanced) emit("refresh");
      return;
    }
    if (id) {
      // The authentication lock may outlive the session or view that queued
      // this receipt. Check the same scope at dispatch and at completion.
      const j = await authenticationTransaction(
        () => api<Job>("stun/probe-result", { jobId: id }),
        () => current() && (!stillRequested || stillRequested()),
      );
      if (!current()) {
        // An unrelated configuration save does not change this historical
        // receipt. Keep only the original displayed row's exact terminal
        // evidence, without settling a plan or refreshing from an old scope.
        if (
          alive &&
          historicalCurrent &&
          historicalScope() &&
          issued &&
          props.state.version > readVersion &&
          j &&
          (j.status === "succeeded" || j.status === "failed") &&
          bindingKey(j) === issued.key &&
          j.digest === issued.digest &&
          j.version === issued.version &&
          props.state.jobs.filter((row) => row.id === id).length === 1 &&
          props.state.jobs.some(
            (row) =>
              (row.status === "running" || row.status === "unknown") &&
              bindingKey(row) === issued.key &&
              row.digest === issued.digest &&
              row.version === issued.version,
          )
        )
          rememberVerifiedReceipt(j);
        return;
      }
      if (earlyRun.value?.id === id && !sameBinding(earlyRun.value, j))
        earlyRun.value = null;
      if (j.id !== id) throw new Error("outcome_unknown");
      const original = props.state.jobs.find((item) => item.id === id);
      const plan = approval.plan;
      if (
        approval.submitted &&
        plan?.operation === "stun.binding" &&
        (id === approval.jobId || j.planId === plan.id) &&
        (!matchesProbe(plan, j) || (original && !matchesProbe(plan, original)))
      )
        throw new Error("outcome_unknown");
      const supersedes = (status: Job["status"]) =>
        j.status === "succeeded" ||
        j.status === "failed" ||
        (status === "running" &&
          owner.value &&
          !!session &&
          !!ownerStamp &&
          interruptedReceipt(j));
      if (original) {
        approval.verifyUnknown(original, j);
        if (
          (original.status === "running" || original.status === "unknown") &&
          supersedes(original.status) &&
          sameBinding(original, j) &&
          original.digest === j.digest &&
          original.version === j.version
        )
          rememberVerifiedReceipt(j);
      } else if (
        issued?.key &&
        owner.value &&
        issued.key === bindingKey(j) &&
        issued.digest === j.digest &&
        issued.version === j.version &&
        supersedes(issued.status)
      ) {
        rememberVerifiedReceipt(j);
      }
      accept(j);
    }
    emit("refresh");
  } catch (e) {
    if (current()) {
      stopPolling(id);
      report(e);
    }
  } finally {
    stopHistoricalScope?.();
    receiptRead = undefined;
    release();
    if (alive) {
      reading.value = false;
      await restore(l);
      schedulePoll();
    }
  }
}
// Only the direct execution reply can bridge the interval before history.
// A restored plan, a result poll or a removed history row cannot create it.
const earlyRun = ref<Job | null>(null);
const stopEarly = computed(() => {
  const run = earlyRun.value;
  return () => stop(run, true);
});
watch(
  () => {
    const j = earlyRun.value,
      p = approval.plan,
      latest = result.value;
    if (!j) return true;
    return !!(
      props.active &&
      owner.value &&
      !props.state.writeBlocked &&
      approval.submitted &&
      p &&
      p.operation === "stun.binding" &&
      p.after.kind === "stun" &&
      p.after.name === j.service &&
      p.id === j.planId &&
      approval.jobId === j.id &&
      /^[a-f0-9]{48}$/.test(j.id) &&
      /^[a-f0-9]{48}$/.test(p.id) &&
      /^[a-f0-9]{64}$/.test(p.digest) &&
      p.digest === j.digest &&
      props.state.version === p.version &&
      p.version === j.version &&
      j.status === "running" &&
      latest?.status === "running" &&
      sameBinding(j, latest) &&
      latest.digest === j.digest &&
      latest.version === j.version &&
      !verifiedReceipts.value.has(bindingKey(j)) &&
      !props.state.jobs.some(
        (row) => row.id === j.id || row.planId === j.planId,
      )
    );
  },
  (valid) => {
    if (!valid) earlyRun.value = null;
  },
  { flush: "sync" },
);
// The tab uses v-show. A queued stop must not revive after navigating
// away and back or losing and regaining the original write authority.
let stopScope = 0;
watch(
  [
    () => props.active,
    owner,
    () => props.state.identityVersion,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
  ],
  () => {
    stopScope++;
  },
  { flush: "sync" },
);
async function stop(job: Job | null, early = false) {
  if (!job) return;
  const expected = { ...job };
  const runningHere = () => {
    if (
      !sameBinding(expected, job) ||
      expected.digest !== job.digest ||
      expected.version !== job.version
    )
      return false;
    if (early) return !props.blocked && earlyRun.value === job;
    const matches = observedJobs.value.filter((j) => sameBinding(job, j));
    return (
      matches.length === 1 &&
      matches[0]?.status === "running" &&
      matches[0].version === expected.version &&
      matches[0].digest === expected.digest
    );
  };
  if (!props.active || !owner.value || busy.value || !runningHere()) return;

  const scope = stopScope,
    version = props.state.version;
  const current = () =>
    alive && props.active && owner.value && scope === stopScope;
  busy.value = true;
  error.value = "";
  try {
    await authenticationTransaction(
      () => api("stun/probe-cancel", { jobId: job.id }),
      () => current() && runningHere(),
    );
    if (current() && runningHere()) {
      notice.value = "stunCancelHelp";
      // A separate receipt can already be queued behind this cancellation.
      // Share an existing read of this job, otherwise let the other read finish.
      const competing = receiptRead;
      if (competing) {
        await competing.done;
        if (competing.id === expected.id) return;
      }
      const requested = () =>
        current() && props.state.version === version && runningHere();
      if (requested()) await check(job, requested);
    }
  } catch (e) {
    if (
      current() &&
      !(e instanceof Error && e.message === "authentication_superseded")
    )
      report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
const ackBlocked = computed(
  () =>
    !props.active ||
    !owner.value ||
    props.blocked ||
    props.state.writeBlocked ||
    busy.value ||
    reading.value,
);
function acknowledge(job: Job) {
  if (!approval.acknowledgeUnknown(job, ackBlocked.value)) return;
  if (job.service) dropGap(job.service);
  result.value = null;
  emit("recovery", approval.recovery());
  emit("receipt", "");
  notice.value = "stunAcknowledged";
  void nextTick(() => {
    if (alive && props.active) document.getElementById("stun-preview")?.focus();
  });
}
// Eight half-second checks cover the maximum 3000ms probe plus two
// persistence ticks. This is a read budget, not a deadline or a result.
let pollJob = "",
  pollsLeft = 0;
function stopPolling(id?: string) {
  if (!id || id !== approval.jobId) return;
  clearTimeout(timer);
  pollJob = id;
  pollsLeft = 0;
}
function schedulePoll() {
  clearTimeout(timer);
  if (
    !alive ||
    !props.active ||
    !approval.submitted ||
    approval.plan?.operation !== "stun.binding" ||
    !approval.jobId ||
    result.value?.status !== "running"
  )
    return;
  const id = approval.jobId;
  if (pollJob !== id) {
    pollJob = id;
    pollsLeft = 8;
  }
  if (!pollsLeft) return;
  timer = setTimeout(() => {
    if (
      !alive ||
      !props.active ||
      reading.value ||
      !pollsLeft ||
      !approval.submitted ||
      id !== approval.jobId ||
      result.value?.status !== "running"
    )
      return;
    pollsLeft--;
    void check();
  }, 500);
}
function reconcile() {
  const plan = approval.plan;
  if (!approval.submitted || !plan) return;
  const j = observedJobs.value.find((j) => j.planId === plan.id);
  if (!j) return;
  if (
    !plan.operation &&
    (approval.jobId || j.status === "running" || j.status === "unknown") &&
    (!configurationOwned(plan) || !matchesConfiguration(plan, j))
  )
    return;
  accept(j);
}
watch(
  () => draft.name,
  () => {
    if (error.value === "stunNameTaken") error.value = "";
  },
);
watch(draft, invalidate, { deep: true });
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
  ],
  () => {
    stopPolling(approval.jobId);
    configurationOrigin = undefined;
    // Presentation/configuration updates and partial history reads cannot
    // withdraw exact observation evidence within the same authenticated scope.
    submittedHere = undefined;
    recentBinding.value = "";
    earlyRun.value = null;
    verifiedReceipts.value.clear();
    earlyTerminal.value = null;
    historyService.value = "";
    historyPage.value = 1;
    if (notice.value === "stunCancelHelp") notice.value = null;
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
    () => props.state.writeBlocked,
    () => props.state.canWrite,
    () => props.blocked,
  ],
  () => {
    resultGate.invalidate();
    approval.verifiedUnknown = null;
    invalidate();
    if (props.active) {
      reconcile();
      schedulePoll();
    } else clearTimeout(timer);
  },
);
watch(
  () => props.state.jobs,
  (rows) => {
    if (rows.some((row) => row.id === earlyTerminal.value?.id))
      earlyTerminal.value = null;
    reconcile();
    schedulePoll();
  },
  { deep: true },
);
watch(
  [busy, () => approval.submitted, () => approval.plan, pending],
  () =>
    emit(
      "mutation-state",
      busy.value,
      approval.submitted || pending.value,
      !!approval.plan && !approval.submitted,
    ),
  { immediate: true },
);
onMounted(() => {
  document.addEventListener("focusin", focus);
  reconcile();
  schedulePoll();
});
onUnmounted(() => {
  alive = false;
  clearGaps();
  clearTimeout(timer);
  gate.invalidate();
  resultGate.invalidate();
  document.removeEventListener("focusin", focus);
});
</script>
<template>
  <div>
    <section class="surface" data-orb-avoid>
      <h2>{{ t("stun") }}</h2>
      <p>{{ t("stunScope") }}</p>
      <p>{{ t("stunBoundary") }}</p>
      <p>{{ t("stunConfigImpact") }}</p>
      <p id="stun-help" class="caption">{{ t("stunLimits") }}</p>
      <p v-if="error" id="stun-error" class="feedback danger" role="alert">
        {{ errorText }}
      </p>
      <p role="status" aria-live="polite">
        {{ busy || reading ? t("pending") : notice ? t(notice) : "" }}
      </p>
      <p v-if="!configs.length">{{ t("empty") }}</p>
      <div v-for="s in configs" :key="s.name" class="service-row">
        <div>
          <strong>{{ s.name }}</strong>
          <p class="technical-wrap">
            {{ s.stun?.server }} ·
            {{ s.stun?.transport === "tcp" ? "TCP" : "UDP" }} ·
            {{ s.stun?.timeoutMs }} ms ·
            {{ s.stun?.attempts }}
          </p>
          <p>{{ t(s.enabled ? "stun_configured" : "stunDisabled") }}</p>
        </div>
        <div v-if="owner" class="actions">
          <button :disabled="held || !!approval.plan" @click="fresh(s)">
            {{ t("stunEdit") }}</button
          ><button :disabled="held || !!approval.plan" @click="fresh(s, true)">
            {{ t("stunCopy") }}</button
          ><button
            :id="'stun-probe-' + s.name"
            :data-stun-probe="s.name"
            :disabled="held || !!approval.plan || !s.enabled"
            @click="prepare(s)"
          >
            {{ t("stunProbe") }}
          </button>
          <button
            v-if="s.enabled"
            :id="'stun-compare-' + s.name"
            :aria-expanded="comparisonRoute?.name === s.name"
            type="button"
            @click="compareProfile(s)"
          >
            {{ t("stunCompare") }}
          </button>
        </div>
        <section
          v-if="comparison && comparisonRoute?.name === s.name"
          id="stun-comparison"
          :aria-labelledby="'stun-compare-' + s.name"
        >
          <p class="caption">{{ t("stunCompareHelp") }}</p>
          <strong role="status">{{ t(comparison.label) }}</strong>
          <ol v-if="comparison.rows.length">
            <li
              v-for="row in comparison.rows"
              :key="row.id"
              class="technical-wrap"
            >
              <time :datetime="row.stun!.observedAt">{{
                date(row.stun!.observedAt)
              }}</time>
              · {{ t("stunMapped") }}: <code>{{ row.stun!.mapped }}</code>
            </li>
          </ol>
          <button
            id="stun-comparison-close"
            type="button"
            @click="comparisonRoute = null"
          >
            {{ t("close") }}
          </button>
        </section>
      </div>
    </section>
    <section v-if="owner" class="surface">
      <h3>{{ t("stunEdit") }}</h3>
      <p>{{ t("scheduleDraftHelp") }}</p>
      <button :disabled="held || !!approval.plan" @click="fresh()">
        {{ t("stunNew") }}
      </button>
      <form
        novalidate
        @keydown.enter="$event.isComposing && $event.preventDefault()"
        @submit.prevent="prepare()"
      >
        <fieldset :disabled="held || !!approval.plan">
          <div class="fields">
            <div>
              <label for="stun-name">{{ t("name") }}</label
              ><input
                id="stun-name"
                v-model="draft.name"
                :readonly="!!selected"
                maxlength="48"
                autocomplete="off"
                :aria-invalid="field === 'name'"
                :aria-describedby="described('name')"
              />
            </div>
            <div>
              <label for="stun-server">{{ t("stunServer") }}</label
              ><input
                id="stun-server"
                v-model="draft.server"
                maxlength="64"
                autocomplete="off"
                :aria-invalid="field === 'server'"
                :aria-describedby="described('server')"
              />
            </div>
            <div>
              <label for="stun-transport">{{ t("protocol") }}</label>
              <select
                id="stun-transport"
                v-model="draft.transport"
                :aria-invalid="field === 'transport'"
                :aria-describedby="described('transport')"
                @change="draft.transport === 'tcp' && (draft.attempts = 1)"
              >
                <option value="udp">UDP</option>
                <option value="tcp">TCP</option>
              </select>
            </div>
            <div>
              <label for="stun-timeoutMs">{{ t("stunTimeoutLabel") }}</label
              ><input
                id="stun-timeoutMs"
                v-model.number="draft.timeoutMs"
                type="number"
                min="500"
                max="3000"
                step="1"
                :aria-invalid="field === 'timeoutMs'"
                :aria-describedby="described('timeoutMs')"
              />
            </div>
            <div>
              <label for="stun-attempts">{{ t("stunAttempts") }}</label
              ><input
                id="stun-attempts"
                v-model.number="draft.attempts"
                :readonly="draft.transport === 'tcp'"
                type="number"
                min="1"
                max="3"
                step="1"
                :aria-invalid="field === 'attempts'"
                :aria-describedby="described('attempts')"
              />
            </div>
          </div>
          <label class="check"
            ><input
              id="stun-enabled"
              v-model="draft.enabled"
              type="checkbox"
            />{{ t("stunEnabled") }}</label
          ><button id="stun-preview" class="primary">{{ t("preview") }}</button>
        </fieldset>
      </form>
    </section>
    <section v-if="approval.submitted" class="surface">
      <p>{{ t("stunRecovery") }}</p>
      <p>{{ t("stunCancelHelp") }}</p>
      <button id="stun-receipt" :disabled="reading || !active" @click="check()">
        {{ t("accessReceipt") }}</button
      ><button
        v-if="earlyRun"
        :key="earlyRun.id"
        :disabled="busy || blocked || !active"
        :data-stun-cancel="earlyRun.id"
        :onClick="stopEarly"
      >
        {{ t("cancel") }}
      </button>
    </section>
    <ConfigurationReview
      v-if="approval.plan"
      :key="approval.plan.id"
      review-id="stun-review"
      :plan="approval.plan"
      :locale="locale"
      :busy="held"
      :uncertain="approval.submitted"
      @execute="execute"
      @cancel="cancel"
    />
    <section class="surface">
      <h3>{{ t("stunHistory") }}</h3>
      <p>{{ t("stunBoundary") }}</p>
      <p>{{ t("stunCancelHelp") }}</p>
      <button :disabled="reading || !active" @click="$emit('refresh')">
        {{ t("refresh") }}
      </button>
      <ObservationHistoryControls
        v-if="history.available || historyService"
        module-id="stun"
        :locale="locale"
        :service="historyService"
        :history="history"
        @service="historyService = $event"
        @page="historyPage = $event"
      />
      <p v-if="!jobs.length && !historyService">{{ t("empty") }}</p>
      <div
        v-for="job in jobs"
        :key="job.id"
        :data-observation-id="job.id"
        class="surface"
      >
        <strong v-if="job === recentReceipt">{{ t("accessReceipt") }}</strong>
        <p class="technical-wrap">
          <template v-if="job.service">
            <code>{{ job.service }}</code> ·
          </template>
          {{ job.id }} · {{ t(status(job)) }} · {{ date(job.at) }}
        </p>
        <p v-if="job.code" class="danger">{{ t(stunError(job.code)) }}</p>
        <template
          v-if="
            job.status === 'succeeded' && job.stun?.scope === 'loopback-only'
          "
          ><p class="technical-wrap">
            {{ t("stunServer") }}: {{ job.stun.server }} ·
            {{ job.stun.transport === "tcp" ? "TCP" : "UDP" }}
          </p>
          <p class="technical-wrap">
            {{ t("stunMapped") }}: {{ job.stun.mapped }}
          </p>
          <p>
            {{ date(job.stun.observedAt) }} · {{ job.stun.elapsedMs }} ms ·
            {{ job.stun.attempts }}
          </p>
          <p>
            {{ t("stunFingerprint") }}:
            {{
              t(
                job.stun.fingerprint === "valid"
                  ? "stunFingerprintValid"
                  : "stunFingerprintAbsent",
              )
            }}
          </p></template
        >
        <button
          v-if="owner && approval.canAcknowledge(job, false)"
          :id="'stun-acknowledge-' + job.id"
          :data-stun-acknowledge="job.id"
          :disabled="ackBlocked"
          @click="acknowledge(job)"
        >
          {{ t("stunAcknowledge") }}
        </button>
        <div
          v-if="job.status === 'running' || job.status === 'unknown'"
          class="actions"
        >
          <button :disabled="reading || !active" @click="check(job)">
            {{ t("accessReceipt") }}</button
          ><button
            v-if="owner && job.status === 'running'"
            :disabled="busy || !active"
            :data-stun-cancel="job.id"
            @click="stop(job)"
          >
            {{ t("cancel") }}
          </button>
        </div>
      </div>
    </section>
  </div>
</template>
