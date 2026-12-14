<script setup lang="ts">
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  watch,
} from "vue";
import { APIError, authenticationTransaction, type State } from "./api";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
import { wafMessages, type WAFMessageKey } from "./waf-locales";
import {
  WAFInputError,
  WAF_METHODS,
  WAF_OPERATORS,
  WAF_VARIABLES,
  WAF_RECEIPT_LIMIT,
  wafPolicyDraft,
  parseWAFPolicy,
  parseWAFView,
  parseWAFStage,
  parseWAFPlan,
  wafEligibleService,
  wafCopy,
  wafSame,
  wafContextSame,
  wafDetachedReceipt,
  wafReceiptKey,
  wafReceiptJob,
  restoreWAFRecovery,
  wafRestartRecoveryIntent,
  wafDefiniteRejection,
  type WAFRequest,
  type WAFContext,
  type WAFPlan,
  type WAFPolicy,
  type WAFReceipt,
  type WAFRecovery,
  type WAFEvidenceKey,
  type WAFView,
  type WAFVersion,
  type WAFRestartRecoveryIntent,
} from "./waf-model";
import type { WAFJob } from "./waf-job-model";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  enrolled?: boolean;
  readStatus: string;
  recovery: WAFRecovery | null;
  currentContext: () => WAFContext;
  request: WAFRequest;
  canRecoverWAF?: (intent: WAFRestartRecoveryIntent) => boolean;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  dirty: [boolean];
  receipt: [string];
  receipts: [WAFEvidenceKey[]];
  recovery: [WAFRecovery];
  settled: [WAFEvidenceKey, WAFJob];
  rejected: [WAFEvidenceKey, string, number];
  refresh: [];
  unauthorized: [WAFContext];
}>();
const t = (key: WAFMessageKey) => wafMessages[props.locale][key];
const common = (key: MessageKey) => messages[props.locale][key];
const number = (value: number) =>
  new Intl.NumberFormat(formatLocale(props.locale)).format(value);
const mounted = { ...props.currentContext() };
const restored = restoreWAFRecovery(props.recovery);
const receipts = ref<WAFReceipt[]>(restored ?? []),
  recoveryInvalid = ref(
    restored === null ||
      !!restored?.some((r) => r.ownerStamp !== mounted.owner),
  );
const name = ref(""),
  data = ref<WAFView | null>(null),
  fresh = ref(false),
  reading = ref(false),
  busy = ref(false),
  plan = ref<WAFPlan | null>(null),
  recoveryMode = ref(false),
  invalidField = ref(""),
  error = ref(false),
  notice = ref<WAFMessageKey | null>(null),
  composing = ref(false);
const draft = reactive<WAFPolicy>({ ...wafPolicyDraft(), exceptions: [] }),
  exceptionIDs = ref<string[]>([]),
  baseline = ref("");
let alive = true,
  filling = false,
  actionEpoch = 0,
  readEpoch = 0,
  key = "",
  approvalContext: WAFContext | null = null,
  readContext: WAFContext | null = null,
  readController: AbortController | undefined,
  expiry: ReturnType<typeof setTimeout> | undefined,
  executing = false;
const budgetOpen = ref(false);
function budgetToggled(event: Event) {
  budgetOpen.value = (event.currentTarget as HTMLDetailsElement).open;
}
const usedKeys = new Set<string>();
let focusLease: {
  review: HTMLElement;
  origin: WAFContext;
  launcher: string;
} | null = null;
let launcher = "waf-prepare";
const fingerprint = () =>
  JSON.stringify({ policy: draft, ids: exceptionIDs.value });
baseline.value = fingerprint();
const dirty = computed(() => fingerprint() !== baseline.value);
const eligible = computed(() =>
  props.state.services.filter(wafEligibleService),
);
const selectedSpec = computed(() =>
  props.state.services.find((s) => s.name === name.value),
);
const knownSchema = () =>
  [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 26, 27, 28, 31, 32, 33, 34, 35, 36,
  ].includes(props.state.schema);
function sameOwner() {
  const c = props.currentContext();
  return (
    alive &&
    c.session === mounted.session &&
    c.owner === mounted.owner &&
    props.state.sessionStamp === mounted.session &&
    props.state.ownerStamp === mounted.owner
  );
}
function rootCurrent() {
  const c = props.currentContext();
  return (
    sameOwner() &&
    knownSchema() &&
    typeof props.request === "function" &&
    props.active &&
    props.enrolled !== false &&
    props.readStatus === "current" &&
    props.state.canWrite === true &&
    !props.state.writeBlocked &&
    c.active &&
    c.current &&
    c.allowed &&
    c.version === props.state.version &&
    c.identity === (props.state.identityVersion ?? 0) &&
    /^[a-f0-9]{64}$/.test(c.session) &&
    /^[a-f0-9]{64}$/.test(c.owner) &&
    Number.isSafeInteger(c.identity) &&
    c.identity > 0
  );
}
function at(origin: WAFContext) {
  return rootCurrent() && wafContextSame(origin, props.currentContext());
}
const readHeld = computed(
  () => !rootCurrent() || busy.value || reading.value || !!plan.value,
);
const currentData = computed(
  () =>
    rootCurrent() &&
    fresh.value &&
    data.value?.service === name.value &&
    data.value.version === props.state.version &&
    !!readContext &&
    wafContextSame(readContext, props.currentContext()),
);
function policyInventory(policy: WAFPolicy) {
  return {
    ruleCount: policy.rules.length,
    ids: policy.rules
      .map((rule) => rule.id)
      .sort((a, b) => a - b)
      .join(", "),
    exceptionCount: policy.exceptions?.length ?? 0,
  };
}
const comparisonSelection = ref<{
  service: string;
  revision: number;
  digest: string;
  epoch: number;
} | null>(null);
watch(
  currentData,
  (live) => {
    if (!live) comparisonSelection.value = null;
  },
  { flush: "sync" },
);
const savedComparison = computed(() => {
  const selected = comparisonSelection.value;
  if (
    !selected ||
    !currentData.value ||
    !data.value ||
    selected.service !== data.value.service ||
    selected.epoch !== readEpoch
  )
    return null;
  const latest = data.value.versions.at(-1);
  const retained = data.value.versions.find(
    (v) => v.revision === selected.revision && v.digest === selected.digest,
  );
  if (!latest || !retained || latest.revision === retained.revision)
    return null;
  return {
    retained: {
      revision: retained.revision,
      mode: retained.policy.mode,
      ...policyInventory(retained.policy),
    },
    current: {
      revision: latest.revision,
      mode: latest.policy.mode,
      ...policyInventory(latest.policy),
    },
  };
});
async function compareSaved(version: WAFVersion) {
  if (
    !currentData.value ||
    !data.value ||
    data.value.versions.at(-1)?.revision === version.revision ||
    !data.value.versions.some(
      (v) => v.revision === version.revision && v.digest === version.digest,
    )
  )
    return;
  const origin = document.getElementById("waf-compare-" + version.revision);
  const selected = {
    service: data.value.service,
    revision: version.revision,
    digest: version.digest,
    epoch: readEpoch,
  };
  comparisonSelection.value = selected;
  await nextTick();
  if (
    savedComparison.value?.retained.revision === version.revision &&
    comparisonSelection.value?.epoch === selected.epoch &&
    origin &&
    document.visibilityState !== "hidden" &&
    document.activeElement === origin
  )
    document.getElementById("waf-saved-comparison-heading")?.focus();
}
async function closeSavedComparison() {
  const selected = comparisonSelection.value;
  const origin = document.getElementById("waf-saved-comparison-close");
  const owned = origin && document.activeElement === origin;
  comparisonSelection.value = null;
  await nextTick();
  if (
    owned &&
    selected &&
    currentData.value &&
    selected.epoch === readEpoch &&
    document.visibilityState !== "hidden" &&
    (document.activeElement === origin ||
      document.activeElement === document.body)
  ) {
    const launcher = document.getElementById(
      "waf-compare-" + selected.revision,
    ) as HTMLButtonElement | null;
    if (
      launcher &&
      !launcher.disabled &&
      launcher.getClientRects?.().length !== 0
    )
      launcher.focus();
    else document.getElementById("waf-history-summary")?.focus();
  }
}
const reviewInventory = computed(() => {
  const proposed = plan.value?.waf;
  if (
    !proposed ||
    !approvalContext ||
    !at(approvalContext) ||
    !currentData.value ||
    data.value?.service !== proposed.service
  )
    return null;
  const retained = data.value.versions.at(-1)?.policy;
  return {
    before: retained ? policyInventory(retained) : null,
    after: policyInventory(proposed.policy),
    exceptionDefinitionsDiffer: !wafSame(
      retained?.exceptions ?? [],
      proposed.policy.exceptions ?? [],
    ),
  };
});
function restartIntent() {
  if (!currentData.value || !data.value || !readContext || !selectedSpec.value)
    return null;
  return wafRestartRecoveryIntent({
    read: data.value,
    service: selectedSpec.value,
    readContext,
    context: props.currentContext(),
    receipts: receipts.value,
    fresh: fresh.value,
  });
}
const recoveryAllowed = computed(() => {
  const intent = restartIntent();
  return !!intent && props.canRecoverWAF?.(intent) === true;
});
const writeFence = computed(
  () =>
    !currentData.value ||
    props.blocked ||
    props.currentContext().blocked ||
    !selectedSpec.value ||
    !wafEligibleService(selectedSpec.value) ||
    busy.value ||
    reading.value ||
    recoveryInvalid.value ||
    receipts.value.length >= WAF_RECEIPT_LIMIT ||
    (receipts.value.length > 0 &&
      (!recoveryMode.value || !recoveryAllowed.value)) ||
    data.value?.ledgerRemaining === 0,
);
const held = computed(() => writeFence.value || !!plan.value);
function publish() {
  if (!sameOwner() || filling) return;
  emit(
    "mutation-state",
    busy.value || reading.value,
    receipts.value.length > 0 || recoveryInvalid.value,
    !!plan.value,
  );
  emit("dirty", dirty.value);
  emit("receipt", receipts.value.at(-1)?.planId ?? "");
  emit("receipts", receipts.value.map(wafReceiptKey));
  emit("recovery", { receipts: wafCopy(receipts.value) });
}
watch([busy, reading, plan, receipts, dirty], publish, {
  deep: true,
  immediate: true,
});
function clearPlan() {
  plan.value = null;
  key = "";
  approvalContext = null;
  clearTimeout(expiry);
}
function invalidate() {
  actionEpoch++;
  readEpoch++;
  comparisonSelection.value = null;
  readController?.abort();
  clearPlan();
  fresh.value = false;
  recoveryMode.value = false;
  if (!executing) busy.value = false;
  reading.value = false;
  focusLease = null;
}
watch(
  draft,
  () => {
    if (!filling) {
      actionEpoch++;
      clearPlan();
      invalidField.value = "";
      notice.value = null;
    }
  },
  { deep: true, flush: "sync" },
);
watch(
  exceptionIDs,
  () => {
    if (!filling) {
      actionEpoch++;
      clearPlan();
      invalidField.value = "";
      notice.value = null;
    }
  },
  { deep: true, flush: "sync" },
);
watch(
  name,
  () => {
    invalidate();
    error.value = false;
    notice.value = null;
  },
  { flush: "sync" },
);
watch(
  [
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.active,
    () => props.readStatus,
    () => props.blocked,
  ],
  invalidate,
  { flush: "sync" },
);
// A temporary loss of write authority must also retire a pending stage.
// Keep the same-version draft, saved comparisons and dispatched receipts.
let writeEpoch = 0;
watch(
  () =>
    props.enrolled !== false &&
    props.state.canWrite === true &&
    !props.state.writeBlocked &&
    props.currentContext().allowed,
  (allowed) => {
    if (allowed) return;
    writeEpoch++;
    clearPlan();
    recoveryMode.value = false;
  },
  { flush: "sync" },
);
function fill(policy: WAFPolicy) {
  filling = true;
  try {
    Object.assign(draft, wafCopy(policy), {
      exceptions: wafCopy(policy.exceptions ?? []),
    });
    exceptionIDs.value = (policy.exceptions ?? []).map((x) =>
      x.ruleIDs.join(", "),
    );
    baseline.value = fingerprint();
  } finally {
    filling = false;
  }
  publish();
}
function discardDraft() {
  if (busy.value || reading.value || plan.value || !rootCurrent()) return;
  fill(data.value?.versions.at(-1)?.policy ?? wafPolicyDraft());
  notice.value = null;
}
async function readState() {
  if (readHeld.value) return;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name.value)) {
    invalidField.value = "waf-service";
    error.value = true;
    await nextTick();
    document.getElementById("waf-service")?.focus();
    return;
  }
  if (dirty.value && data.value?.service !== name.value) {
    error.value = true;
    notice.value = "draftServiceHold";
    return;
  }
  const origin = { ...props.currentContext() },
    selected = name.value,
    epoch = ++readEpoch;
  comparisonSelection.value = null;
  readController?.abort();
  const controller = new AbortController();
  readController = controller;
  reading.value = true;
  fresh.value = false;
  clearPlan();
  recoveryMode.value = false;
  error.value = false;
  notice.value = null;
  try {
    const value = await authenticationTransaction(
      () =>
        props.request(
          "http/waf?service=" + encodeURIComponent(selected),
          undefined,
          controller.signal,
        ),
      () => at(origin) && epoch === readEpoch && name.value === selected,
    );
    if (!at(origin) || epoch !== readEpoch || name.value !== selected) return;
    const decoded = parseWAFView(value, selected, origin.version);
    data.value = decoded;
    readContext = { ...origin };
    fresh.value = true;
    if (!dirty.value) fill(decoded.versions.at(-1)?.policy ?? wafPolicyDraft());
  } catch (e) {
    if (at(origin) && epoch === readEpoch) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized", origin);
    }
  } finally {
    if (sameOwner() && epoch === readEpoch) {
      reading.value = false;
      publish();
    }
  }
}
function beginRecovery() {
  if (plan.value) return;
  if (
    (held.value && !recoveryAllowed.value) ||
    busy.value ||
    reading.value ||
    props.blocked ||
    props.currentContext().blocked ||
    !rootCurrent() ||
    !recoveryAllowed.value
  )
    return;
  recoveryMode.value = true;
  notice.value = "recoveryOpen";
  error.value = false;
}
function policyPayload() {
  const p = wafCopy(draft);
  p.exceptions = (p.exceptions ?? []).map((x, index) => {
    const raw = (exceptionIDs.value[index] ?? "").trim();
    if (!/^[1-9]\d*(?:\s*,\s*[1-9]\d*)*$/.test(raw))
      throw new WAFInputError(`waf-exception-${index}-ruleIDs`);
    return { ...x, ruleIDs: raw.split(",").map((v) => Number(v.trim())) };
  });
  return parseWAFPolicy(p);
}
function addRule() {
  if (held.value || draft.rules.length >= 64) return;
  let id = 1001;
  while (draft.rules.some((r) => r.id === id)) id++;
  draft.rules.push({ id, phase: 2, variable: "ARGS", operator: "detectSQLi" });
}
function addException() {
  if (held.value || (draft.exceptions?.length ?? 0) >= 8) return;
  draft.exceptions ??= [];
  draft.exceptions.push({ method: "GET", path: "/", ruleIDs: [], reason: "" });
  exceptionIDs.value.push(String(draft.rules[0]?.id ?? ""));
}
function removeException(index: number) {
  if (held.value) return;
  draft.exceptions?.splice(index, 1);
  exceptionIDs.value.splice(index, 1);
}
function operatorChanged(index: number) {
  const r = draft.rules[index];
  if (r && (r.operator === "detectSQLi" || r.operator === "detectXSS"))
    delete r.pattern;
}
function currentAction(origin: WAFContext, epoch: number, spec: unknown) {
  return (
    at(origin) &&
    actionEpoch === epoch &&
    currentData.value &&
    wafSame(selectedSpec.value, spec) &&
    (!receipts.value.length || (recoveryMode.value && recoveryAllowed.value)) &&
    !props.blocked &&
    !props.currentContext().blocked
  );
}
async function prepare(
  kind: "enable" | "disable" | "rollback" = "enable",
  history?: WAFVersion,
) {
  if (held.value || composing.value || !selectedSpec.value || !data.value)
    return;
  const origin = { ...props.currentContext() },
    service = wafCopy(selectedSpec.value);
  let policy: WAFPolicy;
  try {
    policy =
      kind === "enable"
        ? policyPayload()
        : parseWAFPolicy(history?.policy ?? data.value.versions.at(-1)?.policy);
  } catch (e) {
    error.value = true;
    invalidField.value = e instanceof WAFInputError ? e.field : "";
    if (
      invalidField.value.startsWith("waf-max") ||
      invalidField.value === "waf-timeoutMillis"
    )
      budgetOpen.value = true;
    await nextTick();
    if (at(origin))
      document.getElementById(invalidField.value || "waf-prepare")?.focus();
    return;
  }
  const epoch = ++actionEpoch,
    authority = writeEpoch,
    restarting = data.value.restartLocked;
  const current = () =>
    authority === writeEpoch && currentAction(origin, epoch, service);
  clearPlan();
  busy.value = true;
  error.value = false;
  invalidField.value = "";
  notice.value = null;
  let stageExpiry = Infinity;
  try {
    let digest = history?.digest ?? data.value.digest;
    const body: {
      service: string;
      version: number;
      enabled: boolean;
      stageId?: string;
      rollbackRevision?: number;
    } = {
      service: service.name,
      version: origin.version,
      enabled: kind !== "disable",
    };
    if (kind === "enable") {
      const raw = await authenticationTransaction(
        () =>
          props.request("http/waf/stage", {
            service: service.name,
            version: origin.version,
            policy: wafCopy(policy),
          }),
        current,
      );
      if (!current()) return;
      const stage = parseWAFStage(raw, service.name, origin.version);
      body.stageId = stage.id;
      digest = stage.digest;
      stageExpiry = Date.parse(stage.expires);
    } else if (kind === "rollback" && history) {
      body.rollbackRevision = history.revision;
    }
    const raw = await authenticationTransaction(
      () => props.request("http/waf/preview", body),
      current,
    );
    if (!current()) return;
    const decoded = parseWAFPlan(raw, {
      service,
      version: origin.version,
      identityVersion: origin.identity,
      enabled: body.enabled,
      policy,
      policyDigest: digest,
      restartRestore: restarting,
      rollbackRevision: body.rollbackRevision ?? 0,
    });
    if (typeof crypto.randomUUID !== "function") throw new Error("waf_invalid");
    const nextKey = crypto.randomUUID();
    if (usedKeys.has(nextKey)) throw new Error("waf_invalid");
    plan.value = decoded;
    key = nextKey;
    approvalContext = origin;
    launcher =
      kind === "enable"
        ? "waf-prepare"
        : kind === "disable"
          ? "waf-disable"
          : `waf-rollback-${history?.revision}`;
    const id = decoded.id;
    expiry = setTimeout(
      () => {
        if (plan.value?.id === id) {
          clearPlan();
          notice.value = "currentRequired";
        }
      },
      Math.min(
        2147483647,
        Math.max(
          0,
          Math.min(stageExpiry, Date.parse(decoded.expires)) - Date.now(),
        ),
      ),
    );
    await nextTick();
    if (
      at(origin) &&
      (!document.activeElement ||
        document.activeElement === document.body ||
        (document.activeElement as HTMLElement).id === launcher)
    )
      document.getElementById("waf-review")?.focus();
  } catch (e) {
    if (authority === writeEpoch && at(origin) && epoch === actionEpoch) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized", origin);
    }
  } finally {
    if (sameOwner() && epoch === actionEpoch) {
      busy.value = false;
      publish();
    }
  }
}
function captureFocus(origin: WAFContext) {
  const review = document.getElementById("waf-review");
  focusLease = review?.contains(document.activeElement)
    ? { review, origin: { ...origin }, launcher }
    : null;
}
function focusChanged(event: FocusEvent) {
  if (
    focusLease &&
    event.target !== document.body &&
    !focusLease.review.contains(event.target as Node)
  )
    focusLease = null;
}
async function restoreFocus() {
  const lease = focusLease;
  await nextTick();
  if (
    !lease ||
    focusLease !== lease ||
    !sameOwner() ||
    !props.active ||
    busy.value ||
    reading.value ||
    props.currentContext().identity !== lease.origin.identity ||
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
  for (const id of [lease.launcher, "waf-read"]) {
    const target = document.getElementById(id) as HTMLButtonElement | null;
    if (
      target &&
      !target.disabled &&
      target.isConnected !== false &&
      target.getClientRects?.().length !== 0
    ) {
      focusLease = null;
      target.focus();
      return;
    }
  }
}
function receiptOwner(r: WAFReceipt) {
  const c = props.currentContext();
  return (
    rootCurrent() && c.owner === r.ownerStamp && c.identity >= r.identityVersion
  );
}
async function proveReceipt(r: WAFReceipt) {
  if (!receiptOwner(r)) return false;
  const candidate = receipts.value.find((x) =>
    wafSame(wafReceiptKey(x), wafReceiptKey(r)),
  );
  if (!candidate) return false;
  // A public job is a lookup hint for this check, never a durable receipt.
  const origin = { ...props.currentContext() };
  let observed: WAFJob | null = null;
  if (!candidate.jobId) {
    const matches = props.state.jobs.filter((j) => j.planId === r.planId);
    if (matches.length === 1)
      observed = wafReceiptJob(candidate, matches[0], origin);
  }
  const originalId = candidate.jobId || observed?.id;
  if (!originalId) {
    notice.value = "unknown";
    return false;
  }
  const current = () => receiptOwner(r) && (!observed || at(origin));
  const value = await authenticationTransaction(
    () => props.request("http/waf/receipt", { jobId: originalId }),
    current,
  );
  if (!current()) return false;
  const j = wafReceiptJob(candidate, value, props.currentContext());
  if (
    !j ||
    j.id !== originalId ||
    (observed && (j.at !== observed.at || j.actor !== observed.actor))
  ) {
    notice.value = "unknown";
    return false;
  }
  candidate.jobId = j.id;
  candidate.jobAt = j.at;
  candidate.state = "unknown";
  if (j.status === "succeeded") {
    const tuple = wafReceiptKey(candidate);
    emit("settled", tuple, j);
    receipts.value = receipts.value.filter(
      (x) => !wafSame(wafReceiptKey(x), tuple),
    );
    notice.value = "success";
    fresh.value = false;
    recoveryMode.value = false;
    return true;
  }
  notice.value = "unknown";
  return false;
}
async function execute() {
  if (
    writeFence.value ||
    composing.value ||
    !plan.value ||
    !approvalContext ||
    !key
  )
    return;
  const origin = approvalContext,
    approved = wafCopy(plan.value),
    executionKey = key,
    epoch = actionEpoch;
  if (
    !currentAction(origin, epoch, approved.after) ||
    Date.parse(approved.expires) <= Date.now()
  ) {
    clearPlan();
    return;
  }
  captureFocus(origin);
  const bound = wafDetachedReceipt(approved, origin);
  let submitted = false,
    executionReply = false;
  busy.value = true;
  executing = true;
  error.value = false;
  publish();
  try {
    const value = await authenticationTransaction(
      async () => {
        if (
          !currentAction(origin, epoch, approved.after) ||
          plan.value?.id !== approved.id
        )
          return undefined;
        return props.request(
          "http/waf/execute",
          {
            planId: approved.id,
            key: executionKey,
            confirm: true,
          },
          undefined,
          () => {
            if (
              !currentAction(origin, epoch, approved.after) ||
              plan.value?.id !== approved.id ||
              Date.parse(approved.expires) <= Date.now()
            )
              return false;
            submitted = true;
            usedKeys.add(executionKey);
            receipts.value.push(wafCopy(bound));
            clearPlan();
            // Each dispatched mutation consumes the dedicated read, even when its
            // reply is lost. A new recovery must read the current lock anew.
            fresh.value = false;
            recoveryMode.value = false;
            publish();
            return true;
          },
        );
      },
      () =>
        currentAction(origin, epoch, approved.after) &&
        plan.value?.id === approved.id,
    );
    if (!submitted) return;
    executionReply = true;
    const r = receipts.value.find((x) =>
      wafSame(wafReceiptKey(x), wafReceiptKey(bound)),
    );
    if (!r || !receiptOwner(r)) return;
    const j = wafReceiptJob(r, value, props.currentContext());
    if (j) {
      r.jobId = j.id;
      r.jobAt = j.at;
      r.state = "unknown";
      await proveReceipt(r);
    } else {
      r.state = "unknown";
      notice.value = "unknown";
    }
    if (receiptOwner(r)) emit("refresh");
  } catch (e) {
    if (submitted && sameOwner()) {
      const r = receipts.value.find((x) =>
        wafSame(wafReceiptKey(x), wafReceiptKey(bound)),
      );
      if (r) {
        r.state = "unknown";
        notice.value = "unknown";
        if (
          !executionReply &&
          at(origin) &&
          e instanceof APIError &&
          wafDefiniteRejection(
            e.code,
            (e as APIError & { status?: unknown }).status,
          )
        ) {
          const tuple = wafReceiptKey(r);
          emit(
            "rejected",
            tuple,
            e.code,
            (e as APIError & { status: number }).status,
          );
          receipts.value = receipts.value.filter(
            (x) => !wafSame(wafReceiptKey(x), tuple),
          );
          notice.value = "failed";
          if (e.code === "unauthorized" && at(origin))
            emit("unauthorized", origin);
        } else if (
          at(origin) &&
          e instanceof APIError &&
          e.code === "unauthorized"
        )
          emit("unauthorized", origin);
      }
      if (at(origin)) error.value = true;
      emit("refresh");
    } else if (!submitted && at(origin)) {
      error.value = true;
    }
  } finally {
    executing = false;
    if (sameOwner()) {
      busy.value = false;
      publish();
      await restoreFocus();
    }
  }
}
async function check(r: WAFReceipt) {
  if (busy.value || reading.value || !receiptOwner(r)) return;
  const origin = { ...props.currentContext() };
  busy.value = true;
  error.value = false;
  try {
    await proveReceipt(r);
    if (receiptOwner(r)) emit("refresh");
  } catch (e) {
    if (receiptOwner(r)) {
      error.value = true;
      notice.value = "unknown";
      if (e instanceof APIError && e.code === "unauthorized" && at(origin))
        emit("unauthorized", origin);
    }
  } finally {
    if (sameOwner()) {
      busy.value = false;
      publish();
    }
  }
}
async function cancel() {
  if (busy.value || !plan.value || !approvalContext) return;
  const approved = plan.value,
    origin = approvalContext;
  captureFocus(origin);
  clearPlan();
  busy.value = true;
  error.value = false;
  try {
    await authenticationTransaction(
      () => props.request("http/waf/cancel", { planId: approved.id }),
      () => at(origin),
    );
    if (at(origin)) notice.value = "cancelled";
  } catch (e) {
    if (at(origin)) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized", origin);
    }
  } finally {
    if (sameOwner()) {
      busy.value = false;
      publish();
      await restoreFocus();
    }
  }
}
onMounted(() => document.addEventListener("focusin", focusChanged));
onUnmounted(() => {
  alive = false;
  actionEpoch++;
  readEpoch++;
  readController?.abort();
  clearTimeout(expiry);
  focusLease = null;
  document.removeEventListener("focusin", focusChanged);
});
const budgets = [
  { key: "maxRequestBytes", label: "requestBudget", min: 1, max: 1048576 },
  { key: "maxResponseBytes", label: "responseBudget", min: 1, max: 1048576 },
  { key: "maxHeaderBytes", label: "headerBudget", min: 1024, max: 32768 },
  { key: "maxConcurrent", label: "concurrentBudget", min: 1, max: 16 },
  { key: "timeoutMillis", label: "timeBudget", min: 10, max: 5000 },
] as const;
</script>
<template>
  <section class="surface" aria-labelledby="waf-heading">
    <h2 id="waf-heading" tabindex="-1">{{ t("title") }}</h2>
    <template v-if="sameOwner()">
      <p class="muted" data-orb-avoid>{{ t("scope") }}</p>
      <p class="danger" data-orb-avoid>{{ t("ledgerHelp") }}</p>
      <p class="muted">{{ t("restartHelp") }}</p>
      <div class="fields">
        <label for="waf-service">{{ t("service") }}</label
        ><input
          id="waf-service"
          v-model="name"
          list="waf-service-options"
          :disabled="busy || reading || !!plan"
          :aria-invalid="invalidField === 'waf-service'"
          aria-describedby="waf-service-help waf-error"
          maxlength="48"
          autocomplete="off"
        /><datalist id="waf-service-options">
          <option v-for="s in eligible" :key="s.name" :value="s.name" />
        </datalist>
      </div>
      <p id="waf-service-help" class="muted">{{ t("selectHelp") }}</p>
      <div class="actions">
        <button
          id="waf-read"
          :disabled="readHeld"
          :aria-busy="reading"
          @click="readState"
        >
          {{ t("read") }}</button
        ><button
          id="waf-discard-draft"
          :disabled="!dirty || busy || reading || !!plan || !rootCurrent()"
          @click="discardDraft"
        >
          {{ t("discardDraft") }}
        </button>
      </div>
      <p v-if="error" id="waf-error" class="danger" role="alert">
        {{
          notice === "draftServiceHold"
            ? t("draftServiceHold")
            : invalidField
              ? t("invalid")
              : t("failed")
        }}
      </p>
      <p v-else id="waf-error" class="muted"></p>
      <p v-if="notice" role="status">{{ t(notice) }}</p>
      <p v-if="recoveryInvalid" class="danger" role="alert">
        {{ t("unknown") }} {{ t("recoveryBlocked") }}
      </p>
      <p v-if="!rootCurrent()" class="muted">{{ t("currentRequired") }}</p>
      <p v-if="!data" class="muted">{{ t("empty") }}</p>
      <template v-else>
        <h3 id="waf-status">
          {{ t(("status_" + data.status) as WAFMessageKey) }} ·
          {{ data.service }}
        </h3>
        <p v-if="!currentData" class="muted">{{ t("readOnly") }}</p>
        <dl class="proxy-observations">
          <dt>{{ t("enabledIntent") }}</dt>
          <dd>
            <code>{{ data.enabled }}</code>
          </dd>
          <dt>{{ t("remaining") }}</dt>
          <dd id="waf-remaining">
            {{
              data.status === "orphan_locked"
                ? "—"
                : number(data.ledgerRemaining)
            }}
          </dd>
          <dt>{{ t("requests") }}</dt>
          <dd>{{ number(data.requests) }}</dd>
          <dt>{{ t("blockedRequests") }}</dt>
          <dd>{{ number(data.blocked) }}</dd>
          <dt>engine</dt>
          <dd>
            <code>{{ data.engine }}</code>
          </dd>
          <dt>digest</dt>
          <dd class="technical-wrap">{{ data.digest || "—" }}</dd>
        </dl>
        <p
          v-if="data.ledgerRemaining === 0 && data.status !== 'orphan_locked'"
          class="danger"
        >
          {{ t("capacity") }}
        </p>
        <details>
          <summary>last</summary>
          <pre class="technical-wrap">{{
            JSON.stringify(data.last, null, 2)
          }}</pre>
        </details>
        <p v-if="data.status === 'orphan_locked'" class="danger">
          {{ t("orphanHelp") }}
        </p>
        <template v-if="receipts.length"
          ><p class="danger">{{ t("unknown") }}</p>
          <button
            id="waf-begin-recovery"
            :disabled="
              !!plan ||
              !recoveryAllowed ||
              busy ||
              reading ||
              props.blocked ||
              props.currentContext().blocked
            "
            @click="beginRecovery"
          >
            {{ t("recoveryAction") }}
          </button>
          <p v-if="!recoveryAllowed" class="muted">
            {{ t("recoveryBlocked") }}
          </p></template
        >
        <form
          v-if="selectedSpec && wafEligibleService(selectedSpec)"
          id="waf-form"
          novalidate
          @submit.prevent="prepare()"
          @compositionstart="composing = true"
          @compositionend="composing = false"
        >
          <fieldset :disabled="held">
            <legend>{{ t("policy") }}</legend>
            <p class="muted">{{ t("policyHelp") }}</p>
            <p class="muted">{{ t("draftHelp") }}</p>
            <label for="waf-mode">{{ t("mode") }}</label
            ><select
              id="waf-mode"
              v-model="draft.mode"
              :aria-invalid="invalidField === 'waf-mode'"
              aria-describedby="waf-error"
            >
              <option value="detect">detect</option>
              <option value="enforce">enforce</option>
            </select>
            <h3>{{ t("rules") }} · {{ draft.rules.length }}/64</h3>
            <fieldset v-for="(r, index) in draft.rules" :key="index">
              <legend>{{ t("rules") }} {{ index + 1 }}</legend>
              <div class="fields">
                <label :for="`waf-rule-${index}-id`">id</label
                ><input
                  :id="`waf-rule-${index}-id`"
                  v-model.number="r.id"
                  type="number"
                  min="1000"
                  max="99999999"
                  step="1"
                  :aria-invalid="invalidField === `waf-rule-${index}-id`"
                  aria-describedby="waf-error"
                />
                <label :for="`waf-rule-${index}-phase`">phase</label
                ><select
                  :id="`waf-rule-${index}-phase`"
                  v-model.number="r.phase"
                  :aria-invalid="invalidField === `waf-rule-${index}-phase`"
                  aria-describedby="waf-error"
                >
                  <option
                    v-for="phase in [1, 2, 3, 4]"
                    :key="phase"
                    :value="phase"
                  >
                    {{ phase }}
                  </option>
                </select>
                <label :for="`waf-rule-${index}-variable`">variable</label
                ><select
                  :id="`waf-rule-${index}-variable`"
                  v-model="r.variable"
                  :aria-invalid="invalidField === `waf-rule-${index}-variable`"
                  aria-describedby="waf-error"
                >
                  <option
                    v-for="variable in WAF_VARIABLES[r.phase] ?? []"
                    :key="variable"
                    :value="variable"
                  >
                    {{ variable }}
                  </option>
                </select>
                <label :for="`waf-rule-${index}-operator`">operator</label
                ><select
                  :id="`waf-rule-${index}-operator`"
                  v-model="r.operator"
                  :aria-invalid="invalidField === `waf-rule-${index}-operator`"
                  aria-describedby="waf-error"
                  @change="operatorChanged(index)"
                >
                  <option
                    v-for="operator in WAF_OPERATORS"
                    :key="operator"
                    :value="operator"
                  >
                    {{ operator }}
                  </option>
                </select>
                <template
                  v-if="
                    r.operator !== 'detectSQLi' && r.operator !== 'detectXSS'
                  "
                  ><label :for="`waf-rule-${index}-pattern`">pattern</label
                  ><input
                    :id="`waf-rule-${index}-pattern`"
                    v-model="r.pattern"
                    maxlength="512"
                    :aria-invalid="invalidField === `waf-rule-${index}-pattern`"
                    aria-describedby="waf-error"
                /></template>
              </div>
              <button
                type="button"
                :disabled="held || draft.rules.length <= 1"
                @click="draft.rules.splice(index, 1)"
              >
                {{ t("removeRule") }} {{ r.id }}
              </button>
            </fieldset>
            <button
              id="waf-add-rule"
              type="button"
              :disabled="held || draft.rules.length >= 64"
              @click="addRule"
            >
              {{ t("addRule") }}
            </button>
            <h3>
              {{ t("exceptions") }} · {{ draft.exceptions?.length ?? 0 }}/8
            </h3>
            <p id="waf-exception-help" class="muted">
              {{ t("exceptionHelp") }}
            </p>
            <fieldset v-for="(x, index) in draft.exceptions ?? []" :key="index">
              <legend>{{ t("exceptions") }} {{ index + 1 }}</legend>
              <div class="fields">
                <label :for="`waf-exception-${index}-method`">method</label
                ><select
                  :id="`waf-exception-${index}-method`"
                  v-model="x.method"
                  :aria-invalid="
                    invalidField === `waf-exception-${index}-method`
                  "
                  aria-describedby="waf-error waf-exception-help"
                >
                  <option
                    v-for="method in WAF_METHODS"
                    :key="method"
                    :value="method"
                  >
                    {{ method }}
                  </option></select
                ><label :for="`waf-exception-${index}-path`">path</label
                ><input
                  :id="`waf-exception-${index}-path`"
                  v-model="x.path"
                  maxlength="1024"
                  :aria-invalid="invalidField === `waf-exception-${index}-path`"
                  aria-describedby="waf-error waf-exception-help"
                /><label :for="`waf-exception-${index}-ruleIDs`">ruleIDs</label
                ><input
                  :id="`waf-exception-${index}-ruleIDs`"
                  v-model="exceptionIDs[index]"
                  maxlength="160"
                  :aria-invalid="
                    invalidField === `waf-exception-${index}-ruleIDs`
                  "
                  aria-describedby="waf-error waf-exception-help"
                /><label :for="`waf-exception-${index}-reason`">{{
                  t("reason")
                }}</label
                ><input
                  :id="`waf-exception-${index}-reason`"
                  v-model="x.reason"
                  maxlength="256"
                  :aria-invalid="
                    invalidField === `waf-exception-${index}-reason`
                  "
                  aria-describedby="waf-error waf-exception-help"
                />
              </div>
              <button
                type="button"
                :disabled="held"
                @click="removeException(index)"
              >
                {{ t("removeException") }} {{ index + 1 }}
              </button>
            </fieldset>
            <button
              id="waf-add-exception"
              type="button"
              :disabled="held || (draft.exceptions?.length ?? 0) >= 8"
              @click="addException"
            >
              {{ t("addException") }}
            </button>
            <details :open="budgetOpen" @toggle="budgetToggled">
              <summary>{{ t("limits") }}</summary>
              <div class="fields">
                <template v-for="b in budgets" :key="b.key"
                  ><label :for="'waf-' + b.key">{{ t(b.label) }}</label
                  ><input
                    :id="'waf-' + b.key"
                    v-model.number="draft[b.key]"
                    type="number"
                    :min="b.min"
                    :max="b.max"
                    step="1"
                    :aria-invalid="invalidField === 'waf-' + b.key"
                    aria-describedby="waf-error"
                /></template>
              </div>
            </details>
          </fieldset>
          <div class="actions">
            <button
              id="waf-prepare"
              class="primary"
              :disabled="held"
              type="submit"
            >
              {{
                data.restartLocked ? t("prepareRestore") : t("prepare")
              }}</button
            ><button
              id="waf-disable"
              :disabled="held || !data.versions.length"
              type="button"
              @click="prepare('disable')"
            >
              {{ data.restartLocked ? t("restoreDisabled") : t("disable") }}
            </button>
          </div>
          <p class="danger">{{ t("disableHelp") }}</p>
        </form>
        <details v-if="data.versions.length">
          <summary id="waf-history-summary">
            {{ t("history") }} · {{ data.versions.length }}/8
          </summary>
          <p class="muted">{{ t("rollbackHelp") }}</p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>revision</th>
                  <th>{{ t("mode") }}</th>
                  <th>digest</th>
                  <th>{{ t("compareSaved") }}</th>
                  <th>{{ t("rollback") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="version in data.versions.slice().reverse()"
                  :key="version.revision"
                >
                  <td>{{ number(version.revision) }}</td>
                  <td>{{ version.policy.mode }}</td>
                  <td>
                    <code>{{ version.digest }}</code>
                  </td>
                  <td>
                    <button
                      v-if="version.revision !== data.versions.at(-1)?.revision"
                      :id="'waf-compare-' + version.revision"
                      type="button"
                      :disabled="!currentData"
                      @click="compareSaved(version)"
                    >
                      {{ t("compareSaved") }}
                    </button>
                  </td>
                  <td>
                    <button
                      :id="'waf-rollback-' + version.revision"
                      :disabled="held"
                      @click="prepare('rollback', version)"
                    >
                      {{ t("rollback") }}
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </details>
        <section
          v-if="savedComparison"
          id="waf-saved-comparison"
          class="surface"
          aria-labelledby="waf-saved-comparison-heading"
        >
          <h3 id="waf-saved-comparison-heading" tabindex="-1">
            {{ t("compareSaved") }}
          </h3>
          <p class="caption">{{ t("compareSavedHelp") }}</p>
          <dl>
            <template
              v-for="side in ['retained', 'current'] as const"
              :key="side"
            >
              <dt>
                {{
                  t(side === "retained" ? "compareRetained" : "compareCurrent")
                }}
                · {{ number(savedComparison[side].revision) }}
              </dt>
              <dd :id="'waf-saved-comparison-' + side" class="technical-wrap">
                {{ t("mode") }}: {{ savedComparison[side].mode }} ·
                {{ t("rules") }}: {{ savedComparison[side].ruleCount }} ·
                {{ t("reviewRuleIDs") }}:
                <code>{{ savedComparison[side].ids }}</code> ·
                {{ t("exceptions") }}:
                {{ savedComparison[side].exceptionCount }}
              </dd>
            </template>
          </dl>
          <button
            id="waf-saved-comparison-close"
            type="button"
            @click="closeSavedComparison"
          >
            {{ common("close") }}
          </button>
        </section>
      </template>
      <ApprovalReview
        v-if="plan"
        :locale="locale"
        :busy="busy"
        :uncertain="false"
        :version="plan.version"
        :identity-version="plan.identityVersion"
        :expires="plan.expires"
        review-id="waf-review"
        @execute="execute"
        @cancel="cancel"
        ><template #impact
          ><p data-orb-avoid>{{ t("reviewHelp") }}</p>
          <p v-if="plan.waf.restartRestore" class="danger">
            {{ t("restartHelp") }}
          </p>
          <p v-if="!plan.waf.enabled" class="danger">
            {{ t("disableHelp") }}
          </p></template
        ><template #diff>
          <section
            v-if="reviewInventory"
            id="waf-review-inventory"
            aria-labelledby="waf-review-inventory-title"
            data-orb-avoid
          >
            <h3 id="waf-review-inventory-title">{{ t("reviewInventory") }}</h3>
            <dl>
              <template
                v-for="side in ['before', 'after'] as const"
                :key="side"
              >
                <dt>{{ common(side) }}</dt>
                <dd :id="'waf-review-inventory-' + side" class="technical-wrap">
                  <template v-if="reviewInventory[side]">
                    {{ t("rules") }}: {{ reviewInventory[side].ruleCount }} ·
                    {{ t("reviewRuleIDs") }}:
                    <code>{{ reviewInventory[side].ids }}</code> ·
                    {{ t("exceptions") }}:
                    {{ reviewInventory[side].exceptionCount }}
                  </template>
                  <template v-else>{{ common("none") }}</template>
                </dd>
              </template>
            </dl>
            <p v-if="reviewInventory.exceptionDefinitionsDiffer">
              {{ t("reviewExceptionsDiffer") }}
            </p>
            <p class="caption">{{ t("reviewInventoryHelp") }}</p>
          </section>
          <section>
            <h3>{{ common("before") }}</h3>
            <pre class="technical-wrap">{{
              JSON.stringify(
                {
                  enabled: data?.enabled,
                  status: data?.status,
                  restartLocked: data?.restartLocked,
                  policy: data?.versions.at(-1)?.policy ?? null,
                },
                null,
                2,
              )
            }}</pre>
          </section>
          <section>
            <h3>{{ common("after") }}</h3>
            <h3>
              {{ plan.after.name }} · {{ t("enabledIntent") }}:
              {{ plan.waf.enabled }} · {{ plan.operation }}
            </h3>
            <pre class="technical-wrap">{{
              JSON.stringify({ service: plan.after, waf: plan.waf }, null, 2)
            }}</pre>
          </section></template
        ><template #recovery
          ><p>{{ t("receiptHelp") }}</p></template
        ></ApprovalReview
      >
      <section v-if="receipts.length" aria-labelledby="waf-receipts">
        <h3 id="waf-receipts">{{ t("oldEvidence") }}</h3>
        <p class="danger">{{ t("unknown") }}</p>
        <ol>
          <li v-for="r in receipts" :key="r.planId">
            <p class="technical-wrap">
              {{ r.service }} · {{ r.planId }} · {{ r.digest }} ·
              {{ r.version }} · {{ r.operation }}
            </p>
            <p>
              {{ t("receipt") }}: <code>{{ r.jobId || "—" }}</code>
            </p>
            <details>
              <summary>{{ t("receipt") }}</summary>
              <pre class="technical-wrap">{{
                JSON.stringify(wafReceiptKey(r), null, 2)
              }}</pre>
            </details>
            <button
              :id="'waf-check-' + r.planId"
              :disabled="busy || reading || !receiptOwner(r)"
              @click="check(r)"
            >
              {{ t("check") }}
            </button>
          </li>
        </ol>
      </section>
    </template>
    <p v-else class="muted">{{ t("currentRequired") }}</p>
  </section>
</template>
