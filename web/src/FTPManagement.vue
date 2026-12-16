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
  APIError,
  authenticationTransaction,
  type State,
  type Job,
} from "./api";
import {
  businessAuthUsersError,
  type BusinessAuthUserDraft,
} from "./business-auth-model";
import {
  ftpForm,
  ftpField,
  ftpPortField,
  ftpCopy,
  ftpPayload,
  decodeFTPStatus,
  decodeFTPAccount,
  type FTPAccountAction,
  type FTPAccountResult,
  decodeFTPStage,
  decodeFTPReview,
  ftpReceipt,
  ftpReceiptJob,
  ftpEvidenceKey,
  ftpEvidenceSame,
  ftpContextSame,
  restoreFTPRecovery,
  ftpDecodeKey,
  type FTPRequest,
  type FTPContext,
  type FTPStatus,
  type FTPService,
  type FTPReview,
  type FTPReceipt,
  type FTPRecovery,
  type FTPEvidenceKey,
  type FTPStage,
  type FTPTLSStage,
  type FTPRecord,
} from "./ftp-model";
import { ftpMessages, type FTPMessageKey } from "./ftp-locales";
import { fileSHA256 } from "./file-browser-model";
import type { Locale } from "./preferences";
import ApprovalReview from "./ApprovalReview.vue";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  enrolled: boolean;
  readStatus: string;
  recovery: FTPRecovery | null;
  currentContext: () => FTPContext;
  request: FTPRequest;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipts: [FTPEvidenceKey[]];
  settled: [FTPEvidenceKey, Job];
  recovery: [FTPRecovery];
  refresh: [];
  unauthorized: [];
  dirty: [boolean];
  "open-certificates": [];
}>();
const t = (key: FTPMessageKey) => ftpMessages[props.locale][key];
function displayedPolicy(row: FTPService) {
  const saved = { ...row };
  delete saved.occupancy;
  return JSON.stringify(saved, null, 2);
}
const draft = reactive(ftpForm());
const users = ref<BusinessAuthUserDraft[]>([
  { key: "0", username: "", password: "", show: false },
]);
const mounted = { ...props.currentContext() };
let alive = true,
  generation = 0,
  sequence = 0,
  key = "",
  previewContext: FTPContext | null = null,
  baseline = JSON.stringify(draft),
  selectedFile: File | null = null,
  launcher = "ftp-prepare";
const restored = restoreFTPRecovery(props.recovery);
const recoveryInvalid = ref(
  restored === null || !!restored?.some((r) => r.ownerStamp !== mounted.owner),
);
const evidence = ref<FTPReceipt[]>(
  recoveryInvalid.value
    ? []
    : (restored ?? []).map((r) => ({ ...r, state: "unknown" })),
);
const data = ref<FTPStatus | null>(null),
  loaded = ref<FTPService | null>(null),
  loadedRetired = ref(false),
  plan = ref<FTPReview | null>(null),
  result = ref<Job | null>(null),
  credentialStage = ref<FTPStage | null>(null),
  tlsStage = ref<FTPTLSStage | null>(null);
let stagedUsers: string[] = [];
let applyingSavedPolicy = false;
const staging = ref(false);
const busy = ref(false),
  checking = ref(false),
  reading = ref(false),
  fresh = ref(false),
  keySelected = ref(false),
  tried = ref(false),
  credentialError = ref<{ index: number; field: string } | null>(null),
  composing = ref(false),
  replacement = ref<FTPService | "new" | "certificates" | null>(null),
  error = ref<FTPMessageKey | null>(null),
  notice = ref<FTPMessageKey | null>(null),
  page = ref(1);
let pendingCleanup: (() => void) | null = null;
const settledPlans = new Set<string>();
let pending: AbortController | null = null,
  expiry: ReturnType<typeof setTimeout> | undefined;
const file = ref<HTMLInputElement>();
const rowDirty = ref(false);
// A historical receipt can settle without authorizing a different saved
// service to replace this draft. Only this form's Start may bind its row.
let localStartId = "";
let completedStart: FTPReceipt | null = null;
function savedStartMatches(r: FTPReceipt, row: FTPService) {
  return (
    row.name === r.name &&
    row.ownerId === r.actor &&
    row.resourceId === r.resourceId &&
    row.digest === r.recordDigest &&
    row.revision === r.moduleVersion + 1 &&
    row.phase === "ready" &&
    row.enabled
  );
}
const allowed = computed(
  () =>
    props.enrolled &&
    props.state.canWrite === true &&
    props.currentContext().allowed &&
    props.state.identityVersion === props.currentContext().identity,
);
const secure = () =>
  typeof window !== "undefined" && window.isSecureContext === true;
const dirty = computed(
  () =>
    JSON.stringify(draft) !== baseline ||
    keySelected.value ||
    rowDirty.value ||
    users.value.some((u) => u.password !== "") ||
    !!credentialStage.value ||
    !!tlsStage.value,
);
const account = ref<FTPAccountResult | null>(null);
const accountBusy = ref(false);
const accountUnknown = ref("");
const reviewing = computed(
  () => !accountUnknown.value && account.value?.state === "review",
);
const baseHeld = computed(
  () =>
    !allowed.value ||
    !props.active ||
    props.blocked ||
    props.readStatus !== "current" ||
    props.state.writeBlocked ||
    !fresh.value ||
    busy.value ||
    reading.value ||
    checking.value ||
    evidence.value.length > 0 ||
    recoveryInvalid.value,
);
const held = computed(
  () => baseHeld.value || accountBusy.value || reviewing.value,
);
const live = computed(
  () =>
    !!loaded.value &&
    ["listening", "starting", "stopping"].includes(loaded.value.runtime),
);
const policyReadOnly = computed(() => !!loaded.value?.enabled);
const editingHeld = computed(
  () =>
    held.value || loadedRetired.value || !!plan.value || policyReadOnly.value,
);
// A typed name is not a binding to an existing service. Even a stopped
// service needs its saved subjects and resource ID before staging.
const conflicting = computed(() =>
  data.value?.services.find(
    (s) =>
      s.name === draft.name && (!loaded.value || s.phase === "initializing"),
  ),
);
watch(
  conflicting,
  (row, previous) => {
    if (
      previous &&
      replacement.value === previous &&
      (!row || !sameSavedBinding(previous, row))
    )
      replacement.value = null;
    if (row) {
      clearStages();
      if (notice.value === "staged") notice.value = null;
    }
  },
  { flush: "sync" },
);
const secretHeld = computed(
  () =>
    held.value ||
    loadedRetired.value ||
    !!plan.value ||
    live.value ||
    !!conflicting.value ||
    !secure(),
);
const portConflict = computed(() => ftpPortField(draft) === "portConflict");
const restartSource = computed(() =>
  fresh.value && !loadedRetired.value && data.value && loaded.value
    ? { inventory: data.value, selected: loaded.value }
    : undefined,
);
const field = computed(() =>
  tried.value ? ftpField(draft, restartSource.value) : null,
);
const certificates = computed(() =>
  props.state.services.filter(
    (s) =>
      s.kind === "certificate" &&
      s.enabled &&
      typeof s.certificateSHA256 === "string" &&
      /^[a-f0-9]{64}$/.test(s.certificateSHA256),
  ),
);
// Compare saved bindings across pages, never staged credentials or an edited draft.
const scopeName = ref("");
const scopeUsers = computed(() => [
  ...new Set(
    data.value?.services.flatMap((s) => s.subjects.map((u) => u.username)),
  ),
]);
const bindings = computed(() =>
  !scopeName.value || baseHeld.value
    ? []
    : (data.value?.services.flatMap((s) => {
        const target = s.subjects.find((u) => u.username === scopeName.value);
        if (!target) return [];
        return [
          {
            name: s.name,
            runtime: s.runtime,
            resource: s.resourceId,
            subject: target.subjectId,
            live:
              s.enabled &&
              s.phase === "ready" &&
              s.runtime === "listening" &&
              !stopNotice(s),
            target: {
              name: s.name,
              revision: s.revision,
              resourceId: s.resourceId,
              recordDigest: s.digest,
              username: target.username,
              subjectId: target.subjectId,
            },
            others: s.subjects
              .filter((u) => u !== target)
              .map((u) => JSON.stringify(u.username)),
          },
        ];
      }) ?? []),
);
type Binding = (typeof bindings.value)[number];
// The status decoder enforces unique subject IDs throughout one inventory.
// A selection change rebuilds Binding objects, not receipt identities.
// Only explicit state reads can use this correlation; never restore a review.
const accountReads = new Map<string, FTPAccountResult>();
// A suspended navigation can detach the reply after the native request was
// sent. Retain only its correlation fingerprint, never a usable review.
type DetachedSuspension = {
  runId: string;
  reviewSHA256: string;
  confirmedDraining?: true;
};
const detachedSuspensions = reactive(new Map<string, DetachedSuspension>());
const accountBinding = (row: Binding) => JSON.stringify(row.target);
const reviewDigest = (reviewId: string) =>
  fileSHA256(
    new TextEncoder().encode("happy.ftps.suspension-receipt.v1\0" + reviewId),
  );
watch(
  [
    () => props.currentContext().owner,
    () => props.currentContext().session,
    () => props.currentContext().identity,
  ],
  () => detachedSuspensions.clear(),
  { flush: "sync" },
);
function forgetDetached(binding: string, proof: DetachedSuspension) {
  const retained = detachedSuspensions.get(binding);
  if (
    retained?.runId === proof.runId &&
    retained.reviewSHA256 === proof.reviewSHA256
  )
    detachedSuspensions.delete(binding);
}
let accountController: AbortController | null = null;
let dispatchedAccount: AbortController | null = null;
// A review locks every account and service action. Release only an unused
// local review; its deadline says nothing about a submitted suspension.
function expireAccountReview(review: FTPAccountResult) {
  if (
    account.value !== review ||
    !reviewing.value ||
    !review.expires ||
    Date.now() < review.expires ||
    (accountController && dispatchedAccount === accountController)
  )
    return false;
  accountController?.abort();
  accountController = null;
  accountBusy.value = false;
  account.value = null;
  notice.value = "expired";
  return true;
}
watch([account, reviewing], ([review, active], _, cleanup) => {
  if (!active || !review?.expires) return;
  const deadline = review.expires;
  let timer: ReturnType<typeof setTimeout>;
  const tick = () => {
    const left = deadline - Date.now();
    if (left > 0) timer = setTimeout(tick, Math.min(left, 125_000));
    else expireAccountReview(review);
  };
  tick();
  cleanup(() => clearTimeout(timer));
});
function clearSelection() {
  dispatchedAccount = null;
  accountController?.abort();
  accountController = null;
  accountBusy.value = false;
  account.value = null;
  accountUnknown.value = "";
}
function clearAccount() {
  accountReads.clear();
  clearSelection();
}
watch(
  scopeName,
  () => {
    clearSelection();
    for (const [key, result] of accountReads)
      if (result.state === "available") accountReads.delete(key);
  },
  { flush: "sync" },
);
watch([baseHeld, plan], clearAccount, { flush: "sync" });
onUnmounted(clearAccount);
async function accountCall(
  row: Binding,
  action: FTPAccountAction,
  expected?: FTPAccountResult,
) {
  const origin = { ...props.currentContext() };
  const binding = accountBinding(row);
  const detached = detachedSuspensions.get(binding);
  const prior =
    account.value?.subjectId === row.subject
      ? account.value
      : action === "state"
        ? (accountReads.get(row.subject) ?? null)
        : null;
  if (
    !row.live ||
    !bindings.value.includes(row) ||
    !current(origin) ||
    accountBusy.value ||
    baseHeld.value ||
    plan.value ||
    (!!detached && action !== "state") ||
    (action === "state"
      ? reviewing.value
      : !prior ||
        accountUnknown.value ||
        expected !== prior ||
        prior.state !== (action === "preview" ? "available" : "review"))
  )
    return;
  const controller = new AbortController();
  accountController = controller;
  accountBusy.value = true;
  const valid = () =>
    accountController === controller &&
    current(origin) &&
    bindings.value.includes(row) &&
    !baseHeld.value &&
    !plan.value;
  const canSend = () =>
    valid() &&
    (!prior?.expires || action === "state" || Date.now() < prior.expires);
  const body = {
    ...row.target,
    ...(action !== "state" && { runId: prior!.runId }),
    ...((action === "suspend" || action === "cancel") && {
      reviewId: prior!.reviewId,
    }),
    ...(action === "suspend" && { confirm: true }),
  };
  let attempting: DetachedSuspension | undefined;
  try {
    if (action === "suspend" && prior?.reviewId) {
      const reviewSHA256 = await reviewDigest(prior.reviewId);
      if (!canSend()) return;
      attempting = { runId: prior.runId, reviewSHA256 };
    }
    const raw = await authenticationTransaction(() => {
      if (!canSend()) throw Error("ftp_invalid");
      if (attempting) {
        // Never drop a different unresolved submission to admit another.
        if (detachedSuspensions.size >= 128) throw Error("ftp_invalid");
        detachedSuspensions.set(binding, attempting);
      }
      dispatchedAccount = controller;
      return props.request("ftp/account-" + action, body, controller.signal);
    }, canSend);
    if (!valid()) return;
    const result = decodeFTPAccount(raw, row.target, action, prior);
    if (!result) throw Error("ftp_invalid");
    if (detached) {
      if (
        result.runId !== detached.runId ||
        (detached.confirmedDraining &&
          result.state !== "draining" &&
          result.state !== "suspended")
      )
        throw Error("ftp_invalid");
      if (result.state === "draining" || result.state === "suspended") {
        if (!result.reviewId) throw Error("ftp_invalid");
        const fingerprint = await reviewDigest(result.reviewId);
        if (!valid()) return;
        if (fingerprint !== detached.reviewSHA256) throw Error("ftp_invalid");
        if (result.state === "draining") detached.confirmedDraining = true;
      }
      // The native state read is serialized with suspension. An exact
      // available result has neither a usable old review nor an old suspension.
      if (result.state === "suspended" || result.state === "available")
        forgetDetached(binding, detached);
    }
    // A pending read is not a receipt. Keep the expected review ID for
    // the next check, without retaining a dispatchable confirmation.
    account.value =
      result.state === "pending" && prior?.reviewId
        ? { ...result, reviewId: prior.reviewId }
        : result;
    if (account.value.state !== "review")
      accountReads.set(row.subject, account.value);
    accountUnknown.value = "";
  } catch (e) {
    if (!valid()) return;
    if (prior?.state === "review" && expireAccountReview(prior)) return;
    // Preserve original receipt identity, never the ability to repeat an uncertain action.
    if (prior?.state === "review") {
      accountReads.set(row.subject, {
        ...row.target,
        runId: prior.runId,
        reviewId: prior.reviewId,
        state: "pending",
      });
    }
    account.value = prior;
    accountUnknown.value = row.subject;
    if (e instanceof APIError) report(e, origin);
  } finally {
    // If this view still owns the response, its ordinary read/receipt
    // handling above retains the outcome. Otherwise the detached proof stays.
    if (attempting && valid()) forgetDetached(binding, attempting);
    if (dispatchedAccount === controller) dispatchedAccount = null;
    if (accountController === controller) {
      accountController = null;
      accountBusy.value = false;
    }
  }
}
watch(
  baseHeld,
  (blocked) => {
    if (blocked) scopeName.value = "";
  },
  { flush: "sync" },
);
const pages = computed(() =>
  Math.max(1, Math.ceil((data.value?.services.length ?? 0) / 10)),
);
const rows = computed(
  () =>
    data.value?.services.slice((page.value - 1) * 10, page.value * 10) ?? [],
);
function sameOwner() {
  const c = props.currentContext();
  return alive && c.session === mounted.session && c.owner === mounted.owner;
}
function current(origin: FTPContext) {
  return (
    sameOwner() &&
    props.active &&
    allowed.value &&
    props.readStatus === "current" &&
    ftpContextSame(origin, props.currentContext())
  );
}
function publish() {
  if (!sameOwner()) return;
  if (!recoveryInvalid.value) {
    emit("recovery", { receipts: ftpCopy(evidence.value) });
    emit("receipts", evidence.value.map(ftpEvidenceKey));
  }
  emit(
    "mutation-state",
    busy.value ||
      accountBusy.value ||
      evidence.value.some((r) => r.state === "pending"),
    recoveryInvalid.value || evidence.value.some((r) => r.state === "unknown"),
    !!plan.value || reviewing.value,
  );
  emit("dirty", dirty.value);
}
watch([evidence, busy, plan, dirty, accountBusy, reviewing], publish, {
  deep: true,
  immediate: true,
});
function clearFile() {
  selectedFile = null;
  keySelected.value = false;
  if (file.value) file.value.value = "";
}
function clearPasswords() {
  for (const u of users.value) {
    u.password = "";
    u.show = false;
  }
}
function clearStages() {
  credentialStage.value = null;
  tlsStage.value = null;
  stagedUsers = [];
  clearFile();
}
const stopIfIdle = ref(false);
const idleRefused = ref(false);
function clearPlan() {
  stopIfIdle.value = false;
  idleRefused.value = false;
  plan.value = null;
  key = "";
  previewContext = null;
}
// Timers can be delayed in a background tab. Recheck the same absolute
// cutoffs at dispatch without invalidating an already submitted receipt.
function expireStale() {
  clearTimeout(expiry);
  const now = Date.now();
  let expired = false;
  if (
    credentialStage.value &&
    Date.parse(credentialStage.value.expires) <= now
  ) {
    credentialStage.value = null;
    stagedUsers = [];
    expired = true;
  }
  if (tlsStage.value && Date.parse(tlsStage.value.expires) <= now) {
    tlsStage.value = null;
    expired = true;
  }
  const review = plan.value;
  if (
    review &&
    (Date.parse(review.expires) <= now ||
      (review.operation === "ftp.start" && expired))
  ) {
    const origin = previewContext;
    clearPlan();
    retire(review, origin);
    expired = true;
  }
  if (expired && !evidence.value.length && !plan.value)
    notice.value = "expired";
  const next = Math.min(
    ...[credentialStage.value, tlsStage.value, plan.value].map((item) =>
      item ? Date.parse(item.expires) : Infinity,
    ),
  );
  if (Number.isFinite(next))
    expiry = setTimeout(
      expireStale,
      Math.min(125_000, Math.max(1, next - now)),
    );
}
watch([credentialStage, tlsStage, plan], expireStale);
function stagesReady() {
  expireStale();
  return !!credentialStage.value && !!tlsStage.value;
}
function retire(old: FTPReview | null, origin: FTPContext | null) {
  if (!old || !origin) return;
  void authenticationTransaction(
    () => props.request("ftp/cancel", { planId: old.id }),
    () =>
      sameOwner() &&
      origin.session === props.currentContext().session &&
      origin.owner === props.currentContext().owner,
  ).catch(() => {});
}
function invalidate(retireRemote = true) {
  if (replacement.value === "certificates") replacement.value = null;
  const old = plan.value,
    origin = previewContext;
  generation++;
  pendingCleanup?.();
  pendingCleanup = null;
  pending?.abort();
  pending = null;
  clearPlan();
  if (retireRemote) retire(old, origin);
}
watch(
  draft,
  () => {
    if (applyingSavedPolicy) return;
    invalidate();
    clearStages();
    error.value = null;
  },
  { deep: true, flush: "sync" },
);
function credentialEdited() {
  rowDirty.value = true;
  credentialStage.value = null;
  stagedUsers = [];
  credentialError.value = null;
  invalidate();
}
function sameSavedBinding(a: FTPRecord, b: FTPRecord) {
  return (
    a.name === b.name &&
    a.resourceId === b.resourceId &&
    a.ownerId === b.ownerId &&
    a.identityEpoch === b.identityEpoch
  );
}
function publicRecord(s: FTPRecord): FTPRecord {
  const {
    name,
    revision,
    enabled,
    phase,
    ownerId,
    identityEpoch,
    resourceId,
    subjects,
    limits,
    config,
    certificate,
    certificateSHA256,
    materialId,
    materialRevision,
    leafSHA256,
    digest,
  } = s;
  return ftpCopy({
    name,
    revision,
    enabled,
    phase,
    ownerId,
    identityEpoch,
    resourceId,
    subjects,
    limits,
    config,
    certificate,
    certificateSHA256,
    materialId,
    materialRevision,
    leafSHA256,
    digest,
  });
}
function report(e: unknown, origin: FTPContext) {
  error.value = "error";
  if (
    e instanceof APIError &&
    [
      "unauthorized",
      "account_session_invalid",
      "session_changed",
      "session_missing",
    ].includes(e.code) &&
    current(origin)
  )
    emit("unauthorized");
}
async function read() {
  if (
    accountBusy.value ||
    reviewing.value ||
    !sameOwner() ||
    !props.active ||
    !allowed.value ||
    reading.value ||
    busy.value ||
    checking.value
  )
    return;
  const origin = { ...props.currentContext() },
    epoch = generation;
  reading.value = true;
  fresh.value = false;
  error.value = null;
  const controller = new AbortController();
  pending = controller;
  try {
    const raw = await authenticationTransaction(
      () => props.request("ftp/status", undefined, controller.signal),
      () => current(origin) && generation === epoch,
    );
    if (!current(origin) || epoch !== generation) return;
    const status = decodeFTPStatus(raw);
    if (!status) throw Error("ftp_invalid");
    data.value = status;
    // Replacing the draft discards unsent edits. A refreshed row with
    // the same name and resource is not necessarily the policy selected.
    const pendingLoad = replacement.value;
    if (pendingLoad && typeof pendingLoad !== "string")
      replacement.value = loadCandidate(pendingLoad) ?? null;
    page.value = Math.min(page.value, pages.value);
    fresh.value = true;
    if (
      plan.value?.operation === "ftp.stop" &&
      !currentStop(plan.value.record)
    ) {
      clearPlan();
      notice.value = "stopChanged";
    } else if (plan.value && plan.value.version !== status.version) clearPlan();
    const previous = loaded.value;
    const saved = status.services.find(
      (s) => s.name === (previous?.name ?? draft.name),
    );
    const completed = completedStart;
    completedStart = null;
    // A credential edit is not a policy edit. Never carry the old saved
    // restrictions into a preview against a newer module revision.
    const changedPolicy =
      previous &&
      saved &&
      !completed &&
      JSON.stringify(ftpForm(previous)) !== JSON.stringify(ftpForm(saved));
    const policyEdited = JSON.stringify(draft) !== baseline;
    if (
      (previous && (!saved || !sameSavedBinding(previous, saved))) ||
      (changedPolicy && policyEdited) ||
      (completed && (!saved || !savedStartMatches(completed, saved)))
    ) {
      // The former selection is still the user's draft, not authority over
      // the new row. A later identical read must not adopt the replacement.
      loadedRetired.value = true;
      if (plan.value?.name === (previous?.name ?? draft.name)) clearPlan();
      clearPasswords();
      clearStages();
      if (notice.value === "staged") notice.value = null;
      return;
    }
    if (loadedRetired.value || !saved) return;
    if (previous || completed) {
      const subjectsChanged =
        !previous ||
        JSON.stringify(previous.subjects) !== JSON.stringify(saved.subjects);
      // The saved policy can remain byte-identical while another Start
      // ends this offline window. A subsequent Stop must not revive its
      // staged materials, selected key or unsubmitted Start approval.
      const windowChanged =
        previous &&
        !completed &&
        (previous.runtime !== saved.runtime ||
          previous.enabled !== saved.enabled);
      loaded.value = saved;
      if (changedPolicy || windowChanged) {
        clearStages();
        if (notice.value === "staged") notice.value = null;
        if (
          plan.value?.name === saved.name &&
          (changedPolicy || plan.value.operation === "ftp.start")
        )
          clearPlan();
      }
      if (previous && (changedPolicy || (!dirty.value && !plan.value))) {
        // The saved form is not a user edit. Keep the accepted read running.
        const policy = ftpForm(saved);
        applyingSavedPolicy = true;
        try {
          baseline = JSON.stringify(policy);
          Object.assign(draft, policy);
        } finally {
          applyingSavedPolicy = false;
        }
      }
      if (completed) {
        baseline = JSON.stringify(draft);
        rowDirty.value = false;
        notice.value = "success";
      }
      if (subjectsChanged) {
        clearStages();
        if (notice.value === "staged") notice.value = null;
        if (plan.value?.name === saved.name) clearPlan();
      }
      if (
        subjectsChanged ||
        windowChanged ||
        (!credentialStage.value && previous?.runtime !== saved.runtime)
      ) {
        clearPasswords();
        users.value = saved.subjects.map((u, i) => ({
          key: String(i),
          username: u.username,
          password: "",
          show: false,
        }));
      }
    }
  } catch (e) {
    if (current(origin) && epoch === generation) report(e, origin);
  } finally {
    if (pending === controller) pending = null;
    if (sameOwner() && epoch === generation) reading.value = false;
  }
}
function keyChanged(event: Event) {
  if (secretHeld.value) return;
  const input = event.target as HTMLInputElement;
  selectedFile = input.files?.[0] ?? null;
  input.value = "";
  keySelected.value = !!selectedFile;
  tlsStage.value = null;
  if (notice.value === "staged") notice.value = null;
  invalidate();
  error.value = null;
}
function focusField(id: string) {
  void nextTick(() => document.getElementById(id)?.focus());
}
async function stageCredentials() {
  if (secretHeld.value || portConflict.value || composing.value) return;
  credentialError.value = businessAuthUsersError(users.value);
  if (!credentialError.value) {
    const index = users.value.findIndex(
      (u) => u.username.toLowerCase() === "anonymous",
    );
    if (index >= 0) credentialError.value = { index, field: "username" };
  }
  if (credentialError.value) {
    error.value = "invalidCredentials";
    focusField(
      `ftp-${credentialError.value.field === "username" ? "user" : "password"}-${users.value[credentialError.value.index]?.key ?? "0"}`,
    );
    return;
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(draft.name)) {
    tried.value = true;
    error.value = "invalid";
    focusField("ftp-name");
    return;
  }
  invalidate();
  const origin = { ...props.currentContext() },
    epoch = generation;
  let body: {
    name: string;
    users: { username: string; password: string }[];
  } | null = {
    name: draft.name,
    users: users.value.map((u) => ({
      username: u.username,
      password: u.password,
    })),
  };
  const names = body.users.map((u) => u.username);
  const cleanup = () => {
    if (body) for (const u of body.users) u.password = "";
    body = null;
  };
  pendingCleanup = cleanup;
  staging.value = true;
  clearPasswords();
  const controller = new AbortController();
  pending = controller;
  busy.value = true;
  error.value = null;
  try {
    const raw = await authenticationTransaction(
      () => {
        if (!body) throw Error("ftp_cancelled");
        const b = body;
        // Keep our cleanup handle until cancellation or final settlement.
        // The strict adapter synchronously snapshots JSON before its first await.
        return props.request("ftp/stage-credentials", b, controller.signal);
      },
      () =>
        current(origin) && epoch === generation && !controller.signal.aborted,
    );
    if (!current(origin) || epoch !== generation) return;
    const stage = decodeFTPStage(raw);
    if (!stage) throw Error("ftp_invalid");
    credentialStage.value = stage;
    stagedUsers = names;
    notice.value = "staged";
  } catch (e) {
    if (current(origin) && epoch === generation) report(e, origin);
  } finally {
    cleanup();
    if (pendingCleanup === cleanup) pendingCleanup = null;
    if (pending === controller) pending = null;
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      staging.value = false;
    }
  }
}
async function stageTLS() {
  if (secretHeld.value || portConflict.value || !selectedFile) return;
  if (!secure()) {
    error.value = "insecure";
    return;
  }
  const selected = selectedFile;
  clearFile();
  if (selected.size < 1 || selected.size > 4096) {
    error.value = "invalid";
    focusField("ftp-key");
    return;
  }
  const cert = certificates.value.find((s) => s.name === draft.certificate);
  if (!cert) {
    error.value = "invalid";
    focusField("ftp-certificate");
    return;
  }
  invalidate();
  const origin = { ...props.currentContext() },
    epoch = generation,
    name = draft.name,
    certificate = draft.certificate;
  busy.value = true;
  error.value = null;
  let bytes: Uint8Array | undefined,
    keyPEM = "";
  const controller = new AbortController();
  pending = controller;
  const cleanup = () => {
    bytes?.fill(0);
    keyPEM = "";
  };
  pendingCleanup = cleanup;
  staging.value = true;
  try {
    bytes = new Uint8Array(await selected.arrayBuffer());
    if (!current(origin) || epoch !== generation) return;
    if (bytes.length !== selected.size || bytes.length > 4096)
      throw Error("ftp_invalid");
    keyPEM = ftpDecodeKey(bytes);
    const raw = await authenticationTransaction(
      () =>
        props.request(
          "ftp/stage-tls",
          { name, certificate, version: origin.version, keyPEM },
          controller.signal,
        ),
      () =>
        current(origin) && epoch === generation && !controller.signal.aborted,
    );
    if (!current(origin) || epoch !== generation) return;
    const stage = decodeFTPStage(raw, true);
    if (!stage || !("fingerprint" in stage)) throw Error("ftp_invalid");
    tlsStage.value = stage;
    notice.value = "staged";
  } catch (e) {
    if (current(origin) && epoch === generation) report(e, origin);
  } finally {
    cleanup();
    if (pendingCleanup === cleanup) pendingCleanup = null;
    if (epoch === generation) clearFile();
    if (pending === controller) pending = null;
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      staging.value = false;
    }
  }
}
function cancelStaging() {
  if (!busy.value || !staging.value || !pending || evidence.value.length)
    return;
  invalidate();
  clearPasswords();
  clearStages();
  busy.value = false;
  staging.value = false;
  notice.value = null;
}
function add() {
  if (secretHeld.value || loaded.value || users.value.length >= 8) return;
  credentialEdited();
  const id = String(++sequence);
  users.value.push({ key: id, username: "", password: "", show: false });
  focusField("ftp-user-" + id);
}
function remove(id: string) {
  if (secretHeld.value || loaded.value || users.value.length <= 1) return;
  credentialEdited();
  const index = users.value.findIndex((u) => u.key === id),
    old = users.value[index];
  if (old) {
    old.username = old.password = "";
    old.show = false;
  }
  users.value.splice(index, 1);
  focusField(
    "ftp-user-" + users.value[Math.min(index, users.value.length - 1)]!.key,
  );
}
let focusLease: {
  origin: FTPContext;
  review: HTMLElement;
  launcher: string;
  ready: boolean;
} | null = null;
function focusChanged(event: FocusEvent) {
  if (
    focusLease &&
    event.target !== document.body &&
    !focusLease.review.contains(event.target as Node)
  )
    focusLease = null;
}
function captureFocus(origin: FTPContext) {
  const review = document.getElementById("ftp-review");
  focusLease = review?.contains(document.activeElement)
    ? { origin: { ...origin }, review, launcher, ready: false }
    : null;
}
async function restoreFocus() {
  const lease = focusLease;
  await nextTick();
  if (
    !lease ||
    lease !== focusLease ||
    !lease.ready ||
    !current(lease.origin) ||
    busy.value ||
    reading.value ||
    checking.value ||
    evidence.value.length ||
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
  for (const id of [lease.launcher, "ftp-new", "ftp-prepare"]) {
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
function stopEligible(service: FTPService) {
  return (
    service.phase !== "initializing" &&
    (service.enabled || service.runtime !== "stopped")
  );
}
function stopNotice(service: FTPService): FTPMessageKey | null {
  if (
    evidence.value.some(
      (r) =>
        r.operation === "ftp.stop" &&
        r.name === service.name &&
        r.resourceId === service.resourceId &&
        r.actor === service.ownerId,
    )
  )
    return "stopUnconfirmed";
  const last = result.value;
  return !fresh.value &&
    last?.operation === "ftp.stop" &&
    last.service === service.name
    ? "stale"
    : null;
}
function currentStop(service: FTPRecord) {
  const current = data.value?.services.find(
    (item) => item.name === service.name,
  );
  return (
    !!current &&
    stopEligible(current) &&
    JSON.stringify(publicRecord(current)) ===
      JSON.stringify(publicRecord(service))
  );
}
async function preview(stop?: FTPService) {
  if (held.value || plan.value || composing.value || !data.value) return;
  // A retained row action must not preview a different share by the same name.
  if (stop && !currentStop(stop)) return;
  if (!stop) {
    if (loadedRetired.value) return;
    tried.value = true;
    const invalid = ftpField(draft, restartSource.value);
    if (invalid) {
      error.value = "invalid";
      focusField("ftp-" + invalid);
      return;
    }
    if (live.value || !!conflicting.value || !stagesReady()) {
      if (notice.value !== "expired") error.value = "invalidCredentials";
      return;
    }
  }
  invalidate();
  const origin = { ...props.currentContext() },
    epoch = generation,
    existing = stop
      ? publicRecord(stop)
      : loaded.value
        ? publicRecord(loaded.value)
        : null;
  const request = stop
    ? undefined
    : ftpPayload(
        draft,
        data.value.version,
        credentialStage.value!.id,
        tlsStage.value!.id,
        restartSource.value,
      );
  const certificate = certificates.value.find(
    (s) => s.name === request?.certificate,
  );
  const expected = {
    context: origin,
    existing,
    request,
    certificateSHA256: certificate?.certificateSHA256,
    leafSHA256: tlsStage.value?.fingerprint,
    usernames: [...stagedUsers],
  };
  launcher = stop ? "ftp-stop-" + stop.name : "ftp-prepare";
  busy.value = true;
  error.value = null;
  notice.value = null;
  try {
    const raw = await authenticationTransaction(
      async () => {
        if (!stop && !stagesReady()) return;
        return props.request(
          stop ? "ftp/stop-preview" : "ftp/preview",
          stop ? { name: stop.name, version: data.value!.version } : request,
        );
      },
      () =>
        current(origin) && generation === epoch && (!stop || currentStop(stop)),
    );
    if (!current(origin) || epoch !== generation) return;
    if (!stop && !stagesReady()) return;
    const review = decodeFTPReview(raw, expected);
    if (!review || review.version !== data.value?.version)
      throw Error("ftp_invalid");
    plan.value = review;
    previewContext = origin;
    key = crypto.randomUUID();
    await nextTick();
    if (current(origin)) document.getElementById("ftp-review")?.focus();
  } catch (e) {
    if (current(origin) && epoch === generation) report(e, origin);
  } finally {
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      staging.value = false;
    }
  }
}
function pin(r: FTPReceipt, raw: unknown) {
  const j = ftpReceiptJob(r, raw);
  if (!j) return null;
  r.jobId = j.id;
  r.jobAt = j.at;
  r.state = j.status === "unknown" ? "unknown" : "pending";
  publish();
  return j;
}
// Only the fresh owner-bound receipt endpoint may release original evidence.
function accept(r: FTPReceipt, raw: unknown) {
  const j = pin(r, raw);
  if (!j) return false;
  if (j.status !== "succeeded" && j.status !== "failed") {
    r.state = j.status === "running" ? "pending" : "unknown";
    publish();
    return true;
  }
  result.value = j;
  settledPlans.add(r.planId);
  const started = j.status === "succeeded" && j.operation === "ftp.start";
  if (r.planId === localStartId) {
    localStartId = "";
    if (started) completedStart = r;
  }
  evidence.value = evidence.value.filter((x) => x.planId !== r.planId);
  emit("settled", ftpEvidenceKey(r), ftpCopy(j));
  notice.value = started
    ? null
    : j.status === "succeeded"
      ? "success"
      : "failed";
  fresh.value = false;
  clearStages();
  if (focusLease) focusLease.ready = true;
  publish();
  emit("refresh");
  return true;
}
function idleSnapshot(raw: unknown, review: FTPReview) {
  const status = decodeFTPStatus(raw);
  const row = status?.services.find((s) => s.name === review.name);
  return (
    status?.version === review.version &&
    row?.runtime === "listening" &&
    JSON.stringify(publicRecord(row)) === JSON.stringify(review.record) &&
    row.occupancy?.controlConnections === 0 &&
    row.occupancy.passivePortsReserved === 0
  );
}
async function execute() {
  expireStale();
  const review = plan.value,
    origin = previewContext ? { ...previewContext } : null,
    executionKey = key;
  if (
    !review ||
    !origin ||
    held.value ||
    !current(origin) ||
    Date.parse(review.expires) <= Date.now() ||
    !executionKey ||
    composing.value
  )
    return;
  const guarded = review.operation === "ftp.stop" && stopIfIdle.value;
  idleRefused.value = false;
  captureFocus(origin);
  busy.value = true;
  const controller = new AbortController();
  pending = controller;
  let verified = false;
  let submitted = false,
    original: FTPReceipt | null = null;
  const epoch = generation;
  error.value = null;
  try {
    await authenticationTransaction(
      async () => {
        if (!current(origin) || generation !== epoch)
          throw Error("ftp_cancelled");
        expireStale();
        if (
          plan.value !== review ||
          controller.signal.aborted ||
          props.blocked ||
          props.state.writeBlocked ||
          evidence.value.length ||
          recoveryInvalid.value
        )
          return;
        if (guarded) {
          // Sample inside the same owner transaction, after any queue wait.
          // This is not a server-side lock against newly arriving clients.
          const snapshot = await props.request(
            "ftp/status",
            undefined,
            controller.signal,
          );
          if (
            !current(origin) ||
            generation !== epoch ||
            controller.signal.aborted ||
            plan.value !== review ||
            !stopIfIdle.value ||
            props.blocked ||
            props.state.writeBlocked ||
            evidence.value.length ||
            recoveryInvalid.value ||
            Date.parse(review.expires) <= Date.now()
          )
            return;
          if (!idleSnapshot(snapshot, review)) {
            idleRefused.value = true;
            return;
          }
        }
        original = ftpReceipt(review, origin);
        if (review.operation === "ftp.start") localStartId = review.id;
        evidence.value.push(original);
        clearPlan();
        publish();
        submitted = true;
        const raw = await props.request(
          "ftp/execute",
          {
            planId: review.id,
            digest: review.digest,
            key: executionKey,
            confirm: true,
          },
          controller.signal,
        );
        if (!current(origin) || generation !== epoch) return;
        verified = !!pin(original, raw);
        if (!verified) throw Error("ftp_invalid");
      },
      () => current(origin) && generation === epoch,
    );
  } catch (e) {
    if (current(origin) && generation === epoch) {
      if (guarded && !submitted) idleRefused.value = true;
      report(e, origin);
    }
  } finally {
    if (pending === controller) pending = null;
    if (
      submitted &&
      !verified &&
      original &&
      evidence.value.some((r) => r.planId === review.id)
    ) {
      const r = evidence.value.find((r) => r.planId === review.id)!;
      r.state = "unknown";
    }
    if (sameOwner()) publish();
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      publish();
      if (
        verified &&
        original &&
        evidence.value.some((r) => r.planId === review.id) &&
        current(origin)
      ) {
        await check(original);
      } else if (!evidence.value.length && props.active) {
        await read();
        void restoreFocus();
      }
    }
  }
}
async function check(r: FTPReceipt) {
  if (
    !sameOwner() ||
    !props.active ||
    !allowed.value ||
    props.readStatus !== "current" ||
    busy.value ||
    checking.value ||
    r.ownerStamp !== props.currentContext().owner
  )
    return;
  const origin = { ...props.currentContext() },
    epoch = generation;
  checking.value = true;
  const controller = new AbortController();
  pending = controller;
  error.value = null;
  try {
    const raw = await authenticationTransaction(
      () =>
        props.request(
          "ftp/receipt",
          { planId: r.planId, digest: r.digest },
          controller.signal,
        ),
      () => current(origin) && generation === epoch,
    );
    if (!current(origin) || epoch !== generation) return;
    if (!accept(r, raw)) throw Error("ftp_invalid");
  } catch (e) {
    if (current(origin) && epoch === generation) {
      r.state = "unknown";
      publish();
      report(e, origin);
    }
  } finally {
    if (pending === controller) pending = null;
    if (sameOwner() && epoch === generation) {
      checking.value = false;
      publish();
      if (!evidence.value.length) {
        await read();
        void restoreFocus();
      }
    }
  }
}
async function cancelReview() {
  const review = plan.value,
    origin = previewContext ? { ...previewContext } : null;
  if (!review || !origin || busy.value || !current(origin)) return;
  captureFocus(origin);
  clearPlan();
  clearStages();
  if (focusLease) focusLease.ready = true;
  busy.value = true;
  const epoch = generation;
  try {
    const raw = await authenticationTransaction(
      () => props.request("ftp/cancel", { planId: review.id }),
      () => current(origin) && generation === epoch,
    );
    if (!current(origin) || epoch !== generation) return;
    if (
      !raw ||
      typeof raw !== "object" ||
      Array.isArray(raw) ||
      Object.keys(raw).length !== 1 ||
      (raw as { cancelled?: unknown }).cancelled !== true
    )
      throw Error("ftp_invalid");
  } catch (e) {
    if (current(origin) && epoch === generation) report(e, origin);
  } finally {
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      void restoreFocus();
    }
  }
}
function loadCandidate(target: FTPService) {
  const row = data.value?.services.find((s) => sameSavedBinding(s, target));
  return row &&
    row.phase !== "initializing" &&
    JSON.stringify(publicRecord(row)) === JSON.stringify(publicRecord(target))
    ? row
    : undefined;
}
function openCertificates(discard = false) {
  if (held.value || plan.value || composing.value) return;
  if (discard && replacement.value !== "certificates") return;
  if (dirty.value && !discard) {
    replacement.value = "certificates";
    focusField("ftp-keep");
    return;
  }
  // Never carry an unsaved FTP mutation into the certificate editor.
  // Use the same local reset as New; no server mutation or receipt reset.
  if (discard) adopt("new", false);
  if (dirty.value) return;
  emit("dirty", false);
  emit("open-certificates");
}
function replace(target: FTPService | "new") {
  if (held.value || plan.value) return;
  if (target !== "new" && !loadCandidate(target)) return;
  if (dirty.value) {
    replacement.value = target;
    focusField("ftp-keep");
    return;
  }
  adopt(target);
}
function adopt(target: FTPService | "new", focus = true) {
  if (held.value || plan.value) return;
  const selected = target === "new" ? null : loadCandidate(target);
  if (selected === undefined) {
    replacement.value = null;
    return;
  }
  invalidate();
  clearPasswords();
  clearStages();
  replacement.value = null;
  loaded.value = selected;
  loadedRetired.value = false;
  Object.assign(draft, ftpForm(loaded.value ?? undefined));
  users.value = loaded.value
    ? loaded.value.subjects.map((s, i) => ({
        key: String(i),
        username: s.username,
        password: "",
        show: false,
      }))
    : [{ key: String(++sequence), username: "", password: "", show: false }];
  baseline = JSON.stringify(draft);
  rowDirty.value = false;
  tried.value = false;
  credentialError.value = null;
  error.value = null;
  notice.value = null;
  if (focus) focusField("ftp-name");
}
watch(
  [
    () => props.active,
    () => props.blocked,
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.currentContext().session,
    () => props.currentContext().owner,
    () => props.currentContext().identity,
    () => props.currentContext().version,
    () => props.currentContext().active,
    () => props.currentContext().current,
    () => props.currentContext().allowed,
    () => props.currentContext().blocked,
  ],
  () => {
    invalidate();
    clearPasswords();
    clearStages();
    focusLease = null;
    if (notice.value === "expired" || notice.value === "staged")
      notice.value = null;
    replacement.value = null;
    fresh.value = false;
    busy.value = reading.value = checking.value = staging.value = false;
    for (const r of evidence.value) r.state = "unknown";
    publish();
    if (props.active && sameOwner()) void read();
  },
  { flush: "sync" },
);
watch(
  () => props.recovery,
  (v) => {
    const r = restoreFTPRecovery(v);
    if (r === null || r.some((e) => e.ownerStamp !== mounted.owner)) {
      recoveryInvalid.value = true;
      return;
    }
    for (const item of r) {
      if (settledPlans.has(item.planId)) continue;
      const old = evidence.value.find((e) => e.planId === item.planId);
      if (
        old &&
        (!ftpEvidenceSame(ftpEvidenceKey(old), ftpEvidenceKey(item)) ||
          old.actor !== item.actor ||
          old.name !== item.name ||
          old.resourceId !== item.resourceId ||
          old.recordDigest !== item.recordDigest ||
          (old.jobId && item.jobId && old.jobId !== item.jobId) ||
          (old.jobAt && item.jobAt && old.jobAt !== item.jobAt))
      ) {
        recoveryInvalid.value = true;
        continue;
      }
      if (!old) evidence.value.push({ ...item, state: "unknown" });
    }
  },
  { deep: true },
);
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  void read();
});
onUnmounted(() => {
  clearTimeout(expiry);
  invalidate();
  clearPasswords();
  clearStages();
  publish();
  alive = false;
  focusLease = null;
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <section
    class="surface"
    aria-labelledby="ftp-title"
    @compositionstart="composing = true"
    @compositionend="composing = false"
  >
    <h2 id="ftp-title">{{ t("title") }}</h2>
    <p data-orb-avoid>{{ t("help") }}</p>
    <p class="muted">{{ t("boundary") }}</p>
    <p class="muted" data-orb-avoid>{{ t("lifecycle") }}</p>
    <p class="muted">{{ t("limits") }}</p>
    <p v-if="!allowed">{{ t("denied") }}</p>
    <p v-else-if="held" class="muted">{{ t("blocked") }}</p>
    <p v-if="!fresh && data" class="danger">{{ t("stale") }}</p>
    <p v-if="reading" role="status">{{ t("reading") }}</p>
    <p v-if="loadedRetired" id="ftp-reselect-saved" class="danger" role="alert">
      {{ t("reselectSaved") }}
    </p>
    <p v-if="error" id="ftp-error" class="danger" role="alert">
      {{ t(error) }}
    </p>
    <p v-if="notice" role="status">{{ t(notice) }}</p>
    <div class="actions">
      <button
        id="ftp-refresh"
        :disabled="
          !allowed ||
          !active ||
          reading ||
          busy ||
          checking ||
          accountBusy ||
          reviewing
        "
        @click="read"
      >
        {{ t("refresh") }}</button
      ><button id="ftp-new" :disabled="held || !!plan" @click="replace('new')">
        {{ t("new") }}
      </button>
    </div>
    <section v-if="replacement" class="surface">
      <p>
        {{
          t(
            replacement === "certificates"
              ? "discardForCertificates"
              : "replaceHelp",
          )
        }}
      </p>
      <div class="actions">
        <button id="ftp-keep" @click="replacement = null">
          {{ t("keep") }}</button
        ><button
          v-if="replacement === 'certificates'"
          id="ftp-discard-for-certificates"
          :disabled="held || !!plan || composing"
          @click="openCertificates(true)"
        >
          {{ t("discardAndOpen") }}
        </button>
        <button
          v-else
          :disabled="held || !!plan"
          @click="replacement && adopt(replacement)"
        >
          {{ t("replace") }}
        </button>
      </div>
    </section>
    <form novalidate @submit.prevent="!composing && preview()">
      <fieldset :disabled="editingHeld">
        <legend>{{ t("policy") }}</legend>
        <label for="ftp-name"
          >{{ t("name")
          }}<input
            id="ftp-name"
            v-model="draft.name"
            :readonly="!!loaded"
            :aria-invalid="field === 'name'"
            aria-describedby="ftp-policy-help ftp-error"
            autocomplete="off"
            maxlength="48"
        /></label>
        <template
          v-for="item in [
            'listen',
            'passiveFirst',
            'passiveLast',
            'maxSessions',
            'idleSeconds',
            'transferSeconds',
            'sessionSeconds',
          ] as const"
          :key="item"
          ><label :for="'ftp-' + item"
            >{{
              {
                listen: "ControlListen (IP:port)",
                passiveFirst: "PassiveFirst",
                passiveLast: "PassiveLast",
                maxSessions: "MaxSessions",
                idleSeconds: "IdleTimeout (s)",
                transferSeconds: "TransferTimeout (s)",
                sessionSeconds: "SessionTimeout (s)",
              }[item]
            }}<input
              :id="'ftp-' + item"
              v-model="draft[item]"
              :aria-invalid="
                field === item || (item === 'listen' && portConflict)
              "
              aria-describedby="ftp-policy-help ftp-error"
              autocomplete="off"
              inputmode="text" /></label
        ></template>
        <label for="ftp-cidrs"
          >AllowedClients (CIDR)<textarea
            id="ftp-cidrs"
            class="resize-none"
            v-model="draft.cidrs"
            rows="3"
            :aria-invalid="field === 'cidrs'"
            aria-describedby="ftp-policy-help ftp-error"
            spellcheck="false"
          />
        </label>
        <label for="ftp-implicit"
          ><input
            id="ftp-implicit"
            v-model="draft.implicit"
            type="checkbox"
          />ImplicitTLS</label
        >
        <label for="ftp-certificate"
          >{{ t("certificate")
          }}<select
            id="ftp-certificate"
            v-model="draft.certificate"
            :aria-invalid="field === 'certificate'"
            aria-describedby="ftp-error"
          >
            <option value="">—</option>
            <option v-for="c in certificates" :key="c.name" :value="c.name">
              {{ c.name }}
            </option>
          </select></label
        >
      </fieldset>
      <p
        id="ftp-policy-help"
        :class="portConflict ? 'danger' : 'muted'"
        aria-live="polite"
      >
        {{ t(portConflict ? "portConflict" : "budgetHelp") }}
      </p>
      <p
        v-if="!certificates.length && !loaded"
        id="ftp-first-certificate"
        role="status"
      >
        {{ t("firstCertificate") }}
      </p>
      <button
        type="button"
        :disabled="held || !!plan || composing"
        @click="openCertificates()"
      >
        {{ t("openCertificates") }}
      </button>
      <p
        v-if="loaded?.runtime === 'restart_locked' && !stopNotice(loaded)"
        data-orb-avoid
      >
        {{ t("restartLocked") }}
      </p>
      <p v-if="loaded?.phase === 'initializing'" class="danger" role="alert">
        {{ t("initializationUnknown") }}
      </p>
      <p v-if="conflicting && !held && !loaded" role="status">
        {{ t("saved") }}: <bdi>{{ conflicting.name }}</bdi>
        <button
          v-if="conflicting.phase === 'ready'"
          id="ftp-load-existing"
          type="button"
          :disabled="!!plan"
          @click="conflicting && replace(conflicting)"
        >
          {{ t("load") }}
        </button>
        <span v-else>{{
          t(
            conflicting.runtime === "starting"
              ? "pending"
              : "initializationUnknown",
          )
        }}</span>
      </p>
      <p v-if="!secure()" class="danger">{{ t("insecure") }}</p>
      <fieldset :disabled="secretHeld">
        <legend>{{ t("users") }}</legend>
        <p id="ftp-users-help" class="muted" data-orb-avoid>
          {{ t("stageHelp") }}
        </p>
        <div v-for="(u, index) in users" :key="u.key" class="business-auth-row">
          <label :for="'ftp-user-' + u.key"
            >{{ t("user") }} {{ index + 1
            }}<input
              :id="'ftp-user-' + u.key"
              v-model="u.username"
              :readonly="!!loaded"
              autocomplete="off"
              :aria-invalid="
                credentialError?.index === index &&
                credentialError.field === 'username'
              "
              aria-describedby="ftp-users-help ftp-error"
              @input="credentialEdited"
          /></label>
          <label :for="'ftp-password-' + u.key"
            >{{ t("password") }} {{ index + 1
            }}<input
              :id="'ftp-password-' + u.key"
              v-model="u.password"
              :type="u.show ? 'text' : 'password'"
              autocomplete="new-password"
              :aria-invalid="
                credentialError?.index === index &&
                credentialError.field === 'password'
              "
              aria-describedby="ftp-users-help ftp-error"
              @input="credentialEdited"
          /></label>
          <div class="actions">
            <button
              type="button"
              :aria-pressed="u.show"
              @click="u.show = !u.show"
            >
              {{ t(u.show ? "hide" : "show") }}</button
            ><button
              type="button"
              :disabled="!!loaded || users.length <= 1"
              @click="remove(u.key)"
            >
              {{ t("remove") }}
            </button>
          </div>
        </div>
        <div class="actions">
          <button
            type="button"
            :disabled="!!loaded || users.length >= 8"
            @click="add"
          >
            {{ t("add") }}</button
          ><button
            id="ftp-credentials"
            type="button"
            :disabled="portConflict"
            @click="stageCredentials"
          >
            {{ t("stageUsers") }}
          </button>
        </div>
        <p v-if="credentialStage" class="muted">{{ t("staged") }}</p>
        <label for="ftp-key"
          >{{ t("key")
          }}<input
            id="ftp-key"
            ref="file"
            type="file"
            accept=".pem"
            aria-describedby="ftp-key-help ftp-error"
            @change="keyChanged"
        /></label>
        <p id="ftp-key-help" class="muted">{{ t("keyHelp") }}</p>
        <p v-if="keySelected" role="status">{{ t("keySelected") }}</p>
        <button
          id="ftp-tls-stage"
          type="button"
          :disabled="portConflict || !keySelected"
          @click="stageTLS"
        >
          {{ t("stageKey") }}
        </button>
        <p v-if="tlsStage" class="muted">{{ t("staged") }}</p>
      </fieldset>
      <button
        v-if="busy && staging && pending && evidence.length === 0"
        id="ftp-stage-cancel"
        type="button"
        @click="cancelStaging"
      >
        {{ t("cancelPending") }}
      </button>
      <div class="actions">
        <button
          id="ftp-prepare"
          class="primary"
          type="submit"
          :disabled="
            held ||
            !!plan ||
            live ||
            loadedRetired ||
            !!conflicting ||
            !credentialStage ||
            !tlsStage
          "
        >
          {{ t("prepare") }}
        </button>
      </div>
    </form>
    <ApprovalReview
      v-if="plan"
      review-id="ftp-review"
      :locale="locale"
      :busy="busy || !active || blocked || !fresh"
      :uncertain="false"
      :expires="plan.expires"
      :version="plan.configVersion"
      :identity-version="plan.identityVersion"
      @execute="execute"
      @cancel="cancelReview"
      ><template #impact
        ><p data-orb-avoid>
          {{ t(plan.operation === "ftp.stop" ? "stopImpact" : "approve") }}
        </p>
        <template v-if="plan.operation === 'ftp.stop'">
          <label for="ftp-stop-if-idle">
            <input
              id="ftp-stop-if-idle"
              v-model="stopIfIdle"
              type="checkbox"
              :disabled="held"
              aria-describedby="ftp-stop-idle-help"
              @change="idleRefused = false"
            />
            {{ t("stopIfIdle") }}
          </label>
          <p id="ftp-stop-idle-help" class="muted">{{ t("idleHelp") }}</p>
          <p v-if="idleRefused" id="ftp-stop-idle-refused" role="alert">
            {{ t("idleRefused") }}
          </p>
        </template></template
      ><template #diff
        ><h3>{{ t("review") }}</h3>
        <pre class="technical-wrap">{{
          JSON.stringify(plan.record, null, 2)
        }}</pre>
        <p class="technical-wrap">
          {{ plan.id }} · SHA-256 {{ plan.digest }}
        </p></template
      ></ApprovalReview
    >
    <section v-for="r in evidence" :key="r.planId" class="surface">
      <p :class="r.state === 'unknown' ? 'danger' : 'muted'" role="status">
        {{ t(r.state === "pending" ? "pending" : "unknown") }}
      </p>
      <p class="technical-wrap">
        {{ r.name }} · {{ r.operation }} · {{ r.planId }} · SHA-256
        {{ r.digest }}
      </p>
      <button
        :id="'ftp-check-' + r.planId"
        :disabled="
          !active || !allowed || busy || checking || readStatus !== 'current'
        "
        @click="check(r)"
      >
        {{ t("check") }}
      </button>
    </section>
    <p v-if="recoveryInvalid" class="danger" role="alert">{{ t("unknown") }}</p>
    <section>
      <h3>{{ t("saved") }}</h3>
      <div v-if="!baseHeld && scopeUsers.length">
        <label for="ftp-subject-scope">{{ t("scope") }}</label>
        <select
          id="ftp-subject-scope"
          v-model="scopeName"
          :disabled="accountBusy || reviewing || !!plan"
        >
          <option value="">{{ t("chooseSubject") }}</option>
          <option v-for="name in scopeUsers" :key="name" :value="name">
            {{ JSON.stringify(name) }}
          </option>
        </select>
        <template v-if="bindings.length">
          <p class="muted">{{ t("scopeHelp") }}</p>
          <ul aria-live="polite">
            <li
              v-for="row in bindings"
              :key="row.subject"
              class="technical-wrap ftp-scope-row"
            >
              <strong>{{ row.name }} · {{ row.runtime }}</strong>
              <div>
                <code>{{ row.resource }} / {{ row.subject }}</code>
              </div>
              <span v-if="row.others.length"
                >{{ t("alsoStops") }}: {{ row.others.join(", ") }}</span
              >
              <div v-if="row.live && !plan">
                <button
                  :id="'ftp-account-state-' + row.name"
                  :disabled="accountBusy || reviewing"
                  @click="accountCall(row, 'state')"
                >
                  {{ t("accountRead") }}
                </button>
                <p
                  v-if="
                    accountUnknown === row.subject ||
                    (detachedSuspensions.has(accountBinding(row)) &&
                      account?.subjectId !== row.subject)
                  "
                  :id="'ftp-account-unknown-' + row.name"
                  role="alert"
                >
                  {{ t("accountUnknown") }}
                </p>
                <template
                  v-for="item in !accountUnknown &&
                  account?.subjectId === row.subject
                    ? [account]
                    : []"
                  :key="item.reviewId ?? item.runId"
                >
                  <button
                    v-if="item.state === 'available'"
                    :id="'ftp-account-preview-' + row.name"
                    :disabled="accountBusy"
                    @click="accountCall(row, 'preview', item)"
                  >
                    {{ t("accountPreview") }}
                  </button>
                  <div v-else-if="item.state === 'review'">
                    <p>
                      <strong
                        >{{ JSON.stringify(item.username) }} ·
                        {{ item.name }}</strong
                      >
                      {{ t("accountImpact") }}
                    </p>
                    <button
                      :id="'ftp-account-cancel-' + row.name"
                      :disabled="accountBusy"
                      @click="accountCall(row, 'cancel', item)"
                    >
                      {{ t("accountCancel") }}
                    </button>
                    <button
                      :id="'ftp-account-suspend-' + row.name"
                      :disabled="accountBusy"
                      @click="accountCall(row, 'suspend', item)"
                    >
                      {{ t("accountConfirm") }}
                    </button>
                  </div>
                  <p v-else :id="'ftp-account-' + item.state + '-' + row.name">
                    {{
                      t(
                        item.state === "pending"
                          ? "accountPending"
                          : item.state === "draining"
                            ? "accountDraining"
                            : "accountSuspended",
                      )
                    }}
                  </p>
                </template>
              </div>
            </li>
          </ul>
        </template>
      </div>
      <p v-if="!data?.services.length">{{ t("empty") }}</p>
      <div v-else class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("name") }}</th>
              <th>{{ t("enabled") }}</th>
              <th>{{ t("runtime") }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in rows" :key="s.name">
              <td class="technical-wrap">{{ s.name }}</td>
              <td v-if="stopNotice(s)" colspan="2">
                <span role="status">{{ t(stopNotice(s) ?? "stale") }}</span>
              </td>
              <td v-else>{{ String(s.enabled) }}</td>
              <td v-if="!stopNotice(s)" class="technical-wrap">
                {{ s.runtime }}
                <div v-if="fresh && s.occupancy" class="caption">
                  <dl>
                    <dt>{{ t("controlOccupancy") }}</dt>
                    <dd>
                      {{ s.occupancy.controlConnections }} /
                      {{ s.config.MaxSessions }}
                    </dd>
                    <dt>{{ t("passiveOccupancy") }}</dt>
                    <dd>
                      {{ s.occupancy.passivePortsReserved }} /
                      {{ s.config.PassiveLast - s.config.PassiveFirst + 1 }}
                    </dd>
                  </dl>
                  <p>{{ t("occupancyScope") }}</p>
                </div>
                <p v-if="s.runtime === 'restart_locked'">
                  {{ t("restartLocked") }}
                </p>
                <p v-if="s.phase === 'initializing'">
                  {{
                    t(
                      s.runtime === "starting"
                        ? "pending"
                        : "initializationUnknown",
                    )
                  }}
                </p>
              </td>
              <td>
                <div class="actions">
                  <button
                    :id="'ftp-load-' + s.name"
                    :disabled="held || !!plan || s.phase === 'initializing'"
                    @click="replace(s)"
                  >
                    {{ t("load") }}</button
                  ><button
                    :id="'ftp-stop-' + s.name"
                    :disabled="held || !!plan || !stopEligible(s)"
                    @click="preview(s)"
                  >
                    {{ t("stop") }}
                  </button>
                </div>
                <details v-if="!stopNotice(s)" class="service-published">
                  <summary>{{ t("policy") }}</summary>
                  <pre class="technical-wrap">{{ displayedPolicy(s) }}</pre>
                </details>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="pages > 1" class="inventory-pagination actions">
        <button :disabled="page <= 1" @click="page--">
          {{ t("previous") }}</button
        ><span>{{ t("page") }} {{ page }} / {{ pages }}</span
        ><button :disabled="page >= pages" @click="page++">
          {{ t("next") }}
        </button>
      </div>
    </section>
  </section>
</template>
