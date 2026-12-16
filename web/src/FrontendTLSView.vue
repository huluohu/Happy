<script setup lang="ts">
import { renewalGrantCopy } from "./frontend-renewal-grant-copy";
import {
  computed,
  ref,
  shallowReactive,
  reactive,
  watch,
  onMounted,
  onUnmounted,
  nextTick,
} from "vue";
import {
  api,
  APIError,
  authenticationTransaction,
  type State,
  type Job,
} from "./api";
import {
  FrontendTLSApproval,
  listenerGroups,
  frontendTLSSetEntries,
  frontendHTTPHosts,
  frontendTLSRawDomainDraft,
  frontendListenerHosts,
  type FrontendTLSDraft,
  type FrontendTLSState,
  type FrontendTLSItem,
  type FrontendPairRenewal,
  type FrontendGrantReadback,
  type FrontendTLSPlan,
  type FrontendTLSRecovery,
} from "./frontend-tls-model";
import { ReadEpoch } from "./request-gate";
import ApprovalReview from "./ApprovalReview.vue";
import ComposePairMapping from "./ComposePairMapping.vue";
import ComposePairGrantExtension from "./ComposePairGrantExtension.vue";
import FrontendManualCustody from "./FrontendManualCustody.vue";
import FrontendFileSource from "./FrontendFileSource.vue";
import ComposePairRenewalSetup from "./ComposePairRenewalSetup.vue";
import ManagedTLSReceiver from "./ManagedTLSReceiver.vue";
import ManagedTLSSender from "./ManagedTLSSender.vue";
import FrontendDeviceGate from "./FrontendDeviceGate.vue";
import { messages, type MessageKey } from "./locales";
import {
  frontendPairMappingCopy,
  frontendPairHandoffCopy,
  frontendPairHandoffRevokeCopy,
  frontendPairHandoffSeriesCopy,
  frontendPairHandoffRecoveryCopy,
} from "./frontend-pair-mapping-locales";
import type { Locale } from "./preferences";
type PairDecision = Pick<FrontendPairRenewal, "binding" | "revision">;
const props = defineProps<{
  pendingDecision?: PairDecision;
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  recovery: FrontendTLSRecovery | null;
}>();
const emit = defineEmits<{
  "pair-decision": [PairDecision | undefined];
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [FrontendTLSRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const receiverRefresh = ref(0);
const operatorAuthority = computed(() =>
  JSON.stringify([
    props.state.sessionStamp,
    props.state.ownerStamp,
    props.state.identityVersion,
  ]),
);
function composeConfigured() {
  receiverRefresh.value++;
  void read();
}

const t = (k: MessageKey) => messages[props.locale][k];
const hasWildcard = computed(() =>
  frontendListenerHosts(props.state.services, listen.value).some((host) =>
    host.startsWith("*."),
  ),
);
const approval = reactive(new FrontendTLSApproval());
if (props.recovery) approval.restore(props.recovery);
// A listener without a file source unmounts its sibling editor. Keep only
// transient readback flags for the exact inventory objects on this TLS page.
const fileReadbacks = ref({
  rows: new WeakMap<FrontendTLSItem, "writing" | "check">(),
});
const status = ref<FrontendTLSState | null>(null),
  busy = ref(false),
  reading = ref(false),
  needsActualReload = ref(false),
  error = ref(""),
  notice = ref<MessageKey | null>(null);
const listen = ref(props.recovery?.plan.tls.listen ?? ""),
  certificate = ref(""),
  lock = ref(false),
  file = ref<HTMLInputElement>();
type Material = {
  id: string;
  certificate: string;
  version: number;
  expires: string;
  elapsed: boolean;
};
const materials = reactive(new Map<string, Material>());
const sni = ref(false),
  sniRows = ref<{ uid: number; certificate: string; hosts: string }[]>([]);
const mixed = ref((props.recovery?.plan.tls.httpHosts?.length ?? 0) > 0),
  httpHostText = ref((props.recovery?.plan.tls.httpHosts ?? []).join(", "));
const redirectHTTP = ref(
    (props.recovery?.plan.tls.redirectHosts?.length ?? 0) > 0,
  ),
  redirectHostText = ref(
    (props.recovery?.plan.tls.redirectHosts ?? []).join(", "),
  );
let transportListener = props.recovery?.plan.tls.listen ?? "";
function loadHTTP() {
  mixed.value = (bound.value?.httpHosts?.length ?? 0) > 0;
  httpHostText.value = (bound.value?.httpHosts ?? []).join(", ");
  redirectHTTP.value = (bound.value?.redirectHosts?.length ?? 0) > 0;
  redirectHostText.value = (bound.value?.redirectHosts ?? []).join(", ");
  transportListener = listen.value;
}
let rowSequence = 0;
const groups = computed(() => {
  const result = listenerGroups(props.state.services);
  for (const item of status.value?.items ?? [])
    if (!result.some((g) => g.listen === item.listen))
      result.push({ listen: item.listen, services: [] });
  return result;
});
const certificates = computed(() =>
  props.state.services.filter((s) => s.kind === "certificate" && s.enabled),
);
const bound = computed(() =>
  status.value?.items.find((i) => i.listen === listen.value),
);
const group = computed(() =>
  groups.value.find((i) => i.listen === listen.value),
);
const gate = new ReadEpoch();
let alive = true,
  focusEpoch = 0;
const secure = () => typeof window !== "undefined" && window.isSecureContext;
// A previous snapshot is not authority to change a listener. Keep the
// custody controls mounted for their own unresolved writes, but show no
// prior listener observation until an exact read succeeds.
const statusAuthority = ref<string>();
const observed = computed(
  () =>
    statusAuthority.value === operatorAuthority.value &&
    status.value?.version === props.state.version,
);
const held = computed(
  () =>
    !observed.value ||
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    props.state.writeBlocked ||
    needsActualReload.value ||
    !status.value?.canManage ||
    props.state.canManageAccounts !== true,
);
// An expired replacement is still an explicit operator choice. An omitted
// materialId would ask the server to reuse the old binding instead.
const stageCopy: Record<Locale, [string, string]> = {
  "zh-Hans": ["暂存已到期，请重新选择文件并暂存。", "沿用当前配对"],
  "zh-Hant": ["暫存已到期，請重新選取檔案並暫存。", "沿用目前配對"],
  "lzh-Hant": ["暫藏已逾期，請重擇檔而暫藏。", "仍用原配"],
  en: [
    "Staging expired. Choose the file and stage it again.",
    "Reuse current pairing",
  ],
  fr: [
    "Préparation expirée. Sélectionnez et préparez à nouveau le fichier.",
    "Conserver la paire actuelle",
  ],
  eo: [
    "La provizora paro eksvalidiĝis. Reelektu kaj preparu la dosieron.",
    "Reuzi la nunan paron",
  ],
};
const reviewLimit = ref<number>();
let reviewedMaterials: Material[] = [];
function checkExpiry() {
  const now = Date.now();
  for (const m of materials.values()) {
    if (Date.parse(m.expires) <= now) {
      m.elapsed = true;
      if (
        m.certificate === certificate.value &&
        notice.value === "frontendTLSStaged"
      )
        notice.value = null;
    }
  }
  if (
    approval.plan &&
    !approval.unknown &&
    reviewLimit.value !== undefined &&
    now >= reviewLimit.value
  )
    clearApproval();
}
watch(
  () => [...materials.values()].filter((m) => !m.elapsed),
  (pending, _, cleanup) => {
    if (!pending.length) return;
    let timer: ReturnType<typeof setTimeout>;
    const wake = () => {
      const left =
        Math.min(...pending.map((m) => Date.parse(m.expires))) - Date.now();
      if (left <= 0) checkExpiry();
      else timer = setTimeout(wake, Math.min(left, 2147483647));
    };
    wake();
    cleanup(() => clearTimeout(timer));
  },
);
function stageFor(name: string) {
  const value = materials.get(name);
  return value &&
    !value.elapsed &&
    value.version === props.state.version &&
    Date.parse(value.expires) > Date.now()
    ? value
    : null;
}
function currentBinding(name: string) {
  const item = bound.value;
  if (!item?.materialAvailable) return;
  return (item.certificates ?? [item]).find((c) => c.certificate === name);
}
function available(name: string) {
  return materials.has(name) ? !!stageFor(name) : !!currentBinding(name);
}
function canReuse(name: string) {
  const fingerprint = currentBinding(name)?.fingerprint;
  return (
    !!fingerprint &&
    /^[a-f0-9]{64}$/.test(fingerprint) &&
    certificates.value.some(
      (c) => c.name === name && c.certificateSHA256 === fingerprint,
    )
  );
}
function reuse(name: string) {
  if (
    held.value ||
    approval.plan ||
    !materials.get(name)?.elapsed ||
    !canReuse(name)
  )
    return;
  materials.delete(name);
  clearFile();
  error.value = "";
}
function fillSNI() {
  const rows = bound.value?.certificates;
  sniRows.value = (
    rows?.length
      ? rows
      : [
          {
            certificate: certificate.value,
            hosts: frontendListenerHosts(props.state.services, listen.value),
          },
        ]
  ).map((c) => ({
    uid: ++rowSequence,
    certificate: c.certificate,
    hosts: c.hosts.join(", "),
  }));
}
async function addSNI() {
  if (held.value || approval.plan || sniRows.value.length >= 16) return;
  const uid = ++rowSequence;
  sniRows.value.push({ uid, certificate: "", hosts: "" });
  await nextTick();
  document.getElementById("frontend-tls-sni-cert-" + uid)?.focus();
}
async function removeSNI(uid: number) {
  if (held.value || approval.plan || sniRows.value.length <= 1) return;
  sniRows.value = sniRows.value.filter((r) => r.uid !== uid);
  await nextTick();
  document.getElementById("frontend-tls-sni-add")?.focus();
}
function loadSNI() {
  if (held.value || approval.plan) return;
  fillSNI();
}
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : "frontendTLSFailed",
  ),
);
function request<T>(path: string, body?: unknown, beforeSend?: () => void) {
  return authenticationTransaction(
    () => {
      beforeSend?.();
      return api<T>("http/tls" + (path ? "/" + path : ""), body);
    },
    () => alive && props.active,
  );
}
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "frontendTLSFailed";
  if (error.value === "unauthorized") emit("unauthorized");
}
const pairReview = ref<{
  action: "enable" | "pause" | "revoke-handoff";
  enabled: boolean;
  binding: string;
  revision: number;
  epoch: number;
  authority: string;
  activeLeafSHA256: string;
  grantExpires?: string;
  mappingDirectory?: string;
  handoff?: { label: string; service: string; renewals?: 2; revoked: boolean };
}>();
const pairUncertain = ref(!!props.pendingDecision);
// A lost decision leaves the previous paused snapshot readable, not usable.
// The native decision counter advances independently of the TLS config version.
let pendingDecision = props.pendingDecision;
function retainDecision(value?: PairDecision) {
  pendingDecision = value;
  emit("pair-decision", value);
}
// A fresh parent read retires its child component even on failure. Keep the
// submitted extension's readback evidence here, not its consumed review token.
const pendingGrantReadbacks = shallowReactive(
  new Map<string, FrontendGrantReadback>(),
);
function grantSubmitted(proof: FrontendGrantReadback) {
  pendingGrantReadbacks.set(proof.binding, proof);
}
function clearGrantReadback(proof: FrontendGrantReadback) {
  if (pendingGrantReadbacks.get(proof.binding) === proof)
    pendingGrantReadbacks.delete(proof.binding);
}
const grantReadbackHeld = computed(() =>
  pair.value
    ? pendingGrantReadbacks.has(pair.value.binding)
    : pendingGrantReadbacks.size !== 0,
);
// A fresh, deliberately requested preview can supersede an unresolved old
// token without saving. The owner still must click the new confirmation.
const grantRecovery = computed(() => {
  const next = pair.value;
  const pending = next && pendingGrantReadbacks.get(next.binding);
  if (
    pending &&
    next?.grantExtendable === true &&
    next.phase === "paused" &&
    next.enabled === false &&
    next.revision === pending.revision &&
    next.activeLeafSHA256 === pending.activeLeafSHA256 &&
    next.grantExpires === pending.current
  )
    return pending;
  return undefined;
});
const grantExtensionBlocked = computed(
  () =>
    held.value ||
    !!approval.plan ||
    pairUncertain.value ||
    (grantReadbackHeld.value && !grantRecovery.value) ||
    !!pairReview.value,
);
const pairOutcomeUnknown = computed(
  () => pairUncertain.value || grantReadbackHeld.value,
);
const pairControlsHeld = computed(
  () => held.value || !!approval.plan || pairOutcomeUnknown.value,
);
function reconcileGrantReadback(value: FrontendTLSState) {
  const next = value.pairRenewal;
  const pending = next && pendingGrantReadbacks.get(next.binding);
  if (
    pending &&
    next &&
    !props.blocked &&
    !props.state.writeBlocked &&
    props.state.canManageAccounts === true &&
    value.canManage === true &&
    next.binding === pending.binding &&
    next.revision === pending.revision + 1 &&
    next.activeLeafSHA256 === pending.activeLeafSHA256 &&
    next.grantExpires === pending.proposed &&
    next.phase === "paused" &&
    next.enabled === false
  )
    clearGrantReadback(pending);
}
function knownDecision(next: FrontendPairRenewal) {
  return (
    Number.isSafeInteger(next.revision) &&
    /^[a-f0-9]{64}$/.test(next.activeLeafSHA256) &&
    (next.enabled === true
      ? ["scheduled", "completed", "stopped", "profile_changed"].includes(
          next.phase,
        )
      : next.enabled === false &&
        ["paused", "profile_changed"].includes(next.phase))
  );
}
function reconcileDecision(value: FrontendTLSState) {
  const next = value.pairRenewal;
  if (pendingDecision) {
    if (
      busy.value ||
      props.blocked ||
      props.state.writeBlocked ||
      props.state.canManageAccounts !== true ||
      value.canManage !== true ||
      !next ||
      next.binding !== pendingDecision.binding ||
      !knownDecision(next) ||
      next.revision <= pendingDecision.revision
    )
      return;
    retainDecision();
  }
  pairUncertain.value = next?.phase === "unknown";
}
const pair = computed(() =>
  observed.value ? status.value?.pairRenewal : undefined,
);
const pairGrantElapsed = ref(false);
watch(
  () => pair.value?.grantExpires,
  (expires, previous, cleanup) => {
    if (expires !== previous) pairGrantElapsed.value = false;
    if (!expires) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const check = () => {
      const remaining = Date.parse(expires) - Date.now();
      if (!(remaining > 0)) {
        pairGrantElapsed.value = true;
        if (pairReview.value?.action === "enable") pairReview.value = undefined;
        return;
      }
      timer = setTimeout(check, Math.min(remaining, 2147483647));
    };
    check();
    cleanup(() => clearTimeout(timer));
  },
  { immediate: true, flush: "sync" },
);
let pairEpoch = 0;
watch(
  () => {
    const current = pair.value;
    return JSON.stringify([
      operatorAuthority.value,
      props.state.version,
      props.state.writeBlocked,
      props.active,
      props.blocked,
      reading.value,
      needsActualReload.value,
      !!approval.plan,
      status.value?.canManage,
      pairOutcomeUnknown.value,
      current?.binding,
      current?.revision,
      current?.enabled,
      current?.phase,
      current?.activeLeafSHA256,
      current?.grantExpires,
      current?.grantExpired,
      current?.mappingDirectory,
      current?.handoff?.label,
      current?.handoff?.service,
      current?.handoff?.renewals,
      current?.handoff?.phase === "revoked",
    ]);
  },
  () => {
    pairEpoch++;
    pairReview.value = undefined;
  },
  { flush: "sync" },
);
const mappingCopy = computed(() => frontendPairMappingCopy[props.locale]);
const handoffCopy = computed(() => frontendPairHandoffCopy[props.locale]);
const handoffSeriesCopy = computed(
  () => frontendPairHandoffSeriesCopy[props.locale],
);
const handoffRevokeCopy = computed(
  () => frontendPairHandoffRevokeCopy[props.locale],
);
const handoffLabel = computed(() => {
  const phase = pair.value?.handoff?.phase;
  if (pairUncertain.value) return handoffCopy.value[5];
  switch (phase) {
    case "paused":
      return t("frontendRenewalPaused");
    case "pending":
      return handoffCopy.value[2];
    case "live":
      return handoffCopy.value[3];
    case "refused":
      return handoffCopy.value[4];
    case "revoked":
      return handoffRevokeCopy.value[2];
    case "predecessor-unconfirmed":
      return handoffSeriesCopy.value[1];
    case "waiting-link":
    case "catch-up-blocked":
    case "catch-up-expired":
    case "dispatch-unknown":
      return frontendPairHandoffRecoveryCopy[props.locale][phase];
    default:
      return handoffCopy.value[5];
  }
});
const mappingLabel = computed(() => {
  switch (pair.value?.mappingPhase) {
    case "paused":
      return t("frontendRenewalPaused");
    case "pending":
      return mappingCopy.value[2];
    case "current":
      return mappingCopy.value[3];
    case "refused":
      return mappingCopy.value[4];
    case "unknown":
      return mappingCopy.value[5];
    default:
      return "";
  }
});
const pairPhase: Record<FrontendPairRenewal["phase"], MessageKey> = {
  paused: "frontendRenewalPaused",
  scheduled: "frontendRenewalScheduled",
  completed: "frontendRenewalCompleted",
  stopped: "frontendRenewalStopped",
  profile_changed: "frontendRenewalChanged",
  unknown: "frontendRenewalUnknown",
};
const renewalGrantOpen = (expiry?: string) =>
  expiry === undefined || Date.now() < Date.parse(expiry);
function reviewPair(revoke = false) {
  const current = pair.value;
  if (
    !current ||
    held.value ||
    approval.plan ||
    pairOutcomeUnknown.value ||
    current.phase === "unknown" ||
    (!current.enabled &&
      !revoke &&
      (current.grantExpired ||
        pairGrantElapsed.value ||
        !renewalGrantOpen(current.grantExpires))) ||
    (current.phase === "profile_changed" && !current.enabled && !revoke) ||
    (revoke && (!current.handoff || current.handoff.phase === "revoked"))
  )
    return;
  pairReview.value = {
    action: revoke ? "revoke-handoff" : current.enabled ? "pause" : "enable",
    enabled: current.enabled,
    binding: current.binding,
    revision: current.revision,
    epoch: pairEpoch,
    authority: operatorAuthority.value,
    activeLeafSHA256: current.activeLeafSHA256,
    grantExpires: current.grantExpires,
    mappingDirectory: current.mappingDirectory,
    handoff: current.handoff && {
      label: current.handoff.label,
      service: current.handoff.service,
      renewals: current.handoff.renewals,
      revoked: current.handoff.phase === "revoked",
    },
  };
}
async function applyPair() {
  const review = pairReview.value;
  if (
    !review ||
    held.value ||
    approval.plan ||
    grantReadbackHeld.value ||
    review.epoch !== pairEpoch
  )
    return;
  const current = () => alive && props.active && review.epoch === pairEpoch;
  const dispatchable = () =>
    current() &&
    (review.action !== "enable" ||
      (!pairGrantElapsed.value && renewalGrantOpen(review.grantExpires)));
  const reconcileOriginal = (rejected = false) => {
    // Leaving the tab cancels a review, not a decision already dispatched.
    if (alive && operatorAuthority.value === review.authority) {
      if (rejected) retainDecision();
      pairUncertain.value = true;
    }
  };
  if (!dispatchable()) {
    pairReview.value = undefined;
    return;
  }
  busy.value = true;
  pairReview.value = undefined;
  error.value = "";
  let dispatched = false;
  try {
    const value = await authenticationTransaction(() => {
      dispatched = true;
      retainDecision({ binding: review.binding, revision: review.revision });
      return api<FrontendPairRenewal>("http/tls/pair-renewal", {
        action: review.action,
        binding: review.binding,
        revision: review.revision,
        confirm: true,
        ...(review.action === "enable" && review.mappingDirectory
          ? { confirmMapping: true }
          : {}),
        ...(review.action === "enable" &&
        review.handoff &&
        !review.handoff.revoked
          ? { confirmHandoff: true }
          : {}),
      });
    }, dispatchable);
    if (!dispatched) return;
    if (!current() || !status.value) {
      reconcileOriginal();
      return;
    }
    if (
      !knownDecision(value) ||
      value.binding !== review.binding ||
      value.revision !== review.revision + 1 ||
      value.activeLeafSHA256 !== review.activeLeafSHA256 ||
      value.grantExpires !== review.grantExpires ||
      value.mappingDirectory !== review.mappingDirectory ||
      value.enabled !==
        (review.action === "revoke-handoff"
          ? review.enabled
          : review.action === "enable") ||
      (value.handoff?.phase === "revoked") !==
        (review.action === "revoke-handoff" || !!review.handoff?.revoked) ||
      value.handoff?.label !== review.handoff?.label ||
      value.handoff?.service !== review.handoff?.service ||
      value.handoff?.renewals !== review.handoff?.renewals
    )
      throw new APIError("outcome_unknown");
    retainDecision();
    status.value = { ...status.value, pairRenewal: value };
  } catch (e) {
    if (dispatched)
      reconcileOriginal(e instanceof APIError && knownRejection(e.code));
    if (
      alive &&
      props.active &&
      operatorAuthority.value === review.authority &&
      !props.blocked
    )
      report(e);
  } finally {
    if (alive) busy.value = false;
  }
}

function clearFile() {
  if (file.value) file.value.value = "";
}
function clearStage() {
  if (notice.value === "frontendTLSStaged") notice.value = null;
  materials.clear();
  clearFile();
}
function focused(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    epoch: focusEpoch,
    owned: !!document
      .getElementById("frontend-tls-review")
      ?.contains(document.activeElement),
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
    document.getElementById("frontend-tls-preview")?.focus();
}
let receiptFloor = 0;
function loadCurrentDraft() {
  certificate.value =
    bound.value?.certificate ?? certificates.value[0]?.name ?? "";
  sni.value = (bound.value?.certificates?.length ?? 0) > 1;
  sniRows.value = [];
  if (sni.value) fillSNI();
  loadHTTP();
  needsActualReload.value = false;
}
async function read(explicit = false) {
  if (!props.active) return;
  const epoch = gate.begin(),
    authority = operatorAuthority.value;
  error.value = "";
  reading.value = true;
  // A failed refresh must not make a cached leaf actionable again.
  statusAuthority.value = undefined;
  if (approval.plan && !approval.unknown) clearApproval();
  try {
    const value = await request<FrontendTLSState>("");
    if (
      !alive ||
      !props.active ||
      !gate.accepts(epoch) ||
      authority !== operatorAuthority.value
    )
      return;
    if (value.mode !== "short-term-sealed-memory")
      throw new Error("config_conflict");
    if (value.version !== props.state.version || value.version < receiptFloor) {
      // A lost import reply can leave the parent one revision behind.
      // Only an explicit read may request a new parent snapshot. Its
      // version watcher will re-read TLS; never adopt this mismatched leaf.
      if (
        explicit &&
        !props.blocked &&
        props.state.canManageAccounts === true &&
        props.state.sessionStamp &&
        props.state.ownerStamp &&
        props.state.identityVersion &&
        value.canManage === true &&
        Number.isSafeInteger(value.version) &&
        value.version > props.state.version
      )
        emit("refresh");
      throw new Error("config_conflict");
    }
    const previousBinding = bound.value;
    status.value = value;
    reconcileDecision(value);
    reconcileGrantReadback(value);
    pairReview.value = undefined;
    if (!groups.value.some((g) => g.listen === listen.value))
      listen.value = groups.value[0]?.listen ?? "";
    if (!approval.plan && transportListener !== listen.value) loadHTTP();
    if (needsActualReload.value) loadCurrentDraft();
    else if (
      !approval.plan &&
      previousBinding?.listen === listen.value &&
      bound.value &&
      bound.value.revision > previousBinding.revision &&
      certificate.value === previousBinding.certificate
    ) {
      // Adopt the newer binding only if the operator has not edited this choice.
      certificate.value = bound.value.certificate;
    }
    if (!certificate.value)
      certificate.value =
        bound.value?.certificate ?? certificates.value[0]?.name ?? "";
    if (
      !approval.plan &&
      !sniRows.value.length &&
      (bound.value?.certificates?.length ?? 0) > 1
    ) {
      sni.value = true;
      fillSNI();
    }
    statusAuthority.value = authority;
  } catch (e) {
    if (alive && gate.accepts(epoch)) report(e);
  } finally {
    if (alive && gate.accepts(epoch)) reading.value = false;
  }
}
async function stage() {
  if (held.value || approval.plan) return;
  error.value = "";
  notice.value = null;
  if (!secure()) {
    error.value = "frontendTLSInsecure";
    return;
  }
  const selected = file.value?.files?.[0];
  if (
    !selected ||
    selected.size < 1 ||
    selected.size > Math.min(4096, status.value?.privateKeyMaxBytes ?? 0)
  ) {
    error.value = "frontendTLSFileInvalid";
    file.value?.focus();
    return;
  }
  const epoch = gate.begin(),
    version = props.state.version,
    cert = certificate.value;
  busy.value = true;
  let bytes: Uint8Array | undefined;
  let keyPEM: string;
  try {
    bytes = new Uint8Array(await selected.arrayBuffer());
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    try {
      keyPEM = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      }).decode(bytes);
    } catch {
      throw new Error("frontendTLSFileInvalid");
    }
    const result = await request<{ id: string; expires: string }>("material", {
      certificate: cert,
      version,
      keyPEM,
    });
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    if (
      !/^[a-f0-9]{48}$/.test(result.id) ||
      !Number.isFinite(Date.parse(result.expires))
    )
      throw new Error("frontendTLSFailed");
    materials.set(cert, {
      id: result.id,
      certificate: cert,
      version,
      expires: result.expires,
      elapsed: false,
    });
    notice.value = "frontendTLSStaged";
    checkExpiry();
  } catch (e) {
    if (alive && gate.accepts(epoch)) report(e);
  } finally {
    bytes?.fill(0);
    // Drop our last string reference; JavaScript does not guarantee memory erasure.
    // eslint-disable-next-line no-useless-assignment
    keyPEM = "";
    clearFile();
    if (alive) {
      busy.value = false;
    }
  }
}
async function preview(enabled = true) {
  if (held.value || approval.plan) return;
  error.value = "";
  notice.value = null;
  checkExpiry();
  let httpHosts: string[] = [],
    redirectHosts: string[] = [];
  if (enabled && mixed.value) {
    try {
      httpHosts = frontendHTTPHosts(
        httpHostText.value,
        props.state.services,
        listen.value,
      );
    } catch {
      error.value = "frontendTLSHTTPInvalid";
      document.getElementById("frontend-tls-http-hosts")?.focus();
      return;
    }
  }
  if (enabled && redirectHTTP.value) {
    try {
      redirectHosts = frontendHTTPHosts(
        redirectHostText.value,
        props.state.services,
        listen.value,
      );
    } catch {
      error.value = "frontendTLSHTTPInvalid";
      document.getElementById("frontend-tls-redirect-hosts")?.focus();
      return;
    }
  }
  if (httpHosts.some((host) => redirectHosts.includes(host))) {
    error.value = "frontendTLSRedirectOverlap";
    document.getElementById("frontend-tls-redirect-hosts")?.focus();
    return;
  }
  const d: FrontendTLSDraft = {
    ...(enabled ? { httpHosts, redirectHosts } : {}),
    listen: listen.value,
    certificate: enabled ? certificate.value : (bound.value?.certificate ?? ""),
    version: props.state.version,
    enabled,
    lock: !enabled && lock.value,
  };
  if (enabled && sni.value) {
    try {
      d.certificates = frontendTLSSetEntries(
        sniRows.value,
        props.state.services,
        listen.value,
      );
      d.certificate = "";
      delete d.materialId;
    } catch {
      error.value = "frontendTLSSetInvalid";
      document
        .getElementById("frontend-tls-sni-hosts-" + sniRows.value[0]?.uid)
        ?.focus();
      return;
    }
    const missing = d.certificates.find((c) => !available(c.certificate));
    if (missing) {
      certificate.value = missing.certificate;
      error.value = "frontendTLSMaterialNeeded";
      await nextTick();
      file.value?.focus();
      return;
    }
  }
  if (!d.listen || (!d.certificate && !d.certificates)) {
    error.value = "frontendTLSFailed";
    document
      .getElementById(
        !d.listen ? "frontend-tls-listen" : "frontend-tls-certificate",
      )
      ?.focus();
    return;
  }
  if (enabled && !sni.value && !available(certificate.value)) {
    error.value = "frontendTLSMaterialNeeded";
    file.value?.focus();
    return;
  }
  const replacements: Material[] = [];
  if (enabled) {
    for (const row of d.certificates ?? [d]) {
      const m = materials.get(row.certificate);
      if (!m) continue;
      row.materialId = m.id;
      replacements.push(m);
    }
  }
  const limit = replacements.length
    ? Math.min(...replacements.map((m) => Date.parse(m.expires)))
    : undefined;
  const epoch = gate.begin();
  const requireFresh = () => {
    if (!gate.accepts(epoch) || props.blocked || props.state.writeBlocked)
      throw new Error("config_conflict");
    if (replacements.some((m) => stageFor(m.certificate) !== m)) {
      checkExpiry();
      throw new Error("frontendTLSMaterialNeeded");
    }
  };
  busy.value = true;
  try {
    const p = await request<FrontendTLSPlan>(
      "preview",
      frontendTLSRawDomainDraft(d, {
        httpHosts: httpHostText.value,
        redirectHosts: redirectHostText.value,
        certificates: sniRows.value.map((row) => row.hosts),
      }),
      requireFresh,
    );
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    requireFresh();
    approval.review(p, crypto.randomUUID(), d);
    reviewLimit.value = limit;
    reviewedMaterials = replacements;
    await nextTick();
    document.getElementById("frontend-tls-review")?.focus();
  } catch (e) {
    if (alive && gate.accepts(epoch)) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
function clearApproval() {
  approval.clear();
  reviewedMaterials = [];
  reviewLimit.value = undefined;
  emit("recovery", null);
  emit("receipt", "");
}
async function cancel() {
  if (held.value || !approval.plan || approval.unknown) return;
  const l = lease();
  let done = false;
  busy.value = true;
  try {
    await request("cancel", { planId: approval.plan.id });
    if (alive) {
      clearApproval();
      done = true;
    }
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l);
    }
  }
}
function knownRejection(code: string) {
  return [
    "forbidden",
    "unauthorized",
    "approval_binding",
    "plan_expired",
    "plan_missing",
    "config_conflict",
    "invalid_key",
    "invalid_input",
    "confirmation_required",
    "authentication_superseded",
    "login_unavailable",
    "identity_uninitialized",
    "storage_limit",
    "approval_expired",
    "cancelled",
    "capacity",
    "frontend_tls_material_invalid",
    "frontend_tls_certificate_unavailable",
    "frontend_tls_hostname_mismatch",
    "frontend_tls_listener_missing",
    "frontend_tls_material_missing",
    "frontend_tls_locked",
    "frontend_tls_unavailable",
    "frontend_tls_state_invalid",
  ].includes(code);
}
function accept(j: Job, knownVersion = props.state.version) {
  const confirmed = approval.plan?.tls.certificates;
  const confirmedListen = approval.plan?.tls.listen;
  const confirmedHTTP = [...(approval.plan?.tls.httpHosts ?? [])];
  const confirmedRedirect = [...(approval.plan?.tls.redirectHosts ?? [])];
  if (!approval.resolve(j)) return false;
  clearApproval();
  clearStage();
  const sameListener =
    j.status === "succeeded" && confirmedListen === listen.value;
  // A valid receipt settles its own change, not the current listener draft.
  const historical = sameListener && knownVersion > j.version;
  if (historical) {
    receiptFloor = Math.max(receiptFloor, knownVersion);
    if (
      observed.value &&
      status.value?.canManage &&
      props.state.version >= receiptFloor
    ) {
      loadCurrentDraft();
    } else {
      needsActualReload.value = true;
      statusAuthority.value = undefined;
      certificate.value = httpHostText.value = redirectHostText.value = "";
      mixed.value = redirectHTTP.value = sni.value = false;
      sniRows.value = [];
    }
  } else if (sameListener) {
    mixed.value = confirmedHTTP.length > 0;
    httpHostText.value = confirmedHTTP.join(", ");
    redirectHTTP.value = confirmedRedirect.length > 0;
    redirectHostText.value = confirmedRedirect.join(", ");
    transportListener = listen.value;
  }
  if (sameListener && !historical && confirmed && confirmed.length > 1) {
    sni.value = true;
    sniRows.value = confirmed.map((c) => ({
      uid: ++rowSequence,
      certificate: c.certificate,
      hosts: c.hosts.join(", "),
    }));
  }
  notice.value = j.status === "succeeded" ? "succeeded" : null;
  if (j.status === "failed") {
    error.value = "frontendTLSFailed";
    needsActualReload.value = true;
    void nextTick().then(() => {
      if (alive && props.active) void read();
    });
  }
  emit("refresh");
  return true;
}
async function execute() {
  if (held.value || !approval.plan || approval.unknown) return;
  checkExpiry();
  if (!approval.plan) return;
  let payload;
  try {
    payload = approval.execution();
  } catch (e) {
    report(e);
    if (error.value === "plan_expired") clearApproval();
    return;
  }
  const l = lease();
  let done = false;
  approval.submit();
  emit("recovery", approval.recovery());
  emit("receipt", payload.planId);
  busy.value = true;
  error.value = "";
  try {
    const j = await request<Job>("execute", payload, () => {
      if (reviewedMaterials.some((m) => stageFor(m.certificate) !== m)) {
        clearApproval(); // Still inside the queue; nothing has been sent.
        checkExpiry();
        throw new Error("frontendTLSMaterialNeeded");
      }
    });
    if (!alive) return;
    if (!accept(j)) {
      if (
        j.planId === approval.plan?.id &&
        j.operation === "http.frontend_tls" &&
        j.id
      )
        approval.jobId = j.id;
      emit("recovery", approval.recovery());
      error.value = "outcome_unknown";
    } else done = true;
  } catch (e) {
    if (!alive) return;
    const code = e instanceof APIError ? e.code : "connection_unknown";
    if (knownRejection(code)) clearApproval();
    report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l);
    }
  }
}
async function check() {
  if (
    !alive ||
    !props.active ||
    busy.value ||
    reading.value ||
    !approval.unknown ||
    !approval.plan
  )
    return;
  busy.value = true;
  error.value = "";
  const l = lease();
  const epoch = gate.begin();
  let done = false;
  try {
    let id = approval.jobId;
    let knownVersion = props.state.version;
    if (!id) {
      const state = await api<State>("state");
      if (!alive || !props.active || !gate.accepts(epoch)) return;
      if (Number.isSafeInteger(state.version))
        knownVersion = Math.max(knownVersion, state.version);
      const candidates = state.jobs.filter(
        (j) =>
          j.planId === approval.plan?.id && j.operation === "http.frontend_tls",
      );
      if (candidates.length === 1) id = candidates[0].id;
    }
    if (!id) throw new Error("frontendTLSReceiptMissing");
    const j = await request<Job>("receipt", { jobId: id });
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    if (!accept(j, knownVersion)) {
      error.value = "frontendTLSReceiptMissing";
    } else done = true;
  } catch (e) {
    if (alive && props.active && gate.accepts(epoch)) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l);
    }
  }
}
function stateLabel(s: string): MessageKey {
  return (
    (
      {
        active: "frontendTLSActive",
        ready: "frontendTLSReady",
        locked: "frontendTLSLocked",
        stopped: "frontendTLSStopped",
        unknown: "unknown",
        failed: "frontendTLSFailed",
      } as Record<string, MessageKey>
    )[s] ?? "frontendTLSFailed"
  );
}
watch(
  () => props.blocked,
  () => {
    gate.invalidate();
    clearFile();
    reading.value = false;
    if (!approval.unknown) approval.clear();
    if (!props.blocked && props.active) void read();
  },
);
watch(listen, () => {
  gate.invalidate();
  clearStage();
  certificate.value =
    bound.value?.certificate ?? certificates.value[0]?.name ?? "";
  sniRows.value = [];
  loadHTTP();
  sni.value = (bound.value?.certificates?.length ?? 0) > 1;
  if (sni.value) fillSNI();
  notice.value = null;
  if (!approval.unknown) approval.clear();
});
watch(certificate, () => {
  gate.invalidate();
  clearFile();
  notice.value = null;
  if (!approval.unknown) approval.clear();
});
watch([mixed, httpHostText, redirectHTTP, redirectHostText], () => {
  gate.invalidate();
  if (!approval.unknown) approval.clear();
});
watch(sni, () => {
  gate.invalidate();
  if (sni.value && !sniRows.value.length) fillSNI();
  if (!approval.unknown) approval.clear();
});
watch(
  () => sniRows.value.map((r) => [r.uid, r.certificate, r.hosts]),
  () => {
    gate.invalidate();
    if (!approval.unknown) approval.clear();
  },
  { deep: true },
);
watch(
  [() => props.state.version, operatorAuthority],
  ([, owner], [, priorOwner]) => {
    gate.invalidate();
    fileReadbacks.value = { rows: new WeakMap() };
    if (owner !== priorOwner) {
      status.value = null;
      receiptFloor = 0;
      pendingDecision = undefined;
      pairUncertain.value = false;
      pendingGrantReadbacks.clear();
    }
    clearStage();
    if (!approval.unknown) approval.clear();
    if (props.active) void read();
  },
);
watch(
  () => props.active,
  (active) => {
    gate.invalidate();
    reading.value = false;
    clearFile();
    if (!active) {
      pairReview.value = undefined;
      clearStage();
      if (!approval.unknown) approval.clear();
    } else void read();
  },
);
watch(
  () => [
    busy.value,
    approval.unknown || pairUncertain.value,
    !!approval.plan || !!pairReview.value,
  ],
  () => emit("mutation-state", busy.value, approval.unknown, !!approval.plan),
  { immediate: true, flush: "sync" },
);
onMounted(() => {
  document.addEventListener("focusin", focused);
  if (props.active) void read();
});
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  clearStage();
  document.removeEventListener("focusin", focused);
});
</script>
<template>
  <section class="surface" aria-labelledby="frontend-tls-heading">
    <h2 id="frontend-tls-heading">{{ t("frontendTLSTitle") }}</h2>
    <p class="muted">{{ t("frontendTLSScope") }}</p>
    <p v-if="!groups.length">{{ t("frontendTLSEmpty") }}</p>
    <div class="actions">
      <button
        id="frontend-tls-refresh"
        :disabled="reading || busy || !active"
        @click="read(true)"
      >
        {{ t("refresh") }}
      </button>
    </div>
    <FrontendDeviceGate
      :active="active"
      :blocked="held || !!approval.plan"
      :locale="locale"
      :authority="operatorAuthority"
      @unauthorized="emit('unauthorized')"
    />
    <ComposePairRenewalSetup
      :authority="
        state.sessionStamp && state.ownerStamp && state.identityVersion
          ? operatorAuthority
          : ''
      "
      :active="active"
      :blocked="pairControlsHeld"
      :locale="locale"
      @unauthorized="emit('unauthorized')"
      @configured="composeConfigured"
    />
    <ManagedTLSReceiver
      :authority="operatorAuthority"
      :active="active"
      :blocked="pairControlsHeld"
      :locale="locale"
      @unauthorized="emit('unauthorized')"
    />
    <ManagedTLSReceiver
      frontend
      :authority="operatorAuthority"
      :active="active"
      :blocked="pairControlsHeld"
      :locale="locale"
      :refresh-key="receiverRefresh"
      @unauthorized="emit('unauthorized')"
    />
    <ManagedTLSSender
      :active="active"
      :blocked="pairControlsHeld || !!pair?.enabled"
      :decision-revision="pair?.revision"
      :locale="locale"
      @unauthorized="emit('unauthorized')"
      @paired="read"
    />
    <p
      v-if="!pair && pairOutcomeUnknown"
      id="frontend-pair-renewal-status"
      role="status"
    >
      {{ t("frontendRenewalUnknown") }}
    </p>
    <section
      v-if="pair"
      id="frontend-pair-renewal"
      aria-labelledby="frontend-pair-renewal-heading"
    >
      <h3 id="frontend-pair-renewal-heading">
        {{ t("frontendRenewalTitle") }}
      </h3>
      <p>{{ pair.hosts.join(", ") }} · {{ pair.listen }}</p>
      <p id="frontend-pair-renewal-status" role="status">
        {{
          t(
            pairOutcomeUnknown
              ? "frontendRenewalUnknown"
              : pairPhase[pair.phase],
          )
        }}
      </p>
      <p v-if="pair.grantExpires" id="frontend-pair-grant-expiry">
        {{ renewalGrantCopy[locale][3] }}:
        <time :datetime="pair.grantExpires">{{
          new Date(pair.grantExpires).toLocaleString()
        }}</time>
        <span v-if="pair.grantExpired || pairGrantElapsed">
          · {{ renewalGrantCopy[locale][4] }}</span
        >
      </p>
      <p
        v-if="pair.mappingDirectory"
        id="frontend-pair-mapping-state"
        class="technical-wrap"
      >
        {{ mappingCopy[0] }}: <bdi>{{ pair.mappingDirectory }}</bdi> ·
        {{ mappingLabel }}
      </p>
      <ComposePairGrantExtension
        :authority="operatorAuthority"
        v-if="pair.grantExtendable"
        :pair="pair"
        :active="active"
        :blocked="grantExtensionBlocked"
        :recovery="grantRecovery"
        :locale="locale"
        @submitted="grantSubmitted"
        @rejected="clearGrantReadback"
        @superseded="clearGrantReadback"
        @changed="read"
        @unauthorized="emit('unauthorized')"
      />
      <ComposePairMapping
        :authority="
          state.sessionStamp && state.ownerStamp && state.identityVersion
            ? operatorAuthority
            : ''
        "
        v-if="pair.mappingEditable"
        :active="active"
        :blocked="pairControlsHeld || !!pairReview"
        :pair="pair"
        :locale="locale"
        @changed="read"
        @unauthorized="emit('unauthorized')"
      />
      <p
        v-if="pair.handoff"
        id="frontend-pair-handoff-state"
        class="technical-wrap"
      >
        {{ handoffCopy[0] }}: <bdi>{{ pair.handoff.label }}</bdi> (<bdi>{{
          pair.handoff.service
        }}</bdi
        >) · <span role="status">{{ handoffLabel }}</span>
      </p>
      <details class="technical-wrap">
        <summary>{{ t("frontendRenewalLeaf") }}</summary>
        <code>{{ pair.activeLeafSHA256 }}</code>
      </details>
      <div v-if="pairReview">
        <p
          v-if="pairReview.action === 'revoke-handoff'"
          id="frontend-pair-renewal-review"
        >
          {{ handoffRevokeCopy[1] }}
          <bdi class="technical-wrap"
            >{{ pairReview.handoff?.label }} ({{
              pairReview.handoff?.service
            }})</bdi
          >
        </p>
        <p v-else id="frontend-pair-renewal-review">
          {{
            t(
              pairReview.action === "enable"
                ? "frontendRenewalEnrollReview"
                : "frontendRenewalPauseReview",
            )
          }}
        </p>
        <p id="frontend-pair-renewal-review-leaf" class="technical-wrap">
          {{ t("frontendRenewalLeaf") }}:
          <code>{{ pairReview.activeLeafSHA256 }}</code>
        </p>
        <p
          v-if="pairReview.action === 'enable' && pairReview.mappingDirectory"
          id="frontend-pair-mapping-review"
        >
          {{ mappingCopy[1] }}
          <bdi class="technical-wrap">{{ pairReview.mappingDirectory }}</bdi>
        </p>
        <p
          v-if="
            pairReview.action === 'enable' &&
            pairReview.handoff &&
            !pairReview.handoff.revoked
          "
          id="frontend-pair-handoff-review"
        >
          {{
            pairReview.handoff.renewals === 2
              ? handoffSeriesCopy[0]
              : handoffCopy[1]
          }}
          <bdi class="technical-wrap"
            >{{ pairReview.handoff.label }} ({{
              pairReview.handoff.service
            }})</bdi
          >
        </p>
        <button
          type="button"
          id="frontend-pair-renewal-apply"
          :disabled="held"
          :aria-describedby="
            [
              'frontend-pair-renewal-review',
              pairReview.action === 'enable' && pairReview.mappingDirectory
                ? 'frontend-pair-mapping-review'
                : '',
              pairReview.action === 'enable' &&
              pairReview.handoff &&
              !pairReview.handoff.revoked
                ? 'frontend-pair-handoff-review'
                : '',
            ]
              .filter(Boolean)
              .join(' ')
          "
          @click="applyPair"
        >
          {{ t("execute") }}
        </button>
        <button type="button" @click="pairReview = undefined">
          {{ t("cancel") }}
        </button>
      </div>
      <div v-else class="actions">
        <button
          type="button"
          id="frontend-pair-renewal-action"
          :disabled="
            held ||
            !!approval.plan ||
            pairOutcomeUnknown ||
            pair.phase === 'unknown' ||
            ((pair.grantExpired || pairGrantElapsed) && !pair.enabled) ||
            (pair.phase === 'profile_changed' && !pair.enabled)
          "
          @click="reviewPair()"
        >
          {{
            t(pair.enabled ? "frontendRenewalPause" : "frontendRenewalEnable")
          }}
        </button>
        <button
          v-if="pair.handoff && pair.handoff.phase !== 'revoked'"
          type="button"
          id="frontend-pair-handoff-revoke"
          :disabled="
            held ||
            !!approval.plan ||
            pairOutcomeUnknown ||
            pair.phase === 'unknown'
          "
          @click="reviewPair(true)"
        >
          {{ handoffRevokeCopy[0] }}
        </button>
      </div>
    </section>
    <FrontendFileSource
      :readbacks="fileReadbacks"
      :hidden="!observed"
      v-if="
        bound && (bound.manualEligible || bound.fileSlots?.length) && status
      "
      :item="bound"
      :version="status.version"
      :active="active"
      :blocked="held || !!approval.plan || !!pairReview"
      :locale="locale"
      @changed="emit('refresh')"
      @unauthorized="emit('unauthorized')"
    />
    <FrontendManualCustody
      :hidden="!observed"
      v-if="bound?.manualEligible && status"
      :item="bound"
      :version="status.version"
      :active="active"
      :blocked="held || !!approval.plan || !!pairReview"
      :locale="locale"
      @changed="emit('refresh')"
      @unauthorized="emit('unauthorized')"
    />
    <p v-if="observed && bound" class="technical-wrap">
      {{ t("frontendTLSHTTPHosts") }}:
      {{ bound.httpHosts?.join(", ") || t("frontendTLSHTTPNone") }}
    </p>
    <p v-if="observed && bound" class="technical-wrap">
      {{ t("frontendTLSRedirectHosts") }}:
      {{ bound.redirectHosts?.join(", ") || t("none") }}
    </p>
    <p
      v-if="needsActualReload"
      id="frontend-tls-current-required"
      class="feedback"
      role="alert"
    >
      {{ t("frontendTLSCurrentRequired") }}
    </p>
    <p v-if="reading" role="status">{{ t("pending") }}</p>
    <p
      v-if="error"
      id="frontend-tls-error"
      class="feedback danger"
      role="alert"
    >
      {{ errorText }}
    </p>
    <p v-if="notice" class="feedback" role="status">{{ t(notice) }}</p>
    <h3>{{ t("frontendTLSDraft") }}</h3>
    <p id="frontend-domain-help" class="caption" data-orb-avoid>
      {{ t("domainSafetyHelp") }}
    </p>
    <p
      v-if="hasWildcard"
      id="frontend-wildcard-help"
      class="caption"
      data-orb-avoid
    >
      {{ t("wildcardHelp") }}
    </p>
    <form
      v-if="groups.length"
      novalidate
      @submit.prevent="preview()"
      @keydown.enter="$event.isComposing && $event.preventDefault()"
    >
      <fieldset :disabled="held || !!approval.plan">
        <div class="fields">
          <label for="frontend-tls-listen"
            >{{ t("frontendTLSListener")
            }}<select id="frontend-tls-listen" v-model="listen">
              <option v-for="g in groups" :key="g.listen" :value="g.listen">
                {{ g.listen }} · {{ g.services.join(", ") }}
              </option>
            </select></label
          >
          <label for="frontend-tls-certificate"
            >{{ t("frontendTLSCertificate")
            }}<select id="frontend-tls-certificate" v-model="certificate">
              <option value="">—</option>
              <option v-for="c in certificates" :key="c.name" :value="c.name">
                {{ c.name }}
              </option>
            </select></label
          >
        </div>
        <p v-if="observed && bound" class="technical-wrap">
          {{ t(stateLabel(bound.status))
          }}<template v-if="(bound.certificates?.length ?? 0) <= 1">
            · {{ bound.certificate }} · {{ bound.fingerprint }}</template
          >
        </p>
        <details v-if="observed && (bound?.certificates?.length ?? 0) > 1">
          <summary>
            {{ t("frontendTLSSNI") }} · {{ bound!.certificates!.length }}
          </summary>
          <p
            v-for="c in bound!.certificates"
            :key="c.certificate"
            class="technical-wrap"
          >
            {{ c.certificate }} · {{ c.hosts.join(", ") }}<br />{{
              c.fingerprint
            }}
          </p>
        </details>
        <p class="technical-wrap">{{ group?.services.join(" · ") }}</p>
        <p
          v-if="materials.get(certificate)?.elapsed && !approval.plan"
          id="frontend-tls-expired"
          role="alert"
        >
          {{ stageCopy[locale][0] }}
          <button
            v-if="canReuse(certificate)"
            type="button"
            id="frontend-tls-reuse"
            @click="reuse(certificate)"
          >
            {{ stageCopy[locale][1] }}
          </button>
        </p>
        <p id="frontend-tls-file-help" class="muted">
          {{ t("frontendTLSFileInvalid") }}
        </p>
        <label for="frontend-tls-file"
          >{{ t("frontendTLSFile")
          }}<input
            id="frontend-tls-file"
            ref="file"
            type="file"
            accept=".pem,.key"
            aria-describedby="frontend-tls-file-help frontend-tls-error"
            :aria-invalid="
              [
                'frontendTLSFileInvalid',
                'frontendTLSMaterialNeeded',
                'frontend_tls_material_invalid',
              ].includes(error)
            "
        /></label>
        <p v-if="!secure()" class="feedback">{{ t("frontendTLSInsecure") }}</p>
        <div class="actions">
          <button
            id="frontend-tls-stage"
            type="button"
            :disabled="!certificate || !secure()"
            @click="stage"
          >
            {{ t("frontendTLSStage") }}
          </button>
        </div>
        <label class="check"
          ><input
            id="frontend-tls-sni"
            v-model="sni"
            type="checkbox"
            :disabled="(bound?.certificates?.length ?? 0) > 1"
          />{{ t("frontendTLSSNI") }}</label
        >
        <p id="frontend-tls-sni-help" class="muted">
          {{ t("frontendTLSSNIHelp") }}
        </p>
        <fieldset v-if="sni" aria-describedby="frontend-tls-sni-help">
          <legend>{{ t("frontendTLSSNI") }}</legend>
          <p class="muted">{{ t("frontendTLSStageMany") }}</p>
          <div
            v-for="(row, index) in sniRows"
            :key="row.uid"
            class="tls-sni-row"
          >
            <div class="fields">
              <label :for="'frontend-tls-sni-cert-' + row.uid"
                >{{ t("frontendTLSCertificate") }} {{ index + 1
                }}<select
                  :id="'frontend-tls-sni-cert-' + row.uid"
                  v-model="row.certificate"
                >
                  <option value="">—</option>
                  <option
                    v-for="c in certificates"
                    :key="c.name"
                    :value="c.name"
                  >
                    {{ c.name }}
                  </option>
                </select></label
              >
              <label :for="'frontend-tls-sni-hosts-' + row.uid"
                >{{ t("frontendTLSHosts")
                }}<textarea
                  class="resize-none"
                  :id="'frontend-tls-sni-hosts-' + row.uid"
                  v-model="row.hosts"
                  rows="2"
                  spellcheck="false"
                  aria-describedby="frontend-tls-sni-help frontend-tls-error"
                  :aria-invalid="error === 'frontendTLSSetInvalid'"
                />
              </label>
            </div>
            <div class="actions">
              <p>
                {{
                  t(
                    available(row.certificate)
                      ? "frontendTLSMaterialReady"
                      : "frontendTLSMaterialMissing",
                  )
                }}
              </p>
              <button
                type="button"
                :disabled="sniRows.length <= 1"
                @click="removeSNI(row.uid)"
              >
                {{ t("frontendTLSRemoveCertificate") }} {{ index + 1 }}
              </button>
            </div>
          </div>
          <div class="actions">
            <button
              id="frontend-tls-sni-add"
              type="button"
              :disabled="sniRows.length >= 16"
              @click="addSNI"
            >
              {{ t("frontendTLSAddCertificate") }}</button
            ><button id="frontend-tls-sni-load" type="button" @click="loadSNI">
              {{ t("frontendTLSLoadSet") }}
            </button>
          </div>
        </fieldset>

        <label class="check"
          ><input id="frontend-tls-mixed" v-model="mixed" type="checkbox" />{{
            t("frontendTLSMixed")
          }}</label
        >
        <p id="frontend-tls-mixed-help" class="muted" data-orb-avoid>
          {{ t("frontendTLSMixedHelp") }}
        </p>
        <label v-if="mixed" for="frontend-tls-http-hosts"
          >{{ t("frontendTLSHTTPHosts")
          }}<textarea
            id="frontend-tls-http-hosts"
            v-model="httpHostText"
            class="resize-none"
            rows="2"
            spellcheck="false"
            aria-describedby="frontend-tls-mixed-help frontend-tls-error"
            :aria-invalid="error === 'frontendTLSHTTPInvalid'"
          />
        </label>

        <label class="check"
          ><input
            id="frontend-tls-redirect"
            v-model="redirectHTTP"
            type="checkbox"
          />{{ t("frontendTLSRedirect") }}</label
        >
        <p id="frontend-tls-redirect-help" class="muted" data-orb-avoid>
          {{ t("frontendTLSRedirectHelp") }}
        </p>
        <label v-if="redirectHTTP" for="frontend-tls-redirect-hosts"
          >{{ t("frontendTLSRedirectHosts")
          }}<textarea
            id="frontend-tls-redirect-hosts"
            class="resize-none"
            v-model="redirectHostText"
            rows="2"
            spellcheck="false"
            aria-describedby="frontend-tls-redirect-help frontend-tls-error"
            :aria-invalid="
              ['frontendTLSHTTPInvalid', 'frontendTLSRedirectOverlap'].includes(
                error,
              )
            "
          />
        </label>
        <div class="actions">
          <button
            id="frontend-tls-preview"
            class="primary"
            type="submit"
            :disabled="!sni && !certificate"
          >
            {{ t("preview") }}
          </button>
        </div>
        <template v-if="observed && bound"
          ><label
            ><input v-model="lock" type="checkbox" />{{
              t("frontendTLSLock")
            }}</label
          ><button id="frontend-tls-stop" type="button" @click="preview(false)">
            {{ t("frontendTLSStop") }}
          </button></template
        >
      </fieldset>
    </form>
    <ApprovalReview
      v-if="approval.plan"
      review-id="frontend-tls-review"
      :locale="locale"
      :busy="busy || held"
      :uncertain="approval.unknown"
      :expires="
        reviewLimit === undefined || approval.unknown
          ? approval.plan.expires
          : new Date(
              Math.min(Date.parse(approval.plan.expires), reviewLimit),
            ).toISOString()
      "
      :version="approval.plan.version"
      :identity-version="state.identityVersion"
      @cancel="cancel"
      @execute="execute"
    >
      <template #impact
        ><p>{{ t("frontendTLSImpact") }}</p>
        <p v-if="approval.plan.tls.redirectHosts?.length" data-orb-avoid>
          {{ t("frontendTLSRedirectHelp") }}
        </p>
        <ul v-if="approval.plan.tls.routes?.length" class="tls-route-review">
          <li
            v-for="route in approval.plan.tls.routes"
            :key="route.service"
            class="technical-wrap"
          >
            {{ route.service }} · {{ route.host }}{{ route.prefix }} ·
            {{ t(route.enabled ? "enabled" : "stopped") }} ·
            {{ t("frontendTLSPlaintext") }}:
            {{
              t(
                route.previousPlaintext === "allow"
                  ? "plaintextAllow"
                  : route.previousPlaintext === "redirect"
                    ? "plaintextRedirect"
                    : "plaintextDeny",
              )
            }}
            →
            {{
              t(
                route.plaintext === "allow"
                  ? "plaintextAllow"
                  : route.plaintext === "redirect"
                    ? "plaintextRedirect"
                    : "plaintextDeny",
              )
            }}
            ·
            {{
              t(route.query === "drop" ? "redirectDrop" : "redirectPreserve")
            }}
          </li>
        </ul>
        <p class="technical-wrap">
          {{ approval.plan.tls.listen }} ·
          {{ approval.plan.tls.hosts.join(", ") }}
        </p>
        <p class="technical-wrap">
          {{ approval.plan.tls.services.join(", ") }}
        </p></template
      >
      <template #diff
        ><div>
          <h3>{{ t("frontendTLSBefore") }}</h3>
          <p class="technical-wrap">
            {{ t("frontendTLSRedirectHosts") }}:
            {{
              approval.plan.tls.previousRedirectHosts?.join(", ") || t("none")
            }}
          </p>
          <p class="technical-wrap">
            {{ t("frontendTLSHTTPHosts") }}:
            {{
              approval.plan.tls.previousMode === "http"
                ? t("frontendTLSLegacyHTTP")
                : approval.plan.tls.previousHTTPHosts?.join(", ") ||
                  t("frontendTLSHTTPNone")
            }}
          </p>
          <p>
            {{
              approval.plan.tls.previousMode === "http"
                ? "HTTP"
                : t(
                    approval.plan.tls.previousMode === "https"
                      ? "frontendTLSActive"
                      : "frontendTLSStopped",
                  )
            }}
          </p>
          <p
            v-if="
              !approval.plan.tls.previousCertificates?.length &&
              approval.plan.tls.previousCertificate
            "
            class="technical-wrap"
          >
            {{ approval.plan.tls.previousCertificate }} ·
            {{ approval.plan.tls.previousFingerprint }}
          </p>
          <p
            v-for="c in approval.plan.tls.previousCertificates ?? []"
            :key="c.certificate"
            class="technical-wrap"
          >
            {{ c.certificate }} · {{ c.hosts.join(", ") }}<br />{{
              c.fingerprint
            }}
          </p>
        </div>
        <div>
          <h3>{{ t("frontendTLSAfter") }}</h3>
          <p class="technical-wrap">
            {{ t("frontendTLSRedirectHosts") }}:
            {{ approval.plan.tls.redirectHosts?.join(", ") || t("none") }}
          </p>
          <p class="technical-wrap">
            {{ t("frontendTLSHTTPHosts") }}:
            {{
              approval.plan.tls.httpHosts?.join(", ") ||
              t("frontendTLSHTTPNone")
            }}
          </p>
          <p
            v-if="
              approval.plan.tls.enabled && approval.plan.tls.httpHosts?.length
            "
            class="feedback"
            data-orb-avoid
          >
            {{ t("frontendTLSMixedHelp") }}
          </p>
          <p>
            {{
              t(
                approval.plan.tls.enabled
                  ? "frontendTLSConfigured"
                  : approval.plan.tls.lock
                    ? "frontendTLSLocked"
                    : "frontendTLSStopped",
              )
            }}
          </p>
          <p
            v-if="!approval.plan.tls.certificates?.length"
            class="technical-wrap"
          >
            {{ approval.plan.tls.certificate }} ·
            {{ approval.plan.tls.fingerprint }}
          </p>
          <p
            v-for="c in approval.plan.tls.certificates ?? []"
            :key="c.certificate"
            class="technical-wrap"
          >
            {{ c.certificate }} · {{ c.hosts.join(", ") }}<br />{{
              c.fingerprint
            }}
          </p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("frontendTLSScope") }}</p>
        <button
          v-if="approval.unknown"
          id="frontend-tls-check"
          :disabled="busy || reading || !active"
          @click="check"
        >
          {{ t("frontendTLSCheck") }}
        </button></template
      >
    </ApprovalReview>
  </section>
</template>

<style scoped>
.tls-sni-row {
  padding-block: 12px;
  border-bottom: 1px solid var(--console-divider);
}
</style>
