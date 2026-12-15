<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { api, APIError, type State } from "./api";
import type { Locale } from "./preferences";
import { validCloudflareContent } from "./cloudflare-dns-model";

const props = defineProps<{
  otherCheck?: (name: string) => string | undefined;
  name: string;
  recordName: string;
  recordType: string;
  enabled: boolean;
  state: State;
  currentState?: () => State | null;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{
  "check-state": [service: string, occupied: boolean];
  interacting: [];
  unauthorized: [];
}>();
const otherService = computed(() => props.otherCheck?.(props.name));
const sharedSlotCopy: Record<Locale, string> = {
  "zh-Hans": "一次只能安排一项检查，请先处理或查看这项检查的状态：",
  "zh-Hant": "一次只能安排一項檢查，請先處理或查看這項檢查的狀態：",
  "lzh-Hant": "一時惟可約一驗，請先處之或察其狀：",
  en: "Only one check at a time. Finish or check the status of:",
  fr: "Une seule vérification à la fois. Terminez ou consultez le statut de :",
  eo: "Nur unu kontrolo samtempe. Finu aŭ kontrolu la staton de:",
};
type Review = {
  id: string;
  service: string;
  recordName: string;
  recordType: string;
  dueUTC: string;
};
type CheckStatus = {
  service: string;
  state: string;
  dueUTC: string;
  completedUTC: string;
  address: string;
  recordContent: string;
  scheduleId: string;
};
type DiscardReceipt = {
  id: string;
  service: string;
  dueUTC: string;
  discarded: boolean;
};
const labels: Record<Locale, string[]> = {
  "zh-Hans": [
    "安排一次只读检查",
    "确认只读检查",
    "查看检查状态",
    "只读取地址和这条 DNS 记录，不会修改 DNS。重启不会继续检查。",
    "没有待执行的检查",
    "只读检查已安排",
    "检查时地址与记录一致",
    "发现差异，请另行审阅后手动更新",
    "检查没有完成",
    "没有取得检查结果；请查看状态，不要重复确认。",
    "取消",
    "探测到的地址",
    "检查时的 DNS 记录",
    "本次仅向 ipify 查询公网地址，并向 Cloudflare 查询这条 DNS 记录，各查一次。开始前可以取消。",
    "取消待执行检查",
    "已取消，未发送查询",
    "正在只读检查",
    "检查已开始或结束，无法取消。请查看状态。",
    "检查已过期，未开始。",
    "审阅已撤回，没有安排检查。",
    "该检查已安排。请查看状态，确认是否仍可取消。",
    "检查完成时间（UTC）",
  ],
  "zh-Hant": [
    "安排一次唯讀檢查",
    "確認唯讀檢查",
    "查看檢查狀態",
    "只讀取位址和這筆 DNS 記錄，不會修改 DNS。重新啟動後不會繼續檢查。",
    "沒有待執行的檢查",
    "已安排唯讀檢查",
    "檢查時位址與記錄一致",
    "發現差異，請另行審閱後手動更新",
    "檢查未完成",
    "未取得檢查結果；請查看狀態，不要重複確認。",
    "取消",
    "偵測到的位址",
    "檢查時的 DNS 記錄",
    "本次僅向 ipify 查詢公網位址，並向 Cloudflare 查詢這筆 DNS 記錄，各查一次。開始前可以取消。",
    "取消待執行的檢查",
    "已取消，未傳送查詢",
    "正在唯讀檢查",
    "檢查已開始或結束，無法取消。請查看狀態。",
    "檢查已過期，未開始。",
    "審閱已撤回，沒有安排檢查。",
    "該檢查已安排。請查看狀態，確認是否仍可取消。",
    "檢查完成時間（UTC）",
  ],
  "lzh-Hant": [
    "約行一次唯讀檢驗",
    "允行唯讀檢驗",
    "察驗其狀",
    "唯讀位址與此 DNS 籙，不改 DNS。重啟則不續行。",
    "無待驗者",
    "已約檢驗",
    "檢驗之時，位址與籙相合",
    "二者有異，另審而後手改",
    "檢驗未成",
    "未得其果，宜察狀，勿重允。",
    "罷",
    "所察位址",
    "檢驗時之 DNS 籙",
    "此番惟向 ipify 察公網位址，向 Cloudflare 察此 DNS 籙，各一次。未行可罷。",
    "罷待行之驗",
    "已罷，查詢未發",
    "正在唯讀察驗",
    "察驗已行或已畢，不可罷。請察其狀。",
    "已逾期，未行其驗。",
    "審閱已撤，未約其驗。",
    "已約其驗。察其狀，以知可罷否。",
    "檢驗畢時（UTC）",
  ],
  en: [
    "Schedule one read-only check",
    "Confirm read-only check",
    "Check status",
    "Happy reads the address and this DNS record only. It does not change DNS or resume the check after a restart.",
    "No check scheduled",
    "Read-only check scheduled",
    "Address and record matched at the check",
    "Address differs. Review separately before a manual update.",
    "Check did not finish",
    "No result received. Check status rather than confirming again.",
    "Cancel",
    "Detected address",
    "DNS record at the check",
    "This checks your public IP address with ipify and reads this DNS record from Cloudflare, once each. You can cancel before the check starts.",
    "Cancel scheduled check",
    "Cancelled before any lookup",
    "Read-only check in progress",
    "The check already started or finished. Check its status.",
    "The check expired before it started.",
    "Review discarded. This check was not scheduled.",
    "This check was already scheduled. Check its status before trying to cancel.",
    "Check completed at (UTC)",
  ],
  fr: [
    "Planifier une vérification en lecture seule",
    "Confirmer la vérification",
    "Voir l’état",
    "Happy lit uniquement l’adresse et cet enregistrement DNS. Il ne modifie pas le DNS et ne reprend pas après un redémarrage.",
    "Aucune vérification planifiée",
    "Vérification planifiée",
    "L’adresse et l’enregistrement concordaient lors de la vérification",
    "L’adresse diffère. Examinez la modification avant une mise à jour manuelle.",
    "Vérification inachevée",
    "Aucun résultat reçu. Consultez l’état sans confirmer à nouveau.",
    "Annuler",
    "Adresse détectée",
    "Enregistrement DNS lors de la vérification",
    "Cette vérification demande une seule fois votre adresse IP publique à ipify et lit cet enregistrement DNS auprès de Cloudflare. Vous pouvez l’annuler avant son démarrage.",
    "Annuler la vérification planifiée",
    "Annulée avant toute consultation",
    "Vérification en cours",
    "La vérification a commencé ou est terminée. Consultez son état.",
    "La vérification a expiré avant de démarrer.",
    "Examen annulé. Aucune vérification n’a été planifiée.",
    "Cette vérification est déjà planifiée. Consultez son état avant d’essayer de l’annuler.",
    "Fin de la vérification (UTC)",
  ],
  eo: [
    "Plani unu nurlegan kontrolon",
    "Konfirmi nurlegan kontrolon",
    "Vidi staton",
    "Happy nur legas la adreson kaj ĉi tiun DNS-rekordon. Ĝi ne ŝanĝas DNS nek rekomencas la kontrolon post restartigo.",
    "Neniu planita kontrolo",
    "Nurlega kontrolo planita",
    "La adreso kaj rekordo kongruis dum la kontrolo",
    "La adreso malsamas. Aparte reviziu antaŭ mana ĝisdatigo.",
    "La kontrolo ne finiĝis",
    "Neniu rezulto ricevita. Kontrolu la staton sen rekonfirmi.",
    "Nuligi",
    "Detektita adreso",
    "DNS-rekordo dum la kontrolo",
    "La kontrolo unufoje petas vian publikan IP-adreson de ipify kaj unufoje legas ĉi tiun DNS-rekordon de Cloudflare. Vi povas nuligi antaŭ ol ĝi komenciĝas.",
    "Nuligi planitan kontrolon",
    "Nuligita antaŭ ĉiu konsulto",
    "Nurlega kontrolo okazas",
    "La kontrolo jam komenciĝis aŭ finiĝis. Kontrolu ĝian staton.",
    "La kontrolo eksvalidiĝis antaŭ ol komenciĝi.",
    "Revizio nuligita. Neniu kontrolo estis planita.",
    "Ĉi tiu kontrolo jam estas planita. Kontrolu ĝian staton antaŭ ol nuligi.",
    "Fino de la kontrolo (UTC)",
  ],
};
const text = computed(() => labels[props.locale]);
const acknowledgeCopy: Record<Locale, string> = {
  "zh-Hans": "确认已查看状态（不重发）",
  "zh-Hant": "確認已查看狀態（不重送）",
  "lzh-Hant": "已察其狀（不復發）",
  en: "Acknowledge status without resending",
  fr: "Confirmer la lecture sans renvoyer",
  eo: "Agnoski la staton sen resendo",
};
const expiredCopy: Record<Locale, string> = {
  "zh-Hans": "审阅已过期，请重新安排只读检查。",
  "zh-Hant": "審閱已逾期，請重新安排唯讀檢查。",
  "lzh-Hant": "審閱逾期，請復約唯讀之驗。",
  en: "Review expired. Schedule a new read-only check.",
  fr: "Examen expiré. Planifiez une nouvelle vérification en lecture seule.",
  eo: "La revizio eksvalidiĝis. Planu novan nurlegan kontrolon.",
};
const review = ref<Review | null>(null),
  reviewExpired = ref(false),
  result = ref<CheckStatus | null>(null),
  busy = ref(false),
  reserving = ref(false),
  unknown = ref(false),
  unconfirmedEnable = ref<Review | null>(null),
  observedAfterEnable = ref(false),
  late = ref(false),
  reviewDiscarded = ref(false),
  reviewAlreadyScheduled = ref(false);
const states: Record<string, number> = {
  idle: 4,
  scheduled_read_only: 5,
  matches: 6,
  manual_review_required: 7,
  interrupted: 8,
  read_failed: 8,
  cancelled_before_read: 15,
  reading_read_only: 16,
  expired_before_read: 18,
};
const denied = ref(false);
const disabled = computed(
  () =>
    denied.value ||
    props.blocked ||
    busy.value ||
    props.state.writeBlocked ||
    !props.enabled,
);
function indicatesActiveCheck(state?: string) {
  return state === "scheduled_read_only" || state === "reading_read_only";
}
// Keep only the shared-slot reservation when a known timer's outcome
// becomes uncertain. Never keep an old cancel ID or address for this.
const awaitingStatus = ref(false);
const activeCheck = computed(
  () => awaitingStatus.value || indicatesActiveCheck(result.value?.state),
);
watch(
  () =>
    reserving.value ||
    !!review.value ||
    !!unconfirmedEnable.value ||
    activeCheck.value,
  (occupied) => emit("check-state", props.name, occupied),
  { flush: "sync" },
);
// The gateway allows one minute for approval. dueUTC is the future
// lookup, not the approval deadline. Start conservatively before dispatch
// and recheck on click even if the page suspended its timer.
function approvalWindow() {
  const wall = Date.now(),
    mono = performance.now();
  return () => {
    const a = Date.now() - wall,
      b = performance.now() - mono;
    return a >= 0 && b >= 0 ? 60_000 - Math.max(a, b) : 0;
  };
}
let remaining: (() => number) | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
function clearReview() {
  if (timer !== undefined) clearTimeout(timer);
  timer = undefined;
  remaining = undefined;
  review.value = null;
}
function expireReview() {
  clearReview();
  reviewExpired.value = true;
}
let request: AbortController | null = null;
function reset(keepSlot = false) {
  awaitingStatus.value = keepSlot && activeCheck.value;
  request?.abort();
  request = null;
  clearReview();
  reviewExpired.value = false;
  result.value = null;
  unknown.value = awaitingStatus.value;
  unconfirmedEnable.value = null;
  observedAfterEnable.value = false;
  late.value = false;
  reviewDiscarded.value = false;
  reviewAlreadyScheduled.value = false;
  busy.value = false;
  reserving.value = false;
}
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
  ],
  () => {
    denied.value = false;
    reset();
  },
  { flush: "sync" },
);
watch(
  [
    () => props.name,
    () => props.recordName,
    () => props.recordType,
    () => props.enabled,
  ],
  () => reset(),
  { flush: "sync" },
);
watch(
  [
    () => props.state.version,
    () => props.state.appliedVersion,
    () => props.blocked,
    () => props.state.writeBlocked,
    () => props.state.canManageAccounts,
  ],
  retireRead,
  { flush: "sync" },
);
function retireRead() {
  // A configuration or permission refresh invalidates the view, but
  // cannot tell us whether an already dispatched enable committed.
  const attempted = unconfirmedEnable.value;
  reset(true);
  if (attempted) {
    unconfirmedEnable.value = attempted;
    unknown.value = true;
  }
}
onBeforeUnmount(() => {
  reset();
  emit("check-state", props.name, false);
});
function iso(s: string) {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$/.test(s);
}
function exactReview(v: Review): boolean {
  return (
    v?.service === props.name &&
    v.recordName === props.recordName &&
    v.recordType === props.recordType &&
    /^[a-f0-9]{48}$/.test(v.id) &&
    iso(v.dueUTC)
  );
}
function exactStatus(v: CheckStatus): boolean {
  const ip = (x: string) =>
    typeof x === "string" &&
    x.length <= 45 &&
    validCloudflareContent(props.recordType, x);
  return (
    v?.service === props.name &&
    Object.hasOwn(states, v.state) &&
    (v.state === "idle" ? v.dueUTC === "" : iso(v.dueUTC)) &&
    (v.scheduleId === "" ||
      (v.state === "scheduled_read_only" &&
        /^[a-f0-9]{48}$/.test(v.scheduleId))) &&
    (v.state === "matches" || v.state === "manual_review_required"
      ? ip(v.address) &&
        ip(v.recordContent) &&
        (v.state === "matches") === (v.address === v.recordContent) &&
        iso(v.completedUTC) &&
        v.completedUTC >= v.dueUTC
      : v.address === "" &&
        v.recordContent === "" &&
        (v.completedUTC ?? "") === "")
  );
}
function completeStatus(next: CheckStatus) {
  return (
    Object.keys(next).length === 7 &&
    [
      "service",
      "state",
      "dueUTC",
      "completedUTC",
      "address",
      "recordContent",
      "scheduleId",
    ].every(
      (key) =>
        Object.hasOwn(next, key) &&
        typeof next[key as keyof CheckStatus] === "string",
    )
  );
}
// Discovery is a separate local status read. Never assign result, show
// addresses, or transfer cancellation rights into the per-service workflow.
async function locate(signal: AbortSignal) {
  if (signal.aborted || disabled.value || !props.state.canManageAccounts)
    throw Error("check unavailable");
  const next = await api<CheckStatus>(
    "ddns/read-check/status",
    { name: props.name },
    signal,
  );
  if (signal.aborted || !exactStatus(next) || !completeStatus(next))
    throw Error("invalid check status");
  return indicatesActiveCheck(next.state);
}
defineExpose({ checkName: () => props.name, locate });
function acknowledgeStatus() {
  if (disabled.value || !unconfirmedEnable.value || !observedAfterEnable.value)
    return;
  // The operator acknowledges the reading, not that the original check ran.
  // An unrelated queue observation isn't actionable after acknowledgement.
  // A fresh, explicit status read can make that check available separately.
  if (result.value?.state === "scheduled_read_only")
    result.value = { ...result.value, scheduleId: "" };
  unconfirmedEnable.value = null;
  observedAfterEnable.value = false;
  unknown.value = false;
}
// Bind intent to the object shown when this control was rendered. A new
// review or status can have the same service and due time but a different ID.
function forReview(action: "enable" | "discard-review", shown: Review) {
  return () => {
    if (review.value === shown) return call(action);
  };
}
function forSchedule(shown: CheckStatus) {
  return () => {
    if (result.value === shown) return call("cancel");
  };
}
function currentActor() {
  const current = props.currentState?.();
  const { sessionStamp, ownerStamp, identityVersion } = props.state;
  return (
    !!current &&
    /^[a-f0-9]{64}$/.test(sessionStamp ?? "") &&
    /^[a-f0-9]{64}$/.test(ownerStamp ?? "") &&
    Number.isSafeInteger(identityVersion) &&
    current.sessionStamp === sessionStamp &&
    current.ownerStamp === ownerStamp &&
    current.identityVersion === identityVersion
  );
}
// A status reply carries only a service name. Bind it and the review to
// the actual displayed record, even when the parent is ahead of this row.
function readScope(state?: State | null) {
  if (!state?.canManageAccounts || state.writeBlocked) return null;
  const rows = state.services.filter((row) => row.name === props.name);
  const row = rows[0];
  const dns = row?.cloudflareDNS;
  if (
    rows.length !== 1 ||
    !row?.enabled ||
    row.kind !== "ddns" ||
    dns?.provider !== "cloudflare-v1" ||
    dns.recordName !== props.recordName ||
    dns.recordType !== props.recordType
  )
    return null;
  return JSON.stringify([
    state.sessionStamp,
    state.ownerStamp,
    state.identityVersion,
    state.version,
    state.appliedVersion,
    row.name,
    dns.provider,
    dns.credentialRef,
    dns.zoneId,
    dns.recordId,
    dns.recordName,
    dns.recordType,
    dns.content,
  ]);
}
async function call(
  action: "prepare" | "enable" | "status" | "cancel" | "discard-review",
) {
  if (
    disabled.value ||
    !props.state.canManageAccounts ||
    (action === "prepare" &&
      (unknown.value ||
        activeCheck.value ||
        review.value ||
        otherService.value))
  )
    return;
  const held = review.value,
    scheduled = result.value;
  if (
    action === "cancel" &&
    (unknown.value ||
      scheduled?.state !== "scheduled_read_only" ||
      !scheduled.scheduleId ||
      !exactStatus(scheduled))
  )
    return;
  late.value = false;
  reviewDiscarded.value = false;
  reviewAlreadyScheduled.value = false;
  if (action === "enable" || action === "discard-review") {
    if (!held || !exactReview(held)) return;
    if (!remaining || remaining() <= 0) return expireReview();
  }
  if (props.currentState && !currentActor()) return;
  // A parent refresh can precede this row's props. Confirmation, withdrawal
  // and cancellation must stay on the same record as prepare and status.
  const scope = props.currentState ? readScope(props.state) : undefined;
  function acceptsRead() {
    if (scope === undefined) return true;
    if (
      scope &&
      readScope(props.currentState?.()) === scope &&
      readScope(props.state) === scope
    )
      return true;
    retireRead();
    return false;
  }
  if (!acceptsRead()) return;
  emit("interacting");
  // A plain status request does not occupy the shared slot. A refresh of a
  // known timer keeps its reservation until the new status arrives.
  reserving.value = action !== "status" || activeCheck.value;
  if (action === "status") {
    // A failed refresh must not leave the previous address or cancel action
    // visible. Keep any unresolved enable fenced until an exact receipt.
    awaitingStatus.value = activeCheck.value;
    result.value = null;
    observedAfterEnable.value = false;
  }
  if (action === "enable" || action === "discard-review") clearReview();
  if (action === "enable" && held) {
    // A prior idle or completed observation says nothing about this new check.
    result.value = null;
    unconfirmedEnable.value = held;
  }
  const controller = new AbortController();
  request = controller;
  busy.value = true;
  try {
    if (action === "prepare") {
      reviewExpired.value = false;
      const windowLeft = approvalWindow();
      const next = await api<Review>(
        "ddns/read-check/prepare",
        { name: props.name },
        controller.signal,
      );
      if (request !== controller || !acceptsRead()) return;
      if (!exactReview(next)) throw new Error("invalid review");
      const delay = windowLeft();
      if (delay <= 0) return expireReview();
      remaining = windowLeft;
      timer = setTimeout(() => {
        if (remaining === windowLeft) expireReview();
      }, Math.ceil(delay));
      review.value = next;
    } else if (action === "discard-review" && held) {
      const receipt = await api<DiscardReceipt>(
        "ddns/read-check/discard-review",
        { name: held.service, id: held.id, dueUTC: held.dueUTC },
        controller.signal,
      );
      if (request !== controller || !acceptsRead()) return;
      if (
        receipt?.discarded !== true ||
        receipt.id !== held.id ||
        receipt.service !== held.service ||
        receipt.dueUTC !== held.dueUTC
      )
        throw new Error("invalid review discard receipt");
      reviewDiscarded.value = true;
      unknown.value = false;
    } else {
      const data =
        action === "enable" && held
          ? { id: held.id, confirm: held.id }
          : action === "cancel" && scheduled
            ? {
                name: props.name,
                scheduleId: scheduled.scheduleId,
                dueUTC: scheduled.dueUTC,
              }
            : { name: props.name };
      const next = await api<CheckStatus>(
        "ddns/read-check/" + action,
        data,
        controller.signal,
      );
      if (request !== controller || !acceptsRead()) return;
      if (
        !exactStatus(next) ||
        !completeStatus(next) ||
        (action === "enable" &&
          (next.state !== "scheduled_read_only" ||
            next.dueUTC !== held?.dueUTC ||
            next.scheduleId !== held?.id)) ||
        (action === "cancel" &&
          (next.state !== "cancelled_before_read" ||
            next.dueUTC !== scheduled?.dueUTC))
      )
        throw new Error("invalid status");
      result.value = next;
      awaitingStatus.value = false;
      // The single console review has already been consumed or superseded
      // when this service has an active check, even if its cancel ID is private.
      if (action === "status" && indicatesActiveCheck(next.state)) {
        clearReview();
        reviewExpired.value = false;
      }
      const attempted = unconfirmedEnable.value;
      if (
        action === "status" &&
        attempted &&
        (next.state !== "scheduled_read_only" ||
          next.dueUTC !== attempted.dueUTC ||
          next.scheduleId !== attempted.id)
      ) {
        // Historical or unrelated status may be useful without identifying
        // the original enable; a completed result has no schedule ID.
        observedAfterEnable.value = true;
        return;
      }
      unconfirmedEnable.value = null;
      unknown.value = false;
    }
  } catch (error) {
    if (request !== controller) return;
    if (
      error instanceof APIError &&
      (error.code === "unauthorized" || error.code === "session_state_invalid")
    ) {
      // The synchronous stamp watchers detached any replaced request.
      // The live page can still be hidden or ahead of this row's props.
      const active = error.code === "unauthorized" && currentActor();
      reset();
      if (active) {
        denied.value = true;
        emit("unauthorized");
      } else {
        unknown.value = true;
      }
      return;
    }
    if (
      action === "discard-review" &&
      error instanceof APIError &&
      error.code === "auto_check_review_already_enabled"
    ) {
      awaitingStatus.value = true;
      if (!acceptsRead()) return;
      result.value = null;
      reviewAlreadyScheduled.value = true;
      return;
    }
    if (!acceptsRead()) return;
    if (action === "cancel") {
      result.value = null;
      if (
        error instanceof APIError &&
        error.code === "auto_check_expired" &&
        scheduled
      ) {
        result.value = {
          ...scheduled,
          state: "expired_before_read",
          scheduleId: "",
        };
        return;
      }
      awaitingStatus.value = true;
      if (error instanceof APIError && error.code === "auto_check_too_late") {
        late.value = true;
        return;
      }
    }
    if (action === "enable" && held) unconfirmedEnable.value = held;
    unknown.value = true;
  } finally {
    if (request === controller) {
      request = null;
      busy.value = false;
      reserving.value = false;
    }
  }
}
</script>

<template>
  <div v-if="state.canManageAccounts && enabled" class="ddns-read-check">
    <p>{{ text[3] }}</p>
    <p
      v-if="otherService && !review && !activeCheck && !unconfirmedEnable"
      role="status"
    >
      {{ sharedSlotCopy[locale] }} <code>{{ otherService }}</code>
    </p>
    <div class="row-actions">
      <button
        type="button"
        :disabled="
          disabled || unknown || activeCheck || !!review || !!otherService
        "
        @click="call('prepare')"
      >
        {{ text[0] }}
      </button>
      <button
        v-if="result?.state === 'scheduled_read_only' && result.scheduleId"
        type="button"
        :disabled="disabled || unknown"
        :key="result.scheduleId"
        :onClick="forSchedule(result)"
      >
        {{ text[14] }}
      </button>
      <button type="button" :disabled="disabled" @click="call('status')">
        {{ text[2] }}
      </button>
    </div>
    <div v-if="review" :key="review.id" class="ddns-read-review">
      <p class="ddns-read-disclosure">{{ text[13] }}</p>
      <p>
        <code>{{ review.recordName }} · {{ review.recordType }}</code> ·
        <time :datetime="review.dueUTC">{{ review.dueUTC }}</time>
      </p>
      <button
        type="button"
        :disabled="disabled"
        :onClick="forReview('enable', review)"
      >
        {{ text[1] }}
      </button>
      <button
        type="button"
        :disabled="disabled"
        :onClick="forReview('discard-review', review)"
      >
        {{ text[10] }}
      </button>
    </div>
    <p v-if="result" role="status">
      {{ text[states[result.state]] }}
      <time
        v-if="result.dueUTC && !result.completedUTC"
        :datetime="result.dueUTC"
        >{{ result.dueUTC }}</time
      >
    </p>
    <dl v-if="result?.address">
      <div>
        <dt>{{ text[21] }}</dt>
        <dd>
          <time :datetime="result.completedUTC">{{ result.completedUTC }}</time>
        </dd>
      </div>
      <div>
        <dt>{{ text[11] }}</dt>
        <dd>
          <code>{{ result.address }}</code>
        </dd>
      </div>
      <div>
        <dt>{{ text[12] }}</dt>
        <dd>
          <code>{{ result.recordContent }}</code>
        </dd>
      </div>
    </dl>
    <p v-if="reviewExpired" role="status">{{ expiredCopy[locale] }}</p>
    <p v-if="reviewDiscarded" role="status">{{ text[19] }}</p>
    <p v-if="reviewAlreadyScheduled" role="alert">{{ text[20] }}</p>
    <p v-if="late" role="alert">{{ text[17] }}</p>
    <p v-if="unknown" role="alert">{{ text[9] }}</p>
    <button
      v-if="unconfirmedEnable && observedAfterEnable"
      type="button"
      :disabled="disabled"
      @click="acknowledgeStatus"
    >
      {{ acknowledgeCopy[locale] }}
    </button>
  </div>
</template>
