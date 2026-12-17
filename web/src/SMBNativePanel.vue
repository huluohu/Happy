<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import {
  listenerCode,
  validListenerCode,
  migrationLabels,
} from "./smb-native-migration";
import type { Locale } from "./preferences";
import {
  smbNativeCopy,
  smbLocalEncryptedScope,
  smbAfterPause,
  smbPauseReviewRequired,
  smbNativeRecovery,
  smbRetirementCopy,
  smbDataAccessCopy,
  smbDataAccessImpact,
  smbDedicatedImpact,
  smbReceiptHistory,
  smbAccountFormat,
  smbLastCheck,
  smbSuspensionHelp,
} from "./smb-native-locales";
import {
  dedicatedTemplate,
  smbSetup,
  nativePort,
  smbListenerCheck,
  smbCandidateCopy,
  smbOfflinePin,
  smbBinaryHelp,
} from "./smb-native-setup";
import { messages } from "./locales";
import {
  smbFirstSaveCopy,
  smbFirstWorkspaceCopy,
  smbWorkspaceRevokeCopy,
  smbDedicatedMigrationCopy,
  useNativeSMBFirstSave,
} from "./smb-native-first-save";
import {
  readNativeSMBStatus,
  readNativeSMBDataAccess,
  reviewNativeSMBDataAccess,
  executeNativeSMBDataAccess,
  reviewNativeSMBRetirement,
  readNativeSMBRetirement,
  executeNativeSMBRetirement,
  type NativeSMBStatus,
} from "./smb-native-api";

const props = defineProps<{
  active: boolean;
  owner: string;
  session: string;
  locale: Locale;
}>();
const eligible = computed(
  () => props.active && !!props.owner && !!props.session,
);
const {
  view: firstView,
  approval: firstApproval,
  pending: firstPending,
  outcome: firstOutcome,
  canReview: canReviewFirst,
  read: readFirst,
  review: reviewFirst,
  confirm: confirmFirst,
  reset: resetFirst,
  hide: hideFirst,
} = useNativeSMBFirstSave(
  () => ({ owner: props.owner, session: props.session }),
  () => eligible.value && !!secureOrigin() && !isHidden(),
);
const firstCopy = computed(() => smbFirstSaveCopy[props.locale]);
const firstWorkspaceCopy = computed(() => smbFirstWorkspaceCopy[props.locale]);
const firstMigrationCopy = computed(
  () => smbDedicatedMigrationCopy[props.locale],
);
const workspaceRevokeCopy = computed(
  () => smbWorkspaceRevokeCopy[props.locale],
);
const firstWorkspace = computed(
  () => firstApproval.value?.workspace ?? firstView.value?.workspace,
);
const bindConfirmFirst = computed(() => {
  const reviewed = firstApproval.value;
  return () => reviewed && confirmFirst(reviewed);
});
const copy = computed(() => smbNativeCopy[props.locale]);
const recovery = computed(() => smbNativeRecovery[props.locale]);
const common = computed(() => messages[props.locale]);
const current = ref<NativeSMBStatus | null>(null);
const pending = ref(false);
const unavailable = ref("");
const expired = ref(false);
const showRecoveryGuide = ref(false);
const lastObservedAt = ref<number>();
const lastObservationTime = computed(() =>
  lastObservedAt.value === undefined
    ? ""
    : new Intl.DateTimeFormat(props.locale, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      }).format(lastObservedAt.value),
);
// Use the same short listener-observation window as private FRP. This
// read never polls and a listening snapshot does not establish client access.
const OBSERVATION_MS = 3000;
type ReadingTime = { mono: number; wall: number };
const readTime = (): ReadingTime => ({
  mono: typeof performance === "undefined" ? Date.now() : performance.now(),
  wall: Date.now(),
});
let observedAt: ReadingTime | undefined;
let expiryTimer: ReturnType<typeof setTimeout> | undefined;
let inFlight: AbortController | null = null;
function elapsed(start: ReadingTime) {
  const now = readTime();
  const mono = now.mono - start.mono;
  const wall = now.wall - start.wall;
  return mono < 0 || wall < 0 ? Infinity : Math.max(mono, wall);
}
const isHidden = () => document.visibilityState === "hidden";
function clearObservation() {
  originalCode.value = "";
  migrationResult.value = "";
  compared.value = undefined;
  clearTimeout(expiryTimer);
  observedAt = undefined;
  current.value = null;
}
function expireObservation() {
  clearObservation();
  expired.value = true;
}
// This local draft holds only ports, a template and an optional recorded hash.
// It expires on a fresh read or owner/visibility change and cannot start SMB.
type SetupKind = "new" | "edit";
type PinEntry = { digest: string; confirmed: boolean };
const setup = ref<{
  kind: SetupKind;
  stem: string;
  port: string;
  management: string;
  accounts: number;
  output: string;
  pin?: PinEntry;
}>();
const setupCopy = computed(() => smbSetup[props.locale]);
const canPrepare = computed(() => {
  const s = current.value;
  return (
    !!s &&
    !dialog.value &&
    !pending.value &&
    (!s.enabled ||
      (s.listening && s.revokeDataAccess && !s.dedicatedAccountTransports))
  );
});
const beginSetup = computed(() => {
  const source = current.value;
  const open = (kind: SetupKind) => {
    if (
      !eligible.value ||
      isHidden() ||
      !source ||
      source !== current.value ||
      !canPrepare.value ||
      !observedAt ||
      elapsed(observedAt) >= OBSERVATION_MS ||
      (kind === "new" && source.enabled)
    )
      return;
    clearObservation();
    editExpected("");
    editMigration("");
    setup.value = {
      kind,
      stem: "dedicated",
      port: "",
      management: "",
      accounts: 1,
      output: "",
    };
  };
  return { fresh: () => open("new"), edit: () => open("edit") };
});
// Match smbCandidateName in smb_native_stage_linux.go. Only the native
// command can verify the absolute path, original identity and nonexistence.
const candidateName = computed(() => {
  const draft = setup.value;
  return draft?.kind === "edit" &&
    /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(draft.stem)
    ? draft.stem + ".candidate.json"
    : "";
});
const candidateEvents = computed(() => {
  const draft = setup.value;
  const update = (stem: string) => {
    if (
      !draft ||
      draft !== setup.value ||
      draft.kind !== "edit" ||
      !eligible.value ||
      isHidden()
    )
      return;
    draft.output = "";
    draft.pin = undefined;
    draft.stem = stem;
  };
  const transfer = (event: TextTransfer) => {
    if (rejectTransfer(event)) update("");
  };
  return {
    paste: transfer,
    drop: transfer,
    input: (event: Event) => {
      const field = event.target as HTMLInputElement;
      if (!/^[a-zA-Z0-9_-]{0,64}$/.test(field.value)) field.value = "";
      update(field.value);
    },
  };
});
// The original remains the source of the reviewed pin. Every later step
// addresses the distinct sibling that stage-dedicated creates, never the original.
const selectedProfile = computed(() =>
  setup.value?.kind === "edit"
    ? '"${SMB_PROFILE%/*}/' + candidateName.value + '"'
    : '"$SMB_PROFILE"',
);
// The operator verifies the file. Never select a different build through PATH.
const reviewedBinaryCheck =
  '[[ "$HAPPY_BIN" == /* && -f "$HAPPY_BIN" && -x "$HAPPY_BIN" && ! -L "$HAPPY_BIN" ]]';
const reviewedBinary = reviewedBinaryCheck + ' && "$HAPPY_BIN"';
// Saved before shutdown. Take the operator's reviewed digest as input;
// never substitute a hash of whatever file happens to be present at launch.
const offlinePin = computed(
  () => String.raw`(
  export LC_ALL=C &&
  set -o pipefail &&
  (( UID == EUID && EUID != 0 )) &&
  shopt -u nocasematch &&
  unset -v happy_copy happy_pin happy_confirm happy_pair &&
  [[ $SMB_PROFILE =~ ^/[A-Za-z0-9._/-]{1,511}$ && $SMB_PROFILE != */ &&
     $SMB_PROFILE != *//* && ! $SMB_PROFILE =~ /[.]{1,2}(/|$) &&
     $REVIEWED_SHA256 =~ ^[a-f0-9]{64}$ ]] &&
  happy_copy=${selectedProfile.value} &&
  [[ "$happy_copy" != "$SMB_PROFILE" && -f "$happy_copy" && ! -L "$happy_copy" &&
     -f "$SMB_PROFILE" && ! -L "$SMB_PROFILE" ]] &&
  IFS= read -r -p 'SHA-256: ' happy_pin &&
  [[ $happy_pin =~ ^[a-f0-9]{64}$ && "$happy_pin" != "$REVIEWED_SHA256" ]] &&
  IFS= read -r -p 'REVIEWED: ' happy_confirm &&
  [[ "$happy_confirm" == REVIEWED ]] &&
  happy_match_pair() {
    builtin printf '%s  %s\n' "$REVIEWED_SHA256" "$SMB_PROFILE" "$happy_pin" "$happy_copy" |
      sha256sum --check --strict --status -
  } &&
  happy_match_pair &&
  happy_pair=$(${reviewedBinary} smb-profile-check --require-dedicated-account-transports \
    --profile="$happy_copy" --data="$HAPPY_APP_DATA" \
    --management-listen="$HAPPY_HTTPS_LISTEN" \
    --original-profile="$SMB_PROFILE" --original-sha256="$REVIEWED_SHA256" \
    --candidate-sha256="$happy_pin") &&
  [[ "$happy_pair" == 'smb_dedicated_pair_matches approval_not_checked listeners_not_checked' ]] &&
  builtin printf '%s\n' "$happy_pair" >&2 &&
  happy_match_pair &&
  builtin printf '%s=%q %s=%q\n' --smb-native-profile "$happy_copy" \
    --smb-native-profile-sha256 "$happy_pin"
)`,
);
const template = computed(() =>
  setup.value?.kind === "edit"
    ? candidateName.value
      ? reviewedBinary +
        ' smb-profile-stage-dedicated --profile="$SMB_PROFILE" --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" --reviewed-profile-sha256="$REVIEWED_SHA256" --candidate=' +
        candidateName.value +
        " --confirm-offline-candidate"
      : ""
    : dedicatedTemplate(
        setup.value?.port ?? "",
        setup.value?.management ?? "",
        setup.value?.accounts,
      ),
);
// Check the original text before the single-line input strips CR/LF.
// Leave ordinary one-line transfers to the browser (selection and undo).
type TextTransfer = ClipboardEvent | DragEvent;
function rejectTransfer(event: TextTransfer) {
  try {
    const transfer =
      "dataTransfer" in event ? event.dataTransfer : event.clipboardData;
    const text = transfer?.getData("text/plain");
    if (typeof text === "string" && text.length && !/[\r\n]/.test(text))
      return false;
  } catch {
    // An inaccessible transfer cannot be checked.
  }
  event.preventDefault();
  return true;
}
function transferPort(name: "port" | "management", event: TextTransfer) {
  if (rejectTransfer(event)) updatePort(name, "");
}
function editPort(name: "port" | "management", event: Event) {
  updatePort(name, (event.target as HTMLInputElement).value);
}
function updatePort(name: "port" | "management", value: string) {
  const draft = setup.value;
  if (!draft || draft.kind !== "new") return;
  draft.output = "";
  draft.pin = undefined;
  draft[name] = /^[0-9]{0,5}$/.test(value) ? value : "";
}
const changeAccounts = computed(() => {
  const draft = setup.value;
  return (event: Event) => {
    if (
      !draft ||
      setup.value !== draft ||
      draft.kind !== "new" ||
      !eligible.value ||
      isHidden()
    )
      return;
    const value = (event.target as HTMLSelectElement).value;
    draft.output = "";
    draft.pin = undefined;
    draft.accounts = /^[123]$/.test(value) ? Number(value) : 0;
  };
});
function generateTransport() {
  if (!setup.value || !eligible.value || isHidden()) return;
  setup.value.output = template.value;
  setup.value.pin = template.value
    ? { digest: "", confirmed: false }
    : undefined;
}
// Never hash the placeholder template. The selected file and the local
// admission check stay on the native host. Each edit retires its old control.
function transferPin(entry: PinEntry, event: TextTransfer) {
  if (!rejectTransfer(event)) return;
  const draft = setup.value;
  if (!draft || draft.pin !== entry || !eligible.value || isHidden()) return;
  draft.pin = { digest: "", confirmed: false };
}
function editPin(entry: PinEntry, event: Event) {
  const draft = setup.value;
  if (!draft || draft.pin !== entry || !eligible.value || isHidden()) return;
  const input = event.target as HTMLInputElement;
  if (!/^[0-9a-f]{0,64}$/.test(input.value)) input.value = "";
  draft.pin = { digest: input.value, confirmed: false };
}
function confirmPin(entry: PinEntry) {
  const draft = setup.value;
  if (
    !draft ||
    draft.pin !== entry ||
    !draft.output ||
    draft.output !== template.value ||
    !eligible.value ||
    isHidden() ||
    !/^[0-9a-f]{64}$/.test(entry.digest)
  )
    return;
  draft.pin = { digest: entry.digest, confirmed: true };
}
function checkObservation() {
  if (isHidden()) {
    hideFirst();
    setup.value = undefined;
    editExpected("");
    editMigration("");
  }
  if (isHidden()) dismiss();
  if (isHidden() && inFlight) {
    const old = inFlight;
    inFlight = null;
    old.abort();
    pending.value = false;
    expireObservation();
  }
  if (observedAt && (isHidden() || elapsed(observedAt) >= OBSERVATION_MS))
    expireObservation();
}
function reset() {
  resetFirst();
  editExpected("");
  editMigration("");
  setup.value = undefined;
  dismiss();
  inFlight?.abort();
  inFlight = null;
  clearObservation();
  pending.value = false;
  unavailable.value = "";
  expired.value = false;
  showRecoveryGuide.value = false;
  lastObservedAt.value = undefined;
}
watch(() => [props.active, props.owner, props.session], reset, {
  flush: "sync",
});
onMounted(() => {
  document.addEventListener("visibilitychange", checkObservation);
  window.addEventListener("focus", checkObservation);
});
onUnmounted(() => {
  document.removeEventListener("visibilitychange", checkObservation);
  window.removeEventListener("focus", checkObservation);
  reset();
});

async function read() {
  if (!eligible.value || inFlight || isHidden() || action) return;
  setup.value = undefined;
  checked.clear();
  const receipt = !!outcome.value || targets.value.has(account.value);
  // The first account draft can outlive a listener observation, never its
  // approval. Keep it hidden until the same listener scope is confirmed.
  const preserve =
    dialog.value && (receipt || targets.value.size > 0 || accountValid.value);
  if (preserve) {
    dialogGeneration.value++;
    // A failed preview or an explicit refusal before dispatch can be
    // reviewed again. Previously submitted targets need their own receipts.
    const unsent = outcome.value;
    const previewOnly =
      (unsent === "noReview" || unsent === "pauseReview") &&
      !targets.value.has(account.value);
    clearReview();
    if (previewOnly) outcome.value = unsent;
    else if (receipt) outcome.value = "unknown";
  } else dismiss();
  const op = new AbortController();
  inFlight = op;
  pending.value = true;
  clearObservation();
  unavailable.value = "";
  expired.value = false;
  const started = readTime();
  const origin = secureOrigin();
  const active = () =>
    origin === secureOrigin() &&
    eligible.value &&
    inFlight === op &&
    !op.signal.aborted;
  try {
    const status = await readNativeSMBStatus(
      { owner: props.owner, session: props.session },
      op.signal,
    );
    if (active()) {
      const remaining = OBSERVATION_MS - elapsed(started);
      if (remaining <= 0 || isHidden()) {
        if (dialog.value) {
          if (isHidden() || !sameListener(status)) dismiss();
          else suspendReceipts();
        }
        expireObservation();
        return;
      }
      observedAt = started;
      current.value = status;
      if (dialog.value && !sameListener(status)) dismiss();
      else if (receiptRecovery.value === "offline")
        receiptRecovery.value = "receipts";
      lastObservedAt.value = started.wall;
      showRecoveryGuide.value = status.enabled && !status.listening;
      expiryTimer = setTimeout(() => {
        if (observedAt === started) expireObservation();
      }, remaining);
      return current.value;
    }
  } catch (error) {
    if (active()) {
      unavailable.value =
        typeof error === "object" && error && "message" in error
          ? String(error.message)
          : "smb_native_unavailable";
      // A definitive refusal or absence supersedes the previous authorized
      // listener observation. A transient read failure does not.
      if (
        unavailable.value === "smb_native_forbidden" ||
        unavailable.value === "smb_native_not_enabled"
      ) {
        dismiss();
        showRecoveryGuide.value = false;
        lastObservedAt.value = undefined;
      } else if (dialog.value) suspendReceipts();
    }
  } finally {
    if (inFlight === op) {
      inFlight = null;
      pending.value = false;
    }
  }
}
// A separate, explicit read verifies only the public shape of the v1 local
// template. Never carry the pre-restart setup, its pin or a previous observation.
const expected = ref({ port: "" });
const compared = ref<
  | "match"
  | "offline"
  | "address"
  | "shares"
  | "dedicated"
  | "encrypted"
  | "encryptedLocal"
  | "policy"
>();
const listenerCopy = computed(() => smbListenerCheck[props.locale]);
function secureOrigin() {
  const origin = window.location?.origin;
  return origin?.startsWith("https://") ? origin : "";
}
function editExpected(port: string) {
  compared.value = undefined;
  expected.value = { port: /^[0-9]{0,5}$/.test(port) ? port : "" };
}
function transferExpected(event: TextTransfer) {
  if (rejectTransfer(event)) editExpected("");
}
const verifyListener = computed(() => {
  const entry = expected.value;
  const owner = props.owner,
    session = props.session,
    origin = secureOrigin();
  const active = () =>
    !!origin &&
    origin === secureOrigin() &&
    owner === props.owner &&
    session === props.session &&
    eligible.value &&
    entry === expected.value &&
    !isHidden() &&
    !setup.value &&
    !dialog.value;
  return async () => {
    if (!active() || !nativePort(entry.port)) return;
    const status = await read();
    if (
      !active() ||
      !status ||
      status !== current.value ||
      !observedAt ||
      elapsed(observedAt) >= OBSERVATION_MS
    )
      return;
    if (!status.enabled || !status.listening) compared.value = "offline";
    else if (status.encryptionRequired)
      compared.value = status.address?.startsWith("127.0.0.1:")
        ? "encryptedLocal"
        : "encrypted";
    else if (status.address !== "127.0.0.1:" + entry.port)
      compared.value = "address";
    else if (status.additionalShares?.length || status.writableWorkspace)
      compared.value = "shares";
    else if (!status.dedicatedAccountTransports) compared.value = "dedicated";
    else if (
      status.share === "happy" &&
      status.readOnly === true &&
      status.signingRequired === true
    )
      compared.value = "match";
    else compared.value = "policy";
  };
});
const migration = computed(() => migrationLabels[props.locale]);
const migrationInput = ref({ code: "" });
const originalCode = ref("");
const migrationResult = ref<
  "" | "notShared" | "different" | "unavailable" | "matched"
>("");
function editMigration(code: string) {
  migrationResult.value = "";
  originalCode.value = "";
  migrationInput.value = { code };
}
function inputMigration(event: Event) {
  const field = event.target as HTMLInputElement;
  // Reject pasted profile data rather than trimming, truncating, or repairing it.
  if (
    !"HAPPY-SMB-1-".startsWith(field.value) &&
    !/^HAPPY-SMB-1-[a-f0-9]{0,64}$/.test(field.value)
  )
    field.value = "";
  editMigration(field.value);
}
function transferMigration(event: TextTransfer) {
  if (rejectTransfer(event)) editMigration("");
}
const migrationActions = computed(() => {
  const entry = migrationInput.value;
  const owner = props.owner;
  const session = props.session;
  const origin = secureOrigin();
  const active = () =>
    !!origin &&
    origin === secureOrigin() &&
    owner === props.owner &&
    session === props.session &&
    entry === migrationInput.value &&
    eligible.value &&
    !isHidden() &&
    !setup.value &&
    !dialog.value;
  const check = async (capture: boolean) => {
    if (
      !active() ||
      pending.value ||
      running.value ||
      (!capture && !validListenerCode(entry.code))
    )
      return;
    const status = await read();
    const live = () =>
      active() &&
      status === current.value &&
      !!observedAt &&
      elapsed(observedAt) < OBSERVATION_MS;
    if (!status || !live()) return;
    if (capture && (!permits(status, true) || permits(status, false))) {
      migrationResult.value = "notShared";
      return;
    }
    if (!capture && !permits(status, false)) {
      migrationResult.value = "unavailable";
      return;
    }
    try {
      const code = await listenerCode(status);
      if (!live()) return;
      if (capture) originalCode.value = code;
      else
        migrationResult.value = code === entry.code ? "matched" : "different";
    } catch {
      if (live()) unavailable.value = "smb_native_unavailable";
    }
  };
  return {
    capture: () => check(true),
    verify: () => check(false),
    input: (event: Event) => {
      if (active()) inputMigration(event);
    },
    transfer: (event: TextTransfer) => {
      if (active()) transferMigration(event);
      else event.preventDefault();
    },
  };
});

const dialog = ref(false);
const dataOnly = ref(false);
const dialogGeneration = ref(0);
// A failed listener read is neither a process restart nor proof the
// previous action is still in effect. Keep only the account names in memory.
const receiptRecovery = ref<"" | "offline" | "receipts">("");
function suspendReceipts() {
  if (isHidden() || !targets.value.size) return dismiss();
  dialogGeneration.value++;
  clearReview();
  checked.clear();
  if (!targets.value.has(account.value)) account.value = [...targets.value][0]!;
  outcome.value = "unknown";
  receiptRecovery.value = "offline";
}
function permits(status: NativeSMBStatus, data: boolean) {
  return (
    status.enabled &&
    status.listening &&
    (data
      ? status.revokeDataAccess === true
      : status.dedicatedAccountTransports === true)
  );
}
// This snapshot identifies the visible scope, not a running process. Even
// when it matches, only a fresh per-account receipt can establish an outcome.
let dialogScope = "";
let allowUpgrade = false;
const allowOfflineSuspension = ref(false);
function listenerScope(status: NativeSMBStatus) {
  return JSON.stringify([
    status.address,
    status.share,
    [...(status.additionalShares ?? [])].sort(),
    status.writableWorkspace,
    status.savedDedicatedLoopback,
    status.savedWritableWorkspace,
    status.readOnly,
    status.signingRequired,
    status.encryptionRequired,
    status.dedicatedAccountTransports,
    status.revokeDataAccess,
  ]);
}
function sameListener(status: NativeSMBStatus) {
  return (
    permits(status, dataOnly.value) && listenerScope(status) === dialogScope
  );
}
function openDialog(data: boolean) {
  const status = current.value;
  if (
    !eligible.value ||
    dialog.value ||
    pending.value ||
    action ||
    isHidden() ||
    !status ||
    !permits(status, data) ||
    !observedAt ||
    elapsed(observedAt) >= OBSERVATION_MS
  )
    return;
  dialogScope = listenerScope(status);
  // The generated v2 sibling is for explicit native profile startup.
  // Saved V3/V4 custody accepts only the exact reviewed v1 input; replacing it
  // with this sibling is not a supported way to retain a suspension.
  allowOfflineSuspension.value = !status.savedDedicatedLoopback;
  allowUpgrade =
    !data && !!status.dedicatedAccountTransports && !!status.revokeDataAccess;
  dataOnly.value = data;
  editExpected("");
  editMigration("");
  dialog.value = true;
}
// Do not let a detached handler address a replacement dialog or a different operation.
const dialogActions = computed(() => {
  const generation = dialogGeneration.value;
  const valid = () => generation === dialogGeneration.value && dialog.value;
  return {
    edit: (e: Event) => {
      if (valid()) edit(e);
    },
    transfer: (e: TextTransfer) => {
      if (valid()) transferAccount(e);
      else e.preventDefault();
    },
    review: () => {
      if (valid()) return act("review");
    },
    receipt: () => {
      if (valid()) return act("receipt");
    },
    dismiss: () => {
      if (valid()) dismiss();
    },
    recheck: (name: string) => () => {
      if (valid()) return recheck(name);
    },
  };
});
const fieldID = (key: string) =>
  "native-smb-" + (dataOnly.value ? "data-" : "") + key;

const account = ref("");
// Match core.ValidNativeSMBAccount without normalizing the target. A
// maxlength could silently turn a longer paste into another valid name.
const accountValid = computed(
  () =>
    /^[a-z_][a-z0-9_-]{0,31}$/.test(account.value) &&
    !["root", "nobody", "guest"].includes(account.value),
);
const rejectedTransfer = ref(false);
const invalidAccount = computed(
  () => rejectedTransfer.value || (!!account.value && !accountValid.value),
);
const review = ref("");
const afterPause = computed(() => review.value.startsWith("after-pause."));
// Only names the operator has confirmed here or obtained an authorized receipt
// for. This is neither a directory of accounts nor proof of a completed action.
const targets = ref(new Set<string>());
// Display only: a previous observation never authorizes an action.
type Receipt = Awaited<ReturnType<typeof readNativeSMBRetirement>> | "unknown";
const checked = reactive(new Map<string, Receipt>());
function lastCheck(name: string) {
  const state = checked.get(name);
  if (dataOnly.value && state === "settled")
    return smbDataAccessCopy[props.locale][8];
  return state ? smbLastCheck[props.locale][state] : "";
}
// Offline only. Do not reuse the source variables of an earlier migration.
// Send the same privately entered account to both commands, never via argv.
const suspensionCandidate = "${SMB_ACTIVE_PROFILE%/*}/$SMB_NEW_CANDIDATE";
const suspensionCommand = String.raw`(
  ${reviewedBinaryCheck} &&
  unset -v happy_smb_target &&
  IFS= read -r happy_smb_target &&
  builtin printf '%s\n' "$happy_smb_target" |
    "$HAPPY_BIN" smb-profile-stage-suspension --profile="$SMB_ACTIVE_PROFILE" \
      --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" \
      --reviewed-profile-sha256="$SMB_ACTIVE_SHA256" \
      --candidate="$SMB_NEW_CANDIDATE" --confirm-offline-candidate &&
  ${reviewedBinaryCheck} &&
  builtin printf '%s\n' "$happy_smb_target" |
    "$HAPPY_BIN" smb-profile-check --require-dedicated-account-transports \
      --require-suspended-account-stdin --profile="${suspensionCandidate}" \
      --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"
)`;
const reviewNumber = ref(0);
const confirmReviewed = computed(() => {
  const number = reviewNumber.value;
  return () => {
    if (number === reviewNumber.value) return act("confirm");
  };
});
const outcome = ref<
  "pending" | "retry" | "settled" | "unknown" | "noReview" | "pauseReview" | ""
>("");
// A listener check or an absent receipt never authorizes resubmission.
// Only an explicit retry result enables review again for this selection.
const receiptOnly = computed(
  () =>
    outcome.value === "pending" ||
    outcome.value === "settled" ||
    outcome.value === "unknown",
);
const running = ref(false);
const retirementCopy = computed(() =>
  dataOnly.value
    ? smbDataAccessCopy[props.locale]
    : smbRetirementCopy[props.locale],
);
const resultCopy = computed(() =>
  outcome.value === "pauseReview"
    ? smbPauseReviewRequired[props.locale]
    : outcome.value
      ? retirementCopy.value[
          (
            {
              pending: 6,
              retry: 7,
              settled: 8,
              unknown: 9,
              noReview: 11,
            } as const
          )[outcome.value]
        ]
      : "",
);
let action: AbortController | null = null;
let expiry: ReturnType<typeof setTimeout> | undefined;
// The server verifies its own 60-second stamp. Do not compare that stamp
// with a browser wall clock; bound the entire local round trip instead.
const REVIEW_MS = 55000;
let reviewStarted: ReadingTime | undefined;
function dropToken() {
  clearTimeout(expiry);
  reviewStarted = undefined;
  review.value = "";
}
function expireUnsent() {
  dropToken();
  outcome.value = targets.value.has(account.value) ? "unknown" : "noReview";
}
function clearReview() {
  dropToken();
  rejectedTransfer.value = false;
  action?.abort();
  action = null;
  outcome.value = "";
  running.value = false;
}
function dismiss() {
  dialogScope = "";
  allowUpgrade = allowOfflineSuspension.value = false;
  dialogGeneration.value++;
  dataOnly.value = false;
  receiptRecovery.value = "";
  clearReview();
  account.value = "";
  checked.clear();
  targets.value.clear();
  dialog.value = false;
}
function transferAccount(event: TextTransfer) {
  if (!rejectTransfer(event)) return;
  if (action || pending.value || receiptRecovery.value) return;
  // Reject the edit, not the existing receipt. In particular a dispatched
  // account must not be presented as a fresh draft after a rejected drop.
  if (receiptOnly.value || targets.value.has(account.value)) {
    if (review.value) expireUnsent();
    return;
  }
  clearReview();
  account.value = "";
  rejectedTransfer.value = true;
}
function edit(event: Event) {
  if (action || pending.value || receiptRecovery.value) return;
  clearReview();
  account.value = (event.target as HTMLInputElement).value;
  if (targets.value.has(account.value)) outcome.value = "unknown";
}
function recheck(name: string) {
  if (
    !eligible.value ||
    !dialog.value ||
    isHidden() ||
    action ||
    pending.value ||
    !targets.value.has(name)
  )
    return;
  clearReview();
  account.value = name;
  return act("receipt");
}
async function act(mode: "review" | "confirm" | "receipt") {
  if (
    !eligible.value ||
    !dialog.value ||
    isHidden() ||
    action ||
    !accountValid.value ||
    pending.value ||
    receiptRecovery.value === "offline" ||
    (receiptRecovery.value === "receipts" && mode !== "receipt") ||
    (mode === "confirm" && !review.value) ||
    (mode === "review" && (!!review.value || receiptOnly.value))
  )
    return;
  if (
    mode === "confirm" &&
    (!reviewStarted || elapsed(reviewStarted) >= REVIEW_MS)
  ) {
    expireUnsent();
    return;
  }
  const data = dataOnly.value;
  const target = account.value;
  const identity = { owner: props.owner, session: props.session };
  const op = new AbortController();
  action = op;
  running.value = true;
  outcome.value = "";
  const currentAction = () =>
    action === op &&
    !op.signal.aborted &&
    !isHidden() &&
    eligible.value &&
    dialog.value &&
    data === dataOnly.value &&
    target === account.value;
  try {
    if (mode === "receipt") {
      dropToken();
      checked.delete(account.value);
      const state = await (
        data ? readNativeSMBDataAccess : readNativeSMBRetirement
      )(identity, account.value, op.signal);
      if (currentAction()) {
        targets.value.add(account.value);
        checked.set(account.value, state);
        if (state === "retry") receiptRecovery.value = "";
        outcome.value = state;
      }
    } else if (mode === "review") {
      checked.clear();
      const started = readTime();
      const token = await (
        data ? reviewNativeSMBDataAccess : reviewNativeSMBRetirement
      )(identity, account.value, op.signal);
      if (currentAction()) {
        const remaining = REVIEW_MS - elapsed(started);
        if (
          remaining <= 0 ||
          (!allowUpgrade && token.startsWith("after-pause."))
        ) {
          expireUnsent();
          return;
        }
        reviewStarted = started;
        reviewNumber.value++;
        review.value = token;
        expiry = setTimeout(() => {
          if (reviewStarted === started) expireUnsent();
        }, remaining);
      }
    } else {
      // A lost response still needs readback, never a second implicit submit.
      const token = review.value;
      const upgrade = afterPause.value;
      const previous = targets.value.has(target);
      dropToken();
      targets.value.add(account.value);
      const state = data
        ? await executeNativeSMBDataAccess(
            identity,
            account.value,
            token,
            op.signal,
          )
        : await executeNativeSMBRetirement(
            identity,
            account.value,
            token,
            op.signal,
            upgrade,
          );
      if (currentAction()) {
        if (state === "pauseReview") {
          if (!data && !upgrade && allowUpgrade && !previous) {
            targets.value.delete(target);
            outcome.value = "pauseReview";
          } else outcome.value = "unknown";
        } else outcome.value = state;
      }
    }
  } catch (error) {
    if (currentAction()) {
      const reason =
        error && typeof error === "object" && "message" in error
          ? error.message
          : "";
      if (
        reason === "smb_native_forbidden" ||
        reason === "smb_native_not_enabled"
      ) {
        reset();
        unavailable.value = reason;
        return;
      }
      dropToken();
      if (mode === "receipt" && targets.value.has(account.value))
        checked.set(account.value, "unknown");
      outcome.value = mode === "review" ? "noReview" : "unknown";
    }
  } finally {
    if (action === op) {
      action = null;
      running.value = false;
    }
  }
}
</script>

<template>
  <section v-if="eligible" aria-labelledby="native-smb-title" class="surface">
    <h2 id="native-smb-title">{{ copy[0] }}</h2>
    <p>{{ copy[7] }}</p>
    <button
      type="button"
      :disabled="pending || running"
      data-testid="native-smb-read"
      @click="read"
    >
      {{ expired || showRecoveryGuide ? recovery.recheck : copy[1] }}
    </button>
    <details v-if="secureOrigin() && firstView !== null && !setup && !dialog">
      <summary>{{ firstCopy.title }}</summary>
      <button
        type="button"
        data-testid="native-smb-first-read"
        :disabled="firstPending"
        @click="readFirst"
      >
        {{ firstCopy.read }}
      </button>
      <p v-if="firstView" data-testid="native-smb-first-port">
        {{ firstCopy.port }} {{ firstView.port }}
      </p>
      <p v-if="firstView?.state === 'ready'">{{ firstCopy.ready }}</p>
      <p v-if="firstView?.state === 'legacy'">{{ firstMigrationCopy[0] }}</p>
      <p
        v-if="firstView?.state === 'legacy' && firstView.migrationInterrupted"
        role="status"
        data-testid="native-smb-migration-interrupted"
      >
        {{ firstMigrationCopy[4] }}
      </p>
      <dl v-if="firstWorkspace" data-testid="native-smb-first-workspace">
        <dt>{{ firstWorkspaceCopy[0] }}</dt>
        <dd>
          {{ firstWorkspace.name }}
          <code>{{ firstWorkspace.directoryId.slice(0, 12) }}</code>
        </dd>
        <dt>{{ firstWorkspaceCopy[1] }}</dt>
        <dd>{{ firstWorkspace.writers.join(", ") }}</dd>
      </dl>
      <p v-if="firstView?.state === 'blocked'" role="status">
        {{ firstCopy.blocked }}
      </p>
      <p
        v-if="
          firstView?.state === 'saved' &&
          firstOutcome !== 'confirmed' &&
          firstOutcome !== 'migrated'
        "
        role="status"
        data-testid="native-smb-first-saved"
      >
        {{ firstCopy.saved }}
      </p>
      <p v-if="firstView?.state === 'saved' && firstView.workspace">
        {{ workspaceRevokeCopy[0] }}
      </p>
      <p
        v-if="firstView?.state === 'revoked' && firstOutcome !== 'revoked'"
        role="status"
      >
        {{ workspaceRevokeCopy[3] }}
      </p>
      <button
        v-if="canReviewFirst"
        type="button"
        data-testid="native-smb-first-review"
        @click="reviewFirst"
      >
        {{
          firstView?.state === "legacy"
            ? firstMigrationCopy[1]
            : firstView?.state === "saved"
              ? workspaceRevokeCopy[1]
              : firstCopy.review
        }}
      </button>
      <button
        v-if="firstApproval"
        type="button"
        data-testid="native-smb-first-confirm"
        :disabled="firstPending"
        v-on="{ click: bindConfirmFirst }"
      >
        {{
          firstApproval.dedicatedMigration
            ? firstMigrationCopy[2]
            : firstApproval.revision === 1
              ? workspaceRevokeCopy[2]
              : firstApproval.workspace
                ? firstWorkspaceCopy[2]
                : firstCopy.confirm
        }}
      </button>
      <p v-if="firstPending" role="status">{{ common.pending }}</p>
      <p
        v-if="firstOutcome"
        role="status"
        data-testid="native-smb-first-result"
        :data-state="firstOutcome"
      >
        {{
          firstOutcome === "migrated"
            ? firstMigrationCopy[3]
            : firstOutcome === "revoked"
              ? workspaceRevokeCopy[3]
              : firstCopy[firstOutcome]
        }}
      </p>
    </details>
    <details v-if="secureOrigin() && !setup && !dialog">
      <summary>{{ listenerCopy.title }}</summary>
      <p data-testid="native-smb-verify-limit">{{ listenerCopy.limit }}</p>
      <label
        >{{ listenerCopy.port }} (1024–65535)
        <input
          data-testid="native-smb-verify-port"
          autocomplete="off"
          inputmode="numeric"
          :value="expected.port"
          @input="editExpected(($event.target as HTMLInputElement).value)"
          @paste="transferExpected"
          @drop="transferExpected"
        />
      </label>
      <button
        type="button"
        data-testid="native-smb-verify-read"
        :disabled="pending || running || !nativePort(expected.port)"
        v-on="{ click: verifyListener }"
      >
        {{ listenerCopy.action }}
      </button>
      <p
        v-if="current && compared"
        role="status"
        data-testid="native-smb-verify-result"
        :data-outcome="compared"
      >
        {{
          listenerCopy[compared].replace(
            "{address}",
            "127.0.0.1:" + expected.port,
          )
        }}
      </p>
    </details>
    <details v-if="secureOrigin() && !setup && !dialog">
      <summary>{{ migration.title }}</summary>
      <p>{{ migration.limit }}</p>
      <button
        type="button"
        data-testid="native-smb-source-code"
        :disabled="pending || running"
        v-on="{ click: migrationActions.capture }"
      >
        {{ migration.capture }}
      </button>
      <p v-if="originalCode">
        {{ migration.original }}
        <code class="technical-wrap" data-testid="native-smb-original-code">{{
          originalCode
        }}</code>
      </p>
      <label>
        {{ migration.original }}
        <input
          data-testid="native-smb-compare-code"
          autocomplete="off"
          autocapitalize="off"
          :spellcheck="false"
          :value="migrationInput.code"
          v-on="{
            input: migrationActions.input,
            paste: migrationActions.transfer,
            drop: migrationActions.transfer,
          }"
        />
      </label>
      <button
        type="button"
        data-testid="native-smb-compare-read"
        :disabled="
          pending || running || !validListenerCode(migrationInput.code)
        "
        v-on="{ click: migrationActions.verify }"
      >
        {{ migration.verify }}
      </button>
      <p
        v-if="current && migrationResult"
        role="status"
        data-testid="native-smb-compare-result"
        :data-outcome="migrationResult"
      >
        {{ migration[migrationResult] }}
      </p>
    </details>

    <p v-if="pending" role="status">{{ common.pending }}</p>
    <p v-if="unavailable" role="alert">
      {{ unavailable === "smb_native_not_enabled" ? copy[7] : copy[6] }}
    </p>
    <p v-if="expired" role="status" data-testid="native-smb-expired">
      {{ recovery.expired }}
    </p>
    <p v-if="lastObservationTime" data-testid="native-smb-last-observation">
      {{ recovery.lastObservation.replace("{time}", lastObservationTime) }}
    </p>
    <div v-if="canPrepare" class="actions">
      <button
        v-if="!current?.enabled"
        type="button"
        data-testid="native-smb-setup-new"
        v-on="{ click: beginSetup.fresh }"
      >
        {{ setupCopy[0] }}
      </button>
      <button
        type="button"
        data-testid="native-smb-setup-edit"
        v-on="{ click: beginSetup.edit }"
      >
        {{ setupCopy[1] }}
      </button>
    </div>
    <fieldset v-if="setup">
      <legend>{{ setupCopy[setup.kind === "new" ? 0 : 1] }}</legend>
      <p>{{ setupCopy[2] }}</p>
      <template v-if="setup.kind === 'new'">
        <label
          >{{ setupCopy[3]
          }}<input
            inputmode="numeric"
            autocomplete="off"
            data-testid="native-smb-setup-port"
            :value="setup.port"
            @paste="transferPort('port', $event)"
            @drop="transferPort('port', $event)"
            @input="editPort('port', $event)"
        /></label>
        <label
          >{{ setupCopy[4]
          }}<input
            inputmode="numeric"
            autocomplete="off"
            data-testid="native-smb-setup-management"
            :value="setup.management"
            @paste="transferPort('management', $event)"
            @drop="transferPort('management', $event)"
            @input="editPort('management', $event)"
        /></label>
        <label
          >{{ setupCopy[14] }}
          <select
            data-testid="native-smb-setup-accounts"
            :value="setup.accounts"
            autocomplete="off"
            v-on="{ change: changeAccounts }"
          >
            <option value="1">1</option>
            <option value="2">2</option>
            <option value="3">3</option>
          </select>
        </label>
        <p data-testid="native-smb-setup-reader-note">{{ setupCopy[15] }}</p>
        <p v-if="!template" role="status">{{ setupCopy[5] }}</p>
      </template>
      <template v-else>
        <label
          >{{ smbCandidateCopy[locale][0] }}
          <input
            data-testid="native-smb-setup-candidate"
            :value="setup.stem"
            aria-describedby="native-smb-candidate-help"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            v-on="candidateEvents"
          /><code>.candidate.json</code>
        </label>
        <p
          id="native-smb-candidate-help"
          data-testid="native-smb-setup-candidate-help"
        >
          {{ smbCandidateCopy[locale][1] }}
        </p>
      </template>
      <div class="actions">
        <button
          type="button"
          data-testid="native-smb-setup-generate"
          :disabled="!template"
          @click="generateTransport"
        >
          {{ setupCopy[setup.kind === "new" ? 6 : 16] }}
        </button>
        <button
          type="button"
          data-testid="native-smb-setup-close"
          @click="setup = undefined"
        >
          {{ retirementCopy[5] }}
        </button>
      </div>
      <template v-if="setup.output">
        <p data-testid="native-smb-setup-binary">{{ smbBinaryHelp[locale] }}</p>
        <p data-testid="native-smb-setup-prepare">
          {{ setupCopy[setup.kind === "new" ? 7 : 8] }}
        </p>
        <pre
          class="technical-wrap"
        ><code data-testid="native-smb-setup-output">{{ setup.output }}</code></pre>
        <template v-if="setup.kind === 'edit'">
          <p>{{ setupCopy[17] }}</p>
          <code class="technical-wrap" data-testid="native-smb-setup-receipt"
            >smb_dedicated_candidate_staged review_required not_applied</code
          >
          <p data-testid="native-smb-setup-pair-help">{{ setupCopy[18] }}</p>
          <code class="technical-wrap" data-testid="native-smb-setup-sum"
            >sha256sum -- {{ selectedProfile }}</code
          >
        </template>
        <p v-else>{{ setupCopy[9] }}</p>
        <code class="technical-wrap" data-testid="native-smb-setup-check"
          >{{ reviewedBinary }} smb-profile-check
          --require-dedicated-account-transports --profile={{
            selectedProfile
          }}
          --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"{{
            setup.kind === "edit"
              ? ' --original-profile="$SMB_PROFILE" --original-sha256="$REVIEWED_SHA256" --candidate-sha256="$CANDIDATE_SHA256"'
              : " --expected-accounts=" + setup.accounts
          }}</code
        >
        <code
          v-if="setup.kind === 'edit'"
          class="technical-wrap"
          data-testid="native-smb-setup-pair-receipt"
          >smb_dedicated_pair_matches approval_not_checked
          listeners_not_checked</code
        >
        <p v-else>{{ setupCopy[10] }}</p>
        <template
          v-for="(pin, pinIndex) in setup.pin ? [setup.pin] : []"
          :key="pinIndex"
        >
          <code
            v-if="setup.kind === 'new'"
            class="technical-wrap"
            data-testid="native-smb-setup-sum"
            >sha256sum -- {{ selectedProfile }}</code
          >
          <details v-if="setup.kind === 'edit'" open>
            <summary>{{ setupCopy[16] }} · Bash + GNU sha256sum</summary>
            <p>{{ smbOfflinePin[locale] }}</p>
            <pre
              class="technical-wrap"
            ><code data-testid="native-smb-setup-offline-pin">{{ offlinePin }}</code></pre>
          </details>
          <label
            >{{ setupCopy[11]
            }}<input
              type="text"
              spellcheck="false"
              autocomplete="off"
              autocapitalize="off"
              :value="pin.digest"
              data-testid="native-smb-setup-digest"
              @paste="transferPin(pin, $event)"
              @drop="transferPin(pin, $event)"
              @input="editPin(pin, $event)"
          /></label>
          <button
            type="button"
            :disabled="pin.digest.length !== 64 || pin.confirmed"
            data-testid="native-smb-setup-confirm-pin"
            @click="confirmPin(pin)"
          >
            {{ setupCopy[setup.kind === "new" ? 12 : 19] }}
          </button>
          <template v-if="pin.confirmed">
            <code
              class="technical-wrap"
              data-testid="native-smb-setup-pinned"
              >{{
                "--smb-native-profile=" +
                selectedProfile +
                " --smb-native-profile-sha256=" +
                pin.digest
              }}</code
            >
            <p>{{ setupCopy[13] }}</p>
          </template>
        </template>
      </template>
    </fieldset>
    <p v-if="current && !current.enabled" role="status">{{ copy[4] }}</p>
    <template v-if="current?.enabled">
      <p role="status">{{ current.listening ? copy[2] : copy[3] }}</p>
      <p
        v-if="current.revocationAffectedAccounts !== undefined"
        data-testid="native-smb-revocation-impact"
      >
        {{
          recovery.impact.replace(
            "{count}",
            String(current.revocationAffectedAccounts),
          )
        }}
      </p>
      <p>{{ recovery.consequence }}</p>
    </template>
    <div v-if="showRecoveryGuide" data-testid="native-smb-recovery">
      <h3>{{ recovery.title }}</h3>
      <ol>
        <li>{{ recovery.revise }}</li>
        <li>
          {{ recovery.checkBefore }}<code>happy smb-profile-check</code
          >{{ recovery.checkAfter }}
        </li>
        <li>{{ recovery.restart }}</li>
      </ol>
    </div>
    <template v-if="current?.enabled">
      <p>
        <bdi class="technical-wrap"
          >{{ current.address }} / {{ current.share }}</bdi
        >
      </p>
      <p v-for="name in current.additionalShares" :key="name">
        <bdi class="technical-wrap">{{ current.address }} / {{ name }}</bdi>
      </p>
      <p>
        {{
          current.encryptionRequired
            ? current.address?.startsWith("127.0.0.1:")
              ? smbLocalEncryptedScope[locale]
              : copy[8]
            : copy[5]
        }}
      </p>
      <div v-if="current.writableWorkspace" data-testid="native-smb-workspace">
        <bdi class="technical-wrap"
          >{{ current.address }} / {{ current.writableWorkspace }}</bdi
        >
        <p>
          {{
            current.encryptionRequired && !current.savedWritableWorkspace
              ? copy[10]
              : copy[9]
          }}
        </p>
      </div>
    </template>
    <p
      v-if="current?.listening && !dialog"
      :data-testid="
        current.dedicatedAccountTransports
          ? 'native-smb-dedicated'
          : 'native-smb-shared'
      "
    >
      {{
        current.dedicatedAccountTransports
          ? smbDedicatedImpact[locale]
          : recovery.sharedConnection
      }}
    </p>
    <button
      v-if="current && permits(current, false) && !dialog"
      type="button"
      data-testid="native-smb-retire"
      @click="openDialog(false)"
    >
      {{ retirementCopy[0] }}
    </button>
    <button
      v-if="current && permits(current, true) && !dialog"
      type="button"
      data-testid="native-smb-data-open"
      @click="openDialog(true)"
    >
      {{ smbDataAccessCopy[locale][0] }}
    </button>
    <div v-if="dialog && !pending && receiptRecovery === 'offline'">
      <p role="status" data-testid="native-smb-offline-recovery">
        {{ retirementCopy[9] }}
      </p>
      <button
        type="button"
        data-testid="native-smb-offline-close"
        v-on="{ click: dialogActions.dismiss }"
      >
        {{ retirementCopy[5] }}
      </button>
    </div>
    <fieldset
      v-if="dialog && !pending && receiptRecovery !== 'offline'"
      :key="dialogGeneration"
    >
      <legend>{{ retirementCopy[0] }}</legend>
      <p>{{ retirementCopy[1] }}</p>
      <p id="native-smb-shared-impact" class="caption">
        {{
          dataOnly ? smbDataAccessImpact[locale] : smbDedicatedImpact[locale]
        }}
      </p>
      <label
        >{{ retirementCopy[2] }}
        <input
          :data-testid="fieldID('account')"
          :value="account"
          :aria-invalid="invalidAccount"
          :aria-describedby="invalidAccount ? 'native-smb-format' : undefined"
          :disabled="running || pending || !!receiptRecovery"
          autocomplete="off"
          spellcheck="false"
          autocapitalize="none"
          v-on="{
            input: dialogActions.edit,
            paste: dialogActions.transfer,
            drop: dialogActions.transfer,
          }"
        />
      </label>
      <p v-if="invalidAccount" id="native-smb-format" role="status">
        {{ smbAccountFormat[locale] }}
      </p>
      <button
        v-if="!review && !receiptOnly && !running && !receiptRecovery"
        type="button"
        :data-testid="fieldID('review')"
        :disabled="pending || running || !accountValid"
        v-on="{ click: dialogActions.review }"
      >
        {{ retirementCopy[3] }}
      </button>
      <button
        v-if="review"
        type="button"
        :data-testid="fieldID('confirm')"
        aria-describedby="native-smb-shared-impact"
        :disabled="running"
        v-on="{ click: confirmReviewed }"
      >
        {{ afterPause ? smbAfterPause[locale] : retirementCopy[4] }} ·
        <bdi>{{ account }}</bdi>
      </button>
      <button
        type="button"
        :data-testid="fieldID('receipt')"
        :disabled="pending || running || !accountValid"
        v-on="{ click: dialogActions.receipt }"
      >
        {{ retirementCopy[10] }}
      </button>
      <button
        type="button"
        :data-testid="fieldID('close')"
        v-on="{ click: dialogActions.dismiss }"
      >
        {{ retirementCopy[5] }}
      </button>
      <p v-if="running" role="status">{{ common.pending }}</p>
      <p
        v-if="resultCopy"
        role="status"
        aria-describedby="native-smb-shared-impact"
      >
        <bdi>{{ account }}</bdi> · {{ resultCopy }}
      </p>
      <details
        v-if="
          !dataOnly &&
          outcome === 'settled' &&
          accountValid &&
          allowOfflineSuspension
        "
        :key="account"
        data-testid="native-smb-suspension-help"
      >
        <summary>{{ smbSuspensionHelp[locale][0] }}</summary>
        <p data-testid="native-smb-suspension-binary">
          {{ smbBinaryHelp[locale] }}
        </p>
        <p>{{ smbSuspensionHelp[locale][1] }}</p>
        <pre
          class="technical-wrap"
        ><code data-testid="native-smb-suspension-command">{{ suspensionCommand }}</code></pre>
        <p>{{ smbSuspensionHelp[locale][2] }}</p>
        <code class="technical-wrap"
          >smb_suspension_candidate_staged review_required not_applied</code
        >
      </details>
      <div v-if="targets.size">
        <p v-if="!dataOnly">{{ smbReceiptHistory[locale] }}</p>
        <p v-if="checked.size">{{ smbLastCheck[locale].heading }}</p>
        <div class="actions">
          <button
            v-for="target in targets"
            :key="target"
            type="button"
            :data-testid="fieldID('recheck')"
            :disabled="pending || running"
            v-on="{ click: dialogActions.recheck(target) }"
          >
            {{ retirementCopy[10] }} · <bdi>{{ target }}</bdi>
            <template v-if="checked.has(target)">
              ·
              <span :data-testid="fieldID('last-check')">{{
                lastCheck(target)
              }}</span>
            </template>
          </button>
        </div>
      </div>
    </fieldset>
  </section>
</template>
