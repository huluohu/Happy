<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import type { Locale } from "./preferences";
import {
  smbNativeCopy,
  smbNativeRecovery,
  smbRetirementCopy,
  smbReceiptHistory,
  smbAccountFormat,
  smbLastCheck,
} from "./smb-native-locales";
import { messages } from "./locales";
import {
  readNativeSMBStatus,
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
  clearTimeout(expiryTimer);
  observedAt = undefined;
  current.value = null;
}
function expireObservation() {
  clearObservation();
  expired.value = true;
}
function checkObservation() {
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
  checked.clear();
  const receipt = !!outcome.value || targets.value.has(account.value);
  const preserve = dialog.value && (receipt || targets.value.size > 0);
  if (preserve) {
    // A failed first preview never sent a disconnect. Keep it retryable,
    // but a previously submitted target still needs its own receipt.
    const previewOnly =
      outcome.value === "noReview" && !targets.value.has(account.value);
    clearReview();
    if (previewOnly) outcome.value = "noReview";
    else if (receipt) outcome.value = "unknown";
  } else dismiss();
  const op = new AbortController();
  inFlight = op;
  pending.value = true;
  clearObservation();
  unavailable.value = "";
  expired.value = false;
  const started = readTime();
  const active = () => eligible.value && inFlight === op && !op.signal.aborted;
  try {
    const status = await readNativeSMBStatus(
      { owner: props.owner, session: props.session },
      op.signal,
    );
    if (active()) {
      const remaining = OBSERVATION_MS - elapsed(started);
      if (remaining <= 0 || isHidden()) {
        expireObservation();
        return;
      }
      observedAt = started;
      current.value = status;
      if (!status.listening) dismiss();
      lastObservedAt.value = started.wall;
      showRecoveryGuide.value = status.enabled && !status.listening;
      expiryTimer = setTimeout(() => {
        if (observedAt === started) expireObservation();
      }, remaining);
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
      }
    }
  } finally {
    if (inFlight === op) {
      inFlight = null;
      pending.value = false;
    }
  }
}
const dialog = ref(false);
const account = ref("");
// Match core.ValidNativeSMBAccount without normalizing the target. A
// maxlength could silently turn a longer paste into another valid name.
const accountValid = computed(
  () =>
    /^[a-z_][a-z0-9_-]{0,31}$/.test(account.value) &&
    !["root", "nobody", "guest"].includes(account.value),
);
const rejectedPaste = ref(false);
const invalidAccount = computed(
  () => rejectedPaste.value || (!!account.value && !accountValid.value),
);
const review = ref("");
// Only names the operator has confirmed here or obtained an authorized receipt
// for. This is neither a directory of accounts nor proof of a completed action.
const targets = ref(new Set<string>());
// Display only: a previous observation never authorizes an action.
type Receipt = Awaited<ReturnType<typeof readNativeSMBRetirement>> | "unknown";
const checked = reactive(new Map<string, Receipt>());
function lastCheck(name: string) {
  const state = checked.get(name);
  return state ? smbLastCheck[props.locale][state] : "";
}
const reviewNumber = ref(0);
const confirmReviewed = computed(() => {
  const number = reviewNumber.value;
  return () => {
    if (number === reviewNumber.value) return act("confirm");
  };
});
const outcome = ref<
  "pending" | "retry" | "settled" | "unknown" | "noReview" | ""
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
const retirementCopy = computed(() => smbRetirementCopy[props.locale]);
const resultCopy = computed(() =>
  outcome.value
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
  rejectedPaste.value = false;
  action?.abort();
  action = null;
  outcome.value = "";
  running.value = false;
}
function dismiss() {
  clearReview();
  account.value = "";
  checked.clear();
  targets.value.clear();
  dialog.value = false;
}
function pasteAccount(event: ClipboardEvent) {
  // A single-line input strips line breaks before its input event.
  const pasted = event.clipboardData?.getData("text/plain");
  if (pasted !== undefined && !/[\r\n]/.test(pasted)) return;
  event.preventDefault();
  if (action || pending.value) return;
  clearReview();
  account.value = "";
  rejectedPaste.value = true;
}
function edit(event: Event) {
  if (action || pending.value) return;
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
  const identity = { owner: props.owner, session: props.session };
  const op = new AbortController();
  action = op;
  running.value = true;
  outcome.value = "";
  const currentAction = () =>
    action === op && !op.signal.aborted && !isHidden() && eligible.value;
  try {
    if (mode === "receipt") {
      dropToken();
      checked.delete(account.value);
      const state = await readNativeSMBRetirement(
        identity,
        account.value,
        op.signal,
      );
      if (currentAction()) {
        targets.value.add(account.value);
        checked.set(account.value, state);
        outcome.value = state;
      }
    } else if (mode === "review") {
      checked.clear();
      const started = readTime();
      const token = await reviewNativeSMBRetirement(
        identity,
        account.value,
        op.signal,
      );
      if (currentAction()) {
        const remaining = REVIEW_MS - elapsed(started);
        if (remaining <= 0) {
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
      dropToken();
      targets.value.add(account.value);
      const state = await executeNativeSMBRetirement(
        identity,
        account.value,
        token,
        op.signal,
      );
      if (currentAction()) outcome.value = state;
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
      <p>{{ current.encryptionRequired ? copy[8] : copy[5] }}</p>
      <div v-if="current.writableWorkspace" data-testid="native-smb-workspace">
        <bdi class="technical-wrap"
          >{{ current.address }} / {{ current.writableWorkspace }}</bdi
        >
        <p>{{ current.encryptionRequired ? copy[10] : copy[9] }}</p>
      </div>
    </template>
    <button
      v-if="current?.listening && !dialog"
      type="button"
      data-testid="native-smb-retire"
      @click="dialog = true"
    >
      {{ retirementCopy[0] }}
    </button>
    <fieldset v-if="dialog">
      <legend>{{ retirementCopy[0] }}</legend>
      <p>{{ retirementCopy[1] }}</p>
      <p id="native-smb-shared-impact" class="caption">
        {{ recovery.sharedConnection }}
      </p>
      <label
        >{{ retirementCopy[2] }}
        <input
          data-testid="native-smb-account"
          :value="account"
          :aria-invalid="invalidAccount"
          :aria-describedby="invalidAccount ? 'native-smb-format' : undefined"
          @paste="pasteAccount"
          :disabled="running || pending"
          autocomplete="off"
          spellcheck="false"
          autocapitalize="none"
          @input="edit"
        />
      </label>
      <p v-if="invalidAccount" id="native-smb-format" role="status">
        {{ smbAccountFormat[locale] }}
      </p>
      <button
        v-if="!review && !receiptOnly && !running"
        type="button"
        data-testid="native-smb-review"
        :disabled="pending || running || !accountValid"
        @click="act('review')"
      >
        {{ retirementCopy[3] }}
      </button>
      <button
        v-if="review"
        type="button"
        data-testid="native-smb-confirm"
        aria-describedby="native-smb-shared-impact"
        :disabled="running"
        v-on="{ click: confirmReviewed }"
      >
        {{ retirementCopy[4] }} · <bdi>{{ account }}</bdi>
      </button>
      <button
        type="button"
        data-testid="native-smb-receipt"
        :disabled="pending || running || !accountValid"
        @click="act('receipt')"
      >
        {{ retirementCopy[10] }}
      </button>
      <button type="button" @click="dismiss">{{ retirementCopy[5] }}</button>
      <p v-if="running" role="status">{{ common.pending }}</p>
      <p
        v-if="resultCopy"
        role="status"
        aria-describedby="native-smb-shared-impact"
      >
        <bdi>{{ account }}</bdi> · {{ resultCopy }}
      </p>
      <div v-if="targets.size">
        <p>{{ smbReceiptHistory[locale] }}</p>
        <p v-if="checked.size">{{ smbLastCheck[locale].heading }}</p>
        <div class="actions">
          <button
            v-for="target in targets"
            :key="target"
            type="button"
            data-testid="native-smb-recheck"
            :disabled="pending || running"
            @click="recheck(target)"
          >
            {{ retirementCopy[10] }} · <bdi>{{ target }}</bdi>
            <template v-if="checked.has(target)">
              · <span data-testid="native-smb-last-check">{{ lastCheck(target) }}</span>
            </template>
          </button>
        </div>
      </div>
    </fieldset>
  </section>
</template>
