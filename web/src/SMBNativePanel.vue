<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import type { Locale } from "./preferences";
import { smbNativeCopy, smbNativeRecovery } from "./smb-native-locales";
import { messages } from "./locales";
import { readNativeSMBStatus, type NativeSMBStatus } from "./smb-native-api";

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
  if (!eligible.value || inFlight || isHidden()) return;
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
</script>

<template>
  <section v-if="eligible" aria-labelledby="native-smb-title" class="surface">
    <h2 id="native-smb-title">{{ copy[0] }}</h2>
    <p>{{ copy[7] }}</p>
    <button
      type="button"
      :disabled="pending"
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
  </section>
</template>
