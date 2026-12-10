<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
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
let inFlight: AbortController | null = null;
function reset() {
  inFlight?.abort();
  inFlight = null;
  current.value = null;
  pending.value = false;
  unavailable.value = "";
}
watch(() => [props.active, props.owner, props.session], reset, {
  flush: "sync",
});
onUnmounted(reset);

async function read() {
  if (!eligible.value || inFlight) return;
  const op = new AbortController();
  inFlight = op;
  pending.value = true;
  current.value = null;
  unavailable.value = "";
  const active = () => eligible.value && inFlight === op && !op.signal.aborted;
  try {
    const status = await readNativeSMBStatus(
      { owner: props.owner, session: props.session },
      op.signal,
    );
    if (active()) current.value = status;
  } catch (error) {
    if (active())
      unavailable.value =
        typeof error === "object" && error && "message" in error
          ? String(error.message)
          : "smb_native_unavailable";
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
      {{ current?.enabled && !current.listening ? recovery.recheck : copy[1] }}
    </button>
    <p v-if="pending" role="status">{{ common.pending }}</p>
    <p v-if="unavailable" role="alert">
      {{ unavailable === "smb_native_not_enabled" ? copy[7] : copy[6] }}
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
      <div v-if="!current.listening" data-testid="native-smb-recovery">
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
