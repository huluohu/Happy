<script setup lang="ts">
import { computed, onMounted, onUnmounted, shallowRef, watch } from "vue";
import { readFRPNativeStatus, type FRPNativeStatus } from "./frp-peer-api";
import type { Locale } from "./preferences";
import { messages } from "./locales";
import { frpPeerCopy } from "./frp-peer-locales";

const props = defineProps<{ owner: string; session: string; locale: Locale }>();
const copy: Record<Locale, readonly [string, string, string, string, string]> =
  {
    "zh-Hans": [
      "本机 FRP 主管进程",
      "主管进程运行不代表目标可达。",
      "未启用本机主管进程。",
      "主管进程运行中",
      "主管进程已停止。重启前请检查本机部署。",
    ],
    "zh-Hant": [
      "本機 FRP 主管程序",
      "主管程序運行不代表目標可達。",
      "未啟用本機主管程序。",
      "主管程序運行中",
      "主管程序已停止。重新啟動前請檢查本機部署。",
    ],
    "lzh-Hant": [
      "本機 FRP 監程",
      "監程雖行，不證所向可達。",
      "本機監程未啟。",
      "監程正行",
      "監程已止；再啟之前，請察本機之設。",
    ],
    en: [
      "Local FRP supervisor",
      "The supervisor running does not establish target reachability.",
      "The local supervisor is not enabled.",
      "Supervisor running",
      "Supervisor stopped. Check the local deployment before restarting.",
    ],
    fr: [
      "Superviseur FRP local",
      "Un superviseur actif ne prouve pas que la cible soit accessible.",
      "Le superviseur local n’est pas activé.",
      "Superviseur en cours d’exécution",
      "Superviseur arrêté. Vérifiez le déploiement local avant de redémarrer.",
    ],
    eo: [
      "Loka FRP-kontrolilo",
      "Funkcianta kontrolilo ne pruvas atingeblon de la celo.",
      "La loka kontrolilo ne estas ŝaltita.",
      "Kontrolilo funkcias",
      "La kontrolilo haltis. Kontrolu la lokan deplojon antaŭ rekomenco.",
    ],
  };
const t = computed(() => copy[props.locale]);
const view = shallowRef<FRPNativeStatus>();
const operationState = shallowRef<"reading" | "unavailable" | "stale">(
  "reading",
);
const state = computed(() =>
  view.value === undefined
    ? operationState.value
    : !view.value.enabled
      ? "disabled"
      : view.value.running
        ? "running"
        : "stopped",
);
let current: AbortController | undefined;
let expires: ReturnType<typeof setTimeout> | undefined;
const observationMS = 8000;

function reset(next: "unavailable" | "stale" = "unavailable") {
  current?.abort();
  current = undefined;
  clearTimeout(expires);
  view.value = undefined;
  operationState.value = next;
}
async function refresh() {
  if (typeof document === "undefined" || document.visibilityState === "hidden")
    return reset("stale");
  reset();
  if (!props.owner || !props.session) return;
  const owner = props.owner,
    session = props.session;
  const read = new AbortController();
  current = read;
  operationState.value = "reading";
  const startedAt = performance.now();
  // Bound freshness from dispatch, including a read that never returns.
  expires = setTimeout(() => {
    if (current === read) reset("stale");
  }, observationMS);
  try {
    const observed = await readFRPNativeStatus(owner, session, read.signal);
    if (read.signal.aborted || current !== read) return;
    if (performance.now() - startedAt >= observationMS) return reset("stale");
    view.value = observed;
  } catch {
    if (current === read) reset();
  }
}
watch(() => [props.owner, props.session], refresh, {
  immediate: true,
  flush: "sync",
});
// Unlike role polling, refreshing a local process after returning to the
// foreground requires the operator's existing manual refresh action.
function visibilityChanged() {
  if (document.visibilityState === "hidden") reset("stale");
}
onMounted(() =>
  document.addEventListener("visibilitychange", visibilityChanged),
);
onUnmounted(() => {
  document.removeEventListener("visibilitychange", visibilityChanged);
  reset();
});
</script>

<template>
  <section class="surface" aria-labelledby="frp-native-heading">
    <h2 id="frp-native-heading">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <p id="frp-native-state" role="status" :data-state="state">
      {{
        state === "reading"
          ? messages[locale].pending
          : state === "unavailable"
            ? frpPeerCopy[locale][3]
            : state === "stale"
              ? frpPeerCopy[locale][7]
              : t[state === "disabled" ? 2 : state === "running" ? 3 : 4]
      }}
    </p>
    <p v-if="view?.enabled">
      <code>{{ view.mode.toUpperCase() }}</code> ·
      <code>{{ view.localRelay }}</code>
    </p>
    <button
      id="frp-native-refresh"
      type="button"
      :disabled="state === 'reading'"
      @click="refresh"
    >
      {{ messages[locale].refresh }}
    </button>
  </section>
</template>
