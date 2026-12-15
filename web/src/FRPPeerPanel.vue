<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import type { Locale } from "./preferences";
import FRPNativeStatusPanel from "./FRPNativeStatusPanel.vue";
import { frpPeerCopy } from "./frp-peer-locales";
import { messages } from "./locales";
import {
  frpRoles,
  frpStates,
  readFRPPeerStatus,
  type FRPPeerStatus,
} from "./frp-peer-api";

const props = defineProps<{ owner: string; session: string; locale: Locale }>();
const copy = computed(() => frpPeerCopy[props.locale]);
const view = ref<FRPPeerStatus>();
const failed = ref(false);
let running: AbortController | undefined;
let pending: ReturnType<typeof setTimeout> | undefined;
let expires: ReturnType<typeof setTimeout> | undefined;

function reset() {
  running?.abort();
  running = undefined;
  clearTimeout(pending);
  clearTimeout(expires);
  view.value = undefined;
  failed.value = false;
}
const visible = ref(
  typeof document !== "undefined" && document.visibilityState !== "hidden",
);
function visibilityChanged() {
  visible.value = document.visibilityState !== "hidden";
}
watch(
  [() => props.owner, () => props.session, visible],
  () => {
    reset();
    if (!visible.value || !props.owner || !props.session) return;
    const operation = new AbortController();
    running = operation;
    async function check() {
      if (operation.signal.aborted) return;
      try {
        const next = await readFRPPeerStatus(
          props.owner,
          props.session,
          operation.signal,
        );
        if (operation.signal.aborted) return;
        clearTimeout(expires);
        view.value = next;
        failed.value = false;
        if (next.enabled)
          expires = setTimeout(() => {
            if (operation.signal.aborted) return;
            view.value = undefined;
            failed.value = true;
          }, 2400);
      } catch {
        if (!operation.signal.aborted) {
          clearTimeout(expires);
          view.value = undefined;
          failed.value = true;
        }
      } finally {
        if (!operation.signal.aborted) pending = setTimeout(check, 1250);
      }
    }
    void check();
  },
  { immediate: true, flush: "sync" },
);
onMounted(() =>
  document.addEventListener("visibilitychange", visibilityChanged),
);
onUnmounted(() => {
  document.removeEventListener("visibilitychange", visibilityChanged);
  reset();
});
</script>

<template>
  <section
    class="surface"
    aria-labelledby="frp-peer-heading"
    data-testid="frp-peer-panel"
  >
    <h2 id="frp-peer-heading">{{ copy[0] }}</h2>
    <p>{{ copy[1] }}</p>
    <p v-if="failed" role="status">{{ copy[3] }}</p>
    <p v-else-if="!view" role="status">{{ messages[locale].pending }}</p>
    <p v-else-if="!view.enabled" role="status">{{ copy[2] }}</p>
    <dl v-else class="fields">
      <div v-for="(role, i) in frpRoles" :key="role">
        <dt>{{ copy[4 + i] }}</dt>
        <dd :data-testid="'frp-peer-' + role" :data-state="view[role]">
          {{ copy[7 + frpStates.indexOf(view[role])] }}
        </dd>
      </div>
    </dl>
  </section>
  <FRPNativeStatusPanel :owner="owner" :session="session" :locale="locale" />
</template>
