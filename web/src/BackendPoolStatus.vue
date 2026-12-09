<script setup lang="ts">
import { onUnmounted, shallowRef, watch } from "vue";
import {
  poolHealthMessage,
  poolModeMessage,
  projectBackendPoolObservation,
  type BackendPoolObservation,
} from "./backend-pool-model";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";

const props = defineProps<{ pool: BackendPoolObservation; locale: Locale }>();
const t = (key: MessageKey) => messages[props.locale][key];
const view = shallowRef(props.pool);
let expiry: ReturnType<typeof setTimeout> | undefined;
let observedAt = Number.NEGATIVE_INFINITY;

function project() {
  clearTimeout(expiry);
  const now = Date.now();
  observedAt = Math.max(observedAt, now);
  const projected = projectBackendPoolObservation(props.pool, observedAt);
  view.value = projected.view;
  if (projected.nextExpiry !== undefined) {
    expiry = setTimeout(
      project,
      Math.min(projected.nextExpiry - now, 2_147_483_647),
    );
  }
}
watch(
  () => props.pool,
  () => {
    observedAt = Number.NEGATIVE_INFINITY;
    project();
  },
  { immediate: true },
);
onUnmounted(() => clearTimeout(expiry));
</script>

<template>
  <section class="surface">
    <h4>{{ t("poolEnable") }}</h4>
    <p>
      {{ t(poolModeMessage(view.mode)) }}
      · {{ t(poolHealthMessage(view.code)) }} · {{ t("poolMember") }}
      {{ view.selected || "—" }}
    </p>
    <ol>
      <li v-for="member in view.members" :key="member.target">
        <code>{{ member.target }}</code> ·
        {{ t(poolHealthMessage(member.code)) }} · {{ member.status || "—"
        }}<template v-if="member.expiresAt"> · {{ member.expiresAt }}</template>
      </li>
    </ol>
  </section>
</template>
