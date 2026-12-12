<script setup lang="ts">
import { computed } from "vue";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  moduleId: "stun" | "ddns";
  locale: Locale;
  service: string;
  history: {
    services: string[];
    page: number;
    pages: number;
    start: number;
    end: number;
    total: number;
  };
}>();
const emit = defineEmits<{ service: [value: string]; page: [value: number] }>();
const t = (k: MessageKey) => messages[props.locale][k];
const selected = computed({
  get: () => props.service,
  set: (value: string) => emit("service", value),
});
</script>
<template>
  <p class="muted">{{ t("observationHistoryScope") }}</p>
  <div class="actions">
    <label v-if="history.services.length">
      {{ t("jobHistoryService") }}
      <select :id="moduleId + '-history-service'" v-model="selected">
        <option value="">{{ t("auditAll") }}</option>
        <option v-for="name in history.services" :key="name" :value="name">
          {{ name }}
        </option>
      </select>
    </label>
    <template v-if="history.pages > 1">
      <button
        type="button"
        :id="moduleId + '-history-previous'"
        :disabled="history.page === 1"
        @click="emit('page', history.page - 1)"
      >
        {{ t("auditPrevious") }}
      </button>
      <button
        type="button"
        :id="moduleId + '-history-next'"
        :disabled="history.page === history.pages"
        @click="emit('page', history.page + 1)"
      >
        {{ t("auditNext") }}
      </button>
    </template>
    <span role="status" v-if="history.total"
      >{{ history.start }}–{{ history.end }} / {{ history.total }}</span
    >
    <span role="status" v-else-if="service">{{
      t("jobHistoryNoMatches")
    }}</span>
  </div>
</template>
