<script setup lang="ts">
import { computed, shallowRef, watch } from "vue";
import type { Locale } from "./preferences";
import {
  projectAssistantEvents,
  type AssistantEvent,
} from "./assistant-event-model";
import { assistantEventText } from "./assistant-event-locales";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  sessionKey: string;
  readStatus: "idle" | "reading" | "current" | "failed";
  jobs: readonly unknown[];
}>();
const emit = defineEmits<{ inspect: [jobId: string] }>();
const rows = shallowRef<AssistantEvent[]>([]);
const text = computed(() => assistantEventText[props.locale]);
let session = props.sessionKey;
let retiredJobs = new WeakSet<readonly unknown[]>();
watch(
  () => [props.sessionKey, props.active, props.readStatus, props.jobs] as const,
  () => {
    if (session !== props.sessionKey) {
      session = props.sessionKey;
      retiredJobs = new WeakSet([props.jobs]);
      rows.value = [];
      return;
    }
    if (!props.active || !props.sessionKey || props.readStatus !== "current") {
      rows.value = [];
      return;
    }
    if (retiredJobs.has(props.jobs)) {
      rows.value = [];
      return;
    }
    retiredJobs = new WeakSet();
    rows.value = projectAssistantEvents(props.jobs);
  },
  { immediate: true, flush: "sync" },
);
function inspect(row: AssistantEvent) {
  if (
    props.active &&
    props.sessionKey === session &&
    props.readStatus === "current" &&
    rows.value.includes(row)
  )
    emit("inspect", row.id);
}
</script>
<template>
  <section
    v-if="active"
    class="assistant-events"
    aria-labelledby="assistant-events-title"
  >
    <h3 id="assistant-events-title">{{ text.title }}</h3>
    <p class="muted">{{ text.help }}</p>
    <p v-if="readStatus === 'reading'">{{ text.reading }}</p>
    <p v-else-if="readStatus === 'failed'">{{ text.failed }}</p>
    <p v-else-if="readStatus !== 'current' || !sessionKey">{{ text.idle }}</p>
    <p v-else-if="!rows.length">{{ text.empty }}</p>
    <ul v-else>
      <li v-for="row in rows" :key="row.id">
        <span>{{ row.service }}</span>
        <span
          >{{
            row.operation === "other"
              ? text.otherOperation
              : text[row.operation]
          }}
          ·
          {{
            row.status === "failed" ? text.failedStatus : text[row.status]
          }}</span
        >
        <span v-if="row.code">{{
          row.code === "other" ? text.otherCode : text[row.code]
        }}</span>
        <time :datetime="row.at">{{ row.at }}</time>
        <button
          type="button"
          :aria-label="text.inspect + ' ' + row.id.slice(0, 12)"
          @click="inspect(row)"
        >
          {{ text.inspect }} {{ row.id.slice(0, 12) }}
        </button>
      </li>
    </ul>
  </section>
</template>
<style scoped>
.assistant-events {
  min-width: 0;
}
.assistant-events ul {
  list-style: none;
  padding: 0;
  margin: 0;
}
.assistant-events li {
  display: grid;
  gap: 4px;
  padding-block: 12px;
  border-bottom: 1px solid var(--line);
  overflow-wrap: anywhere;
}
.assistant-events time {
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}
.assistant-events button {
  justify-self: start;
  min-height: 44px;
  max-width: 100%;
  white-space: normal;
}
</style>
