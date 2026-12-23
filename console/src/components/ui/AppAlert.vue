<script setup lang="ts">
import { computed } from "vue";
import AppIcon from "./AppIcon.vue";

// An error is announced; a notice is only shown.
const props = withDefaults(defineProps<{ tone?: "error" | "notice" }>(), {
  tone: "notice",
});
const icon = computed(() =>
  props.tone === "error" ? "triangleAlert" : "info",
);
</script>

<template>
  <div
    :role="tone === 'error' ? 'alert' : undefined"
    :class="[
      'flex items-start gap-2 rounded-control border px-3 py-2.5 text-[13px] leading-6',
      tone === 'error'
        ? 'border-bad/25 bg-bad/10 text-bad'
        : 'border-hair bg-raised text-muted',
    ]"
  >
    <AppIcon :name="icon" class="mt-1" />
    <span><slot /></span>
  </div>
</template>
