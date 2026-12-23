<script setup lang="ts">
import { computed, useId } from "vue";

// A labelled control with its hint or error: the label names the control and
// the hint or error is what assistive technology reads with it.
const props = defineProps<{ label: string; hint?: string; error?: string }>();
const id = useId();
const hintId = `${id}-hint`;
const errorId = `${id}-error`;
// The hint is not shown under an error, so it is not read with the control either.
const describedBy = computed(
  () =>
    [props.hint && !props.error ? hintId : null, props.error ? errorId : null]
      .filter(Boolean)
      .join(" ") || undefined,
);
</script>

<template>
  <div class="grid gap-1.5">
    <label :for="id" class="text-[13px] font-medium">{{ label }}</label>
    <slot
      :id="id"
      :described-by="describedBy"
      :invalid="error ? true : undefined"
    />
    <p v-if="hint && !error" :id="hintId" class="text-xs text-muted">
      {{ hint }}
    </p>
    <p v-else-if="error" :id="errorId" class="text-xs text-bad">{{ error }}</p>
  </div>
</template>
