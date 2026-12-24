<script setup lang="ts">
import { computed } from "vue";

// On or off as one control. A switch is a button whose state is read aloud,
// not a checkbox that needs a sentence of its own.
const props = withDefaults(
  defineProps<{
    modelValue: boolean;
    /** Its accessible name: what is switched, such as "启用 web". */
    label: string;
    disabled?: boolean;
    /** True while the change is on its way; the control waits for the answer. */
    busy?: boolean;
  }>(),
  { disabled: false, busy: false },
);
const emit = defineEmits<{ "update:modelValue": [value: boolean] }>();
const model = computed({
  get: () => props.modelValue,
  set: (value: boolean) => emit("update:modelValue", value),
});
</script>

<template>
  <button
    type="button"
    role="switch"
    :aria-checked="model"
    :aria-label="label"
    :aria-busy="busy || undefined"
    :disabled="disabled || busy"
    class="relative inline-flex h-6 w-10 shrink-0 cursor-pointer items-center rounded-full transition-colors disabled:cursor-default disabled:opacity-60"
    :class="model ? 'bg-ink' : 'bg-line'"
    @click="model = !model"
  >
    <span
      class="pointer-events-none absolute left-0.5 top-0.5 size-5 rounded-full bg-surface shadow-sm transition-transform"
      :class="model && 'translate-x-4'"
    />
  </button>
</template>
