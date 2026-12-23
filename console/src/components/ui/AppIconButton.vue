<script setup lang="ts">
// A button that shows only an icon, so its name is spoken instead of shown.
withDefaults(
  defineProps<{
    label: string;
    size?: "sm" | "md";
    type?: "button" | "submit";
    disabled?: boolean;
  }>(),
  { size: "md", type: "button", disabled: false },
);
</script>

<template>
  <button
    :type="type"
    :aria-label="label"
    :disabled="disabled"
    :class="[
      'inline-grid shrink-0 place-items-center rounded-control text-muted transition-colors hover:bg-raised hover:text-ink',
      'disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-transparent',
      size === 'sm' ? 'size-7 rounded-[6px]' : 'size-9',
    ]"
  >
    <slot />
  </button>
</template>
