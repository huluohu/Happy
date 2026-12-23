<script setup lang="ts">
// The geometric qilin of the brand set, drawn in the colour around it.
withDefaults(defineProps<{ size?: number }>(), { size: 30 });
</script>

<template>
  <svg
    :width="size"
    :height="size"
    viewBox="0 0 96 96"
    fill="none"
    stroke="currentColor"
    stroke-width="5"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    focusable="false"
  >
    <path
      d="M29 32 20 24 23 43C16 51 18 64 28 71L36 78H46C58 78 66 72 68 63L80 59V49L68 43 61 33 48 30"
    />
    <path d="m42 31 10-15 14-4-7 12-5 9M29 33l10 8-10 3M57 45h5M68 56h10" />
    <path d="M26 52c8-5 16 0 14 7-2 6-9 7-13 3M39 69c6 3 12 1 14-4" />
  </svg>
</template>
