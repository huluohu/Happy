<script setup lang="ts">
// One figure that matters: what it is, the figure itself, and a word on how it stands.
defineProps<{ mono?: boolean }>();
</script>

<template>
  <div
    class="flex min-w-0 flex-col rounded-card border border-hair bg-surface shadow-card"
  >
    <div
      class="flex min-h-7 items-center justify-between gap-3 px-5 pt-4 text-[13px] text-muted"
    >
      <span><slot name="title" /></span>
      <slot name="actions" />
    </div>
    <div
      :class="[
        'tnum mt-2 px-5 text-[26px] font-semibold leading-[1.15] tracking-[-0.02em] [overflow-wrap:anywhere]',
        mono && 'font-mono text-[17px] tracking-[-0.01em]',
      ]"
    >
      <slot name="value" />
    </div>
    <div
      class="mt-1.5 flex min-h-[18px] items-center gap-1.5 px-5 pb-3.5 text-xs text-muted"
    >
      <slot name="note" />
    </div>
  </div>
</template>
