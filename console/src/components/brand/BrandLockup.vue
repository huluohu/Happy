<script setup lang="ts">
import QilinMark from "./QilinMark.vue";
</script>

<template>
  <span class="inline-flex items-center gap-2.5">
    <QilinMark class="shrink-0 text-mark" :size="30" />
    <span class="flex flex-col leading-none">
      <span class="font-serif text-[19px] tracking-[-0.015em] text-ink"
        >Happy</span
      >
      <span class="mt-[3px] text-xs tracking-[0.32em] text-muted">大喜</span>
    </span>
  </span>
</template>
