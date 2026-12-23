<script setup lang="ts">
defineProps<{ title?: string }>();
</script>

<template>
  <div
    class="flex min-w-0 flex-col rounded-card border border-hair bg-surface shadow-card"
  >
    <header
      v-if="title || $slots.actions"
      class="flex min-h-12 items-center justify-between gap-3 border-b border-hair px-5 py-2"
    >
      <h2 class="flex items-center gap-2 text-sm font-semibold">
        {{ title }}
        <slot name="badge" />
      </h2>
      <div v-if="$slots.actions" class="flex items-center gap-2">
        <slot name="actions" />
      </div>
    </header>
    <slot />
  </div>
</template>
