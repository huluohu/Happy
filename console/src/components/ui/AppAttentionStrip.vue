<script setup lang="ts">
import AppIcon from "./AppIcon.vue";

// The one strip at the top of a page that says what needs doing. It is a
// status, so a change in it is announced without taking focus.
defineProps<{ expanded?: boolean }>();
defineEmits<{ toggle: [] }>();
</script>

<template>
  <div
    role="status"
    class="attn grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-3.5 rounded-card border py-3 pl-3 pr-3.5 bg-[color-mix(in_srgb,var(--warn)_8%,var(--surface))] border-[color-mix(in_srgb,var(--warn)_24%,transparent)]"
  >
    <span
      class="grid size-9 place-items-center rounded-[10px] text-warn bg-[color-mix(in_srgb,var(--warn)_16%,transparent)]"
    >
      <AppIcon name="triangleAlert" />
    </span>
    <div class="min-w-0">
      <p class="text-sm font-semibold"><slot name="title" /></p>
      <div class="mt-0.5 flex flex-wrap gap-x-5 gap-y-0.5">
        <slot />
      </div>
    </div>
    <button
      type="button"
      class="inline-flex h-7 items-center rounded-[6px] border border-line bg-surface px-2.5 text-[13px] font-medium whitespace-nowrap text-ink hover:bg-raised focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
      :aria-expanded="expanded"
      @click="$emit('toggle')"
    >
      <slot name="action" />
    </button>
  </div>
</template>

<style scoped>
@media (prefers-reduced-motion: no-preference) {
  .attn {
    animation: fade-in 160ms ease-out;
  }
}
/* On a phone the button drops under the text instead of squeezing it. */
@container page (max-width: 560px) {
  .attn {
    grid-template-columns: auto minmax(0, 1fr);
  }
  .attn > button {
    grid-column: 2;
    justify-self: start;
  }
}
</style>
