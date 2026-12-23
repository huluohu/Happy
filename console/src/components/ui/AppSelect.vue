<script setup lang="ts">
import AppIcon from "./AppIcon.vue";

defineProps<{
  id?: string;
  name?: string;
  label: string;
  describedBy?: string;
}>();
const model = defineModel<string>({ required: true });
</script>

<template>
  <span class="relative inline-flex">
    <select
      :id="id"
      v-model="model"
      :name="name"
      :aria-label="label"
      :aria-describedby="describedBy"
      class="h-9 cursor-pointer appearance-none rounded-control border border-line bg-surface pl-3 pr-9 text-[13px] text-ink focus:border-accent focus:outline-none focus:ring-3 focus:ring-focus-ring"
    >
      <slot />
    </select>
    <AppIcon
      name="chevronDown"
      class="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-muted"
    />
  </span>
</template>
