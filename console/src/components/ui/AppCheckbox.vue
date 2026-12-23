<script setup lang="ts">
defineProps<{ name?: string }>();
const model = defineModel<boolean>({ default: false });
</script>

<template>
  <label
    class="inline-flex cursor-pointer items-center gap-2 text-[13px] text-muted"
  >
    <input
      v-model="model"
      type="checkbox"
      :name="name"
      class="size-[18px] shrink-0 accent-accent"
    />
    <span><slot /></span>
  </label>
</template>
