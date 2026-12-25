<script setup lang="ts">
// A multiline field: the same box an input draws, taller and growing.
withDefaults(defineProps<{ rows?: number }>(), { rows: 4 });
const model = defineModel<string>({ default: "" });
</script>

<template>
  <textarea
    v-model="model"
    :rows="rows"
    class="box-border w-full resize-y rounded-control border border-line bg-surface px-3 py-2 text-ink placeholder:text-muted focus:border-accent focus:outline-none focus:ring-3 focus:ring-focus-ring"
  />
</template>
