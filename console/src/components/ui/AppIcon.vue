<script setup lang="ts">
import { computed } from "vue";
import { icons, type IconName } from "./icons";

// Icons are 16px and take the colour of their text.
const props = defineProps<{ name: IconName }>();
const icon = computed(() => icons[props.name]);
</script>

<template>
  <component
    :is="icon"
    class="size-4 shrink-0"
    aria-hidden="true"
    focusable="false"
  />
</template>
