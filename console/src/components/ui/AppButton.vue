<script setup lang="ts">
import { computed, type Component } from "vue";
import { RouterLink, type RouteLocationRaw } from "vue-router";
import { LoaderCircle } from "@lucide/vue";

// A button; with `to` a link inside this console, with `href` a link out of
// it, such as to the current console. All three look and sit the same.
const props = withDefaults(
  defineProps<{
    variant?: "primary" | "secondary" | "danger";
    size?: "sm" | "md" | "lg";
    type?: "button" | "submit";
    block?: boolean;
    loading?: boolean;
    disabled?: boolean;
    to?: RouteLocationRaw;
    href?: string;
  }>(),
  {
    variant: "secondary",
    size: "md",
    type: "button",
    block: false,
    loading: false,
    disabled: false,
    to: undefined,
    href: undefined,
  },
);

const element = computed<string | Component>(() =>
  props.to ? RouterLink : props.href ? "a" : "button",
);
const attributes = computed(() =>
  props.to
    ? { to: props.to }
    : props.href
      ? { href: props.href }
      : {
          type: props.type,
          disabled: props.disabled || props.loading,
          "aria-busy": props.loading || undefined,
        },
);
const classes = computed(() => [
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-control border border-transparent font-medium transition-colors",
  "disabled:cursor-not-allowed disabled:opacity-60",
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
  props.size === "sm" && "h-7 rounded-[6px] px-2.5 text-[13px]",
  props.size === "md" && "h-9 px-3.5",
  props.size === "lg" && "h-11 rounded-[10px] px-[18px] text-[15px]",
  props.variant === "primary" &&
    "bg-accent font-semibold text-on-accent shadow-[inset_0_1px_0_var(--button-highlight),0_1px_2px_var(--shadow-strong)] hover:bg-accent-hover",
  props.variant === "secondary" &&
    "border-line bg-surface text-ink shadow-card hover:bg-raised",
  props.variant === "danger" &&
    "border-bad/40 bg-surface text-bad hover:bg-bad/10",
  props.block && "w-full",
]);
</script>

<template>
  <component :is="element" v-bind="attributes" :class="classes">
    <LoaderCircle
      v-if="loading"
      class="size-4 animate-spin"
      aria-hidden="true"
    />
    <slot />
  </component>
</template>
