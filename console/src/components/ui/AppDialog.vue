<script setup lang="ts">
import {
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  DialogClose,
} from "reka-ui";
import { computed, ref, useId } from "vue";
import { useI18n } from "vue-i18n";
import AppIcon from "./AppIcon.vue";

// A modal dialog on Reka UI's behavior: focus moves in, stays in, and returns
// to where it was; Escape and a click outside close it. The page keeps
// whatever was typed, so closing is never a cancellation of anything.
const props = withDefaults(
  defineProps<{
    title: string;
    /** A sentence under the title; assistive technology reads it as the dialog's purpose. */
    description?: string;
    size?: "sm" | "md" | "lg";
    /** The words of the button that closes it; empty hides that button. */
    close?: string;
    /** True while a request is on its way: nothing can be closed or changed meanwhile. */
    busy?: boolean;
  }>(),
  { description: "", size: "sm", close: "", busy: false },
);
const open = defineModel<boolean>("open", { default: false });
const { t } = useI18n();
const titleId = `${useId()}-title`;
const widths = {
  sm: "max-w-[440px]",
  md: "max-w-[600px]",
  lg: "max-w-[760px]",
};
const width = computed(() => widths[props.size]);
const content = ref<InstanceType<typeof DialogContent> | null>(null);

// The first control of the page's form is where typing starts, not the
// close button that happens to come first.
function focusFirst(event: Event): void {
  event.preventDefault();
  const root = content.value?.$el as HTMLElement | undefined;
  const first = root?.querySelector<HTMLElement>(
    "[autofocus], input:not([type='hidden']):not([disabled]), select:not([disabled]), textarea:not([disabled])",
  );
  (first ?? root)?.focus();
}
const closeButton = computed(() => props.close || t("common.close"));
</script>

<template>
  <DialogRoot :open="open" @update:open="open = $event">
    <DialogPortal>
      <DialogOverlay class="fade-in fixed inset-0 z-40 bg-black/45" />
      <DialogContent
        ref="content"
        :aria-labelledby="titleId"
        aria-modal="true"
        class="fixed left-1/2 top-1/2 z-50 max-h-[calc(100dvh-32px)] w-[calc(100%-32px)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-card border border-hair bg-surface p-6 shadow-strong"
        :class="width"
        @open-auto-focus="focusFirst"
      >
        <div class="flex items-start justify-between gap-4">
          <div class="min-w-0">
            <DialogTitle :id="titleId" class="text-lg font-semibold leading-6">
              {{ title }}
            </DialogTitle>
            <DialogDescription
              v-if="description"
              class="mt-1 text-[13px] leading-5 text-muted"
            >
              {{ description }}
            </DialogDescription>
          </div>
          <DialogClose as-child>
            <button
              type="button"
              class="-mr-2 -mt-1 shrink-0 rounded-control p-1.5 text-muted hover:bg-raised hover:text-ink"
              :aria-label="closeButton"
              :disabled="busy"
            >
              <AppIcon name="x" />
            </button>
          </DialogClose>
        </div>
        <div class="mt-4">
          <slot />
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
