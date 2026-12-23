<script setup lang="ts">
import { computed } from "vue";
import { useSession } from "../../app/session";
import BrandLockup from "../brand/BrandLockup.vue";
import QilinMark from "../brand/QilinMark.vue";
import LanguageSwitch from "../ui/LanguageSwitch.vue";

// The page of setup, sign-in and recovery: the brand in one corner, the
// language in the other, one card in the middle, and the qilin in the fourth.
defineProps<{
  overline?: string;
  overlineMono?: boolean;
  title: string;
  lead: string;
}>();

const session = useSession();
const footer = computed(
  () => `${session.instanceName} · ${window.location.host}`,
);
</script>

<template>
  <!--
    Clipped, not hidden: the qilin reaches past the edges on purpose, and a
    hidden overflow would let focusing a field scroll the whole page after it.
  -->
  <div
    class="relative grid min-h-dvh place-items-center overflow-clip px-5 pb-[72px] pt-24"
  >
    <QilinMark
      :size="440"
      class="pointer-events-none absolute -right-12 -bottom-[72px] text-accent opacity-[0.06]"
    />
    <BrandLockup class="absolute left-7 top-6" />
    <LanguageSwitch class="absolute right-7 top-7" />
    <main
      class="relative w-full max-w-[400px] rounded-2xl border border-hair bg-surface p-8 shadow-[var(--shadow-card),0_20px_44px_-16px_var(--shadow-strong)]"
    >
      <p
        v-if="overline"
        :class="[
          'mb-2.5 text-xs font-medium tracking-[0.04em] text-muted',
          overlineMono && 'font-mono tracking-normal',
        ]"
      >
        {{ overline }}
      </p>
      <h1 class="text-2xl font-semibold leading-[1.25] tracking-[-0.02em]">
        {{ title }}
      </h1>
      <p class="mt-1.5 text-sm text-muted">{{ lead }}</p>
      <slot />
    </main>
    <p
      class="absolute inset-x-0 bottom-5 text-center font-mono text-xs text-muted"
    >
      {{ footer }}
    </p>
  </div>
</template>
