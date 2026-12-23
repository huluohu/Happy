<script setup lang="ts">
import type { Tone } from "../../features/overview/model";

// A state or result as a reader sees it: a dot and a word, coloured by how it stands.
withDefaults(defineProps<{ tone: Tone; halo?: boolean }>(), { halo: false });

const colours: Record<Tone, string> = {
  ok: "text-ok",
  warn: "text-warn",
  bad: "text-bad",
  muted: "text-muted",
};
</script>

<template>
  <span
    :class="[
      'inline-flex items-center gap-[7px] whitespace-nowrap text-[13px] font-medium',
      colours[tone],
    ]"
    :data-tone="tone"
  >
    <span
      aria-hidden="true"
      :class="[
        'size-1.5 shrink-0 rounded-full bg-current',
        halo &&
          'shadow-[0_0_0_3px_color-mix(in_srgb,currentColor_18%,transparent)]',
      ]"
    />
    <span><slot /></span>
  </span>
</template>
