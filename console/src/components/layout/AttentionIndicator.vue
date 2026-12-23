<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import AppIcon from "../ui/AppIcon.vue";
import { useOverview } from "../../features/overview/useOverview";

// What needs doing, kept in sight on every page. It leads to the overview,
// which lists each thing; there is no second notification system.
const { t } = useI18n();
const { data } = useOverview();

const count = computed(() => data.value?.attention.length ?? 0);
const said = computed(() =>
  count.value === 1
    ? t("overview.attention.titleOne")
    : t("overview.attention.title", { count: count.value }),
);
</script>

<template>
  <div class="ml-auto flex items-center gap-2.5">
    <RouterLink
      v-if="count > 0"
      to="/overview"
      class="inline-flex h-[30px] items-center gap-2 rounded-full border py-0 pl-2.5 pr-3 text-[13px] font-medium text-warn whitespace-nowrap bg-[color-mix(in_srgb,var(--warn)_9%,var(--surface))] border-[color-mix(in_srgb,var(--warn)_22%,transparent)] hover:bg-[color-mix(in_srgb,var(--warn)_16%,var(--surface))]"
    >
      <span
        aria-hidden="true"
        class="size-[7px] rounded-full bg-current shadow-[0_0_0_3px_color-mix(in_srgb,currentColor_18%,transparent)]"
      />
      {{ said }}
    </RouterLink>
    <RouterLink
      to="/overview"
      class="relative inline-grid size-9 place-items-center rounded-control text-muted transition-colors hover:bg-raised hover:text-ink"
      :aria-label="count > 0 ? said : t('shell.nav.overview')"
    >
      <AppIcon name="bell" />
      <span
        v-if="count > 0"
        aria-hidden="true"
        class="absolute top-2 right-2 size-[7px] rounded-full bg-bad ring-2 ring-surface"
      />
    </RouterLink>
  </div>
</template>
