<script setup lang="ts">
import { useI18n } from "vue-i18n";
import AppCard from "../../components/ui/AppCard.vue";
import PageHeader from "../../components/layout/PageHeader.vue";

// A page of this console that has not moved over yet: it says where the
// feature is today instead of showing an empty frame.
defineProps<{ title: string }>();

const { t } = useI18n();
</script>

<template>
  <PageHeader>
    <template #title>{{ title }}</template>
  </PageHeader>
  <AppCard>
    <div class="px-5 py-10 text-center">
      <p class="text-sm text-muted">{{ t("common.pending.body") }}</p>
      <a
        class="mt-4 inline-flex text-[13px] font-medium text-accent-text underline underline-offset-4"
        href="/legacy/"
      >
        {{ t("common.pending.link") }}
      </a>
    </div>
  </AppCard>
</template>
