<script setup lang="ts">
import { useI18n } from "vue-i18n";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import PageHeader from "../../components/layout/PageHeader.vue";

const { t } = useI18n();
</script>

<template>
  <PageHeader>
    <template #title>{{ t("shell.notFound.title") }}</template>
  </PageHeader>
  <AppCard>
    <div class="px-5 py-10 text-center">
      <p class="text-sm text-muted">{{ t("shell.notFound.body") }}</p>
      <div class="mt-4">
        <AppButton :to="{ name: 'overview' }">{{
          t("shell.notFound.link")
        }}</AppButton>
      </div>
    </div>
  </AppCard>
</template>
