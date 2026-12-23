<script setup lang="ts">
import { useI18n } from "vue-i18n";
import PendingPage from "../shared/PendingPage.vue";

// The overview page itself arrives with its data; until then the route exists
// so that sign-in has somewhere to land.
const { t } = useI18n();
</script>

<template>
  <PendingPage :title="t('shell.nav.overview')" />
</template>
