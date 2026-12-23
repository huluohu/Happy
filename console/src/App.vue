<script setup lang="ts">
import { ref, watchEffect } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";
import { ApiError } from "./app/api";
import ErrorScreen from "./components/layout/ErrorScreen.vue";

const { t } = useI18n();
const route = useRoute();
const router = useRouter();

// The first navigation waits for the instance to say what it is. When that
// fails there is nothing to show but a way to try again.
const ready = ref(false);
const failure = ref<string | null>(null);
router.isReady().then(
  () => void (ready.value = true),
  () => void (ready.value = true),
);
router.onError((error) => {
  failure.value =
    error instanceof ApiError && error.code === "network_error"
      ? t("common.error.network")
      : t("common.error.generic");
});

function retry(): void {
  failure.value = null;
  void router.replace(router.currentRoute.value.fullPath);
}

watchEffect(() => {
  const title = typeof route.meta.title === "string" ? t(route.meta.title) : "";
  document.title = title ? `${title} · Happy` : "Happy · 大喜";
});
</script>

<template>
  <ErrorScreen
    v-if="failure"
    :title="t('common.error.unavailable')"
    :body="failure"
    @retry="retry"
  />
  <RouterView v-else-if="ready" />
  <p
    v-else
    class="grid min-h-dvh place-items-center text-sm text-muted"
    role="status"
  >
    {{ t("common.loading") }}
  </p>
</template>
