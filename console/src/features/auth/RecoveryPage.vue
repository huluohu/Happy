<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { useRouter } from "vue-router";
import { ApiError } from "../../app/api";
import { useSession } from "../../app/session";
import AuthLayout from "../../components/layout/AuthLayout.vue";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";

// Identity storage is unreadable or read-only: nobody can sign in until the
// machine's administrator recovers it. All this page can do is ask again.
const { t } = useI18n();
const router = useRouter();
const session = useSession();
const retrying = ref(false);
const failure = ref("");

async function retry(): Promise<void> {
  if (retrying.value) return;
  retrying.value = true;
  failure.value = "";
  try {
    await session.refresh();
    // Back to the overview; the guard decides where that leads now.
    await router.replace({ name: "overview" });
  } catch (error) {
    failure.value =
      error instanceof ApiError && error.code === "network_error"
        ? t("common.error.network")
        : t("common.error.generic");
  } finally {
    retrying.value = false;
  }
}
</script>

<template>
  <AuthLayout :title="t('auth.recovery.title')" :lead="t('auth.recovery.lead')">
    <AppAlert v-if="failure" tone="error" class="mt-6">{{ failure }}</AppAlert>
    <div class="mt-6">
      <AppButton variant="primary" :loading="retrying" @click="retry">{{
        t("common.retry")
      }}</AppButton>
    </div>
  </AuthLayout>
</template>
