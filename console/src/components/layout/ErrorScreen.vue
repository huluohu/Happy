<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { useSession } from "../../app/session";
import BrandLockup from "../brand/BrandLockup.vue";
import AppButton from "../ui/AppButton.vue";

// Shown when the instance cannot be asked what it is: nothing else can go on.
defineProps<{ title: string; body: string }>();
defineEmits<{ retry: [] }>();

const { t } = useI18n();
const session = useSession();
</script>

<template>
  <div class="grid min-h-dvh place-items-center px-5 py-16">
    <div class="flex w-full max-w-[400px] flex-col items-center text-center">
      <BrandLockup class="mb-8" />
      <h1 class="text-2xl font-semibold leading-[1.25] tracking-[-0.02em]">
        {{ title }}
      </h1>
      <p class="mt-2 text-sm text-muted">{{ body }}</p>
      <div class="mt-6">
        <AppButton variant="primary" size="lg" @click="$emit('retry')">
          {{ t("common.retry") }}
        </AppButton>
      </div>
      <p class="mt-10 font-mono text-xs text-muted">
        {{ session.instanceName }}
      </p>
    </div>
  </div>
</template>
