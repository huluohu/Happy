<script setup lang="ts">
import { messages } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  busy: boolean;
  uncertain: boolean;
  expires: string;
  version: number;
  identityVersion?: number;
  reviewId?: string;
  executeLabel?: string;
  executeBlocked?: boolean;
  intent?: "danger";
}>();
defineEmits<{ execute: []; cancel: [] }>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
const date = (value: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(value));
</script>
<template>
  <section
    :id="reviewId ?? 'review'"
    class="surface review"
    tabindex="-1"
    :aria-label="t('review')"
  >
    <h2>{{ t("review") }}</h2>
    <slot name="impact" />
    <div class="diff"><slot name="diff" /></div>
    <p class="muted">
      {{ t("expires") }}: {{ date(expires) }} · {{ t("version") }} {{ version
      }}<template v-if="identityVersion !== undefined">
        · {{ t("profileIdentityVersion") }} {{ identityVersion }}</template
      >
    </p>
    <slot name="recovery" />
    <p v-if="uncertain" class="danger" role="alert">{{ t("unknown") }}</p>
    <div v-else class="actions">
      <button :disabled="busy" @click="$emit('cancel')">
        {{ t("cancel") }}</button
      ><button
        :class="intent === 'danger' ? 'danger' : 'primary'"
        :disabled="busy || !!executeBlocked"
        @click="$emit('execute')"
      >
        {{ busy ? t("pending") : (executeLabel ?? t("execute")) }}
      </button>
    </div>
  </section>
</template>
