<script setup lang="ts">
import type { HTTPTextResponse } from "./api";
import { textBodyBytes } from "./http-text-model";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  before?: HTTPTextResponse;
  after?: HTTPTextResponse;
  locale: Locale;
}>();
const t = (key: MessageKey) => messages[props.locale][key];
</script>
<template>
  <section aria-labelledby="review-http-text-title">
    <h3 id="review-http-text-title">{{ t("textTitle") }}</h3>
    <template v-for="side in ['before', 'after'] as const" :key="side">
      <p :id="`review-http-text-${side}`" data-orb-avoid>
        {{ t(side) }} · {{ t("textStatus") }}:
        {{ props[side]?.status ?? t("none") }} · {{ t("textBytes") }}:
        {{ props[side] ? textBodyBytes(props[side]!.body) : 0 }}
      </p>
      <details v-if="props[side]">
        <summary>{{ t(side) }} · {{ t("textBody") }}</summary>
        <pre
          :id="`review-http-text-${side}-body`"
          class="http-text-disclosure"
          >{{ props[side]!.body }}</pre
        >
      </details>
    </template>
    <p data-orb-avoid>{{ t("textHelp") }}</p>
    <p data-orb-avoid>{{ t("textPrivacy") }}</p>
    <p data-orb-avoid>{{ t("textSchema") }}</p>
    <p data-orb-avoid>{{ t("textRestart") }}</p>
  </section>
</template>
<style scoped>
.http-text-disclosure {
  max-block-size: 16em;
  overflow: auto;
}
</style>
