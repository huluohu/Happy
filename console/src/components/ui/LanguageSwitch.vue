<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { chooseLanguage } from "../../app/boot";
import { languages, languageNames, baseLanguage } from "../../app/i18n";
import AppIcon from "./AppIcon.vue";
import AppSelect from "./AppSelect.vue";

const { t, locale } = useI18n();

function change(event: string) {
  void chooseLanguage(event as (typeof languages)[number]);
}
</script>

<template>
  <span class="inline-flex items-center gap-1.5 text-[13px] text-muted">
    <AppIcon name="globe" />
    <AppSelect
      :label="t('common.language.label')"
      :model-value="(locale as string) || baseLanguage"
      @update:model-value="change"
    >
      <option v-for="language in languages" :key="language" :value="language">
        {{ languageNames[language] }}
      </option>
    </AppSelect>
  </span>
</template>
