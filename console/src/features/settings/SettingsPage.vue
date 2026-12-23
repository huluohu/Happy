<script setup lang="ts">
import { reactive, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { fetchSettings, saveSettings, type Settings } from "../accounts/model";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { languages, languageNames } from "../../app/i18n";
import { useSession } from "../../app/session";
import { reapplyInstancePreferences } from "../../app/boot";

const { t } = useI18n();
const session = useSession();
const queryClient = useQueryClient();

const { data, isPending, error } = useQuery({
  queryKey: ["instance-settings"],
  queryFn: fetchSettings,
});

const form = reactive<Settings>({
  instanceName: "Happy",
  appearance: { theme: "system", brand: "jize" },
  language: "zh-Hans",
  passwordMinLength: 12,
});
const loaded = ref(false);
watch(
  () => data.value,
  (value) => {
    if (value && !loaded.value) {
      Object.assign(form, value);
      loaded.value = true;
    }
  },
);

const themeKeys = ["system", "light", "dark"] as const;
const brandKeys = ["jize", "molin", "cangqiu", "yaolu"] as const;

const busy = ref(false);
const problem = ref("");
const saved = ref(false);

async function submit(): Promise<void> {
  const name = form.instanceName.trim();
  if (name.length < 1 || name.length > 40) {
    problem.value = t("settings.instanceHint");
    return;
  }
  busy.value = true;
  problem.value = "";
  saved.value = false;
  try {
    const next = await saveSettings({ ...form, instanceName: name });
    await queryClient.invalidateQueries({ queryKey: ["instance-settings"] });
    Object.assign(form, next);
    // The sidebar's name and the whole look follow the save without a reload.
    await session.reloadSettings();
    await reapplyInstancePreferences(session);
    await queryClient.invalidateQueries({ queryKey: ["overview"] });
    saved.value = true;
  } catch {
    problem.value = t("common.error.generic");
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("settings.title") }}</template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <AppCard v-else :title="t('settings.title')">
    <form class="grid gap-4 p-5" novalidate @submit.prevent="submit">
      <AppField
        v-slot="{ id }"
        :label="t('settings.instanceName')"
        :hint="t('settings.instanceHint')"
      >
        <AppInput :id="id" v-model="form.instanceName" name="instance-name" />
      </AppField>
      <div class="grid gap-4 sm:grid-cols-2">
        <AppField :label="t('settings.theme')">
          <AppSelect
            v-model="form.appearance.theme"
            fill
            :label="t('settings.theme')"
            name="theme"
          >
            <option v-for="key in themeKeys" :key="key" :value="key">
              {{ t(`settings.themes.${key}`) }}
            </option>
          </AppSelect>
        </AppField>
        <AppField :label="t('settings.brand')">
          <AppSelect
            v-model="form.appearance.brand"
            fill
            :label="t('settings.brand')"
            name="brand"
          >
            <option v-for="key in brandKeys" :key="key" :value="key">
              {{ t(`settings.brands.${key}`) }}
            </option>
          </AppSelect>
        </AppField>
      </div>
      <AppField
        :label="t('settings.language')"
        :hint="t('settings.languageNote')"
      >
        <AppSelect
          v-model="form.language"
          fill
          :label="t('settings.language')"
          name="language"
        >
          <option
            v-for="language in languages"
            :key="language"
            :value="language"
          >
            {{ languageNames[language] }}
          </option>
        </AppSelect>
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('settings.passwordMinLength')"
        :hint="t('settings.passwordHint')"
      >
        <AppInput
          :id="id"
          v-model.number="form.passwordMinLength"
          type="number"
          name="password-min-length"
          min="8"
          max="128"
        />
      </AppField>
      <AppAlert v-if="problem" tone="error">{{ problem }}</AppAlert>
      <AppAlert v-if="saved" class="!text-ok">{{
        t("settings.saved")
      }}</AppAlert>
      <div class="flex justify-end">
        <AppButton type="submit" variant="primary" :loading="busy">{{
          t("settings.save")
        }}</AppButton>
      </div>
    </form>
  </AppCard>
</template>
