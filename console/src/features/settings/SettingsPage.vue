<script setup lang="ts">
import { computed, reactive, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { fetchSettings, saveSettings, type Settings } from "../accounts/model";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { languages, languageNames } from "../../app/i18n";
import { useSession } from "../../app/session";
import { reapplyInstancePreferences } from "../../app/boot";
import {
  cancelDSMReview,
  confirmDSMReview,
  fetchBuild,
  fetchCanCheckDSM,
  previewDSMReview,
  type BuildView,
  type DSMReview,
} from "./instance";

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

// ---- what the instance is, and what its installation offers ---------------------

const buildQuery = useQuery({
  queryKey: ["running-build"],
  queryFn: fetchBuild,
  retry: false,
  enabled: session.profile?.role === "owner",
});
const build = computed<BuildView | undefined>(() => buildQuery.data.value);

const dsmQuery = useQuery({
  queryKey: ["dsm-eligibility"],
  queryFn: fetchCanCheckDSM,
  retry: false,
  enabled: session.profile?.role === "owner",
});
const dsmOpen = ref(false);
const dsmBusy = ref(false);
const dsmProblem = ref("");
const dsmReview = ref<DSMReview | null>(null);

async function openDSM(): Promise<void> {
  if (dsmBusy.value) return;
  dsmBusy.value = true;
  dsmProblem.value = "";
  dsmReview.value = null;
  try {
    dsmReview.value = await previewDSMReview();
    dsmOpen.value = true;
  } catch {
    dsmProblem.value = t("settings.dsm.error");
  } finally {
    dsmBusy.value = false;
  }
}

async function confirmDSM(): Promise<void> {
  const review = dsmReview.value;
  if (!review || dsmBusy.value) return;
  dsmBusy.value = true;
  try {
    const checked = await confirmDSMReview(review.id);
    dsmOpen.value = false;
    dsmReview.value = null;
    notice.value = checked
      ? { tone: "notice", text: t("settings.dsm.checked") }
      : { tone: "error", text: t("settings.dsm.error") };
  } catch {
    dsmProblem.value = t("settings.dsm.error");
  } finally {
    dsmBusy.value = false;
  }
}

async function dismissDSM(): Promise<void> {
  const review = dsmReview.value;
  dsmOpen.value = false;
  dsmReview.value = null;
  dsmProblem.value = "";
  if (review && !dsmBusy.value)
    await cancelDSMReview(review.id).catch(() => undefined);
}

const themeKeys = ["system", "light", "dark"] as const;
const brandKeys = ["jize", "molin", "cangqiu", "yaolu"] as const;

const busy = ref(false);
const problem = ref("");
const saved = ref(false);
const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);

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

  <AppCard v-if="build" :title="t('settings.build.title')">
    <dl class="grid gap-2 px-5 py-4 text-[13px]">
      <div class="flex items-baseline gap-3">
        <dt class="w-28 shrink-0 text-muted">
          {{ t("settings.build.revision") }}
        </dt>
        <dd class="break-all font-mono">{{ build.revision }}</dd>
      </div>
      <div class="flex items-baseline gap-3">
        <dt class="w-28 shrink-0 text-muted">{{ t("settings.build.go") }}</dt>
        <dd class="font-mono">{{ build.goVersion }}</dd>
      </div>
      <div class="flex items-baseline gap-3">
        <dt class="w-28 shrink-0 text-muted">
          {{ t("settings.build.platform") }}
        </dt>
        <dd class="font-mono">{{ build.goos }}/{{ build.goarch }}</dd>
      </div>
      <div class="flex items-baseline gap-3">
        <dt class="w-28 shrink-0 text-muted">
          {{ t("settings.build.source") }}
        </dt>
        <dd class="font-mono">{{ build.source }}</dd>
      </div>
    </dl>
  </AppCard>

  <AppCard v-if="dsmQuery.data.value === true" :title="t('settings.dsm.title')">
    <p class="px-5 pt-4 text-[13px] text-muted">
      {{ t("settings.dsm.body") }}
    </p>
    <AppAlert v-if="dsmProblem" tone="error" class="mx-5 mt-3">{{
      dsmProblem
    }}</AppAlert>
    <div class="flex justify-end px-5 py-4">
      <AppButton :loading="dsmBusy" @click="openDSM">
        {{ t("settings.dsm.check") }}
      </AppButton>
    </div>
  </AppCard>

  <AppAlert v-if="notice" :tone="notice.tone" class="mb-4">{{
    notice.text
  }}</AppAlert>

  <!-- the move, read back -->
  <AppDialog
    v-if="dsmReview"
    :open="dsmOpen"
    :title="t('settings.dsm.title')"
    :close="t('common.cancel')"
    size="md"
    :busy="dsmBusy"
    @update:open="!$event && !dsmBusy && dismissDSM()"
  >
    <div class="grid gap-3">
      <p class="text-sm">{{ t("settings.dsm.reviewBody") }}</p>
      <dl class="grid gap-2 text-[13px]">
        <div class="flex items-baseline gap-3">
          <dt class="w-28 shrink-0 text-muted">
            {{ t("settings.dsm.files") }}
          </dt>
          <dd class="tnum">{{ dsmReview.files }}</dd>
        </div>
        <div class="flex items-baseline gap-3">
          <dt class="w-28 shrink-0 text-muted">
            {{ t("settings.dsm.bytes") }}
          </dt>
          <dd class="tnum">{{ dsmReview.bytes }}</dd>
        </div>
        <div class="flex items-baseline gap-3">
          <dt class="w-28 shrink-0 text-muted">
            {{ t("settings.dsm.receipt") }}
          </dt>
          <dd class="break-all font-mono text-xs">{{ dsmReview.receipt }}</dd>
        </div>
        <div class="flex items-baseline gap-3">
          <dt class="w-28 shrink-0 text-muted">
            {{ t("settings.dsm.target") }}
          </dt>
          <dd class="break-all font-mono text-xs">{{ dsmReview.target }}</dd>
        </div>
      </dl>
      <p class="text-xs text-muted">
        {{
          t("settings.dsm.until", {
            until: dsmReview.expires.slice(0, 19).replace("T", " "),
          })
        }}
      </p>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="dsmBusy" @click="dismissDSM">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="dsmBusy" @click="confirmDSM">
          {{ t("settings.dsm.confirm") }}
        </AppButton>
      </div>
    </div>
  </AppDialog>
</template>
