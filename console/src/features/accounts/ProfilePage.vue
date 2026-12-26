<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import {
  accountProblem,
  cancelAccount,
  executeAccount,
  fetchOwnProfile,
  previewAccount,
} from "./model";
import { useSession } from "../../app/session";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import PageHeader from "../../components/layout/PageHeader.vue";

const { t } = useI18n();
const session = useSession();
const queryClient = useQueryClient();

const { data, isPending, error } = useQuery({
  queryKey: ["own-profile"],
  queryFn: fetchOwnProfile,
});

const busy = ref(false);
const nameProblem = ref("");
const nameDone = ref(false);
const nameForm = reactive({ displayName: "", currentPassword: "" });

const passwordProblem = ref("");
const passwordDone = ref(false);
const passwordForm = reactive({
  currentPassword: "",
  newPassword: "",
  confirm: "",
});

const saved = computed(
  () => data.value?.displayName ?? session.profile?.label ?? "",
);

async function submitName(): Promise<void> {
  const displayName = nameForm.displayName.trim();
  if (displayName.length < 1 || displayName.length > 80) {
    nameProblem.value = t("accounts.profile.error.name");
    return;
  }
  if (!nameForm.currentPassword) {
    nameProblem.value = t("accounts.profile.error.your");
    return;
  }
  busy.value = true;
  nameProblem.value = "";
  nameDone.value = false;
  try {
    const plan = await previewAccount("profile", {
      operation: "profile",
      displayName,
      currentPassword: nameForm.currentPassword,
    });
    try {
      await executeAccount("profile", plan);
    } catch (e) {
      await cancelAccount("profile", plan.id).catch(() => undefined);
      throw e;
    }
    await queryClient.invalidateQueries({ queryKey: ["own-profile"] });
    await queryClient.invalidateQueries({ queryKey: ["accounts"] });
    await session.refresh();
    Object.assign(nameForm, { displayName: "", currentPassword: "" });
    nameDone.value = true;
  } catch (e) {
    nameProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}

async function submitPassword(): Promise<void> {
  if (passwordForm.newPassword !== passwordForm.confirm) {
    passwordProblem.value = t("accounts.profile.error.confirm");
    return;
  }
  if (!passwordForm.currentPassword) {
    passwordProblem.value = t("accounts.profile.error.your");
    return;
  }
  busy.value = true;
  passwordProblem.value = "";
  passwordDone.value = false;
  try {
    const plan = await previewAccount("credential", {
      operation: "password",
      currentPassword: passwordForm.currentPassword,
      newPassword: passwordForm.newPassword,
      confirmPassword: passwordForm.confirm,
    });
    try {
      await executeAccount("credential", plan);
    } catch (e) {
      await cancelAccount("credential", plan.id).catch(() => undefined);
      throw e;
    }
    await session.refresh();
    Object.assign(passwordForm, {
      currentPassword: "",
      newPassword: "",
      confirm: "",
    });
    passwordDone.value = true;
  } catch (e) {
    passwordProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("accounts.profile.title") }}</template>
    <template v-if="data" #description>
      <span class="font-mono">{{ data.username }}</span>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <AppCard :title="t('accounts.profile.displayName')">
      <form class="grid gap-3 p-5" novalidate @submit.prevent="submitName">
        <AppField
          v-slot="{ id }"
          :label="t('accounts.profile.displayName')"
          :hint="saved"
        >
          <AppInput
            :id="id"
            v-model="nameForm.displayName"
            name="display-name"
            :placeholder="saved"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('accounts.profile.currentPassword')"
        >
          <AppInput
            :id="id"
            v-model="nameForm.currentPassword"
            type="password"
            name="name-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="nameProblem" tone="error">{{ nameProblem }}</AppAlert>
        <AppAlert v-if="nameDone" class="!text-ok">{{
          t("settings.saved")
        }}</AppAlert>
        <div class="flex justify-end">
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("accounts.profile.saveName")
          }}</AppButton>
        </div>
      </form>
    </AppCard>

    <AppCard :title="t('accounts.profile.savePassword')">
      <form class="grid gap-3 p-5" novalidate @submit.prevent="submitPassword">
        <AppField
          v-slot="{ id }"
          :label="t('accounts.profile.currentPassword')"
        >
          <AppInput
            :id="id"
            v-model="passwordForm.currentPassword"
            type="password"
            name="current-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('accounts.profile.newPassword')"
          :hint="
            t('auth.setup.passwordHint', { min: session.passwordMinLength })
          "
        >
          <AppInput
            :id="id"
            v-model="passwordForm.newPassword"
            type="password"
            name="own-new-password"
            autocomplete="new-password"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('accounts.profile.confirm')"
          :error="
            passwordForm.confirm !== '' &&
            passwordForm.confirm !== passwordForm.newPassword
              ? t('accounts.profile.error.confirm')
              : undefined
          "
        >
          <AppInput
            :id="id"
            v-model="passwordForm.confirm"
            type="password"
            name="own-confirm"
            autocomplete="new-password"
          />
        </AppField>
        <AppAlert v-if="passwordProblem" tone="error">{{
          passwordProblem
        }}</AppAlert>
        <AppAlert v-if="passwordDone" class="!text-ok">{{
          t("accounts.profile.note")
        }}</AppAlert>
        <div class="flex justify-end">
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("accounts.profile.savePassword")
          }}</AppButton>
        </div>
      </form>
      <p class="border-t border-hair px-5 py-3 text-[13px]">
        <RouterLink class="link" :to="{ name: 'own-sessions' }">{{
          t("accounts.profile.sessionsLink")
        }}</RouterLink>
      </p>
    </AppCard>
  </template>
</template>

<style scoped>
.link {
  color: var(--accent-text);
  font-weight: 500;
  text-decoration: none;
}
.link:hover {
  text-decoration: underline;
}
</style>
