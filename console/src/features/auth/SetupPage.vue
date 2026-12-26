<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";
import { request } from "../../app/api";
import { afterSignIn } from "../../app/router";
import { useSession } from "../../app/session";
import AuthLayout from "../../components/layout/AuthLayout.vue";
import { focusFirstInvalid } from "../../components/ui/formFocus";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppIconButton from "../../components/ui/AppIconButton.vue";
import AppInput from "../../components/ui/AppInput.vue";
import {
  setupBody,
  setupProblem,
  setupProblems,
  type Field,
  type Message,
  type SetupForm,
} from "./model";

const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const session = useSession();

const form = ref<SetupForm>({
  username: "",
  displayName: "",
  password: "",
  confirm: "",
});
const formElement = ref<HTMLFormElement | null>(null);
const showPassword = ref(false);
const submitting = ref(false);
const problems = ref<Partial<Record<Field, Message>>>({});
const formProblem = ref<Message | null>(null);

// The instance publishes how long a password must be; null until it has answered.
const minimum = computed(() =>
  session.settings ? session.passwordMinLength : null,
);
const message = (m: Message) =>
  m.min === undefined ? t(m.key) : t(m.key, { min: m.min });

async function submit(): Promise<void> {
  if (submitting.value) return;
  formProblem.value = null;
  const found = setupProblems(form.value, minimum.value);
  problems.value = found;
  if (Object.keys(found).length > 0) {
    await focusFirstInvalid(formElement.value);
    return;
  }
  submitting.value = true;
  try {
    // The page may have been open longer than the login intent lasts.
    await session.ensureIntent();
    await request("/api/setup", {
      method: "POST",
      body: setupBody(form.value),
    });
    await session.opened();
    await router.replace(afterSignIn(route.query.redirect));
  } catch (error) {
    const problem = setupProblem(error, minimum.value);
    if (problem.gone) {
      // Somebody finished setup first: this page no longer exists.
      void router.replace({
        name: "login",
        query: { reason: "already-set-up" },
      });
    } else if (problem.field) {
      problems.value = { [problem.field]: problem };
    } else {
      formProblem.value = problem;
    }
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <AuthLayout
    :overline="t('auth.setup.overline')"
    :title="t('auth.setup.title')"
    :lead="t('auth.setup.lead')"
  >
    <form
      ref="formElement"
      class="mt-6 grid gap-4"
      novalidate
      @submit.prevent="submit"
    >
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.setup.username')"
        :error="problems.username && message(problems.username)"
      >
        <AppInput
          :id="id"
          v-model="form.username"
          name="username"
          autocomplete="username"
          autocapitalize="off"
          :spellcheck="false"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.setup.displayName')"
        :error="problems.displayName && message(problems.displayName)"
      >
        <AppInput
          :id="id"
          v-model="form.displayName"
          name="displayName"
          autocomplete="nickname"
          :placeholder="t('auth.setup.displayNamePlaceholder')"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.setup.password')"
        :hint="t('auth.setup.passwordHint', { min: minimum ?? 0 })"
        :error="problems.password && message(problems.password)"
      >
        <span class="relative grid">
          <AppInput
            :id="id"
            v-model="form.password"
            :type="showPassword ? 'text' : 'password'"
            name="password"
            autocomplete="new-password"
            class="pr-11"
            :described-by="describedBy"
            :invalid="invalid"
          />
          <AppIconButton
            :label="
              showPassword ? t('auth.password.hide') : t('auth.password.show')
            "
            class="absolute right-1 top-1/2 !size-8 -translate-y-1/2"
            @click="showPassword = !showPassword"
          >
            <AppIcon :name="showPassword ? 'eyeOff' : 'eye'" />
          </AppIconButton>
        </span>
      </AppField>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.setup.confirm')"
        :error="problems.confirm && message(problems.confirm)"
      >
        <AppInput
          :id="id"
          v-model="form.confirm"
          type="password"
          name="confirm"
          autocomplete="new-password"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppAlert v-if="formProblem" tone="error" class="mt-2">{{
        message(formProblem)
      }}</AppAlert>
      <AppButton
        type="submit"
        variant="primary"
        size="lg"
        block
        :loading="submitting"
        class="mt-2"
      >
        {{ t("auth.setup.submit") }}
      </AppButton>
    </form>
    <p class="mt-[18px] flex gap-2 text-xs leading-[1.6] text-muted">
      <AppIcon name="info" class="mt-[3px] text-faint" />
      <span>{{ t("auth.setup.note") }}</span>
    </p>
  </AuthLayout>
</template>
