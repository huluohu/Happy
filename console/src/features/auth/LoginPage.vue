<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";
import { request } from "../../app/api";
import { afterSignIn } from "../../app/router";
import { useSession } from "../../app/session";
import AuthLayout from "../../components/layout/AuthLayout.vue";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppField from "../../components/ui/AppField.vue";
import { focusFirstInvalid } from "../../components/ui/formFocus";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppIconButton from "../../components/ui/AppIconButton.vue";
import AppInput from "../../components/ui/AppInput.vue";
import {
  loginBody,
  loginProblem,
  loginProblems,
  type LoginForm,
  type Message,
} from "./model";

const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const session = useSession();

const form = ref<LoginForm>({ username: "", password: "", remember: false });
const formElement = ref<HTMLFormElement | null>(null);
const showPassword = ref(false);
const submitting = ref(false);
const problems = ref<Partial<Record<"username" | "password", Message>>>({});
const formProblem = ref<Message | null>(null);

// Why the reader landed here, when a page sent them.
const notices: Record<string, string> = {
  "session-ended": "auth.login.notice.sessionEnded",
  "already-set-up": "auth.login.notice.alreadySetUp",
};
const notice = computed(() => {
  const reason = route.query.reason;
  return typeof reason === "string" && reason in notices
    ? t(notices[reason])
    : "";
});

const message = (m: Message) => t(m.key);

async function submit(): Promise<void> {
  if (submitting.value) return;
  formProblem.value = null;
  const found = loginProblems(form.value);
  problems.value = found;
  if (Object.keys(found).length > 0) {
    await focusFirstInvalid(formElement.value);
    return;
  }
  submitting.value = true;
  try {
    // The page may have been open longer than the login intent lasts.
    await session.ensureIntent();
    await request("/api/login", {
      method: "POST",
      body: loginBody(form.value),
    });
    await session.opened();
    await router.replace(afterSignIn(route.query.redirect));
  } catch (error) {
    formProblem.value = loginProblem(error);
    form.value.password = "";
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <AuthLayout
    :overline="session.instanceName"
    overline-mono
    :title="t('auth.login.title')"
    :lead="t('auth.login.lead')"
  >
    <AppAlert v-if="notice" class="mt-6">{{ notice }}</AppAlert>
    <form
      ref="formElement"
      class="mt-6 grid gap-4"
      novalidate
      @submit.prevent="submit"
    >
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.login.username')"
        :error="problems.username && message(problems.username)"
      >
        <AppInput
          :id="id"
          v-model="form.username"
          name="username"
          autocomplete="username"
          autocapitalize="off"
          spellcheck="false"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.login.password')"
        :error="problems.password && message(problems.password)"
      >
        <span class="relative grid">
          <AppInput
            :id="id"
            v-model="form.password"
            :type="showPassword ? 'text' : 'password'"
            name="password"
            autocomplete="current-password"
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
      <AppCheckbox v-model="form.remember" name="remember">{{
        t("auth.login.remember")
      }}</AppCheckbox>
      <AppAlert v-if="formProblem" tone="error">{{
        message(formProblem)
      }}</AppAlert>
      <AppButton
        type="submit"
        variant="primary"
        size="lg"
        block
        :loading="submitting"
      >
        {{ t("auth.login.submit") }}
      </AppButton>
    </form>
  </AuthLayout>
</template>
