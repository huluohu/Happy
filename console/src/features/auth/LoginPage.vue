<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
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
import { fetchDeviceMode } from "../system/deviceidentity/model";
import {
  fetchSignInProviders,
  thirdPartySignInURL,
  thirdPartySignInProblem,
  type SignInProvider,
} from "./oidc";
import {
  passkeySignInOffered,
  passkeySignInProblem,
  signInWithPasskey,
} from "./passkey";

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

// Sign-in with a passkey is offered only where it can work: the instance
// signs in with local accounts, and this browser can hold a passkey.
const passkeyOffered = ref(false);
const passkeyBusy = ref(false);
onMounted(() => {
  void passkeySignInOffered()
    .then((offered) => {
      passkeyOffered.value = offered;
    })
    .catch(() => undefined);
});

// Another device can be set up to act as the account, from a page beside this one.
const deviceOffered = ref(false);
onMounted(() => {
  void fetchDeviceMode()
    .then((offered) => {
      deviceOffered.value = offered;
    })
    .catch(() => undefined);
});

// The external providers the owner has added; each is one more way in.
const providers = ref<SignInProvider[]>([]);
const providerBusy = ref("");
onMounted(() => {
  void fetchSignInProviders()
    .then((offered) => {
      providers.value = offered;
    })
    .catch(() => undefined);
});

async function signInWith(provider: SignInProvider): Promise<void> {
  if (providerBusy.value || submitting.value) return;
  formProblem.value = null;
  providerBusy.value = provider.providerID;
  try {
    await session.ensureIntent();
    // The page leaves for the provider; the button stays at work until it has.
    window.location.assign(await thirdPartySignInURL(provider.providerID));
  } catch (error) {
    formProblem.value = thirdPartySignInProblem(error);
    providerBusy.value = "";
  }
}

async function signInPasskey(): Promise<void> {
  if (passkeyBusy.value) return;
  formProblem.value = null;
  problems.value = {};
  if (!form.value.username) {
    problems.value = { username: { key: "auth.login.passkey.username" } };
    await focusFirstInvalid(formElement.value);
    return;
  }
  passkeyBusy.value = true;
  try {
    await session.ensureIntent();
    await signInWithPasskey(form.value.username.trim());
    await session.opened();
    await router.replace(afterSignIn(route.query.redirect));
  } catch (error) {
    formProblem.value = passkeySignInProblem(error);
  } finally {
    passkeyBusy.value = false;
  }
}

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
          :spellcheck="false"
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
      <div class="row flex flex-wrap items-center justify-between gap-3">
        <AppCheckbox v-model="form.remember" name="remember">{{
          t("auth.login.remember")
        }}</AppCheckbox>
        <details class="forgot">
          <summary>
            {{ t("auth.login.forgot.summary") }}
            <AppIcon
              name="chevronDown"
              class="inline size-3.5"
              aria-hidden="true"
            />
          </summary>
          <div
            class="body mt-2.5 grid gap-2 rounded-[10px] border border-hair bg-raised p-3 text-xs text-muted"
          >
            <span>{{ t("auth.login.forgot.dockerHint") }}</span>
            <span class="font-mono text-xs break-all text-ink">{{
              t("auth.login.forgot.docker")
            }}</span>
            <span>
              {{ t("auth.login.forgot.nativeHint") }}
              <span class="font-mono break-all text-ink">{{
                t("auth.login.forgot.native")
              }}</span>
            </span>
          </div>
        </details>
      </div>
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
      <template v-if="passkeyOffered || providers.length">
        <div class="divider" role="separator" :aria-label="t('auth.login.or')">
          <span>{{ t("auth.login.or") }}</span>
        </div>
        <AppButton
          v-if="passkeyOffered"
          size="lg"
          block
          :loading="passkeyBusy"
          :disabled="submitting || !!providerBusy"
          @click="signInPasskey"
        >
          <AppIcon name="fingerprint" class="text-muted" />
          {{ t("auth.login.passkey.submit") }}
        </AppButton>
        <AppButton
          v-for="provider in providers"
          :key="provider.providerID"
          size="lg"
          block
          :loading="providerBusy === provider.providerID"
          :disabled="
            submitting ||
            (!!providerBusy && providerBusy !== provider.providerID)
          "
          @click="signInWith(provider)"
        >
          <AppIcon name="scanFace" class="text-muted" />
          {{
            t("auth.login.thirdParty.with", { provider: provider.providerID })
          }}
        </AppButton>
      </template>
      <p v-if="deviceOffered" class="text-center text-[13px]">
        <RouterLink class="link" :to="{ name: 'authorize' }">{{
          t("auth.device.entry")
        }}</RouterLink>
      </p>
    </form>
  </AuthLayout>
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
/* The line between the password and the passkey: a rule on each side of one word. */
.divider {
  display: flex;
  align-items: center;
  gap: 12px;
  color: var(--muted);
  font-size: 12px;
}
.divider::before,
.divider::after {
  content: "";
  flex: 1;
  border-top: 1px solid var(--hair);
}
/*
 * The reveal of the reset commands: no native marker, the chevron turns.
 * Open, it takes the whole row below the checkbox instead of squeezing it or
 * covering the button under it.
 */
.forgot {
  text-align: right;
}
.forgot[open] {
  flex-basis: 100%;
}
.forgot summary {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  list-style: none;
  color: var(--accent-text);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}
.forgot summary::-webkit-details-marker {
  display: none;
}
.forgot summary:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
  border-radius: 6px;
}
.forgot[open] summary :deep(svg) {
  transform: rotate(180deg);
}
.forgot .body {
  text-align: left;
  line-height: 1.6;
}
</style>
