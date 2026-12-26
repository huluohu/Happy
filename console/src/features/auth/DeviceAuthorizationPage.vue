<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { useI18n } from "vue-i18n";
import { ApiError } from "../../app/api";
import { useSession } from "../../app/session";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AuthLayout from "../../components/layout/AuthLayout.vue";
import { clockFor, formatMoment } from "../overview/model";
import {
  cancelDeviceRequest,
  deviceRequestProblem,
  readDeviceRequest,
  requestDeviceIdentity,
  type DeviceRequest,
  type DeviceStage,
} from "./device";

/**
 * This device asks to act as an account. It makes a key here, proves the key
 * is here, and then shows a code for the owner to type where they are signed
 * in. While it waits, it asks how the request stands every few seconds.
 */

type Phase = "form" | "working" | "waiting" | "approved" | "ended";

const { t, locale } = useI18n();
const session = useSession();

const phase = ref<Phase>("form");
const form = ref({ username: "", label: "" });
const problem = ref("");
const stage = ref<DeviceStage>("creating");
const request = ref<DeviceRequest | null>(null);
const account = ref("");
const copied = ref(false);
const fieldProblem = ref<"" | "username" | "label">("");

let timer: number | undefined;
const clock = computed(() => clockFor(locale.value, new Date()));
const codeUntil = computed(() =>
  request.value?.expires
    ? formatMoment(request.value.expires, clock.value)
    : "",
);

async function start(): Promise<void> {
  if (phase.value === "working") return;
  const username = form.value.username.trim();
  const label = form.value.label.trim();
  problem.value = "";
  fieldProblem.value = !username
    ? "username"
    : !label || [...label].length > 64
      ? "label"
      : "";
  if (fieldProblem.value) return;
  account.value = username;
  phase.value = "working";
  try {
    const got = await requestDeviceIdentity(username, label, (next) => {
      stage.value = next;
    });
    if (got.state !== "ready" || !got.code) throw new Error("device_invalid");
    request.value = got;
    phase.value = "waiting";
    schedule(1_000);
  } catch (error) {
    problem.value = t(deviceRequestProblem(error));
    phase.value = "form";
  }
}

function schedule(delay: number): void {
  window.clearTimeout(timer);
  timer = window.setTimeout(() => void check(), delay);
}

async function check(): Promise<void> {
  const id = request.value?.requestId;
  if (!id || phase.value !== "waiting") return;
  try {
    const got = await readDeviceRequest(id);
    request.value = got;
    if (got.state === "approved") {
      phase.value = "approved";
      return;
    }
    if (
      got.state === "cancelled" ||
      new Date(got.expires).getTime() <= Date.now()
    ) {
      phase.value = "ended";
      return;
    }
    schedule(3_000);
  } catch (error) {
    // Asked too often: the server says so, and the answer comes a little later.
    if (error instanceof ApiError && error.status === 429)
      return schedule(6_000);
    // The request is gone: it was taken back, or ran out of time.
    if (error instanceof ApiError && error.status === 401) {
      phase.value = "ended";
      return;
    }
    schedule(6_000);
  }
}

async function giveUp(): Promise<void> {
  const id = request.value?.requestId;
  window.clearTimeout(timer);
  if (id) await cancelDeviceRequest(id).catch(() => undefined);
  request.value = null;
  phase.value = "form";
}

function again(): void {
  request.value = null;
  problem.value = "";
  phase.value = "form";
}

async function copy(): Promise<void> {
  const code = request.value?.code;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    copied.value = true;
    window.setTimeout(() => (copied.value = false), 2_000);
  } catch {
    // The code is on the page to be read; copying is a convenience.
  }
}

// A page left while it waits takes its request back.
onBeforeUnmount(() => {
  window.clearTimeout(timer);
  const id = request.value?.requestId;
  if (id && phase.value === "waiting")
    void cancelDeviceRequest(id).catch(() => undefined);
});
</script>

<template>
  <AuthLayout
    :overline="session.instanceName"
    overline-mono
    :title="t('auth.device.title')"
    :lead="
      phase === 'form'
        ? t('auth.device.lead')
        : t('auth.device.leadWorking', { username: account })
    "
  >
    <!-- the form -->
    <form
      v-if="phase === 'form'"
      class="mt-6 grid gap-4"
      novalidate
      @submit.prevent="start"
    >
      <p class="text-[13px] text-muted">{{ t("auth.device.explainer") }}</p>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.device.username')"
        :error="fieldProblem === 'username' ? t('auth.login.required') : ''"
      >
        <AppInput
          :id="id"
          v-model="form.username"
          name="device-username"
          autocomplete="username"
          autocapitalize="off"
          :spellcheck="false"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppField
        v-slot="{ id, describedBy, invalid }"
        :label="t('auth.device.label')"
        :hint="t('auth.device.hint.label')"
        :error="fieldProblem === 'label' ? t('auth.device.error.label') : ''"
      >
        <AppInput
          :id="id"
          v-model="form.label"
          name="device-label"
          autocomplete="off"
          :maxlength="64"
          :described-by="describedBy"
          :invalid="invalid"
        />
      </AppField>
      <AppAlert v-if="problem" tone="error">{{ problem }}</AppAlert>
      <AppButton type="submit" variant="primary" size="lg" block>{{
        t("auth.device.continue")
      }}</AppButton>
      <p class="text-center text-[13px]">
        <RouterLink class="link" :to="{ name: 'login' }">{{
          t("auth.device.backToSignIn")
        }}</RouterLink>
      </p>
    </form>

    <!-- the two prompts -->
    <div v-else-if="phase === 'working'" class="mt-6 grid gap-4" role="status">
      <p class="text-sm">
        {{
          stage === "creating"
            ? t("auth.device.stage.creating")
            : t("auth.device.stage.proving")
        }}
      </p>
      <p class="text-xs text-muted">{{ t("auth.device.stage.hint") }}</p>
    </div>

    <!-- the code, and the wait -->
    <div
      v-else-if="phase === 'waiting' || phase === 'approved'"
      class="mt-6 grid gap-5"
    >
      <template v-if="phase === 'approved'">
        <AppAlert tone="notice">{{
          t("auth.device.done", { username: account })
        }}</AppAlert>
        <AppButton variant="primary" size="lg" block @click="again">{{
          t("auth.device.again")
        }}</AppButton>
      </template>
      <template v-else>
        <div>
          <p class="text-sm">{{ t("auth.device.code.title") }}</p>
          <p class="mt-1 text-[13px] text-muted">
            {{ t("auth.device.code.body", { username: account }) }}
          </p>
          <!-- The code takes the row; copying sits under it, at its end. -->
          <div
            class="code mt-4 font-mono text-2xl font-semibold tracking-[0.12em]"
          >
            {{ request?.code }}
          </div>
          <div class="mt-2 flex justify-end">
            <AppButton size="sm" @click="copy">
              {{
                copied
                  ? t("auth.device.code.copied")
                  : t("auth.device.code.copy")
              }}
            </AppButton>
          </div>
        </div>
        <p role="status" class="text-sm">
          {{ t("auth.device.code.waiting") }}
          <span class="text-muted">{{
            t("auth.device.code.until", { until: codeUntil })
          }}</span>
        </p>
        <AppButton block @click="giveUp">{{
          t("auth.device.code.cancel")
        }}</AppButton>
      </template>
    </div>

    <!-- over: taken back, or out of time -->
    <div v-else class="mt-6 grid gap-4">
      <AppAlert tone="error">{{ t("auth.device.ended") }}</AppAlert>
      <AppButton variant="primary" size="lg" block @click="again">{{
        t("auth.device.again")
      }}</AppButton>
    </div>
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
.code {
  padding: 14px 16px;
  border: 1px solid var(--hair);
  border-radius: var(--radius-control);
  background: var(--raised);
}
</style>
