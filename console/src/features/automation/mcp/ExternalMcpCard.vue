<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import AppAlert from "../../../components/ui/AppAlert.vue";
import AppButton from "../../../components/ui/AppButton.vue";
import AppCard from "../../../components/ui/AppCard.vue";
import AppInput from "../../../components/ui/AppInput.vue";
import AppStatus from "../../../components/ui/AppStatus.vue";
import {
  cancelExternalMCP,
  executeExternalMCP,
  externalProblem,
  fetchExternalMCPState,
  oauthCancel,
  oauthCheck,
  oauthFinish,
  oauthPreview,
  oauthStart,
  previewExternalMCP,
  type ExternalReview,
  type ExternalState,
} from "./external";

/**
 * The external MCP server the instance was started with, if it was: its
 * tools listed and called here, its resources read here, its access
 * granted in Microsoft-style browser windows and revoked here. Where the
 * instance holds no profile, the card says the feature is not enabled —
 * that is the honest answer, not an error.
 */

const { t } = useI18n();

const state = ref<ExternalState | null>(null);
const problem = ref("");
const busy = ref(false);
const result = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const names = ref<string[] | null>(null);
const callText = ref("");
const resourceText = ref("");
const review = ref<ExternalReview | null>(null);
const reviewAction = ref("");
const toolName = ref("");
const resourceName = ref("");
const oauthStage = ref<"" | "staged" | "waiting">("");
const oauthId = ref("");
const oauthLink = ref("");
let pollTimer: number | undefined;

const enabled = computed(() => state.value !== null);

async function read(): Promise<void> {
  busy.value = true;
  problem.value = "";
  try {
    state.value = await fetchExternalMCPState();
  } catch (e) {
    if (e instanceof Error && e.message === "mcp_external_not_enabled") {
      state.value = null;
    } else {
      problem.value = t(externalProblem(e));
    }
  } finally {
    busy.value = false;
  }
}

function stopPolling(): void {
  window.clearInterval(pollTimer);
}

// ---- one reviewed action ----------------------------------------------------------

async function runAction(
  action: Parameters<typeof previewExternalMCP>[0],
  expectedResource?: string,
): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  problem.value = "";
  result.value = null;
  names.value = null;
  try {
    const staged = await previewExternalMCP(action, expectedResource);
    review.value = staged;
    reviewAction.value = action;
  } catch (e) {
    problem.value = t(externalProblem(e));
  } finally {
    busy.value = false;
  }
}

async function confirmAction(): Promise<void> {
  const staged = review.value;
  if (!staged || busy.value) return;
  busy.value = true;
  problem.value = "";
  try {
    const outcome = await executeExternalMCP(staged);
    review.value = null;
    if (outcome.state === "called") {
      callText.value = outcome.text;
      result.value = {
        tone: "notice",
        text: t("automation.mcp.external.called", { tool: outcome.tool }),
      };
    } else if (outcome.state === "resource_read") {
      resourceText.value = outcome.text;
      result.value = {
        tone: "notice",
        text: t("automation.mcp.external.resourceRead"),
      };
    } else if (outcome.state === "disconnected") {
      result.value = {
        tone: "notice",
        text: t("automation.mcp.external.disconnected"),
      };
      await read();
    } else if (outcome.state === "provider_request_accepted") {
      result.value = {
        tone: "notice",
        text: t("automation.mcp.external.revoked"),
      };
      await read();
    } else if (outcome.state === "authorized") {
      result.value = {
        tone: "notice",
        text: t("automation.mcp.external.authorized"),
      };
      await read();
    } else if (
      outcome.state === "listed" ||
      outcome.state === "resources_listed" ||
      outcome.state === "resource_pages_listed"
    ) {
      names.value = outcome.names;
      result.value = {
        tone: "notice",
        text: t(
          outcome.state === "resources_listed"
            ? "automation.mcp.external.resourcesListed"
            : outcome.state === "resource_pages_listed"
              ? "automation.mcp.external.pagesListed"
              : "automation.mcp.external.listed",
        ),
      };
    }
  } catch (e) {
    if (e instanceof Error && e.message === "mcp_external_review_required") {
      problem.value = t("automation.mcp.external.error.review");
    } else {
      problem.value = t(externalProblem(e));
    }
    review.value = null;
    await read();
  } finally {
    busy.value = false;
  }
}

async function dismissAction(): Promise<void> {
  const staged = review.value;
  review.value = null;
  reviewAction.value = "";
  if (staged && !busy.value)
    await cancelExternalMCP(staged.id).catch(() => undefined);
}

// ---- the browser authorization ----------------------------------------------------

const oauthBusy = ref(false);

async function startOAuth(): Promise<void> {
  if (oauthBusy.value) return;
  oauthBusy.value = true;
  problem.value = "";
  try {
    const staged = await oauthPreview();
    oauthId.value = staged.id;
    const started = await oauthStart(staged.id);
    if (started.link) {
      window.open(started.link, "_blank", "noopener");
    }
    oauthStage.value = "waiting";
    oauthLink.value = started.link;
    stopPolling();
    pollTimer = window.setInterval(async () => {
      try {
        const at = await oauthCheck();
        if (at === "ready") {
          const done = await oauthFinish(oauthId.value);
          stopPolling();
          oauthStage.value = "";
          oauthId.value = "";
          if (done === "connected") {
            result.value = {
              tone: "notice",
              text: t("automation.mcp.external.authorized"),
            };
            await read();
          }
        }
        if (at === "expired") {
          stopPolling();
          oauthStage.value = "";
        }
      } catch {
        // A poll that fails once is not a failed flow.
      }
    }, 2_500);
  } catch (e) {
    oauthStage.value = "";
    problem.value = t(externalProblem(e));
  } finally {
    oauthBusy.value = false;
  }
}

async function cancelOAuth(): Promise<void> {
  stopPolling();
  const id = oauthId.value;
  oauthStage.value = "";
  oauthId.value = "";
  if (id) await oauthCancel(id).catch(() => undefined);
}

onBeforeUnmount(stopPolling);

watch(enabled, (on) => {
  if (!on) stopPolling();
});

// The page mounts this card only once the owner can write, so the session
// stamps are learned by then; the card answers for itself from here on.
onMounted(read);

defineExpose({ read });
</script>

<template>
  <AppCard :title="t('automation.mcp.external.title')">
    <template #badge>
      <AppStatus
        :tone="
          !enabled ? 'muted' : state?.state === 'connected' ? 'ok' : 'warn'
        "
      >
        {{
          !enabled
            ? t("automation.mcp.external.notEnabled")
            : state
              ? t(`automation.mcp.external.state.${state.state}`, state.state)
              : t("common.loading")
        }}
      </AppStatus>
    </template>

    <AppAlert v-if="problem" tone="error" class="mx-5 mt-4">{{
      problem
    }}</AppAlert>
    <AppAlert v-if="result" :tone="result.tone" class="mx-5 mt-4">{{
      result.text
    }}</AppAlert>

    <p v-if="!enabled" class="px-5 py-4 text-[13px] text-muted">
      {{ t("automation.mcp.external.notEnabledNote") }}
    </p>

    <div v-else class="grid gap-4 px-5 py-4">
      <p
        v-if="'endpoint' in (state ?? {})"
        class="break-all font-mono text-xs text-muted"
      >
        {{ (state as { endpoint: string }).endpoint }}
      </p>

      <!-- a browser authorization waits for the provider's own window -->
      <template
        v-if="
          state?.state === 'oauth_pending' ||
          (state?.state === 'connected' && state.browserReauthorize) ||
          oauthStage
        "
      >
        <p class="text-[13px]">
          {{ t("automation.mcp.external.oauthBody") }}
        </p>
        <div v-if="oauthStage === 'waiting'" class="grid gap-2">
          <AppStatus tone="warn">{{
            t("automation.mcp.external.oauthWaiting")
          }}</AppStatus>
          <p v-if="oauthLink" class="break-all font-mono text-xs text-muted">
            {{ oauthLink }}
          </p>
          <div class="flex justify-end">
            <AppButton :disabled="oauthBusy" @click="cancelOAuth">
              {{ t("common.cancel") }}
            </AppButton>
          </div>
        </div>
        <div v-else class="flex justify-end">
          <AppButton variant="primary" :loading="oauthBusy" @click="startOAuth">
            {{ t("automation.mcp.external.oauthStart") }}
          </AppButton>
        </div>
      </template>

      <!-- a connected server: its tools and resources -->
      <template v-else-if="state?.state === 'connected'">
        <div v-if="state.tool" class="grid gap-3">
          <p class="text-[13px] font-medium">
            {{ t("automation.mcp.external.callTitle", { tool: state.tool }) }}
          </p>
          <AppInput
            v-model="toolName"
            name="external-tool"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :placeholder="state.tool"
          />
          <div class="flex justify-end">
            <AppButton
              :disabled="busy || !toolName.trim()"
              @click="runAction('call')"
            >
              {{ t("automation.mcp.external.call") }}
            </AppButton>
          </div>
          <p
            v-if="callText"
            class="break-all rounded-card bg-raised px-3 py-2 font-mono text-xs"
          >
            {{ callText }}
          </p>
        </div>
        <div v-if="state.resourceNames" class="grid gap-3">
          <p class="text-[13px] font-medium">
            {{ t("automation.mcp.external.resourcesTitle") }}
          </p>
          <AppInput
            v-model="resourceName"
            name="external-resource"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :placeholder="t('automation.mcp.external.resourcePlaceholder')"
          />
          <div class="flex flex-wrap justify-end gap-2">
            <AppButton
              :disabled="busy || !resourceName.trim()"
              @click="runAction('resource-read', resourceName)"
            >
              {{ t("automation.mcp.external.resourceRead") }}
            </AppButton>
            <AppButton :disabled="busy" @click="runAction('resources')">
              {{ t("automation.mcp.external.resourcesList") }}
            </AppButton>
            <AppButton :disabled="busy" @click="runAction('resource-pages')">
              {{ t("automation.mcp.external.pagesList") }}
            </AppButton>
          </div>
          <p
            v-if="resourceText"
            class="break-all rounded-card bg-raised px-3 py-2 font-mono text-xs"
          >
            {{ resourceText }}
          </p>
          <ul v-if="names" class="grid">
            <li
              v-for="name in names"
              :key="name"
              class="border-b border-hair py-1 font-mono text-[13px] last:border-b-0"
            >
              {{ name }}
            </li>
          </ul>
        </div>
        <div class="flex flex-wrap justify-end gap-2 border-t border-hair pt-3">
          <AppButton size="sm" :disabled="busy" @click="runAction('list')">
            {{ t("automation.mcp.external.list") }}
          </AppButton>
          <AppButton
            size="sm"
            :disabled="busy || !state.revocationEndpoint"
            @click="runAction('revoke')"
          >
            {{ t("automation.mcp.external.revoke") }}
          </AppButton>
          <AppButton
            size="sm"
            :disabled="busy"
            @click="runAction('disconnect')"
          >
            {{ t("automation.mcp.external.disconnect") }}
          </AppButton>
        </div>
        <ul v-if="names && names.length && !state.resourceNames" class="grid">
          <li
            v-for="name in names"
            :key="name"
            class="border-b border-hair py-1 font-mono text-[13px] last:border-b-0"
          >
            {{ name }}
          </li>
        </ul>
      </template>

      <!-- the instance has seen this server but access is not granted yet -->
      <template v-else-if="state?.state === 'approval_required'">
        <p class="text-[13px]">
          {{ t("automation.mcp.external.approvalBody") }}
        </p>
        <div class="flex justify-end">
          <AppButton
            variant="primary"
            :disabled="busy"
            @click="runAction('authorize')"
          >
            {{ t("automation.mcp.external.approve") }}
          </AppButton>
        </div>
      </template>

      <p
        v-else-if="state?.state === 'disconnected'"
        class="text-[13px] text-muted"
      >
        {{ t("automation.mcp.external.disconnectedNote") }}
      </p>
    </div>

    <!-- the reviewed action, confirmed -->
    <AppAlert v-if="review" tone="notice" class="mx-5 mb-4">
      {{ t("automation.mcp.external.reviewBody", { action: reviewAction }) }}
      <span class="block break-all font-mono text-xs">{{ review.target }}</span>
      <span class="block text-xs text-muted">{{ review.expires }}</span>
    </AppAlert>
    <div v-if="review" class="flex justify-end gap-2 px-5 pb-4">
      <AppButton :disabled="busy" @click="dismissAction">
        {{ t("common.cancel") }}
      </AppButton>
      <AppButton variant="primary" :loading="busy" @click="confirmAction">
        {{ t("automation.mcp.external.confirm") }}
      </AppButton>
    </div>
  </AppCard>
</template>
