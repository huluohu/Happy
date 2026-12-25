<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppField from "../../components/ui/AppField.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTextarea from "../../components/ui/AppTextarea.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import {
  cancelCloud,
  cloudAIProblem,
  executeCloud,
  fetchCloudDescriptor,
  previewCloud,
  type CloudAIReview,
} from "./cloudai/model";
import { useServices } from "../services/useServices";
import {
  aiProblem,
  cancelQuestion,
  cancelQuestionReview,
  executeQuestion,
  fetchDescriptor,
  previewQuestion,
  questionResult,
  questionStatus,
  type LocalAIReview,
} from "./ai/model";

const { t } = useI18n();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const descriptorQuery = useQuery({
  queryKey: ["ai-local"],
  queryFn: fetchDescriptor,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const descriptor = computed(() => descriptorQuery.data.value);

const cloudQuery = useQuery({
  queryKey: ["ai-cloud"],
  queryFn: fetchCloudDescriptor,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const cloud = computed(() => cloudQuery.data.value);

const shareable = computed(() =>
  (services.value?.services ?? []).map((spec) => String(spec.name)),
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);

// ---- one question at a time -----------------------------------------------------

const question = ref("");
const chosen = ref<string[]>([]);
const draftProblem = ref("");
const review = ref<LocalAIReview | null>(null);
const reviewProblem = ref("");
const busy = ref(false);

// The answer: a job id while it runs, the text once it is done.
const running = ref<{ jobId: string } | null>(null);
const runStatus = ref("");
const answer = ref<{ text: string; finish: string } | null>(null);

async function ask(): Promise<void> {
  if (busy.value) return;
  if (!question.value.trim()) {
    draftProblem.value = t("automation.ai.error.empty");
    return;
  }
  busy.value = true;
  draftProblem.value = "";
  try {
    const plan = await previewQuestion({
      question: question.value.trim(),
      serviceNames: chosen.value,
    });
    review.value = plan;
  } catch (e) {
    draftProblem.value = t(aiProblem(e));
  } finally {
    busy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const { jobId } = await executeQuestion(current.id);
    review.value = null;
    running.value = { jobId };
    runStatus.value = "running";
    await poll(jobId);
  } catch (e) {
    reviewProblem.value = t(aiProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelQuestionReview(current.id).catch(() => undefined);
}

async function poll(jobId: string): Promise<void> {
  for (let i = 0; i < 120; i++) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const status = await questionStatus(jobId);
    runStatus.value = status.status;
    if (status.status === "failed") {
      notice.value = {
        tone: "error",
        text: t(status.code ? status.code : "common.error.generic"),
      };
      running.value = null;
      return;
    }
    if (status.status !== "running") break;
  }
  const result = await questionResult(jobId);
  running.value = null;
  if (result.status === "succeeded" && result.text) {
    answer.value = { text: result.text, finish: result.finish };
  } else {
    notice.value = {
      tone: "error",
      text: t("automation.ai.error.noAnswer"),
    };
  }
}

// ---- the cloud ask: same shape, plus the consent phrase ------------------------

const cloudBusy = ref(false);
const cloudReview = ref<CloudAIReview | null>(null);
const cloudProblem = ref("");
const cloudAnswer = ref<string | null>(null);

async function askCloud(): Promise<void> {
  if (cloudBusy.value) return;
  if (!question.value.trim()) {
    cloudProblem.value = t("automation.ai.error.empty");
    return;
  }
  cloudBusy.value = true;
  cloudProblem.value = "";
  try {
    cloudReview.value = await previewCloud(question.value.trim());
  } catch (e) {
    cloudProblem.value = t(cloudAIProblem(e));
  } finally {
    cloudBusy.value = false;
  }
}

async function applyCloud(): Promise<void> {
  const current = cloudReview.value;
  if (!current || cloudBusy.value) return;
  cloudBusy.value = true;
  cloudProblem.value = "";
  try {
    const outcome = await executeCloud(current);
    cloudReview.value = null;
    if (outcome.status === "succeeded" && outcome.text) {
      cloudAnswer.value = outcome.text;
    } else {
      cloudProblem.value = t("automation.ai.error.noAnswer");
    }
  } catch (e) {
    cloudProblem.value = t(cloudAIProblem(e));
  } finally {
    cloudBusy.value = false;
  }
}

function dismissCloud(): void {
  const current = cloudReview.value;
  cloudReview.value = null;
  cloudProblem.value = "";
  if (current && !cloudBusy.value)
    void cancelCloud(current.id).catch(() => undefined);
}

async function stop(): Promise<void> {
  const job = running.value;
  if (!job) return;
  try {
    await cancelQuestion(job.jobId);
  } catch (e) {
    notice.value = { tone: "error", text: t(aiProblem(e)) };
  }
  running.value = null;
}

function reset(): void {
  question.value = "";
  answer.value = null;
  runStatus.value = "";
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("automation.ai.title") }}</template>
    <template #description>{{ t("automation.ai.description") }}</template>
  </PageHeader>

  <p v-if="!writable" class="text-[13px] text-muted">
    {{ t("automation.ai.readonly") }}
  </p>

  <template v-else>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('automation.ai.local.title')">
      <template #badge>
        <AppStatus
          v-if="!descriptorQuery.isPending.value"
          :tone="descriptor?.available ? 'ok' : 'muted'"
        >
          {{
            descriptor?.available
              ? t("automation.ai.local.available")
              : t("automation.ai.local.unavailable")
          }}
        </AppStatus>
        <span v-else class="text-xs text-muted">{{ t("common.loading") }}</span>
      </template>

      <template v-if="descriptor?.available">
        <form class="grid gap-4 px-5 py-4" novalidate @submit.prevent="ask">
          <AppField
            v-slot="{ id }"
            :label="t('automation.ai.field.question')"
            :hint="t('automation.ai.hint.question')"
          >
            <AppTextarea
              :id="id"
              v-model="question"
              name="ai-question"
              :rows="3"
            />
          </AppField>
          <AppField
            :label="t('automation.ai.field.services')"
            :hint="t('automation.ai.hint.services')"
          >
            <div
              class="grid max-h-40 flex-wrap gap-1 rounded-control border border-line p-3"
            >
              <label
                v-for="name in shareable"
                :key="name"
                class="flex items-center gap-2 text-[13px]"
              >
                <AppCheckbox
                  :model-value="chosen.includes(name)"
                  @update:model-value="
                    $event
                      ? chosen.push(name)
                      : (chosen = chosen.filter((n) => n !== name))
                  "
                />
                <span class="font-mono">{{ name }}</span>
              </label>
            </div>
          </AppField>
          <AppAlert v-if="draftProblem" tone="error">{{
            draftProblem
          }}</AppAlert>
          <div class="flex justify-end gap-2">
            <AppButton
              v-if="running"
              variant="danger"
              :loading="busy"
              @click="stop"
            >
              {{ t("automation.ai.cancel") }}
            </AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">
              {{ t("automation.ai.ask") }}
            </AppButton>
          </div>
        </form>

        <p
          v-if="running"
          class="border-t border-hair px-5 py-3 text-[13px] text-muted"
          role="status"
        >
          {{ t("automation.ai.running") }}
        </p>
        <div
          v-else-if="answer"
          class="border-t border-hair px-5 py-4 text-[13px]"
        >
          <p class="mb-3 whitespace-pre-wrap">{{ answer.text }}</p>
          <div class="flex justify-end">
            <AppButton @click="reset">{{ t("automation.ai.again") }}</AppButton>
          </div>
        </div>
      </template>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("automation.ai.unavailableBody") }}
      </p>
    </AppCard>

    <AppCard :title="t('automation.ai.cloud.title')">
      <template #badge>
        <AppStatus
          v-if="!cloudQuery.isPending.value"
          :tone="cloud?.available ? 'ok' : 'muted'"
        >
          {{
            cloud?.available
              ? t("automation.ai.cloud.available")
              : t("automation.ai.cloud.unavailable")
          }}
        </AppStatus>
        <span v-else class="text-xs text-muted">{{ t("common.loading") }}</span>
      </template>

      <template v-if="cloud?.available">
        <div class="grid gap-3 px-5 py-4 text-[13px]">
          <p class="text-muted">
            {{
              t("automation.ai.cloud.explain", {
                provider: cloud.provider ?? "",
                model: cloud.model ?? "",
              })
            }}
          </p>
          <p v-if="cloudAnswer" class="whitespace-pre-wrap">
            {{ cloudAnswer }}
          </p>
          <div class="flex justify-end">
            <AppButton variant="primary" :loading="cloudBusy" @click="askCloud">
              {{ t("automation.ai.ask") }}
            </AppButton>
          </div>
          <AppAlert v-if="cloudProblem" tone="error">{{
            cloudProblem
          }}</AppAlert>
        </div>
      </template>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("automation.ai.cloud.unavailableBody") }}
      </p>
    </AppCard>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('automation.ai.reviewTitle')"
      :description="t('automation.ai.reviewBody')"
      :changes="[
        { field: 'question', before: '', after: review?.question ?? '' },
        {
          field: 'evidence',
          before: '',
          after:
            review?.evidence.map((e) => `${e.name}: ${e.state}`).join('、') ??
            '',
        },
      ]"
      :labels="{
        question: t('automation.ai.field.question'),
        evidence: t('automation.ai.field.evidence'),
      }"
      :values="{}"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />

    <!-- the cloud review: the consent phrase is the point -->
    <ChangeReviewDialog
      :open="cloudReview !== null"
      :title="t('automation.ai.cloud.reviewTitle')"
      :description="t('automation.ai.cloud.reviewBody')"
      :changes="[
        {
          field: 'prompt',
          before: '',
          after: cloudReview?.prompt ?? '',
        },
        {
          field: 'consent',
          before: '',
          after: cloudReview?.consent ?? '',
        },
        {
          field: 'model',
          before: '',
          after: cloudReview
            ? `${cloudReview.provider} · ${cloudReview.model}`
            : '',
        },
      ]"
      :labels="{
        prompt: t('automation.ai.field.question'),
        consent: t('automation.ai.cloud.consent'),
        model: t('automation.ai.cloud.model'),
      }"
      :values="{}"
      :busy="cloudBusy"
      :problem="cloudProblem"
      @update:open="!$event && dismissCloud()"
      @apply="applyCloud"
    />
  </template>
</template>
