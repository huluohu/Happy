<script setup lang="ts">
import { computed, shallowRef } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { folderMoveCopy } from "./file-browser-folder-move-locales.ts";
import { validFileName } from "./file-browser-model.ts";
import type {
  FolderMoveEvent,
  FolderMoveProposal,
  FolderMoveState,
} from "./file-browser-folder-move-model.ts";
import type { Locale } from "./preferences.ts";

interface MoveChoice {
  readonly proposal: FolderMoveProposal;
  readonly folder: string;
  readonly source: string;
  readonly destination: string;
}
const props = defineProps<{
  state: FolderMoveState;
  choices: readonly MoveChoice[];
  locale: Locale;
  now: () => number;
}>();
const emit = defineEmits<{ intent: [event: FolderMoveEvent] }>();
const copy = computed(() => folderMoveCopy[props.locale]);
const dismissed = shallowRef<symbol>();
const match = (a: FolderMoveProposal, b: FolderMoveProposal) =>
  a.folder === b.folder &&
  a.source === b.source &&
  a.destination === b.destination &&
  a.folderRevision === b.folderRevision &&
  a.sourceRevision === b.sourceRevision &&
  a.destinationRevision === b.destinationRevision &&
  a.generation === b.generation;
const choices = computed(() => {
  const state = props.state;
  if (!("authority" in state)) return [];
  const available: MoveChoice[] = [];
  for (const proposal of state.authority.candidates) {
    const labels = props.choices.filter((choice) =>
      match(choice.proposal, proposal),
    );
    if (labels.length !== 1) continue;
    const { folder, source, destination } = labels[0]!;
    if (
      !validFileName(folder) ||
      !validFileName(source) ||
      !validFileName(destination)
    )
      continue;
    available.push({ proposal, folder, source, destination });
  }
  return available;
});
const sameLabels = (a: MoveChoice, b: MoveChoice) =>
  match(a.proposal, b.proposal) &&
  a.folder === b.folder &&
  a.source === b.source &&
  a.destination === b.destination;
const panel = computed(() => {
  const state = props.state;
  if (state.status !== "review" || state.ticket === dismissed.value)
    return null;
  const choice = choices.value.find((candidate) =>
    match(candidate.proposal, state.review),
  );
  if (!choice) return null;
  const { ticket } = state;
  let sent = false;
  const current = () =>
    props.state.status === "review" &&
    props.state.ticket === ticket &&
    dismissed.value !== ticket &&
    choices.value.some((option) => sameLabels(option, choice));
  return {
    ticket,
    choice,
    expires: state.review.expiresAt,
    generation: state.review.generation,
    cancel: () => {
      if (!sent && current()) dismissed.value = ticket;
    },
    execute: () => {
      if (sent || !current()) return;
      sent = true;
      emit("intent", {
        type: "confirm",
        ticket,
        acknowledge: true,
        now: props.now(),
      });
    },
  };
});
const showChoices = computed(
  () =>
    props.state.status === "idle" ||
    props.state.status === "invalid" ||
    (props.state.status === "review" && props.state.ticket === dismissed.value),
);
function choose(choice: MoveChoice) {
  if (
    !showChoices.value ||
    !choices.value.some((option) => sameLabels(option, choice))
  )
    return;
  emit("intent", { type: "preview", proposal: choice.proposal });
}
</script>

<template>
  <section v-if="state.status !== 'hidden'">
    <p v-if="state.status === 'unknown'" class="danger" role="alert">
      {{ copy.unknown }}
    </p>
    <p v-else-if="state.status === 'pending'" role="status">
      {{ copy.pending }}
    </p>
    <p v-else-if="state.status === 'previewing'" role="status">
      {{ copy.loading }}
    </p>
    <p v-else-if="state.status === 'committed'" role="status">
      {{ copy.done }}
    </p>
    <p v-else-if="state.status === 'invalid'" role="status">
      {{ copy.invalid }}
    </p>
    <ApprovalReview
      v-if="panel"
      :key="panel.ticket"
      review-id="file-folder-move-review"
      :locale="locale"
      :busy="false"
      :uncertain="false"
      :expires="panel.expires"
      :version="panel.generation"
      :execute-label="copy.confirm"
      v-on="{ execute: panel.execute, cancel: panel.cancel }"
    >
      <template #diff>
        <dl>
          <dt>{{ copy.folder }}</dt>
          <dd>
            <bdi class="technical-wrap">{{ panel.choice.folder }}</bdi>
          </dd>
          <dt>{{ copy.source }}</dt>
          <dd>
            <bdi class="technical-wrap">{{ panel.choice.source }}</bdi>
          </dd>
          <dt>{{ copy.destination }}</dt>
          <dd>
            <bdi class="technical-wrap">{{ panel.choice.destination }}</bdi>
          </dd>
        </dl>
      </template>
    </ApprovalReview>
    <template v-else-if="showChoices && choices.length">
      <h3>{{ copy.heading }}</h3>
      <ul>
        <li v-for="choice in choices" :key="choice.proposal.destination">
          <bdi class="technical-wrap">{{ choice.destination }}</bdi>
          <button type="button" @click="choose(choice)">
            {{ copy.choose }}
          </button>
        </li>
      </ul>
    </template>
  </section>
</template>
