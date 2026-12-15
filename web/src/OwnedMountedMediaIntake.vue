<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from "vue";
import type { MountedMediaReview } from "./api.ts";
import { fileSHA256, type FileItem } from "./file-browser-model.ts";
import {
  isMountedMedia,
  ownedMountedMediaSelection,
  type FolderCreate,
  type FolderView,
} from "./owned-folders-model.ts";
import type { Locale } from "./preferences.ts";
import { mountedMediaCopy } from "./owned-mounted-media-locales.ts";

const props = defineProps<{
  view: FolderView;
  scope: string;
  locale: Locale;
  disabled: boolean;
  list: (id: string, scope: string, signal: AbortSignal) => Promise<FolderView>;
  preview: (
    input: FolderCreate,
    file: File,
    scope: string,
    signal: AbortSignal,
  ) => Promise<MountedMediaReview>;
  write: (
    review: MountedMediaReview,
    file: File,
    scope: string,
    signal: AbortSignal,
    dispatch: { current: () => boolean; sent: () => void },
  ) => Promise<FileItem>;
  cancel: (id: string, scope: string, signal: AbortSignal) => Promise<void>;
}>();
const emit = defineEmits<{ uploaded: [item: FileItem]; uncertain: [] }>();
const copy = computed(() => mountedMediaCopy[props.locale]);
const file = shallowRef<File | null>(null);
const review = shallowRef<MountedMediaReview | null>(null);
type ReleaseRef = Pick<MountedMediaReview, "id" | "requestedAt">;
const cancelOnly = shallowRef<ReleaseRef | null>(null);
let queued: ReleaseRef | null = null;
const phase = ref<"" | "hashing" | "writing" | "canceling">("");
const message = ref<"" | "invalid" | "unavailable" | "unknown" | "expired">("");
const comparison = ref<"" | "matches" | "unverified">("");
let active: AbortController | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

function clearTimer() {
  if (timer !== undefined) clearTimeout(timer);
  timer = undefined;
}
function reset() {
  comparison.value = "";
  active?.abort();
  active = null;
  clearTimer();
  phase.value = "";
  file.value = null;
  review.value = null;
  cancelOnly.value = null;
  queued = null;
}
watch(
  () => props.disabled,
  (held) => {
    // A dispatched write sets the parent busy itself. Never discard its
    // receipt or stop control. Only withdraw not-yet-submitted selections.
    if (!held || phase.value === "writing" || phase.value === "canceling")
      return;
    comparison.value = "";
    if (review.value) {
      // The server has one short-lived slot. Keep only the option to
      // release that exact review, not the file, target or write authority.
      cancelOnly.value = {
        id: review.value.id,
        requestedAt: review.value.requestedAt,
      };
      review.value = null;
      file.value = null;
    } else if (file.value) reset();
  },
  { flush: "sync" },
);
watch(
  () => [
    props.scope,
    props.view,
    props.view.observation,
    props.view.current.id,
    props.view.version,
    props.view.generation,
  ],
  () => {
    reset();
    message.value = "";
  },
  { flush: "sync" },
);
onUnmounted(reset);

function choose(event: Event) {
  const input = event.target as HTMLInputElement;
  const selected = input.files?.[0];
  input.value = "";
  if (props.disabled || phase.value || review.value || cancelOnly.value) return;
  file.value = null;
  message.value = "";
  comparison.value = "";
  if (!selected) return;
  if (!isMountedMedia(selected.name, selected.size)) {
    message.value = "invalid";
    return;
  }
  file.value = selected;
}

// No upload intent or review token is needed. Compare the selected bytes
// only against a live record from the same authorized catalog snapshot.
async function compare() {
  const selected = file.value;
  const before = props.view;
  const scope = props.scope;
  if (
    !selected ||
    props.disabled ||
    phase.value ||
    review.value ||
    cancelOnly.value ||
    !scope ||
    !before.observation ||
    before.mountedMedia !== "mounted-media-v1" ||
    before.current.id === "root" ||
    !isMountedMedia(selected.name, selected.size)
  )
    return;

  const work = new AbortController();
  active = work;
  phase.value = "hashing";
  const current = () =>
    active === work &&
    !work.signal.aborted &&
    scope === props.scope &&
    props.view === before &&
    !props.disabled &&
    file.value === selected;
  let matched = false;
  try {
    // As with preview, the picker caps WAV/MP4 at 32 MiB before allocation.
    const bytes = new Uint8Array(await selected.arrayBuffer());
    let digest: string;
    try {
      if (!current() || bytes.byteLength !== selected.size) return;
      digest = await fileSHA256(bytes);
    } finally {
      bytes.fill(0);
    }
    if (!current()) return;
    const next = await props.list(before.current.id, scope, work.signal);
    if (
      !current() ||
      next.observation !== before.observation ||
      next.version !== before.version ||
      next.generation !== before.generation ||
      next.current.id !== before.current.id ||
      next.current.name !== before.current.name ||
      next.current.parent !== before.current.parent ||
      next.current.revision !== before.current.revision ||
      next.mountedMedia !== before.mountedMedia
    )
      return;
    const sameName = (row: FileItem) => row.name === selected.name;
    const rows = before.items.filter(sameName);
    if (rows.length !== 1 || next.items.filter(sameName).length !== 1) return;
    const item = ownedMountedMediaSelection(next, before.current.id, rows[0]!);
    matched = item.bytes === selected.size && item.sha256 === digest;
  } catch {
    // A read failure is not evidence that the upload failed.
  } finally {
    if (current()) {
      reset();
      comparison.value = matched ? "matches" : "unverified";
    }
  }
}

// Match mountedMediaReviewLifetime. The host enforces the actual expiry;
// use elapsed time, not the difference between two machines’ wall clocks.
function remainingReviewTime(plan: ReleaseRef) {
  const elapsed = Math.max(
    Date.now() - plan.requestedAt.wall,
    performance.now() - plan.requestedAt.mono,
  );
  return Number.isFinite(elapsed) && elapsed >= 0 ? 75_000 - elapsed : 0;
}
function expireReview() {
  clearTimer();
  cancelOnly.value = null;
  queued = null;
  review.value = null;
  file.value = null;
  message.value = "expired";
}

async function previewSelected() {
  const f = file.value;
  if (!f || phase.value || props.disabled || review.value || cancelOnly.value)
    return;
  const { current, version, generation } = props.view;
  const scope = props.scope;
  const work = new AbortController();
  active = work;
  phase.value = "hashing";
  message.value = "";
  try {
    const planned = await props.preview(
      {
        parent: current.id,
        parentRevision: current.revision,
        name: f.name,
        version,
        generation,
      },
      f,
      scope,
      work.signal,
    );
    if (active !== work || work.signal.aborted) return;
    const remaining = remainingReviewTime(planned);
    if (remaining <= 0) {
      expireReview();
      return;
    }
    review.value = planned;
    const id = planned.id;
    timer = setTimeout(() => {
      if (review.value?.id !== id && cancelOnly.value?.id !== id) return;
      expireReview();
    }, Math.ceil(remaining));
  } catch {
    if (active === work) message.value = "unavailable";
  } finally {
    if (active === work) {
      active = null;
      phase.value = "";
    }
  }
}

function endWaiting() {
  const unsent = queued;
  reset();
  if (unsent) {
    // The server may still be holding this exact preview. Keep only its
    // release reference, never the original File or the right to submit.
    const left = remainingReviewTime(unsent);
    if (left <= 0) return expireReview();
    cancelOnly.value = unsent;
    timer = setTimeout(() => {
      if (cancelOnly.value === unsent) expireReview();
    }, Math.ceil(left));
    return;
  }
  message.value = "unknown";
  emit("uncertain");
}

async function submitReviewed() {
  const f = file.value,
    plan = review.value;
  if (!f || !plan || props.disabled || phase.value) return;
  // A suspended tab can deliver a click before its expired timer callback.
  if (remainingReviewTime(plan) <= 0) {
    expireReview();
    return;
  }
  const scope = props.scope;
  const work = new AbortController();
  active = work;
  clearTimer();
  review.value = null;
  queued = { id: plan.id, requestedAt: plan.requestedAt };
  phase.value = "writing";
  message.value = "";
  try {
    const item = await props.write(plan, f, scope, work.signal, {
      current: () =>
        active === work &&
        !work.signal.aborted &&
        !!queued &&
        remainingReviewTime(queued) > 0,
      sent: () => {
        if (active === work) queued = null;
      },
    });
    if (active !== work || work.signal.aborted) return;
    if (queued) return endWaiting();
    reset();
    emit("uploaded", item);
  } catch {
    if (active === work) endWaiting();
  }
}

async function discard(original: ReleaseRef) {
  if (
    original !== (review.value ?? cancelOnly.value) ||
    props.disabled ||
    phase.value
  )
    return;
  if (remainingReviewTime(original) <= 0) return expireReview();
  const id = original.id;
  const scope = props.scope;
  const work = new AbortController();
  active = work;
  clearTimer();
  phase.value = "canceling";
  try {
    await props.cancel(id, scope, work.signal);
  } catch {
    // A review alone cannot write and the server expires it.
  } finally {
    if (active === work) reset();
  }
}

function stop() {
  if (phase.value === "writing") endWaiting();
}
</script>

<template>
  <section class="owned-media-intake" aria-labelledby="owned-media-title">
    <h4 id="owned-media-title">{{ copy.title }}</h4>
    <label for="owned-media-file">{{ copy.pick }}</label>
    <input
      id="owned-media-file"
      type="file"
      accept=".wav,.mp4"
      :disabled="disabled || !!phase || !!review || !!cancelOnly"
      @change="choose"
    />
    <bdi v-if="file">{{ file.name }}</bdi>
    <button
      v-if="!review && !cancelOnly"
      id="owned-media-preview"
      type="button"
      :disabled="!file || disabled || !!phase"
      @click="previewSelected"
    >
      {{ copy.review }}
    </button>
    <button
      v-if="!review && !cancelOnly && view.observation"
      id="owned-media-compare"
      type="button"
      :disabled="!file || disabled || !!phase"
      @click="compare"
    >
      {{ copy.compare }}
    </button>
    <p
      v-if="comparison"
      id="owned-media-comparison"
      role="status"
      :data-result="comparison"
    >
      {{ comparison === "matches" ? copy.matches : copy.unverified }}
    </p>
    <div v-if="review" id="owned-media-review">
      <p>
        {{ copy.folder }}: <bdi>{{ review.destination.name }}</bdi>
      </p>
      <p>
        {{ copy.file }}: <bdi>{{ review.proposal.upload.name }}</bdi> ·
        {{ review.proposal.bytes }} B
      </p>
      <p>
        SHA-256:
        <bdi class="owned-media-digest">{{ review.proposal.sha256 }}</bdi>
      </p>
      <button
        id="owned-media-confirm"
        type="button"
        :disabled="disabled || !!phase"
        @click="submitReviewed"
      >
        {{ copy.confirm }}
      </button>
    </div>
    <p v-if="cancelOnly" role="status">{{ copy.cancelOnly }}</p>
    <button
      v-for="original in review ? [review] : cancelOnly ? [cancelOnly] : []"
      :key="original.id"
      id="owned-media-cancel"
      type="button"
      :disabled="disabled || !!phase"
      @click="discard(original)"
    >
      {{ copy.cancel }}
    </button>
    <button
      v-if="phase === 'writing'"
      id="owned-media-stop"
      type="button"
      @click="stop"
    >
      {{ copy.cancel }}
    </button>
    <p role="status" aria-live="polite">
      {{ message ? copy[message] : phase ? copy[phase] : "" }}
    </p>
  </section>
</template>

<style scoped>
.owned-media-intake {
  border-block-start: 1px solid var(--line, currentColor);
  margin-block-start: 1rem;
  padding-block-start: 0.75rem;
}
.owned-media-intake :is(input, button, bdi) {
  margin-inline-end: 0.5rem;
}
.owned-media-digest {
  overflow-wrap: anywhere;
}
</style>
