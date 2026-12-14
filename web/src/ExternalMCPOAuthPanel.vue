<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import {
  mcpBrowserReauthorizeTitle,
  mcpOAuthCopy,
  mcpOAuthMissingReview,
} from "./mcp-browser-oauth-locales";
import {
  checkMCPBrowserOAuth,
  MissingBrowserOAuthReview,
  endMCPBrowserOAuth,
  previewMCPBrowserOAuth,
  startMCPBrowserOAuth,
  type BrowserOAuthReview,
  type ExternalIdentity,
  type ExternalState,
} from "./mcp-external-api";
import { messages } from "./locales";
import type { Locale } from "./preferences";

const props = defineProps<{
  locale: Locale;
  identity: ExternalIdentity;
  source: ExternalState;
  blocked: boolean;
}>();
const emit = defineEmits<{ connected: [] }>();
const strings = computed(() => mcpOAuthCopy[props.locale]);
const common = computed(() => messages[props.locale]);
const review = ref<BrowserOAuthReview | null>(null);
const status = ref<
  | "idle"
  | "preview"
  | "waiting"
  | "ready"
  | "denied"
  | "expired"
  | "uncertain"
  | "review-missing"
>("idle");
const link = ref("");
const busy = ref(false);
let pending: AbortController | null = null;
let spentReview: string | null = null;
let holdGeneration = 0;
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) {
      holdGeneration++;
      link.value = "";
      if (status.value === "waiting" || status.value === "ready")
        status.value = "uncertain";
    }
  },
  { flush: "sync" },
);
function reset() {
  pending?.abort();
  pending = null;
  spentReview = null;
  busy.value = false;
  review.value = null;
  status.value = "idle";
  link.value = "";
}
watch(
  [
    () => props.identity.owner,
    () => props.identity.session,
    () => props.source.state,
    () => props.source.accessExpired,
    () => props.source.privateIP,
    () => props.source.endpoint,
    () => props.source.scope,
    () => props.source.issuer,
    () => props.source.browserReauthorize,
  ],
  reset,
  { flush: "sync" },
);
onUnmounted(reset);
async function run<T>(
  operation: (signal: AbortSignal) => Promise<T>,
  publish: (value: T) => void,
  mayRetireMissingReview = false,
) {
  if (pending || props.blocked) return;
  const generation = holdGeneration;
  const call = new AbortController();
  const current = () =>
    pending === call &&
    !props.blocked &&
    !call.signal.aborted &&
    generation === holdGeneration;
  pending = call;
  busy.value = true;
  try {
    const r = await operation(call.signal);
    if (current()) publish(r);
  } catch (error) {
    if (current()) {
      // This explicit local read can tell us the review is gone, not whether
      // a previously submitted operation succeeded. Never infer a receipt.
      if (
        mayRetireMissingReview &&
        error instanceof MissingBrowserOAuthReview
      ) {
        review.value = null;
        status.value = "review-missing";
      } else status.value = "uncertain";
      link.value = "";
    }
  } finally {
    if (pending === call) {
      pending = null;
      busy.value = false;
    }
  }
}
function preview() {
  if (review.value) return;
  void run(
    (s) => previewMCPBrowserOAuth(props.source, props.identity, s),
    (r) => {
      if (spentReview === r.id) {
        status.value = "review-missing";
        return;
      }
      review.value = r;
      status.value = "preview";
    },
  );
}
function start() {
  const r = review.value;
  if (!r || status.value !== "preview") return;
  void run(
    (s) => {
      // Once dispatched, this start is spent locally even if a management
      // hold makes its reply unusable. A status read is not a new start.
      status.value = "uncertain";
      return startMCPBrowserOAuth(r, window.location.origin, props.identity, s);
    },
    (value) => {
      link.value = value;
      status.value = "waiting";
    },
  );
}
function check() {
  if (
    !review.value ||
    (status.value !== "waiting" && status.value !== "uncertain")
  )
    return;
  void run(
    (s) => checkMCPBrowserOAuth(props.identity, s),
    (value) => {
      // Provider consent being ready does not establish whether the owner’s
      // previous save took effect. Keep its outcome unknown and never replay it.
      status.value = spentReview === review.value?.id ? "uncertain" : value;
      if (status.value !== "waiting") link.value = "";
    },
    true,
  );
}
// Bind every click to the review which rendered it, including a retained
// button from before a fresh, independently requested authorization.
const controls = computed(() => {
  const shown = review.value;
  return {
    start: () => shown === review.value && start(),
    finish: () => shown === review.value && done("finish"),
    cancel: () => shown === review.value && done("cancel"),
  };
});
function done(action: "finish" | "cancel") {
  const r = review.value;
  if (
    !r ||
    (action === "finish" && (status.value !== "ready" || spentReview === r.id))
  )
    return;
  void run(
    (s) => {
      if (action === "finish") {
        spentReview = r.id;
        status.value = "uncertain";
      }
      return endMCPBrowserOAuth(action, r, props.identity, s);
    },
    () => {
      const saveOutcomeUnknown = action === "cancel" && spentReview === r.id;
      reset();
      if (action === "finish") emit("connected");
      else if (saveOutcomeUnknown) {
        spentReview = r.id;
        status.value = "review-missing";
      }
    },
  );
}
</script>

<template>
  <section aria-labelledby="mcp-oauth-title">
    <h3 id="mcp-oauth-title">
      {{
        source.browserReauthorize
          ? mcpBrowserReauthorizeTitle[locale]
          : strings[0]
      }}
    </h3>
    <p v-if="busy" role="status">{{ common.pending }}</p>
    <button
      v-if="!review"
      type="button"
      :disabled="busy || blocked"
      data-testid="external-mcp-oauth-preview"
      @click="preview"
    >
      {{ strings[1] }}
    </button>
    <p v-if="review" class="technical-wrap">
      <bdi>{{ review.issuer }}</bdi
      ><br />
      {{ strings[2] }}: <bdi>{{ review.scope }}</bdi>
    </p>
    <div v-if="review" class="actions">
      <button
        v-if="status === 'preview'"
        type="button"
        :disabled="busy || blocked"
        data-testid="external-mcp-oauth-start"
        :onClick="controls.start"
      >
        {{ strings[3] }}
      </button>
      <a
        v-if="status === 'waiting' && link && !busy && !blocked"
        :href="link"
        target="_blank"
        rel="noopener noreferrer"
        data-testid="external-mcp-oauth-consent"
        >{{ strings[4] }}</a
      >
      <button
        v-if="status === 'waiting' || status === 'uncertain'"
        type="button"
        :disabled="busy || blocked"
        data-testid="external-mcp-oauth-status"
        @click="check"
      >
        {{ strings[5] }}
      </button>
      <button
        v-if="status === 'ready'"
        type="button"
        :disabled="busy || blocked"
        data-testid="external-mcp-oauth-finish"
        :onClick="controls.finish"
      >
        {{ strings[6] }}
      </button>
      <button
        type="button"
        :disabled="busy || blocked"
        data-testid="external-mcp-oauth-cancel"
        :onClick="controls.cancel"
      >
        {{ strings[7] }}
      </button>
    </div>
    <p v-if="status === 'waiting'">{{ strings[8] }}</p>
    <p v-else-if="status === 'denied' || status === 'expired'" role="status">
      {{ strings[9] }}
    </p>
    <p v-else-if="!busy && status === 'uncertain'" role="alert">
      {{ strings[10] }}
    </p>
    <p v-else-if="status === 'review-missing'" role="alert">
      {{ mcpOAuthMissingReview[locale] }}
    </p>
  </section>
</template>
