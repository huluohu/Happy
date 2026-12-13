<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { fileMessages } from "./file-browser-locales";
import { davRegistryCopy } from "./dav-registry-locales";
import type { Locale } from "./preferences";
import {
  commitDAVRegistry,
  davRegistryStatus,
  previewDAVRegistry,
  type DAVRegistryReview,
  type DAVRegistryState,
} from "./files-dav-registry-api";

const props = defineProps<{
  active: boolean;
  locale: Locale;
  session: string;
  owner?: string;
}>();
const copy = computed(() => davRegistryCopy[props.locale]);
const files = computed(() => fileMessages[props.locale]);
const enabled = computed(() => props.active && !!props.session);
const opened = ref(false);
const state = ref<DAVRegistryState | null>(null);
const review = ref<DAVRegistryReview | null>(null);
const busy = ref(false);
const knownError = ref("");
const uncertain = ref(false);
// Status is the current selection, not a receipt for a specific commit.
// Retain only public fields within the original mounted authority.
type PublicSource = Pick<
  DAVRegistryState,
  "collection" | "caSha256" | "privateLan" | "privateIP"
>;
const original = ref<Readonly<PublicSource> | null>(null);
function sameSource(current: DAVRegistryState, expected: PublicSource) {
  return (
    current.configured &&
    current.collection === expected.collection &&
    current.caSha256 === expected.caSha256 &&
    current.privateLan === expected.privateLan &&
    current.privateIP === expected.privateIP
  );
}
const observation = computed(() => {
  if (!original.value || !state.value || busy.value || !enabled.value)
    return null;
  if (!state.value.configured) return "empty";
  return sameSource(state.value, original.value) ? "matches" : "different";
});
const collection = ref("");
const caPEM = ref("");
const privateLan = ref(false);
const privateIP = ref("");
const collectionInput = ref<HTMLInputElement | null>(null);
const caInput = ref<HTMLTextAreaElement | null>(null);
const reviewButton = ref<HTMLButtonElement | null>(null);
const savedStatus = ref<HTMLElement | null>(null);
const invalidField = ref<"" | "collection" | "ca">("");
let pending: AbortController | null = null;
function clearDraft() {
  collection.value = caPEM.value = privateIP.value = "";
  privateLan.value = false;
  invalidField.value = "";
}
function reset() {
  pending?.abort();
  pending = null;
  original.value = null;
  opened.value = busy.value = uncertain.value = false;
  knownError.value = "";
  state.value = review.value = null;
  clearDraft();
}
watch(() => [props.active, props.session, props.owner], reset, {
  flush: "sync",
});
onUnmounted(reset);
watch(
  [collection, caPEM, privateLan, privateIP],
  () => {
    review.value = null;
    invalidField.value = "";
  },
  { flush: "sync" },
);
function start() {
  if (!enabled.value || pending) return null;
  pending = new AbortController();
  busy.value = true;
  knownError.value = "";
  return pending;
}
function live(req: AbortController) {
  return pending === req && !req.signal.aborted && enabled.value;
}
function done(req: AbortController) {
  if (pending !== req) return;
  pending = null;
  busy.value = false;
}
function errorCode(error: unknown) {
  return typeof error === "object" &&
    error &&
    "message" in error &&
    typeof error.message === "string"
    ? error.message
    : "";
}
function label(value: string) {
  switch (value) {
    case "files_forbidden":
      return files.value.files_forbidden;
    case "dav_registry_not_enabled":
      return copy.value.disabled;
    case "dav_registry_invalid":
      return copy.value.invalid;
    case "dav_registry_conflict":
      return copy.value.conflict;
    default:
      return copy.value.unavailable;
  }
}
function failed(reason: string) {
  knownError.value = reason;
  if (reason === "files_forbidden" || reason === "dav_registry_not_enabled") {
    state.value = review.value = null;
    original.value = null;
    clearDraft();
  } else if (reason === "dav_registry_conflict") {
    state.value = review.value = null;
  }
}
async function check() {
  const req = start();
  if (!req) return;
  opened.value = true;
  if (original.value) uncertain.value = true;
  // A new read supersedes the old approval even if no reply arrives.
  // Keep any unknown commit unresolved until a current status is read.
  state.value = review.value = null;
  try {
    const saved = await davRegistryStatus(props.session, req.signal);
    if (live(req)) {
      state.value = saved;
      uncertain.value = false;
      if (saved.configured) clearDraft();
    }
  } catch (e) {
    if (live(req)) failed(errorCode(e));
  } finally {
    done(req);
  }
}
async function preview() {
  if (!state.value || state.value.configured || uncertain.value || review.value)
    return;
  if (
    !collection.value.startsWith("https://") ||
    collection.value.length > 2048
  ) {
    knownError.value = "dav_registry_invalid";
    invalidField.value = "collection";
    collectionInput.value?.focus();
    return;
  }
  if (
    !caPEM.value ||
    new TextEncoder().encode(caPEM.value).length > 32 * 1024
  ) {
    knownError.value = "dav_registry_invalid";
    invalidField.value = "ca";
    caInput.value?.focus();
    return;
  }
  const req = start();
  if (!req) return;
  const session = props.session;
  const draft = {
    collection: collection.value,
    caPEM: caPEM.value,
    privateLan: privateLan.value,
    ...(privateLan.value && privateIP.value
      ? { privateIP: privateIP.value }
      : {}),
  };
  try {
    const approved = await previewDAVRegistry(draft, session, req.signal);
    if (
      live(req) &&
      collection.value === draft.collection &&
      caPEM.value === draft.caPEM &&
      privateLan.value === draft.privateLan &&
      (privateLan.value ? privateIP.value : "") === (draft.privateIP ?? "")
    ) {
      original.value = null;
      review.value = approved;
      void nextTick(() => {
        if (
          enabled.value &&
          props.session === session &&
          review.value?.id === approved.id
        )
          document.getElementById("dav-registry-review")?.focus();
      });
    }
  } catch (e) {
    if (live(req)) failed(errorCode(e));
  } finally {
    done(req);
  }
}
function cancelReview() {
  if (busy.value || uncertain.value) return;
  review.value = null;
  const session = props.session;
  void nextTick(() => {
    if (enabled.value && props.session === session) reviewButton.value?.focus();
  });
}
async function register() {
  const approved = review.value;
  if (!approved || uncertain.value) return;
  const req = start();
  if (!req) return;
  try {
    const session = props.session;
    const stored = await commitDAVRegistry(approved.id, session, req.signal);
    if (!live(req)) return;
    if (!sameSource(stored, approved)) throw Error("dav_registry_unconfirmed");
    const held = document
      .getElementById("dav-registry-review")
      ?.contains(document.activeElement);
    state.value = stored;
    review.value = null;
    clearDraft();
    if (held)
      void nextTick(() => {
        if (
          enabled.value &&
          props.session === session &&
          state.value?.configured &&
          document.activeElement === document.body
        )
          savedStatus.value?.focus();
      });
  } catch (e) {
    if (live(req)) {
      review.value = null;
      const value = errorCode(e);
      if (
        value === "dav_registry_conflict" ||
        value === "dav_registry_invalid" ||
        value === "files_forbidden"
      ) {
        failed(value);
      } else {
        if (value === "dav_registry_not_enabled") failed(value);
        else {
          const { collection, caSha256, privateLan, privateIP } = approved;
          original.value = Object.freeze({
            collection,
            caSha256,
            privateLan,
            privateIP,
          });
          clearDraft();
        }
        uncertain.value = true;
      }
    }
  } finally {
    done(req);
  }
}
</script>
<template>
  <section v-if="enabled" class="surface" :aria-label="copy.open">
    <button
      v-if="!opened"
      data-testid="dav-registry-open"
      type="button"
      :disabled="busy"
      @click="check"
    >
      {{ copy.open }}
    </button>
    <template v-else>
      <div class="actions">
        <button
          data-testid="dav-registry-reload"
          type="button"
          :disabled="busy"
          @click="check"
        >
          {{ copy.reload }}
        </button>
      </div>
      <p v-if="busy" role="status">{{ files.pending }}</p>
      <p v-if="knownError" id="dav-registry-correction" role="alert">
        {{ label(knownError) }}
      </p>
      <p v-if="uncertain" role="alert">{{ copy.unknown }}</p>
      <p
        v-if="observation"
        data-testid="dav-registry-readback"
        :data-result="observation"
        role="status"
      >
        {{ copy[observation] }}
      </p>
      <div v-if="state?.configured">
        <p ref="savedStatus" tabindex="-1" role="status">
          {{ copy.configured }}
        </p>
        <p>
          <bdi class="technical-wrap">{{ state.collection }}</bdi>
        </p>
        <p>
          {{ copy.caFingerprint }}
          <bdi class="technical-wrap">{{ state.caSha256 }}</bdi>
        </p>
        <p v-if="state.privateIP">
          {{ copy.pinnedIP }}:
          <bdi class="technical-wrap">{{ state.privateIP }}</bdi>
        </p>
      </div>
      <form
        v-else-if="state && !uncertain"
        data-testid="dav-registry-form"
        novalidate
        @submit.prevent="preview"
      >
        <p>{{ copy.intro }}</p>
        <fieldset class="fields" :disabled="busy || !!review">
          <label>
            <span>{{ copy.collection }}</span>
            <input
              v-model="collection"
              ref="collectionInput"
              data-testid="dav-registry-collection"
              :aria-invalid="invalidField === 'collection' ? 'true' : undefined"
              :aria-describedby="
                invalidField === 'collection'
                  ? 'dav-registry-correction'
                  : undefined
              "
              inputmode="url"
              type="text"
              maxlength="2048"
            />
          </label>
          <label>
            <span>{{ copy.root }}</span>
            <textarea
              v-model="caPEM"
              ref="caInput"
              data-testid="dav-registry-ca"
              :aria-invalid="invalidField === 'ca' ? 'true' : undefined"
              :aria-describedby="
                invalidField === 'ca' ? 'dav-registry-correction' : undefined
              "
              rows="5"
              maxlength="32768"
              spellcheck="false"
            ></textarea>
          </label>
          <label>
            <input
              v-model="privateLan"
              type="checkbox"
              data-testid="dav-registry-lan"
            />
            {{ copy.lan }}
          </label>
          <label v-if="privateLan">
            <span>{{ copy.pinnedIP }}</span>
            <input
              v-model="privateIP"
              data-testid="dav-registry-pinned-ip"
              type="text"
              maxlength="15"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <button ref="reviewButton" type="submit">{{ copy.preview }}</button>
        </fieldset>
      </form>
      <ApprovalReview
        v-if="review"
        :locale="locale"
        :busy="busy"
        :uncertain="uncertain"
        :expires="review.expires"
        :version="1"
        :execute-label="copy.confirm"
        review-id="dav-registry-review"
        @cancel="cancelReview"
        @execute="register"
      >
        <template #diff>
          <p>
            {{ copy.collection }}
            <bdi class="technical-wrap">{{ review.collection }}</bdi>
          </p>
          <p>
            {{ copy.caFingerprint }}
            <bdi class="technical-wrap">{{ review.caSha256 }}</bdi>
          </p>
          <p>
            {{ copy.locality }}:
            {{ review.privateLan ? copy.private : copy.local }}
          </p>
          <p v-if="review.privateIP">
            {{ copy.pinnedIP }}:
            <bdi class="technical-wrap">{{ review.privateIP }}</bdi>
          </p>
        </template>
      </ApprovalReview>
    </template>
  </section>
</template>
