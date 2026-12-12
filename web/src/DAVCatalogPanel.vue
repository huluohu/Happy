<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { davCatalogCopy } from "./files-dav-catalog-locales";
import { davRegistryCopy } from "./dav-registry-locales";
import { fileMessages } from "./file-browser-locales";
import type { Locale } from "./preferences";
import {
  loadDAVCatalog,
  previewDAVCatalog,
  commitDAVCatalog,
  cancelDAVCatalog,
  matchesDAVCatalogResult,
  type DAVCatalog,
  type DAVCatalogDraft,
  type DAVCatalogReview,
} from "./files-dav-catalog-api";

const props = defineProps<{
  active: boolean;
  blocked?: boolean;
  owner: string;
  session: string;
  locale: Locale;
}>();
const emit = defineEmits<{ source: [string | null] }>();
const copy = computed(() => davCatalogCopy[props.locale]);
const fields = computed(() => davRegistryCopy[props.locale]);
const common = computed(() => fileMessages[props.locale]);
const active = computed(() => props.active && !!props.owner && !!props.session);
const authority = () => ({ owner: props.owner, session: props.session });
const status = ref<DAVCatalog | null>(null);
const review = ref<DAVCatalogReview | null>(null);
const wait = ref(false);
const uncertain = ref(false);
// A lost reply is never a receipt. Keep only the reviewed public catalog
// snapshot in this owner view, not the registration form or its CA PEM.
let holdEpoch = 0;
const lost = ref<{ plan: DAVCatalogReview; before: DAVCatalog } | null>(null);
const observation = computed(() => {
  const pending = lost.value,
    current = status.value;
  if (
    !pending ||
    !current?.editable ||
    !active.value ||
    props.blocked ||
    wait.value
  )
    return null;
  return {
    operation: pending.plan.operation,
    collection: pending.plan.source.collection,
    matches: matchesDAVCatalogResult(pending.plan, pending.before, current),
  };
});
function canRecheck(error: string) {
  return (
    error !== "files_forbidden" &&
    error !== "dav_registry_not_enabled" &&
    !props.blocked
  );
}
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) {
      holdEpoch++;
      lost.value = null;
    }
  },
  { flush: "sync" },
);
const notice = ref("");
const address = ref("");
const caPEM = ref("");
const privateLan = ref(false);
const privateIP = ref("");
const statusButton = ref<HTMLButtonElement | null>(null);
let pending: AbortController | null = null;
function clearEdit() {
  address.value = caPEM.value = privateIP.value = "";
  privateLan.value = false;
}
function reset() {
  pending?.abort();
  pending = null;
  clearEdit();
  lost.value = null;
  status.value = review.value = null;
  wait.value = uncertain.value = false;
  notice.value = "";
}
watch(() => [props.active, props.owner, props.session], reset, {
  flush: "sync",
});
onUnmounted(reset);
function start() {
  if (!active.value || pending) return null;
  pending = new AbortController();
  wait.value = true;
  notice.value = "";
  return pending;
}
function live(op: AbortController) {
  return pending === op && active.value && !op.signal.aborted;
}
function finish(op: AbortController) {
  if (pending === op) {
    pending = null;
    wait.value = false;
  }
}
function code(error: unknown) {
  return typeof error === "object" && error && "message" in error
    ? String(error.message)
    : "dav_catalog_unconfirmed";
}
function text(error: string) {
  if (error === "dav_registry_not_enabled") return copy.value[11];
  if (error === "dav_registry_invalid") return copy.value[14];
  if (error === "files_forbidden") return common.value.files_forbidden;
  return copy.value[15];
}
const held = computed(
  () =>
    !active.value ||
    !status.value?.editable ||
    !!review.value ||
    !!props.blocked ||
    uncertain.value ||
    wait.value,
);
const labels = computed(() => ({
  add: copy.value[4],
  select: copy.value[5],
  forget: copy.value[6],
}));
const impacts = computed(() => ({
  add: copy.value[7],
  select: copy.value[8],
  forget: copy.value[9],
}));

async function check() {
  if (review.value) return;
  const op = start();
  if (!op) return;
  try {
    const current = await loadDAVCatalog(authority(), op.signal);
    if (!live(op)) return;
    if (!current.editable || props.blocked) lost.value = null;
    status.value = current;
    uncertain.value = false;
    emit("source", current.active);
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      if (!canRecheck(notice.value)) lost.value = null;
      uncertain.value = !!lost.value;
      status.value = null;
    }
  } finally {
    finish(op);
  }
}
async function preview(draft: DAVCatalogDraft, event?: Event) {
  const current = status.value;
  if (held.value || !current) return;
  const op = start();
  if (!op) return;
  const launch = event?.currentTarget;
  try {
    const plan = await previewDAVCatalog(
      draft,
      current,
      authority(),
      op.signal,
    );
    if (live(op) && !props.blocked) {
      lost.value = null;
      review.value = plan;
      void nextTick(() => {
        if (
          liveAfterPreview(plan) &&
          launch &&
          document.activeElement === launch
        )
          document.getElementById("dav-catalog-review")?.focus();
      });
    }
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      if (!canRecheck(notice.value)) {
        lost.value = null;
        status.value = null;
        clearEdit();
      }
    }
  } finally {
    finish(op);
  }
}
function liveAfterPreview(plan: DAVCatalogReview) {
  return active.value && review.value?.id === plan.id;
}
function add(event?: Event) {
  if (
    !address.value.startsWith("https://") ||
    address.value.length > 2048 ||
    !caPEM.value ||
    new TextEncoder().encode(caPEM.value).length > 32 * 1024
  ) {
    notice.value = "dav_registry_invalid";
    return;
  }
  return preview(
    {
      operation: "add",
      collection: address.value,
      caPEM: caPEM.value,
      privateLan: privateLan.value,
      ...(privateLan.value && privateIP.value
        ? { privateIP: privateIP.value }
        : {}),
    },
    event,
  );
}
async function approve() {
  const plan = review.value,
    current = status.value;
  if (!plan || !current || props.blocked || uncertain.value) return;
  const op = start();
  if (!op) return;
  const epoch = holdEpoch;
  if (plan.operation === "select") emit("source", null);
  try {
    const next = await commitDAVCatalog(plan.id, authority(), op.signal);
    if (!live(op)) return;
    if (!matchesDAVCatalogResult(plan, current, next))
      throw Error("dav_catalog_unconfirmed");
    status.value = next;
    clearEdit();
    if (plan.operation === "select") emit("source", next.active);
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      clearEdit();
      lost.value =
        epoch === holdEpoch && canRecheck(notice.value)
          ? { plan, before: current }
          : null;
      uncertain.value = true;
      status.value = null;
    }
  } finally {
    if (live(op)) review.value = null;
    finish(op);
  }
}
async function cancel() {
  const plan = review.value;
  if (!plan) return;
  const op = start();
  if (!op) return;
  const original = authority();
  const restore = document
    .getElementById("dav-catalog-review")
    ?.contains(document.activeElement);
  try {
    await cancelDAVCatalog(plan.id, original, op.signal);
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      status.value = null;
    }
  } finally {
    if (live(op)) review.value = null;
    finish(op);
  }
  if (restore)
    void nextTick(() => {
      if (
        active.value &&
        props.owner === original.owner &&
        props.session === original.session &&
        document.activeElement === document.body
      )
        statusButton.value?.focus();
    });
}
</script>

<template>
  <section v-if="active" aria-labelledby="dav-catalog-title" class="surface">
    <h3 id="dav-catalog-title">{{ copy[0] }}</h3>
    <p>{{ copy[1] }}</p>
    <button
      ref="statusButton"
      type="button"
      data-testid="dav-catalog-check"
      :disabled="wait || !!review"
      @click="check"
    >
      {{ copy[2] }}
    </button>
    <p v-if="wait" role="status">{{ common.pending }}</p>
    <p v-if="uncertain" role="alert">{{ copy[12] }}</p>
    <p v-else-if="notice" role="alert">{{ text(notice) }}</p>
    <p
      v-if="observation"
      data-testid="dav-catalog-readback"
      :data-result="observation.matches ? 'matches' : 'different'"
      role="status"
    >
      {{ labels[observation.operation] }}:
      <bdi class="technical-wrap">{{ observation.collection }}</bdi>
      · {{ observation.matches ? copy[16] : copy[17] }}
    </p>
    <p v-if="status && status.sources.length === 0" role="status">
      {{ copy[10] }}
    </p>
    <template v-else-if="status">
      <p v-if="!status.editable" role="status">{{ copy[11] }}</p>
      <ul>
        <li v-for="row in status.sources" :key="row.id">
          <bdi class="technical-wrap">{{ row.collection }}</bdi>
          <span v-if="row.privateIP">
            · {{ fields.pinnedIP }}:
            <bdi class="technical-wrap">{{ row.privateIP }}</bdi></span
          >
          <strong v-if="row.id === status.active"> ({{ copy[3] }})</strong>
          <details>
            <summary>ID</summary>
            <code class="technical-wrap">{{ row.id }}</code>
          </details>
          <div
            v-if="row.id !== status.active && status.editable"
            class="actions"
          >
            <button
              type="button"
              :disabled="held"
              :aria-label="labels.select + ': ' + row.collection"
              @click="
                preview({ operation: 'select', sourceId: row.id }, $event)
              "
            >
              {{ labels.select }}
            </button>
            <button
              type="button"
              :disabled="held"
              :aria-label="labels.forget + ': ' + row.collection"
              @click="
                preview({ operation: 'forget', sourceId: row.id }, $event)
              "
            >
              {{ labels.forget }}
            </button>
          </div>
        </li>
      </ul>
      <form
        v-if="status.editable && status.sources.length < 16"
        novalidate
        @submit.prevent="add($event)"
      >
        <fieldset :disabled="held">
          <legend>{{ labels.add }}</legend>
          <label>
            {{ fields.collection }}
            <input
              v-model="address"
              type="url"
              maxlength="2048"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <label>
            {{ fields.root }}
            <textarea
              v-model="caPEM"
              rows="3"
              maxlength="32768"
              autocomplete="off"
              spellcheck="false"
            ></textarea>
          </label>
          <label
            ><input v-model="privateLan" type="checkbox" />
            {{ fields.lan }}</label
          >
          <label v-if="privateLan">
            {{ fields.pinnedIP }}
            <input
              v-model="privateIP"
              type="text"
              maxlength="15"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <button type="submit">{{ labels.add }}</button>
        </fieldset>
      </form>
    </template>
    <ApprovalReview
      v-if="review"
      review-id="dav-catalog-review"
      :locale="locale"
      :busy="wait || blocked === true"
      :uncertain="false"
      :version="review.revision"
      :expires="review.expires"
      :execute-label="labels[review.operation]"
      :intent="review.operation === 'forget' ? 'danger' : undefined"
      @execute="approve"
      @cancel="cancel"
    >
      <template #impact
        ><p>{{ impacts[review.operation] }}</p></template
      >
      <template #diff>
        <p>
          <bdi class="technical-wrap">{{ review.source.collection }}</bdi>
        </p>
        <p>
          {{ fields.caFingerprint }}:
          <bdi class="technical-wrap">{{ review.source.caSha256 }}</bdi>
        </p>
        <p>{{ review.source.privateLan ? fields.private : fields.local }}</p>
        <p v-if="review.source.privateIP">
          {{ fields.pinnedIP }}:
          <bdi class="technical-wrap">{{ review.source.privateIP }}</bdi>
        </p>
      </template>
    </ApprovalReview>
  </section>
</template>
