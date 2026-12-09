<script setup lang="ts">
import { computed, ref, reactive, watch, onUnmounted, nextTick } from "vue";
import {
  IconLibraryController,
  filterIcons,
  iconURL,
  previewIconURL,
  validIconDraft,
  type IconTransport,
  type IconRecovery,
  type IconState,
  type IconItem,
  type IconOperation,
} from "./icon-library-model";
import { iconMessages } from "./icon-library-locales";
import ApprovalReview from "./ApprovalReview.vue";
import { BlobArtifact } from "./download-artifact";
import type { Locale } from "./preferences";
const props = defineProps<{
  active: boolean;
  locale: Locale;
  ownerKey: string;
  identityKey: string;
  canManage: boolean;
  blocked: boolean;
  transport: IconTransport;
  downloadPng?: (
    item: IconItem,
    session: string,
    signal: AbortSignal,
  ) => Promise<Blob>;
  recovery: IconRecovery | null;
}>();
const emit = defineEmits<{
  state: [{ ownerKey: string; identityKey: string; state: IconState }];
  dirty: [boolean];
}>();
const c = reactive(
  new IconLibraryController(
    (path, body) => props.transport(path, body),
    (state) =>
      emit("state", {
        ownerKey: props.ownerKey,
        identityKey: props.identityKey,
        state,
      }),
  ),
);
const t = (key: keyof typeof iconMessages.en) =>
  iconMessages[props.locale][key];
const name = ref(""),
  tags = ref(""),
  data = ref(""),
  editing = ref(""),
  query = ref(""),
  filter = ref<"all" | "custom" | "builtin" | "trash">("all"),
  discard = ref(false),
  invalid = ref(false),
  file = ref<HTMLInputElement>(),
  search = ref<HTMLInputElement>();
let fileEpoch = 0;
let reviewReturn = "icon-preview";
const fileReading = ref(false),
  composing = ref(false);
const dirty = computed(
  () =>
    !!(
      name.value ||
      tags.value ||
      data.value ||
      editing.value ||
      fileReading.value
    ),
);
const locked = computed(
  () =>
    c.locked ||
    !!c.plan ||
    c.version === null ||
    !props.active ||
    fileReading.value,
);
const items = computed(() => filterIcons(c.items, query.value, filter.value));
const png = new BlobArtifact();
const pngSelection = ref<{
  item: IconItem;
  owner: string;
  session: string;
  version: number;
}>();
const pngURL = ref("");
const pngBusy = ref(false);
const pngError = ref(false);
let pngController: AbortController | undefined;
const pngAllowed = computed(
  () =>
    !!props.downloadPng &&
    props.active &&
    props.canManage &&
    !!props.ownerKey &&
    !!props.identityKey &&
    !locked.value &&
    !c.error &&
    c.version !== null,
);
const pngEligible = (item: IconItem) =>
  !item.builtin &&
  !item.deleted &&
  item.mediaType === "image/png" &&
  !!iconURL(item);
function pngCurrent(selection: NonNullable<typeof pngSelection.value>) {
  return (
    pngAllowed.value &&
    props.ownerKey === selection.owner &&
    props.identityKey === selection.session &&
    c.version === selection.version &&
    items.value.some(
      (i) =>
        pngEligible(i) &&
        i.id === selection.item.id &&
        i.revision === selection.item.revision &&
        i.hash === selection.item.hash &&
        i.name === selection.item.name,
    )
  );
}
function clearPNG() {
  pngController?.abort();
  pngController = undefined;
  png.clear();
  pngSelection.value = undefined;
  pngURL.value = "";
  pngBusy.value = pngError.value = false;
}
watch(
  () => pngSelection.value && pngCurrent(pngSelection.value),
  (current) => {
    if (current === false) clearPNG();
  },
  { flush: "sync" },
);
async function preparePNG(item: IconItem) {
  const downloadPNG = props.downloadPng;
  if (
    !pngAllowed.value ||
    !downloadPNG ||
    !pngEligible(item) ||
    pngBusy.value ||
    c.version === null
  )
    return;
  clearPNG();
  pngSelection.value = {
    item: { ...item },
    owner: props.ownerKey,
    session: props.identityKey,
    version: c.version,
  };
  const selection = pngSelection.value;
  const owned = new AbortController();
  pngController = owned;
  pngBusy.value = true;
  const current = () =>
    pngSelection.value === selection &&
    pngController === owned &&
    !owned.signal.aborted &&
    pngCurrent(selection);
  try {
    const blob = await downloadPNG(
      selection.item,
      selection.session,
      owned.signal,
    );
    if (!current()) return;
    png.replace(blob);
    if (current()) pngURL.value = png.url;
    else png.clear();
  } catch {
    if (current()) pngError.value = true;
  } finally {
    if (pngController === owned) {
      pngController = undefined;
      pngBusy.value = false;
    }
  }
}
function guardPNGLink(event: MouseEvent) {
  if (!pngSelection.value || !pngCurrent(pngSelection.value) || !pngURL.value) {
    event.preventDefault();
    clearPNG();
  }
}
watch(dirty, (value) => emit("dirty", value), { flush: "sync" });
watch(
  () =>
    [
      props.ownerKey,
      props.identityKey,
      props.canManage,
      props.blocked,
      props.active,
    ] as const,
  ([owner, identity, canManage, blocked, active], previous) => {
    if (!previous || owner !== previous[0] || identity !== previous[1]) {
      clearDraft();
      c.reset(props.recovery);
    }
    c.configure(canManage, blocked);
    if (active) void c.load();
    else c.deactivate();
  },
  { immediate: true },
);
onUnmounted(() => {
  clearPNG();
  fileEpoch++;
  c.suspend();
});
function clearDraft() {
  fileEpoch++;
  fileReading.value = false;
  name.value = tags.value = data.value = editing.value = "";
  discard.value = invalid.value = false;
  if (file.value) file.value.value = "";
}
async function discardDraft() {
  c.discardDraft();
  clearDraft();
  await nextTick();
  document.getElementById("icon-refresh")?.focus();
}
async function chooseFile(event: Event) {
  const selected = (event.target as HTMLInputElement).files?.[0];
  const epoch = ++fileEpoch;
  data.value = "";
  if (!selected) return;
  if (selected.size === 0 || selected.size > 128 * 1024) {
    invalid.value = true;
    return;
  }
  fileReading.value = true;
  try {
    const bytes = new Uint8Array(await selected.arrayBuffer());
    if (
      epoch !== fileEpoch ||
      !props.active ||
      !props.canManage ||
      props.blocked
    )
      return;
    data.value = btoa(
      Array.from(bytes, (b) => String.fromCharCode(b)).join(""),
    );
    invalid.value = false;
  } catch {
    if (epoch === fileEpoch) invalid.value = true;
  } finally {
    if (epoch === fileEpoch) fileReading.value = false;
  }
}
function edit(i: IconItem) {
  if (locked.value || dirty.value) return;
  editing.value = i.id;
  name.value = i.name;
  tags.value = i.tags.join("\n");
  void nextTick(() => document.getElementById("icon-name")?.focus());
}
async function preview() {
  if (composing.value || locked.value) return;
  reviewReturn = "icon-preview";
  const values = tags.value
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  invalid.value =
    !!validIconDraft(name.value, values) || (!editing.value && !data.value);
  if (invalid.value) {
    await nextTick();
    document.getElementById("icon-name")?.focus();
    return;
  }
  await c.preview({
    operation: editing.value ? "update" : "import",
    ...(editing.value ? { id: editing.value } : {}),
    name: name.value,
    tags: values,
    ...(data.value ? { data: data.value } : {}),
  });
  await nextTick();
  document.getElementById("icon-review")?.focus();
}
async function itemAction(i: IconItem, operation: IconOperation) {
  if (dirty.value) return;
  reviewReturn = "icon-action-" + i.id;
  await c.preview({ id: i.id, operation });
  await nextTick();
  document.getElementById("icon-review")?.focus();
}
async function cancel() {
  await c.cancel();
  await nextTick();
  document.getElementById(reviewReturn)?.focus();
}
async function execute() {
  if (await c.execute()) {
    clearDraft();
    await c.load();
    await nextTick();
    document.getElementById("icon-refresh")?.focus();
  }
}
async function check() {
  if (!props.active) return;
  if (await c.check()) {
    clearDraft();
    await c.load();
  }
}
function clearSearch() {
  query.value = "";
  search.value?.focus();
}
</script>
<template>
  <section aria-labelledby="icon-title" class="icon-library">
    <h2 id="icon-title">{{ t("title") }}</h2>
    <p>{{ t("help") }}</p>
    <button
      id="icon-refresh"
      type="button"
      :disabled="c.busy"
      @click="c.load()"
    >
      {{ t("refresh") }}
    </button>
    <p v-if="c.busy" role="status">{{ t("loading") }}</p>
    <p v-if="c.error" role="alert">
      {{ t("failed") }} <code>{{ c.error }}</code>
    </p>
    <p v-if="c.status" role="status">{{ t("saved") }}</p>
    <p v-if="!canManage || c.storageBlocked">{{ t("readonly") }}</p>
    <div v-if="c.recovery" role="status">
      <p>{{ t("unknown") }}</p>
      <button
        id="icon-check"
        type="button"
        :disabled="c.busy || !active"
        @click="check"
      >
        {{ t("check") }}
      </button>
    </div>
    <label for="icon-search">{{ t("search") }}</label
    ><input
      id="icon-search"
      ref="search"
      v-model="query"
      type="search"
    /><button v-if="query" type="button" @click="clearSearch">
      {{ t("clear") }}
    </button>
    <label for="icon-filter">{{ t("title") }}</label
    ><select id="icon-filter" v-model="filter">
      <option
        v-for="f in ['all', 'custom', 'builtin', 'trash'] as const"
        :key="f"
        :value="f"
      >
        {{ t(f) }}
      </option>
    </select>
    <p v-if="!c.busy && !c.error && c.version !== null && !items.length">
      {{ t("empty") }}
    </p>
    <ul class="icon-grid">
      <li v-for="i in items" :key="i.id">
        <img :src="iconURL(i)" alt="" width="40" height="40" /><strong>{{
          i.name
        }}</strong
        ><span>{{ i.tags.join(", ") }}</span
        ><small v-if="i.builtin">{{ t("builtin") }}</small
        ><template v-else
          ><button
            v-if="pngAllowed && pngEligible(i)"
            :id="'icon-prepare-png-' + i.id"
            type="button"
            :disabled="pngBusy"
            @click="preparePNG(i)"
          >
            {{ t("preparePNG") }}</button
          ><button
            v-if="!i.deleted"
            type="button"
            :disabled="locked || dirty"
            @click="edit(i)"
          >
            {{ t("edit") }}</button
          ><button
            type="button"
            :id="'icon-action-' + i.id"
            :disabled="locked || dirty"
            @click="itemAction(i, i.deleted ? 'restore' : 'delete')"
          >
            {{ t(i.deleted ? "restore" : "remove") }}
          </button></template
        >
      </li>
    </ul>
    <div v-if="pngSelection" data-orb-avoid>
      <p class="technical-wrap">
        <bdi>{{ pngSelection.item.name }}</bdi>
      </p>
      <p v-if="pngBusy" role="status">{{ t("loading") }}</p>
      <p v-else-if="pngError" role="alert">{{ t("failed") }}</p>
      <a
        v-else-if="pngURL"
        id="icon-download-png"
        :href="pngURL"
        download="happy-icon.png"
        rel="noreferrer"
        @click="guardPNGLink"
      >
        {{ t("downloadPNG") }}
      </a>
    </div>
    <form
      novalidate
      @compositionstart="composing = true"
      @compositionend="composing = false"
      @submit.prevent="preview"
    >
      <fieldset :disabled="locked">
        <label for="icon-name">{{ t("name") }}</label
        ><input
          id="icon-name"
          v-model="name"
          maxlength="80"
          :aria-invalid="invalid"
          :aria-describedby="invalid ? 'icon-invalid' : undefined"
        /><label for="icon-tags">{{ t("tags") }}</label
        ><textarea
          id="icon-tags"
          v-model="tags"
          rows="4"
          style="resize: none"
        /><label for="icon-file">{{ t("file") }}</label
        ><input
          id="icon-file"
          ref="file"
          type="file"
          accept="image/svg+xml,image/png,image/jpeg"
          @change="chooseFile"
        />
        <p v-if="invalid" id="icon-invalid" role="alert">{{ t("invalid") }}</p>
        <button id="icon-preview" type="submit">{{ t("preview") }}</button>
      </fieldset>
    </form>
    <div v-if="dirty">
      <p>{{ t("dirty") }}</p>
      <button id="icon-discard" type="button" @click="discard = true">
        {{ t("discard") }}
      </button>
    </div>
    <section v-if="discard" aria-labelledby="icon-discard-title">
      <h3 id="icon-discard-title">{{ t("confirmDiscard") }}</h3>
      <button id="icon-discard-confirm" type="button" @click="discardDraft">
        {{ t("discard") }}</button
      ><button type="button" @click="discard = false">{{ t("keep") }}</button>
    </section>
    <ApprovalReview
      v-if="c.plan"
      :locale="locale"
      :busy="c.locked"
      :uncertain="c.uncertain"
      :expires="c.plan.expires"
      :version="c.plan.version"
      review-id="icon-review"
      @execute="execute"
      @cancel="cancel"
      ><template #diff
        ><img :src="previewIconURL(c.plan)" alt="" width="64" height="64" />
        <dl>
          <dt>{{ t("operation") }}</dt>
          <dd>
            {{
              t(
                c.plan.operation === "delete"
                  ? "remove"
                  : c.plan.operation === "restore"
                    ? "restore"
                    : c.plan.operation === "update"
                      ? "edit"
                      : "file",
              )
            }}
          </dd>
          <dt>{{ t("before") }}</dt>
          <dd>{{ c.plan.before?.name ?? "—" }}</dd>
          <dt>{{ t("after") }}</dt>
          <dd>{{ c.plan.after.name }} · {{ c.plan.after.tags.join(", ") }}</dd>
          <dt>{{ t("hash") }}</dt>
          <dd class="icon-hash">{{ c.plan.after.hash }}</dd>
          <dt>{{ t("expires") }}</dt>
          <dd>
            {{
              new Date(c.plan.expires).toLocaleString(
                locale === "lzh-Hant" ? "zh-TW" : locale,
              )
            }}
          </dd>
        </dl></template
      ></ApprovalReview
    >
  </section>
</template>
<style scoped>
.icon-library {
  display: grid;
  gap: 12px;
}
.icon-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 180px), 1fr));
  gap: 12px;
  list-style: none;
  padding: 0;
}
.icon-grid li {
  display: grid;
  gap: 8px;
  padding: 12px;
  border: 1px solid var(--line);
  border-radius: 6px;
  overflow-wrap: anywhere;
}
.icon-hash {
  overflow-wrap: anywhere;
}
fieldset {
  display: grid;
  gap: 8px;
  min-width: 0;
}
</style>
