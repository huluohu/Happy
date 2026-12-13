<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import type { Locale } from "./preferences";
import { loadDAVCatalog, type DAVCatalogSource } from "./files-dav-catalog-api";
import {
  applyDAVSync,
  parseDAVSyncFolder,
  previewDAVSync,
  probeDAVSync,
  type DAVSyncConflictNames,
  type DAVSyncPreview,
  type DAVSyncReceipt,
} from "./files-dav-sync-api";
import { davFolderSegment } from "./files-dav-api";
import {
  davBatchCopy,
  davConflictCopy,
  davSyncCopy,
} from "./files-dav-sync-locales";

const props = defineProps<{
  locale: Locale;
  owner: string;
  session: string;
  blocked?: boolean;
  active: boolean;
}>();
const labels = computed(() => davSyncCopy[props.locale]);
const conflictLabels = computed(() => davConflictCopy[props.locale]);
const batchLabels = computed(() => davBatchCopy[props.locale]);
const choices = ref<DAVCatalogSource[] | null>(null);
const from = ref("");
const to = ref("");
const sourceFolder = ref("");
const targetFolder = ref("");
const both = ref(false);
const recursive = ref(false);
const conflict = ref(false);
const conflictName = ref("");
const conflictIntoTarget = ref("");
const conflictIntoSource = ref("");
const conflictMode = computed(
  () => both.value && !recursive.value && conflict.value,
);
const extraPairs = ref<DAVSyncConflictNames[]>([]);
const selectedPairs = () => [
  {
    original: conflictName.value,
    intoTarget: conflictIntoTarget.value,
    intoSource: conflictIntoSource.value,
  },
  ...extraPairs.value,
];
function addPair() {
  if (extraPairs.value.length < 3)
    extraPairs.value.push({ original: "", intoTarget: "", intoSource: "" });
}
const conflictNames = () =>
  selectedPairs().flatMap(({ original, intoTarget, intoSource }) => [
    original,
    intoTarget,
    intoSource,
  ]);
const plan = ref<DAVSyncPreview | null>(null);
const receipt = ref<DAVSyncReceipt | null>(null);
const error = ref("");
const unconfirmed = ref(false);
const busy = ref(false);
let pending: AbortController | null = null;
let selectionVersion = 0;
const available = computed(
  () => props.active && !!props.owner && !!props.session && !props.blocked,
);
const sourceSegments = computed(() => parseDAVSyncFolder(sourceFolder.value));
const targetSegments = computed(() => parseDAVSyncFolder(targetFolder.value));
const valid = computed(
  () =>
    !!choices.value &&
    choices.value.some((item) => item.id === from.value) &&
    choices.value.some((item) => item.id === to.value) &&
    from.value !== to.value &&
    sourceSegments.value !== null &&
    targetSegments.value !== null &&
    (!conflictMode.value ||
      (conflictNames().every(davFolderSegment) &&
        new Set(conflictNames().map((v) => v.normalize("NFKC").toLowerCase()))
          .size === conflictNames().length)),
);
function reset() {
  pending?.abort();
  pending = null;
  busy.value = false;
  choices.value = null;
  unconfirmed.value = false;
  clearSelection();
  receipt.value = null;
}
function clearSelection() {
  both.value = recursive.value = conflict.value = false;
  clearConflictDraft();
  from.value =
    to.value =
    sourceFolder.value =
    targetFolder.value =
    error.value =
      "";
  plan.value = null;
}
function clearConflictDraft() {
  conflictName.value = conflictIntoTarget.value = conflictIntoSource.value = "";
  extraPairs.value = [];
}
// A conflict draft names versions from one ordered pair of directories.
// Keep the mode when moving folders, but never carry names to the new pair.
watch(
  [from, to, () => sourceFolder.value || "/", () => targetFolder.value || "/"],
  clearConflictDraft,
  { flush: "sync" },
);
watch(
  conflictMode,
  (enabled) => {
    if (!enabled) {
      conflict.value = false;
      clearConflictDraft();
    }
  },
  { flush: "sync" },
);
watch(() => [props.active, props.session, props.owner], reset, {
  flush: "sync",
});
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) reset();
  },
  { flush: "sync" },
);
onUnmounted(reset);
watch(
  [
    from,
    to,
    sourceFolder,
    targetFolder,
    both,
    recursive,
    conflict,
    conflictName,
    conflictIntoTarget,
    conflictIntoSource,
    () => JSON.stringify(extraPairs.value),
  ],
  () => {
    selectionVersion++;
    plan.value = null;
    error.value = "";
  },
  { flush: "sync" },
);
async function run(
  work: (signal: AbortSignal, current: () => boolean) => Promise<void>,
  apply = false,
) {
  if (!available.value || pending) return;
  const controller = new AbortController();
  pending = controller;
  busy.value = true;
  error.value = "";
  const current = () =>
    pending === controller && !controller.signal.aborted && available.value;
  try {
    await work(controller.signal, current);
  } catch (cause) {
    if (current()) {
      const code = cause instanceof Error ? cause.message : "";
      if (
        apply &&
        ![
          "files_forbidden",
          "dav_source_revision_changed",
          "dav_source_access_denied",
        ].includes(code)
      )
        unconfirmed.value = true;
      else if (code === "dav_sync_disabled") error.value = "disabled";
      else if (code === "dav_source_revision_changed") error.value = "changed";
      else error.value = "denied";
    }
  } finally {
    if (pending === controller) {
      busy.value = false;
      pending = null;
    }
  }
}
const getActor = () => ({ owner: props.owner, session: props.session });
function open() {
  return run(async (signal, current) => {
    const reload = choices.value !== null;
    if (reload) {
      choices.value = [];
      clearSelection();
    }
    const actor = getActor();
    await probeDAVSync(actor, signal);
    if (!current()) return;
    const list = await loadDAVCatalog(actor, signal);
    if (!current()) return;
    choices.value = list.sources;
    if (reload) return;
    from.value = list.active;
    to.value = list.sources.find((s) => s.id !== list.active)?.id ?? "";
  });
}
function preview() {
  if (
    busy.value ||
    !valid.value ||
    !sourceSegments.value ||
    !targetSegments.value
  )
    return;
  unconfirmed.value = false;
  receipt.value = null;
  plan.value = null;
  const selection = {
    from: from.value,
    to: to.value,
    sourceFolder: sourceSegments.value,
    targetFolder: targetSegments.value,
    ...(both.value ? { bidirectional: true as const } : {}),
    ...(recursive.value ? { recursive: true as const } : {}),
    ...(conflictMode.value
      ? {
          preserveConflict: true as const,
          ...(extraPairs.value.length
            ? { conflictBatch: selectedPairs().map((pair) => ({ ...pair })) }
            : {
                conflictName: conflictName.value,
                conflictIntoTarget: conflictIntoTarget.value,
                conflictIntoSource: conflictIntoSource.value,
              }),
        }
      : {}),
  };
  const version = selectionVersion;
  return run(async (signal, current) => {
    const result = await previewDAVSync(selection, getActor(), signal);
    if (current() && version === selectionVersion) plan.value = result;
  });
}
function apply() {
  const approved = plan.value;
  if (
    !approved ||
    !(
      approved.missing.length ||
      approved.reverseMissing?.length ||
      approved.createDirectories?.length ||
      approved.reverseDirectories?.length
    ) ||
    busy.value
  )
    return;
  plan.value = null;
  return run(async (signal, current) => {
    const returned = await applyDAVSync(approved, getActor(), signal);
    if (current()) receipt.value = returned;
  }, true);
}
</script>

<template>
  <section v-if="available" class="surface" data-testid="dav-sync">
    <button
      v-if="!choices"
      type="button"
      :disabled="busy"
      data-testid="dav-sync-open"
      @click="open"
    >
      {{ labels.title }}
    </button>
    <template v-else>
      <h3>{{ labels.title }}</h3>
      <button
        type="button"
        data-testid="dav-sync-reload"
        :disabled="busy"
        @click="open"
      >
        {{ labels.reload }}
      </button>
      <p>
        {{
          conflictMode
            ? extraPairs.length
              ? batchLabels.hint
              : conflictLabels.hint
            : recursive
              ? both
                ? labels.recursiveBothHint
                : labels.recursiveHint
              : both
                ? labels.bothHint
                : labels.hint
        }}
      </p>
      <p v-if="choices.length < 2 && !busy && !error" role="status">
        {{ labels.two }}
      </p>
      <div v-if="choices.length >= 2">
        <label
          >{{ labels.from }}
          <select v-model="from" :disabled="busy" data-testid="dav-sync-from">
            <option value="" disabled>{{ labels.choose }}</option>
            <option v-for="item in choices" :key="item.id" :value="item.id">
              {{ item.collection }}
            </option>
          </select></label
        >
        <label
          >{{ labels.sourceFolder }}
          <input
            v-model="sourceFolder"
            :disabled="busy"
            maxlength="1024"
            placeholder="/"
            data-testid="dav-sync-source-folder"
        /></label>
        <label
          >{{ labels.to }}
          <select v-model="to" :disabled="busy" data-testid="dav-sync-to">
            <option value="" disabled>{{ labels.choose }}</option>
            <option v-for="item in choices" :key="item.id" :value="item.id">
              {{ item.collection }}
            </option>
          </select></label
        >
        <label
          >{{ labels.targetFolder }}
          <input
            v-model="targetFolder"
            :disabled="busy"
            maxlength="1024"
            placeholder="/"
            data-testid="dav-sync-target-folder"
        /></label>
        <label
          ><input
            type="checkbox"
            v-model="both"
            :disabled="busy"
            data-testid="dav-sync-both"
          />
          {{ labels.both }}</label
        >
        <label
          ><input
            type="checkbox"
            v-model="recursive"
            :disabled="busy"
            data-testid="dav-sync-recursive"
          />
          {{ labels.recursive }}</label
        >
        <label v-if="both && !recursive">
          <input
            type="checkbox"
            v-model="conflict"
            :disabled="busy"
            data-testid="dav-sync-conflict"
          />
          {{ conflictLabels.mode }}
        </label>
        <fieldset v-if="conflictMode" :disabled="busy">
          <legend>{{ conflictLabels.mode }}</legend>
          <label
            >{{ conflictLabels.name }}
            <input
              v-model="conflictName"
              maxlength="255"
              data-testid="dav-sync-conflict-name"
            />
          </label>
          <label
            >{{ conflictLabels.intoTarget }}
            <input
              v-model="conflictIntoTarget"
              maxlength="255"
              data-testid="dav-sync-conflict-into-target"
            />
          </label>
          <label
            >{{ conflictLabels.intoSource }}
            <input
              v-model="conflictIntoSource"
              maxlength="255"
              data-testid="dav-sync-conflict-into-source"
            />
          </label>
        </fieldset>
        <fieldset
          v-for="(pair, index) in conflictMode ? extraPairs : []"
          :key="index"
          :disabled="busy"
        >
          <legend>{{ batchLabels.row }} {{ index + 2 }}</legend>
          <label
            >{{ conflictLabels.name }}
            <input
              v-model="pair.original"
              maxlength="255"
              :data-testid="'dav-sync-batch-original-' + index"
          /></label>
          <label
            >{{ conflictLabels.intoTarget }}
            <input
              v-model="pair.intoTarget"
              maxlength="255"
              :data-testid="'dav-sync-batch-target-' + index"
          /></label>
          <label
            >{{ conflictLabels.intoSource }}
            <input
              v-model="pair.intoSource"
              maxlength="255"
              :data-testid="'dav-sync-batch-source-' + index"
          /></label>
          <button
            type="button"
            :data-testid="'dav-sync-batch-remove-' + index"
            @click="extraPairs.splice(index, 1)"
          >
            {{ batchLabels.remove }}
          </button>
        </fieldset>
        <button
          v-if="conflictMode"
          :disabled="busy || extraPairs.length >= 3"
          type="button"
          data-testid="dav-sync-batch-add"
          @click="addPair"
        >
          {{ batchLabels.add }}
        </button>
        <button
          type="button"
          :disabled="busy || !valid"
          data-testid="dav-sync-preview"
          @click="preview"
        >
          {{
            conflictMode
              ? extraPairs.length
                ? batchLabels.preview
                : conflictLabels.preview
              : labels.preview
          }}
        </button>
      </div>
    </template>
    <p v-if="busy" role="status">{{ labels.busy }}</p>
    <section v-if="plan">
      <ul v-if="plan.conflicts" data-testid="dav-sync-batch-review">
        <li v-for="pair in plan.conflicts" :key="pair.original">
          <strong
            ><bdi>{{ pair.original }}</bdi></strong
          >
          <dl>
            <dt>
              {{ labels.from }} · SHA-256 → <bdi>{{ pair.intoTarget }}</bdi>
            </dt>
            <dd>
              <code class="technical-wrap">{{ pair.sourceSHA256 }}</code>
            </dd>
            <dt>
              {{ labels.to }} · SHA-256 → <bdi>{{ pair.intoSource }}</bdi>
            </dt>
            <dd>
              <code class="technical-wrap">{{ pair.targetSHA256 }}</code>
            </dd>
          </dl>
        </li>
      </ul>
      <dl v-if="plan.conflict">
        <dt>{{ labels.from }} · SHA-256</dt>
        <dd>
          <code class="technical-wrap">{{ plan.conflict.sourceSHA256 }}</code>
        </dd>
        <dt>{{ labels.to }} · SHA-256</dt>
        <dd>
          <code class="technical-wrap">{{ plan.conflict.targetSHA256 }}</code>
        </dd>
      </dl>
      <p>
        {{ labels.missing }}:
        {{ plan.missing.length + (plan.reverseMissing?.length ?? 0) }} ·
        {{ labels.occupied }}: {{ plan.occupied.length }} ·
        <template v-if="plan.createDirectories"
          >{{ labels.directories }}:
          {{
            plan.createDirectories.length +
            (plan.reverseDirectories?.length ?? 0)
          }}</template
        >
        <template v-else
          >{{ labels.subdirectories }}: {{ plan.subdirectories }}</template
        >
      </p>
      <ul v-if="plan.createDirectories?.length">
        <li v-for="dir in plan.createDirectories" :key="dir">
          <bdi>{{ dir }}/</bdi>
          <span v-if="plan.reverseDirectories">{{ labels.intoTarget }}</span>
        </li>
      </ul>
      <ul v-if="plan.reverseDirectories?.length">
        <li v-for="dir in plan.reverseDirectories" :key="dir">
          <bdi>{{ dir }}/</bdi><span>{{ labels.intoSource }}</span>
        </li>
      </ul>
      <ul v-if="plan.missing.length">
        <li v-for="item in plan.missing" :key="item">
          <bdi>{{ item }}</bdi>
          <span v-if="plan.reverseMissing">{{ labels.intoTarget }}</span>
        </li>
      </ul>
      <ul v-if="plan.reverseMissing?.length">
        <li v-for="item in plan.reverseMissing" :key="item">
          <bdi>{{ item }}</bdi> <span>{{ labels.intoSource }}</span>
        </li>
      </ul>
      <p
        v-if="
          !plan.missing.length &&
          !plan.reverseMissing?.length &&
          !plan.createDirectories?.length &&
          !plan.reverseDirectories?.length
        "
        role="status"
      >
        {{
          plan.conflicts
            ? batchLabels.nothing
            : plan.conflict
              ? conflictLabels.nothing
              : labels.nothing
        }}
      </p>
      <details v-if="plan.occupied.length">
        <summary>{{ labels.occupied }}</summary>
        <ul>
          <li v-for="item in plan.occupied" :key="item">
            <bdi>{{ item }}</bdi>
          </li>
        </ul>
      </details>
      <button
        v-if="
          plan.missing.length ||
          plan.reverseMissing?.length ||
          plan.createDirectories?.length ||
          plan.reverseDirectories?.length
        "
        type="button"
        data-testid="dav-sync-apply"
        @click="apply"
      >
        {{
          plan.conflicts
            ? batchLabels.apply
            : plan.conflict
              ? conflictLabels.apply
              : plan.createDirectories
                ? labels.treeApply
                : labels.apply
        }}
      </button>
      <button type="button" @click="plan = null">{{ labels.cancel }}</button>
    </section>
    <p v-if="unconfirmed" role="alert">{{ labels.unconfirmed }}</p>
    <section v-if="receipt" role="status">
      <h4>{{ labels.previous }}</h4>
      <p>
        {{
          receipt.state === "stopped" && receipt.createdDirectories
            ? labels.treeStopped
            : labels[receipt.state]
        }}
        <bdi v-if="receipt.failed">{{ receipt.failed }}</bdi>
        <span v-if="receipt.failed">{{
          receipt.failedToSource ? labels.intoSource : labels.intoTarget
        }}</span>
      </p>
      <ul v-if="receipt.createdDirectories?.length">
        <li v-for="dir in receipt.createdDirectories" :key="dir">
          <bdi>{{ dir }}/</bdi
          ><span v-if="receipt.createdToSource">{{ labels.intoTarget }}</span>
        </li>
      </ul>
      <ul v-if="receipt.createdToSource?.length">
        <li v-for="dir in receipt.createdToSource" :key="dir">
          <bdi>{{ dir }}/</bdi><span>{{ labels.intoSource }}</span>
        </li>
      </ul>
      <ul>
        <li v-for="file in receipt.copied" :key="file.name">
          <bdi>{{ file.name }}</bdi>
          <span>{{
            file.toSource ? labels.intoSource : labels.intoTarget
          }}</span>
          <code class="technical-wrap">{{ file.sha256 }}</code>
        </li>
      </ul>
    </section>
    <p v-if="error" role="alert">
      {{
        error === "disabled"
          ? labels.disabled
          : error === "changed"
            ? labels.changed
            : conflictMode
              ? extraPairs.length
                ? batchLabels.denied
                : conflictLabels.denied
              : labels.denied
      }}
    </p>
  </section>
</template>
