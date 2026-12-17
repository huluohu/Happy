<script setup lang="ts">
import { computed, reactive, ref, watch, onUnmounted, nextTick } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import FileBrowserDAVPane from "./FileBrowserDAVPane.vue";
import type { Locale } from "./preferences";
import { formatLocale } from "./preferences";
import { fileMessages } from "./file-browser-locales";
import {
  NewFileBrowserController,
  filterFiles,
  fileSHA256,
  sortVisibleFiles,
  type FileSortOrder,
  validFileName,
  MAX_FILE_BYTES,
  type FileTransport,
  type FileRecovery,
  type FileState,
  type FileItem,
  type FileOperation,
} from "./file-browser-model";
const props = defineProps<{
  active: boolean;
  mainVersion: number;
  locale: Locale;
  canManage: boolean;
  initialized: boolean;
  externallyBlocked: boolean;
  sessionStamp: string;
  ownerStamp?: string;
  identityVersion: number;
  recovery: FileRecovery | null;
  transport: FileTransport;
}>();
const emit = defineEmits<{
  state: [FileState];
  dirty: [boolean];
  "discard-result": ["discard" | "keep", number];
}>();
let discardRequest: number | null = null;
let discardLauncher: HTMLElement | null = null;
let discardFocusGeneration = 0;
const c = reactive(
  NewFileBrowserController(props.transport, (state) => {
    emit("state", state);
    emit("dirty", state.dirty);
  }),
);
const t = (key: keyof typeof fileMessages.en) =>
  fileMessages[props.locale][key];
const text = (key: string) =>
  Object.hasOwn(fileMessages[props.locale], key)
    ? t(key as keyof typeof fileMessages.en)
    : t("offline");
const number = (v: number) =>
  new Intl.NumberFormat(formatLocale(props.locale)).format(v);
const date = (v: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(v));
const name = ref(""),
  query = ref(""),
  appliedQuery = ref(""),
  filter = ref("active"),
  sortOrder = ref<FileSortOrder>("catalog"),
  composing = ref(false),
  searchComposing = ref(false),
  invalid = ref(false),
  discard = ref(false),
  renameInvalid = ref(false),
  renameComposing = ref(false);
const picker = ref<HTMLInputElement>(),
  search = ref<HTMLInputElement>();
const items = computed(() =>
  sortVisibleFiles(
    filterFiles(
      c.snapshot?.items ?? [],
      appliedQuery.value,
      filter.value === "trash",
    ),
    sortOrder.value,
  ),
);
const historyId = ref("");
const historyRestore = ref<HTMLButtonElement>();
watch(
  () => c.snapshot,
  () => {
    historyId.value = "";
  },
  { flush: "sync" },
);
const historyFiles = computed(() => {
  const snapshot = c.snapshot;
  if (!snapshot) return [];
  const names = new Map(snapshot.items.map((item) => [item.id, item.name]));
  // An unapplied publication can have a receipt but no catalog entry.
  return [...new Set(snapshot.receipts.map((r) => r.fileId))].map((id) => ({
    id,
    name: names.get(id),
  }));
});
const historyRecord = computed(() =>
  c.snapshot?.items.find((item) => item.id === historyId.value),
);
const historyRows = computed(() => {
  const rows = c.snapshot?.receipts ?? [];
  return historyId.value
    ? rows.filter((r) => r.fileId === historyId.value)
    : rows;
});
const locked = computed(
  () =>
    c.locked ||
    c.needsCatalogReload ||
    !!c.renameDraft ||
    !!c.plan ||
    !!c.initPlan ||
    !props.initialized,
);
const checkRenderedStage = computed(() => {
  const original = c.stageRecord;
  return () => c.checkStagedUpload(original);
});
const cancelRenderedFileWork = computed(() => {
  const original = c.stageRecord;
  return () => {
    if (c.stageRecord === original && !c.hasStageCancelReadback)
      return cancel();
  };
});
const checkRenderedStageCancellation = computed(() => {
  const original = c.stageRecord;
  return () => c.checkStageCancellation(original);
});
const selectedFileTooLarge = computed(
  () =>
    props.active &&
    props.canManage &&
    !!props.sessionStamp &&
    !c.stageRecord &&
    (c.selected?.size ?? 0) > MAX_FILE_BYTES,
);
const missingLocalFile = computed(() => invalid.value && !c.selected);
const invalidLocalName = computed(
  () =>
    invalid.value &&
    !!c.selected &&
    !selectedFileTooLarge.value &&
    !validFileName(name.value),
);
const renameName = computed({
  get: () => c.renameDraft?.name ?? "",
  set: (value: string) => {
    c.setRenameName(value);
    renameInvalid.value = false;
  },
});
// Validation/composition belongs to this exact local draft, never its successor.
watch(
  () => c.renameDraft,
  () => {
    renameInvalid.value = renameComposing.value = false;
  },
  { flush: "sync" },
);
const renameError = computed(() => {
  if (!c.renameDraft || c.plan) return "";
  if (c.error === "files_name_conflict") return text(c.error);
  return renameInvalid.value
    ? validFileName(renameName.value)
      ? t("renameUnchanged")
      : t("renameInvalid")
    : "";
});
// Presentation-only freshness feedback. The controller independently checks the
// complete authoritative source before preview and again before execution.
const renameFresh = computed(() => {
  const source = c.renameDraft?.item;
  return (
    !!source &&
    c.snapshot?.schema === 2 &&
    c.snapshot.observation === "current" &&
    c.snapshot.items.some(
      (item) =>
        item.id === source.id &&
        item.name === source.name &&
        item.bytes === source.bytes &&
        item.sha256 === source.sha256 &&
        item.revision === source.revision &&
        !item.trashed,
    )
  );
});
const operationLabels = {
  publish: "publish",
  trash: "moveTrash",
  restore: "restore",
  rename: "renamePreview",
} as const;
const historyLabels = {
  publish: "operationPublish",
  trash: "operationTrash",
  restore: "operationRestore",
  rename: "operationRename",
} as const;
const operationLabel = (operation: FileOperation, history = false) =>
  t((history ? historyLabels : operationLabels)[operation]);
let launch = "file-publish";
let focusGeneration = 0;
function focusLease() {
  return {
    generation: ++focusGeneration,
    stamp: props.sessionStamp,
    identity: props.identityVersion,
    focused: document.activeElement,
  };
}
function focusCurrent(lease: ReturnType<typeof focusLease>) {
  return (
    props.active &&
    c.active &&
    lease.generation === focusGeneration &&
    props.sessionStamp === lease.stamp &&
    props.identityVersion === lease.identity &&
    (document.activeElement === lease.focused ||
      document.activeElement === document.body)
  );
}
function focusTarget(...ids: string[]) {
  for (const id of ids) {
    const target = document.getElementById(id) as HTMLButtonElement | null;
    if (
      target &&
      !target.disabled &&
      !target.matches?.(":disabled") &&
      target.isConnected !== false &&
      target.getClientRects?.().length !== 0
    ) {
      target.focus();
      return;
    }
  }
}
const verifyPicker = ref<HTMLInputElement>();
const verifySource = ref<{
  item: FileItem;
  storeId: string;
  sessionStamp: string;
  identityVersion: number;
  mainVersion: number;
}>();
const verifyBusy = ref(false);
const verifyResult = ref<
  "" | "localCopyMatch" | "localCopyMismatch" | "localCopyUnavailable"
>("");
const verifyNotice = computed(() =>
  verifyBusy.value ? "localCopyChecking" : verifyResult.value || undefined,
);
function sameCopyRow(a: FileItem, b: FileItem) {
  return (
    !a.trashed &&
    !b.trashed &&
    a.id === b.id &&
    a.name === b.name &&
    a.revision === b.revision &&
    a.bytes === b.bytes &&
    a.sha256 === b.sha256
  );
}
const verificationAvailable = computed(
  () =>
    props.active &&
    props.canManage &&
    !!props.sessionStamp &&
    !locked.value &&
    c.snapshot?.observation === "current",
);
function verificationCurrent(source: NonNullable<typeof verifySource.value>) {
  return (
    verificationAvailable.value &&
    props.sessionStamp === source.sessionStamp &&
    props.identityVersion === source.identityVersion &&
    props.mainVersion === source.mainVersion &&
    c.snapshot?.storeId === source.storeId &&
    items.value.some((item) => sameCopyRow(item, source.item))
  );
}
function clearVerification() {
  verifySource.value = undefined;
  verifyResult.value = "";
  if (verifyPicker.value) verifyPicker.value.value = "";
}
watch(
  () => verifySource.value && verificationCurrent(verifySource.value),
  (current) => {
    if (current === false) clearVerification();
  },
  { flush: "sync" },
);
async function openVerification(item: FileItem) {
  if (
    !verificationAvailable.value ||
    verifyBusy.value ||
    item.trashed ||
    !c.snapshot
  )
    return;
  const lease = focusLease();
  verifySource.value = {
    item: { ...item },
    storeId: c.snapshot.storeId,
    sessionStamp: props.sessionStamp,
    identityVersion: props.identityVersion,
    mainVersion: props.mainVersion,
  };
  verifyResult.value = "";
  await nextTick();
  if (verifySource.value && focusCurrent(lease)) verifyPicker.value?.focus();
}
async function closeVerification() {
  const id = verifySource.value?.item.id;
  const lease = focusLease();
  clearVerification();
  await nextTick();
  if (id && focusCurrent(lease))
    focusTarget("file-verify-copy-" + id, "file-refresh");
}
async function verifyLocalCopy(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  const source = verifySource.value;
  if (
    input !== verifyPicker.value ||
    !file ||
    !source ||
    verifyBusy.value ||
    !verificationCurrent(source)
  )
    return;
  verifyResult.value = "";
  if (file.size !== source.item.bytes || file.size > MAX_FILE_BYTES) {
    verifyResult.value = "localCopyMismatch";
    return;
  }
  verifyBusy.value = true;
  let bytes: Uint8Array | undefined;
  const current = () =>
    verifySource.value === source && verificationCurrent(source);
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
    if (!current()) return;
    const matches =
      bytes.byteLength === source.item.bytes &&
      (await fileSHA256(bytes)) === source.item.sha256;
    if (current())
      verifyResult.value = matches ? "localCopyMatch" : "localCopyMismatch";
  } catch {
    if (current()) verifyResult.value = "localCopyUnavailable";
  } finally {
    bytes?.fill(0);
    // Browser read and Web Crypto cannot be interrupted here. Keep one slot
    // occupied until they settle, even if the user already dismissed the view.
    verifyBusy.value = false;
  }
}
async function cancelDownload() {
  if (!props.canManage || !c.canCancelDownload) return;
  const lease = focusLease();
  const owned =
    lease.focused === document.getElementById("file-cancel-download");
  const item = await c.cancelDownload();
  await nextTick();
  if (
    !item ||
    !owned ||
    !props.canManage ||
    locked.value ||
    !focusCurrent(lease)
  )
    return;
  const row = items.value.some(
    (i) => i.id === item.id && i.revision === item.revision,
  );
  focusTarget(
    row ? "file-download-" + item.id : "file-refresh",
    "file-refresh",
  );
}
async function retryDownload() {
  if (locked.value || !c.canRetryDownload) return;
  const lease = focusLease();
  const owned =
    lease.focused === document.getElementById("file-retry-download");
  const request = c.retryDownload();
  await nextTick();
  if (owned && props.canManage && c.pending && focusCurrent(lease)) {
    const status = document.getElementById("file-request-status");
    focusTarget("file-request-status");
    if (status && document.activeElement === status) lease.focused = status;
  }
  await request;
  await nextTick();
  if (owned && props.canManage && focusCurrent(lease)) {
    if (c.canRetryDownload && !locked.value)
      focusTarget("file-retry-download", "file-refresh");
    else focusTarget("file-refresh");
  }
}
watch(
  () => [props.active, props.sessionStamp, props.identityVersion] as const,
  () => {
    focusGeneration++;
    renameComposing.value = false;
    renameInvalid.value = false;
  },
  { flush: "sync" },
);
watch(
  () => [props.sessionStamp, props.identityVersion, props.recovery] as const,
  () => {
    const changed =
      c.sessionStamp !== props.sessionStamp ||
      c.identityVersion !== props.identityVersion;
    if (changed) {
      c.setAuthority(props.sessionStamp, props.identityVersion);
      name.value = query.value = appliedQuery.value = "";
      sortOrder.value = "catalog";
      discardRequest = null;
      discardLauncher = null;
      discardFocusGeneration++;
      discard.value = invalid.value = false;
      if (picker.value) picker.value.value = "";
    }
    c.restoreRecovery(props.recovery);
  },
  { immediate: true },
);
watch(
  () => props.mainVersion,
  (v) => c.setMainVersion(v),
  { immediate: true, flush: "sync" },
);
watch(
  () =>
    [
      props.active,
      props.canManage,
      props.initialized,
      props.externallyBlocked,
    ] as const,
  () => {
    c.configure(props.canManage, props.initialized, props.externallyBlocked);
    if (!props.active) {
      discardRequest = null;
      discardLauncher = null;
      discardFocusGeneration++;
      discard.value = false;
    }
    c.setActive(props.active);
    if (props.active && props.canManage && props.initialized) void c.load();
  },
  { immediate: true, flush: "sync" },
);
watch(name, (v) => {
  if (!c.renameDraft && !c.stageRecord && !c.plan && !c.unknown) {
    c.name = v;
    emit("dirty", c.dirty);
  }
});
watch(query, (v) => {
  if (!searchComposing.value) appliedQuery.value = v;
});
watch(
  () => c.selected,
  (selected) => {
    if (!selected && picker.value) picker.value.value = "";
    if (!selected && !c.name) name.value = "";
  },
);
onUnmounted(() => {
  focusGeneration++;
  discardFocusGeneration++;
  discardLauncher = null;
  clearVerification();
  c.dispose();
});
function choose(event: Event) {
  const f = (event.target as HTMLInputElement).files?.[0];
  if (!f || locked.value || c.stageRecord) return;
  name.value = f.name;
  c.select(f, name.value);
  invalid.value = false;
}
async function upload() {
  if (composing.value || locked.value || c.stageRecord) return;
  invalid.value =
    !c.selected ||
    c.selected.size > MAX_FILE_BYTES ||
    !validFileName(name.value);
  if (invalid.value) {
    const lease = focusLease();
    const control =
      missingLocalFile.value || selectedFileTooLarge.value
        ? "file-picker"
        : "file-name";
    await nextTick();
    if (
      props.canManage &&
      !locked.value &&
      !c.stageRecord &&
      focusCurrent(lease)
    )
      document.getElementById(control)?.focus();
    return;
  }
  c.name = name.value;
  await c.stage();
}
async function startRename(item: FileItem) {
  if (locked.value || c.dirty || item.trashed || c.snapshot?.schema !== 2)
    return;
  c.startRename(item);
  if (!c.renameDraft || c.renameDraft.item.id !== item.id) return;
  renameInvalid.value = renameComposing.value = false;
  const lease = focusLease();
  await nextTick();
  if (focusCurrent(lease) && c.renameDraft) focusTarget("file-rename-name");
}
async function previewRename(event?: Event & { isComposing?: boolean }) {
  if (
    renameComposing.value ||
    event?.isComposing ||
    c.locked ||
    c.plan ||
    !c.renameDraft ||
    !renameFresh.value
  )
    return;
  const lease = focusLease();
  renameInvalid.value =
    !validFileName(renameName.value) ||
    renameName.value === c.renameDraft.item.name;
  if (renameInvalid.value) {
    await nextTick();
    if (focusCurrent(lease)) focusTarget("file-rename-name");
    return;
  }
  launch = "file-rename-name";
  await c.previewRename();
  await nextTick();
  if (focusCurrent(lease) && c.plan) focusTarget("file-review");
}
async function cancelRename() {
  if (!c.canDiscardRename || !c.renameDraft) return;
  const id = c.renameDraft.item.id;
  const lease = focusLease();
  c.discardRename();
  renameInvalid.value = renameComposing.value = false;
  await nextTick();
  if (focusCurrent(lease)) focusTarget("file-rename-" + id, "file-refresh");
}
function renameKeydown(event: KeyboardEvent) {
  if (renameComposing.value || event.isComposing || event.keyCode === 229) {
    if (event.key === "Enter") event.preventDefault();
    return;
  }
  if (event.key === "Escape") {
    event.preventDefault();
    void cancelRename();
  }
}
async function approve() {
  if (renameComposing.value || composing.value) return;
  const plan = c.plan;
  const fromHistory =
    launch === "file-history-restore" && plan?.operation === "restore";
  const owner = props.ownerStamp;
  const lease = focusLease();
  const review = document.getElementById("file-review");
  const owned =
    !!review && (lease.focused === review || review.contains(lease.focused));
  await c.approve();
  // A successful receipt alone is not a fresh catalog. Keep this file
  // selected only when the ordinary post-commit read contains both.
  const observed = c.snapshot;
  if (
    fromHistory &&
    plan &&
    props.active &&
    props.canManage &&
    owner === props.ownerStamp &&
    lease.stamp === props.sessionStamp &&
    lease.identity === props.identityVersion &&
    !historyId.value &&
    !locked.value &&
    !c.error &&
    c.notice === "committed" &&
    observed?.observation === "current" &&
    observed.storeId === plan.storeId &&
    observed.receipts.some(
      (row) =>
        row.planId === plan.id &&
        row.planDigest === plan.digest &&
        row.fileId === plan.after.id &&
        row.status === "committed",
    ) &&
    observed.items.some((row) => sameCopyRow(row, plan.after))
  )
    historyId.value = plan.after.id;
  await nextTick();
  if (
    plan?.operation !== "rename" ||
    !owned ||
    !focusCurrent(lease) ||
    c.pending ||
    c.unknown ||
    c.recovery ||
    c.plan
  )
    return;
  if (c.renameDraft) focusTarget("file-rename-name", "file-refresh");
  else if (c.notice === "committed" || c.notice === "not_applied")
    focusTarget(
      ...(c.error
        ? ["file-refresh"]
        : ["file-rename-" + plan.after.id, "file-refresh"]),
    );
}
// Receipts identify the file, never the version to restore. Only the
// current recycled row is eligible for the ordinary approval workflow.
async function previewHistoryRestore(event: Event) {
  const item = historyRecord.value;
  if (
    !historyRestore.value ||
    event.currentTarget !== historyRestore.value ||
    historyRestore.value.value !== item?.id ||
    !item?.trashed ||
    !props.active ||
    !props.canManage ||
    !props.sessionStamp ||
    c.snapshot?.observation !== "current" ||
    locked.value ||
    c.dirty
  )
    return;
  await preview(item, "file-history-restore");
}
async function preview(item?: FileItem, from?: string) {
  if (composing.value) return;
  launch = from ?? (item ? "file-action-" + item.id : "file-publish");
  const stamp = props.sessionStamp;
  if (item) {
    if (c.dirty) return;
    await (item.trashed ? c.previewRestore(item) : c.previewTrash(item));
  } else await c.previewPublish();
  await nextTick();
  if (props.active && props.sessionStamp === stamp && c.plan)
    document.getElementById("file-review")?.focus();
}
async function initialize() {
  launch = "file-initialize";
  const stamp = props.sessionStamp;
  await c.initializePreview(props.mainVersion);
  await nextTick();
  if (props.active && props.sessionStamp === stamp && c.initPlan)
    document.getElementById("file-init-review")?.focus();
}
async function cancel() {
  const lease = focusLease();
  const renaming = c.plan?.operation === "rename";
  const review = document.getElementById(
    c.initPlan ? "file-init-review" : "file-review",
  );
  const focused = document.activeElement;
  const restore = !!review && (focused === review || review.contains(focused));
  await c.cancel();
  await nextTick();
  if (restore && focusCurrent(lease))
    focusTarget(
      renaming ? "file-rename-name" : launch,
      "file-upload",
      "file-refresh",
    );
}
async function discardDraft() {
  if (c.pending || c.stageRecord || c.unknown || c.plan || c.initPlan) return;
  const stamp = props.sessionStamp,
    identity = props.identityVersion;
  const generation = ++discardFocusGeneration;
  const focused = document.activeElement;
  discardLauncher = null;
  const renameId = c.renameDraft?.item.id;
  if (c.renameDraft) {
    if (!c.canDiscardRename) return;
    c.discardRename();
  }
  c.selected = null;
  c.name = "";
  name.value = "";
  discard.value = invalid.value = false;
  if (picker.value) picker.value.value = "";
  emit("dirty", false);
  const request = discardRequest;
  discardRequest = null;
  if (request !== null) emit("discard-result", "discard", request);
  await nextTick();
  if (
    props.active &&
    c.active &&
    props.sessionStamp === stamp &&
    props.identityVersion === identity &&
    generation === discardFocusGeneration &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  )
    if (renameId) focusTarget("file-rename-" + renameId, "file-refresh");
    else picker.value?.focus();
}
function clearSearch() {
  query.value = appliedQuery.value = "";
  searchComposing.value = false;
  search.value?.focus();
}
function searchEnd() {
  searchComposing.value = false;
  appliedQuery.value = query.value;
}
function requestDiscard(id: number | null): boolean {
  discardFocusGeneration++;
  if (id === null) {
    discardLauncher = null;
    discardRequest = null;
    discard.value = false;
    return false;
  }
  if (
    !props.active ||
    !c.dirty ||
    c.pending ||
    c.stageRecord ||
    c.plan ||
    c.initPlan ||
    c.unknown ||
    (c.renameDraft && !c.canDiscardRename)
  )
    return false;
  discardRequest = id;
  const generation = discardFocusGeneration;
  const focused = document.activeElement;
  discardLauncher = focused as HTMLElement | null;
  discard.value = true;
  const stamp = props.sessionStamp,
    identity = props.identityVersion;
  void nextTick(() => {
    if (
      props.active &&
      props.sessionStamp === stamp &&
      props.identityVersion === identity &&
      discardRequest === id &&
      generation === discardFocusGeneration &&
      (document.activeElement === focused ||
        document.activeElement === document.body)
    )
      document.getElementById("file-discard-keep")?.focus();
  });
  return true;
}
async function keepDraft() {
  const request = discardRequest,
    launcher = discardLauncher;
  const stamp = props.sessionStamp,
    identity = props.identityVersion;
  const generation = ++discardFocusGeneration;
  const focused = document.activeElement;
  const owned =
    focused === document.getElementById("file-discard-keep") ||
    focused === document.getElementById("file-discard-confirm");
  discardRequest = null;
  discardLauncher = null;
  discard.value = false;
  if (request !== null) emit("discard-result", "keep", request);
  await nextTick();
  if (
    owned &&
    props.active &&
    c.active &&
    props.sessionStamp === stamp &&
    props.identityVersion === identity &&
    generation === discardFocusGeneration &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  ) {
    const target =
      launcher?.isConnected !== false &&
      launcher?.getClientRects?.().length !== 0
        ? launcher
        : null;
    (
      target ??
      document.getElementById("file-discard") ??
      picker.value
    )?.focus();
  }
}
defineExpose({ c, name, query, requestDiscard });
</script>
<template>
  <section class="file-browser" aria-labelledby="file-title" :lang="locale">
    <h2 id="file-title">{{ t("title") }}</h2>
    <p>{{ t("scope") }}</p>
    <FileBrowserDAVPane
      :key="identityVersion"
      :active="active"
      :authorized="canManage"
      :session="sessionStamp"
      :owner="ownerStamp"
      :blocked="externallyBlocked"
      :locale="locale"
    />
    <p v-if="!canManage" role="status">{{ t("forbidden") }}</p>
    <p v-if="externallyBlocked || c.snapshot?.blocked" role="alert">
      {{ t("blocked") }}
    </p>
    <p v-if="c.snapshot?.observation === 'last_verified'" role="status">
      {{ t("lastVerified") }}
    </p>
    <p
      v-if="
        canManage &&
        c.awaitingCommittedCatalog &&
        !c.pending &&
        !c.snapshot?.blocked
      "
      id="file-catalog-pending"
      role="status"
    >
      {{ t("catalogAwaitRefresh") }}
    </p>
    <div v-if="c.unknown || c.recovery" role="status" aria-live="polite">
      <p>{{ t("unknown") }}</p>
      <button
        id="file-check"
        type="button"
        :disabled="c.pending || !active || !canManage"
        @click="
          c.recovery?.kind === 'initialize'
            ? c.initializeCheckReceipt()
            : c.checkReceipt()
        "
      >
        {{ t("check") }}
      </button>
    </div>
    <p
      v-if="c.error && !(c.error === 'files_name_conflict' && renameError)"
      id="file-workflow-error"
      role="alert"
    >
      {{ text(c.error) }}
    </p>
    <div v-if="c.canRetryDownload && !locked">
      <bdi id="file-retry-download-name" class="technical-wrap">{{
        c.retryDownloadName
      }}</bdi>
      <button
        id="file-retry-download"
        type="button"
        aria-describedby="file-workflow-error file-retry-download-name"
        @click="retryDownload"
      >
        {{ t("retryDownload") }}
      </button>
    </div>
    <p v-if="c.notice" role="status">
      {{
        c.notice === "initialized" ? t("initAwaitCapability") : text(c.notice)
      }}
    </p>
    <p v-if="c.pending" id="file-request-status" role="status" tabindex="-1">
      {{
        c.phase === "uploading"
          ? t("uploading")
          : c.phase === "loading"
            ? t("loading")
            : c.downloadProgress
              ? c.downloadProgress.stage === "waiting"
                ? t("downloadWaiting")
                : c.downloadProgress.stage === "receiving"
                  ? t("downloadReceiving")
                  : t("downloadVerifying")
              : c.downloadStopping
                ? t("downloadStopping")
                : t("pending")
      }}
    </p>
    <div v-if="c.pending && c.downloadProgress" class="file-download-progress">
      <progress
        v-if="c.downloadProgress.total > 0"
        id="file-download-bytes"
        aria-labelledby="file-request-status"
        aria-describedby="file-download-count"
        :max="c.downloadProgress.total"
        :value="
          c.downloadProgress.stage === 'waiting'
            ? undefined
            : c.downloadProgress.received
        "
      ></progress>
      <p id="file-download-count" class="muted">
        {{ t("size") }}: {{ number(c.downloadProgress.received) }} /
        {{ number(c.downloadProgress.total) }}
      </p>
    </div>
    <button
      v-if="c.canCancelDownload || c.downloadStopping"
      id="file-cancel-download"
      type="button"
      :aria-disabled="c.downloadStopping"
      aria-describedby="file-request-status"
      @click="cancelDownload"
    >
      {{ t("cancelDownload") }}
    </button>
    <p id="file-limits" class="muted" data-orb-avoid>{{ t("limits") }}</p>
    <button
      v-if="!initialized && c.pending"
      id="file-cancel"
      type="button"
      :disabled="!active || !canManage || c.cancelling"
      @click="cancel"
    >
      {{ t("cancel") }}
    </button>
    <template v-if="!initialized">
      <p>{{ t("uninitialized") }}</p>
      <button
        id="file-initialize"
        type="button"
        :disabled="c.locked || !!c.initPlan"
        @click="initialize"
      >
        {{ t("initialize") }}
      </button>
    </template>
    <template v-else>
      <div class="fields">
        <label for="file-filter"
          >{{ t("state")
          }}<select id="file-filter" v-model="filter">
            <option value="active">{{ t("active") }}</option>
            <option value="trash">{{ t("trash") }}</option>
          </select></label
        >
        <label for="file-search"
          >{{ t("search")
          }}<input
            id="file-search"
            ref="search"
            v-model="query"
            type="search"
            aria-describedby="file-search-help"
            @compositionstart="searchComposing = true"
            @compositionend="searchEnd"
        /></label>
        <label for="file-sort">
          {{ t("sort") }}
          <select id="file-sort" v-model="sortOrder">
            <option value="catalog">{{ t("sortCatalog") }}</option>
            <option value="name">{{ t("sortName") }}</option>
            <option value="largest">{{ t("sortLargest") }}</option>
            <option value="smallest">{{ t("sortSmallest") }}</option>
          </select>
        </label>
      </div>
      <button
        v-if="query"
        id="file-search-clear"
        type="button"
        @click="clearSearch"
      >
        {{ t("clear") }}
      </button>
      <p id="file-search-help" class="muted">{{ t("searchHelp") }}</p>
      <button
        id="file-refresh"
        type="button"
        :disabled="c.pending || !active || !canManage"
        @click="c.load()"
      >
        {{ t("refresh") }}
      </button>
      <p v-if="c.snapshot && !items.length && !c.pending" role="status">
        {{
          appliedQuery
            ? t("noMatches")
            : filter === "trash"
              ? t("emptyTrash")
              : t("empty")
        }}
      </p>
      <div class="table-scroll" tabindex="0" :aria-label="t('title')">
        <table>
          <thead>
            <tr>
              <th
                scope="col"
                :aria-sort="sortOrder === 'name' ? 'ascending' : undefined"
              >
                {{ t("name") }}
              </th>
              <th
                scope="col"
                :aria-sort="
                  sortOrder === 'largest'
                    ? 'descending'
                    : sortOrder === 'smallest'
                      ? 'ascending'
                      : undefined
                "
              >
                {{ t("size") }}
              </th>
              <th scope="col">{{ t("state") }}</th>
              <th scope="col">{{ t("actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in items" :key="item.id">
              <th scope="row" class="technical-wrap">{{ item.name }}</th>
              <td>{{ number(item.bytes) }}</td>
              <td>{{ item.trashed ? t("trash") : t("active") }}</td>
              <td>
                <button
                  v-if="!item.trashed"
                  type="button"
                  :id="'file-download-' + item.id"
                  :disabled="locked"
                  @click="c.download(item)"
                >
                  {{ t("download") }}
                </button>
                <button
                  v-if="!item.trashed && verificationAvailable"
                  :id="'file-verify-copy-' + item.id"
                  type="button"
                  :disabled="verifyBusy"
                  @click="openVerification(item)"
                >
                  {{ t("localCopyAction") }}
                </button>
                <button
                  v-if="!item.trashed && c.snapshot?.schema === 2"
                  :id="'file-rename-' + item.id"
                  type="button"
                  :disabled="
                    locked || c.dirty || c.snapshot?.observation !== 'current'
                  "
                  @click="startRename(item)"
                >
                  {{ t("rename") }}
                </button>
                <button
                  :id="'file-action-' + item.id"
                  type="button"
                  :disabled="locked || c.dirty"
                  @click="preview(item)"
                >
                  {{ item.trashed ? t("restore") : t("moveTrash") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <section
      v-if="verifySource"
      class="surface"
      aria-labelledby="file-local-copy-heading"
      data-orb-avoid
    >
      <h3 id="file-local-copy-heading">{{ t("localCopyAction") }}</h3>
      <p class="technical-wrap">
        <bdi>{{ verifySource.item.name }}</bdi>
      </p>
      <p id="file-local-copy-help" class="caption">{{ t("localCopyHelp") }}</p>
      <label for="file-local-copy">{{ t("localCopyChoose") }}</label>
      <input
        id="file-local-copy"
        ref="verifyPicker"
        type="file"
        :disabled="verifyBusy"
        aria-describedby="file-local-copy-help"
        @change="verifyLocalCopy"
      />
      <p v-if="verifyNotice" id="file-local-copy-result" role="status">
        {{ t(verifyNotice) }}
      </p>
      <button type="button" @click="closeVerification">
        {{ t("cancel") }}
      </button>
    </section>
    <form
      v-if="c.renameDraft && !c.plan"
      id="file-rename-form"
      class="surface"
      novalidate
      :aria-label="t('rename')"
      :aria-busy="c.pending"
      @submit.prevent="previewRename"
      @compositionstart="renameComposing = true"
      @compositionend="renameComposing = false"
    >
      <h3>{{ t("rename") }}</h3>
      <p class="technical-wrap">
        {{ t("before") }}: {{ c.renameDraft.item.name }}
      </p>
      <fieldset :disabled="c.locked">
        <label for="file-rename-name"
          >{{ t("renameName") }}
          <input
            id="file-rename-name"
            v-model="renameName"
            :aria-invalid="!!renameError"
            :aria-describedby="
              renameError
                ? 'file-rename-help file-rename-rules file-rename-error'
                : 'file-rename-help file-rename-rules'
            "
            autocomplete="off"
            @keydown="renameKeydown"
          />
        </label>
        <p id="file-rename-help" class="muted" data-orb-avoid>
          {{ t("renameHelp") }}
        </p>
        <p id="file-rename-rules" class="muted">{{ t("nameHelp") }}</p>
        <p v-if="renameError" id="file-rename-error" role="alert">
          {{ renameError }}
        </p>
        <p v-if="!renameFresh" role="alert" data-orb-avoid>
          {{ t("renameStale") }}
        </p>
        <p data-orb-avoid>{{ t("renameFormat") }}</p>
        <p data-orb-avoid>{{ t("renameTransfer") }}</p>
      </fieldset>
      <div class="actions">
        <button
          id="file-rename-preview"
          type="submit"
          :disabled="c.locked || renameComposing || !renameFresh"
        >
          {{ t("renamePreview") }}
        </button>
        <button
          id="file-rename-cancel"
          type="button"
          :disabled="!c.canDiscardRename"
          @click="cancelRename"
        >
          {{ t("cancel") }}
        </button>
      </div>
    </form>
    <ApprovalReview
      v-if="c.initPlan"
      review-id="file-init-review"
      :locale="locale"
      :busy="c.pending"
      :uncertain="false"
      :expires="c.initPlan.expiresAt"
      :version="c.initPlan.version"
      :identity-version="c.initPlan.identityVersion"
      @cancel="cancel"
      @execute="c.initializeApprove()"
      ><template #impact
        ><p data-orb-avoid>{{ t("initImpact") }}</p></template
      ><template #diff
        ><p>{{ t("initialize") }} · {{ c.initPlan.storeId }}</p>
        <p class="technical-wrap">
          {{ t("sha") }}: {{ c.initPlan.digest }}
        </p></template
      ></ApprovalReview
    >
    <ApprovalReview
      v-if="c.plan"
      review-id="file-review"
      :locale="locale"
      :busy="c.pending"
      :uncertain="false"
      :expires="c.plan.expiresAt"
      :version="c.plan.version"
      :identity-version="c.plan.identityVersion"
      @cancel="cancel"
      @execute="approve"
      @compositionstart="renameComposing = true"
      @compositionend="renameComposing = false"
    >
      <template #impact
        ><p>
          {{ operationLabel(c.plan.operation) }}
        </p>
        <p v-if="c.plan.operation === 'restore'" class="technical-wrap">
          {{ t("historyFile") }}:
          <code id="file-restore-id">{{ c.plan.after.id }}</code>
        </p>
        <template v-if="c.plan.operation === 'rename'">
          <p v-if="!renameFresh" role="alert" data-orb-avoid>
            {{ t("renameStale") }}
          </p>
          <p data-orb-avoid>{{ t("renameHelp") }}</p>
          <p data-orb-avoid>{{ t("renameFormat") }}</p>
          <p data-orb-avoid>{{ t("renameTransfer") }}</p>
        </template>
        <p v-else-if="c.plan.operation !== 'publish'" data-orb-avoid>
          {{ t("retained") }}
        </p></template
      >
      <template #diff
        ><div
          v-for="(item, index) in [c.plan.before, c.plan.after]"
          :key="index"
        >
          <h3>{{ index === 0 ? t("before") : t("after") }}</h3>
          <dl v-if="item">
            <dt>{{ t("name") }}</dt>
            <dd class="technical-wrap">{{ item.name }}</dd>
            <dt>{{ t("size") }}</dt>
            <dd>{{ number(item.bytes) }}</dd>
            <dt>{{ t("sha") }}</dt>
            <dd class="technical-wrap">
              <code>{{ item.sha256 }}</code>
            </dd>
            <dt>{{ t("revision") }}</dt>
            <dd>{{ number(item.revision) }}</dd>
            <dt>{{ t("state") }}</dt>
            <dd>{{ item.trashed ? t("trash") : t("active") }}</dd>
          </dl>
          <p v-else>∅</p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("historyHelp") }}</p></template
      >
    </ApprovalReview>
    <section v-if="initialized" class="surface" :aria-label="t('upload')">
      <h3>{{ t("upload") }}</h3>
      <p v-if="c.stageRecord" id="file-stage-status" role="status">
        {{
          t(
            c.stageRecord.status === "ready"
              ? "staged"
              : c.stageRecord.status === "discarding"
                ? "discarding"
                : c.uploadUnconfirmed
                  ? "stageUnconfirmed"
                  : "reserved",
          )
        }}
        · {{ t("expires") }}: {{ date(c.stageRecord.expiresAt) }}
      </p>
      <dl v-if="c.stageRecord">
        <dt>{{ t("name") }}</dt>
        <dd class="technical-wrap">{{ c.stageRecord.name }}</dd>
        <dt>{{ t("size") }}</dt>
        <dd>{{ number(c.stageRecord.bytes) }}</dd>
        <template v-if="c.stageRecord.sha256"
          ><dt>{{ t("sha") }}</dt>
          <dd class="technical-wrap">
            <code>{{ c.stageRecord.sha256 }}</code>
          </dd></template
        >
      </dl>
      <form
        novalidate
        @submit.prevent="upload"
        @compositionstart="composing = true"
        @compositionend="composing = false"
      >
        <fieldset :disabled="locked || !!c.stageRecord">
          <label for="file-picker"
            >{{ t("select")
            }}<input
              id="file-picker"
              ref="picker"
              type="file"
              :aria-invalid="missingLocalFile || selectedFileTooLarge"
              :aria-describedby="
                selectedFileTooLarge
                  ? 'file-limits file-local-size-error'
                  : missingLocalFile
                    ? 'file-limits file-invalid'
                    : 'file-limits'
              "
              @change="choose" /></label
          ><label for="file-name"
            >{{ t("name")
            }}<input
              id="file-name"
              v-model="name"
              :aria-invalid="invalidLocalName"
              :aria-describedby="
                invalidLocalName
                  ? 'file-name-help file-invalid'
                  : 'file-name-help'
              "
          /></label>
          <p id="file-name-help" class="muted">{{ t("nameHelp") }}</p>
          <p
            v-if="selectedFileTooLarge"
            id="file-local-size-error"
            role="alert"
          >
            {{ t("localSelectionTooLarge") }}
          </p>
          <p
            v-if="missingLocalFile || invalidLocalName"
            id="file-invalid"
            role="alert"
          >
            {{ t("files_invalid") }}
          </p>
          <p v-if="c.selected">
            {{ t("size") }}: {{ number(c.selected.size) }}
          </p>
          <button
            id="file-upload"
            type="submit"
            :disabled="!c.selected || composing"
          >
            {{ t("upload") }}
          </button>
        </fieldset>
      </form>
      <button
        v-if="c.uploadUnconfirmed"
        id="file-check-stage"
        type="button"
        :disabled="!c.canCheckStagedUpload"
        aria-describedby="file-stage-status"
        :onClick="checkRenderedStage"
      >
        {{ t("checkStage") }}
      </button>
      <button
        v-if="c.hasStageCancelReadback"
        id="file-check-stage-cancel"
        type="button"
        :disabled="!c.canCheckStageCancellation"
        aria-describedby="file-stage-status"
        :onClick="checkRenderedStageCancellation"
      >
        {{ t("checkStageCancellation") }}
      </button>
      <button
        v-if="c.stageRecord?.status === 'ready' && !c.plan"
        id="file-publish"
        type="button"
        :disabled="locked"
        @click="preview()"
      >
        {{ t("publish") }}
      </button>
      <button
        v-if="(c.stageRecord || c.pending) && !c.hasStageCancelReadback"
        id="file-cancel"
        type="button"
        :disabled="!active || !canManage || c.cancelling"
        :onClick="cancelRenderedFileWork"
      >
        {{ t("cancel") }}
      </button>
      <button
        v-if="
          (c.selected || c.renameDraft) &&
          !c.stageRecord &&
          !c.pending &&
          !c.unknown &&
          !c.plan
        "
        id="file-discard"
        type="button"
        @click="discard = true"
      >
        {{ c.renameDraft ? t("renameDiscard") : t("discard") }}
      </button>
      <div
        v-if="discard"
        role="group"
        :aria-label="c.renameDraft ? t('renameDiscard') : t('discard')"
      >
        <p>{{ c.renameDraft ? t("renameDiscardAsk") : t("discardAsk") }}</p>
        <button id="file-discard-keep" type="button" @click="keepDraft">
          {{ t("keep") }}</button
        ><button id="file-discard-confirm" type="button" @click="discardDraft">
          {{ c.renameDraft ? t("renameDiscard") : t("discard") }}
        </button>
      </div>
    </section>
    <details v-if="c.snapshot?.receipts.length">
      <summary>{{ t("history") }}</summary>
      <p>{{ t("historyHelp") }}</p>
      <label for="file-history-filter">{{ t("historyFile") }}</label>
      <select
        id="file-history-filter"
        v-model="historyId"
        :disabled="c.pending || c.plan?.operation === 'restore'"
      >
        <option value="">{{ t("historyAll") }}</option>
        <option v-for="file in historyFiles" :key="file.id" :value="file.id">
          {{ file.name ?? t("historyAbsent") }} · {{ file.id }}
        </option>
      </select>
      <section v-if="historyId" aria-live="polite" class="technical-wrap">
        <p>
          {{ t("historyFile") }}: <code>{{ historyId }}</code> ·
          {{ number(historyRows.length) }}
        </p>
        <p v-if="c.snapshot.observation === 'last_verified'">
          {{ t("lastVerified") }}
        </p>
        <dl v-if="historyRecord">
          <dt>{{ t("name") }}</dt>
          <dd>{{ historyRecord.name }}</dd>
          <dt>{{ t("state") }}</dt>
          <dd>{{ t(historyRecord.trashed ? "trash" : "active") }}</dd>
          <dt>{{ t("revision") }}</dt>
          <dd id="file-history-revision">
            {{ number(historyRecord.revision) }}
          </dd>
          <dt>{{ t("size") }}</dt>
          <dd>{{ number(historyRecord.bytes) }}</dd>
          <dt>{{ t("sha") }}</dt>
          <dd>
            <code>{{ historyRecord.sha256 }}</code>
          </dd>
        </dl>
        <p v-else>{{ t("historyAbsent") }}</p>
        <button
          v-if="historyRecord?.trashed && c.snapshot.observation === 'current'"
          :key="historyRecord.id"
          ref="historyRestore"
          id="file-history-restore"
          type="button"
          :value="historyRecord.id"
          :disabled="locked || c.dirty"
          @click="previewHistoryRestore"
        >
          {{ t("restore") }} · <bdi>{{ historyRecord.name }}</bdi>
        </button>
      </section>
      <p
        v-if="historyRows.some((receipt) => receipt.operation === 'rename')"
        data-orb-avoid
      >
        {{ t("renameFormat") }}
      </p>
      <div class="table-scroll" tabindex="0" :aria-label="t('history')">
        <table>
          <thead>
            <tr>
              <th scope="col">{{ t("name") }}</th>
              <th scope="col">{{ t("state") }}</th>
              <th scope="col">{{ t("historyOperation") }}</th>
              <th scope="col">{{ t("recordedAt") }}</th>
              <th scope="col">{{ t("planDigest") }}</th>
              <th scope="col">{{ t("receiptIdentity") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="receipt in historyRows" :key="receipt.id">
              <th scope="row" class="technical-wrap">
                <template
                  v-if="receipt.operation === 'rename' && receipt.before"
                  >{{ receipt.before.name }} → </template
                >{{ receipt.after.name }}
              </th>
              <td>{{ text(receipt.status) }}</td>
              <td>
                {{ operationLabel(receipt.operation, true) }}
              </td>
              <td>
                <time :datetime="receipt.recordedAt">{{
                  date(receipt.recordedAt)
                }}</time>
              </td>
              <td class="technical-wrap">
                <code class="technical-wrap">{{ receipt.planDigest }}</code>
              </td>
              <td class="technical-wrap">
                <details>
                  <summary>{{ t("receiptIdentity") }}</summary>
                  <dl>
                    <dt>{{ t("historyFile") }}</dt>
                    <dd>
                      <code>{{ receipt.fileId }}</code>
                    </dd>
                    <dt>{{ t("revision") }} · {{ t("after") }}</dt>
                    <dd>{{ number(receipt.after.revision) }}</dd>
                    <dt>{{ t("sha") }}</dt>
                    <dd>
                      <code>{{ receipt.after.sha256 }}</code>
                    </dd>
                    <dt>{{ t("receiptId") }}</dt>
                    <dd>
                      <code class="technical-wrap">{{ receipt.id }}</code>
                    </dd>
                    <dt>{{ t("planId") }}</dt>
                    <dd>
                      <code class="technical-wrap">{{ receipt.planId }}</code>
                    </dd>
                  </dl>
                </details>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  </section>
</template>
<style scoped>
.file-browser {
  min-width: 0;
}
#file-history-filter {
  max-width: 100%;
}
</style>
