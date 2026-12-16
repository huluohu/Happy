<script setup lang="ts">
import {
  computed,
  reactive,
  ref,
  shallowRef,
  watch,
  onMounted,
  onUnmounted,
  nextTick,
} from "vue";
import {
  api,
  APIError,
  authenticationTransaction,
  type State,
  type Job,
} from "./api";
import { SessionReadGate } from "./session-read-gate";
import { PreviewGate } from "./request-gate";
import {
  validateFileRecord,
  type FileItem,
  type FileSnapshot,
} from "./file-browser-model";
import {
  dlnaForm,
  dlnaDetachedReceipt,
  dlnaCopy,
  dlnaField,
  dlnaPayload,
  decodeDLNAState,
  decodeDLNAReview,
  decodeDLNAFolder,
  DLNA_FOLDER_MAX,
  DLNA_FOLDER_MAX_BYTES,
  type DLNAFolderView,
  dlnaReceiptJob,
  dlnaContextSame,
  dlnaGuessMIME,
  dlnaMediaCategory,
  dlnaSavedSourceFreshness,
  type DLNASelection,
  type DLNAMediaCategory,
  restoreDLNARecovery,
  dlnaEvidenceKey,
  dlnaEvidenceSame,
  DLNA_MIMES,
  type DLNAReview,
  type DLNAReceipt,
  type DLNARecovery,
  type DLNAContext,
  type DLNAService,
  type DLNAState,
  type DLNAEvidenceKey,
} from "./dlna-model";
import { dlnaMessages, type DLNAMessageKey } from "./dlna-locales";
import type { Locale } from "./preferences";
import ApprovalReview from "./ApprovalReview.vue";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  enrolled: boolean;
  canConfigureLAN: boolean;
  readStatus: string;
  recovery: DLNARecovery | null;
  currentContext: () => DLNAContext;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  receipts: [DLNAEvidenceKey[]];
  settled: [DLNAEvidenceKey, Job];
  recovery: [DLNARecovery];
  refresh: [];
  unauthorized: [];
  "open-files": [];
  dirty: [boolean];
}>();
const t = (key: DLNAMessageKey) => dlnaMessages[props.locale][key];
const maxSelected = 8;
const folderView = ref<DLNAFolderView | null>(null);
const pickedFolder = ref<DLNAFolderView | null>(null);
const folderLoading = ref(false);
const folderError = ref(false);
let folderRead = 0;
let folderBrowseTarget: string | null = null;

const draft = reactive(dlnaForm());
if (typeof crypto.randomUUID === "function")
  draft.deviceId = crypto.randomUUID();
let baseline = JSON.stringify(draft),
  alive = true,
  generation = 0,
  readGeneration = 0,
  previewContext: DLNAContext | null = null,
  key = "",
  launcher = "dlna-prepare";
const mountedContext = { ...props.currentContext() };
const restored = restoreDLNARecovery(props.recovery),
  evidence = ref<DLNAReceipt[]>(
    restored?.filter((r) => r.ownerStamp === mountedContext.owner) ?? [],
  ),
  recoveryInvalid = ref(
    restored === null ||
      restored.some((r) => r.ownerStamp !== mountedContext.owner),
  );
const data = ref<DLNAState | null>(null),
  items = ref<FileItem[]>([]),
  catalogCurrent = ref(false),
  loaded = ref<DLNAService | null>(null),
  plan = ref<DLNAReview | null>(null),
  receipt = ref<DLNAReceipt | null>(evidence.value[0] ?? null),
  result = ref<Job | null>(null);
const folderSelected = computed(() => draft.selected[0]?.folderId);
const sourceItems = computed(() =>
  folderSelected.value
    ? pickedFolder.value?.current.id === folderSelected.value
      ? pickedFolder.value.items
      : []
    : items.value,
);
// A refresh can replace a stored share without changing its name or files.
const sameFolderShare = computed(() => {
  const saved = loaded.value;
  const now = data.value?.services.find((s) => s.name === draft.name);
  if (!saved) return !now;
  return samePolicy(now, saved);
});
function samePolicy(now: DLNAService | undefined, saved: DLNAService) {
  return (
    !!now &&
    now.name === saved.name &&
    now.revision === saved.revision &&
    now.digest === saved.digest &&
    now.enabled === saved.enabled &&
    now.runtime === saved.runtime
  );
}
function matchesFolderMember(observed: DLNAFolderView, s: DraftSource) {
  return (
    s.folderId === observed.current.id &&
    observed.items.some(
      (i) =>
        i.id === s.id &&
        !i.trashed &&
        i.revision === s.revision &&
        i.sha256 === s.sha256 &&
        i.name === s.title &&
        dlnaGuessMIME(i.name) === s.mime,
    )
  );
}
function sameFolderMembers(observed: DLNAFolderView) {
  return draft.selected.every((s) => matchesFolderMember(observed, s));
}
// Refresh updates the module version used for preview, not the policy
// originally loaded into a flat or whole-folder draft.
const shareConflict = computed(
  () => !!(loaded.value || draft.folderScope) && !sameFolderShare.value,
);
const sourceCurrent = computed(() => {
  if (shareConflict.value) return false;
  const id = folderSelected.value;
  if (!id) return catalogCurrent.value;
  const observed = pickedFolder.value;
  // The selected folder is authoritative here even when the flat catalog is unavailable.
  // Legacy folder mode continues to require the entire direct roster. An
  // explicit mounted selection pins the same folder revision across reads.
  const scope = draft.folderScope;
  return (
    !!observed &&
    observed.current.id === id &&
    (scope
      ? observed.mountedMedia === "mounted-media-v1" &&
        scope.folderId === id &&
        scope.folderRevision === observed.current.revision
      : !observed.overLimit &&
        observed.items.length === draft.selected.length) &&
    sameFolderMembers(observed)
  );
});
const category = ref<"all" | DLNAMediaCategory>("all");
const mediaSearch = ref("");
const mediaNeedle = computed(() =>
  mediaSearch.value.slice(0, 128).trim().normalize("NFC").toLowerCase(),
);
const visibleItems = computed(() =>
  !showCatalog.value
    ? []
    : items.value.filter(
        (item) =>
          (category.value === "all" ||
            dlnaMediaCategory(item.name) === category.value) &&
          (!mediaNeedle.value ||
            item.name
              .normalize("NFC")
              .toLowerCase()
              .includes(mediaNeedle.value)),
      ),
);
const visibleAdditions = computed(() => {
  const selected = new Set(draft.selected.map((item) => item.id));
  return visibleItems.value
    .filter(
      (item) =>
        !selected.has(item.id) && dlnaMediaCategory(item.name) !== "other",
    )
    .map(draftSource);
});
const batchFits = computed(
  () => draft.selected.length + visibleAdditions.value.length <= maxSelected,
);
const busy = ref(false),
  checking = ref(false),
  reading = ref(false),
  readCurrent = ref(false),
  filesFailed = ref(false),
  // A read recovery cannot verify the capacity checks performed by review.
  statusReadFailed = ref(false),
  error = ref<
    | boolean
    | "storageLow"
    | "storageUnavailable"
    | "mediaLow"
    | "mediaUnavailable"
    | "deviceInUse"
  >(false),
  tried = ref(false),
  composing = ref(false),
  replacement = ref<DLNAService | "new" | null>(null);
const gate = new PreviewGate(),
  readGate = new SessionReadGate();
let readController: AbortController | null = null,
  expiry: ReturnType<typeof setTimeout> | undefined,
  poll: ReturnType<typeof setTimeout> | undefined,
  polls = 0;
let pendingPreview: {
  epoch: number;
  origin: DLNAContext;
  start: boolean;
} | null = null;
const interruptedStart = ref<DLNAContext | null>(null);
let focusLease: {
  origin: DLNAContext;
  review: HTMLElement;
  launcher: string;
  ready: boolean;
} | null = null;
const reviewIdentity = computed(() => previewContext?.identity);
const formDirty = computed(() => JSON.stringify(draft) !== baseline);
const baseAllowed = computed(
  () =>
    props.enrolled &&
    props.state.canWrite === true &&
    props.currentContext().allowed &&
    props.currentContext().identity === (props.state.identityVersion ?? 0),
);
const showCatalog = computed(
  () =>
    props.active &&
    baseAllowed.value &&
    catalogCurrent.value &&
    !folderSelected.value,
);
function savedFolderMember(
  selection: DLNASelection,
  view: DLNAFolderView,
): DLNAMessageKey {
  const item = view.items.find((i) => i.id === selection.fileId);
  if (!item) return "savedSourceAbsent";
  return item.name === selection.title &&
    dlnaGuessMIME(item.name) === selection.mime &&
    dlnaSavedSourceFreshness(selection, view.items) === "matches"
    ? "savedSourceMatches"
    : "savedSourceChanged";
}
function sourceFreshness(service: DLNAService, selection: DLNASelection) {
  if (selection.folderId) {
    if (held.value) return t("savedSourceUnavailable");
    if (folderCheck.value?.service === service)
      return t(
        folderCheck.value.rows.get(selection.fileId) ??
          "savedSourceUnavailable",
      );
    const view = pickedFolder.value;
    if (
      !readCurrent.value ||
      view?.current.id !== selection.folderId ||
      (service.folderScope && view.mountedMedia !== "mounted-media-v1")
    )
      return t("savedSourceUnavailable");
    return t(savedFolderMember(selection, view));
  }
  const freshness = dlnaSavedSourceFreshness(
    selection,
    catalogCurrent.value && readCurrent.value ? items.value : null,
  );
  return t(
    {
      matches: "savedSourceMatches",
      changed: "savedSourceChanged",
      absent: "savedSourceAbsent",
      unavailable: "savedSourceUnavailable",
    }[freshness] as DLNAMessageKey,
  );
}
const held = computed(
  () =>
    !baseAllowed.value ||
    !props.active ||
    props.blocked ||
    props.readStatus !== "current" ||
    props.state.writeBlocked ||
    !readCurrent.value ||
    busy.value ||
    reading.value ||
    checking.value ||
    evidence.value.length > 0 ||
    recoveryInvalid.value,
);
// Independent of pickedFolder: checking a running share must never replace
// an editable draft's roster, or keep the names of unapproved files.
const folderCheck = shallowRef<{
  service: DLNAService;
  summary: DLNAMessageKey;
  rows: Map<string, DLNAMessageKey>;
} | null>(null);
const checkingFolder = shallowRef<AbortController | null>(null);
const checkHeld = computed(
  () => held.value || !!plan.value || folderLoading.value,
);
function clearFolderCheck() {
  checkingFolder.value?.abort();
  checkingFolder.value = null;
  folderCheck.value = null;
}
watch([checkHeld, data, loaded], clearFolderCheck, { flush: "sync" });
onUnmounted(clearFolderCheck);
async function checkSavedFolder(service: DLNAService) {
  const id = service.selections[0]?.folderId;
  const origin = { ...props.currentContext() };
  if (
    !id ||
    checkingFolder.value ||
    checkHeld.value ||
    !data.value?.services.includes(service) ||
    !current(origin) ||
    origin.blocked
  )
    return;
  // A saved-folder check can refresh the original locked or manually
  // stopped selection, never a different row or an edited draft.
  const recheck =
    ((service.enabled && service.runtime === "restart_locked") ||
      (!service.enabled &&
        service.runtime === "stopped" &&
        !!service.folderScope)) &&
    loaded.value &&
    samePolicy(service, loaded.value) &&
    !formDirty.value &&
    folderSelected.value === id;
  if (recheck) {
    // A failed check must also retire the same folder's old picker.
    if (folderBrowseTarget === id) resetFolders();
    else pickedFolder.value = null;
  }
  const controller = new AbortController();
  const { signal } = controller;
  checkingFolder.value = controller;
  const publish = (
    summary: DLNAMessageKey,
    rows = new Map<string, DLNAMessageKey>(),
  ) => {
    folderCheck.value = { service, summary, rows };
  };
  const live = () =>
    checkingFolder.value === controller &&
    !signal.aborted &&
    !checkHeld.value &&
    !props.currentContext().blocked &&
    current(origin) &&
    data.value?.services.includes(service) === true;
  publish("reading");
  try {
    const view = await authenticationTransaction(async () => {
      const latest = decodeDLNAState(
        await api<unknown>("dlna/status", undefined, signal),
      );
      if (!live()) return null;
      const row = latest?.services.find((s) => s.name === service.name);
      if (
        !row ||
        latest?.version !== data.value?.version ||
        row.revision !== service.revision ||
        row.digest !== service.digest ||
        row.enabled !== service.enabled ||
        row.runtime !== service.runtime ||
        JSON.stringify(row.selections) !== JSON.stringify(service.selections) ||
        JSON.stringify(row.folderScope) !== JSON.stringify(service.folderScope)
      )
        return null;
      return decodeDLNAFolder(
        await api<unknown>("dlna/folder", { id }, signal),
        id,
      );
    }, live);
    if (!live()) return;
    const scope = service.folderScope;
    if (!view || (scope && view.mountedMedia !== "mounted-media-v1")) {
      publish("savedSourceUnavailable");
      return;
    }
    const rows = new Map<string, DLNAMessageKey>();
    for (const s of service.selections)
      rows.set(s.fileId, savedFolderMember(s, view));
    const unchanged =
      (scope
        ? scope.folderRevision === view.current.revision
        : !view.overLimit && service.selections.length === view.items.length) &&
      [...rows.values()].every((status) => status === "savedSourceMatches");
    if (recheck && unchanged && !formDirty.value) {
      pickedFolder.value = {
        ...view,
        children: [],
        items: view.items.filter((item) => rows.has(item.id)),
      };
    }
    publish(unchanged ? "savedFolderMatches" : "savedFolderChanged", rows);
  } catch (e) {
    if (!live()) return;
    publish("savedSourceUnavailable");
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
  } finally {
    if (checkingFolder.value === controller) checkingFolder.value = null;
  }
}
const policyReadOnly = computed(() => !!loaded.value?.enabled);
const editingHeld = computed(
  () => held.value || !!plan.value || policyReadOnly.value,
);
// A whole-folder policy has no saved folder revision. Only an explicit
// draft change can bind its unchanged members to the current mounted folder.
const originalRoster = computed(() => {
  const saved = loaded.value;
  const view = pickedFolder.value;
  if (
    editingHeld.value ||
    folderLoading.value ||
    !saved ||
    saved.runtime !== "stopped" ||
    saved.folderScope ||
    draft.folderScope ||
    !sameFolderShare.value ||
    !view ||
    view.mountedMedia !== "mounted-media-v1" ||
    !draft.selected.length ||
    view.items.length <= draft.selected.length ||
    !sameFolderMembers(view)
  )
    return null;
  const now = data.value?.services.find((row) => row.name === saved.name);
  const roster = JSON.stringify(draft.selected);
  if (
    !now ||
    now.folderScope ||
    roster !== JSON.stringify(dlnaForm(saved).selected) ||
    roster !== JSON.stringify(dlnaForm(now).selected)
  )
    return null;
  const ids = new Set(draft.selected.map((s) => s.id));
  const bytes = view.items.reduce(
    (n, item) => n + (ids.has(item.id) ? item.bytes : 0),
    0,
  );
  return bytes <= DLNA_FOLDER_MAX_BYTES
    ? { current: view.current, count: view.items.length }
    : null;
});
const pinOriginalMembers = computed(() => {
  const offered = originalRoster.value;
  const origin = { ...props.currentContext() };
  return () => {
    if (
      !offered ||
      offered !== originalRoster.value ||
      !current(origin) ||
      props.currentContext().blocked
    )
      return;
    draft.folderScope = {
      mode: "exact-members",
      folderId: offered.current.id,
      folderRevision: offered.current.revision,
    };
  };
});
const folderComparison = computed(() => {
  const scope = draft.folderScope;
  const view = pickedFolder.value;
  if (
    editingHeld.value ||
    !data.value ||
    !sameFolderShare.value ||
    !scope ||
    !view ||
    view.mountedMedia !== "mounted-media-v1" ||
    view.current.id !== scope.folderId ||
    view.current.revision <= scope.folderRevision ||
    !draft.selected.length ||
    draft.selected.length > DLNA_FOLDER_MAX ||
    draft.selected.some((s) => s.folderId !== scope.folderId)
  )
    return null;
  const kept = draft.selected.filter((s) => matchesFolderMember(view, s));
  const selected = new Set(kept.map((s) => s.id));
  if (
    !kept.length ||
    new Set(draft.selected.map((s) => s.id)).size !== draft.selected.length ||
    view.items.reduce(
      (sum, row) => sum + (selected.has(row.id) ? row.bytes : 0),
      0,
    ) > DLNA_FOLDER_MAX_BYTES
  )
    return null;
  const stale = draft.selected.filter((s) => !selected.has(s.id));
  return { view, scope, kept, stale };
});
const folderRenewal = computed(() =>
  folderComparison.value?.stale.length === 0 ? folderComparison.value : null,
);
const dropStaleMembers = computed(() => {
  const offered = folderComparison.value;
  const origin = { ...props.currentContext() };
  return () => {
    if (
      !offered?.stale.length ||
      offered !== folderComparison.value ||
      !current(origin) ||
      props.currentContext().blocked ||
      editingHeld.value
    )
      return;
    // Do not advance the folder revision. The retained members still need review.
    draft.selected = offered.kept;
  };
});
const keepFolderMembers = computed(() => {
  const offered = folderRenewal.value;
  const origin = { ...props.currentContext() };
  return () => {
    if (
      !offered ||
      offered !== folderRenewal.value ||
      !current(origin) ||
      props.currentContext().blocked ||
      editingHeld.value
    )
      return;
    draft.folderScope = {
      ...offered.scope,
      folderRevision: offered.view.current.revision,
    };
  };
});
const field = computed(() =>
  tried.value
    ? dlnaField(draft, sourceItems.value, props.canConfigureLAN)
    : null,
);
const staleSelection = computed(() =>
  draft.selected.some(
    (s) =>
      !sourceItems.value.some(
        (i) =>
          i.id === s.id &&
          !i.trashed &&
          i.revision === s.revision &&
          i.sha256 === s.sha256,
      ),
  ),
);
function sameOwner() {
  const c = props.currentContext();
  return (
    alive &&
    c.session === mountedContext.session &&
    c.owner === mountedContext.owner
  );
}
function current(origin: DLNAContext) {
  return (
    sameOwner() &&
    props.active &&
    props.readStatus === "current" &&
    baseAllowed.value &&
    dlnaContextSame(origin, props.currentContext())
  );
}
function sameReviewScope(origin: DLNAContext) {
  const now = props.currentContext();
  return (
    sameOwner() &&
    props.active &&
    baseAllowed.value &&
    !props.state.writeBlocked &&
    now.active &&
    now.allowed &&
    now.session === origin.session &&
    now.owner === origin.owner &&
    now.identity === origin.identity &&
    now.version === origin.version
  );
}
const showInterruptedStart = computed(
  () =>
    !!interruptedStart.value &&
    current(interruptedStart.value) &&
    sameReviewScope(interruptedStart.value) &&
    readCurrent.value &&
    !plan.value &&
    !receipt.value,
);
watch(
  [baseAllowed, () => props.state.writeBlocked],
  () => {
    if (interruptedStart.value && !sameReviewScope(interruptedStart.value))
      interruptedStart.value = null;
  },
  { flush: "sync" },
);
function publish() {
  if (!sameOwner()) return;
  emit("recovery", { receipts: dlnaCopy(evidence.value) });
  if (receipt.value) emit("receipt", receipt.value.planId);
  emit("receipts", evidence.value.map(dlnaEvidenceKey));
  emit(
    "mutation-state",
    busy.value || evidence.value.some((r) => r.state === "pending"),
    evidence.value.some((r) => r.state === "unknown") || recoveryInvalid.value,
    !!plan.value && !receipt.value,
  );
  emit("dirty", formDirty.value);
}
watch([busy, receipt, evidence, plan, formDirty], publish, {
  deep: true,
  immediate: true,
});
function clearPlan() {
  gate.invalidate();
  plan.value = null;
  key = "";
  previewContext = null;
  clearTimeout(expiry);
}
function retire(review: DLNAReview | null, origin: DLNAContext | null) {
  if (!review || !origin) return;
  void authenticationTransaction(
    () => api("dlna/cancel", { planId: review.id }),
    () =>
      sameOwner() &&
      origin.session === props.currentContext().session &&
      origin.owner === props.currentContext().owner,
  ).catch(() => {});
}
function invalidate(retireRemote = true) {
  const old = plan.value,
    origin = previewContext;
  // A superseded preview cannot release its own busy flag in finally.
  // Release only its latch, never an execution or a receipt check.
  if (pendingPreview?.epoch === generation) {
    pendingPreview = null;
    busy.value = false;
  }
  generation++;
  clearPlan();
  if (retireRemote) retire(old, origin);
}
watch(
  draft,
  () => {
    interruptedStart.value = null;
    invalidate();
  },
  { deep: true, flush: "sync" },
);
watch(
  [
    () => props.state.version,
    () => props.state.identityVersion,
    () => props.active,
    () => props.readStatus,
    baseAllowed,
  ],
  ([, , , status], [, , , previous]) => {
    const interrupted =
      previous === "current" &&
      status === "reading" &&
      pendingPreview?.start &&
      pendingPreview.epoch === generation &&
      !plan.value &&
      !receipt.value &&
      sameReviewScope(pendingPreview.origin)
        ? pendingPreview.origin
        : null;
    if (interruptedStart.value && !sameReviewScope(interruptedStart.value))
      interruptedStart.value = null;
    // A write hold can change without a version bump. Discard unsent
    // authority locally; leave any dispatched receipt intact.
    invalidate(baseAllowed.value);
    if (interrupted) interruptedStart.value = interrupted;
    readGate.invalidate();
    readGeneration++;
    readController?.abort();
    reading.value = false;
    readCurrent.value = false;
    catalogCurrent.value = false;
    resetFolders();
    clearTimeout(poll);
    if (props.active && baseAllowed.value) void refresh();
    // Our own confirmed write can advance the root configuration. It retires
    // a draft preview, not the exact read-only receipt retained for that write.
    scheduleCheck();
  },
  { flush: "sync" },
);
watch(
  [() => props.currentContext().session, () => props.currentContext().owner],
  () => {
    interruptedStart.value = null;
    invalidate(false);
    readGate.invalidate();
    readController?.abort();
    data.value = null;
    items.value = [];
    resetFolders();
    category.value = "all";
    mediaSearch.value = "";
    catalogCurrent.value = false;
    readCurrent.value = false;
    statusReadFailed.value = false;
    evidence.value = [];
    receipt.value = null;
    result.value = null;
    clearTimeout(poll);
  },
  { flush: "sync" },
);
watch(
  () => props.recovery,
  (value) => {
    if (!sameOwner()) return;
    const restored = restoreDLNARecovery(value);
    if (
      restored === null ||
      restored.some((r) => r.ownerStamp !== mountedContext.owner)
    ) {
      recoveryInvalid.value = true;
      return;
    }
    for (const bound of restored) {
      if (
        !evidence.value.some((r) =>
          dlnaEvidenceSame(dlnaEvidenceKey(r), dlnaEvidenceKey(bound)),
        )
      )
        evidence.value.push(bound);
    }
    if (!receipt.value && evidence.value.length)
      receipt.value = evidence.value[0];
  },
  { deep: true },
);
function focusChanged(event: FocusEvent) {
  if (
    focusLease &&
    event.target !== document.body &&
    !focusLease.review.contains(event.target as Node)
  )
    focusLease = null;
}
function captureFocus(origin: DLNAContext) {
  const review = document.getElementById("dlna-review");
  focusLease = review?.contains(document.activeElement)
    ? { origin: { ...origin }, review, launcher, ready: false }
    : null;
}
async function restoreFocus() {
  const lease = focusLease;
  await nextTick();
  if (
    !lease ||
    lease !== focusLease ||
    !lease.ready ||
    !current(lease.origin) ||
    busy.value ||
    reading.value ||
    checking.value ||
    receipt.value ||
    document.visibilityState === "hidden"
  )
    return;
  if (
    document.activeElement &&
    document.activeElement !== document.body &&
    !lease.review.contains(document.activeElement)
  ) {
    focusLease = null;
    return;
  }
  for (const id of [lease.launcher, "dlna-new", "dlna-prepare"]) {
    const target = document.getElementById(id) as HTMLButtonElement | null;
    if (
      target &&
      !target.disabled &&
      target.isConnected !== false &&
      target.getClientRects?.().length !== 0
    ) {
      focusLease = null;
      target.focus();
      return;
    }
  }
}
async function refresh() {
  if (!sameOwner() || !baseAllowed.value || !props.active || reading.value)
    return;
  const origin = { ...props.currentContext() },
    epoch = ++readGeneration,
    selectedFolder = folderSelected.value,
    folder = selectedFolder ?? folderBrowseTarget,
    reopenFolder = !!folder && folderBrowseTarget === folder;
  // Refresh supersedes a direct browse even when no folder member has been
  // selected. A response started before refresh cannot reopen stale media.
  ++folderRead;
  folderLoading.value = false;
  folderError.value = false;
  if (selectedFolder) pickedFolder.value = null;
  // Only the selected folder is checked below. A different, already
  // displayed roster must not remain available to replace that selection.
  if (selectedFolder && folderBrowseTarget && !reopenFolder) {
    folderView.value = null;
    folderBrowseTarget = null;
    clearFolderFilter();
  }
  if (reopenFolder) {
    folderView.value = null;
    folderLoading.value = true;
  }
  readController?.abort();
  const controller = new AbortController();
  readController = controller;
  reading.value = true;
  readCurrent.value = false;
  catalogCurrent.value = false;
  filesFailed.value = false;
  await readGate.run(
    async () => {
      const values = await authenticationTransaction(
        () =>
          Promise.allSettled([
            api<unknown>("dlna/status", undefined, controller.signal),
            api<unknown>("files", undefined, controller.signal),
            folder
              ? api<unknown>("dlna/folder", { id: folder }, controller.signal)
              : Promise.resolve(null),
          ]),
        () => current(origin),
      );
      if (!values) throw Error("superseded");
      const status = values[0];
      if (status.status !== "fulfilled") throw status.reason;
      const decoded = decodeDLNAState(status.value);
      if (!decoded) throw Error("dlna_invalid");
      let files: FileSnapshot | null = null,
        fileError: unknown = null;
      if (values[1].status === "fulfilled") {
        try {
          await validateFileRecord("snapshot", values[1].value, 2);
          const value = values[1].value as FileSnapshot;
          if (value.blocked || value.observation !== "current")
            throw Error("files_unavailable");
          files = value;
        } catch (e) {
          fileError = e;
        }
      } else fileError = values[1].reason;
      let freshFolder: DLNAFolderView | null = null;
      let folderReadError: unknown = null;
      if (folder) {
        if (values[2].status === "fulfilled") {
          try {
            freshFolder = decodeDLNAFolder(values[2].value, folder);
          } catch (e) {
            folderReadError = e;
          }
        } else folderReadError = values[2].reason;
      }
      return { decoded, files, fileError, freshFolder, folderReadError };
    },
    (value) => {
      if (!current(origin) || epoch !== readGeneration) return;
      data.value = value.decoded;
      statusReadFailed.value = false;
      items.value = value.files?.items.filter((i) => !i.trashed) ?? [];
      catalogCurrent.value = !!value.files;
      filesFailed.value = !value.files;
      if (selectedFolder && folderSelected.value === selectedFolder) {
        pickedFolder.value = value.freshFolder;
        folderError.value = !value.freshFolder;
      }
      if (
        (!sourceCurrent.value ||
          (!folderSelected.value && staleSelection.value)) &&
        plan.value?.operation === "dlna.start"
      )
        invalidate();
      if (reopenFolder && folderBrowseTarget === folder) {
        folderView.value = value.freshFolder;
        folderError.value = !value.freshFolder;
        folderLoading.value = false;
      }
      readCurrent.value = true;
      reading.value = false;
      if (
        [value.fileError, value.folderReadError].some(
          (e) => e instanceof APIError && e.code === "unauthorized",
        )
      )
        emit("unauthorized");
      void restoreFocus();
    },
    (e) => {
      if (!current(origin) || epoch !== readGeneration) return;
      data.value = null;
      items.value = [];
      reading.value = false;
      folderLoading.value = false;
      readCurrent.value = false;
      filesFailed.value = true;
      statusReadFailed.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    },
  );
}
function scheduleCheck() {
  clearTimeout(poll);
  if (
    !alive ||
    !sameOwner() ||
    !baseAllowed.value ||
    !props.active ||
    props.readStatus !== "current" ||
    receipt.value?.state !== "pending" ||
    polls >= 30
  )
    return;
  poll = setTimeout(() => {
    if (document.visibilityState === "hidden") {
      scheduleCheck();
      return;
    }
    polls++;
    void checkReceipt(true);
  }, 1000);
}
function acceptFor(bound: DLNAReceipt, value: unknown) {
  const matched = dlnaReceiptJob(bound, value);
  if (!matched) return false;
  const key = dlnaEvidenceKey(bound),
    active = evidence.value.find((r) =>
      dlnaEvidenceSame(dlnaEvidenceKey(r), key),
    );
  if (!active) return false;
  active.jobId = matched.id;
  active.jobAt = matched.at;
  const selected =
    receipt.value && dlnaEvidenceSame(dlnaEvidenceKey(receipt.value), key);
  if (selected) {
    result.value = dlnaCopy(matched);
    if (matched.code === "dlna_folder_changed") resetFolders();
  }
  if (matched.status === "succeeded" || matched.status === "failed") {
    evidence.value = evidence.value.filter(
      (r) => !dlnaEvidenceSame(dlnaEvidenceKey(r), key),
    );
    if (selected) receipt.value = evidence.value[0] ?? null;
    clearTimeout(poll);
    if (focusLease) focusLease.ready = true;
    emit("settled", key, dlnaCopy(matched));
    publish();
    // A status read begun before this receipt can still report the old
    // listener. Let refresh abort and supersede that read, not skip it.
    reading.value = false;
    void refresh();
    void restoreFocus();
  } else {
    active.state = matched.status === "running" ? "pending" : "unknown";
    publish();
    if (matched.status === "running") scheduleCheck();
  }
  return true;
}
function accept(value: unknown) {
  return receipt.value ? acceptFor(receipt.value, value) : false;
}
function selectEvidence(bound: DLNAReceipt) {
  if (checking.value || busy.value || !sameOwner()) return;
  receipt.value = bound;
  result.value = null;
  void checkReceipt();
}

async function checkReceipt(automatic = false) {
  if (
    !sameOwner() ||
    !baseAllowed.value ||
    !props.active ||
    !receipt.value ||
    checking.value
  )
    return;
  if (!automatic) polls = 0;
  const origin = { ...props.currentContext() },
    bound = dlnaCopy(receipt.value);
  checking.value = true;
  error.value = false;
  try {
    const value = await authenticationTransaction(
      () =>
        api<unknown>("dlna/receipt", {
          planId: bound.planId,
          digest: bound.digest,
        }),
      () => current(origin) && receipt.value?.planId === bound.planId,
    );
    if (!current(origin) || receipt.value?.planId !== bound.planId) return;
    if (!accept(value)) {
      receipt.value.state = "unknown";
      error.value = true;
    }
  } catch (e) {
    if (current(origin) && receipt.value?.planId === bound.planId) {
      receipt.value.state = "unknown";
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (sameOwner()) {
      checking.value = false;
      publish();
      void restoreFocus();
    }
  }
}
async function prepare(stop?: DLNAService) {
  if (held.value || composing.value || !data.value) return;
  interruptedStart.value = null;
  error.value = false;
  tried.value = true;
  const origin = { ...props.currentContext() };
  if (!current(origin)) return;
  let request;
  let saved: DLNAService | undefined;
  if (stop) {
    saved = data.value.services.find((s) => s.name === stop.name);
    if (!saved || !saved.enabled) return;
    request = {
      name: saved.name,
      version: data.value.version,
      ...(saved.folderScope
        ? { folderScope: dlnaCopy(saved.folderScope) }
        : {}),
      selections: dlnaCopy(saved.selections),
      config: dlnaCopy(saved.config),
    };
    launcher = "dlna-stop-" + saved.name;
  } else {
    if (
      !sourceCurrent.value ||
      dlnaField(draft, sourceItems.value, props.canConfigureLAN)
    ) {
      await nextTick();
      if (current(origin))
        document
          .getElementById("dlna-" + (field.value ?? "resources"))
          ?.focus();
      return;
    }
    request = dlnaPayload(
      draft,
      sourceItems.value,
      data.value.version,
      props.canConfigureLAN,
    );
    launcher = "dlna-prepare";
  }
  invalidate();
  const ticket = gate.begin(origin.version, origin.identity),
    epoch = ++generation;
  pendingPreview = { epoch, origin, start: !stop };
  busy.value = true;
  publish();
  try {
    const value = await authenticationTransaction(
      () =>
        stop
          ? api<unknown>("dlna/stop-preview", {
              name: request.name,
              version: request.version,
            })
          : api<unknown>("dlna/preview", request),
      () =>
        current(origin) &&
        !props.blocked &&
        epoch === generation &&
        gate.accepts(
          ticket,
          props.currentContext().version,
          props.currentContext().identity,
        ),
    );
    if (
      !current(origin) ||
      epoch !== generation ||
      !gate.accepts(
        ticket,
        props.currentContext().version,
        props.currentContext().identity,
      )
    )
      return;
    const decoded = decodeDLNAReview(
      value,
      request,
      origin,
      data.value!.version,
      sourceItems.value,
      saved,
    );
    if (!decoded) throw Error("dlna_invalid");
    if (typeof crypto.randomUUID !== "function") throw Error("unavailable");
    plan.value = decoded;
    key = crypto.randomUUID();
    previewContext = origin;
    expiry = setTimeout(
      () => invalidate(),
      Math.max(0, Date.parse(decoded.expires) - Date.now()),
    );
    await nextTick();
    if (
      current(origin) &&
      (!document.activeElement ||
        document.activeElement === document.body ||
        document.activeElement.id === launcher)
    )
      document.getElementById("dlna-review")?.focus();
  } catch (e) {
    if (current(origin) && epoch === generation) {
      error.value =
        e instanceof APIError && e.code === "dlna_device_in_use"
          ? "deviceInUse"
          : e instanceof APIError && e.code === "dlna_state_space_low"
            ? "storageLow"
            : e instanceof APIError && e.code === "dlna_state_space_unavailable"
              ? "storageUnavailable"
              : e instanceof APIError && e.code === "dlna_media_space_low"
                ? "mediaLow"
                : e instanceof APIError &&
                    e.code === "dlna_media_space_unavailable"
                  ? "mediaUnavailable"
                  : true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (pendingPreview?.epoch === epoch) pendingPreview = null;
    if (sameOwner() && epoch === generation) {
      busy.value = false;
      publish();
    }
  }
}
async function execute() {
  if (held.value || composing.value || !plan.value || !previewContext || !key)
    return;
  const origin = previewContext;
  if (!current(origin) || Date.parse(plan.value.expires) <= Date.now()) {
    invalidate();
    return;
  }
  captureFocus(origin);
  const executionKey = key; // volatile closure only, never emitted or recovered
  const bound = dlnaDetachedReceipt(plan.value, origin);
  let submitted = false;
  busy.value = true;
  polls = 0;
  publish();
  try {
    const value = await authenticationTransaction(
      () => {
        // A suspended tab may resume the lock callback before the expiry
        // timer. Do not turn an expired approval into a write or a receipt.
        if (!plan.value || plan.value.id !== bound.planId || !current(origin))
          return Promise.resolve(undefined);
        if (!(Date.parse(plan.value.expires) > Date.now())) {
          invalidate(false);
          if (focusLease) focusLease.ready = true;
          return Promise.resolve(undefined);
        }
        // Admission and evidence publication belong to the actual bounded API
        // dispatch, not to time spent waiting for the shared management lock.
        submitted = true;
        receipt.value = dlnaCopy(bound);
        evidence.value.push(receipt.value);
        clearPlan();
        publish();
        return api<unknown>("dlna/execute", {
          planId: bound.planId,
          digest: bound.digest,
          key: executionKey,
          confirm: true,
        });
      },
      () => current(origin) && plan.value?.id === bound.planId,
    );
    if (!submitted) return;
    if (!current(origin) || receipt.value?.planId !== bound.planId) {
      const retained = evidence.value.find(
        (r) => r.planId === bound.planId && r.digest === bound.digest,
      );
      if (sameOwner() && retained) retained.state = "unknown";
      return;
    }
    if (!accept(value)) {
      receipt.value.state = "unknown";
      error.value = true;
    }
    emit("refresh");
  } catch (e) {
    if (!submitted) return;
    const retained = evidence.value.find(
      (r) => r.planId === bound.planId && r.digest === bound.digest,
    );
    if (sameOwner() && retained) {
      retained.state = "unknown";
      error.value = true;
      if (current(origin) && e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (sameOwner()) {
      busy.value = false;
      publish();
      void restoreFocus();
    }
  }
}

async function cancel() {
  if (busy.value || !plan.value || !previewContext) return;
  const origin = previewContext,
    old = dlnaCopy(plan.value);
  captureFocus(origin);
  clearPlan();
  if (focusLease) focusLease.ready = true;
  busy.value = true;
  try {
    const value = await authenticationTransaction(
      () => api<unknown>("dlna/cancel", { planId: old.id }),
      () => current(origin),
    );
    if (!current(origin)) return;
    if (
      !value ||
      typeof value !== "object" ||
      (value as { cancelled?: unknown }).cancelled !== true
    )
      throw Error("unverified");
  } catch (e) {
    if (current(origin)) {
      error.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (sameOwner()) {
      busy.value = false;
      publish();
      void restoreFocus();
    }
  }
}
const folderCategory = ref<"all" | DLNAMediaCategory>("all");
const folderSearch = ref("");
function clearFolderFilter() {
  folderCategory.value = "all";
  folderSearch.value = "";
}
const filteringFolder = computed(
  () =>
    folderView.value?.mountedMedia === "mounted-media-v1" &&
    (folderCategory.value !== "all" || !!folderSearch.value),
);
const visibleMembers = computed(() => {
  const needle = folderSearch.value
    .slice(0, 128)
    .trim()
    .normalize("NFC")
    .toLowerCase();
  return (folderView.value?.items ?? []).filter(
    (row) =>
      (folderCategory.value === "all" ||
        dlnaMediaCategory(row.name) === folderCategory.value) &&
      row.name.normalize("NFC").toLowerCase().includes(needle),
  );
});
const folderBatch = computed(() => {
  const view = folderView.value;
  const ids = new Set(draft.selected.map((s) => s.id));
  const additions = visibleMembers.value.filter((row) => !ids.has(row.id));
  const fits =
    !!view &&
    (!ids.size || (!!draft.folderScope && sourceCurrent.value)) &&
    ids.size + additions.length <= DLNA_FOLDER_MAX &&
    additions.every((item) => !folderMemberUnavailable(view, item)) &&
    view.items.reduce(
      (sum, row) => sum + (ids.has(row.id) ? row.bytes : 0),
      0,
    ) +
      additions.reduce((sum, row) => sum + row.bytes, 0) <=
      DLNA_FOLDER_MAX_BYTES;
  return { view, additions, fits };
});
function addFolderBatch(batch: typeof folderBatch.value) {
  const { view, additions, fits } = batch;
  if (
    !view ||
    editingHeld.value ||
    batch !== folderBatch.value ||
    view !== folderView.value ||
    !fits ||
    !additions.length
  )
    return;
  // Never change the share itself or implicitly select a whole folder.
  draft.folderScope = {
    mode: "exact-members",
    folderId: view.current.id,
    folderRevision: view.current.revision,
  };
  pickedFolder.value = dlnaCopy(view);
  draft.selected = dlnaCopy([
    ...draft.selected,
    ...additions.map((item) => ({
      ...draftSource(item),
      folderId: view.current.id,
    })),
  ]);
  if (draft.selected.length > Number(draft.maxItems))
    draft.maxItems = String(draft.selected.length);
}
const addVisibleMembers = computed(() => {
  const batch = folderBatch.value;
  return () => addFolderBatch(batch);
});
function resetFolders() {
  clearFolderFilter();
  ++folderRead;
  folderBrowseTarget = null;
  folderView.value = null;
  pickedFolder.value = null;
  folderLoading.value = false;
  folderError.value = false;
}
async function browseFolder(id: string) {
  if (editingHeld.value || folderLoading.value) return;
  const origin = { ...props.currentContext() };
  if (!current(origin)) return;
  const sequence = ++folderRead;
  clearFolderFilter();
  folderBrowseTarget = id;
  folderLoading.value = true;
  folderError.value = false;
  folderView.value = null;
  // The selected folder's cached roster is not evidence during a fresh read
  // of that same folder. Unrelated browsing leaves its last reading alone.
  if (folderSelected.value === id) pickedFolder.value = null;
  try {
    const value = await authenticationTransaction(
      () => api<unknown>("dlna/folder", { id }),
      () => current(origin) && sequence === folderRead,
    );
    if (current(origin) && sequence === folderRead) {
      const view = decodeDLNAFolder(value, id);
      folderView.value = view;
      if (folderSelected.value === id) pickedFolder.value = view;
    }
  } catch (e) {
    if (current(origin) && sequence === folderRead) {
      folderError.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (sequence === folderRead) folderLoading.value = false;
  }
}
function chooseFolder() {
  const view = folderView.value;
  if (
    editingHeld.value ||
    !view ||
    view.current.id === "root" ||
    filteringFolder.value ||
    view.overLimit ||
    !view.items.length
  )
    return;
  pickedFolder.value = dlnaCopy(view);
  draft.folderScope = null;
  draft.selected = view.items.map((item) => ({
    ...draftSource(item),
    folderId: view.current.id,
  }));
  if (view.items.length > Number(draft.maxItems))
    draft.maxItems = String(view.items.length);
}
function folderMemberUnavailable(view: DLNAFolderView, item: FileItem) {
  if (
    editingHeld.value ||
    view !== folderView.value ||
    view.mountedMedia !== "mounted-media-v1" ||
    view.current.id === "root" ||
    item.trashed ||
    !view.items.includes(item)
  )
    return true;
  if (!draft.selected.length) return item.bytes > DLNA_FOLDER_MAX_BYTES;
  const scope = draft.folderScope;
  if (
    !scope ||
    scope.folderId !== view.current.id ||
    scope.folderRevision !== view.current.revision
  )
    return true;
  const ids = new Set(draft.selected.map((s) => s.id));
  if (ids.has(item.id)) return false;
  return (
    ids.size >= DLNA_FOLDER_MAX ||
    view.items.reduce(
      (n, row) => n + (ids.has(row.id) ? row.bytes : 0),
      item.bytes,
    ) > DLNA_FOLDER_MAX_BYTES
  );
}
function chooseFolderMember(view: DLNAFolderView, item: FileItem) {
  if (
    !visibleMembers.value.includes(item) ||
    folderMemberUnavailable(view, item)
  )
    return;
  if (draft.selected.some((s) => s.id === item.id)) {
    removeSelection(item.id);
    return;
  }
  if (!draft.folderScope) {
    draft.folderScope = {
      mode: "exact-members",
      folderId: view.current.id,
      folderRevision: view.current.revision,
    };
  }
  pickedFolder.value = dlnaCopy(view);
  draft.selected.push({ ...draftSource(item), folderId: view.current.id });
  if (draft.selected.length > Number(draft.maxItems))
    draft.maxItems = String(draft.selected.length);
}
function clearFolderSelection() {
  if (editingHeld.value || !folderSelected.value) return;
  pickedFolder.value = null;
  draft.folderScope = null;
  draft.selected = [];
}
type DraftSource = (typeof draft.selected)[number];
function draftSource(item: FileItem): DraftSource {
  return {
    id: item.id,
    revision: item.revision,
    sha256: item.sha256,
    title: item.name,
    mime: dlnaGuessMIME(item.name),
  };
}
function choose(item: FileItem) {
  if (editingHeld.value || !catalogCurrent.value || folderSelected.value)
    return;
  const index = draft.selected.findIndex((s) => s.id === item.id);
  if (index >= 0) {
    draft.selected.splice(index, 1);
    return;
  }
  if (draft.selected.length >= maxSelected) return;
  draft.selected.push(draftSource(item));
}
function selectVisible() {
  if (
    editingHeld.value ||
    !catalogCurrent.value ||
    folderSelected.value ||
    !batchFits.value
  )
    return;
  const additions = visibleAdditions.value;
  if (!additions.length) return;
  // A single draft change adds only the exact current results. No partial
  // group and no publication take place when the user selects the batch.
  draft.selected.push(...additions);
}
function newerOwnedRevision(selected: DraftSource, item: FileItem) {
  return (
    !item.trashed &&
    item.id === selected.id &&
    item.revision > selected.revision
  );
}
const draftSourceRows = computed(() =>
  draft.selected.map((selected) => {
    const replacement =
      showCatalog.value && !editingHeld.value
        ? (items.value.find((item) => newerOwnedRevision(selected, item)) ??
          null)
        : null;
    return {
      selected,
      replacement,
      changed: replacement !== null && replacement.sha256 !== selected.sha256,
    };
  }),
);
async function rebindDraftSource(
  selected: DraftSource,
  replacement: FileItem,
  changed: boolean,
) {
  const origin = { ...props.currentContext() };
  if (!current(origin) || !showCatalog.value || editingHeld.value) return;
  const index = draft.selected.indexOf(selected);
  const fresh = items.value.find(
    (item) =>
      item === replacement &&
      newerOwnedRevision(selected, item) &&
      (item.sha256 !== selected.sha256) === changed,
  );
  if (index < 0 || !fresh) return;
  const button = document.getElementById(
    (changed ? "dlna-replace-content-" : "dlna-rebind-") + selected.id,
  );
  const focused = document.activeElement;
  // Bind both fields together to the displayed current owned version. The
  // shared title and declared MIME stay in the draft for a fresh review.
  draft.selected.splice(index, 1, {
    ...selected,
    revision: fresh.revision,
    sha256: fresh.sha256,
  });
  if (focused !== button || !button) return;
  await nextTick();
  if (
    current(origin) &&
    !editingHeld.value &&
    draft.selected.some(
      (item) =>
        item.id === selected.id &&
        item.revision === fresh.revision &&
        item.sha256 === fresh.sha256,
    ) &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  )
    document.getElementById("dlna-title-" + selected.id)?.focus();
}
function clearMediaSearch() {
  mediaSearch.value = "";
  document.getElementById("dlna-media-search")?.focus();
}
function removeSelection(id: string) {
  if (editingHeld.value) return;
  draft.selected = draft.selected.filter((s) => s.id !== id);
  if (!draft.selected.length && draft.folderScope) {
    draft.folderScope = null;
    pickedFolder.value = null;
  }
}
// A stop or another policy update can finish while the draft-discard
// question is open. Never load a superseded snapshot through that question.
watch(
  data,
  (state) => {
    const offered = replacement.value;
    if (!offered || offered === "new") return;
    const row = state?.services.find((s) => s.name === offered.name);
    if (!samePolicy(row, offered)) replacement.value = null;
  },
  { flush: "sync" },
);
function replace(source: DLNAService | "new") {
  if (held.value || plan.value) return;
  if (formDirty.value) {
    replacement.value = source;
    return;
  }
  applyReplacement(source);
}
function applyReplacement(source: DLNAService | "new") {
  if (held.value || plan.value) return;
  loaded.value = source === "new" ? null : dlnaCopy(source);
  resetFolders();
  Object.assign(draft, dlnaForm(source === "new" ? undefined : source));
  if (source === "new" && typeof crypto.randomUUID === "function")
    draft.deviceId = crypto.randomUUID();
  baseline = JSON.stringify(draft);
  replacement.value = null;
  tried.value = false;
  error.value = false;
  void nextTick(() =>
    document
      .getElementById(source === "new" ? "dlna-name" : "dlna-prepare")
      ?.focus(),
  );
}
function stopUnconfirmed(service: DLNAService) {
  return evidence.value.some(
    (bound) => bound.operation === "dlna.stop" && bound.name === service.name,
  );
}
function showRestartHelp(service: DLNAService) {
  return (
    readCurrent.value &&
    !stopUnconfirmed(service) &&
    service.runtime === "restart_locked"
  );
}
function runtime(value: string) {
  const key = ("runtime_" + value) as DLNAMessageKey;
  return dlnaMessages[props.locale][key] ?? t("runtime_failed");
}
function generateID() {
  if (editingHeld.value || typeof crypto.randomUUID !== "function") return;
  draft.deviceId = crypto.randomUUID();
}
const basicFields = ["name", "friendlyName", "deviceId", "listen"] as const;
const networkFields = [
  "interfaceName",
  "interfaceIndex",
  "interfaceAddress",
  "advertise",
] as const;
const budgetFields = [
  "totalSeconds",
  "idleSeconds",
  "maxConcurrent",
  "maxItems",
  "maxBytes",
  "soapBytes",
] as const;

function described(id: string) {
  return field.value === id ? "dlna-invalid" : undefined;
}
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  if (props.active && baseAllowed.value) void refresh();
  if (receipt.value?.state === "pending") scheduleCheck();
});
onUnmounted(() => {
  if (evidence.value.length && sameOwner()) {
    for (const bound of evidence.value) bound.state = "unknown";
    publish();
  }
  alive = false;
  resetFolders();
  readGate.invalidate();
  gate.invalidate();
  readController?.abort();
  clearTimeout(expiry);
  clearTimeout(poll);
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <div id="dlna-management">
    <section class="surface" aria-labelledby="dlna-title">
      <h2 id="dlna-title" data-orb-avoid>{{ t("title") }}</h2>
      <p data-orb-avoid>{{ t("help") }}</p>
      <p class="caption" data-orb-avoid>{{ t("sourceHelp") }}</p>
      <p class="caption" data-orb-avoid>{{ t("qualification") }}</p>
      <p v-if="!baseAllowed" role="status">{{ t("denied") }}</p>
      <div v-else class="actions">
        <button
          id="dlna-refresh"
          :disabled="reading || busy || !active"
          @click="refresh"
        >
          {{ t("refresh") }}</button
        ><button
          id="dlna-new"
          :disabled="held || !!plan"
          @click="replace('new')"
        >
          {{ t("new") }}</button
        ><button
          id="dlna-open-files"
          :disabled="!!receipt || busy"
          @click="$emit('open-files')"
        >
          {{ t("openFiles") }}
        </button>
      </div>
      <p v-if="reading" role="status">{{ t("reading") }}</p>
      <p v-if="statusReadFailed" class="danger" role="alert" data-orb-avoid>
        {{ t("statusReadError") }}
      </p>
      <p
        v-if="error || recoveryInvalid"
        class="danger"
        role="alert"
        data-orb-avoid
      >
        {{
          receipt
            ? t("receiptUnverified")
            : t(typeof error === "string" ? error : "error")
        }}
      </p>
      <p v-if="receipt" role="status" data-orb-avoid>
        {{ t(receipt.state === "pending" ? "pending" : "unknown") }}
      </p>
      <p v-else-if="result" role="status">
        {{
          t(
            result.code === "dlna_folder_changed"
              ? "folderReselect"
              : result.status === "succeeded"
                ? "success"
                : "failed",
          )
        }}
      </p>
      <div v-if="evidence.length > 1" class="actions">
        <button
          v-for="bound in evidence"
          :id="'dlna-evidence-' + bound.planId"
          :key="bound.planId"
          :disabled="checking || busy || !active"
          @click="selectEvidence(bound)"
        >
          {{ t("check") }} · {{ bound.name }} ·
          {{ bound.planId.slice(0, 12) }}
        </button>
      </div>
      <button
        v-if="receipt"
        id="dlna-check"
        :disabled="checking || busy || !active || !baseAllowed"
        @click="checkReceipt()"
      >
        {{ t("check") }}
      </button>
      <p v-if="held && !receipt && !reading && baseAllowed" class="caption">
        {{ t("blocked") }}
      </p>
    </section>
    <section
      v-if="replacement"
      class="surface"
      role="group"
      :aria-label="t('discardPrompt')"
    >
      <p>{{ t("discardPrompt") }}</p>
      <div class="actions">
        <button id="dlna-keep" @click="replacement = null">
          {{ t("keepDraft") }}</button
        ><button
          id="dlna-replace"
          :disabled="held"
          @click="replacement && applyReplacement(replacement)"
        >
          {{ t("replaceDraft") }}
        </button>
      </div>
    </section>
    <p
      v-if="showInterruptedStart"
      id="dlna-preview-refresh-notice"
      role="status"
    >
      {{ t("previewRefreshAgain") }}
    </p>
    <form
      v-if="baseAllowed"
      id="dlna-form"
      class="surface"
      novalidate
      @submit.prevent="prepare()"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <p v-if="tried && field" id="dlna-invalid" class="danger" role="alert">
        {{ t("invalid") }}
      </p>
      <p v-if="readCurrent && shareConflict" role="alert">
        {{ t("folderReloadShare") }}
      </p>
      <fieldset :disabled="editingHeld">
        <div class="fields">
          <label v-for="name in basicFields" :key="name" :for="'dlna-' + name"
            >{{ t(name)
            }}<input
              :id="'dlna-' + name"
              v-model="draft[name]"
              :readonly="name === 'name' && !!loaded"
              :aria-invalid="field === name"
              :aria-describedby="described(name)"
              autocomplete="off"
              maxlength="512"
          /></label>
        </div>
        <button id="dlna-generate-id" type="button" @click="generateID">
          {{ t("generateId") }}
        </button>
      </fieldset>
      <fieldset
        id="dlna-resources"
        :disabled="editingHeld"
        tabindex="-1"
        :aria-describedby="described('resources')"
      >
        <legend>{{ t("resources") }}</legend>
        <label for="dlna-group-media">
          <input
            id="dlna-group-media"
            type="checkbox"
            v-model="draft.groupByMediaType"
            aria-describedby="dlna-group-media-note"
          />
          {{ t("groupMedia") }}
        </label>
        <p id="dlna-group-media-note" class="caption">
          {{ t("groupMediaHelp") }}
        </p>
        <div class="surface" aria-labelledby="dlna-folder-title">
          <h3 id="dlna-folder-title">{{ t("folderTitle") }}</h3>
          <p>{{ t("folderHelp") }}</p>
          <button
            type="button"
            id="dlna-folder-root"
            :disabled="folderLoading"
            @click="browseFolder('root')"
          >
            {{ t("folderBrowse") }}
          </button>
          <button
            v-if="folderSelected"
            type="button"
            id="dlna-folder-clear"
            @click="clearFolderSelection"
          >
            {{ t("folderClear") }}
          </button>
          <p v-if="folderLoading" role="status">{{ t("reading") }}</p>
          <p v-if="folderError" role="alert">{{ t("folderUnavailable") }}</p>
          <div v-if="originalRoster">
            <p id="dlna-pin-original-help">
              <bdi>{{ originalRoster.current.name }}</bdi> ·
              {{ t("sourceRevision") }} {{ originalRoster.current.revision }} ·
              {{ t("selected") }}: {{ draft.selected.length }} /
              {{ originalRoster.count }}. {{ t("folderMembersReview") }}
            </p>
            <button
              id="dlna-pin-original-members"
              type="button"
              aria-describedby="dlna-pin-original-help"
              v-on="{ click: pinOriginalMembers }"
            >
              {{ t("folderPinOriginal") }}
            </button>
          </div>
          <div v-else-if="folderComparison?.stale.length">
            <p id="dlna-folder-stale-help">{{ t("folderStaleHelp") }}</p>
            <ul>
              <li
                v-for="item in folderComparison.stale"
                :id="'dlna-folder-stale-' + item.id"
                :key="item.id"
                class="technical-wrap"
              >
                <bdi>{{ item.title }}</bdi> · {{ item.id }} ·
                {{ t("sourceRevision") }} {{ item.revision }}
              </li>
            </ul>
            <button
              id="dlna-folder-drop-stale"
              type="button"
              aria-describedby="dlna-folder-stale-help"
              v-on="{ click: dropStaleMembers }"
            >
              {{ t("folderDropStale") }} ({{ folderComparison.stale.length }})
            </button>
          </div>
          <div v-else-if="folderRenewal">
            <p id="dlna-folder-renewal" role="status">
              <bdi>{{ folderRenewal.view.current.name }}</bdi> ·
              {{ t("sourceRevision") }}
              {{ folderRenewal.scope.folderRevision }} →
              {{ folderRenewal.view.current.revision }} · {{ t("selected") }}:
              {{ draft.selected.length }}.
              {{ t("folderRenewalHelp") }}
            </p>
            <button
              id="dlna-folder-keep-members"
              type="button"
              aria-describedby="dlna-folder-renewal"
              v-on="{ click: keepFolderMembers }"
            >
              {{ t("folderKeepMembers") }}
            </button>
          </div>
          <p
            v-else-if="folderSelected && !sourceCurrent && !shareConflict"
            role="status"
          >
            {{ t("folderReselect") }}
          </p>
          <template v-if="folderView">
            <p>
              <bdi>{{ folderView.current.name }}</bdi>
            </p>
            <button
              v-if="folderView.current.parent"
              type="button"
              id="dlna-folder-up"
              @click="browseFolder(folderView.current.parent)"
            >
              ↰ {{ t("folderUp") }}
            </button>
            <ul v-if="folderView.children.length">
              <li v-for="child in folderView.children" :key="child.id">
                <button
                  type="button"
                  :id="'dlna-folder-open-' + child.id"
                  @click="browseFolder(child.id)"
                >
                  <bdi>{{ child.name }}</bdi>
                </button>
              </li>
            </ul>
            <template v-if="folderView.current.id !== 'root'">
              <p>
                {{ t("folderEligible") }}: {{ folderView.items.length }} ·
                {{ t("folderExcluded") }}: {{ folderView.excluded }}
              </p>
              <p v-if="folderView.overLimit" role="alert">
                {{ t("folderOverLimit") }}
              </p>
              <button
                id="dlna-folder-select"
                type="button"
                :disabled="
                  filteringFolder ||
                  folderView.overLimit ||
                  !folderView.items.length
                "
                @click="chooseFolder"
              >
                {{ t("folderChoose") }}
              </button>
              <template
                v-if="
                  folderView.mountedMedia === 'mounted-media-v1' &&
                  folderView.items.length
                "
              >
                <p>{{ t("folderMembersHelp") }}</p>
                <div class="fields">
                  <label for="dlna-folder-category">
                    {{ t("mediaCategory") }}
                    <select id="dlna-folder-category" v-model="folderCategory">
                      <option value="all">{{ t("mediaAll") }}</option>
                      <option value="audio">{{ t("mediaAudio") }}</option>
                      <option value="video">{{ t("mediaVideo") }}</option>
                      <option value="image">{{ t("mediaImage") }}</option>
                    </select>
                  </label>
                  <label for="dlna-folder-search">
                    {{ t("mediaSearch") }}
                    <input
                      id="dlna-folder-search"
                      type="search"
                      v-model="folderSearch"
                      maxlength="128"
                      autocomplete="off"
                    />
                  </label>
                </div>
                <p class="muted" id="dlna-folder-batch-help">
                  {{ t("folderBatchHelp") }}
                </p>
                <div class="actions">
                  <button
                    id="dlna-folder-add-visible"
                    type="button"
                    aria-describedby="dlna-folder-batch-help"
                    :disabled="
                      editingHeld ||
                      !folderBatch.fits ||
                      !folderBatch.additions.length
                    "
                    v-on="{ click: addVisibleMembers }"
                  >
                    {{ t("selectVisible") }} ·
                    {{ folderBatch.additions.length }}
                  </button>
                  <button
                    v-if="filteringFolder"
                    id="dlna-folder-clear-filter"
                    type="button"
                    @click="clearFolderFilter"
                  >
                    {{ t("folderClearFilter") }}
                  </button>
                </div>
                <p v-if="!visibleMembers.length" role="status">
                  {{
                    t(folderSearch ? "mediaSearchNoMatches" : "mediaNoMatches")
                  }}
                </p>
                <ul>
                  <li v-for="item in visibleMembers" :key="item.id">
                    <label>
                      <input
                        type="checkbox"
                        :id="'dlna-folder-member-' + item.id"
                        :checked="
                          !!draft.folderScope &&
                          draft.folderScope.folderId ===
                            folderView.current.id &&
                          draft.selected.some((s) => s.id === item.id)
                        "
                        :disabled="folderMemberUnavailable(folderView, item)"
                        @click="chooseFolderMember(folderView, item)"
                      /><bdi>{{ item.name }}</bdi> · {{ item.bytes }} B
                    </label>
                  </li>
                </ul>
              </template>
            </template>
          </template>
        </div>
        <p v-if="filesFailed">{{ t("filesError") }}</p>
        <p v-else-if="showCatalog && !items.length">{{ t("filesEmpty") }}</p>
        <div v-if="showCatalog && items.length" class="fields">
          <label for="dlna-media-category">
            {{ t("mediaCategory") }}
            <select
              id="dlna-media-category"
              v-model="category"
              aria-describedby="dlna-media-category-help"
            >
              <option value="all">{{ t("mediaAll") }}</option>
              <option value="audio">{{ t("mediaAudio") }}</option>
              <option value="video">{{ t("mediaVideo") }}</option>
              <option value="image">{{ t("mediaImage") }}</option>
              <option value="other">{{ t("mediaOther") }}</option>
            </select>
          </label>
          <label for="dlna-media-search">
            {{ t("mediaSearch") }}
            <input
              id="dlna-media-search"
              type="search"
              v-model="mediaSearch"
              maxlength="128"
              autocomplete="off"
            />
          </label>
          <button
            v-if="mediaSearch"
            id="dlna-media-search-clear"
            type="button"
            @click="clearMediaSearch"
          >
            {{ t("mediaSearchClear") }}
          </button>
          <p id="dlna-media-category-help" class="muted">
            {{ t("mediaCategoryHelp") }}
          </p>
        </div>
        <p
          v-if="showCatalog && items.length && !visibleItems.length"
          role="status"
        >
          {{ t(mediaNeedle ? "mediaSearchNoMatches" : "mediaNoMatches") }}
        </p>
        <div v-if="visibleAdditions.length" class="actions">
          <button
            id="dlna-select-visible"
            type="button"
            :disabled="editingHeld || !batchFits"
            :aria-describedby="
              batchFits ? undefined : 'dlna-select-visible-limit'
            "
            @click="selectVisible"
          >
            {{ t("selectVisible") }} · {{ visibleAdditions.length }}
          </button>
          <p v-if="!batchFits" id="dlna-select-visible-limit" role="status">
            {{ t("selectVisibleLimit") }}
          </p>
        </div>
        <div class="table-wrap">
          <table v-if="visibleItems.length">
            <caption>
              {{
                t("resources")
              }}
            </caption>
            <tbody>
              <tr v-for="item in visibleItems" :key="item.id">
                <td>
                  <label :for="'dlna-select-' + item.id"
                    ><input
                      :id="'dlna-select-' + item.id"
                      type="checkbox"
                      :checked="draft.selected.some((s) => s.id === item.id)"
                      :disabled="
                        editingHeld ||
                        (!draft.selected.some((s) => s.id === item.id) &&
                          draft.selected.length >= maxSelected)
                      "
                      @click="choose(item)"
                    />{{ item.name }}</label
                  >
                </td>
                <td class="technical-wrap">
                  {{ item.bytes }} B · {{ t("sourceRevision") }}
                  {{ item.revision }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <h3>
          {{ t("selected") }} · {{ draft.selected.length }}/{{
            folderSelected ? DLNA_FOLDER_MAX : maxSelected
          }}
        </h3>
        <p v-if="staleSelection" class="danger">{{ t("staleSelection") }}</p>
        <div
          v-for="{ selected, replacement, changed } in draftSourceRows"
          :key="selected.id"
          class="fields"
        >
          <label :for="'dlna-title-' + selected.id"
            >{{ t("resourceTitle")
            }}<input
              :id="'dlna-title-' + selected.id"
              v-model="selected.title"
              :readonly="!!selected.folderId"
              maxlength="512" /></label
          ><label :for="'dlna-mime-' + selected.id"
            >{{ t("mime")
            }}<select
              :id="'dlna-mime-' + selected.id"
              v-model="selected.mime"
              :disabled="!!selected.folderId"
            >
              <option value="">—</option>
              <option v-for="mime in DLNA_MIMES" :key="mime" :value="mime">
                {{ mime }}
              </option>
            </select></label
          >
          <p class="technical-wrap">
            {{ selected.id }} · {{ t("sourceRevision") }}
            {{ selected.revision }} · SHA-256 {{ selected.sha256 }}
          </p>
          <div v-if="replacement">
            <p :id="'dlna-rebind-note-' + selected.id" class="technical-wrap">
              <bdi>{{ replacement.name }}</bdi> · {{ t("sourceRevision") }}
              {{ replacement.revision }} ·
              <template v-if="changed"
                >SHA-256 {{ replacement.sha256 }} ·
              </template>
              {{ t(changed ? "replaceDraftScope" : "rebindDraftScope") }}
            </p>
            <button
              :id="
                (changed ? 'dlna-replace-content-' : 'dlna-rebind-') +
                selected.id
              "
              type="button"
              :aria-describedby="'dlna-rebind-note-' + selected.id"
              @click="rebindDraftSource(selected, replacement, changed)"
            >
              {{ t(changed ? "replaceDraftContent" : "rebindDraftSource") }}
            </button>
          </div>
          <button
            v-if="!selected.folderId"
            :id="'dlna-remove-' + selected.id"
            type="button"
            @click="removeSelection(selected.id)"
          >
            {{ t("remove") }}
          </button>
        </div>
      </fieldset>
      <fieldset
        id="dlna-network"
        :disabled="editingHeld"
        tabindex="-1"
        :aria-describedby="described('network')"
      >
        <legend>{{ t("network") }}</legend>
        <label for="dlna-mode"
          >{{ t("mode")
          }}<select id="dlna-mode" v-model="draft.mode">
            <option value="loopback">{{ t("loopback") }}</option>
            <option value="lan" :disabled="!canConfigureLAN">
              {{ t("lan") }}
            </option>
          </select></label
        >
        <div v-if="draft.mode === 'lan'" class="fields">
          <label v-for="name in networkFields" :key="name" :for="'dlna-' + name"
            >{{ t(name)
            }}<input
              :id="'dlna-' + name"
              v-model="draft[name]"
              autocomplete="off"
              maxlength="512"
          /></label>
        </div>
        <label for="dlna-cidrs"
          >{{ t("cidrs")
          }}<textarea
            id="dlna-cidrs"
            v-model="draft.cidrs"
            rows="3"
            maxlength="2048"
            class="resize-none"
          /></label
        ><label for="dlna-eventTargets"
          >{{ t("eventTargets")
          }}<textarea
            id="dlna-eventTargets"
            v-model="draft.eventTargets"
            rows="3"
            maxlength="2048"
            class="resize-none"
          />
        </label>
        <p v-if="draft.mode === 'lan'" class="warning" data-orb-avoid>
          {{ t("lanRisk") }}
        </p>
      </fieldset>
      <fieldset
        id="dlna-ssdp"
        :disabled="editingHeld"
        tabindex="-1"
        :aria-describedby="described('ssdp')"
      >
        <legend>SSDP</legend>
        <label for="dlna-ssdp-enabled"
          ><input
            id="dlna-ssdp-enabled"
            v-model="draft.ssdp"
            type="checkbox"
          />{{ t("ssdp") }}</label
        ><template v-if="draft.ssdp"
          ><div class="fields">
            <label for="dlna-ssdpListen"
              >{{ t("ssdpListen")
              }}<input
                id="dlna-ssdpListen"
                v-model="draft.ssdpListen"
                autocomplete="off"
                maxlength="128" /></label
            ><label for="dlna-maxAge"
              >{{ t("maxAge")
              }}<input
                id="dlna-maxAge"
                v-model="draft.maxAge"
                inputmode="numeric"
                maxlength="8" /></label
            ><label for="dlna-ttl"
              >{{ t("ttl")
              }}<select id="dlna-ttl" v-model="draft.ttl">
                <option value="1">1</option>
                <option value="2">2</option>
              </select></label
            >
          </div>
          <label v-if="draft.mode === 'lan'" for="dlna-multicast"
            ><input
              id="dlna-multicast"
              v-model="draft.multicast"
              type="checkbox"
            />{{ t("multicast") }}</label
          ><label for="dlna-notifyTargets"
            >{{ t("notifyTargets")
            }}<textarea
              id="dlna-notifyTargets"
              v-model="draft.notifyTargets"
              rows="3"
              maxlength="2048"
              class="resize-none"
            /></label
        ></template>
      </fieldset>
      <fieldset
        id="dlna-limits"
        :disabled="editingHeld"
        tabindex="-1"
        :aria-describedby="described('limits')"
      >
        <legend>{{ t("limitsTitle") }}</legend>
        <div class="fields">
          <label v-for="name in budgetFields" :key="name" :for="'dlna-' + name"
            >{{ t(name)
            }}<input
              :id="'dlna-' + name"
              v-model="draft[name]"
              inputmode="numeric"
              maxlength="16"
          /></label>
        </div>
      </fieldset>
      <p data-orb-avoid>{{ t("lifecycle") }}</p>
      <button
        id="dlna-prepare"
        class="primary"
        :disabled="
          held ||
          !!plan ||
          !sourceCurrent ||
          (draft.mode === 'lan' && !canConfigureLAN)
        "
      >
        {{ t("prepare") }}
      </button>
    </form>
    <ApprovalReview
      v-if="plan"
      :locale="locale"
      :busy="busy || held"
      :uncertain="false"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="reviewIdentity"
      review-id="dlna-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p data-orb-avoid>
          {{
            plan.operation === "dlna.stop" ? t("stopImpact") : t("approveHelp")
          }}
        </p>
        <p data-orb-avoid>{{ t("help") }}</p>
        <p v-if="plan.config.Network" class="warning" data-orb-avoid>
          {{ t("lanRisk") }}
        </p>
        <p data-orb-avoid>{{ t("lifecycle") }}</p></template
      ><template #diff
        ><div>
          <h3>{{ t("reviewTargets") }}</h3>
          <p v-if="plan.folderScope">{{ t("folderMembersReview") }}</p>
          <p>
            {{
              plan.config.GroupByMediaType ? t("groupMedia") : t("flatMedia")
            }}
          </p>
          <pre class="technical-wrap">{{ JSON.stringify(plan, null, 2) }}</pre>
        </div></template
      ><template #recovery
        ><p class="caption" data-orb-avoid>
          {{ t("qualification") }}
        </p></template
      ></ApprovalReview
    >
    <section
      v-if="receipt"
      id="dlna-review"
      class="surface review"
      tabindex="-1"
      :aria-label="t('check')"
    >
      <h2>{{ t("check") }}</h2>
      <p data-orb-avoid>{{ t("receiptUnverified") }}</p>
      <pre class="technical-wrap">{{ JSON.stringify(receipt, null, 2) }}</pre>
      <p class="caption" data-orb-avoid>{{ t("qualification") }}</p>
    </section>
    <section v-if="baseAllowed" class="surface">
      <h2>{{ t("saved") }}</h2>
      <p v-if="readCurrent && !data?.services.length">{{ t("empty") }}</p>
      <div v-if="data?.services.length" class="table-wrap">
        <table>
          <caption>
            {{
              t("saved")
            }}
          </caption>
          <thead>
            <tr>
              <th scope="col">{{ t("name") }}</th>
              <th scope="col">{{ t("enabled") }}</th>
              <th scope="col">{{ t("runtime") }}</th>
              <th scope="col">{{ t("reviewTargets") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="service in data.services" :key="service.name">
              <th scope="row" class="technical-wrap">{{ service.name }}</th>
              <td v-if="stopUnconfirmed(service)" colspan="2">
                <span role="status">{{ t("stopUnconfirmed") }}</span>
              </td>
              <td v-else-if="!readCurrent" colspan="2">
                {{ t(reading ? "reading" : "blocked") }}
              </td>
              <template v-else>
                <td>{{ service.enabled }}</td>
                <td>
                  {{ runtime(service.runtime) }}
                  <p>
                    {{
                      service.config.GroupByMediaType
                        ? t("groupMedia")
                        : t("flatMedia")
                    }}
                  </p>
                  <p v-if="service.address" class="technical-wrap">
                    {{ service.address }}
                  </p>
                </td>
              </template>
              <td>
                <div class="actions">
                  <button
                    :id="'dlna-load-' + service.name"
                    :aria-describedby="
                      showRestartHelp(service)
                        ? 'dlna-restart-help-' + service.name
                        : undefined
                    "
                    :disabled="
                      held ||
                      !!plan ||
                      service.runtime === 'listening' ||
                      service.runtime === 'starting' ||
                      service.runtime === 'stopping'
                    "
                    @click="replace(service)"
                  >
                    {{ t("load") }}</button
                  ><button
                    :id="'dlna-stop-' + service.name"
                    :disabled="held || !!plan || !service.enabled"
                    @click="prepare(service)"
                  >
                    {{ t("stop") }}
                  </button>
                </div>
                <p
                  v-if="showRestartHelp(service)"
                  :id="'dlna-restart-help-' + service.name"
                  class="caption"
                >
                  {{ t("restartHelp") }}
                </p>
                <details
                  :id="'dlna-saved-sources-' + service.name"
                  class="service-published"
                >
                  <summary>
                    {{ t("savedSources") }} · {{ service.selections.length }}
                  </summary>
                  <p class="muted">{{ t("savedSourcesHelp") }}</p>
                  <template v-if="service.selections[0]?.folderId">
                    <button
                      type="button"
                      :id="'dlna-folder-check-' + service.name"
                      :disabled="checkHeld || !!checkingFolder"
                      @click="checkSavedFolder(service)"
                    >
                      {{ t("checkSavedFolder") }}
                    </button>
                    <p
                      v-if="folderCheck?.service === service"
                      :id="'dlna-folder-result-' + service.name"
                      role="status"
                    >
                      {{ t(folderCheck.summary) }}
                    </p>
                  </template>
                  <ul>
                    <li
                      v-for="selection in service.selections"
                      :key="selection.fileId"
                      class="technical-wrap"
                    >
                      <strong>{{ selection.title }}</strong> ·
                      {{ selection.mime }}
                      <p>
                        {{ t("sourceRevision") }} {{ selection.revision }} ·
                        {{ sourceFreshness(service, selection) }}
                      </p>
                    </li>
                  </ul>
                </details>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<style scoped>
fieldset {
  min-inline-size: 0;
}
.table-wrap {
  min-inline-size: 0;
  max-inline-size: 100%;
  overflow-x: auto;
}
@media (max-width: 640px) {
  .table-wrap table {
    min-width: 0;
    width: 100%;
    table-layout: fixed;
  }
  .table-wrap :is(th, td) {
    overflow-wrap: anywhere;
    padding-inline: 6px;
  }
  .table-wrap .actions button {
    max-inline-size: 100%;
    white-space: normal;
  }
}
</style>
