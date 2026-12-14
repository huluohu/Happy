<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, shallowRef, watch } from "vue";
import type { Locale } from "./preferences";
import {
  davCopy,
  davQuotaCopy,
  davRefreshCreateSource,
  davVersionChangedCopy,
  davSnapshotCopy,
  davTreeSnapshotCopy,
} from "./files-dav-locales";
import {
  createDAVDirectory,
  loadDAVMkdir,
  loadDAVUpload,
  loadDAVRename,
  loadDAVDelete,
  deleteDAVFile,
  DAVDeleteUnconfirmed,
  renameDAVFile,
  uploadDAVFile,
} from "./files-dav-write-api";
import {
  davMkdirCopy,
  davUploadCopy,
  davRenameCopy,
  davMoveCopy,
  davMoveLimit,
  davChooseChildCopy,
  davBrowseMoveCopy,
  davDeleteCopy,
  davDeleteLimit,
} from "./files-dav-write-locales";
import DAVRegistrationPanel from "./DAVRegistrationPanel.vue";
import DAVCatalogPanel from "./DAVCatalogPanel.vue";
import DAVRecoveryPanel from "./DAVRecoveryPanel.vue";
import type { DAVRestoreRecord } from "./files-dav-recovery-api";
import DAVSyncPanel from "./DAVSyncPanel.vue";
import { davCatalogCopy } from "./files-dav-catalog-locales";
import { fileMessages } from "./file-browser-locales";
import { validFileName } from "./file-browser-model";
import {
  davFolderSegment,
  downloadFilesDAV,
  downloadDAVSnapshot,
  listFilesDAV,
  quotaFilesDAV,
  type DAVFile,
  type DAVQuota,
} from "./files-dav-api";

const props = defineProps<{
  active: boolean;
  authorized: boolean;
  session: string;
  owner?: string;
  blocked?: boolean;
  locale: Locale;
}>();
const enabled = computed(
  () => props.active && props.authorized && !!props.session,
);
const labels = computed(() => davCopy[props.locale]);
const quotaLabels = computed(() => davQuotaCopy[props.locale]);
const numberFormat = computed(
  () =>
    new Intl.NumberFormat(props.locale === "lzh-Hant" ? "zh-TW" : props.locale),
);
function byteLabel(bytes: string) {
  return numberFormat.value.format(BigInt(bytes)) + " B";
}

const copy = computed(() => fileMessages[props.locale]);
const refreshButton = ref<HTMLButtonElement | null>(null);
const entries = ref<DAVFile[] | null>(null);
const folder = ref<string[]>([]);
const source = ref<string | null | undefined>();
const listedSource = ref<string>();
// A failed read removes the visible rows, not the origin of the path.
// Never resolve a previously observed subfolder against a different server.
const pathSource = ref<string>();
// Preserve the latest observed identity across a same-source list refresh.
// This can restrict a recovery, never grant it. Null means a lost selection.
const recoverySource = ref<string | null | undefined>();
// A listing can identify the active source before the catalog is opened.
// Do not fall back to an unbound create after losing that view.
const needsCreateListing = ref(false);
function acceptsCreateSource(id: string) {
  if (
    (source.value && source.value !== id) ||
    (pathSource.value && pathSource.value !== id) ||
    (listedSource.value && listedSource.value !== id)
  )
    needsCreateListing.value = true;
  return !needsCreateListing.value;
}
const snapshotLabels = computed(() => davSnapshotCopy[props.locale]);
const treeSnapshotLabels = computed(() => davTreeSnapshotCopy[props.locale]);
const phase = ref<
  | "idle"
  | "list"
  | "download"
  | "quota"
  | "mkdir"
  | "upload"
  | "rename"
  | "delete"
>("idle");
const listError = ref("");
const downloadError = ref("");
const quotaError = ref("");
const quota = ref<DAVQuota | null>(null);
const handedOff = ref(false);
const mkdirLabels = computed(() => davMkdirCopy[props.locale]);
const mkdirID = ref("");
const mkdirName = ref("");
const mkdirError = ref("");
const mkdirCreated = ref(false);
// A folder read can release a fresh review, never prove an earlier POST.
type CreateLocation = { sourceId: string; folder: string[] };
const mkdirUnconfirmed = shallowRef<CreateLocation | null>(null);
let mkdirInFlight: CreateLocation | null = null;
const mkdirInput = ref<HTMLInputElement | null>(null);
const mkdirOpen = ref<HTMLButtonElement | null>(null);
function clearMkdir() {
  mkdirID.value = mkdirName.value = mkdirError.value = "";
  mkdirCreated.value = false;
}
function cancelMkdir() {
  clearMkdir();
  void nextTick(() => mkdirOpen.value?.focus());
}
const canMkdir = computed(
  () =>
    enabled.value &&
    !!props.owner &&
    !props.blocked &&
    !mkdirUnconfirmed.value &&
    folder.value.length < 8 &&
    source.value !== null,
);
const canUpload = computed(
  () =>
    enabled.value &&
    !!props.owner &&
    !props.blocked &&
    folder.value.length <= 8 &&
    source.value !== null,
);
const uploadLabels = computed(() => davUploadCopy[props.locale]);
const uploadTarget = ref<{ sourceId: string; maxBytes: number } | null>(null);
const uploadFile = ref<File | null>(null);
const uploadError = ref("");
const uploadCreated = ref(false);
const uploadInput = ref<HTMLInputElement | null>(null);
const uploadOpen = ref<HTMLButtonElement | null>(null);
const uploadUnconfirmed = shallowRef<CreateLocation | null>(null);
let uploadInFlight: CreateLocation | null = null;
function clearUpload() {
  uploadTarget.value = null;
  uploadFile.value = null;
  uploadError.value = "";
  uploadCreated.value = false;
}
function cancelUpload() {
  clearUpload();
  void nextTick(() => uploadOpen.value?.focus());
}
const renameLabels = computed(() => davRenameCopy[props.locale]);
const moveLabels = computed(() => davMoveCopy[props.locale]);
const renamePlan = ref<{
  entry: DAVFile;
  sourceId: string;
  tag: string;
} | null>(null);
const renameName = ref("");
const renameDestinationPath = ref("");
const renameMovedTo = ref<{ folder: string[]; name: string } | null>(null);
const renameError = ref("");
const renameDone = ref(false);
const renameInput = ref<HTMLInputElement | null>(null);
type ReviewStamp = { sourceId: string; expires: number; deadline: number };
type MoveReview = ReviewStamp & {
  from: string[];
  to: string[];
  oldName: string;
  newName: string;
  remaining: string[][];
};
type DeleteReview = ReviewStamp & { folder: string[]; name: string };
// Bounded, non-persistent warnings per source and operation. Only the current
// source may display paths. No validator or write capability is retained.
const reviewLimit = 16;
const reviewWindow = 10 * 60_000;
function warningBook<T extends ReviewStamp>() {
  const rows = shallowRef(new Map<string, T>());
  const timers = new Map<string, ReturnType<typeof setTimeout>>();
  const selected = computed(() =>
    rows.value.get(source.value ?? pathSource.value ?? ""),
  );
  function drop(id: string) {
    clearTimeout(timers.get(id));
    timers.delete(id);
    const next = new Map(rows.value);
    next.delete(id);
    rows.value = next;
  }
  function expire() {
    for (const [id, review] of rows.value)
      if (Date.now() >= review.expires || performance.now() >= review.deadline)
        drop(id);
  }
  function retain(review: T) {
    const { sourceId } = review;
    if (rows.value.has(sourceId)) return;
    const remaining = Math.min(
      review.expires - Date.now(),
      review.deadline - performance.now(),
    );
    if (remaining <= 0) return;
    rows.value = new Map(rows.value).set(sourceId, review);
    timers.set(
      sourceId,
      setTimeout(() => drop(sourceId), remaining),
    );
  }
  function clear() {
    for (const timer of timers.values()) clearTimeout(timer);
    timers.clear();
    rows.value = new Map();
  }
  return { rows, selected, drop, expire, retain, clear };
}
const moveBook = warningBook<MoveReview>();
const {
  rows: moves,
  selected: renameUnconfirmed,
  drop: dropMove,
  expire: expireMoves,
  retain: retainMove,
} = moveBook;
const deleteBook = warningBook<DeleteReview>();
const { rows: deletions, selected: deleteWarning } = deleteBook;
const inspectMoveDestination = computed(() => {
  const review = renameUnconfirmed.value,
    path = folder.value;
  return (event: MouseEvent) => {
    expireMoves();
    if (review && renameUnconfirmed.value === review && folder.value === path)
      return navigate(review.to, event);
  };
});
let renameInFlight: MoveReview | null = null;
type DestinationView = {
  path: string;
  select: () => void;
  up: (() => Promise<void>) | null;
  children: { name: string; open: () => Promise<void> }[];
};
const destinationView = shallowRef<DestinationView | null>(null);
function clearRename() {
  destinationView.value = null;
  renamePlan.value = null;
  renameName.value = renameError.value = "";
  renameDone.value = false;
  renameDestinationPath.value = "";
  renameMovedTo.value = null;
}
const deleteLabels = computed(() => davDeleteCopy[props.locale]);
const deletePlan = ref<{
  entry: DAVFile;
  sourceId: string;
  tag: string;
} | null>(null);
const deleteAck = ref(false);
const deleteCheckbox = ref<HTMLInputElement | null>(null);
const deleteError = ref("");
type DeleteReceipt = {
  backupId: string;
  deleted: boolean;
  sourceId: string;
  folder: string[];
  name: string;
};
const recentBackups = ref<DeleteReceipt[]>([]);
// The Files tab outlives its recovery form. Keep only the evidence needed to
// prevent a second write and recheck the original target in this same session.
const pendingRestores = ref({ records: new Map<string, DAVRestoreRecord>() });
const deleteReceipt = computed(() => recentBackups.value[0]);
function rememberBackup(record: DeleteReceipt) {
  recentBackups.value = [
    record,
    ...recentBackups.value.filter((item) => item.backupId !== record.backupId),
  ].slice(0, 12);
}
let deleteInFlight: DeleteReview | null = null;
function clearDelete() {
  deletePlan.value = null;
  deleteAck.value = false;
  deleteError.value = "";
}
function sameFolder(a: string[], b: string[]) {
  return a.length === b.length && a.every((part, i) => part === b[i]);
}
watch(
  () => props.blocked,
  (blocked) => {
    if (!blocked) return;
    if (
      (phase.value === "mkdir" ||
        phase.value === "upload" ||
        phase.value === "rename" ||
        phase.value === "delete") &&
      pending
    ) {
      const request = pending;
      request.abort();
      finish(request);
    }
    clearMkdir();
    clearUpload();
    clearRename();
    clearDelete();
    if (deleteInFlight) deleteBook.retain(deleteInFlight);
    deleteInFlight = null;
    if (renameInFlight) retainMove(renameInFlight);
    renameInFlight = null;
    if (mkdirInFlight) mkdirUnconfirmed.value = mkdirInFlight;
    mkdirInFlight = null;
    if (uploadInFlight) uploadUnconfirmed.value = uploadInFlight;
    uploadInFlight = null;
  },
  { flush: "sync" },
);
let pending: AbortController | null = null;
const links = new Map<string, ReturnType<typeof setTimeout>>();
function reset() {
  pathSource.value = undefined;
  needsCreateListing.value = false;
  clearMkdir();
  clearUpload();
  clearRename();
  clearDelete();
  deleteInFlight = null;
  renameInFlight = null;
  mkdirUnconfirmed.value = mkdirInFlight = null;
  uploadUnconfirmed.value = uploadInFlight = null;
  pending?.abort();
  pending = null;
  entries.value = null;
  listedSource.value = undefined;
  folder.value = [];
  phase.value = "idle";
  listError.value = downloadError.value = quotaError.value = "";
  quota.value = null;
  handedOff.value = false;
  for (const [url, timer] of links) {
    clearTimeout(timer);
    URL.revokeObjectURL(url);
  }
  links.clear();
}
function leavePage() {
  moveBook.clear();
  deleteBook.clear();
  recoverySource.value =
    recentBackups.value.length || pendingRestores.value.records.size
      ? null
      : undefined;
  source.value = undefined;
  reset();
}
function resetAuthority() {
  recentBackups.value = [];
  pendingRestores.value.records.clear();
  pendingRestores.value = { records: new Map() };
  leavePage();
}
function setSource(id: string | null) {
  expireMoves();
  deleteBook.expire();
  const next = id === "" ? undefined : id;
  if (source.value === next) {
    recoverySource.value = next ?? null;
    return;
  }
  if (renameInFlight) retainMove(renameInFlight);
  if (deleteInFlight) deleteBook.retain(deleteInFlight);
  reset();
  source.value = next;
  recoverySource.value = next ?? null;
  needsCreateListing.value = !!next;
}
watch(() => [props.authorized, props.session, props.owner], resetAuthority, {
  flush: "sync",
});
watch(
  () => props.active,
  (active) => {
    if (!active) leavePage();
  },
  { flush: "sync" },
);
onUnmounted(resetAuthority);
function begin(
  next:
    | "list"
    | "download"
    | "quota"
    | "mkdir"
    | "upload"
    | "rename"
    | "delete",
) {
  if (!enabled.value || pending || source.value === null) return null;
  phase.value = next;
  pending = new AbortController();
  return pending;
}
function live(request: AbortController) {
  return pending === request && !request.signal.aborted && enabled.value;
}
function finish(request: AbortController) {
  if (pending !== request) return;
  pending = null;
  phase.value = "idle";
}
function errorCode(error: unknown): string {
  if (
    typeof error === "object" &&
    error &&
    "message" in error &&
    typeof error.message === "string"
  )
    return error.message;
  return "offline";
}
function message(code: string) {
  if (code === "dav_source_changed") return davCatalogCopy[props.locale][13];
  if (code === "dav_source_not_configured") return labels.value[4];
  if (code === "dav_source_unavailable") return labels.value[3];
  if (code === "dav_source_quota_unavailable")
    return quotaLabels.value.notReported;
  if (code === "dav_source_access_denied") return labels.value[7];
  if (code === "dav_source_snapshot_ineligible") return snapshotLabels.value[2];
  if (code === "dav_source_revision_changed")
    return davVersionChangedCopy[props.locale];
  if (code === "files_forbidden") return copy.value.files_forbidden;
  if (code === "files_busy") return copy.value.files_busy;
  if (code === "files_invalid") return copy.value.files_invalid;
  return copy.value.offline;
}
function canOpen(entry: DAVFile) {
  return folder.value.length < 8 && davFolderSegment(entry.name);
}
function canDownload(entry: DAVFile) {
  return (
    validFileName(entry.name) &&
    (folder.value.length === 0 || davFolderSegment(entry.name))
  );
}
async function navigate(to: string[], event?: MouseEvent) {
  const session = props.session;
  const restoreFocus =
    event?.currentTarget && document.activeElement === event.currentTarget;
  await refresh(to);
  if (
    restoreFocus &&
    enabled.value &&
    props.session === session &&
    document.activeElement === document.body
  )
    refreshButton.value?.focus();
}
const mayDiscover = computed(
  () =>
    source.value === undefined &&
    !mkdirUnconfirmed.value &&
    !uploadUnconfirmed.value &&
    !renameUnconfirmed.value &&
    !deleteWarning.value,
);
const folderActions = computed(() => {
  const path = folder.value,
    rows = entries.value;
  const current = () => path === folder.value && rows === entries.value;
  return {
    refresh: () => current() && refresh(path, true),
    root: () => {
      if (current() && mayDiscover.value && path.length && pathSource.value)
        return refresh([], true);
    },
    parent: (event: MouseEvent) => {
      if (current() && path.length) return navigate(path.slice(0, -1), event);
    },
    quota: () => current() && checkQuota(),
    zip: () => current() && exportFolder(),
    tree: () => current() && exportFolder(true),
  };
});
function openFolder(entry: DAVFile, event: MouseEvent) {
  if (entry.directory && canOpen(entry) && entries.value?.includes(entry))
    return navigate([...folder.value, entry.name], event);
}
async function refresh(to: string[] = folder.value, discoverRoot = false) {
  const pin =
    discoverRoot && !to.length && mayDiscover.value
      ? undefined
      : (source.value ?? pathSource.value);
  const request = begin("list");
  if (!request) return;
  clearMkdir();
  clearUpload();
  clearRename();
  clearDelete();
  if (listedSource.value) needsCreateListing.value = true;
  folder.value = [...to];
  entries.value = null;
  listedSource.value = undefined;
  listError.value = downloadError.value = quotaError.value = "";
  quota.value = null;
  handedOff.value = false;
  try {
    let observed: string | undefined;
    const items = await listFilesDAV(
      props.session,
      request.signal,
      [...folder.value],
      pin,
      (id) => {
        observed = id;
      },
    );
    if (live(request)) {
      if (pathSource.value && !observed) throw Error("dav_source_changed");
      pathSource.value = observed;
      listedSource.value = observed;
      recoverySource.value =
        observed ??
        source.value ??
        (recoverySource.value === undefined ? undefined : null);
      if (observed) needsCreateListing.value = false;
      entries.value = items;
      if (
        mkdirUnconfirmed.value &&
        observed === mkdirUnconfirmed.value.sourceId &&
        sameFolder(mkdirUnconfirmed.value.folder, to)
      )
        mkdirUnconfirmed.value = null;
      if (
        uploadUnconfirmed.value &&
        observed === uploadUnconfirmed.value.sourceId &&
        sameFolder(uploadUnconfirmed.value.folder, to)
      )
        uploadUnconfirmed.value = null;
      // Reading both original folders permits fresh review only; it
      // cannot prove that the original MOVE was applied.
      expireMoves();
      const review = renameUnconfirmed.value;
      if (review && observed === review.sourceId && pin === observed) {
        const remaining = review.remaining.filter(
          (path) => !sameFolder(path, to),
        );
        if (!remaining.length) dropMove(review.sourceId);
        else if (remaining.length !== review.remaining.length)
          moves.value = new Map(moves.value).set(review.sourceId, {
            ...review,
            remaining,
          });
      }
      deleteBook.expire();
      const removal = deleteWarning.value;
      if (
        removal &&
        observed === removal.sourceId &&
        pin === observed &&
        sameFolder(removal.folder, to)
      )
        deleteBook.drop(removal.sourceId);
    }
  } catch (error) {
    if (live(request)) {
      const code = errorCode(error);
      if (code === "dav_source_changed") retireDirectory();
      listError.value = code;
    }
  } finally {
    finish(request);
  }
}
// Only a current read may retire this view. Do not discard receipts or
// warnings for writes that might already have reached the server.
function retireDirectory() {
  recoverySource.value = null;
  needsCreateListing.value = true;
  withdrawDirectory();
}
function withdrawDeniedView(code: string) {
  if (code !== "files_forbidden" && code !== "dav_source_access_denied")
    return false;
  withdrawDirectory();
  return true;
}
function withdrawInvalidDownload(code: string) {
  // A changed validator invalidates the listing and its unsent reviews,
  // not the selected source or the evidence of an earlier dispatch.
  if (code !== "dav_source_revision_changed") return withdrawDeniedView(code);
  withdrawDirectory();
  return true;
}
function withdrawDirectory() {
  if (listedSource.value) needsCreateListing.value = true;
  entries.value = null;
  listedSource.value = undefined;
  quota.value = null;
  handedOff.value = false;
  if (mkdirID.value) clearMkdir();
  if (uploadTarget.value) clearUpload();
  if (renamePlan.value) clearRename();
  if (deletePlan.value) clearDelete();
}
async function checkQuota() {
  const request = begin("quota");
  if (!request) return;
  quota.value = null;
  quotaError.value = "";
  try {
    const result = await quotaFilesDAV(
      props.session,
      request.signal,
      [...folder.value],
      source.value ?? pathSource.value,
    );
    if (live(request)) quota.value = result;
  } catch (error) {
    if (live(request)) {
      const code = errorCode(error);
      if (code === "dav_source_changed") retireDirectory();
      else withdrawDeniedView(code);
      quotaError.value = code;
    }
  } finally {
    finish(request);
  }
}
function mkdirMessage(code: string) {
  if (code === "dav_mkdir_disabled") return mkdirLabels.value[5];
  if (code === "dav_mkdir_rejected") return mkdirLabels.value[6];
  if (code === "dav_mkdir_changed" || code === "dav_mkdir_unconfirmed")
    return mkdirLabels.value[7];
  return message(code);
}
async function openMkdir() {
  if (!canMkdir.value || !props.owner || needsCreateListing.value) return;
  const req = begin("mkdir");
  if (!req) return;
  clearMkdir();
  clearUpload();
  clearRename();
  clearDelete();
  try {
    const id = await loadDAVMkdir(
      { session: props.session, owner: props.owner },
      req.signal,
    );
    if (!live(req) || !canMkdir.value) return;
    if (!acceptsCreateSource(id)) return;
    mkdirID.value = id;
    void nextTick(() => {
      if (canMkdir.value && mkdirID.value === id) mkdirInput.value?.focus();
    });
  } catch (e) {
    if (live(req)) mkdirError.value = errorCode(e);
  } finally {
    finish(req);
  }
}
async function confirmMkdir() {
  if (
    !canMkdir.value ||
    !props.owner ||
    !mkdirID.value ||
    !davFolderSegment(mkdirName.value)
  )
    return;
  const req = begin("mkdir");
  if (!req) return;
  const id = mkdirID.value;
  const target = [...folder.value];
  const owner = props.owner;
  const session = props.session;
  const name = mkdirName.value;
  clearMkdir();
  const location = { sourceId: id, folder: target };
  let created = false;
  try {
    await createDAVDirectory(
      { session, owner },
      req.signal,
      id,
      target,
      name,
      () => {
        if (!live(req)) return;
        // The first root write may precede any listing. A later read must
        // still be pinned to the source authorized by this POST.
        pathSource.value = id;
        mkdirInFlight = location;
      },
    );
    created = live(req);
  } catch (e) {
    if (live(req)) {
      const code = errorCode(e);
      if (
        [
          "dav_mkdir_disabled",
          "dav_mkdir_rejected",
          "dav_mkdir_changed",
          "files_forbidden",
          "files_busy",
          "files_invalid",
        ].includes(code)
      )
        mkdirError.value = code;
      else if (mkdirInFlight === location) mkdirUnconfirmed.value = location;
      else mkdirError.value = "offline";
    }
  } finally {
    if (mkdirInFlight === location) mkdirInFlight = null;
    finish(req);
  }
  if (created) {
    await refresh(target);
    if (
      canMkdir.value &&
      props.session === session &&
      props.owner === owner &&
      folder.value.length === target.length &&
      folder.value.every((part, i) => part === target[i])
    ) {
      mkdirCreated.value = true;
      void nextTick(() => {
        if (document.activeElement === document.body) mkdirOpen.value?.focus();
      });
    }
  }
}
function uploadMessage(code: string) {
  if (code === "dav_upload_disabled") return uploadLabels.value[4];
  if (code === "dav_upload_size") return uploadLabels.value[5];
  if (code === "dav_upload_exists") return uploadLabels.value[6];
  if (code === "dav_upload_unconfirmed") return uploadLabels.value[7];
  if (code === "dav_upload_changed") return davVersionChangedCopy[props.locale];
  return message(code);
}
async function openUpload() {
  if (
    !canUpload.value ||
    !props.owner ||
    uploadUnconfirmed.value ||
    needsCreateListing.value
  )
    return;
  const req = begin("upload");
  if (!req) return;
  clearUpload();
  clearMkdir();
  clearRename();
  clearDelete();
  try {
    const status = await loadDAVUpload(
      { session: props.session, owner: props.owner },
      req.signal,
    );
    if (!live(req) || !canUpload.value) return;
    if (!acceptsCreateSource(status.sourceId)) return;
    uploadTarget.value = status;
    void nextTick(() => uploadInput.value?.focus());
  } catch (error) {
    if (live(req)) uploadError.value = errorCode(error);
  } finally {
    finish(req);
  }
}
function selectUpload(event: Event) {
  uploadFile.value = null;
  uploadError.value = "";
  const files = (event.target as HTMLInputElement | null)?.files;
  if (!canUpload.value || !uploadTarget.value || files?.length !== 1) return;
  const file = files[0];
  if (!file || !davFolderSegment(file.name))
    uploadError.value = "files_invalid";
  else if (file.size > uploadTarget.value.maxBytes)
    uploadError.value = "dav_upload_size";
  else uploadFile.value = file;
}
async function confirmUpload() {
  const selected = uploadFile.value;
  const capability = uploadTarget.value;
  const viewedSource = source.value;
  const session = props.session;
  const owner = props.owner;
  if (
    !canUpload.value ||
    !owner ||
    !selected ||
    !capability ||
    uploadUnconfirmed.value
  )
    return;
  const req = begin("upload");
  if (!req) return;
  const target = [...folder.value];
  const location = { sourceId: capability.sourceId, folder: target };
  clearUpload();
  let stored = false;
  try {
    await uploadDAVFile(
      { session, owner },
      req.signal,
      capability.sourceId,
      target,
      selected,
      capability.maxBytes,
      () => {
        if (!live(req)) return;
        pathSource.value = location.sourceId;
        uploadInFlight = location;
      },
    );
    stored = live(req);
  } catch (error) {
    if (live(req)) {
      const code = errorCode(error);
      if (
        [
          "dav_upload_disabled",
          "dav_upload_changed",
          "dav_upload_exists",
          "dav_upload_size",
          "files_forbidden",
          "files_busy",
          "files_invalid",
        ].includes(code)
      )
        uploadError.value = code;
      else if (uploadInFlight === location) uploadUnconfirmed.value = location;
      else uploadError.value = "offline";
    }
  } finally {
    if (uploadInFlight === location) uploadInFlight = null;
    finish(req);
  }
  if (stored) {
    await refresh(target);
    if (
      canUpload.value &&
      props.session === session &&
      props.owner === owner &&
      source.value === viewedSource &&
      sameFolder(folder.value, target)
    ) {
      uploadCreated.value = true;
      void nextTick(() => {
        if (document.activeElement === document.body) uploadOpen.value?.focus();
      });
    }
  }
}
function mayRename(entry: DAVFile) {
  return (
    canUpload.value &&
    // Never evict an unresolved operation to make room for another.
    moves.value.size < reviewLimit &&
    !renameUnconfirmed.value &&
    !entry.directory &&
    !!entry.etag &&
    davFolderSegment(entry.name)
  );
}
function parseDestination(path: string) {
  if (path === "") return folder.value;
  if (path === "/") return [];
  if (!path.startsWith("/") || path.length > 2048) return null;
  const segments = path.slice(1).split("/");
  return segments.length <= 8 &&
    segments.every(
      (part) =>
        davFolderSegment(part) &&
        part === part.trim() &&
        !part.endsWith(".") &&
        part.normalize("NFC") === part &&
        !/\p{Cf}/u.test(part),
    )
    ? segments
    : null;
}
const renameDestination = computed(() =>
  parseDestination(renameDestinationPath.value),
);
// Browse inside the same registered collection without changing the Files
// pane's folder, original entry, strong validator, or pending destination.
const browseDestination = computed(() => {
  const plan = renamePlan.value;
  if (!plan || listedSource.value !== plan.sourceId || !mayRename(plan.entry))
    return null;
  const { sourceId } = plan;
  const current = () =>
    renamePlan.value === plan &&
    listedSource.value === plan.sourceId &&
    entries.value?.includes(plan.entry) &&
    plan.entry.etag === plan.tag &&
    mayRename(plan.entry);
  async function read(path: string[], previous: DestinationView | null) {
    const displayed = "/" + path.join("/");
    if (
      !current() ||
      destinationView.value !== previous ||
      !parseDestination(displayed)
    )
      return;
    const request = begin("rename");
    if (!request) return;
    renameError.value = "";
    try {
      const rows = await listFilesDAV(
        props.session,
        request.signal,
        path,
        sourceId,
      );
      if (!live(request) || !current() || destinationView.value !== previous)
        return;
      const view: DestinationView = {
        path: displayed,
        select() {
          if (
            destinationView.value !== view ||
            phase.value !== "idle" ||
            !current()
          )
            return;
          renameDestinationPath.value = displayed;
          destinationView.value = null;
        },
        up: path.length ? () => read(path.slice(0, -1), view) : null,
        children: rows
          .filter(
            (row) =>
              row.directory &&
              parseDestination(pathWithFile(path, row.name)) !== null,
          )
          .map(({ name }) => ({
            name,
            open: () => read([...path, name], view),
          })),
      };
      destinationView.value = view;
    } catch (error) {
      if (!live(request) || !current() || destinationView.value !== previous)
        return;
      const code = errorCode(error);
      if (code === "dav_source_changed" || code === "dav_source_not_configured")
        setSource(null);
      else {
        withdrawDeniedView(code);
        renameError.value = code;
      }
    } finally {
      finish(request);
    }
  }
  return () => read([], null);
});
const childDestinations = computed(() => {
  const plan = renamePlan.value;
  if (!plan || listedSource.value !== plan.sourceId || !mayRename(plan.entry))
    return null;
  const paths = (entries.value ?? [])
    .filter((entry) => entry.directory && canOpen(entry))
    .map((entry) => pathWithFile(folder.value, entry.name))
    .filter((path) => parseDestination(path) !== null);
  if (!paths.length) return null;
  return {
    paths,
    choose(event: Event) {
      const path = (event.target as HTMLSelectElement).value;
      if (
        !destinationView.value &&
        renamePlan.value === plan &&
        listedSource.value === plan.sourceId &&
        phase.value === "idle" &&
        mayRename(plan.entry) &&
        paths.includes(path)
      )
        renameDestinationPath.value = path;
    },
  };
});
const renamingAcrossFolders = computed(
  () =>
    renameDestination.value !== null &&
    !sameFolder(renameDestination.value, folder.value),
);
function pathWithFile(path: string[], name: string) {
  return "/" + [...path, name].join("/");
}
const renameValid = computed(() => {
  const plan = renamePlan.value;
  const next = renameName.value;
  return (
    !!plan &&
    !destinationView.value &&
    mayRename(plan.entry) &&
    renameDestination.value !== null &&
    davFolderSegment(next) &&
    next === next.trim() &&
    !next.endsWith(".") &&
    next.normalize("NFC") === next &&
    !/\p{Cf}/u.test(next) &&
    (renamingAcrossFolders.value ||
      plan.entry.name.toUpperCase() !== next.toUpperCase())
  );
});
function renameMessage(code: string) {
  if (code === "dav_rename_disabled") return renameLabels.value[4];
  if (code === "dav_rename_conflict") return renameLabels.value[5];
  return message(code);
}
async function openRename(entry: DAVFile) {
  if (
    !mayRename(entry) ||
    !entry.etag ||
    !props.owner ||
    !entries.value?.includes(entry)
  )
    return;
  const req = begin("rename");
  if (!req) return;
  clearMkdir();
  clearUpload();
  clearRename();
  clearDelete();
  try {
    const sourceId = await loadDAVRename(
      { session: props.session, owner: props.owner },
      req.signal,
    );
    if (!live(req) || !mayRename(entry) || !entry.etag) return;
    if (
      moves.value.has(sourceId) ||
      (source.value && source.value !== sourceId) ||
      (listedSource.value && listedSource.value !== sourceId)
    ) {
      renameError.value = "dav_source_revision_changed";
      return;
    }
    renamePlan.value = { entry, sourceId, tag: entry.etag };
    renameName.value = entry.name;
    void nextTick(() => renameInput.value?.focus());
  } catch (error) {
    if (live(req)) renameError.value = errorCode(error);
  } finally {
    finish(req);
  }
}
async function confirmRename() {
  const plan = renamePlan.value;
  const owner = props.owner;
  const session = props.session;
  const viewedSource = source.value;
  const destination = renameDestination.value;
  if (
    !plan ||
    !owner ||
    destination === null ||
    !renameValid.value ||
    !entries.value?.includes(plan.entry)
  )
    return;
  const req = begin("rename");
  if (!req) return;
  const target = [...folder.value];
  const to = renameName.value;
  const cross = !sameFolder(destination, target);
  const destinationFolder = [...destination];
  const review: MoveReview = {
    sourceId: plan.sourceId,
    expires: 0,
    deadline: 0,
    from: target,
    to: destinationFolder,
    oldName: plan.entry.name,
    newName: to,
    remaining: cross ? [target, destinationFolder] : [target],
  };
  clearRename();
  let completed = false;
  try {
    await renameDAVFile(
      { session, owner },
      req.signal,
      {
        sourceId: plan.sourceId,
        viewedSource: listedSource.value ?? viewedSource ?? undefined,
        folder: target,
        from: plan.entry.name,
        to,
        ...(cross ? { destinationFolder } : {}),
        ifMatch: plan.tag,
      },
      () => {
        // A cancelled digest read alone never creates an outstanding write.
        if (!live(req)) return;
        review.expires = Date.now() + reviewWindow;
        review.deadline = performance.now() + reviewWindow;
        pathSource.value ??= plan.sourceId;
        renameInFlight = review;
      },
    );
    completed = live(req);
  } catch (error) {
    if (live(req)) {
      const code = errorCode(error);
      if (code === "dav_rename_unconfirmed" && renameInFlight === review)
        retainMove(review);
      else renameError.value = code;
    }
  } finally {
    if (renameInFlight === review) renameInFlight = null;
    finish(req);
  }
  if (completed) {
    await refresh(target);
    if (
      canUpload.value &&
      props.session === session &&
      props.owner === owner &&
      source.value === viewedSource &&
      sameFolder(folder.value, target)
    ) {
      renameDone.value = true;
      renameMovedTo.value = cross
        ? { folder: destinationFolder, name: to }
        : null;
      void nextTick(() => {
        if (document.activeElement === document.body)
          refreshButton.value?.focus();
      });
    }
  }
}
function mayDelete(entry: DAVFile) {
  return (
    canUpload.value &&
    deletions.value.size < reviewLimit &&
    !deleteWarning.value &&
    !entry.directory &&
    !!entry.etag &&
    davFolderSegment(entry.name)
  );
}
function deleteMessage(code: string) {
  if (code === "dav_delete_disabled") return deleteLabels.value[7];
  if (
    code === "dav_source_recovery_unavailable" ||
    code === "dav_source_recovery_full"
  )
    return deleteLabels.value[8];
  if (code === "dav_source_changed") return davVersionChangedCopy[props.locale];
  return message(code);
}
async function openDelete(entry: DAVFile) {
  if (
    !mayDelete(entry) ||
    !entry.etag ||
    !props.owner ||
    !entries.value?.includes(entry)
  )
    return;
  const req = begin("delete");
  if (!req) return;
  clearMkdir();
  clearUpload();
  clearRename();
  clearDelete();
  try {
    const sourceId = await loadDAVDelete(
      { session: props.session, owner: props.owner },
      req.signal,
    );
    if (!live(req) || !mayDelete(entry) || !entry.etag) return;
    if (
      deletions.value.has(sourceId) ||
      (source.value && source.value !== sourceId) ||
      (listedSource.value && listedSource.value !== sourceId)
    ) {
      deleteError.value = "dav_source_changed";
      return;
    }
    deletePlan.value = { entry, sourceId, tag: entry.etag };
    void nextTick(() => deleteCheckbox.value?.focus());
  } catch (error) {
    if (live(req)) deleteError.value = errorCode(error);
  } finally {
    finish(req);
  }
}
async function confirmDelete() {
  const plan = deletePlan.value;
  const owner = props.owner;
  const session = props.session;
  const viewedSource = source.value;
  if (
    !plan ||
    !owner ||
    !deleteAck.value ||
    !mayDelete(plan.entry) ||
    !entries.value?.includes(plan.entry)
  )
    return;
  const req = begin("delete");
  if (!req) return;
  const target: DeleteReview = {
    sourceId: plan.sourceId,
    folder: [...folder.value],
    name: plan.entry.name,
    expires: 0,
    deadline: 0,
  };
  clearDelete();
  let receipt: string | null = null;
  try {
    const backup = await deleteDAVFile(
      { session, owner },
      req.signal,
      {
        sourceId: plan.sourceId,
        viewedSource: listedSource.value ?? viewedSource ?? undefined,
        folder: target.folder,
        name: target.name,
        ifMatch: plan.tag,
      },
      () => {
        if (!live(req)) return;
        target.expires = Date.now() + reviewWindow;
        target.deadline = performance.now() + reviewWindow;
        pathSource.value ??= plan.sourceId;
        deleteInFlight = target;
      },
    );
    if (live(req)) receipt = backup;
  } catch (error) {
    if (live(req)) {
      const code = errorCode(error);
      if (code === "dav_delete_unconfirmed" && deleteInFlight === target) {
        deleteBook.retain(target);
        if (error instanceof DAVDeleteUnconfirmed && error.backupId)
          rememberBackup({
            folder: target.folder,
            name: target.name,
            sourceId: plan.sourceId,
            backupId: error.backupId,
            deleted: false,
          });
      } else deleteError.value = code;
    }
  } finally {
    if (deleteInFlight === target) deleteInFlight = null;
    finish(req);
  }
  if (receipt) {
    rememberBackup({
      folder: target.folder,
      name: target.name,
      sourceId: plan.sourceId,
      backupId: receipt,
      deleted: true,
    });
    await refresh(target.folder);
    if (
      canUpload.value &&
      props.session === session &&
      props.owner === owner &&
      source.value === viewedSource &&
      sameFolder(folder.value, target.folder)
    ) {
      void nextTick(() => {
        if (document.activeElement === document.body)
          refreshButton.value?.focus();
      });
    }
  }
}
function handOff(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const release = () => {
    URL.revokeObjectURL(url);
    links.delete(url);
  };
  links.set(url, setTimeout(release, 60_000));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noreferrer";
  anchor.click();
  handedOff.value = true;
}

async function exportFolder(tree = false) {
  const id = listedSource.value;
  if (!id || !entries.value) return;
  const request = begin("download");
  if (!request) return;
  downloadError.value = "";
  handedOff.value = false;
  try {
    const blob = await downloadDAVSnapshot(
      props.session,
      request.signal,
      [...folder.value],
      id,
      tree,
    );
    if (live(request) && listedSource.value === id)
      handOff(blob, tree ? "happy-webdav-tree.zip" : "happy-webdav.zip");
  } catch (error) {
    if (!live(request)) return;
    const code = errorCode(error);
    if (code === "dav_source_changed") retireDirectory();
    else withdrawInvalidDownload(code);
    downloadError.value = code;
  } finally {
    finish(request);
  }
}
async function download(entry: DAVFile, event?: MouseEvent) {
  const opener = event?.currentTarget;
  const originalSession = props.session;
  if (entry.directory || !canDownload(entry) || !entries.value?.includes(entry))
    return;
  const request = begin("download");
  if (!request) return;
  downloadError.value = "";
  handedOff.value = false;
  try {
    const blob = await downloadFilesDAV(
      entry.name,
      props.session,
      request.signal,
      [...folder.value],
      listedSource.value ?? source.value ?? undefined,
      entry.etag,
    );
    if (!live(request)) return;
    handOff(blob, entry.name);
  } catch (error) {
    if (live(request)) {
      const code = errorCode(error);
      if (code === "dav_source_changed") {
        setSource(null);
        return;
      }
      downloadError.value = code;
      if (withdrawInvalidDownload(code)) {
        const restoreFocus = opener && document.activeElement === opener;
        if (restoreFocus)
          void nextTick(() => {
            if (
              enabled.value &&
              props.session === originalSession &&
              document.activeElement === document.body
            )
              refreshButton.value?.focus();
          });
      }
    }
  } finally {
    finish(request);
  }
}
</script>

<template>
  <details v-if="enabled" class="surface" data-testid="dav-files">
    <summary>{{ labels[0] }}</summary>
    <p>{{ labels[1] }}</p>
    <DAVRegistrationPanel
      :owner="owner"
      :locale="locale"
      :active="enabled"
      :session="session"
    />
    <DAVCatalogPanel
      v-if="owner"
      :locale="locale"
      :active="enabled"
      :session="session"
      :owner="owner"
      :blocked="blocked"
      @source="setSource"
    />
    <DAVSyncPanel
      v-if="owner"
      :locale="locale"
      :active="enabled"
      :session="session"
      :owner="owner"
      :blocked="blocked"
    />
    <p v-if="source === null" role="status">{{ davCatalogCopy[locale][13] }}</p>
    <div class="actions">
      <button
        ref="refreshButton"
        type="button"
        data-testid="dav-files-refresh"
        :disabled="phase !== 'idle' || source === null"
        :onClick="folderActions.refresh"
      >
        {{ copy.refresh }}
      </button>
      <button
        type="button"
        data-testid="dav-files-quota"
        :disabled="phase !== 'idle' || source === null"
        :onClick="folderActions.quota"
      >
        {{ quotaLabels.query }}
      </button>
      <button
        v-if="entries && listedSource"
        type="button"
        data-testid="dav-folder-export"
        :disabled="phase !== 'idle'"
        :title="snapshotLabels[1]"
        :onClick="folderActions.zip"
      >
        {{ snapshotLabels[0] }}
      </button>
      <button
        v-if="entries && listedSource"
        type="button"
        data-testid="dav-tree-export"
        :disabled="phase !== 'idle'"
        :title="treeSnapshotLabels[1]"
        :onClick="folderActions.tree"
      >
        {{ treeSnapshotLabels[0] }}
      </button>
      <button
        v-if="folder.length"
        type="button"
        data-testid="dav-folder-parent"
        :disabled="phase !== 'idle'"
        :onClick="folderActions.parent"
      >
        {{ labels[9] }}
      </button>
      <button
        v-if="folder.length && pathSource && mayDiscover"
        type="button"
        data-testid="dav-folder-root"
        :disabled="phase !== 'idle'"
        :onClick="folderActions.root"
      >
        {{ labels[10] }}
      </button>
      <button
        v-if="canMkdir && !mkdirID && mkdirError !== 'dav_mkdir_unconfirmed'"
        ref="mkdirOpen"
        data-testid="dav-mkdir-open"
        type="button"
        :disabled="phase !== 'idle' || needsCreateListing"
        @click="openMkdir"
      >
        {{ mkdirLabels[0] }}
      </button>
      <button
        v-if="canUpload && !uploadTarget && !uploadUnconfirmed"
        ref="uploadOpen"
        data-testid="dav-upload-open"
        type="button"
        :disabled="phase !== 'idle' || needsCreateListing"
        @click="openUpload"
      >
        {{ uploadLabels[0] }}
      </button>
    </div>
    <p v-if="needsCreateListing && owner && phase === 'idle'" role="status">
      {{ davRefreshCreateSource[locale] }}
    </p>
    <p v-if="folder.length" class="technical-wrap">
      <bdi>{{ folder.join(" / ") }}</bdi>
    </p>
    <div v-if="mkdirID && canMkdir" class="surface">
      <p>
        {{ mkdirLabels[8] }}:
        <bdi class="technical-wrap">{{
          folder.length ? folder.join(" / ") : "/"
        }}</bdi>
      </p>
      <label>
        {{ mkdirLabels[1] }}
        <input
          ref="mkdirInput"
          v-model="mkdirName"
          data-testid="dav-mkdir-name"
          type="text"
          maxlength="255"
          autocomplete="off"
        />
      </label>
      <div class="actions">
        <button
          class="primary"
          type="button"
          data-testid="dav-mkdir-confirm"
          :disabled="phase !== 'idle' || !davFolderSegment(mkdirName)"
          @click="confirmMkdir"
        >
          {{ mkdirLabels[2] }}
        </button>
        <button type="button" @click="cancelMkdir">{{ mkdirLabels[3] }}</button>
      </div>
    </div>
    <div v-if="uploadTarget && canUpload" class="surface">
      <p>
        {{ mkdirLabels[8] }}:
        <bdi class="technical-wrap">{{
          folder.length ? folder.join(" / ") : "/"
        }}</bdi>
        · {{ byteLabel(String(uploadTarget.maxBytes)) }}
      </p>
      <label>
        {{ uploadLabels[1] }}
        <input
          ref="uploadInput"
          type="file"
          data-testid="dav-upload-file"
          @change="selectUpload"
        />
      </label>
      <p v-if="uploadFile">
        <bdi class="technical-wrap">{{ uploadFile.name }}</bdi> ·
        {{ byteLabel(String(uploadFile.size)) }}
      </p>
      <div class="actions">
        <button
          class="primary"
          type="button"
          data-testid="dav-upload-confirm"
          :disabled="phase !== 'idle' || !uploadFile"
          @click="confirmUpload"
        >
          {{ uploadLabels[2] }}
        </button>
        <button type="button" @click="cancelUpload">
          {{ mkdirLabels[3] }}
        </button>
      </div>
    </div>
    <p
      v-if="uploadUnconfirmed"
      role="alert"
      data-testid="dav-upload-unconfirmed"
    >
      {{ uploadLabels[7] }}
      <bdi class="technical-wrap">{{
        uploadUnconfirmed.folder.length
          ? uploadUnconfirmed.folder.join(" / ")
          : "/"
      }}</bdi>
    </p>
    <p v-else-if="uploadError" role="alert">{{ uploadMessage(uploadError) }}</p>
    <p v-if="uploadCreated" role="status" data-testid="dav-upload-created">
      {{ uploadLabels[3] }}
    </p>
    <p v-if="mkdirUnconfirmed" role="alert" data-testid="dav-mkdir-unconfirmed">
      {{ mkdirLabels[7] }}
      <bdi class="technical-wrap">{{
        mkdirUnconfirmed.folder.length
          ? mkdirUnconfirmed.folder.join(" / ")
          : "/"
      }}</bdi>
    </p>
    <p v-else-if="mkdirError" role="alert">{{ mkdirMessage(mkdirError) }}</p>
    <p v-if="mkdirCreated" role="status" data-testid="dav-mkdir-created">
      {{ mkdirLabels[4] }}
    </p>
    <div v-if="renamePlan && canUpload" class="surface">
      <p>
        {{ mkdirLabels[8] }}:
        <bdi class="technical-wrap">{{
          folder.length ? folder.join(" / ") : "/"
        }}</bdi>
      </p>
      <p>
        <bdi class="technical-wrap">{{ renamePlan.entry.name }}</bdi>
      </p>
      <label>
        {{ renameLabels[1] }}
        <input
          ref="renameInput"
          v-model="renameName"
          type="text"
          maxlength="255"
          autocomplete="off"
          data-testid="dav-rename-name"
        />
      </label>
      <button
        v-if="browseDestination && !destinationView"
        type="button"
        data-testid="dav-move-browse"
        :disabled="phase !== 'idle'"
        :onClick="browseDestination"
      >
        {{ davBrowseMoveCopy[locale][0] }}
      </button>
      <fieldset v-if="destinationView" :disabled="phase !== 'idle'">
        <legend>{{ davBrowseMoveCopy[locale][0] }}</legend>
        <p>
          <bdi class="technical-wrap">{{ destinationView.path }}</bdi>
        </p>
        <button
          v-if="destinationView.up"
          type="button"
          data-testid="dav-move-up"
          :onClick="destinationView.up"
        >
          {{ labels[9] }}
        </button>
        <ul v-if="destinationView.children.length">
          <li v-for="child in destinationView.children" :key="child.name">
            <button
              type="button"
              data-testid="dav-move-enter"
              :onClick="child.open"
            >
              {{ labels[8] }} ·
              <bdi class="technical-wrap">{{ child.name }}</bdi>
            </button>
          </li>
        </ul>
        <div class="actions">
          <button
            type="button"
            data-testid="dav-move-select"
            :onClick="destinationView.select"
          >
            {{ davBrowseMoveCopy[locale][1] }}
          </button>
          <button
            type="button"
            data-testid="dav-move-dismiss"
            @click="destinationView = null"
          >
            {{ mkdirLabels[3] }}
          </button>
        </div>
      </fieldset>
      <label v-if="childDestinations && !destinationView">
        {{ davChooseChildCopy[locale] }}
        <select
          aria-describedby="dav-rename-destination-help"
          data-testid="dav-rename-child"
          :disabled="phase !== 'idle'"
          :value="
            childDestinations.paths.includes(renameDestinationPath)
              ? renameDestinationPath
              : ''
          "
          :onChange="childDestinations.choose"
        >
          <option value="" disabled>…</option>
          <option
            v-for="path in childDestinations.paths"
            :key="path"
            :value="path"
          >
            {{ path }}
          </option>
        </select>
      </label>
      <label>
        {{ moveLabels[1] }}
        <input
          v-model="renameDestinationPath"
          :disabled="!!destinationView || phase !== 'idle'"
          type="text"
          maxlength="2048"
          autocomplete="off"
          aria-describedby="dav-rename-destination-help"
          data-testid="dav-rename-destination"
        />
      </label>
      <p id="dav-rename-destination-help">{{ moveLabels[2] }}</p>
      <p
        v-if="renameValid && renameDestination"
        data-testid="dav-rename-preview"
      >
        <bdi class="technical-wrap">{{
          pathWithFile(renameDestination, renameName)
        }}</bdi>
      </p>
      <div class="actions">
        <button
          class="primary"
          type="button"
          data-testid="dav-rename-confirm"
          :disabled="phase !== 'idle' || !renameValid"
          @click="confirmRename"
        >
          {{ renamingAcrossFolders ? moveLabels[3] : renameLabels[2] }}
        </button>
        <button type="button" @click="clearRename">{{ mkdirLabels[3] }}</button>
      </div>
    </div>
    <p
      v-if="canUpload && moves.size >= reviewLimit && !renameUnconfirmed"
      role="status"
      data-testid="dav-move-limit"
    >
      {{ davMoveLimit[locale] }}
    </p>
    <p
      v-if="renameUnconfirmed"
      role="alert"
      data-testid="dav-rename-unconfirmed"
    >
      {{
        sameFolder(renameUnconfirmed.from, renameUnconfirmed.to)
          ? renameLabels[6]
          : moveLabels[6]
      }}
      <bdi class="technical-wrap">{{
        pathWithFile(renameUnconfirmed.from, renameUnconfirmed.oldName)
      }}</bdi>
      →
      <bdi class="technical-wrap">{{
        pathWithFile(renameUnconfirmed.to, renameUnconfirmed.newName)
      }}</bdi>
      <button
        v-if="!sameFolder(renameUnconfirmed.from, renameUnconfirmed.to)"
        type="button"
        :disabled="phase !== 'idle'"
        :onClick="inspectMoveDestination"
      >
        {{ moveLabels[5] }}
      </button>
    </p>
    <p v-else-if="renameError" role="alert">{{ renameMessage(renameError) }}</p>
    <p v-if="renameDone" role="status" data-testid="dav-rename-done">
      {{ renameMovedTo ? moveLabels[4] + ": " : renameLabels[3] }}
      <bdi v-if="renameMovedTo" class="technical-wrap">{{
        pathWithFile(renameMovedTo.folder, renameMovedTo.name)
      }}</bdi>
      <button
        v-if="renameMovedTo"
        type="button"
        :disabled="phase !== 'idle'"
        data-testid="dav-move-open-destination"
        @click="navigate(renameMovedTo.folder, $event)"
      >
        {{ moveLabels[5] }}
      </button>
    </p>
    <div v-if="deletePlan && canUpload" class="surface">
      <p>
        {{ mkdirLabels[8] }}:
        <bdi class="technical-wrap">{{
          folder.length ? folder.join(" / ") : "/"
        }}</bdi>
      </p>
      <p>
        <bdi class="technical-wrap">{{ deletePlan.entry.name }}</bdi>
      </p>
      <p>{{ deleteLabels[1] }}</p>
      <label>
        <input
          ref="deleteCheckbox"
          v-model="deleteAck"
          type="checkbox"
          data-testid="dav-delete-ack"
        />
        {{ deleteLabels[2] }}
      </label>
      <div class="actions">
        <button
          type="button"
          class="danger"
          data-testid="dav-delete-confirm"
          :disabled="phase !== 'idle' || !deleteAck"
          @click="confirmDelete"
        >
          {{ deleteLabels[3] }}
        </button>
        <button type="button" @click="clearDelete">{{ mkdirLabels[3] }}</button>
      </div>
    </div>
    <p
      v-if="canUpload && deletions.size >= reviewLimit && !deleteWarning"
      role="status"
      data-testid="dav-delete-limit"
    >
      {{ davDeleteLimit[locale] }}
    </p>
    <p v-if="deleteWarning" role="alert" data-testid="dav-delete-unconfirmed">
      {{ deleteLabels[6] }}
      <bdi class="technical-wrap">{{
        [...deleteWarning.folder, deleteWarning.name].join(" / ")
      }}</bdi>
    </p>
    <p v-else-if="deleteError" role="alert">{{ deleteMessage(deleteError) }}</p>
    <p v-if="deleteReceipt" role="status" data-testid="dav-delete-receipt">
      <span v-if="deleteReceipt.deleted">{{ deleteLabels[4] }} </span>
      <bdi class="technical-wrap">{{ deleteReceipt.sourceId }}</bdi> /
      <bdi class="technical-wrap">{{ deleteReceipt.name }}</bdi> ·
      {{ deleteLabels[5] }}:
      <code class="technical-wrap">{{ deleteReceipt.backupId }}</code>
    </p>
    <DAVRecoveryPanel
      v-if="owner"
      :active="enabled"
      :session="session"
      :owner="owner"
      :locale="locale"
      :blocked="blocked"
      :current-source="recoverySource"
      :receipt="deleteReceipt?.backupId"
      :recent="recentBackups"
      :pending-restores="pendingRestores"
    />
    <p v-if="phase !== 'idle'" role="status">{{ copy.pending }}</p>
    <p v-if="listError" role="alert">{{ message(listError) }}</p>
    <p v-if="downloadError" role="alert">{{ message(downloadError) }}</p>
    <p v-if="quotaError" role="alert">{{ message(quotaError) }}</p>
    <div v-if="quota" role="status" data-testid="dav-quota-result">
      <p>{{ quotaLabels.hint }}</p>
      <dl>
        <dt>{{ quotaLabels.used }}</dt>
        <dd>
          <bdi class="technical-wrap">{{ byteLabel(quota.usedBytes) }}</bdi>
        </dd>
        <dt>{{ quotaLabels.available }}</dt>
        <dd v-if="quota.availableBytes !== undefined">
          <bdi class="technical-wrap">{{
            byteLabel(quota.availableBytes)
          }}</bdi>
        </dd>
        <dd v-else>{{ quotaLabels[quota.availableState] }}</dd>
      </dl>
    </div>
    <p v-if="handedOff" role="status">{{ copy.handedOff }}</p>
    <p v-if="entries?.length === 0" role="status">{{ labels[2] }}</p>
    <ul v-else-if="entries?.length">
      <li v-for="entry in entries" :key="entry.name">
        <bdi class="technical-wrap">{{ entry.name }}</bdi>
        <button
          v-if="entry.directory && canOpen(entry)"
          type="button"
          data-testid="dav-folder-open"
          :disabled="phase !== 'idle'"
          :aria-label="labels[8] + ': ' + entry.name"
          @click="openFolder(entry, $event)"
        >
          {{ labels[8] }}
        </button>
        <span v-else-if="entry.directory"> ({{ labels[5] }})</span>
        <span v-else-if="!canDownload(entry)"> ({{ labels[6] }})</span>
        <button
          v-else
          type="button"
          :disabled="phase !== 'idle'"
          :aria-label="copy.download + ': ' + entry.name"
          @click="download(entry, $event)"
        >
          {{ copy.download }}
        </button>
        <button
          v-if="mayRename(entry) && !renamePlan"
          type="button"
          data-testid="dav-rename-open"
          :disabled="phase !== 'idle'"
          :aria-label="moveLabels[0] + ': ' + entry.name"
          @click="openRename(entry)"
        >
          {{ moveLabels[0] }}
        </button>
        <button
          v-if="mayDelete(entry) && !deletePlan"
          type="button"
          data-testid="dav-delete-open"
          :disabled="phase !== 'idle'"
          :aria-label="deleteLabels[0] + ': ' + entry.name"
          @click="openDelete(entry)"
        >
          {{ deleteLabels[0] }}
        </button>
      </li>
    </ul>
  </details>
</template>
