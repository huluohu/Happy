<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, shallowRef, watch } from "vue";
import type { Locale } from "./preferences.ts";
import { fileMessages } from "./file-browser-locales.ts";
import {
  fileSHA256,
  filterFiles,
  sortVisibleFiles,
  type FileSortOrder,
  validFileName,
  type FileItem,
} from "./file-browser-model.ts";
import { BlobArtifact } from "./download-artifact.ts";
import {
  APIError,
  type FolderUploadControls,
  type MountedMediaReview,
} from "./api";
import OwnedMountedMediaIntake from "./OwnedMountedMediaIntake.vue";
import {
  isSameMountedMediaKind,
  ownedFolderTrashItem,
  ownedMountedVisibilitySelection,
  MAX_FOLDER_UPLOAD_BYTES,
} from "./owned-folders-model.ts";
import { mountedMediaCopy } from "./owned-mounted-media-locales.ts";
import type {
  Folder,
  FolderCreate,
  FolderMove,
  FolderMoveFile,
  FolderRename,
  FolderRenameFile,
  FolderTrashFile,
  FolderView,
} from "./owned-folders-model.ts";
import {
  ownedFolderCopy,
  ownedMoveCopy,
  ownedFileCopy,
  ownedSingleMoveCopy,
  ownedRenameCopy,
  ownedDirectoryRenameCopy,
  ownedTrashCopy,
  ownedSavedCopy,
} from "./owned-folders-locales.ts";

const props = defineProps<{
  locale: Locale;
  scope: string;
  canCreate: boolean;
  librarySeen?: boolean;
  trashReadback?: "available" | "held";
  list: (id: string, scope: string, signal: AbortSignal) => Promise<FolderView>;
  create: (
    input: FolderCreate,
    scope: string,
    signal: AbortSignal,
  ) => Promise<Folder>;
  move: (
    input: FolderMove,
    name: string,
    scope: string,
    signal: AbortSignal,
  ) => Promise<Folder>;
  moveFile: (
    input: FolderMoveFile,
    current: FileItem,
    scope: string,
    signal: AbortSignal,
    mounted?: { from: FolderView; to: FolderView; beforeDispatch: () => void },
  ) => Promise<FileItem>;
  renameFolder: (
    input: FolderRename,
    scope: string,
    signal: AbortSignal,
  ) => Promise<Folder>;
  renameFile: (
    input: FolderRenameFile,
    current: FileItem,
    scope: string,
    signal: AbortSignal,
    mountedView?: FolderView,
    reviewLive?: () => boolean,
  ) => Promise<FileItem>;
  setFileTrashed?: (
    input: FolderTrashFile,
    current: FileItem,
    toTrash: boolean,
    scope: string,
    signal: AbortSignal,
    mountedView?: FolderView,
    onDispatch?: () => void,
    reviewLive?: () => boolean,
  ) => Promise<FileItem>;
  upload: (
    input: FolderCreate,
    file: File,
    scope: string,
    signal: AbortSignal,
    controls: FolderUploadControls,
  ) => Promise<FileItem>;
  mediaIntake?: {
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
      controls: { current: () => boolean; dispatched: () => void },
    ) => Promise<FileItem>;
    cancel: (id: string, scope: string, signal: AbortSignal) => Promise<void>;
  };
  download: (
    parent: string,
    item: FileItem,
    scope: string,
    signal: AbortSignal,
    mountedView?: FolderView,
  ) => Promise<Blob>;
}>();
const copy = computed(() => ({
  ...ownedFolderCopy[props.locale],
  ...ownedMoveCopy[props.locale],
  ...ownedFileCopy[props.locale],
  ...ownedSingleMoveCopy[props.locale],
  ...ownedRenameCopy[props.locale],
  reviewExpired: mountedMediaCopy[props.locale].expired,
  ...ownedDirectoryRenameCopy[props.locale],
  ...ownedTrashCopy[props.locale],
}));
const opened = ref(false),
  target = ref("root");
const returnParent = ref("");
// Only a matching parent listing and child read establish a refresh fallback.
let verifiedParent = false;
const parentButton = ref<HTMLButtonElement>();
function returnToParent(event: Event) {
  if (
    !parentButton.value ||
    event.target !== parentButton.value ||
    !returnParent.value ||
    working.value ||
    view.value
  )
    return;
  return load(returnParent.value, true);
}
const view = ref<FolderView | null>(null),
  name = ref("");
let heldFolderDraft: {
  scope: string;
  folder: Folder;
  stamp: string;
  profile: FolderView["mountedMedia"];
  text: string;
} | null = null;
// Do not keep this draft in a usable form while the library is unavailable.
// The opaque listing marker binds an enrollment, not a physical disk.
function holdFolderDraft(prior: FolderView | null, scope: string) {
  if (prior) {
    const stamp = prior.observation ?? "";
    heldFolderDraft =
      name.value && /^[a-f0-9]{64}$/.test(stamp)
        ? {
            scope,
            folder: { ...prior.current },
            stamp,
            profile: prior.mountedMedia,
            text: name.value,
          }
        : null;
  }
  name.value = "";
}
function recoverFolderDraft(next: FolderView, scope: string) {
  const draft = heldFolderDraft;
  heldFolderDraft = null;
  if (
    draft?.scope === scope &&
    draft.stamp === next.observation &&
    draft.profile === next.mountedMedia &&
    draft.folder.id === next.current.id &&
    draft.folder.parent === next.current.parent &&
    draft.folder.name === next.current.name &&
    draft.folder.revision === next.current.revision
  )
    name.value = draft.text;
}

// Presentation only: keep the original rows and order for every decision,
// receipt check and request. A new listing always starts unfiltered.
const query = ref("");
const order = ref<FileSortOrder>("catalog");
const searchInput = ref<HTMLInputElement>();
const labels = computed(() => fileMessages[props.locale]);
const folderNames = new Intl.Collator(undefined, { numeric: true });
watch(
  view,
  () => {
    query.value = "";
    order.value = "catalog";
  },
  { flush: "sync" },
);
const visible = computed(() => {
  const listing = view.value;
  if (!listing) return null;
  const term = query.value.normalize("NFC");
  const children = listing.children.filter((row) => row.name.includes(term));
  if (order.value === "name")
    children.sort((a, b) => folderNames.compare(a.name, b.name));
  const items = sortVisibleFiles(
    filterFiles(listing.items, term, false),
    order.value,
  );
  const trash = props.setFileTrashed
    ? sortVisibleFiles(
        filterFiles(listing.trash ?? [], term, true),
        order.value,
      )
    : [];
  return {
    children,
    items,
    trash,
    empty: !children.length && !items.length && !trash.length,
  };
});
function clearQuery() {
  query.value = "";
  searchInput.value?.focus();
}
const working = ref<"read" | "write" | "media" | "">("");
const status = ref<keyof typeof copy.value | "">("");
// Missing storage cannot distinguish first use from a disconnected library.
// A successful listing in this authority rules out first use even after close.
const emit = defineEmits<{ "library-seen": [scope: string] }>();
const knownLibrary = ref(false);
const firstUse = ref(false);
const mountedSetup = ref(false);
const setupOffer = computed(() =>
  props.scope &&
  props.canCreate &&
  opened.value &&
  !knownLibrary.value &&
  !props.librarySeen &&
  target.value === "root" &&
  status.value === "storageUnavailable"
    ? { scope: props.scope, first: firstUse.value, mounted: mountedSetup.value }
    : null,
);
function clearSetup() {
  firstUse.value = false;
  mountedSetup.value = false;
}
function chooseSetup(
  offer: NonNullable<typeof setupOffer.value>,
  profile = false,
) {
  if (setupOffer.value !== offer) return;
  if (!profile) {
    if (offer.first) clearSetup();
    else firstUse.value = true;
  } else if (offer.first) mountedSetup.value = !offer.mounted;
}
const needsRead = ref(false);
const trashItem = shallowRef<FileItem | null>(null);
const trashConfirm = ref<HTMLButtonElement>();
// Only metadata from this open owner view survives a lost reply. Refresh
// can check the transition but cannot establish who performed it.
type TrashObservation = {
  marker?: string;
  sent: boolean;
  awaitingRead?: "unconfirmed" | "acknowledged";
  readUntil?: { wall: number; monotonic: number };
  unchangedAfterDispatch?: boolean;
  folder: Folder;
  version: number;
  generation: number;
  mountedMedia: FolderView["mountedMedia"];
  item: FileItem;
};
let pendingTrashRead: TrashObservation | null = null;
const collapsedTrash = shallowRef<TrashObservation | null>(null);
function matchesTrash(next: FolderView, changed = true) {
  const prior = pendingTrashRead;
  if (!prior) return false;
  const { folder, item } = prior;
  const trashed = changed ? !item.trashed : item.trashed;
  const rows = trashed ? (next.trash ?? []) : next.items;
  const revisionIncrement = Number(changed);
  return (
    next.current.id === folder.id &&
    next.current.name === folder.name &&
    next.current.parent === folder.parent &&
    next.current.revision === folder.revision + revisionIncrement &&
    next.version === prior.version + revisionIncrement &&
    next.generation === prior.generation + revisionIncrement &&
    next.mountedMedia === prior.mountedMedia &&
    rows.some(
      (row) =>
        row.id === item.id &&
        row.revision === item.revision + revisionIncrement &&
        row.trashed === trashed &&
        row.name === item.name &&
        row.bytes === item.bytes &&
        row.sha256 === item.sha256,
    )
  );
}
function waitingOnTrash(item: FileItem) {
  return (
    !!pendingTrashRead?.unchangedAfterDispatch &&
    pendingTrashRead.item.id === item.id
  );
}
function reconcileTrash(next: FolderView) {
  const prior = pendingTrashRead;
  if (!prior) return;
  const { item, awaitingRead, readUntil } = prior;
  const withinWindow =
    awaitingRead !== "unconfirmed" ||
    (!!readUntil &&
      Date.now() < readUntil.wall &&
      performance.now() < readUntil.monotonic);
  if (
    prior.sent &&
    awaitingRead === "unconfirmed" &&
    props.canCreate &&
    props.trashReadback !== "held" &&
    withinWindow &&
    matchesTrash(next, false)
  ) {
    // An exact pre-write snapshot does not settle a dispatched operation.
    // Retain the evidence (not the request) for another explicit read.
    prior.unchangedAfterDispatch = true;
    status.value = "trashUnknown";
    return;
  }
  const matched = withinWindow && matchesTrash(next);
  pendingTrashRead = null;
  status.value = !matched
    ? awaitingRead === "acknowledged"
      ? "trashReadMismatch"
      : "trashMismatch"
    : item.trashed
      ? "foundInFolder"
      : "foundInTrash";
}
type RenameChoice =
  | { kind: "folder"; row: Folder }
  | {
      kind: "file";
      row: FileItem;
      mounted?: {
        catalog: FolderView;
        wallDeadline: number;
        monotonicDeadline: number;
      };
    };
const renameChoice = shallowRef<RenameChoice | null>(null);
const renameItem = computed(() => renameChoice.value?.row);
const renameFolderChosen = computed(
  () => renameChoice.value?.kind === "folder",
);
const mountedRename = computed(() =>
  renameChoice.value?.kind === "file" ? renameChoice.value.mounted : undefined,
);
const mediaCopy = computed(() => mountedMediaCopy[props.locale]);
const mountedReviewLifetime = 75_000;

// The original POST may have committed without a reply. Only compare the
// next explicit read, never infer a receipt or retain an executable request.
type RenameObservation = {
  scope: string;
  folder: Folder;
  row: Folder | FileItem;
  name: string;
  version: number;
  generation: number;
  marker: string;
  profile: FolderView["mountedMedia"];
  wall: number;
  monotonic: number;
};
let renameObservation: RenameObservation | null = null;
function matchesRename(next: FolderView) {
  const prior = renameObservation;
  if (
    !prior ||
    !props.canCreate ||
    props.trashReadback === "held" ||
    prior.scope !== props.scope ||
    Date.now() >= prior.wall ||
    performance.now() >= prior.monotonic ||
    next.observation !== prior.marker ||
    next.mountedMedia !== prior.profile ||
    next.version !== prior.version + 1 ||
    next.generation !== prior.generation + 1 ||
    next.current.id !== prior.folder.id ||
    next.current.parent !== prior.folder.parent ||
    next.current.name !== prior.folder.name ||
    next.current.revision !== prior.folder.revision + 1
  )
    return false;
  const { row, name } = prior;
  const entries = [...next.children, ...next.items, ...(next.trash ?? [])];
  if (
    entries.some((x) => x.name === row.name) ||
    entries.filter((x) => x.name === name).length !== 1
  )
    return false;
  const same = (x: Folder | FileItem) =>
    x.id === row.id && x.name === name && x.revision === row.revision + 1;
  return "parent" in row
    ? next.children.some((x) => same(x) && x.parent === row.parent)
    : next.items.some(
        (x) =>
          same(x) &&
          !x.trashed &&
          x.bytes === row.bytes &&
          x.sha256 === row.sha256,
      );
}

const renameName = ref("");
const renameInput = ref<HTMLInputElement>();
function clearRename() {
  renameChoice.value = null;
  renameName.value = "";
}
function selectRename(item: FileItem) {
  return selectRenameEntry({ kind: "file", row: item });
}
async function selectRenameEntry(choice: RenameChoice) {
  if (
    !opened.value ||
    !(choice.kind === "folder"
      ? view.value?.children.includes(choice.row)
      : view.value?.items.includes(choice.row)) ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !props.canCreate
  )
    return;
  const latest = view.value;
  if (choice.kind === "file" && choice.row.bytes > MAX_FOLDER_UPLOAD_BYTES) {
    if (
      !latest ||
      latest.current.id === "root" ||
      latest.mountedMedia !== "mounted-media-v1"
    )
      return;
    choice = {
      kind: "file",
      row: choice.row,
      mounted: {
        catalog: latest,
        wallDeadline: Date.now() + mountedReviewLifetime,
        monotonicDeadline: performance.now() + mountedReviewLifetime,
      },
    };
  }
  clearPayloadUI();
  status.value = "";
  renameChoice.value = choice;
  renameName.value = choice.row.name;
  await nextTick();
  if (renameChoice.value === choice)
    renameInput.value?.focus({ preventScroll: true });
}
async function cancelRename() {
  if (working.value || !renameItem.value) return;
  clearRename();
  status.value = "";
  await nextTick();
  if (opened.value) heading.value?.focus({ preventScroll: true });
}
const uploadFile = shallowRef<File | null>(null);
const uploadProgress = shallowRef<{
  confirmed: number;
  total: number;
  cancel?: () => void;
} | null>(null);
// This is a per-open preflight, not an enrollment or server policy.
// The root and legacy catalogs do not attest placement.
const requireMount = ref(false);
let placementEpoch = 0;
const mountedTarget = computed(
  () =>
    view.value?.current.id !== "root" &&
    view.value?.mountedMedia === "mounted-media-v1",
);
const mountBlocked = computed(() => requireMount.value && !mountedTarget.value);
watch(
  requireMount,
  () => {
    placementEpoch++;
  },
  { flush: "sync" },
);
const artifact = new BlobArtifact();
const save = shallowRef<{
  url: string;
  name: string;
  bytes: number;
  sha256: string;
} | null>(null);
const copyPanel = ref<HTMLDetailsElement>();
const copyPicker = ref<HTMLInputElement>();
// File.arrayBuffer cannot be cancelled. Allow one successor to proceed
// while a retired read drains, without queuing an unbounded set of copies.
const pendingCopies = ref(0);
const currentCopyBusy = ref(false);
const copyChecking = computed(
  () => currentCopyBusy.value || pendingCopies.value >= 2,
);
const copyResult = ref<
  | "localCopyMatch"
  | "mismatch"
  | "localSelectionTooLarge"
  | "localCopyUnavailable"
  | "localCopyChecking"
  | ""
>("");
// A catalog comparison and a downloaded-copy check are distinct. Never
// replace the prepared download or adopt a different row by name.
const catalogCopy = shallowRef<FileItem | null>(null);
const copySource = computed(() => {
  const source = catalogCopy.value ?? save.value;
  return props.scope &&
    props.canCreate &&
    !working.value &&
    !needsRead.value &&
    source &&
    source.bytes <= MAX_FOLDER_UPLOAD_BYTES
    ? source
    : null;
});
let copyEpoch = 0;
watch(
  copySource,
  () => {
    copyEpoch++;
    currentCopyBusy.value = false;
    copyResult.value = "";
    if (copyPicker.value) copyPicker.value.value = "";
  },
  { flush: "sync" },
);
async function verifySavedCopy(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  const source = copySource.value;
  if (input !== copyPicker.value || !source || copyChecking.value) return;
  copyResult.value = "";
  if (!file) return;
  if (file.size > MAX_FOLDER_UPLOAD_BYTES) {
    copyResult.value = "localSelectionTooLarge";
    return;
  }
  if (file.size !== source.bytes) {
    copyResult.value = "mismatch";
    return;
  }
  const epoch = copyEpoch;
  const live = () => epoch === copyEpoch && source === copySource.value;
  currentCopyBusy.value = true;
  pendingCopies.value++;
  copyResult.value = "localCopyChecking";
  let bytes: Uint8Array | undefined;
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
    if (!live()) return;
    if (bytes.byteLength !== source.bytes) throw Error("incomplete local read");
    const digest = await fileSHA256(bytes);
    if (live())
      copyResult.value =
        digest === source.sha256 ? "localCopyMatch" : "mismatch";
  } catch {
    if (live()) copyResult.value = "localCopyUnavailable";
  } finally {
    bytes?.fill(0);
    pendingCopies.value--;
    if (live()) currentCopyBusy.value = false;
  }
}
const mountedSaveLifetime = 60_000;
let mountedSaveTimer: ReturnType<typeof setTimeout> | undefined;
let mountedSaveDeadline: { wall: number; monotonic: number } | undefined;
function clearSave() {
  if (mountedSaveTimer !== undefined) clearTimeout(mountedSaveTimer);
  mountedSaveTimer = undefined;
  mountedSaveDeadline = undefined;
  artifact.clear();
  save.value = null;
}
function expireMountedSave() {
  clearSave();
  if (status.value === "ready") status.value = "";
}
function savePrepared(event: MouseEvent) {
  if (
    mountedSaveDeadline &&
    (Date.now() >= mountedSaveDeadline.wall ||
      performance.now() >= mountedSaveDeadline.monotonic)
  ) {
    event.preventDefault();
    expireMountedSave();
  }
}
function clearPayloadUI() {
  clearSave();
  uploadFile.value = null;
}
// A mobile picker can outlive the folder or write access that opened it.
// Retire both the native control and its callback, even on an A → B → A change.
const pickerEpoch = ref(0);
watch(
  [view, requireMount, () => props.scope, () => props.canCreate],
  () => {
    pickerEpoch.value++;
    uploadFile.value = null;
  },
  { flush: "sync" },
);
const pickerChange = computed(() => {
  const epoch = pickerEpoch.value;
  return (event: Event) => selectFile(event, epoch);
});
const uploadPicker = ref<HTMLInputElement>();
const clearSelection = computed(() => {
  const selected = uploadFile.value;
  const epoch = pickerEpoch.value;
  return async () => {
    if (
      !selected ||
      selected !== uploadFile.value ||
      epoch !== pickerEpoch.value ||
      working.value
    )
      return;
    // Retire the input too: a late picker event cannot reselect this File.
    uploadFile.value = null;
    const next = ++pickerEpoch.value;
    await nextTick();
    if (next === pickerEpoch.value) uploadPicker.value?.focus();
  };
});
function selectFile(event: Event, epoch: number) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (
    epoch !== pickerEpoch.value ||
    !opened.value ||
    !view.value ||
    mountBlocked.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !props.canCreate
  )
    return;
  uploadFile.value = null;
  if (!file) return;
  if (!validFileName(file.name) || file.size > MAX_FOLDER_UPLOAD_BYTES) {
    status.value = "uploadInvalid";
    return;
  }
  uploadFile.value = file;
  status.value = "";
}
type MoveChoice =
  | { kind: "folder"; row: Folder }
  | { kind: "file"; row: FileItem };
const picked = ref<(MoveChoice & { from: FolderView }) | null>(null);
const canCompare = computed(
  () =>
    !!props.scope &&
    props.canCreate &&
    opened.value &&
    !!view.value &&
    !working.value &&
    !needsRead.value &&
    !picked.value &&
    !renameItem.value &&
    !trashItem.value,
);
// A trash row authorizes no download. Compare only against metadata in
// this owner's current listing; the restore workflow remains independent.
function comparableTrash(row: FileItem) {
  if (
    !props.setFileTrashed ||
    row.bytes > MAX_FOLDER_UPLOAD_BYTES ||
    !view.value?.trash?.includes(row)
  )
    return false;
  try {
    ownedFolderTrashItem(row);
    return true;
  } catch {
    return false;
  }
}
// Invalidate even if a changed revision or digest reuses the same file ID.
watch(
  [view, canCompare, () => props.setFileTrashed],
  () => {
    catalogCopy.value = null;
  },
  { flush: "sync", deep: true },
);
async function compareCatalogCopy(row: FileItem) {
  if (
    !canCompare.value ||
    row.bytes > MAX_FOLDER_UPLOAD_BYTES ||
    (row.trashed ? !comparableTrash(row) : !view.value?.items.includes(row))
  )
    return;
  catalogCopy.value = row;
  await nextTick();
  if (catalogCopy.value === row && copyPanel.value) {
    copyPanel.value.open = true;
    copyPicker.value?.focus();
  }
}
async function endComparison() {
  const row = catalogCopy.value;
  if (!row) return;
  catalogCopy.value = null;
  await nextTick();
  if (
    !catalogCopy.value &&
    canCompare.value &&
    (row.trashed ? comparableTrash(row) : view.value?.items.includes(row))
  )
    document.getElementById("owned-folder-compare-" + row.id)?.focus();
}
const reviewing = ref(false);
const mountedMoveExpired = ref(false);
const mountedMoveReview = shallowRef<{
  destination: FolderView;
  wall: number;
  monotonic: number;
} | null>(null);
function largerMove(choice: MoveChoice | null) {
  return choice?.kind === "file" && choice.row.bytes > MAX_FOLDER_UPLOAD_BYTES;
}
const sortLocked = computed(
  () =>
    !!working.value ||
    reviewing.value ||
    !!renameItem.value ||
    !!trashItem.value ||
    !!catalogCopy.value,
);
const moveSubject = ref<HTMLElement>();
const destinationSummary = ref<HTMLElement>();
const reviewButton = ref<HTMLButtonElement>();
const canReview = computed(
  () =>
    !!view.value &&
    !!picked.value &&
    view.value.current.id !== picked.value.from.current.id &&
    view.value.current.id !== picked.value.row.id &&
    sameMoveLibrary(picked.value.from, view.value) &&
    view.value.version === picked.value.from.version &&
    view.value.generation === picked.value.from.generation &&
    (!largerMove(picked.value) ||
      (view.value.current.id !== "root" &&
        view.value.mountedMedia === "mounted-media-v1" &&
        picked.value.from.current.id !== "root" &&
        picked.value.from.mountedMedia === "mounted-media-v1" &&
        !view.value.items.some(
          (entry) => entry.name === picked.value?.row.name,
        ))),
);
const title = (folder: Folder) =>
  folder.id === "root" ? copy.value.root : folder.name;
function clearMove() {
  picked.value = null;
  reviewing.value = false;
  mountedMoveReview.value = null;
  mountedMoveExpired.value = false;
}
async function pickMove(choice: MoveChoice) {
  if (
    working.value ||
    !props.canCreate ||
    !view.value ||
    needsRead.value ||
    picked.value ||
    renameItem.value
  )
    return;
  if (
    largerMove(choice) &&
    (view.value.current.id === "root" ||
      view.value.mountedMedia !== "mounted-media-v1" ||
      choice.kind !== "file" ||
      !view.value.items.includes(choice.row))
  )
    return;
  mountedMoveExpired.value = false;
  clearPayloadUI();
  picked.value = { ...choice, from: view.value };
  await nextTick();
  if (picked.value?.row === choice.row)
    moveSubject.value?.focus({ preventScroll: true });
}
async function reviewMove() {
  if (!canReview.value || working.value || needsRead.value || !props.canCreate)
    return;
  if (largerMove(picked.value) && view.value) {
    mountedMoveReview.value = {
      destination: view.value,
      wall: Date.now() + mountedReviewLifetime,
      monotonic: performance.now() + mountedReviewLifetime,
    };
  }
  reviewing.value = true;
  await nextTick();
  if (reviewing.value) destinationSummary.value?.focus({ preventScroll: true });
}
async function cancelReview() {
  mountedMoveReview.value = null;
  reviewing.value = false;
  await nextTick();
  reviewButton.value?.focus({ preventScroll: true });
}
const heading = ref<HTMLElement>(),
  input = ref<HTMLInputElement>(),
  toggleButton = ref<HTMLButtonElement>();
let flight: AbortController | null = null;
const cancelFolderDownload = shallowRef<(() => Promise<void>) | null>(null);

// Losing the POST allows only an explicit listing comparison, never a retry.
// Forget the snapshot on navigation, a competing hold or loss of authority.
type MoveObservation = {
  scope: string;
  source: FolderView;
  destination: FolderView;
  row: Folder | FileItem;
  wall: number;
  monotonic: number;
};
let uncertainMove: MoveObservation | null = null;

async function observeMove(
  next: FolderView,
  run: AbortController,
  scope: string,
) {
  const prior = uncertainMove;
  if (!prior) return;
  const { source, destination, row } = prior;
  const live = () =>
    prior === uncertainMove &&
    prior.scope === scope &&
    current(run, scope) &&
    props.canCreate &&
    props.trashReadback !== "held" &&
    Date.now() < prior.wall &&
    performance.now() < prior.monotonic;
  const follows = (before: FolderView, after: FolderView) =>
    after.observation === destination.observation &&
    after.mountedMedia === before.mountedMedia &&
    after.version === before.version + 1 &&
    after.generation === before.generation + 1 &&
    after.current.id === before.current.id &&
    after.current.name === before.current.name &&
    after.current.parent === before.current.parent &&
    after.current.revision === before.current.revision + 1;
  const absent = (v: FolderView) =>
    ![...v.children, ...v.items, ...(v.trash ?? [])].some(
      (x) => x.id === row.id,
    );
  const matches = (x: Folder | FileItem) =>
    x.id === row.id && x.name === row.name && x.revision === row.revision + 1;
  if (!live() || !follows(destination, next) || !absent(destination))
    return false;
  if (
    "parent" in row
      ? !next.children.some(
          (x) => matches(x) && x.parent === destination.current.id,
        )
      : !next.items.some(
          (x) =>
            matches(x) &&
            !x.trashed &&
            x.sha256 === row.sha256 &&
            x.bytes === row.bytes,
        )
  )
    return false;
  const original = await props.list(source.current.id, scope, run.signal);
  return live() && follows(source, original) && absent(original);
}

// A receipt belongs to the library reviewed before the write. Legacy listings
// without a marker still match each other, never a marked enrollment.
type ReceiptLibrary = Pick<FolderView, "observation" | "mountedMedia">;
function sameLibrary(before: ReceiptLibrary, after: ReceiptLibrary) {
  return (
    before.observation === after.observation &&
    before.mountedMedia === after.mountedMedia
  );
}

function sameMoveLibrary(source: FolderView, destination: FolderView) {
  if (sameLibrary(source, destination)) return true;
  // The root listing deliberately omits mountedMedia. It can be paired
  // with a mounted child only when both reads prove the same enrollment.
  if (
    !/^[a-f0-9]{64}$/.test(source.observation ?? "") ||
    source.observation !== destination.observation
  )
    return false;
  const rootWithMountedChild = (root: FolderView, child: FolderView) =>
    root.current.id === "root" &&
    root.mountedMedia === undefined &&
    child.current.id !== "root" &&
    child.mountedMedia === "mounted-media-v1";
  return (
    rootWithMountedChild(source, destination) ||
    rootWithMountedChild(destination, source)
  );
}

// Only a validated move-file response can create this one-use reminder.
// A later GET cannot identify the physical volume or prove a lost POST.
let acknowledgedMove:
  | (ReceiptLibrary & {
      scope: string;
      folder: Folder;
      version: number;
      generation: number;
      item: FileItem;
      wall: number;
      monotonic: number;
    })
  | null = null;
let moveReceiptTimer: ReturnType<typeof setTimeout> | undefined;
function forgetMoveReceipt() {
  uncertainMove = null;
  if (moveReceiptTimer !== undefined) clearTimeout(moveReceiptTimer);
  moveReceiptTimer = undefined;
  acknowledgedMove = null;
}
function showMoveReceipt(next: FolderView) {
  const result = acknowledgedMove;
  if (
    !result ||
    result.scope !== props.scope ||
    !props.canCreate ||
    props.trashReadback === "held" ||
    Date.now() >= result.wall ||
    performance.now() >= result.monotonic
  )
    return;
  const matches =
    sameLibrary(result, next) &&
    next.current.id === result.folder.id &&
    next.current.name === result.folder.name &&
    next.current.parent === result.folder.parent &&
    next.current.revision === result.folder.revision + 1 &&
    next.version === result.version + 1 &&
    next.generation === result.generation + 1 &&
    next.items.some(
      (row) =>
        row.id === result.item.id &&
        row.name === result.item.name &&
        row.revision === result.item.revision &&
        row.sha256 === result.item.sha256 &&
        row.bytes === result.item.bytes,
    );
  // A validated POST is not proof of the current destination after a
  // failed read. Do not silently show a conflicting listing as settled.
  status.value = matches ? "fileMoveReceipt" : "moveUnknown";
  if (!matches) needsRead.value = true;
}
function reset() {
  renameObservation = null;
  forgetMoveReceipt();
  clearSetup();
  clearMediaObservation();
  pendingTrashRead = null;
  collapsedTrash.value = null;
  requireMount.value = false;
  flight?.abort();
  flight = null;
  cancelFolderDownload.value = null;
  uploadProgress.value = null;
  working.value = "";
  view.value = null;
  heldFolderDraft = null;
  name.value = "";
  status.value = "";
  needsRead.value = false;
  target.value = "root";
  returnParent.value = "";
  verifiedParent = false;
  clearRename();
  trashItem.value = null;
  clearMove();
  clearPayloadUI();
}
watch(
  () => props.scope,
  () => {
    knownLibrary.value = false;
    opened.value = false;
    reset();
  },
  { flush: "sync" },
);
// The app locks every writer during our own POST. Retain the snapshot for
// a manual read, unless a separate hold intervened even during that POST.
watch(
  () =>
    props.trashReadback === undefined
      ? !props.canCreate
      : props.trashReadback !== "available",
  (held) => {
    if (held) {
      renameObservation = null;
      forgetMoveReceipt();
      pendingTrashRead = null;
      collapsedTrash.value = null;
      if (
        working.value !== "write" &&
        trashItem.value &&
        trashItem.value.bytes > MAX_FOLDER_UPLOAD_BYTES
      )
        trashItem.value = null;
      clearMediaObservation();
    }
  },
  { flush: "sync" },
);
watch(
  () => props.canCreate,
  (allowed) => {
    if (!allowed) clearSetup();
    if (
      !allowed &&
      (!working.value ||
        (working.value === "read" &&
          trashItem.value &&
          trashItem.value.bytes > MAX_FOLDER_UPLOAD_BYTES))
    )
      trashItem.value = null;
    if (!allowed && requireMount.value) {
      placementEpoch++;
    }
  },
  { flush: "sync" },
);
onUnmounted(reset);

function current(run: AbortController, scope: string) {
  return (
    opened.value &&
    flight === run &&
    scope === props.scope &&
    !run.signal.aborted
  );
}
function code(error: unknown): string {
  if (typeof error !== "object" || error === null) return "";
  if ("code" in error && typeof error.code === "string") return error.code;
  return error instanceof Error ? error.message : "";
}
async function load(
  id: string,
  focus = false,
  saved:
    | ""
    | "created"
    | "moved"
    | "uploaded"
    | "fileMoved"
    | "renamed"
    | "folderRenamed"
    | "trashed"
    | "restored" = "",
  expected?: FileItem | Folder,
  moveSource?: FolderView,
) {
  const scope = props.scope;
  if (!scope || !opened.value || working.value) return;
  clearSetup();
  // Remember only a direct parent proven by this owner's last listing.
  // Refreshing a failed child may retry its read, never a mutation.
  const previous = view.value;
  const renameCheck =
    !saved &&
    renameChoice.value &&
    previous?.current.id === id &&
    needsRead.value &&
    (status.value === "renameUnknown" || status.value === "folderRenameUnknown")
      ? status.value
      : null;
  if (!renameCheck) renameObservation = null;
  if (
    saved ||
    (acknowledgedMove?.folder.id !== id &&
      uncertainMove?.destination.current.id !== id)
  )
    forgetMoveReceipt();
  if (
    previous &&
    previous.current.id === id &&
    saved === "fileMoved" &&
    moveSource &&
    sameLibrary(moveSource, previous) &&
    expected &&
    !("parent" in expected) &&
    props.canCreate &&
    props.trashReadback !== "held"
  ) {
    acknowledgedMove = {
      scope,
      folder: { ...previous.current },
      observation: previous.observation,
      mountedMedia: previous.mountedMedia,
      version: previous.version,
      generation: previous.generation,
      item: { ...expected },
      wall: Date.now() + 60_000,
      monotonic: performance.now() + 60_000,
    };
    moveReceiptTimer = setTimeout(forgetMoveReceipt, 60_000);
  }
  const child = previous?.children.find(
    (row) => row.id === id && row.parent === previous.current.id,
  );
  const refreshing =
    previous?.current.id === id && verifiedParent && !needsRead.value;
  const parent = saved
    ? ""
    : child && previous
      ? previous.current.id
      : refreshing && previous
        ? previous.current.parent
        : target.value === id
          ? returnParent.value
          : "";
  returnParent.value = "";
  verifiedParent = false;
  reviewing.value = false;
  mountedMoveReview.value = null;
  trashItem.value = null;
  clearRename();
  clearPayloadUI();
  mediaObservation.value = null;
  if (target.value !== id || saved || !pendingMedia?.uncertain)
    pendingMedia = null;
  if (target.value !== id) pendingTrashRead = null;
  if (target.value !== id) heldFolderDraft = null;
  if (target.value !== id && !saved) name.value = "";
  target.value = id;
  const run = new AbortController();
  flight = run;
  working.value = "read";
  view.value = null;
  status.value = "loading";
  try {
    const next = await props.list(id, scope, run.signal);
    if (!current(run, scope)) return;
    const observed = uncertainMove
      ? await observeMove(next, run, scope)
      : undefined;
    if (!current(run, scope)) return;
    knownLibrary.value = true;
    emit("library-seen", scope);
    const expectedChild = refreshing ? previous?.current : child;
    verifiedParent = !!(
      parent &&
      previous &&
      expectedChild &&
      next.version === previous.version &&
      next.generation === previous.generation &&
      (!refreshing || next.mountedMedia === previous.mountedMedia) &&
      next.current.parent === parent &&
      next.current.id === expectedChild.id &&
      next.current.name === expectedChild.name &&
      next.current.revision === expectedChild.revision
    );
    recoverFolderDraft(next, scope);
    view.value = next;
    needsRead.value = false;
    status.value =
      saved || (next.children.length || next.items.length ? "" : "empty");
    // A refresh, reopen or mounted-volume recovery can produce an identical
    // row under a different enrollment. Retire the old comparison on the
    // first such read, even if a later read returns the original grant.
    if (
      pendingTrashRead &&
      (!pendingTrashRead.marker || pendingTrashRead.marker !== next.observation)
    ) {
      pendingTrashRead = null;
      status.value = "trashUnknown";
    }
    if (
      expected &&
      (((saved === "fileMoved" || saved === "moved") &&
        (!moveSource ||
          !previous ||
          !sameMoveLibrary(moveSource, previous) ||
          !sameLibrary(previous, next))) ||
        (saved === "uploaded" && (!previous || !sameLibrary(previous, next))) ||
        ((saved === "trashed" || saved === "restored") &&
          !matchesTrash(next)) ||
        !("parent" in expected
          ? next.children.some(
              (folder) =>
                folder.id === expected.id &&
                folder.parent === expected.parent &&
                folder.name === expected.name &&
                folder.revision === expected.revision,
            )
          : (expected.trashed ? (next.trash ?? []) : next.items).some(
              (item) =>
                item.id === expected.id &&
                item.name === expected.name &&
                item.bytes === expected.bytes &&
                item.sha256 === expected.sha256 &&
                item.revision === expected.revision,
            )))
    ) {
      status.value =
        saved === "created"
          ? "unknown"
          : saved === "fileMoved" || saved === "moved"
            ? "moveUnknown"
            : saved === "renamed"
              ? "renameUnknown"
              : saved === "folderRenamed"
                ? "folderRenameUnknown"
                : saved === "trashed" || saved === "restored"
                  ? "trashUnknown"
                  : "uploadUnknown";
      needsRead.value = true;
    }
    if (renameCheck) {
      status.value = matchesRename(next) ? "renameObserved" : renameCheck;
      renameObservation = null;
    }
    if (observed !== undefined) {
      status.value = observed ? "moveObserved" : "moveUnknown";
      needsRead.value = !observed;
    }
    if (!saved) showMoveReceipt(next);
    forgetMoveReceipt();
    if (!saved) {
      observeMedia(next);
      reconcileTrash(next);
    } else if (!needsRead.value) pendingTrashRead = null;
    if (
      picked.value &&
      (!sameMoveLibrary(picked.value.from, next) ||
        next.version !== picked.value.from.version ||
        next.generation !== picked.value.from.generation)
    ) {
      clearMove();
      status.value = "conflict";
    }
    if (focus) {
      await nextTick();
      if (current(run, scope)) heading.value?.focus({ preventScroll: true });
    }
  } catch (error) {
    if (current(run, scope)) {
      renameObservation = null;
      const problem = code(error);
      if (
        error instanceof APIError &&
        (error.code === "files_storage_read_only" ||
          error.code === "files_storage_unavailable")
      )
        holdFolderDraft(previous, scope);
      else if (problem === "unauthorized" || problem === "files_forbidden")
        heldFolderDraft = null;
      // Only the scoped list transport can supply this typed refusal. The
      // server verified enrollment for this owner before checking the mount's
      // read-only state. It did not verify the disk or any pending write.
      if (
        !knownLibrary.value &&
        props.canCreate &&
        error instanceof APIError &&
        error.code === "files_storage_read_only"
      ) {
        knownLibrary.value = true;
        emit("library-seen", scope);
      }
      if (problem === "files_not_found" || problem === "files_busy") {
        returnParent.value = parent;
      } else {
        // A later destination read cannot revalidate the original source
        // after the library or its access became unavailable.
        clearMove();
      }
      // The list transport validates storage error codes against HTTP 503.
      // A missing/read-only volume says nothing about an earlier dispatch.
      // Retain only comparison metadata for another explicit same-folder read.
      const retryableMount =
        pendingMedia?.uncertain &&
        pendingMedia.folder.id === id &&
        props.canCreate &&
        props.trashReadback !== "held" &&
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        (error.code === "files_storage_unavailable" ||
          error.code === "files_storage_read_only");
      if (problem !== "files_busy" && !retryableMount) pendingMedia = null;
      if (
        problem !== "files_busy" &&
        problem !== "connection_unknown" &&
        problem !== "files_storage_unavailable" &&
        problem !== "files_storage_read_only"
      )
        forgetMoveReceipt();
      if (
        pendingTrashRead?.awaitingRead &&
        problem !== "files_busy" &&
        problem !== "connection_unknown" &&
        problem !== "files_storage_unavailable" &&
        problem !== "files_storage_read_only" &&
        problem !== "files_storage_uncertain"
      )
        pendingTrashRead = null;
      status.value =
        problem === "files_storage_read_only"
          ? "storageReadOnly"
          : problem === "files_storage_unavailable"
            ? "storageUnavailable"
            : "unavailable";
    }
  } finally {
    if (flight === run) {
      flight = null;
      working.value = "";
    }
  }
}
async function toggle() {
  if (working.value === "media") return;
  if (opened.value) {
    // Closing stops the local wait, not a POST already sent to Happy.
    const interrupted =
      pendingTrashRead?.sent &&
      pendingTrashRead.folder.id === target.value &&
      (pendingTrashRead.awaitingRead ||
        (working.value === "write" && trashItem.value))
        ? {
            ...pendingTrashRead,
            awaitingRead:
              pendingTrashRead.awaitingRead ?? ("unconfirmed" as const),
          }
        : null;
    // Once a dispatched media upload loses its reply, keep only the
    // original catalog comparison. Never retain the File or write review.
    const media =
      !interrupted &&
      pendingMedia?.uncertain &&
      pendingMedia.folder.id === target.value &&
      props.canCreate &&
      props.trashReadback !== "held"
        ? pendingMedia
        : null;
    opened.value = false;
    reset();
    collapsedTrash.value = interrupted;
    collapsedMedia.value = media;
    await nextTick();
    toggleButton.value?.focus({ preventScroll: true });
    return;
  }
  opened.value = true;
  pendingTrashRead = collapsedTrash.value;
  pendingMedia =
    props.canCreate && props.trashReadback !== "held"
      ? collapsedMedia.value
      : null;
  collapsedTrash.value = null;
  collapsedMedia.value = null;
  const original = pendingTrashRead ?? pendingMedia;
  if (original) {
    target.value = original.folder.id;
    returnParent.value = original.folder.parent;
  }
  await load(original?.folder.id ?? "root");
}
async function submit() {
  const latest = view.value;
  const scope = props.scope;
  if (
    !latest ||
    !scope ||
    !opened.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !props.canCreate
  )
    return;
  if (!validFileName(name.value)) {
    status.value = "invalid";
    await nextTick();
    input.value?.focus({ preventScroll: true });
    return;
  }
  const run = new AbortController();
  flight = run;
  working.value = "write";
  status.value = "creating";
  let created: Folder | undefined;
  try {
    const receipt = await props.create(
      {
        parent: latest.current.id,
        parentRevision: latest.current.revision,
        name: name.value,
        version: latest.version,
        generation: latest.generation,
      },
      scope,
      run.signal,
    );
    if (current(run, scope)) {
      name.value = "";
      created = receipt;
    }
  } catch (error) {
    if (current(run, scope)) {
      const c = code(error);
      needsRead.value = true;
      status.value =
        c === "files_conflict" || c === "files_name_conflict"
          ? "conflict"
          : "unknown";
    }
  } finally {
    if (flight === run) {
      working.value = "";
      flight = null;
    }
  }
  if (created && scope === props.scope && opened.value)
    await load(latest.current.id, false, "created", created);
}
async function confirmMove() {
  const choice = picked.value,
    destination = view.value,
    scope = props.scope;
  if (
    !choice ||
    !destination ||
    !scope ||
    !opened.value ||
    !reviewing.value ||
    !canReview.value ||
    working.value ||
    needsRead.value ||
    !props.canCreate
  )
    return;
  const large = largerMove(choice);
  const approval = mountedMoveReview.value;
  const validReview = () =>
    approval &&
    approval.destination === destination &&
    Date.now() < approval.wall &&
    performance.now() < approval.monotonic;
  if (large && !validReview()) {
    clearMove();
    mountedMoveExpired.value = true;
    return;
  }
  let expiredInQueue = false;
  const beforeDispatch = () => {
    if (!validReview()) {
      expiredInQueue = true;
      throw Error("mounted_move_expired");
    }
  };
  mountedMoveReview.value = null;
  const run = new AbortController();
  flight = run;
  working.value = "write";
  status.value = choice.kind === "folder" ? "moving" : "fileMoving";
  let saved = false;
  let movedFile: FileItem | undefined;
  let movedFolder: Folder | undefined;
  if (
    destination.observation &&
    destination.observation === choice.from.observation &&
    props.trashReadback !== "held"
  ) {
    uncertainMove = {
      scope,
      source: choice.from,
      destination,
      row: { ...choice.row },
      wall: Date.now() + 60_000,
      monotonic: performance.now() + 60_000,
    };
    moveReceiptTimer = setTimeout(forgetMoveReceipt, 60_000);
  }
  try {
    const common = {
      from: choice.from.current.id,
      to: destination.current.id,
      fromRevision: choice.from.current.revision,
      toRevision: destination.current.revision,
      version: destination.version,
      generation: destination.generation,
    };
    if (choice.kind === "file") {
      movedFile = await props.moveFile(
        {
          ...common,
          fileId: choice.row.id,
          fileRevision: choice.row.revision,
        },
        choice.row,
        scope,
        run.signal,
        large
          ? { from: choice.from, to: destination, beforeDispatch }
          : undefined,
      );
    } else {
      movedFolder = await props.move(
        {
          ...common,
          folder: choice.row.id,
          folderRevision: choice.row.revision,
        },
        choice.row.name,
        scope,
        run.signal,
      );
    }
    if (current(run, scope)) {
      clearMove();
      saved = true;
    }
  } catch (error) {
    if (current(run, scope)) {
      if (expiredInQueue || code(error) !== "connection_unknown")
        forgetMoveReceipt();
      if (expiredInQueue) {
        clearMove();
        status.value = "";
        mountedMoveExpired.value = true;
        return;
      }
      needsRead.value = true;
      const c = code(error);
      clearMove();
      status.value = c === "files_conflict" ? "conflict" : "moveUnknown";
    }
  } finally {
    if (flight === run) {
      working.value = "";
      flight = null;
    }
  }
  if (saved && scope === props.scope && opened.value)
    await load(
      destination.current.id,
      true,
      movedFile ? "fileMoved" : "moved",
      movedFile ?? movedFolder,
      choice.from,
    );
}
async function confirmUpload(continuing = false) {
  const pickedFile = uploadFile.value,
    latest = view.value,
    scope = props.scope;
  if (
    !pickedFile ||
    mountBlocked.value ||
    !latest ||
    !scope ||
    !opened.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !props.canCreate
  )
    return;
  uploadFile.value = null;
  const run = new AbortController();
  flight = run;
  let stored: FileItem | undefined;
  const stop = new AbortController();
  let released: Error | undefined;
  let localFailure: Error | undefined;
  function cancel() {
    if (!current(run, scope) || uploadProgress.value?.cancel !== cancel) return;
    stop.abort();
    status.value = "uploadStopping";
    uploadProgress.value = {
      confirmed: uploadProgress.value.confirmed,
      total: uploadProgress.value.total,
    };
  }
  let checking = requireMount.value;
  const epoch = placementEpoch;
  try {
    if (checking) {
      working.value = "read";
      status.value = "loading";
      const next = await props.list(latest.current.id, scope, run.signal);
      if (!current(run, scope)) return;
      if (
        !props.canCreate ||
        !requireMount.value ||
        epoch !== placementEpoch ||
        !sameLibrary(latest, next) ||
        next.mountedMedia !== "mounted-media-v1" ||
        next.current.id !== latest.current.id ||
        next.current.revision !== latest.current.revision ||
        next.current.name !== latest.current.name ||
        next.current.parent !== latest.current.parent ||
        next.version !== latest.version ||
        next.generation !== latest.generation
      )
        throw Error("files_storage_unverified");
      checking = false;
    }
    working.value = "write";
    status.value = "uploading";
    stored = await props.upload(
      {
        parent: latest.current.id,
        parentRevision: latest.current.revision,
        name: pickedFile.name,
        version: latest.version,
        generation: latest.generation,
      },
      pickedFile,
      scope,
      run.signal,
      {
        stop: stop.signal,
        continueInterrupted: continuing,
        progress(confirmed, finishing) {
          if (!current(run, scope)) return;
          if (finishing) status.value = "uploadFinishing";
          uploadProgress.value = {
            confirmed,
            total: pickedFile.size,
            ...(!finishing && !stop.signal.aborted ? { cancel } : {}),
          };
        },
        localReadFailed(reason) {
          if (current(run, scope)) localFailure = reason;
        },
        stalledUploadCleared(reason) {
          if (current(run, scope) && !stop.signal.aborted) released = reason;
        },
        released(receipt) {
          if (current(run, scope) && stop.signal.aborted) released = receipt;
        },
      },
    );
    if (!current(run, scope)) stored = undefined;
  } catch (error) {
    if (current(run, scope)) {
      if (continuing && code(error) === "folder_upload_no_match") {
        status.value = "uploadNoMatch";
        return;
      }
      if (localFailure && error === localFailure) {
        status.value = "uploadLocalReadFailed";
        return;
      }
      if (released && error === released) {
        status.value = "uploadReleased";
        return;
      }
      needsRead.value = true;
      if (checking) view.value = null;
      // A failed list precedes dispatch. Never promise "not sent" once
      // upload started, or use a stale authorization to explain storage.
      const problem =
        checking &&
        epoch === placementEpoch &&
        props.canCreate &&
        error &&
        typeof error === "object" &&
        "code" in error
          ? error.code
          : "";
      status.value = !checking
        ? "uploadUnknown"
        : problem === "files_storage_read_only"
          ? "mountReadOnly"
          : problem === "files_storage_unavailable"
            ? "mountUnavailable"
            : "mountUnverified";
    }
  } finally {
    if (flight === run) {
      uploadProgress.value = null;
      flight = null;
      working.value = "";
    }
  }
  if (stored && scope === props.scope && opened.value)
    await load(latest.current.id, false, "uploaded", stored);
}
// Keep only catalog evidence until the owner refreshes this folder. Neither
// a lost reply nor an interrupted upload proves whether a file was published.
type MediaObservation = {
  marker?: string;
  folder: Folder;
  version: number;
  generation: number;
  known: Map<string, FileItem>;
  name: string;
  bytes: number;
  sha256: string;
  uncertain: boolean;
};
let pendingMedia: MediaObservation | null = null;
const collapsedMedia = shallowRef<MediaObservation | null>(null);
const mediaObservation = ref<{ name: string; matches: boolean } | null>(null);
function clearMediaObservation() {
  pendingMedia = null;
  collapsedMedia.value = null;
  mediaObservation.value = null;
}
// Preview and comparison are read-only. A typed mount refusal invalidates
// the listing too, but it says nothing about any previous upload.
async function checkIntakeMount<T>(
  scope: string,
  signal: AbortSignal,
  read: () => Promise<T>,
) {
  const before = view.value;
  try {
    return await read();
  } catch (error) {
    if (
      error instanceof APIError &&
      (error.code === "files_storage_read_only" ||
        error.code === "files_storage_unavailable") &&
      !signal.aborted &&
      opened.value &&
      props.scope === scope &&
      props.canCreate &&
      !working.value &&
      !needsRead.value &&
      before?.mountedMedia === "mounted-media-v1" &&
      before === view.value
    ) {
      holdFolderDraft(before, scope);
      clearPayloadUI();
      mediaObservation.value = null;
      view.value = null;
      needsRead.value = true;
      status.value =
        error.code === "files_storage_read_only"
          ? "storageReadOnly"
          : "storageUnavailable";
    }
    throw error;
  }
}
function compareIntakeFolder(id: string, scope: string, signal: AbortSignal) {
  return checkIntakeMount(scope, signal, () => props.list(id, scope, signal));
}
function previewIntakeMedia(
  input: FolderCreate,
  file: File,
  scope: string,
  signal: AbortSignal,
) {
  const intake = props.mediaIntake;
  if (!intake) throw Error("files_conflict");
  return checkIntakeMount(scope, signal, () =>
    intake.preview(input, file, scope, signal),
  );
}
function writeReviewedMedia(
  review: MountedMediaReview,
  file: File,
  scope: string,
  signal: AbortSignal,
  dispatch: { current: () => boolean; sent: () => void },
) {
  const before = view.value;
  const { upload, bytes, sha256 } = review.proposal;
  if (
    !props.mediaIntake ||
    !before ||
    !opened.value ||
    !props.canCreate ||
    props.trashReadback === "held" ||
    working.value ||
    needsRead.value ||
    scope !== props.scope ||
    signal.aborted ||
    before.mountedMedia !== "mounted-media-v1" ||
    before.current.id === "root" ||
    upload.parent !== before.current.id ||
    upload.parentRevision !== before.current.revision ||
    upload.version !== before.version ||
    upload.generation !== before.generation ||
    review.destination.id !== before.current.id ||
    review.destination.name !== before.current.name ||
    review.destination.parent !== before.current.parent ||
    review.destination.revision !== before.current.revision
  )
    throw Error("files_conflict");
  mediaObservation.value = null;
  pendingMedia = {
    marker: before.observation,
    folder: { ...before.current },
    version: before.version,
    generation: before.generation,
    known: new Map(
      [...before.items, ...(before.trash ?? [])].map((row) => [
        row.id,
        { ...row },
      ]),
    ),
    name: upload.name,
    bytes,
    sha256,
    uncertain: false,
  };
  const original = pendingMedia;
  let sent = false;
  signal.addEventListener(
    "abort",
    () => {
      if (!sent && pendingMedia === original) pendingMedia = null;
    },
    { once: true },
  );
  // The browser may queue the request behind another authentication action.
  // Only a dispatched write owns the directory until a reply or explicit stop.
  return props.mediaIntake.write(review, file, scope, signal, {
    current: () =>
      pendingMedia === original &&
      dispatch.current() &&
      opened.value &&
      !working.value &&
      !signal.aborted &&
      scope === props.scope &&
      view.value === before &&
      props.trashReadback !== "held",
    dispatched: () => {
      sent = true;
      dispatch.sent();
      if (pendingMedia === original && !signal.aborted) working.value = "media";
    },
  });
}
function observeMedia(next: FolderView) {
  const prior = pendingMedia;
  pendingMedia = null;
  if (!prior?.uncertain || !props.canCreate || props.trashReadback === "held")
    return;
  if (!prior.marker || prior.marker !== next.observation) {
    // A different grant cannot inherit the former selection or its outcome.
    status.value = "uploadUnknown";
    return;
  }
  const rows = next.items.filter((row) => row.name === prior.name);
  const row = rows[0];
  const all = [...next.items, ...(next.trash ?? [])];
  // Mounted upload publishes a stage, then an item: two generation changes,
  // but exactly one folder and catalog revision. This is not a fresh disk hash.
  const matches =
    next.current.id === prior.folder.id &&
    next.current.parent === prior.folder.parent &&
    next.current.name === prior.folder.name &&
    next.current.revision === prior.folder.revision + 1 &&
    next.mountedMedia === "mounted-media-v1" &&
    next.version === prior.version + 1 &&
    next.generation === prior.generation + 2 &&
    rows.length === 1 &&
    !row.trashed &&
    !prior.known.has(row.id) &&
    all.length === prior.known.size + 1 &&
    all.every((item) => {
      if (item === row) return true;
      const existing = prior.known.get(item.id);
      return (
        existing !== undefined &&
        existing.revision === item.revision &&
        existing.name === item.name &&
        existing.trashed === item.trashed &&
        existing.bytes === item.bytes &&
        existing.sha256 === item.sha256
      );
    }) &&
    row.revision === 1 &&
    row.bytes === prior.bytes &&
    row.sha256 === prior.sha256;
  mediaObservation.value = { name: prior.name, matches };
}
function mountedAdded(item: FileItem) {
  if (working.value === "media") working.value = "";
  clearMediaObservation();
  const live = view.value;
  if (live && opened.value && live.mountedMedia === "mounted-media-v1")
    void load(live.current.id, false, "uploaded", item);
}
function mountedUncertain() {
  if (working.value === "media") working.value = "";
  if (!opened.value) return;
  if (pendingMedia) pendingMedia.uncertain = true;
  needsRead.value = true;
  status.value = "uploadUnknown";
}
async function confirmRename() {
  const choice = renameChoice.value,
    latest = view.value,
    scope = props.scope;
  if (
    !choice ||
    !latest ||
    !scope ||
    !opened.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    !props.canCreate
  )
    return;
  const item = choice.row,
    isFolder = choice.kind === "folder";
  const approved = choice.kind === "file" ? choice.mounted : undefined;
  if (
    approved &&
    (approved.catalog !== latest ||
      Date.now() >= approved.wallDeadline ||
      performance.now() >= approved.monotonicDeadline)
  ) {
    clearRename();
    needsRead.value = true;
    status.value = "conflict";
    return;
  }
  if (
    !validFileName(renameName.value) ||
    renameName.value === item.name ||
    (choice.kind === "file" &&
      !!approved &&
      !isSameMountedMediaKind(choice.row, renameName.value))
  ) {
    status.value = isFolder ? "folderRenameInvalid" : "renameInvalid";
    return;
  }
  const run = new AbortController();
  flight = run;
  working.value = "write";
  status.value = isFolder ? "folderRenaming" : "renaming";
  let renamed: FileItem | Folder | undefined;
  const requestedName = renameName.value;
  let expiredInQueue = false;
  // Our own POST locks canCreate. Check the original review, not the lock.
  const reviewLive = () => {
    if (
      !approved ||
      !current(run, scope) ||
      renameChoice.value !== choice ||
      view.value !== approved.catalog ||
      renameName.value !== requestedName ||
      props.trashReadback === "held"
    )
      return false;
    expiredInQueue = !(
      Date.now() < approved.wallDeadline &&
      performance.now() < approved.monotonicDeadline
    );
    return !expiredInQueue;
  };
  renameObservation =
    latest.observation &&
    props.trashReadback !== "held" &&
    ![...latest.children, ...latest.items, ...(latest.trash ?? [])].some(
      (x) => x.name === requestedName,
    )
      ? {
          scope,
          folder: { ...latest.current },
          row: { ...item },
          name: requestedName,
          version: latest.version,
          generation: latest.generation,
          marker: latest.observation,
          profile: latest.mountedMedia,
          wall: Date.now() + 60_000,
          monotonic: performance.now() + 60_000,
        }
      : null;
  try {
    const input = {
      parent: latest.current.id,
      parentRevision: latest.current.revision,
      name: requestedName,
      version: latest.version,
      generation: latest.generation,
    };
    renamed =
      choice.kind === "folder"
        ? await props.renameFolder(
            {
              ...input,
              folder: choice.row.id,
              folderRevision: choice.row.revision,
            },
            scope,
            run.signal,
          )
        : await props.renameFile(
            {
              ...input,
              fileId: choice.row.id,
              fileRevision: choice.row.revision,
            },
            choice.row,
            scope,
            run.signal,
            approved?.catalog,
            approved ? reviewLive : undefined,
          );
    if (!current(run, scope)) renamed = undefined;
    else renameObservation = null;
  } catch (error) {
    if (current(run, scope)) {
      const c = code(error);
      if (c !== "connection_unknown") renameObservation = null;
      if (expiredInQueue) {
        clearRename();
        status.value = "reviewExpired";
        return;
      }
      needsRead.value = true;
      status.value =
        c === "files_conflict" || c === "files_name_conflict"
          ? "conflict"
          : isFolder
            ? "folderRenameUnknown"
            : "renameUnknown";
    }
  } finally {
    if (flight === run) {
      flight = null;
      working.value = "";
    }
  }
  if (renamed && scope === props.scope && opened.value)
    await load(
      latest.current.id,
      true,
      isFolder ? "folderRenamed" : "renamed",
      renamed,
    );
}
function canReviewVisibility(item: FileItem, catalog: FolderView) {
  if (item.bytes <= MAX_FOLDER_UPLOAD_BYTES) return true;
  if (props.trashReadback === "held") return false;
  try {
    ownedMountedVisibilitySelection(
      catalog,
      catalog.current.id,
      item,
      item.trashed,
    );
    return true;
  } catch {
    return false;
  }
}
let trashReview: { wall: number; monotonic: number } | null = null;
async function selectTrash(item: FileItem) {
  if (
    !props.setFileTrashed ||
    !view.value ||
    waitingOnTrash(item) ||
    !canReviewVisibility(item, view.value) ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !props.canCreate
  )
    return;
  clearPayloadUI();
  trashReview =
    item.bytes > MAX_FOLDER_UPLOAD_BYTES
      ? {
          wall: Date.now() + mountedReviewLifetime,
          monotonic: performance.now() + mountedReviewLifetime,
        }
      : null;
  trashItem.value = item;
  await nextTick();
  if (trashItem.value === item)
    trashConfirm.value?.focus({ preventScroll: true });
}
async function cancelTrash() {
  if (working.value || !trashItem.value) return;
  trashItem.value = null;
  await nextTick();
  if (opened.value) heading.value?.focus({ preventScroll: true });
}
async function confirmTrash() {
  const item = trashItem.value,
    latest = view.value,
    scope = props.scope;
  if (
    !item ||
    !latest ||
    !scope ||
    !opened.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    renameItem.value ||
    !props.canCreate ||
    !props.setFileTrashed ||
    waitingOnTrash(item) ||
    !(item.trashed ? (latest.trash ?? []) : latest.items).includes(item)
  )
    return;
  const run = new AbortController();
  flight = run;
  const larger = item.bytes > MAX_FOLDER_UPLOAD_BYTES;
  working.value = larger ? "read" : "write";
  status.value = "";
  let changed: FileItem | undefined;
  let attempt: TrashObservation | undefined;
  const review = trashReview;
  let expired = false;
  const withinReview = () => {
    expired = !(
      review &&
      Date.now() < review.wall &&
      performance.now() < review.monotonic
    );
    return !expired;
  };
  try {
    if (larger) {
      if (!withinReview()) {
        status.value = "reviewExpired";
        return;
      }
      // Recheck the reviewed mounted listing without adopting replacement
      // rows. The server retains the actual storage and owner checks.
      const fresh = await props.list(latest.current.id, scope, run.signal);
      if (!current(run, scope)) return;
      if (
        !props.canCreate ||
        trashItem.value !== item ||
        view.value !== latest ||
        !canReviewVisibility(item, latest) ||
        !canReviewVisibility(item, fresh) ||
        fresh.observation !== latest.observation ||
        fresh.current.id !== latest.current.id ||
        fresh.current.name !== latest.current.name ||
        fresh.current.parent !== latest.current.parent ||
        fresh.current.revision !== latest.current.revision ||
        fresh.version !== latest.version ||
        fresh.generation !== latest.generation
      ) {
        needsRead.value = true;
        status.value = "conflict";
        return;
      }
      working.value = "write";
    }
    pendingTrashRead = {
      marker: latest.observation,
      sent: false,
      folder: { ...latest.current },
      version: latest.version,
      generation: latest.generation,
      mountedMedia: latest.mountedMedia,
      item: { ...item },
    };
    const observation = pendingTrashRead;
    attempt = observation;
    changed = await props.setFileTrashed(
      {
        parent: latest.current.id,
        parentRevision: latest.current.revision,
        fileId: item.id,
        fileRevision: item.revision,
        version: latest.version,
        generation: latest.generation,
      },
      item,
      !item.trashed,
      scope,
      run.signal,
      larger ? latest : undefined,
      () => {
        observation.sent = true;
        observation.readUntil ??= {
          wall: Date.now() + mountedReviewLifetime,
          monotonic: performance.now() + mountedReviewLifetime,
        };
      },
      larger
        ? () =>
            current(run, scope) &&
            pendingTrashRead === observation &&
            trashItem.value === item &&
            view.value === latest &&
            props.trashReadback !== "held" &&
            withinReview()
        : undefined,
    );
    // A successful mutation and a successful directory read are distinct.
    // Closing during readback should retain only the same-folder comparison.
    if (!current(run, scope)) changed = undefined;
    else if (changed && observation.sent && pendingTrashRead === observation)
      observation.awaitingRead = "acknowledged";
  } catch (error) {
    if (current(run, scope)) {
      if (expired && !attempt?.sent) {
        pendingTrashRead = null;
        status.value = "reviewExpired";
        return;
      }
      needsRead.value = true;
      if (!attempt) {
        status.value =
          code(error) === "files_storage_read_only"
            ? "storageReadOnly"
            : code(error) === "files_storage_unavailable"
              ? "storageUnavailable"
              : "mountUnavailable";
        return;
      }
      // An attempted review is not a dispatch. Another page can commit
      // exactly the same transition while our request is still queued.
      // Only the transport's validated refusal codes settle a sent request:
      // malformed responses (including gateway errors) remain unknown.
      const refusal =
        error !== null && typeof error === "object" && "code" in error
          ? error.code
          : "";
      if (
        !attempt.sent ||
        refusal === "files_forbidden" ||
        refusal === "files_busy" ||
        refusal === "files_conflict"
      ) {
        pendingTrashRead = null;
        status.value =
          attempt.sent && refusal === "files_conflict"
            ? "conflict"
            : "trashNotApplied";
        return;
      }
      if (pendingTrashRead?.sent) pendingTrashRead.awaitingRead = "unconfirmed";
      status.value = "trashUnknown";
    }
  } finally {
    if (flight === run) {
      flight = null;
      working.value = "";
      trashItem.value = null;
    }
  }
  if (changed && scope === props.scope && opened.value)
    await load(
      latest.current.id,
      true,
      changed.trashed ? "trashed" : "restored",
      changed,
    );
}
async function prepareDownload(item: FileItem) {
  const latest = view.value,
    scope = props.scope;
  if (
    !latest ||
    !scope ||
    !opened.value ||
    working.value ||
    needsRead.value ||
    picked.value ||
    trashItem.value ||
    renameItem.value ||
    !latest.items.includes(item)
  )
    return;
  const larger = item.bytes > MAX_FOLDER_UPLOAD_BYTES;
  if (
    larger &&
    (latest.mountedMedia !== "mounted-media-v1" || latest.current.id === "root")
  )
    return;
  clearSave();
  const run = new AbortController();
  flight = run;
  working.value = "read";
  status.value = "downloading";
  cancelFolderDownload.value = async () => {
    if (!current(run, scope)) return;
    const control = document.getElementById("owned-folder-cancel-download");
    const restoreFocus = !!control && document.activeElement === control;
    flight = null;
    cancelFolderDownload.value = null;
    run.abort();
    clearSave();
    working.value = "";
    status.value = "downloadCancelled";
    await nextTick();
    if (
      restoreFocus &&
      opened.value &&
      props.scope === scope &&
      view.value === latest &&
      !working.value &&
      (document.activeElement === control ||
        document.activeElement === document.body)
    )
      document.getElementById("owned-folder-download-" + item.id)?.focus();
  };
  try {
    const verified = await props.download(
      latest.current.id,
      item,
      scope,
      run.signal,
      larger ? latest : undefined,
    );
    if (!current(run, scope)) return;
    artifact.replace(verified);
    save.value = {
      url: artifact.url,
      name: item.name,
      bytes: item.bytes,
      sha256: item.sha256,
    };
    if (larger) {
      mountedSaveDeadline = {
        wall: Date.now() + mountedSaveLifetime,
        monotonic: performance.now() + mountedSaveLifetime,
      };
      mountedSaveTimer = setTimeout(expireMountedSave, mountedSaveLifetime);
    }
    status.value = "ready";
  } catch (error) {
    if (current(run, scope)) {
      if (
        latest === view.value &&
        typeof error === "object" &&
        error !== null &&
        "staleDownloadParent" in error &&
        error.staleDownloadParent === latest.current.id &&
        "fileId" in error &&
        error.fileId === item.id &&
        "revision" in error &&
        error.revision === item.revision &&
        "status" in error &&
        "code" in error &&
        ((error.status === 404 && error.code === "files_not_found") ||
          (error.status === 409 && error.code === "files_conflict"))
      ) {
        view.value = null;
        needsRead.value = true;
        status.value = "conflict";
        return;
      }
      // Never infer a mount refusal from a network exception's message.
      const problem =
        typeof error === "object" &&
        error !== null &&
        "status" in error &&
        error.status === 503 &&
        "code" in error
          ? error.code
          : null;
      if (
        problem === "files_storage_read_only" ||
        problem === "files_storage_unavailable"
      ) {
        view.value = null;
        needsRead.value = true;
        status.value =
          problem === "files_storage_read_only"
            ? "storageReadOnly"
            : "storageUnavailable";
      } else status.value = "downloadFailed";
    }
  } finally {
    if (flight === run) {
      flight = null;
      cancelFolderDownload.value = null;
      working.value = "";
    }
  }
}
</script>

<template>
  <section
    class="owned-folders"
    aria-labelledby="owned-folders-title"
    :lang="locale"
  >
    <h2 id="owned-folders-title">{{ copy.title }}</h2>
    <p class="muted">{{ copy.scope }}</p>
    <button
      id="owned-folders-toggle"
      ref="toggleButton"
      :disabled="working === 'media'"
      type="button"
      :aria-expanded="opened"
      aria-controls="owned-folders-content"
      @click="toggle"
    >
      {{ opened ? copy.close : copy.open }}
    </button>
    <p v-if="!opened && collapsedTrash" role="status">
      {{
        collapsedTrash.awaitingRead === "acknowledged"
          ? copy.trashReadPending
          : copy.trashUnknown
      }}
    </p>
    <p v-if="!opened && collapsedMedia" role="status">
      {{ copy.uploadUnknown }}
    </p>
    <div v-if="opened" id="owned-folders-content" class="owned-folder-content">
      <p v-if="status" role="status" aria-live="polite">{{ copy[status] }}</p>
      <p
        v-if="mediaObservation"
        id="owned-media-readback"
        role="status"
        :data-result="mediaObservation.matches ? 'matches' : 'different'"
      >
        <bdi>{{ mediaObservation.name }}</bdi>
        ·
        {{
          mediaObservation.matches
            ? mediaCopy.recordMatches
            : mediaCopy.recordDiffers
        }}
      </p>
      <p v-if="mountedMoveExpired" role="status">{{ mediaCopy.expired }}</p>
      <button
        v-if="cancelFolderDownload"
        id="owned-folder-cancel-download"
        type="button"
        v-on="{ click: cancelFolderDownload }"
      >
        {{ copy.cancelDownload }}
      </button>
      <details
        v-if="status === 'storageUnavailable'"
        id="owned-folder-local-setup"
        class="surface"
      >
        <summary>{{ copy.localSetupTitle }}</summary>
        <p>{{ copy.localSetupRecover }}</p>
        <template
          v-for="offer in setupOffer ? [setupOffer] : []"
          :key="offer.scope"
        >
          <button
            type="button"
            id="owned-folder-new-library"
            :aria-pressed="offer.first"
            @click="chooseSetup(offer)"
          >
            {{ copy.localSetupNew }}
          </button>
          <template v-if="offer.first">
            <p>{{ copy.localSetupFirst }}</p>
            <p>{{ copy.localSetupOpenWrt }}</p>
            <code id="owned-folder-local-setup-openwrt"
              >start-stop-daemon -S -c happy:happy -x /usr/sbin/happy --
              folders-enroll --data=/mnt/happy-data/state
              --owner-input=OWNER_INPUT --media-root=/mnt/happy-user-files
              --media-profile=mounted-media-v1</code
            >
            <p>{{ copy.localSetupOtherLinux }}</p>
            <button
              type="button"
              id="owned-folder-linux-profile"
              :aria-pressed="offer.mounted"
              @click="chooseSetup(offer, true)"
            >
              {{ copy.localSetupMounted }}
            </button>
            <code id="owned-folder-local-setup-linux">{{
              offer.mounted
                ? "happy folders-enroll --data APP_DATA --owner-input OWNER_INPUT --media-root USER_FILES_MOUNT --media-profile=mounted-media-v1 --registration-receipt=sha256"
                : "happy folders-enroll --data APP_DATA --owner-input OWNER_INPUT --media-root USER_FILES_MOUNT"
            }}</code>
            <p v-if="offer.mounted">{{ copy.localSetupReceipt }}</p>
            <p>{{ copy.localSetupReview }}</p>
          </template></template
        >
      </details>
      <button type="button" :disabled="!!working" @click="load(target)">
        {{ copy.refresh }}
      </button>
      <button
        v-if="returnParent && !view && !working"
        id="owned-folder-return-parent"
        ref="parentButton"
        type="button"
        @click="returnToParent"
      >
        {{ copy.up }}
      </button>
      <div v-if="picked" class="owned-folder-move">
        <p ref="moveSubject" tabindex="-1">
          <strong
            >{{
              picked.kind === "folder" ? copy.subject : copy.fileSubject
            }}:</strong
          >
          <bdi>{{ picked.row.name }}</bdi>
        </p>
        <p>
          <strong>{{ copy.from }}:</strong>
          <bdi>{{ title(picked.from.current) }}</bdi>
        </p>
        <p v-if="!reviewing">{{ copy.choose }}</p>
        <p v-if="reviewing && picked.kind === 'file' && largerMove(picked)">
          SHA-256: <code>{{ picked.row.sha256 }}</code>
        </p>
        <template v-if="reviewing && view">
          <p ref="destinationSummary" tabindex="-1">
            <strong>{{ copy.to }}:</strong> <bdi>{{ title(view.current) }}</bdi>
          </p>
          <button
            id="owned-folder-confirm"
            type="button"
            :disabled="!!working || !canCreate"
            @click="confirmMove"
          >
            {{ copy.confirm }}
          </button>
          <button
            id="owned-folder-cancel"
            type="button"
            :disabled="!!working"
            @click="cancelReview"
          >
            {{ copy.cancel }}
          </button>
        </template>
        <template v-else>
          <button
            id="owned-folder-review"
            ref="reviewButton"
            type="button"
            :disabled="!canReview || !!working || !canCreate"
            @click="reviewMove"
          >
            {{ copy.review }}
          </button>
          <button type="button" :disabled="!!working" @click="clearMove">
            {{ copy.cancel }}
          </button>
        </template>
      </div>
      <template v-if="view && visible">
        <h3 ref="heading" tabindex="-1">
          <bdi>{{
            view.current.id === "root" ? copy.root : view.current.name
          }}</bdi>
        </h3>
        <button
          v-if="view.current.parent"
          type="button"
          :disabled="!!working"
          @click="load(view.current.parent, true)"
        >
          {{ copy.up }}
        </button>
        <div
          v-if="
            view.children.length ||
            view.items.length ||
            (setFileTrashed && view.trash?.length)
          "
          class="owned-directory-filters"
        >
          <label for="owned-folder-search"
            >{{ labels.search }}
            <input
              id="owned-folder-search"
              ref="searchInput"
              type="search"
              v-model="query"
              maxlength="480"
              autocomplete="off"
              spellcheck="false"
              :disabled="sortLocked"
              aria-describedby="owned-folder-search-help"
            />
          </label>
          <button
            v-if="query"
            type="button"
            id="owned-folder-search-clear"
            :disabled="sortLocked"
            @click="clearQuery"
          >
            {{ labels.clear }}
          </button>
          <label for="owned-folder-sort"
            >{{ labels.sort }}
            <select
              id="owned-folder-sort"
              v-model="order"
              :disabled="sortLocked"
            >
              <option value="catalog">{{ labels.sortCatalog }}</option>
              <option value="name">{{ labels.sortName }}</option>
              <option value="largest">{{ labels.sortLargest }}</option>
              <option value="smallest">{{ labels.sortSmallest }}</option>
            </select>
          </label>
          <p id="owned-folder-search-help" class="caption">
            {{ labels.searchHelp }}
          </p>
          <p
            v-if="query && visible.empty"
            id="owned-folder-no-matches"
            role="status"
          >
            {{ labels.noMatches }}
          </p>
        </div>
        <ul v-if="visible.children.length" class="owned-folder-list">
          <li v-for="row in visible.children" :key="row.id">
            <button
              type="button"
              :disabled="!!working || picked?.row.id === row.id"
              @click="load(row.id, true)"
            >
              <bdi>{{ row.name }}</bdi>
            </button>
            <button
              v-if="!picked"
              :id="'owned-folder-pick-' + row.id"
              type="button"
              :aria-label="copy.move + ': ' + row.name"
              :disabled="
                !!working ||
                needsRead ||
                !!renameItem ||
                !!trashItem ||
                !canCreate
              "
              @click="pickMove({ kind: 'folder', row })"
            >
              {{ copy.move }}
            </button>
            <button
              v-if="!picked"
              :id="'owned-folder-rename-dir-' + row.id"
              type="button"
              :aria-label="copy.renameFolder + ': ' + row.name"
              :disabled="
                !!working ||
                needsRead ||
                !!renameItem ||
                !!trashItem ||
                !canCreate
              "
              @click="selectRenameEntry({ kind: 'folder', row })"
            >
              {{ copy.renameFolder }}
            </button>
          </li>
        </ul>
        <ul v-if="visible.items.length" class="owned-folder-list">
          <li v-for="file in visible.items" :key="file.id">
            <bdi>{{ file.name }}</bdi>
            <span v-if="file.bytes > MAX_FOLDER_UPLOAD_BYTES">
              · DLNA · {{ file.bytes }} B</span
            >
            <button
              v-if="
                file.bytes <= MAX_FOLDER_UPLOAD_BYTES ||
                view.mountedMedia === 'mounted-media-v1'
              "
              :id="'owned-folder-download-' + file.id"
              type="button"
              :aria-label="copy.download + ': ' + file.name"
              :disabled="
                !!working ||
                needsRead ||
                !!picked ||
                !!renameItem ||
                !!trashItem
              "
              @click="prepareDownload(file)"
            >
              {{ copy.download }}
            </button>
            <button
              v-if="file.bytes <= MAX_FOLDER_UPLOAD_BYTES && canCompare"
              :id="'owned-folder-compare-' + file.id"
              type="button"
              :aria-label="
                fileMessages[locale].localCopyAction + ': ' + file.name
              "
              @click="compareCatalogCopy(file)"
            >
              {{ fileMessages[locale].localCopyAction }}
            </button>
            <button
              v-if="
                !picked &&
                (file.bytes <= MAX_FOLDER_UPLOAD_BYTES ||
                  (view.mountedMedia === 'mounted-media-v1' &&
                    view.current.id !== 'root'))
              "
              :id="'owned-folder-move-file-' + file.id"
              type="button"
              :aria-label="copy.moveFile + ': ' + file.name"
              :disabled="
                !!working ||
                needsRead ||
                !!renameItem ||
                !!trashItem ||
                !canCreate
              "
              @click="pickMove({ kind: 'file', row: file })"
            >
              {{ copy.moveFile }}
            </button>
            <button
              v-if="
                !picked &&
                !renameItem &&
                !trashItem &&
                (file.bytes <= MAX_FOLDER_UPLOAD_BYTES ||
                  view.mountedMedia === 'mounted-media-v1')
              "
              :id="'owned-folder-rename-file-' + file.id"
              type="button"
              :aria-label="copy.renameFile + ': ' + file.name"
              :disabled="!!working || needsRead || !canCreate"
              @click="selectRename(file)"
            >
              {{ copy.renameFile }}
            </button>
            <button
              v-if="
                setFileTrashed &&
                !picked &&
                !renameItem &&
                !trashItem &&
                canReviewVisibility(file, view)
              "
              :id="'owned-folder-trash-file-' + file.id"
              type="button"
              :aria-label="copy.trashFile + ': ' + file.name"
              :disabled="
                !!working || needsRead || !canCreate || waitingOnTrash(file)
              "
              @click="selectTrash(file)"
            >
              {{ copy.trashFile }}
            </button>
          </li>
        </ul>
        <details v-if="setFileTrashed && visible.trash.length" open>
          <summary>{{ copy.trashTitle }} ({{ visible.trash.length }})</summary>
          <ul class="owned-folder-list">
            <li v-for="file in visible.trash" :key="file.id">
              <bdi>{{ file.name }}</bdi>
              <button
                v-if="canCompare && comparableTrash(file)"
                :id="'owned-folder-compare-' + file.id"
                type="button"
                :aria-label="
                  labels.localCopyAction +
                  ': ' +
                  copy.trashTitle +
                  ': ' +
                  file.name
                "
                @click="compareCatalogCopy(file)"
              >
                {{ labels.localCopyAction }}
              </button>
              <button
                v-if="canReviewVisibility(file, view)"
                :id="'owned-folder-restore-file-' + file.id"
                type="button"
                :aria-label="copy.restoreFile + ': ' + file.name"
                :disabled="
                  !!working ||
                  needsRead ||
                  !!picked ||
                  !!renameItem ||
                  !!trashItem ||
                  !canCreate ||
                  waitingOnTrash(file)
                "
                @click="selectTrash(file)"
              >
                {{ copy.restoreFile }}
              </button>
            </li>
          </ul>
        </details>
        <form
          v-if="trashItem"
          id="owned-folder-trash-confirm"
          class="owned-folder-create"
          @submit.prevent="confirmTrash"
        >
          <p>
            <strong
              >{{
                trashItem.trashed ? copy.restoreFile : copy.trashFile
              }}:</strong
            >
            <bdi>{{ trashItem.name }}</bdi>
          </p>
          <button
            ref="trashConfirm"
            type="submit"
            :disabled="!!working || needsRead || !canCreate"
          >
            {{ copy.confirm }}
          </button>
          <button type="button" :disabled="!!working" @click="cancelTrash">
            {{ copy.cancel }}
          </button>
        </form>
        <form
          v-if="renameItem"
          id="owned-folder-rename-form"
          class="owned-folder-create"
          @submit.prevent="confirmRename"
        >
          <p>
            <strong
              >{{
                renameFolderChosen ? copy.renameFolder : copy.renameFile
              }}:</strong
            >
            <bdi>{{ renameItem.name }}</bdi>
          </p>
          <div
            v-if="mountedRename && renameChoice?.kind === 'file'"
            id="owned-large-rename-review"
          >
            <p>
              {{ mediaCopy.folder }}:
              <bdi>{{ mountedRename.catalog.current.name }}</bdi>
            </p>
            <p>
              SHA-256:
              <bdi class="technical-wrap">{{ renameChoice.row.sha256 }}</bdi>
            </p>
            <p id="owned-large-rename-extension">
              {{ mediaCopy.preserveExtension }}
            </p>
          </div>
          <label for="owned-folder-rename-name">{{
            renameFolderChosen ? copy.renameFolderName : copy.renameName
          }}</label>
          <input
            id="owned-folder-rename-name"
            ref="renameInput"
            v-model="renameName"
            type="text"
            maxlength="120"
            :aria-invalid="
              status === 'renameInvalid' || status === 'folderRenameInvalid'
                ? 'true'
                : undefined
            "
            :disabled="!!working || needsRead"
            :aria-describedby="
              mountedRename ? 'owned-large-rename-extension' : undefined
            "
            autocomplete="off"
          />
          <button
            type="submit"
            :disabled="
              !renameName ||
              renameName === renameItem.name ||
              !!working ||
              needsRead ||
              !canCreate
            "
          >
            {{ copy.renameConfirm }}
          </button>
          <button
            id="owned-folder-rename-cancel"
            type="button"
            :disabled="!!working"
            @click="cancelRename"
          >
            {{ copy.cancel }}
          </button>
        </form>
        <a
          v-if="save"
          id="owned-folder-save"
          :href="save.url"
          :download="save.name"
          @click="savePrepared"
          >{{ copy.saveFile }}: <bdi>{{ save.name }}</bdi></a
        >
        <details
          v-if="copySource"
          ref="copyPanel"
          :key="catalogCopy?.id ?? save?.url"
          :open="!!catalogCopy"
        >
          <summary>
            <template v-if="catalogCopy?.trashed"
              >{{ copy.trashTitle }} ·
            </template>
            {{ fileMessages[locale].localCopyAction }}:
            <bdi>{{ copySource.name }}</bdi>
          </summary>
          <p id="owned-folder-copy-help">
            {{
              catalogCopy
                ? fileMessages[locale].localCopyHelp
                : ownedSavedCopy[locale].help
            }}
          </p>
          <p v-if="catalogCopy" class="technical-wrap">
            {{ fileMessages[locale].revision }}: {{ catalogCopy.revision }} ·
            {{ catalogCopy.bytes }} B · SHA-256:
            <code id="owned-folder-copy-sha">{{ catalogCopy.sha256 }}</code>
          </p>
          <label for="owned-folder-verify-copy">{{
            fileMessages[locale].localCopyChoose
          }}</label>
          <input
            id="owned-folder-verify-copy"
            ref="copyPicker"
            type="file"
            aria-describedby="owned-folder-copy-help"
            :disabled="copyChecking"
            @change="verifySavedCopy"
          />
          <p v-if="copyResult" id="owned-folder-copy-result" role="status">
            {{
              copyResult === "mismatch"
                ? catalogCopy
                  ? fileMessages[locale].localCopyMismatch
                  : ownedSavedCopy[locale].mismatch
                : fileMessages[locale][copyResult]
            }}
          </p>
          <button
            v-if="catalogCopy"
            id="owned-folder-end-compare"
            type="button"
            @click="endComparison"
          >
            {{ copy.cancel }}
          </button>
        </details>
        <div class="owned-folder-placement">
          <label>
            <input
              id="owned-folder-require-mount"
              type="checkbox"
              v-model="requireMount"
              :disabled="!!working || !canCreate"
              aria-describedby="owned-folder-placement"
            />
            {{ copy.requireMount }}
          </label>
          <p id="owned-folder-placement" class="caption">
            {{
              view.current.id === "root"
                ? copy.mountRoot
                : mountedTarget
                  ? copy.mountObserved
                  : copy.mountUnknown
            }}
          </p>
        </div>
        <div class="owned-folder-create">
          <label for="owned-folder-upload-input">{{ copy.pickFile }}</label>
          <input
            ref="uploadPicker"
            :key="pickerEpoch"
            id="owned-folder-upload-input"
            type="file"
            :disabled="
              mountBlocked ||
              !!working ||
              needsRead ||
              !!picked ||
              !!renameItem ||
              !!trashItem ||
              !canCreate
            "
            v-on="{ change: pickerChange }"
          />
          <bdi v-if="uploadFile">{{ uploadFile.name }}</bdi>
          <button
            v-if="uploadFile"
            id="owned-folder-clear-selection"
            type="button"
            :disabled="!!working"
            v-on="{ click: clearSelection }"
          >
            {{ copy.clearSelection }}
          </button>
          <button
            id="owned-folder-upload"
            type="button"
            :disabled="
              !uploadFile ||
              mountBlocked ||
              !!trashItem ||
              !!working ||
              needsRead ||
              !!picked ||
              !!renameItem ||
              !canCreate
            "
            @click="confirmUpload()"
          >
            {{ copy.upload }}
          </button>
          <button
            v-if="uploadFile && uploadFile.size > 0"
            id="owned-folder-continue"
            aria-describedby="owned-folder-continue-hint"
            type="button"
            :disabled="
              mountBlocked ||
              !!trashItem ||
              !!working ||
              needsRead ||
              !!picked ||
              !!renameItem ||
              !canCreate
            "
            @click="confirmUpload(true)"
          >
            {{ copy.continueUpload }}
          </button>
          <small
            v-if="uploadFile && uploadFile.size > 0"
            id="owned-folder-continue-hint"
            class="muted"
            >{{ copy.continueHint }}</small
          >
        </div>
        <div v-if="uploadProgress" class="owned-folder-create">
          <label for="owned-folder-upload-progress">
            {{ copy.uploadConfirmed }}: {{ uploadProgress.confirmed }} /
            {{ uploadProgress.total }} B
          </label>
          <progress
            id="owned-folder-upload-progress"
            :value="uploadProgress.confirmed"
            :max="uploadProgress.total || 1"
          />
          <button
            v-if="uploadProgress.cancel"
            id="owned-folder-cancel-upload"
            type="button"
            v-on="{ click: uploadProgress.cancel }"
          >
            {{ copy.cancelUpload }}
          </button>
        </div>
        <OwnedMountedMediaIntake
          v-if="mediaIntake && view.mountedMedia === 'mounted-media-v1'"
          :view="view"
          :scope="scope"
          :locale="locale"
          :disabled="
            !canCreate ||
            !!working ||
            needsRead ||
            !!picked ||
            !!renameItem ||
            !!trashItem ||
            !!uploadFile
          "
          :list="compareIntakeFolder"
          :preview="previewIntakeMedia"
          :write="writeReviewedMedia"
          :cancel="mediaIntake.cancel"
          @uploaded="mountedAdded"
          @uncertain="mountedUncertain"
        />
        <form
          id="owned-folder-form"
          class="owned-folder-create"
          @submit.prevent="submit"
        >
          <label for="owned-folder-name">{{ copy.name }}</label>
          <input
            id="owned-folder-name"
            ref="input"
            v-model="name"
            type="text"
            maxlength="120"
            :aria-invalid="status === 'invalid' ? 'true' : undefined"
            :disabled="!!working"
            autocomplete="off"
          />
          <button
            type="submit"
            :disabled="
              !name ||
              !!working ||
              needsRead ||
              !!picked ||
              !!renameItem ||
              !canCreate
            "
          >
            {{ copy.create }}
          </button>
        </form>
      </template>
    </div>
  </section>
</template>

<style scoped>
.owned-folders {
  margin-block: 1rem;
  padding-block-start: 1rem;
  border-block-start: 1px solid var(--control);
}
.owned-folder-content {
  margin-block-start: 0.75rem;
}
.owned-folder-placement label {
  display: flex;
  align-items: center;
  gap: 0.625rem;
  min-block-size: 44px;
}
.owned-folder-placement input[type="checkbox"] {
  flex: 0 0 20px;
  inline-size: 20px;
  min-block-size: 20px;
  padding: 0;
  margin: 0;
}
.owned-directory-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: end;
  gap: 0.5rem;
  margin-block: 0.75rem;
}
.owned-directory-filters label {
  display: grid;
  flex: 1 1 12rem;
  min-inline-size: 0;
  gap: 0.25rem;
}
.owned-directory-filters input,
.owned-directory-filters select {
  min-inline-size: 0;
  max-inline-size: 100%;
}
.owned-directory-filters p {
  flex-basis: 100%;
  margin: 0;
}
.owned-folder-list {
  display: grid;
  gap: 0.5rem;
  list-style: none;
  padding-inline-start: 0;
}
.owned-folder-list li {
  display: flex;
  align-items: center;
  overflow-wrap: anywhere;
  flex-wrap: wrap;
  gap: 0.5rem;
}
.owned-folder-move {
  margin-block: 0.75rem;
  padding-block: 0.5rem;
  border-block: 1px solid var(--control);
  overflow-wrap: anywhere;
}
.owned-folder-move button {
  margin-inline-end: 0.5rem;
  margin-block-end: 0.25rem;
  max-inline-size: 100%;
  white-space: normal;
}
.owned-folder-list button {
  max-inline-size: 100%;
  overflow-wrap: anywhere;
  text-align: start;
}
.owned-folder-create {
  display: grid;
  gap: 0.5rem;
  max-inline-size: 24rem;
  margin-block-start: 0.75rem;
}
.owned-folder-create input,
.owned-folder-create progress {
  min-inline-size: 0;
  max-inline-size: 100%;
}
.owned-folder-create button {
  justify-self: start;
}
</style>
