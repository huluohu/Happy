<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from "vue";
import type { Locale } from "./preferences";
import { fileSHA256 } from "./file-browser-model";
import { fileMessages } from "./file-browser-locales";
import { davRecoveryCopy } from "./files-dav-write-locales";
import {
  downloadDAVRecovery,
  previewDAVRecovery,
  restoreDAVRecovery,
  verifyDAVRestoreTarget,
  validDAVBackupId,
  validDAVRecoveryCopyName,
  type DAVRecoveryPreview,
  type DAVRestoreRecord,
} from "./files-dav-recovery-api";

type BackupLabel = Pick<
  DAVRecoveryPreview,
  "backupId" | "sourceId" | "folder" | "name"
>;
const props = defineProps<{
  active: boolean;
  session: string;
  owner: string;
  locale: Locale;
  blocked?: boolean;
  currentSource?: string | null;
  receipt?: string;
  recent?: readonly BackupLabel[];
  pendingRestores?: { records: Map<string, DAVRestoreRecord> };
}>();
const labels = computed(() => davRecoveryCopy[props.locale]);
const common = computed(() => fileMessages[props.locale]);
const key = ref("");
const preview = ref<DAVRecoveryPreview | null>(null);
const busy = ref(false);
const failure = ref("");
const handedOff = ref(false);
const restoreAck = ref(false);
const copyName = ref("");
const copyNameError = useId();
const validTarget = computed(
  () =>
    !copyName.value ||
    (!!preview.value &&
      validDAVRecoveryCopyName(copyName.value, preview.value.name)),
);
const restoreDone = ref(false);
const localRestores = ref(new Map<string, DAVRestoreRecord>());
const unresolved = computed(
  () => props.pendingRestores?.records ?? localRestores.value,
);
// A later delete receipt replaces the visible key, not this page's earlier
// uncertain restores. Reopening only selects a record; it grants no read.
function reopenRestore(record: DAVRestoreRecord) {
  const id = record.reviewed.backupId;
  if (
    !allowed.value ||
    pending ||
    unresolved.value.get(id) !== record ||
    key.value === id
  )
    return;
  key.value = id;
}
// A row is only a shortcut to a backup ID. Selecting another receipt
// also retires the previous preview and approval through the key watcher.
function chooseBackup(item: BackupLabel) {
  if (
    !allowed.value ||
    pending ||
    !props.recent?.includes(item) ||
    !validDAVBackupId(item.backupId)
  )
    return;
  key.value = item.backupId;
}
const uncertain = computed(() => unresolved.value.get(key.value));
// A standalone recovery may have only the server's current authorization.
// A known different or unresolved source always vetoes upstream operations.
function permitsSource(id: string) {
  return props.currentSource === undefined || props.currentSource === id;
}
// A freshly entered backup ID has no pending operation attached. Only the
// exact original path on an explicitly selected source is then comparable.
// A retained uncertain copy always takes precedence over this shortcut.
const comparison = computed<DAVRestoreRecord | undefined>(() => {
  if (uncertain.value) return uncertain.value;
  const reviewed = preview.value;
  if (
    !reviewed?.canRestore ||
    reviewed.backupId !== key.value ||
    props.currentSource !== reviewed.sourceId ||
    copyName.value ||
    restoreDone.value
  )
    return;
  return { reviewed, target: reviewed.name };
});
const verifyAck = ref(false);
const verified = ref<"match" | "different" | "unavailable" | "">("");
function clearVerification() {
  verifyAck.value = false;
  verified.value = "";
}
// Checking a file and authorizing a restore are mutually exclusive.
watch(
  verifyAck,
  (on) => {
    if (on) restoreAck.value = false;
  },
  { flush: "sync" },
);
watch(
  restoreAck,
  (on) => {
    if (on) clearVerification();
  },
  { flush: "sync" },
);
watch(comparison, clearVerification, { flush: "sync" });
let pending: AbortController | null = null;
let deferredReceipt: string | undefined;
const links = new Map<string, ReturnType<typeof setTimeout>>();
const retired = ref(false);
const allowed = computed(
  () =>
    !retired.value &&
    props.active &&
    !props.blocked &&
    !!props.session &&
    !!props.owner,
);
const localPicker = ref<HTMLInputElement | null>(null);
const localReading = ref(false);
const localResult = ref<
  | ""
  | "localCopyChecking"
  | "localCopyMatch"
  | "localCopyMismatch"
  | "localCopyUnavailable"
>("");
type LocalRead = { reader?: FileReader };
let localRead: LocalRead | undefined;
function cancelLocalRead() {
  const previous = localRead;
  localRead = undefined;
  localReading.value = false;
  localResult.value = "";
  previous?.reader?.abort();
}
watch([preview, busy], cancelLocalRead, { flush: "sync" });

async function readLocalFile(file: File, operation: LocalRead) {
  if (typeof FileReader === "undefined") return file.arrayBuffer();
  const reader = new FileReader();
  operation.reader = reader;
  try {
    return await new Promise<ArrayBuffer>((resolve, reject) => {
      reader.onload = () => {
        if (!reader.result || typeof reader.result === "string")
          reject(Error("invalid local read"));
        else resolve(reader.result);
      };
      reader.onerror = reader.onabort = () =>
        reject(Error("local read stopped"));
      reader.readAsArrayBuffer(file);
    });
  } finally {
    reader.onload = reader.onerror = reader.onabort = null;
    delete operation.reader;
  }
}
async function verifyLocal(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  const reviewed = preview.value;
  if (
    input !== localPicker.value ||
    !allowed.value ||
    busy.value ||
    localReading.value ||
    !reviewed ||
    reviewed.backupId !== key.value
  )
    return;
  localResult.value = "";
  if (!file) return;
  // previewDAVRecovery admits only a bounded size and full SHA-256.
  if (file.size !== reviewed.bytes) {
    localResult.value = "localCopyMismatch";
    return;
  }
  const operation: LocalRead = {};
  localRead = operation;
  localReading.value = true;
  localResult.value = "localCopyChecking";
  const current = () =>
    allowed.value &&
    localRead === operation &&
    preview.value === reviewed &&
    localResult.value === "localCopyChecking";
  let bytes: Uint8Array | undefined;
  try {
    bytes = new Uint8Array(await readLocalFile(file, operation));
    if (!current()) return;
    if (bytes.byteLength !== reviewed.bytes) throw Error("short local read");
    const hash = await fileSHA256(bytes);
    if (current())
      localResult.value =
        hash === reviewed.sha256 ? "localCopyMatch" : "localCopyMismatch";
  } catch {
    if (current()) localResult.value = "localCopyUnavailable";
  } finally {
    bytes?.fill(0);
    if (localRead === operation) {
      localRead = undefined;
      localReading.value = false;
    }
  }
}
function clear(revoke = true) {
  cancelLocalRead();
  clearVerification();
  pending?.abort();
  pending = null;
  busy.value = false;
  preview.value = null;
  failure.value = "";
  copyName.value = "";
  handedOff.value = restoreAck.value = restoreDone.value = false;
  if (!revoke) return;
  for (const [url, timer] of links) {
    clearTimeout(timer);
    URL.revokeObjectURL(url);
  }
  links.clear();
}
watch(
  () => [props.active, props.session, props.owner],
  () => {
    clear();
    key.value = "";
    deferredReceipt = undefined;
    localRestores.value.clear();
  },
  { flush: "sync" },
);
watch(
  () => props.blocked,
  (blocked) => {
    if (blocked) {
      clear();
    } else if (allowed.value && deferredReceipt) {
      key.value = deferredReceipt;
      deferredReceipt = undefined;
    }
  },
  { flush: "sync" },
);
watch(
  () => props.receipt,
  (receipt) => {
    deferredReceipt = undefined;
    if (
      !props.active ||
      !props.session ||
      !props.owner ||
      !validDAVBackupId(receipt)
    )
      return;
    if (allowed.value) key.value = receipt;
    else deferredReceipt = receipt;
  },
  { immediate: true, flush: "sync" },
);
// Retire the old confirmation and any in-flight read but keep this owner's
// local backup selection and unresolved writes, even through a null selection.
watch(
  () => props.currentSource,
  () => clear(false),
  { flush: "sync" },
);
watch(key, () => clear(false), { flush: "sync" });
watch(
  copyName,
  () => {
    restoreAck.value = false;
  },
  { flush: "sync" },
);
onUnmounted(() => {
  retired.value = true;
  clear();
});
function errorText() {
  if (failure.value === "files_forbidden") return common.value.files_forbidden;
  if (failure.value === "files_busy") return common.value.files_busy;
  if (failure.value === "dav_restore_rejected")
    return labels.value.restoreRejected;
  return labels.value.invalid;
}
async function act(download: boolean) {
  const id = key.value;
  if (!allowed.value || pending || !validDAVBackupId(id)) return;
  const reviewed = preview.value;
  if (download && reviewed?.backupId !== id) return;
  if (!download) {
    clearVerification();
    preview.value = null;
    copyName.value = "";
    restoreAck.value = restoreDone.value = false;
  }
  const request = new AbortController();
  pending = request;
  busy.value = true;
  failure.value = "";
  handedOff.value = false;
  const authority = { session: props.session, owner: props.owner };
  const live = () =>
    pending === request &&
    !request.signal.aborted &&
    allowed.value &&
    key.value === id;
  try {
    if (download && reviewed) {
      const blob = await downloadDAVRecovery(
        authority,
        request.signal,
        reviewed,
      );
      if (!live()) return;
      const url = URL.createObjectURL(blob);
      links.set(
        url,
        setTimeout(() => {
          URL.revokeObjectURL(url);
          links.delete(url);
        }, 60_000),
      );
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = reviewed.name;
      anchor.rel = "noreferrer";
      anchor.click();
      handedOff.value = true;
    } else {
      const result = await previewDAVRecovery(authority, request.signal, id);
      if (!live()) return;
      const expected = props.recent?.find((item) => item.backupId === id);
      if (
        expected &&
        (expected.sourceId !== result.sourceId ||
          expected.name !== result.name ||
          expected.folder.length !== result.folder.length ||
          expected.folder.some((part, index) => part !== result.folder[index]))
      )
        throw Error("dav_recovery_invalid");
      preview.value = result;
    }
  } catch (error) {
    if (live()) {
      failure.value =
        error instanceof Error ? error.message : "dav_recovery_invalid";
      preview.value = null;
    }
  } finally {
    if (pending === request) {
      pending = null;
      busy.value = false;
    }
  }
}

async function confirmRestore() {
  const reviewed = preview.value;
  if (
    !allowed.value ||
    pending ||
    !restoreAck.value ||
    !validTarget.value ||
    !reviewed?.canRestore ||
    !permitsSource(reviewed.sourceId) ||
    reviewed.backupId !== key.value ||
    unresolved.value.has(key.value) ||
    restoreDone.value
  )
    return;
  const id = reviewed.backupId;
  const request = new AbortController();
  pending = request;
  busy.value = true;
  restoreAck.value = false;
  failure.value = "";
  handedOff.value = false;
  const named = copyName.value || undefined;
  unresolved.value.set(id, { target: named ?? reviewed.name, reviewed });
  const live = () =>
    pending === request &&
    !request.signal.aborted &&
    allowed.value &&
    key.value === id;
  try {
    await restoreDAVRecovery(
      { session: props.session, owner: props.owner },
      request.signal,
      reviewed,
      named,
    );
    if (!live()) return;
    unresolved.value.delete(id);
    restoreDone.value = true;
  } catch (error) {
    if (
      live() &&
      error instanceof Error &&
      error.message !== "dav_restore_unconfirmed"
    ) {
      unresolved.value.delete(id);
      failure.value = error.message;
    }
  } finally {
    if (pending === request) {
      pending = null;
      busy.value = false;
    }
  }
}

async function verifyTarget() {
  const record = comparison.value;
  if (
    !allowed.value ||
    pending ||
    !verifyAck.value ||
    !record ||
    !permitsSource(record.reviewed.sourceId) ||
    record.reviewed.backupId !== key.value
  )
    return;
  const request = new AbortController();
  pending = request;
  busy.value = true;
  clearVerification();
  failure.value = "";
  handedOff.value = false;
  const live = () =>
    pending === request &&
    !request.signal.aborted &&
    allowed.value &&
    comparison.value === record;
  const stop = watch(comparison, () => request.abort(), { flush: "sync" });
  try {
    const same = await verifyDAVRestoreTarget(
      { session: props.session, owner: props.owner },
      request.signal,
      record.reviewed,
      record.target,
      uncertain.value ? "pending" : "preview",
    );
    if (live()) verified.value = same ? "match" : "different";
  } catch {
    if (live()) verified.value = "unavailable";
  } finally {
    stop();
    if (pending === request) {
      pending = null;
      busy.value = false;
    }
  }
}
</script>

<template>
  <details
    v-if="allowed"
    class="surface"
    data-testid="dav-recovery"
    :open="receipt ? true : undefined"
  >
    <summary>{{ labels.title }}</summary>
    <p>{{ labels.hint }}</p>
    <details
      class="pending-targets"
      v-if="
        recent?.length && (recent.length > 1 || recent[0]?.backupId !== key)
      "
    >
      <summary>{{ labels.recent }}</summary>
      <ul>
        <li v-for="(item, index) in recent" :key="item.backupId">
          <button
            type="button"
            :data-testid="'dav-recovery-recent-' + index"
            :disabled="busy || item.backupId === key"
            @click="chooseBackup(item)"
          >
            <bdi class="technical-wrap">{{ item.sourceId }}</bdi> /
            <bdi class="technical-wrap">{{
              [...item.folder, item.name].join(" / ")
            }}</bdi
            ><br />
            {{ labels.id }}:
            <code class="technical-wrap">{{ item.backupId }}</code>
          </button>
        </li>
      </ul>
    </details>
    <fieldset
      class="pending-targets"
      v-if="!busy && unresolved.size && (!uncertain || unresolved.size > 1)"
    >
      <legend>{{ labels.pendingTargets }}</legend>
      <ul>
        <li v-for="([id, record], index) in unresolved" :key="id">
          <button
            type="button"
            :data-testid="'dav-restore-reopen-' + index"
            :disabled="key === id"
            @click="reopenRestore(record)"
          >
            <bdi class="technical-wrap">{{ record.reviewed.sourceId }}</bdi> /
            <bdi class="technical-wrap">{{
              [...record.reviewed.folder, record.target].join(" / ")
            }}</bdi>
            <br />
            {{ labels.id }}: <code class="technical-wrap">{{ id }}</code>
          </button>
        </li>
      </ul>
    </fieldset>
    <label>
      {{ labels.id }}
      <input
        v-model="key"
        data-testid="dav-recovery-id"
        type="text"
        maxlength="64"
        autocomplete="off"
        autocapitalize="off"
        :spellcheck="false"
      />
    </label>
    <div class="actions">
      <button
        type="button"
        data-testid="dav-recovery-preview"
        :disabled="busy || !validDAVBackupId(key)"
        @click="act(false)"
      >
        {{ labels.preview }}
      </button>
    </div>
    <div v-if="preview" data-testid="dav-recovery-reviewed">
      <p>
        <bdi class="technical-wrap">{{ preview.sourceId }}</bdi> /
        <bdi v-if="preview.folder.length" class="technical-wrap">{{
          preview.folder.join(" / ")
        }}</bdi>
        /
        <bdi class="technical-wrap">{{ preview.name }}</bdi> ·
        {{ preview.bytes }} B
      </p>
      <p>
        SHA-256: <code class="technical-wrap">{{ preview.sha256 }}</code>
      </p>
      <button
        type="button"
        data-testid="dav-recovery-download"
        :disabled="busy"
        @click="act(true)"
      >
        {{ labels.download }}
      </button>
      <fieldset>
        <legend>{{ common.localCopyAction }}</legend>
        <label>
          {{ common.localCopyChoose }}
          <input
            ref="localPicker"
            type="file"
            data-testid="dav-recovery-local"
            :disabled="busy || localReading"
            @change="verifyLocal"
          />
        </label>
        <p
          v-if="localResult"
          role="status"
          data-testid="dav-recovery-local-result"
        >
          {{ common[localResult] }}
        </p>
      </fieldset>
    </div>
    <div v-if="preview?.canRestore && permitsSource(preview.sourceId)">
      <p>{{ labels.restoreHint }}</p>
      <label>
        {{ labels.copyName }}
        <input
          v-model="copyName"
          data-testid="dav-restore-copy-name"
          type="text"
          maxlength="255"
          autocomplete="off"
          :spellcheck="false"
          :disabled="busy || unresolved.has(key) || restoreDone"
          :aria-invalid="!validTarget"
          :aria-describedby="validTarget ? undefined : copyNameError"
        />
      </label>
      <p v-if="!validTarget" :id="copyNameError" role="alert">
        {{ labels.copyInvalid }}
      </p>
      <label class="dav-restore-approval">
        <input
          v-model="restoreAck"
          data-testid="dav-restore-ack"
          type="checkbox"
          :disabled="busy || !validTarget || unresolved.has(key) || restoreDone"
        />
        <span>
          {{ copyName ? labels.copyAck : labels.restoreAck }}
          <bdi v-if="copyName" class="technical-wrap">{{ copyName }}</bdi>
        </span>
      </label>
      <button
        type="button"
        data-testid="dav-restore-confirm"
        :disabled="
          busy ||
          !validTarget ||
          !restoreAck ||
          unresolved.has(key) ||
          restoreDone
        "
        @click="confirmRestore"
      >
        {{ copyName ? labels.copyAction : labels.restore }}
      </button>
    </div>
    <p v-if="restoreDone" role="status" data-testid="dav-restore-done">
      {{ labels.restoreDone }}
    </p>
    <div v-if="comparison">
      <p
        v-if="uncertain && !busy"
        role="alert"
        data-testid="dav-restore-unknown"
      >
        {{ labels.restoreUnknown }}
        <bdi class="technical-wrap">{{ uncertain.reviewed.sourceId }}</bdi> /
        <bdi class="technical-wrap">{{
          [...uncertain.reviewed.folder, uncertain.target].join(" / ")
        }}</bdi>
      </p>
      <template v-if="permitsSource(comparison.reviewed.sourceId)">
        <p v-if="!uncertain" data-testid="dav-recovery-original">
          <bdi class="technical-wrap">{{ comparison.reviewed.sourceId }}</bdi> /
          <bdi class="technical-wrap">{{
            [...comparison.reviewed.folder, comparison.target].join(" / ")
          }}</bdi>
        </p>
        <label class="dav-restore-approval">
          <input
            type="checkbox"
            v-model="verifyAck"
            :disabled="busy"
            data-testid="dav-restore-verify-ack"
          />
          <span>{{ labels.verifyAck }}</span>
        </label>
        <button
          type="button"
          data-testid="dav-restore-verify"
          :disabled="busy || !verifyAck"
          @click="verifyTarget"
        >
          {{ labels.verify }}
        </button>
        <p
          v-if="verified"
          role="status"
          :data-testid="'dav-restore-verify-' + verified"
        >
          {{ labels[verified] }}
        </p>
      </template>
    </div>
    <p v-if="busy" role="status">{{ common.pending }}</p>
    <p v-if="handedOff" role="status">{{ common.handedOff }}</p>
    <p v-if="failure" role="alert">{{ errorText() }}</p>
  </details>
</template>

<style scoped>
.pending-targets {
  min-inline-size: 0;
}
.pending-targets ul {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 0.5rem;
  list-style: none;
  padding: 0;
}
.pending-targets button {
  display: block;
  inline-size: 100%;
  text-align: start;
  white-space: normal;
  overflow-wrap: anywhere;
}

.dav-restore-approval {
  display: flex;
  align-items: center;
  gap: 0.625rem;
  min-block-size: 44px;
  margin-block: 0.375rem;
}
.dav-restore-approval > input[type="checkbox"] {
  flex: 0 0 20px;
  inline-size: 20px;
  min-block-size: 20px;
  padding: 0;
  margin: 0;
}
.dav-restore-approval > span {
  min-inline-size: 0;
  overflow-wrap: anywhere;
}
</style>
