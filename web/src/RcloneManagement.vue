<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import { APIError } from "./api";
import {
  validateFileRecord,
  type FileItem,
  type FileSnapshot,
} from "./file-browser-model";
import { formatLocale, type Locale } from "./preferences";
import { rcloneMessages, type RcloneMessageKey } from "./rclone-locales";
import {
  decodeRcloneCapability,
  decodeRcloneReview,
  decodeRcloneJob,
  decodeRcloneRecovery,
  decodeRcloneProgress,
  decodeRcloneObservation,
  recoveryFromReview,
  readContextFromJob,
  type RcloneRecordContext,
  rclonePayload,
  sameRcloneSource,
  parseRcloneBandwidth,
  rcloneRecoveryKey,
  type RcloneTransport,
  type RcloneCapability,
  type RcloneReview,
  type RcloneRecovery,
  type RcloneJob,
  type RcloneProgress,
  type RcloneObservation,
} from "./rclone-model";
const props = defineProps<{
  active: boolean;
  canManage: boolean;
  externallyBlocked: boolean;
  sessionStamp: string;
  ownerStamp: string;
  version: number;
  identityVersion: number;
  filesInitialized: boolean;
  locale: Locale;
  jobs: unknown[];
  recoveries: RcloneRecovery[];
  request: RcloneTransport;
  rejectSource?: (
    original: RcloneRecovery,
    signal: AbortSignal,
    key: string,
    error: unknown,
  ) => boolean;
  loadFiles: (signal?: AbortSignal) => Promise<unknown>;
  download?: (receipt: RcloneJob, signal: AbortSignal) => Promise<Blob>;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  unresolved: [RcloneRecovery[]];
  settled: [RcloneRecovery, RcloneJob];
  refresh: [];
  unauthorized: [{ session: string; owner: string; identity: number }];
  "open-files": [];
}>();
const t = (key: RcloneMessageKey) => rcloneMessages[props.locale][key];
const capability = ref<RcloneCapability | null>(null),
  files = ref<FileItem[]>([]),
  catalog = ref<{
    owner: string;
    storeId: string;
    version: number;
    ids: Set<string>;
  }>(),
  selected = ref(""),
  selectedSource = ref<{ storeId: string; file: FileItem }>(),
  sourceReselect = ref(false),
  excluded = ref(""),
  bandwidth = ref(""),
  review = ref<RcloneReview | null>(null),
  records = ref<RcloneRecovery[]>([]),
  observed = ref<Record<string, RcloneJob>>({}),
  recovery = ref<RcloneRecordContext | null>(null),
  job = ref<RcloneJob | null>(null),
  progress = ref<RcloneProgress | null>(null),
  observation = ref<RcloneObservation | null>(null),
  busy = ref(false),
  reading = ref(false),
  error = ref<RcloneMessageKey | null>(null),
  notice = ref<RcloneMessageKey | null>(null),
  tried = ref(false),
  composing = ref(false),
  uncertain = ref(false);
let alive = true,
  generation = 0,
  aborter: AbortController | undefined,
  timer: ReturnType<typeof setTimeout> | undefined,
  polls = 0,
  focusGeneration = 0;
let ambiguousKeys = new Set<string>();
const downloadLinks = new Map<string, ReturnType<typeof setTimeout>>();
function clearDownloadLinks() {
  for (const [url, timer] of downloadLinks) {
    clearTimeout(timer);
    URL.revokeObjectURL(url);
  }
  downloadLinks.clear();
}
const readable = computed(
  () =>
    props.active &&
    props.canManage &&
    /^[a-f0-9]{64}$/.test(props.sessionStamp) &&
    /^[a-f0-9]{64}$/.test(props.ownerStamp),
);
const componentOnline = computed(() => capability.value?.available === true);
const ownRecovery = computed(
  () => !!recovery.value && recovery.value.ownerStamp === props.ownerStamp,
);
// A plan key alone is not a receipt binding. Only the same historical
// grant, exact job and actor may reuse an observation across queue edits.
function sameReceiptRow(a: RcloneRecordContext, b: RcloneRecordContext) {
  return (
    rcloneRecoveryKey(a) === rcloneRecoveryKey(b) &&
    a.jobId === b.jobId &&
    a.actor === b.actor &&
    ("identityVersion" in a ? a.identityVersion : null) ===
      ("identityVersion" in b ? b.identityVersion : null)
  );
}
const selectionMatches = computed(() => {
  const selected = recovery.value;
  if (!selected) return false;
  const row = records.value.find(
    (item) => rcloneRecoveryKey(item) === rcloneRecoveryKey(selected),
  );
  return !row || sameReceiptRow(row, selected);
});
const running = computed(
  () =>
    ownRecovery.value && job.value?.status === "running" && !uncertain.value,
);
const unknown = computed(
  () =>
    !!recovery.value &&
    !busy.value &&
    (!ownRecovery.value ||
      uncertain.value ||
      !job.value ||
      job.value.status === "unknown"),
);
const held = computed(
  () =>
    !readable.value ||
    props.externallyBlocked ||
    busy.value ||
    reading.value ||
    records.value.length > 0 ||
    !!review.value,
);
const sourceSearch = ref("");
const visibleSources = computed(() => {
  const query = sourceSearch.value.trim().normalize("NFC").toLowerCase();
  return query
    ? files.value.filter((file) =>
        file.name.normalize("NFC").toLowerCase().includes(query),
      )
    : files.value;
});
// Filtering never appoints a substitute or changes the copy rules.
watch(
  sourceSearch,
  (query) => {
    if (
      query.trim() &&
      selected.value &&
      !visibleSources.value.some((file) => file.id === selected.value)
    )
      selected.value = "";
  },
  { flush: "sync" },
);
const source = computed(() => {
  const chosen = selectedSource.value;
  return (
    chosen &&
    chosen.storeId === catalog.value?.storeId &&
    files.value.find(
      (row) => row.id === selected.value && sameRcloneSource(row, chosen.file),
    )
  );
});
watch(
  selected,
  (id) => {
    const current = files.value.find((row) => row.id === id);
    selectedSource.value =
      current && catalog.value
        ? { storeId: catalog.value.storeId, file: { ...current } }
        : undefined;
    if (current) sourceReselect.value = false;
  },
  { flush: "sync" },
);
const history = computed(() =>
  (catalog.value?.owner === props.ownerStamp ? props.jobs : [])
    .flatMap((v) => {
      try {
        const j = decodeRcloneJob(v);
        return catalog.value?.ids.has(j.rclone.source.id) ? [j] : [];
      } catch {
        return [];
      }
    })
    .reverse(),
);
const historySize = 20;
const historyOffset = ref(0);
const historyRows = computed(() =>
  history.value.slice(historyOffset.value, historyOffset.value + historySize),
);
function moveHistory(pages: number) {
  const last = Math.max(0, Math.ceil(history.value.length / historySize) - 1);
  historyOffset.value = Math.max(
    0,
    Math.min(historyOffset.value + pages * historySize, last * historySize),
  );
}
watch(
  () => history.value.length,
  () => moveHistory(0),
  { flush: "sync" },
);
const number = (n: number) =>
  new Intl.NumberFormat(formatLocale(props.locale)).format(n);
const date = (s: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(s));
function publish() {
  emit("unresolved", JSON.parse(JSON.stringify(records.value)));
  emit(
    "mutation-state",
    busy.value ||
      records.value.some(
        (r) => observed.value[rcloneRecoveryKey(r)]?.status === "running",
      ),
    records.value.some(
      (r) => observed.value[rcloneRecoveryKey(r)]?.status !== "running",
    ) && !busy.value,
    !!review.value && records.value.length === 0,
  );
}
watch(
  [busy, reading, review, recovery, records, observed, job, uncertain],
  publish,
  {
    deep: true,
  },
);
function updateRecord(value: RcloneRecordContext, proof?: RcloneJob) {
  if (!("identityVersion" in value)) return;
  const key = rcloneRecoveryKey(value),
    index = records.value.findIndex((r) => rcloneRecoveryKey(r) === key);
  if (index < 0) return;
  const next = records.value.slice();
  if (proof) {
    const original = records.value[index]!;
    const verified = decodeRcloneJob(proof, original);
    if (verified.status !== "succeeded") return;
    emit("settled", JSON.parse(JSON.stringify(original)), verified);
    next.splice(index, 1);
  } else next[index] = JSON.parse(JSON.stringify(value));
  records.value = next;
}
const context = () => ({
  session: props.sessionStamp,
  owner: props.ownerStamp,
  identity: props.identityVersion,
  version: props.version,
});
function current(epoch: number, c: ReturnType<typeof context>) {
  return (
    alive &&
    epoch === generation &&
    readable.value &&
    c.session === props.sessionStamp &&
    c.owner === props.ownerStamp &&
    c.identity === props.identityVersion &&
    c.version === props.version
  );
}
function stop() {
  clearDownloadLinks();
  generation++;
  aborter?.abort();
  aborter = undefined;
  if (timer) clearTimeout(timer);
  timer = undefined;
  busy.value = reading.value = false;
  review.value = null;
}
function report(
  e: unknown,
  key: RcloneMessageKey,
  c: ReturnType<typeof context>,
) {
  error.value = key;
  if (e instanceof APIError && e.code === "unauthorized")
    emit("unauthorized", {
      session: c.session,
      owner: c.owner,
      identity: c.identity,
    });
}
function focusChanged(e: FocusEvent) {
  if (e.target !== document.body) focusGeneration++;
}
function focusLease() {
  return {
    owned: !!document
      .getElementById("rclone-review")
      ?.contains(document.activeElement),
    generation: focusGeneration,
  };
}
async function restoreFocus(lease: ReturnType<typeof focusLease>, id: string) {
  await nextTick();
  if (
    alive &&
    props.active &&
    lease.owned &&
    lease.generation === focusGeneration &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
function clearSource() {
  sourceSearch.value = "";
  if (selected.value) {
    selected.value = "";
    sourceReselect.value = true;
  }
}
async function refresh() {
  if (!readable.value || reading.value || busy.value || review.value) return;
  // The catalog qualifies displayed history and downloads, not the independent
  // ledger of dispatched copies. Never settle or replay a pending original here.
  const previous = catalog.value;
  const wasOnline = componentOnline.value;
  catalog.value = undefined;
  files.value = [];
  capability.value = null;
  clearDownloadLinks();
  const epoch = ++generation,
    c = context();
  aborter?.abort();
  aborter = new AbortController();
  const signal = aborter.signal;
  reading.value = true;
  error.value = null;
  try {
    const cap = decodeRcloneCapability(
      await props.request("capability", undefined, signal),
    );
    if (!current(epoch, c)) return;
    capability.value = cap;
    if (!props.filesInitialized) {
      clearSource();
      return;
    }
    // Happy owns the private catalog, independently of the local worker.
    // Only its current owner view may qualify retained history while offline.
    const raw = await props.loadFiles(signal);
    await validateFileRecord("snapshot", raw, 2);
    if (!current(epoch, c)) return;
    const snapshot = raw as FileSnapshot;
    if (snapshot.observation !== "current" || snapshot.blocked)
      throw Error("stale");
    catalog.value = {
      owner: c.owner,
      storeId: snapshot.storeId,
      version: snapshot.version,
      ids: new Set(snapshot.items.map((f) => f.id)),
    };
    files.value = cap.available
      ? snapshot.items.filter(
          (f) =>
            !f.trashed &&
            new TextEncoder().encode(f.name).length <= 200 &&
            !f.name.startsWith("-"),
        )
      : [];
    if (!cap.available || (selected.value && !source.value)) clearSource();
    adoptJobs();
  } catch (e) {
    if (current(epoch, c)) {
      catalog.value = undefined;
      files.value = [];
      clearSource();
      report(e, "readFailed", c);
    }
  } finally {
    if (current(epoch, c)) {
      const next = catalog.value;
      if (
        job.value?.status === "succeeded" &&
        (!next ||
          (wasOnline && !componentOnline.value) ||
          previous?.storeId !== next.storeId ||
          !next.ids.has(job.value.rclone.source.id) ||
          (carriedResult &&
            (!previous ||
              next.version < previous.version ||
              !recovery.value ||
              !latestVerifiedCopy(job.value, recovery.value))))
      ) {
        job.value = recovery.value = null;
        progress.value = observation.value = null;
        notice.value = null;
        uncertain.value = false;
      }
      reading.value = false;
    }
  }
}
async function prepare() {
  if (held.value || !capability.value?.available || composing.value) return;
  tried.value = true;
  if (!source.value) {
    error.value = "chooseSource";
    await nextTick();
    document.getElementById("rclone-source")?.focus();
    return;
  }
  const rate = parseRcloneBandwidth(bandwidth.value);
  if (rate === null) {
    error.value = "invalidBandwidth";
    await nextTick();
    document.getElementById("rclone-bandwidth")?.focus();
    return;
  }
  let payload: ReturnType<typeof rclonePayload>;
  try {
    payload = rclonePayload(props.version, source.value, excluded.value, rate);
  } catch {
    error.value = "invalidFilter";
    await nextTick();
    document.getElementById("rclone-exclude")?.focus();
    return;
  }
  recovery.value = null;
  job.value = null;
  observation.value = null;
  progress.value = null;
  const file = { ...source.value },
    excludedAtStart = excluded.value,
    bandwidthAtStart = bandwidth.value,
    epoch = ++generation,
    c = context(),
    focus = focusGeneration;
  aborter = new AbortController();
  busy.value = true;
  error.value = notice.value = null;
  try {
    const parsed = await decodeRcloneReview(
      await props.request("preview", payload, aborter.signal),
      {
        version: c.version,
        identityVersion: c.identity,
        file,
        filter: payload.filter,
        bytesPerSecond: payload.bytesPerSecond,
      },
    );
    if (
      !current(epoch, c) ||
      !source.value ||
      !sameRcloneSource(source.value, file) ||
      excluded.value !== excludedAtStart ||
      bandwidth.value !== bandwidthAtStart
    )
      return;
    review.value = parsed;
    await nextTick();
    if (current(epoch, c) && focusGeneration === focus)
      document.getElementById("rclone-review")?.focus();
  } catch (e) {
    if (current(epoch, c)) report(e, "previewFailed", c);
  } finally {
    if (current(epoch, c)) busy.value = false;
  }
}
// Renew an unused review explicitly after expiry. Admitted requests retain
// their original receipt and are handled by the execute/recovery paths.
watch([review, busy], ([plan, working], _, onCleanup) => {
  if (!plan || working) return;
  let deadline: ReturnType<typeof setTimeout> | undefined;
  const expire = () => {
    if (review.value !== plan || busy.value) return;
    const remaining = Date.parse(plan.expires) - Date.now();
    if (remaining > 0) {
      deadline = setTimeout(expire, Math.min(remaining, 2_147_483_647));
      return;
    }
    review.value = null;
    error.value = "expired";
  };
  expire();
  onCleanup(() => {
    if (deadline !== undefined) clearTimeout(deadline);
  });
});
// Draft edits invalidate only their preview, never an admitted receipt.
watch(
  [selected, excluded, bandwidth],
  () => {
    review.value = null;
    error.value = null;
    tried.value = false;
    if (busy.value && records.value.length === 0) {
      generation++;
      aborter?.abort();
      busy.value = false;
    }
  },
  { flush: "sync" },
);
async function cancelReview() {
  if (!review.value || busy.value || !readable.value) return;
  const plan = review.value,
    epoch = ++generation,
    c = context(),
    lease = focusLease();
  busy.value = true;
  let completed = false;
  try {
    const raw = await props.request("review-cancel", { reviewId: plan.id });
    if (!current(epoch, c)) return;
    if (
      !raw ||
      typeof raw !== "object" ||
      Object.keys(raw).length !== 1 ||
      !("cancelled" in raw) ||
      raw.cancelled !== true
    )
      throw Error("invalid");
    review.value = null;
    error.value = null;
    completed = true;
  } catch (e) {
    if (current(epoch, c)) report(e, "readFailed", c);
  } finally {
    if (current(epoch, c)) {
      busy.value = false;
      if (completed) await restoreFocus(lease, "rclone-preview");
    }
  }
}
function adopt(j: RcloneJob) {
  if (
    job.value?.id === j.id &&
    job.value.status !== "running" &&
    j.status === "running"
  )
    return;
  if (
    job.value?.id === j.id &&
    job.value.status === "unknown" &&
    j.status === "succeeded"
  ) {
    error.value = "readFailed";
    return;
  }
  job.value = j;
  observation.value = null;
  uncertain.value = false;
  if (recovery.value) {
    recovery.value = { ...recovery.value, jobId: j.id, actor: j.actor };
    observed.value = {
      ...observed.value,
      [rcloneRecoveryKey(recovery.value)]: j,
    };
    updateRecord(recovery.value, j.status === "succeeded" ? j : undefined);
  }
  if (j.status !== "running" && timer) clearTimeout(timer);
  if (j.status === "succeeded") {
    notice.value = "succeeded";
    emit("refresh");
  } else if (j.status === "unknown") notice.value = null;
}
// Public state is only discovery, never exact-owner receipt qualification.
function adoptJobs() {
  ambiguousKeys = new Set();
  for (const record of records.value.slice()) {
    if (record.ownerStamp !== props.ownerStamp) continue;
    const key = rcloneRecoveryKey(record);
    const candidates = props.jobs.filter(
      (v) =>
        !!v &&
        typeof v === "object" &&
        "planId" in v &&
        v.planId === record.planId,
    );
    if (!candidates.length) continue;
    try {
      if (candidates.length !== 1) throw Error("ambiguous");
      const found = decodeRcloneJob(candidates[0], record);
      const discovered = { ...record, jobId: found.id };
      updateRecord(discovered);
      if (recovery.value && sameReceiptRow(recovery.value, record))
        recovery.value = { ...recovery.value, jobId: found.id };
    } catch {
      ambiguousKeys.add(key);
      const next = { ...observed.value };
      delete next[key];
      observed.value = next;
      error.value = "readFailed";
      if (recovery.value && rcloneRecoveryKey(recovery.value) === key)
        uncertain.value = true;
    }
  }
}
async function execute() {
  const plan = review.value;
  if (
    !plan ||
    busy.value ||
    !readable.value ||
    props.externallyBlocked ||
    records.value.length
  )
    return;
  if (Date.parse(plan.expires) <= Date.now()) {
    review.value = null;
    error.value = "expired";
    return;
  }
  const epoch = ++generation,
    c = context(),
    lease = focusLease(),
    evidence = recoveryFromReview(plan, props.ownerStamp);
  let dispatched = false;
  let witnessed = false;
  const stopWatching = watch(
    () =>
      props.jobs.some(
        (row) =>
          !!row &&
          typeof row === "object" &&
          "planId" in row &&
          row.planId === plan.id,
      ),
    (found) => {
      witnessed ||= found;
    },
    { immediate: true, flush: "sync" },
  );
  busy.value = true;
  error.value = notice.value = null;
  polls = 0;
  aborter = new AbortController();
  const signal = aborter.signal;
  const key = "k-" + crypto.randomUUID().replaceAll("-", "");
  const onDispatch = () => {
    if (
      !current(epoch, c) ||
      signal.aborted ||
      Date.parse(plan.expires) <= Date.now() ||
      (records.value.length && !dispatched)
    )
      throw Error("rclone_not_dispatched");
    if (dispatched) return;
    dispatched = true;
    recovery.value = evidence;
    records.value = [...records.value, evidence];
    uncertain.value = false;
    job.value = null;
    progress.value = null;
    observation.value = null;
    review.value = null;
    publish();
  };
  try {
    const value = await props.request(
      "execute",
      { reviewId: plan.id, key, confirm: true },
      signal,
      onDispatch,
    );
    if (!current(epoch, c)) return;
    if (!dispatched || !recovery.value) throw Error("rclone_dispatch_contract");
    const accepted = decodeRcloneJob(value, recovery.value);
    recovery.value = {
      ...recovery.value,
      jobId: accepted.id,
      actor: accepted.actor,
    };
    updateRecord(recovery.value);
    // Even a fast execute response cannot settle: require the dedicated current-owner path.
    if (accepted.status === "succeeded") {
      const fresh = await props.request(
        "receipt",
        { jobId: accepted.id },
        signal,
      );
      if (!current(epoch, c) || !recovery.value) return;
      adopt(decodeRcloneJob(fresh, recovery.value));
    } else adopt(accepted);
    schedule();
  } catch (e) {
    if (current(epoch, c)) {
      if (
        dispatched &&
        !witnessed &&
        !job.value &&
        recovery.value &&
        sameReceiptRow(recovery.value, evidence) &&
        records.value.some((row) => sameReceiptRow(row, evidence)) &&
        props.rejectSource?.(evidence, signal, key, e)
      ) {
        records.value = records.value.filter(
          (row) => !sameReceiptRow(row, evidence),
        );
        recovery.value = null;
        uncertain.value = false;
        clearSource();
        catalog.value = undefined;
        files.value = [];
        clearDownloadLinks();
        return;
      }
      if (dispatched) {
        uncertain.value = true;
        report(e, "unknownHelp", c);
        emit("refresh");
      } else {
        review.value = null;
        report(e, "notSubmitted", c);
      }
    }
  } finally {
    stopWatching();
    if (current(epoch, c)) {
      busy.value = false;
      await restoreFocus(
        lease,
        !dispatched
          ? "rclone-preview"
          : recovery.value
            ? "rclone-job-heading"
            : "rclone-refresh",
      );
    }
  }
}
function schedule() {
  if (timer) clearTimeout(timer);
  if (
    !readable.value ||
    !componentOnline.value ||
    !running.value ||
    polls >= 40
  )
    return;
  timer = setTimeout(() => {
    polls++;
    void readOriginal();
  }, 750);
}
async function readOriginal() {
  if (
    !readable.value ||
    !selectionMatches.value ||
    !ownRecovery.value ||
    !recovery.value ||
    busy.value ||
    reading.value
  )
    return;
  adoptJobs();
  if (!recovery.value) return;
  if (ambiguousKeys.has(rcloneRecoveryKey(recovery.value))) {
    error.value = "readFailed";
    return;
  }
  if (!recovery.value.jobId) {
    emit("refresh");
    return;
  }
  const expected = { ...recovery.value },
    epoch = ++generation,
    c = context();
  const sameOriginal = () => {
    const selected = recovery.value;
    return (
      current(epoch, c) &&
      !!selected &&
      selectionMatches.value &&
      rcloneRecoveryKey(selected) === rcloneRecoveryKey(expected) &&
      selected.jobId === expected.jobId &&
      (!expected.actor || selected.actor === expected.actor)
    );
  };
  reading.value = true;
  error.value = null;
  aborter = new AbortController();
  try {
    const value = await props.request(
      "receipt",
      { jobId: expected.jobId },
      aborter.signal,
    );
    if (!sameOriginal()) return;
    const j = decodeRcloneJob(value, expected);
    adopt(j);
    if (j.status === "running" && running.value && componentOnline.value) {
      const p = decodeRcloneProgress(
        await props.request("progress", { jobId: j.id }, aborter?.signal),
        j.id,
      );
      if (!sameOriginal()) return;
      if (p.status === "running" || p.status === "pending") {
        progress.value = p;
        schedule();
        return;
      }
      // The worker finished between reads. Progress retires the stop
      // target but only the same owner's exact receipt can settle a copy.
      retireRunning(expected);
      uncertain.value = true;
      const final = await props.request(
        "receipt",
        { jobId: j.id },
        aborter?.signal,
      );
      if (!sameOriginal()) return;
      const terminal = decodeRcloneJob(final, { ...expected, actor: j.actor });
      if (
        terminal.status === "running" ||
        terminal.at !== j.at ||
        terminal.rclone.componentJobId !== j.rclone.componentJobId
      )
        throw Error("rclone_receipt_inconsistent");
      adopt(terminal);
    }
  } catch (e) {
    if (sameOriginal()) {
      retireRunning(expected);
      // Keep the original receipt and its read target, not the previous
      // comparison or a current success claim after a failed recheck.
      observation.value = null;
      notice.value = null;
      uncertain.value = true;
      report(e, "readFailed", c);
    }
  } finally {
    if (current(epoch, c)) reading.value = false;
  }
}
const downloadable = computed(() => {
  const receipt = job.value,
    proof = catalog.value;
  return componentOnline.value &&
    proof?.owner === props.ownerStamp &&
    receipt?.status === "succeeded" &&
    receipt.rclone.resultVerified &&
    proof.ids.has(receipt.rclone.source.id) &&
    ownRecovery.value &&
    selectionMatches.value &&
    !unknown.value
    ? { receipt, proof }
    : null;
});
async function downloadCopy(target: NonNullable<typeof downloadable.value>) {
  const download = props.download;
  if (
    !download ||
    downloadable.value !== target ||
    !readable.value ||
    busy.value ||
    reading.value
  )
    return;
  const { receipt } = target;
  const c = context(),
    epoch = generation;
  const request = new AbortController();
  aborter?.abort();
  aborter = request;
  reading.value = true;
  error.value = null;
  try {
    const blob = await download(receipt, request.signal);
    if (
      request.signal.aborted ||
      !current(epoch, c) ||
      downloadable.value !== target
    )
      return;
    const url = URL.createObjectURL(blob);
    downloadLinks.set(
      url,
      setTimeout(() => {
        URL.revokeObjectURL(url);
        downloadLinks.delete(url);
      }, 60_000),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = receipt.rclone.source.name;
    link.rel = "noreferrer";
    link.click();
  } catch (e) {
    if (current(epoch, c)) report(e, "downloadFailed", c);
  } finally {
    if (aborter === request) aborter = undefined;
    if (current(epoch, c)) reading.value = false;
  }
}
// A comparison is an observation of one original, not a receipt. The
// unresolved queue may change selection without a page or account change.
const comparisonKey = computed(() => {
  const r = recovery.value;
  if (!r?.jobId || !ownRecovery.value || !selectionMatches.value) return null;
  const key = rcloneRecoveryKey(r);
  return JSON.stringify([
    key,
    r.jobId,
    r.actor,
    "identityVersion" in r ? r.identityVersion : null,
  ]);
});
let comparing: AbortController | undefined;
watch(
  comparisonKey,
  () => {
    observation.value = null;
    notice.value = null;
    if (comparing && comparing === aborter) {
      comparing.abort();
      comparing = aborter = undefined;
      reading.value = false;
    }
  },
  { flush: "sync" },
);
async function compare() {
  if (
    !readable.value ||
    !componentOnline.value ||
    !ownRecovery.value ||
    !recovery.value?.jobId ||
    !comparisonKey.value ||
    running.value ||
    busy.value ||
    reading.value
  )
    return;
  const id = recovery.value.jobId,
    epoch = ++generation,
    c = context();
  reading.value = true;
  error.value = null;
  observation.value = null;
  const request = new AbortController();
  comparing = aborter = request;
  const live = () =>
    comparing === request && !request.signal.aborted && current(epoch, c);
  try {
    const value = decodeRcloneObservation(
      await props.request("reconcile", { jobId: id }, request.signal),
      id,
    );
    if (live()) observation.value = value;
  } catch (e) {
    if (live()) report(e, "readFailed", c);
  } finally {
    if (live()) reading.value = false;
    if (comparing === request) comparing = undefined;
    if (aborter === request) aborter = undefined;
  }
}
// A failed read or lost stop reply invalidates only the cached running
// proof. Keep the original ledger row for a fresh, explicit receipt read.
function retireRunning(original: RcloneRecordContext) {
  const key = rcloneRecoveryKey(original);
  if (
    observed.value[key]?.status === "running" &&
    observed.value[key]?.id === original.jobId
  ) {
    const next = { ...observed.value };
    delete next[key];
    observed.value = next;
  }
  if (timer) clearTimeout(timer);
  progress.value = null;
}
const stopTarget = computed(() => {
  const key = comparisonKey.value,
    receipt = job.value;
  if (
    !readable.value ||
    !componentOnline.value ||
    !key ||
    !running.value ||
    !receipt ||
    receipt.id !== recovery.value?.jobId
  )
    return null;
  return { key, receipt };
});
async function cancelJob(target: NonNullable<typeof stopTarget.value>) {
  if (busy.value || target !== stopTarget.value || !recovery.value) return;
  const original = { ...recovery.value },
    id = target.receipt.id,
    epoch = ++generation,
    c = context();
  busy.value = true;
  // The new epoch retires any receipt, progress or catalog read. Its
  // finally block can no longer release the UI, even if it returns late.
  if (reading.value) {
    const prior = aborter;
    aborter = undefined;
    reading.value = false;
    prior?.abort();
  }
  const request = new AbortController();
  aborter = request;
  const live = () =>
    current(epoch, c) && target === stopTarget.value && !request.signal.aborted;
  try {
    if (!live()) return;
    const raw = await props.request(
      "cancel",
      { jobId: id },
      request.signal,
      () => {
        if (!live()) throw Error("rclone_not_dispatched");
      },
    );
    if (!live()) return;
    if (
      !raw ||
      typeof raw !== "object" ||
      Object.keys(raw).length !== 1 ||
      !("cancelled" in raw) ||
      raw.cancelled !== true
    )
      throw Error("invalid");
    notice.value = "cancelRequested";
    schedule();
  } catch (e) {
    if (live()) {
      retireRunning(original);
      uncertain.value = true;
      notice.value = null;
      report(e, "readFailed", c);
    }
  } finally {
    if (aborter === request) aborter = undefined;
    if (current(epoch, c)) busy.value = false;
  }
}
function inspect(j: RcloneJob) {
  if (
    !readable.value ||
    busy.value ||
    reading.value ||
    review.value ||
    !historyRows.value.includes(j)
  )
    return;
  recovery.value =
    records.value.find(
      (r) =>
        r.ownerStamp === props.ownerStamp &&
        r.planId === j.planId &&
        r.digest === j.digest &&
        r.version === j.version,
    ) ?? readContextFromJob(j, props.ownerStamp);
  job.value = null;
  uncertain.value = true;
  observation.value = null;
  progress.value = null;
  void readOriginal();
}
function inspectRecovery(value: RcloneRecovery) {
  if (
    !readable.value ||
    value.ownerStamp !== props.ownerStamp ||
    !records.value.some((row) => sameReceiptRow(row, value)) ||
    busy.value ||
    reading.value ||
    review.value
  )
    return;
  recovery.value = JSON.parse(JSON.stringify(value));
  job.value = observed.value[rcloneRecoveryKey(value)] ?? null;
  uncertain.value = !job.value;
  observation.value = null;
  progress.value = null;
  void readOriginal();
}
let carriedResult = false;
watch(
  job,
  () => {
    carriedResult = false;
  },
  { flush: "sync" },
);
watch(
  () => props.jobs,
  () => {
    if (
      carriedResult &&
      job.value &&
      recovery.value &&
      !latestVerifiedCopy(job.value, recovery.value)
    ) {
      job.value = null;
      uncertain.value = true;
    }
    adoptJobs();
  },
  { deep: true },
);
watch(
  () => props.recoveries,
  (value) => {
    try {
      if (!Array.isArray(value) || value.length > 128) throw Error("invalid");
      const parsed = value.map(decodeRcloneRecovery);
      if (new Set(parsed.map(rcloneRecoveryKey)).size !== parsed.length)
        throw Error("duplicate");
      if (JSON.stringify(parsed) !== JSON.stringify(records.value)) {
        const selected = recovery.value;
        const retired =
          selected &&
          records.value.some((old) => sameReceiptRow(old, selected)) &&
          !parsed.some((row) => sameReceiptRow(row, selected));
        const next = { ...observed.value };
        for (const old of records.value)
          if (!parsed.some((row) => sameReceiptRow(row, old)))
            delete next[rcloneRecoveryKey(old)];
        observed.value = next;
        records.value = parsed;
        if (retired || (selected && !selectionMatches.value)) {
          stop();
          job.value = progress.value = observation.value = null;
          notice.value = null;
          uncertain.value = true;
          error.value = "readFailed";
        }
        if (
          !recovery.value ||
          !parsed.some(
            (r) => rcloneRecoveryKey(r) === rcloneRecoveryKey(recovery.value!),
          )
        ) {
          recovery.value =
            parsed.find((r) => r.ownerStamp === props.ownerStamp) ?? null;
          job.value = null;
        }
        adoptJobs();
      }
    } catch {
      error.value = "readFailed";
    }
  },
  { immediate: true, deep: true },
);
// Only a dedicated successful receipt can cross an unrelated forward
// configuration refresh. Public history may veto it, never supply it.
function latestVerifiedCopy(receipt: RcloneJob, original: RcloneRecordContext) {
  if (
    original.jobId !== receipt.id ||
    original.actor !== receipt.actor ||
    !files.value.some((row) => sameRcloneSource(row, receipt.rclone.source))
  )
    return false;
  let found = false;
  for (const value of props.jobs) {
    if (
      !value ||
      typeof value !== "object" ||
      !("operation" in value) ||
      value.operation !== receipt.operation
    )
      continue;
    // Jobs are appended, not reordered when settled. An ambiguous match
    // or a later copy requires a fresh explicit receipt read.
    if (found) return false;
    try {
      const row = decodeRcloneJob(value);
      if (
        row.id !== receipt.id &&
        row.planId !== receipt.planId &&
        row.rclone.componentJobId !== receipt.rclone.componentJobId
      )
        continue;
      const exact = decodeRcloneJob(row, original);
      if (
        exact.status !== "succeeded" ||
        exact.at !== receipt.at ||
        exact.rclone.componentJobId !== receipt.rclone.componentJobId
      )
        return false;
      found = true;
    } catch {
      return false;
    }
  }
  return found;
}
let previousVersion = props.version,
  previousOwner = props.ownerStamp,
  previousSession = props.sessionStamp,
  previousIdentity = props.identityVersion;
watch(
  () => [
    props.active,
    props.canManage,
    props.sessionStamp,
    props.ownerStamp,
    props.version,
    props.identityVersion,
    props.filesInitialized,
  ],
  () => {
    const prior = downloadable.value;
    const original = recovery.value;
    const keep =
      prior &&
      original &&
      readable.value &&
      props.filesInitialized &&
      !reading.value &&
      !busy.value &&
      !review.value &&
      !records.value.length &&
      previousOwner === props.ownerStamp &&
      previousSession === props.sessionStamp &&
      previousIdentity === props.identityVersion &&
      Number.isSafeInteger(props.version) &&
      props.version > previousVersion &&
      latestVerifiedCopy(prior.receipt, original);
    previousVersion = props.version;
    stop();
    error.value = notice.value = null;
    if (previousOwner !== props.ownerStamp) {
      excluded.value = bandwidth.value = "";
    }
    if (
      previousOwner !== props.ownerStamp ||
      previousSession !== props.sessionStamp ||
      previousIdentity !== props.identityVersion
    ) {
      selected.value = "";
      selectedSource.value = undefined;
      sourceReselect.value = false;
    }
    previousOwner = props.ownerStamp;
    previousSession = props.sessionStamp;
    previousIdentity = props.identityVersion;
    capability.value = null;
    catalog.value = undefined;
    sourceSearch.value = "";
    files.value = [];
    progress.value = null;
    observation.value = null;
    job.value = null;
    observed.value = {};
    if (recovery.value) uncertain.value = true;
    if (readable.value) {
      const c = context();
      const loaded = refresh();
      const epoch = generation;
      adoptJobs();
      if (keep && prior && original)
        void loaded.then(() => {
          const next = catalog.value;
          if (
            !current(epoch, c) ||
            !next ||
            next.owner !== c.owner ||
            next.storeId !== prior.proof.storeId ||
            next.version < prior.proof.version ||
            recovery.value !== original ||
            !selectionMatches.value ||
            records.value.length ||
            job.value ||
            reading.value ||
            busy.value ||
            !latestVerifiedCopy(prior.receipt, original)
          )
            return;
          // Do not adopt(), emit a second settlement or issue a request.
          // The new catalog yields a new target for a user-initiated read.
          job.value = prior.receipt;
          carriedResult = true;
          uncertain.value = false;
        });
    }
  },
  { immediate: true, flush: "sync" },
);
onMounted(() => document.addEventListener("focusin", focusChanged));
onUnmounted(() => {
  alive = false;
  stop();
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <section
    id="rclone-management"
    class="surface"
    aria-labelledby="rclone-heading"
    :aria-busy="busy || reading"
  >
    <div class="service-editor-heading">
      <h2 id="rclone-heading" tabindex="-1">{{ t("title") }}</h2>
      <button
        id="rclone-refresh"
        :disabled="!readable || busy || reading || !!review"
        @click="refresh"
      >
        {{ reading ? t("loading") : t("refresh") }}
      </button>
    </div>
    <p>{{ t("scope") }}</p>
    <p class="muted">{{ t("boundary") }}</p>
    <p v-if="capability && !capability.available" role="status">
      {{ t("missing") }}
    </p>
    <p v-if="capability?.available" class="technical rclone-wrap">
      {{ capability.component.version }} · {{ capability.component.sha256 }}
    </p>
    <p v-if="error" id="rclone-error" class="danger" role="alert">
      {{ t(error) }}
    </p>
    <p v-if="notice" role="status">{{ t(notice) }}</p>
    <form novalidate @submit.prevent="prepare">
      <fieldset :disabled="held">
        <legend>{{ t("source") }}</legend>
        <template v-if="files.length">
          <label for="rclone-find-source">{{ t("findSource") }}</label>
          <input
            id="rclone-find-source"
            v-model="sourceSearch"
            type="search"
            maxlength="200"
            autocomplete="off"
            aria-controls="rclone-source"
            @keydown.enter.prevent
          />
          <p v-if="sourceSearch" role="status" class="muted">
            {{ number(visibleSources.length) }} / {{ number(files.length) }}
          </p>
        </template>
        <label for="rclone-source">{{ t("source") }}</label
        ><select
          id="rclone-source"
          v-model="selected"
          :aria-invalid="tried && !source"
          :aria-describedby="tried && !source ? 'rclone-error' : undefined"
        >
          <option value="">{{ t("chooseSource") }}</option>
          <option v-for="f in visibleSources" :key="f.id" :value="f.id">
            {{ f.name }} · {{ number(f.bytes) }}
          </option>
        </select>
        <p
          v-if="sourceReselect"
          id="rclone-source-reselect"
          class="muted"
          role="status"
        >
          {{ t("sourceReselect") }}
        </p>
        <dl
          v-if="source && !reading"
          id="rclone-source-readiness"
          class="rclone-evidence"
        >
          <dt>{{ t("source") }}</dt>
          <dd>{{ source.name }}</dd>
          <dt>{{ t("revision") }}</dt>
          <dd>{{ number(source.revision) }}</dd>
          <dt>{{ t("size") }}</dt>
          <dd>{{ number(source.bytes) }}</dd>
          <dt>{{ t("hash") }}</dt>
          <dd class="technical rclone-wrap">{{ source.sha256 }}</dd>
        </dl>
        <p v-if="!files.length" class="muted">
          {{ t(sourceReselect && !catalog ? "refresh" : "empty") }}
        </p>
        <label for="rclone-exclude">{{ t("exclude") }}</label
        ><textarea
          id="rclone-exclude"
          v-model="excluded"
          class="rclone-patterns resize-none"
          rows="3"
          :aria-invalid="error === 'invalidFilter'"
          :aria-describedby="
            error === 'invalidFilter'
              ? 'rclone-exclude-help rclone-error'
              : 'rclone-exclude-help'
          "
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <p id="rclone-exclude-help" class="muted">{{ t("excludeHelp") }}</p>
        <label for="rclone-bandwidth">{{ t("bandwidth") }}</label>
        <input
          id="rclone-bandwidth"
          v-model="bandwidth"
          type="text"
          inputmode="numeric"
          maxlength="11"
          autocomplete="off"
          :aria-invalid="error === 'invalidBandwidth'"
          :aria-describedby="
            error === 'invalidBandwidth'
              ? 'rclone-bandwidth-help rclone-error'
              : 'rclone-bandwidth-help'
          "
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <p id="rclone-bandwidth-help" class="muted">{{ t("bandwidthHelp") }}</p>
      </fieldset>
      <div class="actions">
        <button
          id="rclone-open-files"
          type="button"
          :disabled="busy"
          @click="emit('open-files')"
        >
          {{ t("openFiles") }}</button
        ><button
          id="rclone-preview"
          class="primary"
          type="submit"
          :disabled="held || !capability?.available || composing"
        >
          {{ t("preview") }}
        </button>
      </div>
    </form>
    <ApprovalReview
      v-if="review"
      :locale="locale"
      :busy="busy"
      :uncertain="false"
      :expires="review.expires"
      :version="review.version"
      :identity-version="review.identityVersion"
      review-id="rclone-review"
      @execute="execute"
      @cancel="cancelReview"
    >
      <template #impact
        ><p>{{ t("impact") }}</p></template
      ><template #diff
        ><dl class="rclone-evidence">
          <dt>{{ t("source") }}</dt>
          <dd>{{ review.file.name }}</dd>
          <dt>{{ t("revision") }}</dt>
          <dd>{{ number(review.file.revision) }}</dd>
          <dt>{{ t("size") }}</dt>
          <dd>{{ number(review.file.bytes) }}</dd>
          <dt>{{ t("hash") }}</dt>
          <dd class="technical rclone-wrap">{{ review.file.sha256 }}</dd>
          <dt>{{ t("destination") }}</dt>
          <dd>
            {{ t("owned") }}<br /><code class="rclone-wrap">{{
              review.component.request.destination.id
            }}</code>
          </dd>
          <dt>{{ t("bandwidth") }}</dt>
          <dd>
            {{
              review.component.request.bytesPerSecond
                ? number(review.component.request.bytesPerSecond)
                : t("noBandwidth")
            }}
          </dd>
          <dt>{{ t("exclude") }}</dt>
          <dd class="rclone-wrap">
            {{
              review.component.request.filter.exclude?.join("\n") ||
              t("noFilter")
            }}
          </dd>
        </dl></template
      >
    </ApprovalReview>
    <section v-if="records.length" aria-labelledby="rclone-unresolved-heading">
      <h3 id="rclone-unresolved-heading">{{ t("queue") }}</h3>
      <ul>
        <li v-for="record in records" :key="rcloneRecoveryKey(record)">
          <template v-if="record.ownerStamp === ownerStamp"
            ><span class="rclone-wrap">{{ record.file.name }}</span>
            <button
              :data-rclone-plan="record.planId"
              :disabled="!readable || busy || reading || !!review"
              @click="inspectRecovery(record)"
            >
              {{ t("readResult") }}
            </button></template
          ><span v-else>{{ t("unknownHelp") }}</span>
        </li>
      </ul>
    </section>
    <section v-if="recovery || job" aria-labelledby="rclone-job-heading">
      <h3 id="rclone-job-heading" tabindex="-1">{{ t("job") }}</h3>
      <p id="rclone-job-status" :role="unknown ? 'alert' : 'status'">
        {{
          job?.status === "succeeded"
            ? t(unknown ? "readFailed" : "succeeded")
            : running
              ? t("running")
              : busy && !job
                ? t("submitting")
                : t("unknown")
        }}
      </p>
      <p v-if="ownRecovery || !recovery" class="technical rclone-wrap">
        {{ job?.id || recovery?.planId }}
      </p>
      <template v-if="ownRecovery"
        ><p v-if="unknown">{{ t("unknownHelp") }}</p>
        <progress v-if="running" :aria-label="t('running')" />
        <p v-if="running && progress">
          {{ t("bytes") }}: {{ number(progress.bytes) }}
        </p>
        <div class="actions">
          <button
            v-for="target in download && downloadable ? [downloadable] : []"
            :key="target.receipt.id"
            id="rclone-download"
            :disabled="busy || reading || !readable"
            @click="downloadCopy(target)"
          >
            {{ t("downloadCopy") }}
          </button>
          <button
            id="rclone-result"
            :disabled="busy || reading || !readable || !selectionMatches"
            @click="readOriginal"
          >
            {{ t("readResult") }}</button
          ><button
            id="rclone-compare"
            :disabled="
              busy ||
              reading ||
              !readable ||
              !componentOnline ||
              running ||
              !comparisonKey
            "
            @click="compare"
          >
            {{ t("compare") }}</button
          ><button
            v-for="target in stopTarget ? [stopTarget] : []"
            :key="target.key"
            id="rclone-cancel-job"
            :disabled="busy || !readable"
            @click="cancelJob(target)"
          >
            {{ t("cancelJob") }}
          </button>
        </div>
        <p v-if="observation" id="rclone-observation" role="status">
          {{ observation.matches ? t("matches") : t("notVerified") }}
        </p></template
      >
    </section>
    <section aria-labelledby="rclone-history">
      <h3 id="rclone-history">{{ t("history") }}</h3>
      <p v-if="!history.length">{{ t("noHistory") }}</p>
      <div v-if="history.length > historySize" class="actions">
        <button
          id="rclone-newer"
          type="button"
          :disabled="historyOffset === 0"
          @click="moveHistory(-1)"
        >
          {{ t("newer") }}
        </button>
        <span id="rclone-range" role="status"
          >{{ number(historyOffset + 1) }}–{{
            number(historyOffset + historyRows.length)
          }}
          / {{ number(history.length) }}</span
        >
        <button
          id="rclone-older"
          type="button"
          :disabled="historyOffset + historySize >= history.length"
          @click="moveHistory(1)"
        >
          {{ t("older") }}
        </button>
      </div>
      <ul v-if="history.length" class="rclone-history">
        <li v-for="j in historyRows" :key="j.id">
          <span class="rclone-wrap"
            >{{ j.rclone.source.name }} · {{ t(j.status) }} ·
            {{ date(j.at) }}</span
          ><button
            :disabled="!readable || busy || reading || !!review"
            @click="inspect(j)"
          >
            {{ t("readResult") }}
          </button>
        </li>
      </ul>
    </section>
  </section>
</template>
<style scoped>
.rclone-evidence {
  display: grid;
  grid-template-columns: minmax(6rem, auto) minmax(0, 1fr);
  gap: 8px 16px;
}
.rclone-evidence dd {
  margin: 0;
  min-width: 0;
  white-space: pre-wrap;
}
.rclone-wrap {
  overflow-wrap: anywhere;
  word-break: normal;
}
.rclone-patterns {
  min-block-size: 6rem;
}
.rclone-history {
  padding-inline-start: 20px;
}
.rclone-history li {
  display: flex;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  margin-block: 8px;
}
@media (max-width: 760px) {
  .rclone-evidence {
    grid-template-columns: minmax(0, 1fr);
    gap: 4px;
  }
  .rclone-evidence dd {
    margin-block-end: 12px;
  }
}
</style>
