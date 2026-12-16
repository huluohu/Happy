<script setup lang="ts">
import { computed, ref, reactive, watch, onUnmounted, nextTick } from "vue";
import {
  api,
  APIError,
  authenticationTransaction,
  webdavManagementRequest,
  type State,
  type Plan,
  type BusinessAuthPolicy,
} from "./api";
import ApprovalReview from "./ApprovalReview.vue";
import BusinessAuthEditor from "./BusinessAuthEditor.vue";
import { messages, type MessageKey } from "./locales";
import { webdavMessages, type WebDAVMessageKey } from "./webdav-locales";
import type { Locale } from "./preferences";
import { businessUsernameValid } from "./business-auth-model";
import {
  parseWebDAVResources,
  parseWebDAVReaderAliases,
  parseWebDAVInitPlan,
  parseWebDAVReaderGrantPlan,
  decodeWebDAVSpec,
  parseWebDAVConfigurationPlan,
  webdavDraft,
  webdavField,
  webdavPayload,
  webdavReceipt,
  webdavReceiptJob,
  sameWebDAVContext,
  parseWebDAVRecovery,
  sameWebDAVReceipt,
  type WebDAVContext,
  type WebDAVResource,
  type WebDAVSpec,
  type WebDAVInitPlan,
  type WebDAVReceipt,
  type WebDAVJob,
} from "./webdav-model";
const props = defineProps<{
  state: State;
  locale: Locale;
  active: boolean;
  blocked: boolean;
  readStatus: string;
  recovery: WebDAVReceipt[];
  currentContext: () => WebDAVContext;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  recovery: [WebDAVReceipt[]];
  settled: [WebDAVReceipt, WebDAVJob];
  refresh: [];
  unauthorized: [WebDAVContext];
  "open-tls": [];
}>();
const t = (k: WebDAVMessageKey) => webdavMessages[props.locale][k];
const common = (k: MessageKey) => messages[props.locale][k];
const resources = ref<WebDAVResource[]>([]),
  loaded = ref(false),
  reading = ref(false),
  busy = ref(false),
  dispatching = ref(false),
  terminal = ref<WebDAVJob | null>(null),
  error = ref(false),
  grantBusy = ref(false),
  invalidField = ref(""),
  notice = ref<
    "saved" | "operationFailed" | "cancelled" | "grantReaderHelp" | ""
  >(""),
  initService = ref(""),
  initUsers = ref(""),
  initReaders = ref(""),
  readerGrantResource = ref(""),
  readerGrantUser = ref(""),
  readerGrantWriter = ref(""),
  composing = ref(false),
  source = ref<WebDAVSpec>(),
  proof = ref<WebDAVReceipt[]>([]),
  recoveryInvalid = ref(false);
const draft = reactive(webdavDraft());
const authPolicy = ref<BusinessAuthPolicy>({
  version: "rebuild-v1",
  mode: "basic",
});
const credentials = ref<InstanceType<typeof BusinessAuthEditor> | null>(null);
type Approval =
  | { kind: "initialization"; plan: WebDAVInitPlan; context: WebDAVContext }
  | { kind: "configuration"; plan: Plan; context: WebDAVContext };
const approval = ref<Approval | null>(null);
const reviewingAccess = computed(
  () =>
    approval.value?.kind === "configuration" &&
    approval.value.plan.after.enabled,
);
const impact = computed(() =>
  reviewingAccess.value ? credentials.value?.webdavImpact : null,
);
const noBinding = computed(
  () =>
    reviewingAccess.value &&
    !impact.value?.some(
      (r) => r.resourceID === selected.value?.resourceID && r.usable,
    ),
);
const losses = computed(
  () => impact.value?.filter((r) => r.retiring.length) ?? [],
);
const acknowledged = ref(false);
watch(
  () => JSON.stringify([approval.value?.plan.id, impact.value]),
  () => {
    acknowledged.value = false;
  },
  { flush: "sync" },
);
const accessBlocked = computed(
  () => noBinding.value || (losses.value.length > 0 && !acknowledged.value),
);
let key = "",
  alive = true,
  generation = 0,
  readGeneration = 0,
  focusEpoch = 0;
const context = (): WebDAVContext => ({
  sessionStamp: props.state.sessionStamp ?? "",
  ownerStamp: props.state.ownerStamp ?? "",
  identityVersion: props.state.identityVersion ?? 0,
});
const allowed = computed(
  () =>
    props.state.canManageAccounts === true &&
    !!props.state.sessionStamp &&
    !!props.state.ownerStamp &&
    !!props.state.identityVersion,
);
const current = (c: WebDAVContext) =>
  alive &&
  allowed.value &&
  sameWebDAVContext(c, context()) &&
  sameWebDAVContext(c, props.currentContext());
const transportCurrent = (c: WebDAVContext) => current(c) && props.active;
const ownedProof = computed(() =>
  proof.value.filter((p) => p.ownerStamp === context().ownerStamp),
);
const held = computed(
  () =>
    !props.active ||
    !allowed.value ||
    props.blocked ||
    props.readStatus !== "current" ||
    props.state.writeBlocked ||
    busy.value ||
    reading.value ||
    ownedProof.value.length > 0 ||
    recoveryInvalid.value,
);
const locked = computed(() => held.value || !!approval.value);
const selected = computed(() =>
  resources.value.find((r) => r.resourceID === draft.resourceID),
);
const configs = computed(() =>
  props.state.services.filter((s) => s.kind === "webdav"),
);
// A retained resource may share the service name, but is not its stop target.
function otherEnabledResource(r: WebDAVResource) {
  const existing = configs.value.find((s) => s.name === r.service);
  return existing?.enabled && existing.webdav?.resourceID !== r.resourceID;
}
function canGrantReader(r: WebDAVResource) {
  return (
    !r.blocked &&
    r.phase === "ready" &&
    r.status === "succeeded" &&
    r.subjects.length < 8 &&
    r.subjects.some((u) => !u.retired && !u.readOnlyFor) &&
    configs.value.some(
      (s) =>
        s.name === r.service &&
        !s.enabled &&
        s.webdav?.resourceID === r.resourceID,
    )
  );
}
function editReaderGrant(r: WebDAVResource) {
  if (locked.value || !canGrantReader(r)) return;
  readerGrantResource.value = r.resourceID;
  grantBusy.value = false;
  readerGrantUser.value = "";
  readerGrantWriter.value = "";
}
const selectedPlan = ref("");
const selectionCurrent = computed(() => {
  const r = selected.value;
  if (
    !r ||
    r.blocked ||
    r.planID !== selectedPlan.value ||
    r.service !== draft.name ||
    otherEnabledResource(r)
  )
    return false;
  const existing = props.state.services.find((s) => s.name === r.service);
  return existing
    ? JSON.stringify(decodeWebDAVSpec(existing)) ===
        JSON.stringify(source.value)
    : !source.value;
});
// A later healthy read is not a renewal of an interrupted approval.
watch(
  selectionCurrent,
  (valid) => {
    if (!valid) selectedPlan.value = "";
  },
  { flush: "sync" },
);
const staleReview = computed(
  () =>
    !!approval.value &&
    ((approval.value.kind === "configuration" && !selectionCurrent.value) ||
      approval.value.plan.version !== props.state.version ||
      !sameWebDAVContext(approval.value.context, context())),
);
const editorContext = computed(() =>
  JSON.stringify([context(), props.state.version, draft]),
);
const editorCurrent = () =>
  selectionCurrent.value &&
  transportCurrent(context()) &&
  !props.blocked &&
  props.readStatus === "current";
function writeCurrent(c: WebDAVContext) {
  return (
    transportCurrent(c) &&
    !props.blocked &&
    props.readStatus === "current" &&
    !props.state.writeBlocked
  );
}
function isStop(a: Approval) {
  return (
    a.kind === "configuration" &&
    a.plan.before?.enabled === true &&
    !a.plan.after.enabled
  );
}
// A later healthy read must not revive an initialization or a stop
// confirmation still waiting for the authentication lock.
watch(
  [
    () => writeCurrent(context()),
    () => props.state.version,
    () => props.state.identityVersion,
    () => ownedProof.value.length,
    recoveryInvalid,
  ],
  () => {
    const a = approval.value;
    if (!a || dispatching.value) return;
    if (a.kind !== "initialization" && !(busy.value && isStop(a))) return;
    if (
      writeCurrent(a.context) &&
      !staleReview.value &&
      !ownedProof.value.length &&
      !recoveryInvalid.value
    )
      return;
    approval.value = null;
    key = "";
  },
  { flush: "sync" },
);
function request(
  path: string,
  c: WebDAVContext,
  body: unknown,
  beforeDispatch?: () => void,
) {
  const write = path.endsWith("/preview") || path.endsWith("/execute");
  return authenticationTransaction(
    () => {
      beforeDispatch?.();
      return webdavManagementRequest<unknown>(
        "webdav/" + path,
        body,
        c.ownerStamp,
      );
    },
    () => (write ? writeCurrent(c) : transportCurrent(c)),
  );
}
function report(e: unknown, c: WebDAVContext, readerGrant = false) {
  if (!current(c)) return;
  if (readerGrant && e instanceof APIError && e.code === "webdav_busy") {
    grantBusy.value = true;
    return;
  }
  error.value = true;
  if (e instanceof APIError && e.code === "unauthorized")
    emit("unauthorized", c);
}
function publish() {
  emit(
    "recovery",
    proof.value.map((p) => ({ ...p })),
  );
}
function jobTerminal(e: WebDAVReceipt, jobs: unknown[]) {
  const job = webdavReceiptJob(e, jobs);
  if (!job || job.status === "running" || job.status === "unknown")
    return false;
  proof.value = proof.value.filter((p) => !sameWebDAVReceipt(p, e));
  terminal.value = { ...job };
  emit("settled", { ...e }, job);
  publish();
  notice.value =
    job.status === "failed"
      ? "operationFailed"
      : e.operation === "webdav.grant_reader"
        ? "grantReaderHelp"
        : "saved";
  return true;
}
async function loadResources() {
  if (!allowed.value || !props.active || reading.value || busy.value) return;
  const c = context(),
    ticket = ++readGeneration;
  reading.value = true;
  error.value = false;
  try {
    const value = await request("resources", c, {});
    if (ticket !== readGeneration || !transportCurrent(c)) return;
    resources.value = parseWebDAVResources(value);
    loaded.value = true;
  } catch (e) {
    if (ticket === readGeneration && transportCurrent(c)) {
      resources.value = [];
      loaded.value = false;
      report(e, c);
    }
  } finally {
    if (ticket === readGeneration) reading.value = false;
  }
}
const planDisplay = computed(() =>
  approval.value ? JSON.stringify(approval.value.plan, null, 2) : "",
);
function canPublish(c: WebDAVContext, version: number) {
  return (
    alive &&
    sameWebDAVContext(c, context()) &&
    props.state.version === version &&
    (!props.active || current(c))
  );
}
function focus(id: string, c: WebDAVContext, epoch = focusEpoch) {
  void nextTick(() => {
    if (transportCurrent(c) && epoch === focusEpoch)
      document.getElementById(id)?.focus();
  });
}
async function previewReaderGrant(r: WebDAVResource) {
  const c = context();
  if (
    locked.value ||
    composing.value ||
    !transportCurrent(c) ||
    !canGrantReader(r) ||
    r.resourceID !== readerGrantResource.value
  )
    return;
  invalidField.value = "";
  grantBusy.value = false;
  const username = readerGrantUser.value;
  const writer = r.subjects.find(
    (u) =>
      !u.retired && !u.readOnlyFor && u.username === readerGrantWriter.value,
  );
  const used = resources.value.some(
    (item) =>
      item.service === r.service &&
      item.subjects.some((u) => u.username === username),
  );
  if (!businessUsernameValid(username) || !writer || used) {
    error.value = true;
    invalidField.value = !writer
      ? "webdav-reader-grant-writer"
      : "webdav-reader-grant-user";
    focus(
      !writer ? "webdav-reader-grant-writer" : "webdav-reader-grant-user",
      c,
    );
    return;
  }
  const version = props.state.version,
    seq = ++generation;
  busy.value = true;
  error.value = false;
  notice.value = "";
  try {
    const v = await request("reader/preview", c, {
      version,
      service: r.service,
      resourceId: r.resourceID,
      reader: { username, owner: writer.username },
    });
    const plan = parseWebDAVReaderGrantPlan(
      v,
      r,
      writer,
      username,
      version,
      c.identityVersion,
    );
    if (seq !== generation || !canPublish(c, version)) return;
    approval.value = { kind: "initialization", plan, context: c };
    key = "k-" + crypto.randomUUID().replaceAll("-", "");
    focus("webdav-review", c);
  } catch (e) {
    if (seq === generation && writeCurrent(c)) report(e, c, true);
  } finally {
    if (seq === generation) busy.value = false;
  }
}
async function previewInitialization() {
  if (locked.value || composing.value) return;
  const c = context();
  if (!transportCurrent(c)) return;
  const users = initUsers.value.split("\n");
  const readers = parseWebDAVReaderAliases(initReaders.value, users);
  invalidField.value = "";
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(initService.value)) {
    invalidField.value = "webdav-init-service";
  } else if (
    users.length < 1 ||
    users.length > 8 ||
    users.some((u) => !businessUsernameValid(u)) ||
    new Set(users).size !== users.length
  ) {
    invalidField.value = "webdav-init-users";
  } else if (!readers) {
    invalidField.value = "webdav-init-readers";
  }
  if (invalidField.value || !readers) {
    error.value = true;
    focus(invalidField.value, c);
    return;
  }
  const version = props.state.version,
    service = initService.value,
    seq = ++generation;
  busy.value = true;
  error.value = false;
  notice.value = "";
  try {
    const v = await request("initialize/preview", c, {
      version,
      service,
      users,
      ...(readers.length ? { readOnly: readers } : {}),
    });
    const plan = parseWebDAVInitPlan(
      v,
      service,
      users,
      version,
      c.identityVersion,
      readers,
    );
    if (seq !== generation || !canPublish(c, version)) return;
    approval.value = { kind: "initialization", plan, context: c };
    key = "k-" + crypto.randomUUID().replaceAll("-", "");
    focus("webdav-review", c);
  } catch (e) {
    if (seq === generation && writeCurrent(c)) report(e, c);
  } finally {
    if (seq === generation) busy.value = false;
  }
}
function selectResource(r: WebDAVResource) {
  if (
    locked.value ||
    !transportCurrent(context()) ||
    !resources.value.includes(r) ||
    r.blocked ||
    otherEnabledResource(r)
  )
    return;
  const existing = props.state.services.find((s) => s.name === r.service);
  const decoded = existing ? decodeWebDAVSpec(existing) : null;
  if (existing && !decoded) {
    error.value = true;
    return;
  }
  source.value = decoded ?? undefined;
  Object.assign(draft, webdavDraft(decoded ?? undefined), {
    name: r.service,
    resourceID: r.resourceID,
  });
  selectedPlan.value = r.planID;
  credentials.value?.reset();
  error.value = false;
  invalidField.value = "";
  focus("webdav-listen", context());
}
async function previewConfiguration() {
  if (locked.value || composing.value) return;
  const c = context();
  if (!transportCurrent(c)) return;
  const f = webdavField(draft);
  invalidField.value = f ? "webdav-" + f : "";
  if (f || !selected.value || !selectionCurrent.value) {
    error.value = true;
    focus(invalidField.value || "webdav-resource", c);
    return;
  }
  if (source.value?.enabled && draft.enabled) return;
  let spec: WebDAVSpec;
  try {
    spec = source.value?.enabled
      ? { ...source.value, enabled: false }
      : webdavPayload(draft, selected.value);
    if (
      draft.enabled &&
      (!credentials.value?.validate() ||
        authPolicy.value.mode !== "basic" ||
        (authPolicy.value.excludedPaths?.length ?? 0) > 0)
    )
      return;
  } catch {
    error.value = true;
    return;
  }
  const version = props.state.version,
    seq = ++generation;
  busy.value = true;
  error.value = false;
  notice.value = "";
  try {
    let value: unknown;
    if (draft.enabled) {
      value = await credentials.value!.preview(spec);
    } else
      value = await authenticationTransaction(
        () => api<unknown>("preview", spec),
        () => writeCurrent(c) && selectionCurrent.value,
      );
    if (value === null) return;
    const plan = parseWebDAVConfigurationPlan(
      value,
      spec,
      source.value,
      version,
      c.identityVersion,
    );
    if (seq !== generation || !canPublish(c, version)) return;
    if (!selectionCurrent.value) return;
    approval.value = { kind: "configuration", plan, context: c };
    key = crypto.randomUUID();
    focus("webdav-review", c);
  } catch (e) {
    if (seq === generation && writeCurrent(c)) report(e, c);
  } finally {
    if (seq === generation) busy.value = false;
  }
}
function focusOwned() {
  const n = document.getElementById("webdav-review");
  return !!n?.contains(document.activeElement);
}
async function execute() {
  const a = approval.value;
  if (
    !a ||
    held.value ||
    accessBlocked.value ||
    staleReview.value ||
    !writeCurrent(a.context) ||
    Date.parse(
      a.kind === "initialization" ? a.plan.expiresAt : a.plan.expires,
    ) <= Date.now()
  )
    return;
  const c = a.context,
    e = webdavReceipt(a.plan, c, a.kind),
    seq = ++generation,
    restore = focusOwned(),
    epoch = focusEpoch,
    submittedKey = key;
  let dispatched = false;
  busy.value = true;
  error.value = false;
  const dispatch = () => {
    dispatched = true;
    dispatching.value = true;
    proof.value = [...proof.value.filter((p) => p.planId !== e.planId), e];
    publish();
    if (a.kind === "configuration") credentials.value?.submitted();
    approval.value = null;
    key = "";
  };
  try {
    const v =
      a.kind === "initialization"
        ? await request(
            a.plan.operation === "webdav.grant_reader"
              ? "reader/execute"
              : "initialize/execute",
            c,
            {
              planId: a.plan.id,
              key: submittedKey,
              confirm: true,
              ...(a.plan.operation === "webdav.grant_reader"
                ? { digest: a.plan.digest }
                : {}),
            },
            () => {
              if (
                approval.value !== a ||
                staleReview.value ||
                Date.parse(a.plan.expiresAt) <= Date.now()
              ) {
                if (approval.value === a) {
                  approval.value = null;
                  key = "";
                }
                throw Error("webdav_review_interrupted");
              }
              dispatch();
            },
          )
        : await authenticationTransaction(
            () => {
              // The account lock can outlive any configuration approval.
              if (Date.parse(a.plan.expires) <= Date.now()) {
                approval.value = null;
                key = "";
                if (a.plan.after.enabled) credentials.value?.reset(false);
                return Promise.resolve(undefined);
              }
              dispatch();
              return api<unknown>("execute", {
                planId: a.plan.id,
                key: submittedKey,
                confirm: true,
              });
            },
            () =>
              approval.value === a &&
              !staleReview.value &&
              !accessBlocked.value &&
              writeCurrent(c),
          );
    if (!dispatched || seq !== generation || !current(c)) return;
    if (a.kind === "initialization") {
      // Public state jobs are projections, not fresh exact-owner receipt
      // authority. Even a direct success receives a fresh owner read.
      const candidate = webdavReceiptJob(e, [v]);
      if (candidate?.status === "succeeded") {
        const receipt = await request("initialize/receipt", c, {
          planId: e.planId,
        });
        if (seq === generation && current(c)) jobTerminal(e, [receipt]);
      }
    } else jobTerminal(e, [v]);
  } catch (err) {
    // A locally retired stop is neither an API failure nor a logout.
    if (!dispatched && isStop(a) && approval.value !== a) return;
    if (seq === generation && (dispatched || writeCurrent(c)))
      report(
        err,
        c,
        a.kind === "initialization" &&
          a.plan.operation === "webdav.grant_reader",
      );
  } finally {
    if (seq === generation) {
      dispatching.value = false;
      busy.value = false;
      if (dispatched) {
        emit("refresh");
        if (restore && document.activeElement === document.body)
          focus("webdav-heading", c, epoch);
        if (current(c) && !ownedProof.value.length) await loadResources();
      }
    }
  }
}
async function cancel() {
  const a = approval.value,
    c = context();
  if (!a || busy.value || props.blocked || !transportCurrent(c)) return;
  const seq = ++generation,
    restore = focusOwned(),
    epoch = focusEpoch;
  approval.value = null;
  key = "";
  busy.value = true;
  try {
    const v =
      a.kind === "initialization"
        ? await request("initialize/cancel", c, { planId: a.plan.id })
        : await authenticationTransaction(
            () => api<unknown>("cancel", { planId: a.plan.id }),
            () => transportCurrent(c),
          );
    if (seq !== generation || !current(c)) return;
    if (
      !v ||
      typeof v !== "object" ||
      Array.isArray(v) ||
      Object.keys(v).length !== 1 ||
      (v as Record<string, unknown>).cancelled !== true
    )
      throw Error("webdav_invalid");
    credentials.value?.reset();
    notice.value = "cancelled";
    if (restore)
      focus(
        a.kind === "initialization"
          ? "webdav-init-preview"
          : "webdav-config-preview",
        c,
        epoch,
      );
  } catch (e) {
    if (seq === generation) report(e, c);
  } finally {
    if (seq === generation) busy.value = false;
  }
}
async function check(e: WebDAVReceipt) {
  const c = context();
  if (busy.value || !transportCurrent(c) || e.ownerStamp !== c.ownerStamp)
    return;
  if (e.operation === "") {
    emit("refresh");
    return;
  }
  const seq = ++generation;
  busy.value = true;
  try {
    const v = await request("initialize/receipt", c, { planId: e.planId });
    if (seq === generation && current(c)) jobTerminal(e, [v]);
  } catch (err) {
    if (seq === generation) report(err, c);
  } finally {
    if (seq === generation) busy.value = false;
  }
}
function invalidateCredentialReview() {
  if (approval.value?.kind === "configuration" && !ownedProof.value.length) {
    approval.value = null;
    key = "";
  }
}
function focusChanged() {
  focusEpoch++;
}
if (typeof document !== "undefined")
  document.addEventListener("focusin", focusChanged);
watch(
  [busy, proof, approval, dispatching, recoveryInvalid],
  () =>
    emit(
      "mutation-state",
      busy.value,
      recoveryInvalid.value ||
        (ownedProof.value.length > 0 && !dispatching.value),
      !!approval.value,
    ),
  { immediate: true, deep: true },
);
watch(
  [
    () => props.recovery,
    () => props.state.ownerStamp,
    () => props.state.sessionStamp,
  ],
  ([values]) => {
    try {
      const incoming = parseWebDAVRecovery(values);
      const next = [...proof.value];
      for (const p of incoming) {
        if (p.ownerStamp !== context().ownerStamp) continue;
        const old = next.find((e) => e.planId === p.planId);
        if (old && !sameWebDAVReceipt(old, p)) throw Error("webdav_invalid");
        if (!old) next.push(p);
      }
      if (next.length > 64) throw Error("webdav_invalid");
      proof.value = next;
      recoveryInvalid.value = false;
    } catch {
      recoveryInvalid.value = true;
      error.value = true;
    }
  },
  { immediate: true, deep: true },
);
watch(
  () => props.state.jobs,
  (jobs) => {
    if (!current(context())) return;
    // Initializers settle only through initialize/receipt, never this list.
    for (const e of [...ownedProof.value])
      if (e.operation === "") jobTerminal(e, jobs);
  },
  { deep: true },
);
watch(
  [() => props.state.sessionStamp, () => props.state.ownerStamp],
  () => {
    readerGrantResource.value = "";
    grantBusy.value = false;
    readerGrantUser.value = "";
    readerGrantWriter.value = "";
    generation++;
    readGeneration++;
    busy.value = reading.value = dispatching.value = false;
    terminal.value = null;
    approval.value = null;
    key = "";
    proof.value = [];
    resources.value = [];
    loaded.value = false;
    initService.value = initUsers.value = initReaders.value = "";
    source.value = undefined;
    Object.assign(draft, webdavDraft());
    credentials.value?.reset();
    error.value = false;
    notice.value = "";
    if (props.active && allowed.value) void loadResources();
  },
  { flush: "sync" },
);
watch(
  [() => props.active, () => props.state.canManageAccounts],
  () => {
    readGeneration++;
    reading.value = false;
    if (!props.active || !allowed.value) {
      // A background visit may outlive the last storage observation even
      // when the configuration and identity version are unchanged.
      resources.value = [];
      loaded.value = false;
      if (!allowed.value) credentials.value?.reset();
      return;
    }
    if (!loaded.value && !busy.value) void loadResources();
  },
  { immediate: true, flush: "sync" },
);
watch(
  [() => props.state.version, () => props.state.identityVersion],
  () => {
    readGeneration++;
    reading.value = false;
    resources.value = [];
    loaded.value = false;
    if (props.active && allowed.value && !busy.value) void loadResources();
  },
  { flush: "sync" },
);
// Root state reads can finish without advancing the configuration/book version
// (resource initialization is one such operation). Re-enter a current phase so
// fresh ready resources are not stranded behind the pre-prop write/read fence.
watch(
  [() => props.readStatus, busy],
  ([status, working], [previous, wasWorking]) => {
    if (
      status === "current" &&
      props.active &&
      allowed.value &&
      !working &&
      !reading.value &&
      (previous !== "current" || wasWorking)
    )
      void loadResources();
  },
  { flush: "post" },
);
onUnmounted(() => {
  alive = false;
  generation++;
  readGeneration++;
  credentials.value?.reset();
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <div
    class="webdav-management"
    @compositionstart="composing = true"
    @compositionend="composing = false"
  >
    <section
      class="surface"
      aria-labelledby="webdav-heading"
      :aria-busy="busy || reading"
    >
      <div class="service-editor-heading" data-orb-avoid>
        <h2 id="webdav-heading" tabindex="-1">{{ t("title") }}</h2>
        <button
          v-if="allowed"
          id="webdav-refresh"
          type="button"
          :disabled="reading || busy"
          @click="loadResources"
        >
          {{ t("refresh") }}
        </button>
      </div>
      <p data-orb-avoid>{{ t("help") }}</p>
      <p class="caption" data-orb-avoid>{{ t("boundary") }}</p>
      <p v-if="!allowed" role="status">{{ t("readonly") }}</p>
      <template v-else>
        <p
          v-if="error || grantBusy"
          id="webdav-error"
          class="feedback danger"
          role="alert"
          data-orb-avoid
        >
          {{
            invalidField ? t("invalid") : t(grantBusy ? "grantBusy" : "failed")
          }}
        </p>
        <p
          v-if="notice === 'operationFailed'"
          id="webdav-operation-failed"
          class="danger"
          role="alert"
        >
          {{ t(notice) }} · {{ terminal?.service }} · {{ terminal?.code }}
        </p>
        <p v-else role="status" aria-live="polite">
          {{ busy || reading ? common("pending") : notice ? t(notice) : "" }}
        </p>
        <section
          v-for="e in ownedProof"
          :key="e.planId + e.digest"
          class="surface"
          data-orb-avoid
        >
          <p :role="dispatching ? 'status' : 'alert'">
            {{ dispatching ? common("pending") : t("unknown") }}
          </p>
          <code class="technical-wrap">{{ e.planId }} · {{ e.digest }}</code
          ><button
            :id="'webdav-check-' + e.planId"
            type="button"
            :disabled="busy || !active"
            @click="check(e)"
          >
            {{ t("check") }}
          </button>
        </section>
        <p v-if="readStatus !== 'current'" role="status">{{ t("stale") }}</p>
        <details v-if="terminal" class="service-published">
          <summary>
            {{ t("status") }}: {{ terminal.status }} {{ terminal.code }}
          </summary>
          <pre class="service-configuration">{{
            JSON.stringify(terminal, null, 2)
          }}</pre>
        </details>
        <h3>{{ t("resources") }}</h3>
        <p v-if="loaded && !resources.length && !reading">{{ t("empty") }}</p>
        <div
          v-for="r in resources"
          :key="r.resourceID"
          class="service-published"
        >
          <details>
            <summary>
              {{ r.service }} · {{ r.resourceID }} ·
              {{ r.blocked ? t("blocked") : t("readOnly") }}
            </summary>
            <dl class="proxy-observations">
              <dt>{{ t("status") }}</dt>
              <dd>{{ r.phase }} / {{ r.status }} {{ r.code }}</dd>
              <template v-for="u in r.subjects" :key="u.subjectID"
                ><dt>
                  {{ u.username }} ·
                  {{ u.retired ? t("retired") : t("active") }}
                  <span v-if="u.readOnlyFor"
                    >· {{ t("readerFor") }} <bdi>{{ u.readOnlyFor }}</bdi></span
                  >
                </dt>
                <dd class="technical-wrap">{{ u.subjectID }}</dd></template
              >
            </dl>
            <p>{{ t("limits") }}</p>
          </details>
          <p v-if="otherEnabledResource(r)" class="caption">
            {{ t("retainedResource") }}
          </p>
          <button
            :id="'webdav-select-' + r.resourceID"
            type="button"
            :disabled="locked || r.blocked || otherEnabledResource(r)"
            @click="selectResource(r)"
          >
            {{ t("select") }}
          </button>
          <button
            v-if="canGrantReader(r) && readerGrantResource !== r.resourceID"
            :id="'webdav-grant-reader-' + r.resourceID"
            type="button"
            :disabled="locked"
            @click="editReaderGrant(r)"
          >
            {{ t("grantReader") }}
          </button>
          <form
            v-if="canGrantReader(r) && readerGrantResource === r.resourceID"
            novalidate
            @submit.prevent="previewReaderGrant(r)"
          >
            <fieldset :disabled="locked">
              <legend>{{ t("grantReader") }}</legend>
              <p class="caption">{{ t("grantReaderHelp") }}</p>
              <label for="webdav-reader-grant-writer">{{
                t("grantReaderWriter")
              }}</label>
              <select
                id="webdav-reader-grant-writer"
                v-model="readerGrantWriter"
              >
                <option value="">—</option>
                <option
                  v-for="u in r.subjects.filter(
                    (u) => !u.retired && !u.readOnlyFor,
                  )"
                  :key="u.subjectID"
                  :value="u.username"
                >
                  {{ u.username }}
                </option>
              </select>
              <label for="webdav-reader-grant-user">{{
                t("grantReader")
              }}</label>
              <input
                id="webdav-reader-grant-user"
                v-model="readerGrantUser"
                maxlength="48"
                autocomplete="off"
              />
              <button type="submit">{{ t("preview") }}</button>
            </fieldset>
          </form>
        </div>
        <form novalidate @submit.prevent="previewInitialization">
          <fieldset :disabled="locked">
            <legend>{{ t("initialize") }}</legend>
            <label for="webdav-init-service">{{ t("service") }}</label
            ><input
              aria-describedby="webdav-error"
              id="webdav-init-service"
              v-model="initService"
              maxlength="48"
              :aria-invalid="invalidField === 'webdav-init-service'"
            /><label for="webdav-init-users">{{ t("users") }}</label
            ><textarea
              id="webdav-init-users"
              v-model="initUsers"
              rows="3"
              class="resize-none"
              spellcheck="false"
              aria-describedby="webdav-subject-help webdav-error"
              :aria-invalid="invalidField === 'webdav-init-users'"
            />
            <p id="webdav-subject-help" class="caption" data-orb-avoid>
              {{ t("usersHelp") }}
            </p>
            <label for="webdav-init-readers">{{ t("readerLabel") }}</label>
            <textarea
              id="webdav-init-readers"
              v-model="initReaders"
              rows="2"
              spellcheck="false"
              maxlength="1100"
              class="resize-none"
              aria-describedby="webdav-reader-help webdav-error"
              :aria-invalid="invalidField === 'webdav-init-readers'"
            />
            <p id="webdav-reader-help" class="caption" data-orb-avoid>
              {{ t("readerHelp") }}
            </p>
            <p data-orb-avoid>{{ t("limits") }}</p>
            <button id="webdav-init-preview" type="submit">
              {{ t("initializePreview") }}
            </button>
          </fieldset>
        </form>
        <form v-if="selected" novalidate @submit.prevent="previewConfiguration">
          <p v-if="!selectionCurrent" role="alert">{{ t("selectAgain") }}</p>
          <fieldset :disabled="locked || !selectionCurrent">
            <legend>{{ t("configure") }}</legend>
            <p id="webdav-resource" class="technical-wrap">
              {{ selected.service }} · {{ selected.resourceID }}
            </p>
            <div class="fields">
              <div>
                <label for="webdav-listen">{{ t("listen") }}</label
                ><input
                  aria-describedby="webdav-error"
                  id="webdav-listen"
                  v-model="draft.listen"
                  :readonly="source?.enabled"
                  :aria-invalid="invalidField === 'webdav-listen'"
                />
              </div>
              <div>
                <label for="webdav-httpHost">{{ t("host") }}</label
                ><input
                  aria-describedby="webdav-error"
                  id="webdav-httpHost"
                  v-model="draft.httpHost"
                  :readonly="source?.enabled"
                  :aria-invalid="invalidField === 'webdav-httpHost'"
                />
              </div>
              <div>
                <label for="webdav-httpPathPrefix">{{ t("mount") }}</label
                ><input
                  aria-describedby="webdav-error"
                  id="webdav-httpPathPrefix"
                  v-model="draft.httpPathPrefix"
                  :readonly="source?.enabled"
                  :aria-invalid="invalidField === 'webdav-httpPathPrefix'"
                />
              </div>
              <div>
                <label for="webdav-maxRequestBytes">{{ t("bytes") }}</label
                ><input
                  aria-describedby="webdav-error"
                  id="webdav-maxRequestBytes"
                  v-model="draft.maxRequestBytes"
                  :readonly="source?.enabled"
                  inputmode="numeric"
                  :aria-invalid="invalidField === 'webdav-maxRequestBytes'"
                />
              </div>
              <div>
                <label for="webdav-requestTimeoutSeconds">{{
                  t("seconds")
                }}</label
                ><input
                  aria-describedby="webdav-error"
                  id="webdav-requestTimeoutSeconds"
                  v-model="draft.requestTimeoutSeconds"
                  :readonly="source?.enabled"
                  inputmode="numeric"
                  :aria-invalid="
                    invalidField === 'webdav-requestTimeoutSeconds'
                  "
                />
              </div>
            </div>
            <label
              ><input
                id="webdav-enabled"
                v-model="draft.enabled"
                type="checkbox"
              />{{ t("enabled") }}</label
            >
            <p class="caption" data-orb-avoid>{{ t("tlsHelp") }}</p>
            <p v-if="source?.enabled" class="caption" data-orb-avoid>
              {{ t("configImpact") }}
            </p>
            <BusinessAuthEditor
              v-else-if="selectionCurrent"
              ref="credentials"
              :webdav-resources="resources"
              v-model="authPolicy"
              kind="webdav"
              :locale="locale"
              :service="draft.name"
              :enabled="draft.enabled"
              :active="active"
              :blocked="props.blocked || ownedProof.length > 0"
              :can-manage="allowed"
              :context="editorContext"
              :authority="context().sessionStamp"
              :current="editorCurrent"
              :review-plan-id="
                approval?.kind === 'configuration'
                  ? approval.plan.id
                  : undefined
              "
              @invalidate="invalidateCredentialReview"
              @unauthorized="emit('unauthorized', context())"
            />
            <button
              id="webdav-config-preview"
              type="submit"
              :disabled="!!source?.enabled && draft.enabled"
            >
              {{ t("preview") }}
            </button>
          </fieldset>
          <button
            v-if="credentials?.staging"
            type="button"
            @click="credentials?.cancelStaging()"
          >
            {{ t("cancelStage") }}</button
          ><button type="button" :disabled="busy" @click="emit('open-tls')">
            {{ t("tls") }}
          </button>
        </form>
        <p v-if="configs.length" class="caption">
          {{ t("readOnly") }}: {{ configs.map((s) => s.name).join(", ") }}
        </p>
        <p data-orb-avoid>{{ t("scope") }}</p>
      </template>
    </section>
    <ApprovalReview
      v-if="approval && allowed"
      :locale="locale"
      :busy="held || staleReview || !current(approval.context)"
      :execute-blocked="accessBlocked"
      :uncertain="false"
      :expires="
        approval.kind === 'initialization'
          ? approval.plan.expiresAt
          : approval.plan.expires
      "
      :version="approval.plan.version"
      :identity-version="approval.plan.identityVersion"
      review-id="webdav-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p data-orb-avoid>
          {{
            approval.kind === "initialization"
              ? t(
                  approval.plan.operation === "webdav.grant_reader"
                    ? "grantReaderHelp"
                    : "impact",
                )
              : t("configImpact")
          }}
        </p>
        <template v-if="approval.kind === 'initialization'">
          <p
            v-for="u in approval.plan.subjects.filter(
              (entry) => entry.readOnlyFor,
            )"
            :key="u.subjectID"
          >
            <bdi>{{ u.username }}</bdi> · {{ t("readerFor") }}
            <bdi>{{ u.readOnlyFor }}</bdi>
          </p>
        </template>
        <p v-if="noBinding" id="webdav-no-binding" role="alert">
          {{ t("noBinding") }}
        </p>
        <div v-else-if="losses.length" id="webdav-retirements" data-orb-avoid>
          <p class="danger" role="alert">{{ t("retirementImpact") }}</p>
          <div v-for="r in losses" :key="r.resourceID" class="technical-wrap">
            <strong>{{ r.resourceID }}</strong>
            <ul>
              <li v-for="u in r.retiring" :key="u.subjectID">
                <bdi>{{ u.username }}</bdi>
                <template v-if="u.readOnlyFor">
                  · {{ t("readerFor") }}
                  <bdi>{{ u.readOnlyFor }}</bdi></template
                >
              </li>
            </ul>
          </div>
          <label
            ><input
              id="webdav-confirm-retirements"
              type="checkbox"
              v-model="acknowledged"
              :disabled="held || staleReview"
            />{{ t("confirmRetirements") }}</label
          >
        </div>
        <p v-if="staleReview" role="alert">{{ t("stale") }}</p></template
      ><template #diff>
        <pre class="service-configuration">{{ planDisplay }}</pre></template
      ><template #recovery
        ><button
          v-if="staleReview"
          type="button"
          :disabled="busy || blocked || !active"
          @click="cancel"
        >
          {{ common("cancel") }}
        </button></template
      ></ApprovalReview
    >
  </div>
</template>
