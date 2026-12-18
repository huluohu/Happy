<script setup lang="ts">
import {
  computed,
  reactive,
  ref,
  shallowRef,
  watch,
  nextTick,
  onMounted,
  onUnmounted,
} from "vue";
import { APIError, type State } from "./api";
import ApprovalReview from "./ApprovalReview.vue";
import ExternalMCPPanel from "./ExternalMCPPanel.vue";
import { messages, type MessageKey } from "./locales";
import { mcpMessages } from "./mcp-locales";
import {
  confirmedMCPAudit,
  matchMCPAudit,
  type MCPConfirmedAudit,
} from "./mcp-confirmed-audit";
import { formatLocale, type Locale } from "./preferences";
import { pageSlice } from "./navigation-model";
import {
  MCPApproval,
  decodeMCPList,
  decodeMCPPlan,
  decodeMCPReceipt,
  decodeMCPOutcome,
  decodeMCPContext,
  sameMCPContext,
  type MCPContext,
  type MCPGrant,
  type MCPList,
  type MCPRecoveryState,
  decodeMCPRecoveryState,
  mcpNanoseconds,
  mcpObject,
  mcpRiskEnded,
  mcpReductionMatches,
  type MCPRequest,
  type MCPAction,
} from "./mcp-model";
import type { AssistantExternalMode } from "./mcp-external-api";

const props = defineProps<{
  locale: Locale;
  state: State;
  context: MCPContext;
  active: boolean;
  blocked: boolean;
  assistantExternal?: AssistantExternalMode | null;
  assistantTarget?: HTMLElement | null;
  recovery: MCPRecoveryState | null;
  request: MCPRequest;
  current: () => MCPContext | null;
}>();
const emit = defineEmits<{
  pending: [boolean];
  recovery: [MCPRecoveryState | null];
  refresh: [];
  unauthorized: [];
}>();
const copy = computed(() => mcpMessages[props.locale]);
const t = (k: MessageKey) => messages[props.locale][k];
const approval = reactive(new MCPApproval()),
  reduction = reactive(new MCPApproval());
const history = ref<MCPRecoveryState["history"]>([]);
const retirementPending = ref(false);
if (props.recovery) {
  const r = decodeMCPRecoveryState(props.recovery);
  approval.restore(r.pending);
  reduction.restore(r.reduction);
  history.value = r.history;
  retirementPending.value = r.retirementPending === true;
}
const reviewer = computed(() => (reduction.canExecute ? reduction : approval));

const list = ref<MCPList | null>(null),
  selected = ref<string[]>([]),
  ttl = ref("300"),
  busy = ref(false),
  reading = ref(false),
  tried = ref(false),
  error = ref(false),
  inventoryError = ref(false),
  notice = ref<
    | ""
    | "copied"
    | "copyFailed"
    | "cleared"
    | "noCredential"
    | "credentialRetired"
    | "confirmed"
    | "notCurrent"
  >(""),
  secret = shallowRef<{
    serialized: string;
    grantId: string;
    planId: string;
    processId: string;
    configVersion: number;
    names: string[];
    expires: string;
  } | null>(null),
  copying = ref(false),
  page = ref(1);
let alive = true,
  generation = 0,
  focusEpoch = 0,
  reviewGeneration = 0,
  secretGeneration = 0;
const owner = computed(() => props.state.canManageMCPGrants === true);
const credentialWithheld = computed(
  () =>
    !!secret.value &&
    [approval.revokeGrant, reduction.revokeGrant].some(
      (grant) => grant?.id === secret.value?.grantId,
    ),
);
const credentialActions = computed(() => {
  const shown = secret.value;
  // A control from a retired reveal cannot copy or clear its replacement.
  const same = () => shown !== null && secret.value === shown;
  return {
    copy: () => (same() ? copyCredential() : undefined),
    discard: () => (same() ? discard() : undefined),
  };
});
const sameScopeReview = shallowRef<{
  planId: string;
  original: MCPGrant;
} | null>(null);
const renderedReview = ref(0);
const reviewActions = computed(() => {
  const epoch = renderedReview.value;
  const target = reviewer.value;
  const plan = target.review;
  const grant = target.revokeGrant;
  const same = () =>
    renderedReview.value === epoch &&
    target === reviewer.value &&
    target.review === plan &&
    target.revokeGrant === grant;
  return {
    execute: () => (same() ? execute() : undefined),
    cancel: () => (same() ? cancel() : undefined),
  };
});

const externalPanel = ref<InstanceType<typeof ExternalMCPPanel>>();
function prepareAssistantRead() {
  return (
    owner.value &&
    !props.blocked &&
    !busy.value &&
    !copying.value &&
    !secret.value &&
    !approval.unknown &&
    !reduction.unknown &&
    !reviewer.value.canExecute &&
    externalPanel.value?.prepareAssistantRead() === true
  );
}
const serviceFilter = ref("");
function canFilterService(name: string, context: MCPContext) {
  return (
    alive &&
    owner.value &&
    sameMCPContext(context, props.context) &&
    (!props.active || current()) &&
    !props.blocked &&
    !props.assistantExternal &&
    !reading.value &&
    !busy.value &&
    !copying.value &&
    !secret.value &&
    !approval.unknown &&
    !reduction.unknown &&
    !reviewer.value.canExecute &&
    props.state.services.filter((s) => s.name === name).length === 1
  );
}
function filterService(name: string, context: MCPContext) {
  if (!canFilterService(name, context)) return;
  serviceFilter.value = name;
  page.value = 1;
  // Entering the MCP tab already reads the entire owner inventory once.
  // If it is open, request a fresh observation, not its cached last page.
  if (props.active) void read();
}
function clearFilter() {
  if (serviceFilter.value && !observedService.value) list.value = null;
  serviceFilter.value = "";
  page.value = 1;
}
defineExpose({ prepareAssistantRead, canFilterService, filterService });
const current = () =>
  alive &&
  props.active &&
  owner.value &&
  sameMCPContext(props.context, props.current());
const held = computed(
  () =>
    !current() ||
    props.blocked ||
    busy.value ||
    reading.value ||
    copying.value ||
    props.state.writeBlocked ||
    approval.unknown ||
    reduction.unknown ||
    history.value.length >= 63 ||
    retirementPending.value ||
    !!retirementReview.value ||
    !!secret.value ||
    list.value?.available !== true ||
    list.value.configVersion !== props.context.configVersion,
);
const confirmed = shallowRef<MCPConfirmedAudit | null>(null);
const confirmedAudit = computed(() =>
  current() && confirmed.value
    ? matchMCPAudit(confirmed.value, props.state.jobs)
    : null,
);
const noCredentialNotice = computed(() => {
  const audit = confirmed.value,
    inventory = list.value;
  if (
    !current() ||
    !audit ||
    audit.receipt.operation !== "mcp.grant.create" ||
    audit.receipt.status !== "succeeded" ||
    !inventory?.available ||
    inventory.processId !== audit.processId ||
    inventory.configVersion !== audit.configVersion
  )
    return "noCredential";
  const row = inventory.items.find((item) => item.id === audit.receipt.grantId);
  return row &&
    row.status !== "active" &&
    row.planId === audit.receipt.planId &&
    row.configVersion === audit.configVersion &&
    row.expires === audit.receipt.expires &&
    row.names.length === audit.names.length &&
    row.names.every((name, index) => name === audit.names[index])
    ? "noCredentialEnded"
    : "noCredential";
});
const names = computed(() => props.state.services.map((s) => s.name).sort());
const validTTL = computed(
  () =>
    /^\d+$/.test(ttl.value) &&
    Number(ttl.value) >= 60 &&
    Number(ttl.value) <= 600,
);
const invalid = computed(
  () =>
    !selected.value.length ||
    selected.value.length > 32 ||
    new Set(selected.value).size !== selected.value.length ||
    selected.value.some((s) => !names.value.includes(s)) ||
    !validTTL.value,
);
// The native inventory can advance before the management state is refreshed.
// In that interval it is neither this configuration's scope nor risk evidence.
const scopedInventory = computed(() =>
  current() && list.value?.configVersion === props.context.configVersion
    ? list.value
    : null,
);
type OwnerOffReview = { inventory: MCPList };
const retirementReview = shallowRef<OwnerOffReview | null>(null);
const retirementAvailable = computed(() => {
  const v = scopedInventory.value;
  return (
    v?.ownerOffAvailable === true &&
    v.reason !== "mcp_disabled_by_owner" &&
    v.reason !== "mcp_owner_off_unknown" &&
    !retirementPending.value &&
    !props.blocked &&
    !props.state.writeBlocked &&
    !props.assistantExternal &&
    !serviceFilter.value &&
    !reading.value &&
    !busy.value &&
    !copying.value
  );
});
const retirementClosed = computed(
  () =>
    scopedInventory.value?.ownerOffAvailable === true &&
    scopedInventory.value.reason === "mcp_disabled_by_owner",
);
const retirementUncertain = computed(
  () =>
    current() &&
    !retirementClosed.value &&
    (retirementPending.value ||
      (scopedInventory.value?.ownerOffAvailable === true &&
        scopedInventory.value.reason === "mcp_owner_off_unknown")),
);
const retirementActions = computed(() => {
  const reviewed = retirementReview.value;
  const same = () => reviewed !== null && retirementReview.value === reviewed;
  return {
    confirm: () => (same() ? retireOwnerMCP(reviewed) : undefined),
    cancel: () => {
      if (same()) retirementReview.value = null;
    },
  };
});
function reviewRetirement() {
  if (!retirementAvailable.value || !scopedInventory.value) return;
  approval.invalidate();
  reduction.invalidate();
  sameScopeReview.value = null;
  retirementReview.value = { inventory: scopedInventory.value };
  error.value = false;
  void nextTick(() => {
    if (
      retirementAvailable.value &&
      retirementReview.value?.inventory === scopedInventory.value
    )
      document.getElementById("mcp-owner-off-review")?.focus();
  });
}
const knownRetirementDenials = new Set([
  "unauthorized",
  "forbidden",
  "owner_denied",
  "origin_denied",
  "host_denied",
  "invalid_input",
  "confirmation_required",
  "config_conflict",
  "mcp_unavailable",
  "storage_limit",
]);
async function retireOwnerMCP(reviewed: OwnerOffReview | null) {
  if (
    !reviewed ||
    !retirementAvailable.value ||
    reviewed.inventory !== scopedInventory.value ||
    reviewed !== retirementReview.value
  )
    return;
  const s = capture(),
    l = lease("mcp-owner-off-review");
  let dispatched = false;
  retirementReview.value = null;
  busy.value = true;
  error.value = false;
  notice.value = "";
  emit("pending", true);
  try {
    const result = await invoke(
      "retire",
      { version: s.c.configVersion, confirm: true },
      s,
      () => {
        if (
          !valid(s) ||
          props.blocked ||
          props.state.writeBlocked ||
          reviewed.inventory !== scopedInventory.value ||
          retirementPending.value
        )
          throw Error("authentication_superseded");
        dispatched = true;
        retirementPending.value = true;
        approval.invalidate();
        reduction.invalidate();
        clearSecret();
        confirmed.value = null;
        publish();
      },
    );
    if (!dispatched || mcpObject(result, ["mode"]).mode !== "off")
      throw Error("mcp_invalid_response");
    // A mutation response alone never establishes durable OFF in this view.
    // Leave recovery pending until an authorized inventory read confirms it.
  } catch (e) {
    if (valid(s)) {
      if (
        !dispatched ||
        (e instanceof APIError && knownRetirementDenials.has(e.code))
      ) {
        retirementPending.value = false;
        publish();
        report(e, s);
      }
    }
  } finally {
    if (owns(s)) {
      busy.value = false;
      emit("pending", false);
    }
  }
  if (dispatched && valid(s) && retirementPending.value) {
    await read();
    await restore(l, "mcp-refresh", s);
  }
}

const observedService = computed(
  () =>
    !!serviceFilter.value &&
    current() &&
    !reading.value &&
    scopedInventory.value?.available === true &&
    names.value.filter((name) => name === serviceFilter.value).length === 1,
);
const inventory = computed(() => {
  const items = scopedInventory.value?.items ?? [];
  if (!serviceFilter.value) return items;
  return observedService.value
    ? items.filter(
        (item) =>
          item.status === "active" && item.names.includes(serviceFilter.value),
      )
    : [];
});
const rows = computed(() => pageSlice(inventory.value, page.value, 10));
const date = (value: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(new Date(value));
let credentialExpiryTimer: ReturnType<typeof setTimeout> | undefined;
let credentialDeadline = 0,
  credentialWallDeadline = 0;
function clearSecret() {
  clearTimeout(credentialExpiryTimer);
  credentialDeadline = 0;
  credentialWallDeadline = 0;
  secretGeneration++;
  secret.value = null;
  copying.value = false;
}
function retireElapsedCredential() {
  if (
    !secret.value ||
    (performance.now() < credentialDeadline &&
      Date.now() < credentialWallDeadline)
  )
    return false;
  const l = lease("mcp-secret"),
    s = capture();
  clearSecret();
  if (valid(s)) {
    notice.value = "credentialRetired";
    void restore(l, "mcp-heading", s);
  }
  return true;
}
function recheckCredentialOnResume() {
  if (!secret.value) return;
  // A window can regain focus or be restored without a visibility change.
  // Read only the current authority and existing deadlines, never the server.
  if (!current() || props.blocked || props.state.writeBlocked) {
    clearSecret();
    return;
  }
  retireElapsedCredential();
}
function watchCredentialDeadline(deadline: number, wallDeadline: number) {
  credentialDeadline = deadline;
  credentialWallDeadline = wallDeadline;
  const generation = secretGeneration;
  const tick = () => {
    if (generation !== secretGeneration || !secret.value) return;
    if (!retireElapsedCredential())
      credentialExpiryTimer = setTimeout(
        tick,
        Math.ceil(deadline - performance.now()),
      );
  };
  tick();
}
function capture() {
  return { g: generation, c: decodeMCPContext(props.context) };
}
function owns(s: ReturnType<typeof capture>) {
  return alive && s.g === generation && sameMCPContext(s.c, props.context);
}
function valid(s: ReturnType<typeof capture>) {
  return (
    s.g === generation && current() && sameMCPContext(s.c, props.current())
  );
}
function publish() {
  const pending = approval.recovery(),
    extra = reduction.recovery();
  emit(
    "recovery",
    pending || extra || history.value.length || retirementPending.value
      ? decodeMCPRecoveryState({
          pending,
          reduction: extra,
          history: history.value,
          ...(retirementPending.value ? { retirementPending: true } : {}),
        })
      : null,
  );
}
const canEndTracking = computed(
  () =>
    current() &&
    !!scopedInventory.value &&
    !reading.value &&
    !busy.value &&
    history.value.length +
      [approval.recovery(), reduction.recovery()].filter(Boolean).length <=
      64 &&
    [approval.recovery(), reduction.recovery()].filter(Boolean).length > 0 &&
    [approval.recovery(), reduction.recovery()].every(
      (r) => !r || mcpRiskEnded(r, scopedInventory.value!),
    ),
);
function endTracking() {
  if (!current() || !canEndTracking.value) return;
  for (const a of [approval, reduction]) {
    const r = a.recovery();
    if (r) history.value.push(r);
    a.rejectKnown();
  }
  publish();
}
function reduced() {
  const old = approval.recovery();
  if (old) {
    history.value.push(old);
    approval.rejectKnown();
  }
  publish();
}

function report(
  e: unknown,
  s: ReturnType<typeof capture>,
  source: "operation" | "inventory" = "operation",
) {
  if (!valid(s)) return;
  if (source === "inventory") inventoryError.value = true;
  else error.value = true;
  if (e instanceof APIError && e.code === "unauthorized") emit("unauthorized");
}
function focusEvent(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease(container = "mcp-review") {
  return {
    epoch: focusEpoch,
    owned:
      !!document.getElementById(container)?.contains(document.activeElement) ||
      document.activeElement?.id === "mcp-check",
  };
}
async function restore(
  l: ReturnType<typeof lease>,
  id: string,
  s: ReturnType<typeof capture>,
) {
  await nextTick();
  if (
    valid(s) &&
    l.owned &&
    l.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function invoke(
  action: MCPAction,
  body: unknown,
  s: ReturnType<typeof capture>,
  dispatch?: () => void,
) {
  if (!valid(s)) throw Error("authentication_superseded");
  return props.request(action, body, s.c, dispatch);
}
function applyList(value: MCPList, s: ReturnType<typeof capture>) {
  // A sibling revoke preflight may be the last valid observation even
  // when that mutation is refused or its outcome remains unknown.
  if (deliveredCredentialRetired(value)) {
    const l = lease("mcp-secret");
    clearSecret();
    notice.value = "credentialRetired";
    void restore(l, "mcp-heading", s);
  } else if (notice.value === "notCurrent") notice.value = "";
  list.value = value;
  if (
    retirementPending.value &&
    value.ownerOffAvailable === true &&
    value.configVersion === s.c.configVersion &&
    value.reason === "mcp_disabled_by_owner"
  ) {
    retirementPending.value = false;
    publish();
  }
  page.value = Math.min(
    page.value,
    Math.max(1, Math.ceil(inventory.value.length / 10)),
  );
}
function deliveredCredentialRetired(value: MCPList): boolean {
  const delivered = secret.value;
  if (!delivered) return false;
  if (
    value.reason === "mcp_disabled_by_owner" ||
    value.reason === "mcp_owner_off_unknown" ||
    value.processId !== delivered.processId ||
    value.configVersion !== delivered.configVersion ||
    mcpNanoseconds(value.observedAt) >= mcpNanoseconds(delivered.expires)
  )
    return true;
  const row = value.items.find((item) => item.id === delivered.grantId);
  return (
    !!row &&
    row.planId === delivered.planId &&
    row.configVersion === delivered.configVersion &&
    row.expires === delivered.expires &&
    JSON.stringify(row.names) === JSON.stringify(delivered.names) &&
    row.status !== "active"
  );
}
async function read() {
  if (!current() || reading.value || busy.value) return;
  const s = capture();
  retireElapsedCredential();
  // A manual refresh supersedes the prior observation even when a
  // concurrent owner state read makes its replacement unusable.
  list.value = null;
  retirementReview.value = null;
  sameScopeReview.value = null;
  approval.invalidate();
  reduction.invalidate();
  reading.value = true;
  error.value = false;
  inventoryError.value = false;
  try {
    const v = decodeMCPList(await invoke("list", undefined, s));
    if (valid(s)) applyList(v, s);
  } catch (e) {
    if (valid(s)) list.value = null;
    report(e, s, "inventory");
  } finally {
    if (owns(s)) {
      reading.value = false;
      if (!list.value) inventoryError.value = true;
    }
  }
}
async function finishReceiptView(
  l: ReturnType<typeof lease>,
  s: ReturnType<typeof capture>,
  focusId: string,
  confirmed: boolean,
) {
  // Inventory is a separate read: it never creates, retries or recovers
  // credentials, and a failure must not reinterpret the confirmed receipt.
  const inventory = confirmed && valid(s) ? read() : undefined;
  await restore(l, focusId, s);
  await inventory;
  if (confirmed && valid(s)) emit("refresh");
}
function choose(name: string, event: Event) {
  if (held.value || approval.review || approval.revokeGrant) return;
  const checked = (event.target as HTMLInputElement).checked;
  selected.value = checked
    ? [...selected.value, name].sort()
    : selected.value.filter((n) => n !== name);
}
function sameScopeAvailable(item: MCPGrant) {
  return (
    (item.status === "expired" || item.status === "revoked") &&
    !item.replacementStarted &&
    scopedInventory.value?.available === true &&
    scopedInventory.value.items.includes(item) &&
    item.configVersion === props.context.configVersion &&
    item.names.every((name) => names.value.includes(name))
  );
}
async function preview(source?: MCPGrant) {
  if (
    held.value ||
    approval.review ||
    approval.revokeGrant ||
    (source && !sameScopeAvailable(source))
  )
    return;
  tried.value = true;
  if (source ? !validTTL.value : invalid.value) {
    await nextTick();
    document
      .getElementById(
        !source && (!selected.value.length || selected.value.length > 32)
          ? "mcp-services"
          : "mcp-ttl",
      )
      ?.focus();
    return;
  }
  const s = capture(),
    epoch = focusEpoch,
    reviewLease = reviewGeneration;
  busy.value = true;
  error.value = false;
  notice.value = "";
  emit("pending", true);
  const wanted = [...(source ? source.names : selected.value)].sort(),
    seconds = Number(ttl.value);
  try {
    const plan = decodeMCPPlan(
      await invoke(
        "preview",
        {
          version: s.c.configVersion,
          names: wanted,
          ttlSeconds: seconds,
          ...(source ? { sourceGrantId: source.id } : {}),
        },
        s,
      ),
    );
    if (!valid(s)) return;
    if (
      plan.configVersion !== s.c.configVersion ||
      plan.ttlSeconds !== seconds ||
      plan.sourceGrantId !== source?.id ||
      JSON.stringify(plan.names) !== JSON.stringify(wanted)
    )
      throw Error("mcp_invalid_response");
    if (
      reviewLease !== reviewGeneration ||
      props.blocked ||
      props.state.writeBlocked
    ) {
      // This same-session plan was never offered for confirmation. Retire
      // it even if the management lock briefly came and went mid-request.
      await invoke("cancel", { planId: plan.id }, s);
      return;
    }
    approval.preview(plan);
    sameScopeReview.value = source
      ? { planId: plan.id, original: source }
      : null;
    renderedReview.value++;
    await nextTick();
    if (valid(s) && focusEpoch === epoch)
      document.getElementById("mcp-review")?.focus();
  } catch (e) {
    report(e, s);
  } finally {
    if (owns(s)) {
      busy.value = false;
      emit("pending", false);
    }
  }
}
function canRevoke(item: MCPGrant) {
  const r = approval.recovery();
  return (
    current() &&
    item.status === "active" &&
    !retirementPending.value &&
    !retirementReview.value &&
    inventory.value.includes(item) &&
    list.value?.available === true &&
    list.value.configVersion === props.context.configVersion &&
    !busy.value &&
    !reading.value &&
    !copying.value &&
    !props.blocked &&
    !props.state.writeBlocked &&
    !approval.canExecute &&
    !reduction.canExecute &&
    !reduction.unknown &&
    (!r ||
      (list.value?.processId === r.processId && mcpReductionMatches(r, item)))
  );
}
function prepareRevoke(item: MCPGrant) {
  if (!canRevoke(item)) return;
  // Reviewing only withholds a matching credential; no revocation has
  // been sent, and there is no server route to reissue this one-time value.
  (approval.unknown ? reduction : approval).revoke(item);
  renderedReview.value++;
  error.value = false;
  notice.value = "";
  const s = capture(),
    epoch = focusEpoch;
  void nextTick(() => {
    if (valid(s) && focusEpoch === epoch)
      document.getElementById("mcp-review")?.focus();
  });
}
async function cancel() {
  const target = reviewer.value;
  if (!current() || busy.value || target.unknown || !target.canExecute) return;
  const s = capture(),
    l = lease(),
    plan = target.review;
  busy.value = true;
  // Cancelling retires local confirmation even if the server does not
  // acknowledge cleanup. Never reveal a withheld credential past its expiry.
  retireElapsedCredential();
  target.invalidate();
  if (target === approval) sameScopeReview.value = null;
  emit("pending", true);
  try {
    if (plan) await invoke("cancel", { planId: plan.id }, s);
  } catch (e) {
    report(e, s);
  } finally {
    if (owns(s)) {
      busy.value = false;
      emit("pending", false);
      void restore(l, "mcp-heading", s);
    }
  }
}
const staleRevokeInventory = new Set([
  "mcp_grant_missing",
  "idempotency_conflict",
  "mcp_expired",
  "mcp_invalidated",
]);
function knownNonExecution(e: unknown, creating: boolean) {
  // These exact revoke errors are raised before mutating this attempt. They
  // say nothing about another attempt's outcome or the current grant list.
  if (!creating && e instanceof APIError && staleRevokeInventory.has(e.code))
    return true;
  return (
    e instanceof APIError &&
    [
      "mcp_scope_denied",
      "content_type",
      "invalid_input",
      "confirmation_required",
      "invalid_key",
      "forbidden",
      "host_denied",
      "origin_denied",
      "approval_binding",
      "config_conflict",
      "mcp_unavailable",
      "mcp_capacity",
      "mcp_expired",
      "mcp_invalidated",
    ]
      // A native mint checks the receipt key before looking up its preview.
      // Missing preview is a refusal of this dispatch, not a missing receipt.
      .concat(creating ? ["capacity", "storage_limit", "plan_missing"] : [])
      .includes(e.code)
  );
}
async function execute() {
  const target = reviewer.value;
  if (
    !current() ||
    props.blocked ||
    props.state.writeBlocked ||
    busy.value ||
    reading.value ||
    !target.canExecute ||
    !list.value
  )
    return;
  const s = capture(),
    l = lease(),
    plan = target.review,
    grant = target.revokeGrant,
    source =
      plan?.id === sameScopeReview.value?.planId
        ? sameScopeReview.value?.original
        : null,
    process = list.value.processId,
    credentialLease = secretGeneration,
    key = crypto.randomUUID().replaceAll("-", "");
  let dispatched = false,
    refreshNeeded = false,
    lifetimeStart: number,
    lifetimeWallStart: number,
    observedAt: bigint;
  busy.value = true;
  emit("pending", true);
  error.value = false;
  notice.value = "";
  const dispatch = () => {
    if (
      !valid(s) ||
      props.blocked ||
      props.state.writeBlocked ||
      target.review !== plan ||
      target.revokeGrant !== grant
    )
      throw Error("authentication_superseded");
    target.dispatch(key, process);
    if (plan) sameScopeReview.value = null;
    // The active row was observed before this revoke. Once dispatched it
    // cannot answer a later service lookup, even if the receipt is lost.
    if (grant) {
      if (secret.value?.grantId === grant.id) clearSecret();
      list.value = null;
    }
    dispatched = true;
    publish();
  };
  try {
    {
      // Confirmation belongs to one process and configuration. A revoke
      // also belongs to one immutable active grant. Recheck before dispatch;
      // inventory is never proof that a mutation succeeded.
      let fresh: ReturnType<typeof decodeMCPList>;
      try {
        lifetimeStart = performance.now();
        lifetimeWallStart = Date.now();
        fresh = decodeMCPList(await invoke("list", undefined, s));
        observedAt = mcpNanoseconds(fresh.observedAt);
      } catch (e) {
        if (valid(s)) {
          target.invalidate();
          list.value = null;
        }
        throw e;
      }
      if (!valid(s) || target.review !== plan || target.revokeGrant !== grant)
        return;
      applyList(fresh, s);
      const reviewed = grant
        ? fresh.items.find((item) => item.id === grant.id)
        : null;
      if (
        !fresh.available ||
        fresh.processId !== process ||
        fresh.configVersion !== s.c.configVersion ||
        (plan &&
          mcpNanoseconds(fresh.observedAt) >= mcpNanoseconds(plan.expires)) ||
        (plan?.sourceGrantId &&
          (!source ||
            source.id !== plan.sourceGrantId ||
            !fresh.items.some(
              (row) => JSON.stringify(row) === JSON.stringify(source),
            ))) ||
        (grant &&
          (reviewed?.status !== "active" ||
            JSON.stringify(reviewed) !== JSON.stringify(grant)))
      ) {
        target.invalidate();
        throw Error("mcp_inventory_changed");
      }
    }
    const raw = await invoke(
      plan ? "execute" : "revoke",
      plan
        ? { planId: plan.id, key, confirm: true }
        : { grantId: grant!.id, key, confirm: true },
      s,
      dispatch,
    );
    if (!valid(s)) return;
    if (!dispatched) throw Error("mcp_invalid_response");
    const original = target.recovery();
    if (!original) throw Error("mcp_invalid_response");
    if (plan) {
      const outcome = decodeMCPOutcome(raw);
      if (
        !target.matches(outcome.receipt) ||
        (outcome.credential && outcome.credential.endpoint !== plan.audience)
      )
        throw Error("mcp_invalid_response");
      if (target.settle(outcome.receipt)) {
        confirmed.value = confirmedMCPAudit(outcome.receipt, original);
        // A matching receipt remains evidence, but a management lock
        // retires the view's right to display a credential from this request.
        if (
          outcome.credential &&
          credentialLease === secretGeneration &&
          !props.blocked &&
          !props.state.writeBlocked
        ) {
          secretGeneration++;
          // Anchor in server observation time, not the client wall clock.
          // Counting time from before the fresh read is deliberately conservative;
          // a delayed dispatch or response must not extend the reveal. Also
          // count forward wall-clock jumps for clocks that stop during sleep;
          // a backward wall-clock jump cannot override the monotonic guard.
          const remainingMS = Math.min(
            plan.ttlSeconds * 1000,
            Number(
              (mcpNanoseconds(outcome.receipt.expires) - observedAt) / 1000000n,
            ),
          );
          secret.value = {
            serialized: JSON.stringify(outcome.credential),
            grantId: outcome.receipt.grantId,
            planId: plan.id,
            processId: original.processId,
            configVersion: plan.configVersion,
            names: [...plan.names],
            expires: outcome.receipt.expires,
          };
          watchCredentialDeadline(
            lifetimeStart + remainingMS,
            lifetimeWallStart + remainingMS,
          );
        } else notice.value = "noCredential";
        publish();
        refreshNeeded = true;
      }
    } else {
      const receipt = decodeMCPReceipt(raw);
      if (target.settle(receipt)) {
        confirmed.value = confirmedMCPAudit(receipt, original);
        notice.value = "confirmed";
        if (target === reduction) reduced();
        publish();
        refreshNeeded = true;
      }
    }
  } catch (e) {
    if (valid(s) && dispatched && knownNonExecution(e, !!plan)) {
      target.rejectKnown();
      if (grant && e instanceof APIError && staleRevokeInventory.has(e.code)) {
        list.value = null;
        notice.value = "notCurrent";
      }
      publish();
    }
    report(e, s);
  } finally {
    if (owns(s)) {
      retireElapsedCredential();
      busy.value = false;
      emit("pending", false);
      await finishReceiptView(
        l,
        s,
        secret.value && !credentialWithheld.value
          ? "mcp-credential"
          : "mcp-heading",
        refreshNeeded,
      );
    }
  }
}
async function check(extra = false) {
  let refreshNeeded = false;
  const target = extra ? reduction : approval;
  if (!current() || busy.value || reading.value || !target.unknown) return;
  const r = target.recovery()!,
    s = capture(),
    l = lease();
  busy.value = true;
  emit("pending", true);
  error.value = false;
  try {
    const receipt = decodeMCPReceipt(
      await invoke(
        "receipt",
        {
          planId: r.operation === "mcp.grant.create" ? r.plan.id : "",
          key: r.key,
        },
        s,
      ),
    );
    if (!valid(s)) return;
    if (
      r.operation === "mcp.grant.create" &&
      list.value?.processId === r.processId
    ) {
      const planId = r.plan.id;
      const observed = list.value.items.find((item) => item.planId === planId);
      // A receipt alone is enough when the grant is no longer listed, but an
      // existing row for the same plan and process must identify the same grant.
      if (
        observed &&
        (observed.id !== receipt.grantId || !mcpReductionMatches(r, observed))
      )
        throw Error("mcp_invalid_response");
    }
    if (target.settle(receipt)) {
      confirmed.value = confirmedMCPAudit(receipt, r);
      if (target === reduction) reduced();
      notice.value =
        r.operation === "mcp.grant.create" ? "noCredential" : "confirmed";
      publish();
      refreshNeeded = true;
    }
  } catch (e) {
    report(e, s);
  } finally {
    if (owns(s)) {
      busy.value = false;
      emit("pending", false);
      await finishReceiptView(l, s, "mcp-heading", refreshNeeded);
    }
  }
}
async function copyCredential() {
  if (
    !current() ||
    !secret.value ||
    copying.value ||
    retireElapsedCredential() ||
    credentialWithheld.value
  )
    return;
  const value = secret.value.serialized,
    seq = secretGeneration,
    s = capture(),
    l = lease("mcp-secret");
  copying.value = true;
  try {
    if (!navigator.clipboard?.writeText) throw Error();
    await navigator.clipboard.writeText(value);
    // Scrubbing a successfully handed-off secret does not need read freshness.
    // Only the original callback may clear this generation; publication still does.
    if (owns(s) && seq === secretGeneration) {
      clearSecret();
      if (valid(s)) notice.value = "copied";
      await restore(l, "mcp-heading", s);
    }
  } catch {
    if (valid(s) && seq === secretGeneration) notice.value = "copyFailed";
  } finally {
    if (owns(s) && seq === secretGeneration) copying.value = false;
  }
}
async function discard() {
  if (!current() || copying.value || credentialWithheld.value) return;
  const s = capture(),
    l = lease("mcp-secret");
  clearSecret();
  notice.value = "cleared";
  await restore(l, "mcp-heading", s);
}
const draftAuthority = computed(() =>
  JSON.stringify([
    props.context.owner,
    props.context.session,
    props.context.identityVersion,
    owner.value,
  ]),
);
watch(
  [() => props.active, draftAuthority, () => props.context.configVersion],
  ([active, authority, version], [wasActive, oldAuthority, oldVersion]) => {
    const changedAuthority = authority !== oldAuthority;
    const changedContext = changedAuthority || version !== oldVersion;
    const changedScope = !!serviceFilter.value && changedContext;
    // This owner's completed lookup already fetched the whole inventory.
    // Drop the old service filter on a configuration-only change, then
    // re-observe that same authorized inventory under the new configuration.
    const renewSettledLookup =
      active &&
      wasActive &&
      changedScope &&
      !changedAuthority &&
      !props.blocked &&
      !props.state.writeBlocked &&
      !reading.value &&
      !busy.value &&
      !copying.value &&
      !secret.value &&
      !approval.canExecute &&
      !reduction.canExecute &&
      !approval.unknown &&
      !reduction.unknown &&
      list.value?.available === true &&
      list.value.configVersion === oldVersion;
    if (!active || changedScope) clearFilter();
    retirementReview.value = null;
    if (changedAuthority) retirementPending.value = false;
    if (changedContext) {
      // Matching labels need not identify the same service in a new scope.
      selected.value = [];
      ttl.value = "300";
      tried.value = false;
    }
    generation++;
    clearSecret();
    confirmed.value = null;
    sameScopeReview.value = null;
    approval.invalidate();
    reduction.invalidate();
    list.value = null;
    busy.value = false;
    reading.value = false;
    error.value = false;
    inventoryError.value = false;
    notice.value = "";
    emit("pending", false);
    // Never carry an assistant's service lookup into another grant scope.
    if (current() && !changedScope) void read();
    else if (renewSettledLookup) {
      const s = capture();
      // Parent props and state-read freshness can settle after this watcher.
      void nextTick(() => {
        if (valid(s) && !props.blocked && !props.state.writeBlocked)
          void read();
      });
    }
  },
  { flush: "sync" },
);
watch(
  () => props.blocked || props.state.writeBlocked,
  (value) => {
    if (value) {
      retirementReview.value = null;
      reviewGeneration++;
      sameScopeReview.value = null;
      approval.invalidate();
      reduction.invalidate();
      clearSecret();
    }
  },
  { flush: "sync" },
);
onMounted(() => {
  document.addEventListener("focusin", focusEvent);
  document.addEventListener("visibilitychange", recheckCredentialOnResume);
  window.addEventListener("focus", recheckCredentialOnResume);
  window.addEventListener("pageshow", recheckCredentialOnResume);
  void read();
});
onUnmounted(() => {
  alive = false;
  generation++;
  clearSecret();
  document.removeEventListener("focusin", focusEvent);
  document.removeEventListener("visibilitychange", recheckCredentialOnResume);
  window.removeEventListener("focus", recheckCredentialOnResume);
  window.removeEventListener("pageshow", recheckCredentialOnResume);
  emit("pending", false);
});
</script>
<template>
  <section
    class="surface"
    aria-labelledby="mcp-heading"
    :inert="!!assistantExternal"
  >
    <h2 id="mcp-heading" tabindex="-1">{{ copy.title }}</h2>
    <p data-orb-avoid>{{ copy.scope }}</p>
    <p class="muted" data-orb-avoid>{{ copy.availability }}</p>
    <p v-if="!owner">{{ copy.owner }}</p>
    <template v-else>
      <div class="actions">
        <button
          id="mcp-refresh"
          :disabled="!current() || busy || reading"
          @click="read"
        >
          {{ t("refresh") }}</button
        ><span v-if="reading" role="status">{{ copy.preparing }}</span>
      </div>
      <p v-if="error" class="danger" role="alert">{{ copy.failed }}</p>
      <p v-if="notice" role="status">
        {{ copy[notice === "noCredential" ? noCredentialNotice : notice] }}
      </p>
      <details
        v-if="confirmedAudit"
        id="mcp-confirmed-audit"
        :key="confirmedAudit.id"
      >
        <summary>{{ t("auditLog") }}</summary>
        <dl>
          <dt>{{ t("jobId") }}</dt>
          <dd class="technical-wrap">
            <code>{{ confirmedAudit.id }}</code>
          </dd>
          <dt>{{ t("action") }}</dt>
          <dd class="technical-wrap">
            <code>{{ confirmedAudit.operation }}</code>
          </dd>
          <dt>{{ copy.exact }}</dt>
          <dd class="technical-wrap">
            {{ confirmedAudit.mcpGrant.names.join(", ") }}
          </dd>
          <dt>{{ t("time") }}</dt>
          <dd>
            <time :datetime="confirmedAudit.at">{{
              date(confirmedAudit.at)
            }}</time>
          </dd>
        </dl>
      </details>
      <p v-if="retirementClosed" id="mcp-owner-off-closed" role="status">
        {{ copy.ownerOffClosed }}
      </p>
      <p
        v-else-if="retirementUncertain"
        id="mcp-owner-off-unknown"
        role="status"
      >
        {{ copy.ownerOffUnknown }}
      </p>
      <p
        v-else-if="scopedInventory && !scopedInventory.available"
        role="status"
      >
        {{ copy.unavailable }}
      </p>
      <button
        v-if="retirementAvailable && !retirementReview"
        id="mcp-owner-off"
        type="button"
        @click="reviewRetirement"
      >
        {{ copy.ownerOff }}
      </button>
      <section
        v-if="retirementReview && retirementAvailable"
        id="mcp-owner-off-review"
        aria-labelledby="mcp-owner-off-title"
        tabindex="-1"
      >
        <h3 id="mcp-owner-off-title">{{ copy.ownerOff }}</h3>
        <p>{{ copy.ownerOffReview }}</p>
        <div class="actions">
          <button
            id="mcp-owner-off-confirm"
            type="button"
            :onClick="retirementActions.confirm"
          >
            {{ copy.ownerOffConfirm }}
          </button>
          <button
            id="mcp-owner-off-cancel"
            type="button"
            :onClick="retirementActions.cancel"
          >
            {{ t("cancel") }}
          </button>
        </div>
      </section>
      <form
        v-if="scopedInventory?.available"
        novalidate
        @submit.prevent="preview()"
      >
        <fieldset
          :disabled="held || approval.canExecute || reduction.canExecute"
        >
          <legend>{{ copy.names }}</legend>
          <div
            id="mcp-services"
            tabindex="-1"
            :aria-invalid="tried && invalid"
            aria-describedby="mcp-rules mcp-validation"
          >
            <label v-for="name in names" :key="name"
              ><input
                type="checkbox"
                :checked="selected.includes(name)"
                @change="choose(name, $event)"
              />{{ name }}</label
            >
          </div>
          <label for="mcp-ttl">{{ copy.ttl }}</label
          ><input
            id="mcp-ttl"
            v-model="ttl"
            type="text"
            inputmode="numeric"
            maxlength="3"
            :aria-invalid="tried && invalid"
            aria-describedby="mcp-rules mcp-validation"
          />
          <p id="mcp-rules" data-orb-avoid>{{ copy.rules }}</p>
          <p
            id="mcp-validation"
            :class="tried && invalid ? 'danger' : 'muted'"
            :role="tried && invalid ? 'alert' : undefined"
          >
            {{ tried && invalid ? copy.invalid : "" }}
          </p>
          <button id="mcp-preview" class="primary">{{ copy.preview }}</button>
        </fieldset>
      </form>
      <ApprovalReview
        v-if="reviewer.canExecute"
        :key="renderedReview"
        review-id="mcp-review"
        :locale="locale"
        :busy="busy || blocked || state.writeBlocked"
        :uncertain="false"
        :expires="reviewer.review?.expires ?? reviewer.revokeGrant!.expires"
        :version="context.configVersion"
        :execute-label="reviewer.review ? copy.create : copy.revoke"
        :intent="reviewer.review ? undefined : 'danger'"
        :onExecute="reviewActions.execute"
        :onCancel="reviewActions.cancel"
      >
        <template #impact
          ><p data-orb-avoid>
            {{ reviewer.review ? copy.rules : copy.revokeReview }}
          </p></template
        >
        <template #diff
          ><dl>
            <dt>{{ copy.exact }}</dt>
            <dd class="technical-wrap">
              {{
                (reviewer.review?.names ?? reviewer.revokeGrant!.names).join(
                  ", ",
                )
              }}
            </dd>
            <template v-if="reviewer.review"
              ><dt>{{ copy.endpoint }}</dt>
              <dd class="technical-wrap">
                {{ reviewer.review.audience }}
              </dd>
              <dt>{{ copy.requestedLifetime }}</dt>
              <dd>{{ reviewer.review.ttlSeconds }}</dd></template
            >
            <template v-if="reviewer.revokeGrant">
              <dt>{{ copy.grantId }}</dt>
              <dd class="technical-wrap">
                <code>{{ reviewer.revokeGrant.id }}</code>
              </dd>
            </template>
            <dt>{{ copy.grantExpiry }}</dt>
            <dd>
              <time
                :datetime="
                  reviewer.review?.grantExpires ?? reviewer.revokeGrant!.expires
                "
                >{{
                  date(
                    reviewer.review?.grantExpires ??
                      reviewer.revokeGrant!.expires,
                  )
                }}</time
              >
            </dd>
          </dl></template
        >
      </ApprovalReview>
      <section
        v-if="approval.unknown || reduction.unknown"
        class="surface"
        aria-labelledby="mcp-unknown"
      >
        <h3 id="mcp-unknown">{{ copy.unconfirmed }}</h3>
        <p data-orb-avoid>{{ copy.unknown }}</p>
        <button
          v-if="approval.unknown"
          id="mcp-check"
          :disabled="!current() || busy || reading"
          @click="check(false)"
        >
          {{ copy.check }}</button
        ><button
          v-if="reduction.unknown"
          id="mcp-revoke-check"
          :disabled="!current() || busy || reading"
          @click="check(true)"
        >
          {{ copy.check }} · {{ copy.revoke }}
        </button>
        <p v-if="canEndTracking" data-orb-avoid>{{ copy.endHelp }}</p>
        <button
          v-if="canEndTracking"
          id="mcp-end-tracking"
          @click="endTracking"
        >
          {{ copy.endTracking }}
        </button>
      </section>
      <p
        v-if="history.length >= 63"
        id="mcp-history-limit"
        role="status"
        data-orb-avoid
      >
        {{ copy.historyLimit }}
      </p>
      <details v-if="history.length">
        <summary>{{ copy.unconfirmed }} ({{ history.length }})</summary>
        <ul>
          <li v-for="(record, index) in history" :key="index">
            <code>{{
              record.operation === "mcp.grant.create"
                ? record.plan.id
                : record.grant.id
            }}</code>
            · {{ copy.unconfirmed }}
          </li>
        </ul>
      </details>
      <section
        v-if="secret && !credentialWithheld"
        id="mcp-secret"
        class="surface"
        aria-labelledby="mcp-credential"
      >
        <h3 id="mcp-credential" tabindex="-1">{{ copy.credential }}</h3>
        <p data-orb-avoid>{{ copy.secretHelp }}</p>
        <dl id="mcp-credential-scope" class="diff">
          <dt>{{ copy.grantId }}</dt>
          <dd class="technical-wrap">
            <code>{{ secret.grantId }}</code>
          </dd>
          <dt>{{ copy.exact }}</dt>
          <dd class="technical-wrap">{{ secret.names.join(", ") }}</dd>
          <dt>{{ copy.grantExpiry }}</dt>
          <dd>
            <time :datetime="secret.expires">{{ date(secret.expires) }}</time>
          </dd>
        </dl>
        <pre class="evidence">{{ secret.serialized }}</pre>
        <p>{{ copy.connect }}</p>
        <div class="actions">
          <button
            id="mcp-copy"
            :disabled="copying || !current()"
            :onClick="credentialActions.copy"
          >
            {{ copy.copy }}</button
          ><button
            id="mcp-clear"
            :disabled="copying || !current()"
            :onClick="credentialActions.discard"
          >
            {{ copy.discard }}
          </button>
        </div>
      </section>
      <h3 id="mcp-service-grants" tabindex="-1">{{ copy.list }}</h3>
      <div v-if="serviceFilter && current()" class="actions">
        <strong>{{ serviceFilter }}</strong>
        <button
          id="mcp-grants-clear-service"
          type="button"
          :disabled="reading || busy"
          @click="clearFilter"
        >
          {{ copy.allGrants }}
        </button>
      </div>
      <p v-if="observedService && list" role="status">
        {{ copy.activeAtObservation }} ·
        <time :datetime="list.observedAt">{{ date(list.observedAt) }}</time>
        <span v-if="!inventory.length" id="mcp-grants-empty-service">
          {{ copy.noneForService }}
        </span>
        <span v-else>{{ copy.wholeGrant }}</span>
      </p>
      <p v-else-if="serviceFilter && !reading && !inventoryError" role="status">
        {{ copy.notCurrent }}
      </p>
      <details
        v-if="
          list?.available &&
          list.configVersion === context.configVersion &&
          !reading &&
          current()
        "
        id="mcp-inventory-observation"
      >
        <summary>{{ copy.inventoryObservation }}</summary>
        <dl>
          <dt>{{ copy.processId }}</dt>
          <dd class="technical-wrap">
            <code>{{ list.processId }}</code>
          </dd>
          <dt>{{ t("version") }}</dt>
          <dd>{{ list.configVersion }}</dd>
          <dt>{{ t("time") }}</dt>
          <dd>
            <time :datetime="list.observedAt">{{ date(list.observedAt) }}</time>
          </dd>
        </dl>
      </details>
      <p
        v-if="
          !serviceFilter &&
          list &&
          !scopedInventory &&
          current() &&
          !reading &&
          !inventoryError
        "
        role="status"
      >
        {{ copy.notCurrent }}
      </p>
      <p v-if="inventoryError" class="danger" role="alert">
        {{ copy.inventoryFailed }}
      </p>
      <p
        v-if="
          !serviceFilter && scopedInventory && !scopedInventory.items.length
        "
      >
        {{ copy.empty }}
      </p>
      <div v-if="inventory.length" class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ copy.names }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ copy.grantExpiry }}</th>
              <th>{{ t("action") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in rows.rows" :key="item.id">
              <td class="technical-wrap">
                {{ item.names.join(", ") }}<br /><small>{{ item.id }}</small>
              </td>
              <td>
                <template v-if="item.status === 'active' && list">
                  {{ copy.activeAtObservation }}<br />
                  <small>
                    <time :datetime="list.observedAt">{{
                      date(list.observedAt)
                    }}</time>
                  </small>
                </template>
                <template v-else>{{ copy[item.status] }}</template>
              </td>
              <td>{{ date(item.expires) }}</td>
              <td>
                <button
                  :id="'mcp-revoke-' + item.id"
                  :disabled="!canRevoke(item)"
                  @click="prepareRevoke(item)"
                >
                  {{ copy.revoke }}
                </button>
                <button
                  v-if="sameScopeAvailable(item)"
                  :id="'mcp-review-same-' + item.id"
                  :disabled="held || reviewer.canExecute"
                  @click="preview(item)"
                >
                  {{ copy.sameScopeReview }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <nav
        v-if="inventory.length > 10"
        class="inventory-pagination"
        :aria-label="copy.list"
      >
        <button :disabled="rows.page <= 1" @click="page--">
          {{ t("layoutPrevious") }}</button
        ><span>{{ rows.page }} / {{ rows.pages }}</span
        ><button :disabled="rows.page >= rows.pages" @click="page++">
          {{ t("layoutNext") }}
        </button>
      </nav>
    </template>
    <Teleport :to="assistantTarget ?? null" :disabled="!assistantExternal">
      <ExternalMCPPanel
        ref="externalPanel"
        :assistant-mode="assistantExternal"
        :active="active && owner"
        :blocked="
          blocked || busy || !!secret || approval.unknown || reduction.unknown
        "
        :locale="locale"
        :context="context"
        :current="props.current"
      />
    </Teleport>
  </section>
</template>
