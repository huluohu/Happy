<script setup lang="ts">
import { ref, computed, watch, onMounted, onUnmounted, nextTick } from "vue";
import type { Terminal as TerminalRenderer } from "@xterm/xterm";
import ApprovalReview from "./ApprovalReview.vue";
import type { Locale } from "./preferences";
import { terminalMessages } from "./terminal-locales";
import {
  decodeTerminalStatus,
  decodeTerminalReview,
  decodeTerminalTicket,
  decodeTerminalJob,
  terminalEvidence,
  mergeTerminalRecovery,
  terminalReceiptJob,
  pinTerminalEvidence,
  terminalEvidenceSame,
  decodeTerminalEvidence,
  type TerminalEvidence,
  type TerminalJob,
  sameTerminalContext,
  type TerminalStatus,
  type TerminalReview,
  type TerminalRecovery,
  type TerminalContext,
  type TerminalTransport,
} from "./terminal-model";
import { TerminalConnection } from "./terminal-socket";
const props = defineProps<{
  locale: Locale;
  theme?: string;
  active: boolean;
  blocked: boolean;
  context: TerminalContext;
  currentContext: () => TerminalContext | null;
  connectionContext?: () => TerminalContext | null;
  transport: TerminalTransport;
  recovery: TerminalRecovery | null;
}>();
const emit = defineEmits<{
  recovery: [TerminalRecovery];
  settled: [TerminalEvidence, TerminalJob];
  unauthorized: [];
  refresh: [];
  "mutation-state": [boolean, boolean, boolean];
}>();
const t = (key: keyof typeof terminalMessages.en) =>
  terminalMessages[props.locale][key];
const status = ref<TerminalStatus | null>(null),
  review = ref<TerminalReview | null>(null),
  evidence = ref<TerminalEvidence[]>([]),
  recoveryInvalid = ref(false),
  busy = ref(false),
  message = ref<"failed" | "invalid" | "ready" | "closed" | null>(null),
  selected = ref(""),
  rows = ref(24),
  cols = ref(80),
  host = ref<HTMLElement | null>(null),
  profileInput = ref<HTMLSelectElement | null>(null),
  rowsInput = ref<HTMLInputElement | null>(null),
  colsInput = ref<HTMLInputElement | null>(null);
let alive = true,
  epoch = 0,
  controller: AbortController | null = null,
  connection: TerminalConnection | null = null,
  terminal: TerminalRenderer | null = null,
  reviewContext: TerminalContext | null = null;
const pending = computed(
  () =>
    evidence.value.find((e) => e.ownerStamp === props.context.ownerStamp) ??
    null,
);
function mergeRecovery(value: unknown) {
  if (value === null) return;
  try {
    evidence.value = mergeTerminalRecovery(evidence.value, value);
  } catch {
    recoveryInvalid.value = true;
  }
}
mergeRecovery(props.recovery);
const connected = ref(false),
  established = ref(false),
  connectionScope = ref<TerminalContext | null>(null);
const canAct = computed(
  () =>
    props.active &&
    !props.blocked &&
    !busy.value &&
    !pending.value &&
    !recoveryInvalid.value &&
    live(snapshot()),
);
const dimensions = computed(
  () =>
    Number.isInteger(rows.value) &&
    rows.value >= 2 &&
    rows.value <= 300 &&
    Number.isInteger(cols.value) &&
    cols.value >= 2 &&
    cols.value <= 500,
);
function snapshot() {
  return { ...props.context };
}
function live(context: TerminalContext) {
  const value = props.currentContext();
  return value !== null && sameTerminalContext(value, context);
}
function runtimeAuthority(context: TerminalContext) {
  const value = props.connectionContext
    ? props.connectionContext()
    : props.currentContext();
  return (
    alive &&
    props.active &&
    !props.blocked &&
    sameTerminalContext(context, props.context) &&
    value !== null &&
    sameTerminalContext(context, value)
  );
}
function runtimeLive() {
  const scope = connectionScope.value;
  return (
    scope !== null &&
    (established.value
      ? runtimeAuthority(scope)
      : alive &&
        props.active &&
        !props.blocked &&
        sameTerminalContext(scope, props.context) &&
        live(scope))
  );
}
function contextKey(value: TerminalContext | null) {
  return value === null
    ? ""
    : JSON.stringify([
        value.sessionStamp,
        value.ownerStamp,
        value.identityVersion,
        value.configVersion,
      ]);
}
function current(context: TerminalContext, id: number) {
  return (
    alive &&
    props.active &&
    id === epoch &&
    sameTerminalContext(context, props.context) &&
    live(context)
  );
}
function disconnectAndClear() {
  epoch++;
  controller?.abort();
  busy.value = false;
  disconnect();
}
function disconnect() {
  connectionScope.value = null;
  established.value = false;
  connected.value = false;
  const active = connection;
  connection = null;
  active?.close();
  terminal?.dispose();
  terminal = null;
  if (host.value) host.value.textContent = "";
}
function invalidate() {
  epoch++;
  controller?.abort();
  controller = null;
  busy.value = false;
  review.value = null;
  reviewContext = null;
  status.value = null;
  selected.value = "";
  message.value = null;
  disconnect();
}
function begin(clearMessage = true) {
  controller?.abort();
  controller = new AbortController();
  busy.value = true;
  if (clearMessage) message.value = null;
  return { context: snapshot(), id: ++epoch, signal: controller.signal };
}
function failure(error: unknown) {
  if (
    error &&
    typeof error === "object" &&
    "code" in error &&
    error.code === "unauthorized"
  )
    emit("unauthorized");
  else message.value = "failed";
}
async function refresh() {
  if (!props.active || busy.value || !live(snapshot())) return;
  const run = begin(false);
  try {
    const value = decodeTerminalStatus(
      await props.transport("status", {}, run.context, run.signal),
    );
    if (current(run.context, run.id)) {
      status.value = value;
      if (!value.profiles.some((p) => p.name === selected.value))
        selected.value = value.profiles[0]?.name ?? "";
    }
  } catch (e) {
    if (current(run.context, run.id)) failure(e);
  } finally {
    if (current(run.context, run.id)) busy.value = false;
  }
}
async function prepare(sessionId = "") {
  if (!canAct.value || !live(snapshot()) || !status.value?.available) return;
  if (
    !sessionId &&
    (!dimensions.value ||
      !status.value.profiles.some((p) => p.name === selected.value))
  ) {
    message.value = "invalid";
    await nextTick();
    if (!selected.value) profileInput.value?.focus();
    else if (
      rows.value < 2 ||
      rows.value > 300 ||
      !Number.isInteger(rows.value)
    )
      rowsInput.value?.focus();
    else colsInput.value?.focus();
    return;
  }
  const draft = {
    operation: sessionId ? "terminal.stop" : "terminal.start",
    profile: sessionId ? "" : selected.value,
    sessionId,
    version: status.value.version,
    rows: sessionId ? 0 : rows.value,
    cols: sessionId ? 0 : cols.value,
  };
  const expected = sessionId
    ? status.value.sessions.find((s) => s.id === sessionId)
    : status.value.profiles.find((p) => p.name === selected.value);
  if (!expected) return;
  const run = begin();
  try {
    const value = decodeTerminalReview(
      await props.transport("preview", draft, run.context, run.signal),
    );
    if (!current(run.context, run.id)) return;
    if (
      value.operation !== draft.operation ||
      value.version !== draft.version ||
      value.configVersion !== run.context.configVersion ||
      value.identityVersion !== run.context.identityVersion ||
      value.rows !== draft.rows ||
      value.cols !== draft.cols ||
      value.profile.name !== expected.name ||
      value.profile.programSHA256 !== expected.programSHA256 ||
      value.profile.binding !== expected.binding ||
      (sessionId && value.sessionId !== sessionId)
    )
      throw new Error("terminal_response_invalid");
    review.value = value;
    reviewContext = run.context;
    await nextTick();
    if (current(run.context, run.id))
      document.getElementById("terminal-review")?.focus();
  } catch (e) {
    if (current(run.context, run.id)) failure(e);
  } finally {
    if (current(run.context, run.id)) busy.value = false;
  }
}
async function cancelReview() {
  if (
    !canAct.value ||
    !live(snapshot()) ||
    !review.value ||
    !reviewContext ||
    !sameTerminalContext(reviewContext, props.context)
  )
    return;
  const value = review.value,
    run = begin();
  try {
    await props.transport(
      "cancel",
      { planId: value.id },
      run.context,
      run.signal,
    );
    if (current(run.context, run.id)) {
      review.value = null;
      reviewContext = null;
    }
  } catch (e) {
    if (current(run.context, run.id)) failure(e);
  } finally {
    if (current(run.context, run.id)) {
      busy.value = false;
      await nextTick();
      if (current(run.context, run.id) && !review.value)
        profileInput.value?.focus();
    }
  }
}
function publishEvidence() {
  emit("recovery", { receipts: evidence.value.map(decodeTerminalEvidence) });
}
function retain(value: TerminalEvidence) {
  evidence.value = mergeTerminalRecovery(evidence.value, { receipts: [value] });
  publishEvidence();
}
async function readOriginal(
  value: TerminalEvidence,
  run: ReturnType<typeof begin>,
) {
  if (
    value.ownerStamp !== run.context.ownerStamp ||
    value.identityVersion > run.context.identityVersion ||
    !current(run.context, run.id)
  )
    throw new Error("terminal_receipt_context_invalid");
  const job = terminalReceiptJob(
    await props.transport(
      "receipt",
      { planId: value.planId, digest: value.digest },
      run.context,
      run.signal,
    ),
    value,
  );
  if (!current(run.context, run.id)) return;
  const pinned = pinTerminalEvidence(value, job);
  retain(pinned);
  if (job.status !== "succeeded" && job.status !== "failed") return;
  // Only a fresh dedicated original receipt can discharge this one tuple.
  emit("settled", pinned, job);
  evidence.value = evidence.value.filter(
    (e) => !terminalEvidenceSame(e, pinned),
  );
  publishEvidence();
  review.value = null;
  reviewContext = null;
  if (job.status === "failed") message.value = "failed";
  emit("refresh");
}
async function execute() {
  if (
    !canAct.value ||
    !live(snapshot()) ||
    !review.value ||
    !reviewContext ||
    !sameTerminalContext(reviewContext, props.context) ||
    Date.parse(review.value.expires) <= Date.now()
  )
    return;
  const value = decodeTerminalReview(review.value),
    key = "k-" + crypto.randomUUID().replaceAll("-", "");
  if (!/^k-[a-f0-9]{32}$/.test(key)) {
    message.value = "failed";
    return;
  }
  const run = begin(),
    original = terminalEvidence(value, run.context);
  let dispatched = false;
  const onDispatch = () => {
    if (dispatched || !current(run.context, run.id) || props.blocked)
      throw new Error("terminal_dispatch_superseded");
    dispatched = true;
    retain(original);
  };
  try {
    const job = decodeTerminalJob(
      await props.transport(
        "execute",
        { planId: value.id, digest: value.digest, key, confirm: true },
        run.context,
        run.signal,
        onDispatch,
      ),
      value,
    );
    if (!current(run.context, run.id)) return;
    // A strictly matching response is itself server evidence, including adapters
    // without a dispatch callback. Never infer dispatch from a thrown error.
    const pinned = pinTerminalEvidence(original, job);
    retain(pinned);
    await readOriginal(pinned, run);
  } catch (e) {
    if (current(run.context, run.id)) failure(e);
  } finally {
    if (current(run.context, run.id)) {
      busy.value = false;
      await refresh();
    }
  }
}
async function verify() {
  const value = pending.value;
  if (
    !props.active ||
    busy.value ||
    !value ||
    !live(snapshot()) ||
    value.ownerStamp !== props.context.ownerStamp
  )
    return;
  const run = begin();
  try {
    await readOriginal(decodeTerminalEvidence(value), run);
  } catch (e) {
    if (current(run.context, run.id)) failure(e);
  } finally {
    if (current(run.context, run.id)) {
      busy.value = false;
      await refresh();
    }
  }
}
async function connect(sessionId: string) {
  if (
    !canAct.value ||
    !live(snapshot()) ||
    !status.value?.sessions.some(
      (s) => s.id === sessionId && s.runtime === "ready",
    )
  )
    return;
  disconnect();
  const run = begin();
  try {
    const { Terminal } = await import("./terminal-renderer");
    if (
      !current(run.context, run.id) ||
      props.blocked ||
      pending.value ||
      recoveryInvalid.value ||
      !status.value?.sessions.some(
        (s) => s.id === sessionId && s.runtime === "ready",
      )
    )
      return;
    const ticket = decodeTerminalTicket(
      await props.transport("ticket", { sessionId }, run.context, run.signal),
    );
    if (!current(run.context, run.id)) return;
    if (
      ticket.sessionId !== sessionId ||
      Date.parse(ticket.expires) <= Date.now()
    )
      throw new Error("terminal_ticket_invalid");
    await nextTick();
    if (!host.value || !current(run.context, run.id)) return;
    const style = getComputedStyle(host.value);
    const instance = new Terminal({
      rows: rows.value,
      cols: cols.value,
      scrollback: 0,
      screenReaderMode: true,
      disableStdin: true,
      convertEol: false,
      allowProposedApi: false,
      linkHandler: { activate: () => {}, hover: () => {}, leave: () => {} },
      logger: {
        trace: () => {},
        debug: () => {},
        info: () => {},
        warn: () => {},
        error: () => {},
      },
      theme: {
        background:
          style.getPropertyValue("--surface").trim() || style.backgroundColor,
        foreground: style.getPropertyValue("--text").trim() || style.color,
      },
    });
    terminal = instance;
    instance.parser.registerOscHandler(52, () => true);
    instance.parser.registerOscHandler(8, () => true);
    instance.open(host.value);
    const liveContext = { ...run.context };
    connectionScope.value = liveContext;
    established.value = false;
    let connectionEstablished = false;
    connection = new TerminalConnection(
      location.origin,
      ticket,
      {
        write: (data, done) => instance.write(data, done),
        dispose: () => {
          instance.dispose();
          if (host.value) host.value.textContent = "";
        },
      },
      () =>
        connectionEstablished
          ? runtimeAuthority(liveContext)
          : alive &&
            props.active &&
            !props.blocked &&
            sameTerminalContext(liveContext, props.context) &&
            live(liveContext),
      () => {
        connection = null;
        connectionScope.value = null;
        established.value = false;
        connected.value = false;
        terminal = null;
        if (alive) message.value = "closed";
      },
      undefined,
      () => {
        if (
          alive &&
          props.active &&
          !props.blocked &&
          sameTerminalContext(liveContext, props.context) &&
          live(liveContext)
        ) {
          connectionEstablished = true;
          established.value = true;
          if (!runtimeLive()) throw new Error("terminal_connection_superseded");
          connected.value = true;
          instance.options.disableStdin = false;
          message.value = "ready";
        } else {
          throw new Error("terminal_connection_superseded");
        }
      },
    );
    ticket.token = "";
    const attached = connection;
    instance.onData((data) => {
      if (
        attached !== connection ||
        !alive ||
        !props.active ||
        props.blocked ||
        !runtimeLive()
      )
        return;
      if (!attached.input(data)) message.value = "failed";
    });
    instance.focus();
  } catch (e) {
    if (current(run.context, run.id)) {
      disconnect();
      failure(e);
    }
  } finally {
    if (current(run.context, run.id)) busy.value = false;
  }
}
function resize() {
  if (!dimensions.value || !connected.value || !runtimeLive() || !connection)
    return;
  if (connection.resize(rows.value, cols.value))
    terminal?.resize(cols.value, rows.value);
}
// Private inventory belongs to the full authority, even without a connection.
// Do not collapse this key through freshness: reading may outlive an owner change.
watch(
  () =>
    JSON.stringify([
      props.active,
      props.blocked,
      contextKey(props.context),
      contextKey(
        props.connectionContext
          ? props.connectionContext()
          : props.currentContext(),
      ),
    ]),
  () => invalidate(),
  { flush: "sync" },
);
const freshAuthorityKey = computed(() => {
  const value = props.currentContext();
  return props.active &&
    !props.blocked &&
    value !== null &&
    sameTerminalContext(value, props.context)
    ? contextKey(value)
    : "";
});
watch(
  freshAuthorityKey,
  () => {
    epoch++;
    controller?.abort();
    controller = null;
    busy.value = false;
    if (
      !runtimeAuthority(snapshot()) ||
      (reviewContext !== null &&
        !sameTerminalContext(reviewContext, props.context))
    ) {
      review.value = null;
      reviewContext = null;
      status.value = null;
      selected.value = "";
    }
    if (freshAuthorityKey.value) void refresh();
  },
  { flush: "sync" },
);
watch(
  () =>
    runtimeLive()
      ? contextKey(connectionScope.value) +
        (established.value ? ":established" : ":pending")
      : "",
  (key) => {
    if (!key && connectionScope.value !== null) disconnect();
  },
  { flush: "sync" },
);
watch(
  () => props.recovery,
  (value) => {
    mergeRecovery(value);
  },
);
watch(
  () => [busy.value, !!pending.value || recoveryInvalid.value, !!review.value],
  () =>
    emit(
      "mutation-state",
      busy.value,
      !!pending.value || recoveryInvalid.value,
      !!review.value,
    ),
);
watch(
  () => [selected.value, rows.value, cols.value],
  () => {
    if (!pending.value) {
      epoch++;
      controller?.abort();
      busy.value = false;
      review.value = null;
      reviewContext = null;
    }
  },
  { flush: "sync" },
);
watch(
  () => props.theme,
  async () => {
    await nextTick();
    if (terminal && host.value) {
      const style = getComputedStyle(host.value);
      terminal.options.theme = {
        background:
          style.getPropertyValue("--surface").trim() || style.backgroundColor,
        foreground: style.getPropertyValue("--text").trim() || style.color,
      };
    }
  },
);
onMounted(() => {
  if (props.active) void refresh();
});
onUnmounted(() => {
  alive = false;
  invalidate();
});
</script>
<template>
  <section class="surface terminal-management" :aria-label="t('title')">
    <h2>{{ t("title") }}</h2>
    <p>{{ t("boundary") }}</p>
    <p role="status">{{ busy ? t("loading") : message ? t(message) : "" }}</p>
    <p v-if="status && !status.available" class="muted">{{ t("disabled") }}</p>
    <button :disabled="busy || !active || !live(context)" @click="refresh">
      {{ t("refresh") }}
    </button>
    <p v-if="pending || recoveryInvalid" class="danger" role="alert">
      {{ t("unknown") }}
      <button
        :disabled="
          busy ||
          !active ||
          !live(context) ||
          !pending ||
          pending.ownerStamp !== context.ownerStamp
        "
        @click="verify"
      >
        {{ t("verify") }}
      </button>
    </p>
    <form
      id="terminal-form"
      v-if="status?.available"
      novalidate
      @submit.prevent="prepare()"
    >
      <label for="terminal-profile">{{ t("profile") }}</label
      ><select
        id="terminal-profile"
        ref="profileInput"
        v-model="selected"
        :disabled="!canAct"
      >
        <option v-for="p in status.profiles" :key="p.name" :value="p.name">
          {{ p.name }}
        </option>
      </select>
      <label for="terminal-rows">{{ t("rows") }}</label
      ><input
        id="terminal-rows"
        ref="rowsInput"
        v-model.number="rows"
        type="number"
        min="2"
        max="300"
        :disabled="!canAct"
        :aria-invalid="message === 'invalid' && !dimensions"
        aria-describedby="terminal-dimensions-help"
      />
      <label for="terminal-cols">{{ t("cols") }}</label
      ><input
        id="terminal-cols"
        ref="colsInput"
        v-model.number="cols"
        type="number"
        min="2"
        max="500"
        :disabled="!canAct"
        :aria-invalid="message === 'invalid' && !dimensions"
        aria-describedby="terminal-dimensions-help"
      />
      <p id="terminal-dimensions-help" class="muted">{{ t("invalid") }}</p>
      <div class="actions">
        <button class="primary" :disabled="!canAct || status.remaining === 0">
          {{ t("prepare") }}</button
        ><button
          type="button"
          :disabled="!dimensions || !connected || !runtimeLive()"
          @click="resize"
        >
          {{ t("resize") }}
        </button>
      </div>
      <p>{{ t("remaining") }}: {{ status.remaining }}</p>
    </form>
    <ApprovalReview
      v-if="review"
      :locale="locale"
      :busy="busy || blocked || !live(context)"
      :uncertain="!!pending || recoveryInvalid"
      :expires="review.expires"
      :version="review.configVersion"
      :identity-version="review.identityVersion"
      review-id="terminal-review"
      @execute="execute"
      @cancel="cancelReview"
      ><template #impact
        ><p>{{ t("impact") }}</p></template
      ><template #diff
        ><p>{{ t("approve") }}: {{ review.profile.name }}</p>
        <code>{{ review.profile.programSHA256 }}</code>
        <p>
          <code>{{ review.profile.binding }}</code>
        </p>
        <p>{{ review.operation }} · {{ review.sessionId }}</p></template
      ></ApprovalReview
    >
    <p v-if="status?.sessions.length === 0">{{ t("empty") }}</p>
    <ul v-if="status">
      <li v-for="s in status.sessions" :key="s.id">
        <code>{{ s.name }} · {{ s.id.slice(0, 12) }} · {{ s.runtime }}</code>
        <div class="actions">
          <button
            :disabled="!canAct || s.runtime !== 'ready'"
            @click="connect(s.id)"
          >
            {{ t("connect") }}</button
          ><button
            :disabled="!canAct || s.runtime !== 'ready'"
            @click="prepare(s.id)"
          >
            {{ t("stop") }}
          </button>
        </div>
      </li>
    </ul>
    <button :disabled="!active" @click="disconnectAndClear">
      {{ t("disconnect") }}
    </button>
    <div ref="host" class="terminal-output" :aria-label="t('output')" />
  </section>
</template>
<style scoped>
.terminal-output {
  min-height: 12rem;
  max-width: 100%;
  overflow: auto;
  scrollbar-gutter: stable;
}
.terminal-management code {
  overflow-wrap: anywhere;
}
.terminal-management form {
  display: grid;
  gap: 8px;
}
</style>
