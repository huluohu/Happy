<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from "vue";
import {
  api,
  APIError,
  type Job,
  type Plan,
  type Spec,
  type State,
} from "./api";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
import { observationHistoryPage } from "./job-history-model";
import ObservationHistoryControls from "./ObservationHistoryControls.vue";
import { PreviewGate } from "./request-gate";
import { resolveOutcome } from "./outcome";
import {
  fixturePayload,
  fixtureOutcome,
  pendingFixtureJobs,
} from "./ddns-model";
import ConfigurationReview from "./ConfigurationReview.vue";
import DDNSReadCheck from "./DDNSReadCheck.vue";
import { decodeCloudflareDNSSpec } from "./cloudflare-dns-model";
import {
  cloudflareDNSReadOnly,
  checkFinderCopy,
} from "./cloudflare-dns-locales";
const props = defineProps<{
  state: State;
  locale: Locale;
  blocked: boolean;
  currentState?: () => State | null;
}>();
const emit = defineEmits<{
  refresh: [];
  unauthorized: [];
  receipt: [id: string];
  "mutation-state": [pending: boolean, unknown: boolean, awaiting: boolean];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const draft = reactive({
  name: "",
  initiallyEnabled: true,
  endpoint: "127.0.0.1:16674",
  domain: "",
  ipv4: "",
  ipv6: "",
  ttl: 300,
});
const editingFixture = ref<{ name: string; inputs: string }>();
const fixtureInputs = (c: NonNullable<Spec["ddns"]>) =>
  JSON.stringify([c.provider, c.endpoint, c.domain, c.ipv4, c.ipv6, c.ttl]);
function fixtureReceiptKey(job: Job) {
  if (
    job.operation !== "ddns.fixture_sync" ||
    !job.service ||
    !/^[0-9a-f]{48}$/.test(job.id) ||
    !/^[0-9a-f]{48}$/.test(job.planId) ||
    !/^[0-9a-f]{64}$/.test(job.digest) ||
    !Number.isSafeInteger(job.version) ||
    job.version < 0
  )
    return "";
  return JSON.stringify([
    job.id,
    job.planId,
    job.operation,
    job.service,
    job.digest,
    job.version,
  ]);
}
const verifiedFixtures = reactive(
  new Map<
    string,
    {
      status: "succeeded" | "failed";
      code?: string;
    }
  >(),
);
const fixtureJobs = computed(() =>
  props.state.jobs.map((job) => {
    if (fixtureOutcome(job) !== "unknown") return job;
    const receipt = verifiedFixtures.get(fixtureReceiptKey(job));
    return receipt ? { ...job, ...receipt } : job;
  }),
);
const configs = computed(() =>
  props.state.services.filter(
    (s) =>
      s.kind === "ddns" &&
      s.ddns?.provider === "fixture-v1" &&
      !Object.hasOwn(s, "cloudflareDNS"),
  ),
);
const cloudflareConfigs = computed(() =>
  props.state.services.filter(
    (s) => s.kind === "ddns" && Object.hasOwn(s, "cloudflareDNS"),
  ),
);
// The gateway has one console review and one timer, not one per row.
// Consult live state even when two buttons fire before the next DOM update.
const occupiedChecks = reactive(new Set<string>());
function checkState(name: string, occupied: boolean) {
  if (occupied) occupiedChecks.add(name);
  else occupiedChecks.delete(name);
}
function otherCheck(name: string) {
  return [...occupiedChecks].find((service) => service !== name);
}
const cloudflareText = computed(() => cloudflareDNSReadOnly[props.locale]);
const finderCopy = computed(() => checkFinderCopy[props.locale]);
const checkRows = ref<InstanceType<typeof DDNSReadCheck>[]>([]);
const checking = ref(false),
  offset = ref(0),
  found = ref(""),
  incomplete = ref(false),
  exhausted = ref(false),
  finderEpoch = ref(0);
let scan: AbortController | null = null;
function cancelFinder() {
  scan?.abort();
  scan = null;
  checking.value = false;
  offset.value = 0;
  incomplete.value = false;
  found.value = "";
  exhausted.value = false;
  finderEpoch.value++;
}
// The one-shot queue lives on the gateway. Capture only the displayed
// catalog and operator binding; each explicit click reads at most eight
// local statuses, and no cancellation key or address leaves the child.
function checkCatalog(s: State | null) {
  if (
    !s ||
    s.canManageAccounts !== true ||
    s.writeBlocked !== false ||
    ![35, 36].includes(s.schema) ||
    !Number.isSafeInteger(s.identityVersion) ||
    !/^[a-f0-9]{64}$/.test(s.sessionStamp ?? "") ||
    !/^[a-f0-9]{64}$/.test(s.ownerStamp ?? "") ||
    s.services.length > 128
  )
    return null;
  const rows = s.services.filter(
    (x) => x.enabled && x.kind === "ddns" && x.cloudflareDNS,
  );
  if (rows.length < 2) return null;
  try {
    const snapshot = JSON.stringify(rows);
    const names = JSON.parse(snapshot).map(
      (row: unknown) => decodeCloudflareDNSSpec(row).name,
    ) as string[];
    if (
      new Set(names).size !== names.length ||
      new Set(s.services.map((row) => row.name)).size !== s.services.length
    )
      return null;
    return {
      names,
      key: JSON.stringify([
        s.ownerStamp,
        s.sessionStamp,
        s.identityVersion,
        s.version,
        s.appliedVersion,
        snapshot,
      ]),
    };
  } catch {
    return null;
  }
}
const lookupCatalog = computed(() => {
  if (props.blocked || occupiedChecks.size || !props.currentState) return null;
  const shown = checkCatalog(props.state);
  return shown && shown.key === checkCatalog(props.currentState())?.key
    ? shown
    : null;
});
watch(() => lookupCatalog.value?.key, cancelFinder, { flush: "sync" });
const findChecks = computed(() => {
  const epoch = finderEpoch.value;
  return async () => {
    const catalog = lookupCatalog.value;
    if (!alive || !catalog || scan || epoch !== finderEpoch.value) return;
    const request = new AbortController();
    const current = () =>
      alive &&
      scan === request &&
      epoch === finderEpoch.value &&
      lookupCatalog.value?.key === catalog.key &&
      checkCatalog(props.currentState?.() ?? null)?.key === catalog.key;
    scan = request;
    checking.value = true;
    exhausted.value = false;
    found.value = "";
    if (!offset.value) incomplete.value = false;
    const start = offset.value,
      stop = Math.min(start + 8, catalog.names.length);
    try {
      for (let i = start; i < stop; i++) {
        if (!current()) return;
        const name = catalog.names[i]!;
        const row = checkRows.value.find((item) => item.checkName() === name);
        try {
          if (!row) throw Error("missing row");
          const active = await row.locate(request.signal);
          if (!current()) return;
          if (active) {
            found.value = name;
            offset.value = 0;
            return;
          }
        } catch (e) {
          if (!current()) return;
          incomplete.value = true;
          if (e instanceof APIError && e.code === "unauthorized") {
            cancelFinder();
            emit("unauthorized");
            return;
          }
        }
      }
      if (current()) {
        offset.value = stop === catalog.names.length ? 0 : stop;
        exhausted.value = !offset.value;
      }
    } finally {
      if (scan === request) {
        if (!current()) cancelFinder();
        else {
          scan = null;
          checking.value = false;
        }
      }
    }
  };
});
const historyService = ref(""),
  historyPage = ref(1);
const history = computed(() =>
  observationHistoryPage(
    fixtureJobs.value,
    "ddns.fixture_sync",
    historyService.value,
    historyPage.value,
  ),
);
watch(
  historyService,
  () => {
    historyPage.value = 1;
  },
  { flush: "sync" },
);
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
  ],
  () => {
    historyService.value = "";
    historyPage.value = 1;
  },
  { flush: "sync" },
);
const pending = computed(() => pendingFixtureJobs(fixtureJobs.value));
const busy = ref(false),
  plan = ref<Plan | null>(null),
  uncertain = ref(""),
  error = ref(""),
  notice = ref("");
const gate = new PreviewGate();
let alive = true,
  key = "",
  rowReview: (() => boolean) | undefined;
const held = computed(
  () =>
    props.blocked ||
    busy.value ||
    !!uncertain.value ||
    props.state.writeBlocked ||
    props.state.canWrite !== true ||
    pending.value.length > 0,
);
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : "ddns_request_failed",
  ),
);
function report(e: unknown) {
  error.value = e instanceof APIError ? e.code : "ddns_request_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function invalidate() {
  gate.invalidate();
  if (!uncertain.value) {
    plan.value = null;
    rowReview = undefined;
  }
}
watch(draft, invalidate, { deep: true });
watch(
  [() => props.state.version, () => props.state.identityVersion],
  invalidate,
);
watch(
  [busy, uncertain, plan, pending],
  () =>
    emit(
      "mutation-state",
      busy.value,
      !!uncertain.value || pending.value.length > 0,
      !!plan.value,
    ),
  { immediate: true },
);
watch(fixtureJobs, () => {
  if (!uncertain.value) return;
  const status = resolveOutcome(uncertain.value, fixtureJobs.value);
  if (status !== "unknown") {
    uncertain.value = "";
    plan.value = null;
    notice.value = status;
    emit("receipt", "");
  }
});
// A read matching the visible draft can advance its baseline after a save.
// A different refresh must not silently replace the fields being edited.
watch(
  () => props.state.services,
  (services) => {
    const edited = editingFixture.value;
    if (!edited || draft.name !== edited.name) return;
    const live = services.find(
      (row) => row.name === edited.name && row.kind === "ddns",
    );
    if (
      live?.ddns &&
      !Object.hasOwn(live, "cloudflareDNS") &&
      fixtureInputs(live.ddns) ===
        fixtureInputs({ provider: "fixture-v1", ...draft })
    )
      editingFixture.value = { ...edited, inputs: fixtureInputs(live.ddns) };
  },
);
function sameFixtureRow(saved: Spec | null | undefined, expected: Spec) {
  return (
    saved?.kind === "ddns" &&
    saved.name === expected.name &&
    saved.enabled === expected.enabled &&
    saved.listen === expected.listen &&
    saved.target === expected.target &&
    saved.ddns?.provider === "fixture-v1" &&
    expected.ddns?.provider === "fixture-v1" &&
    !Object.hasOwn(saved, "cloudflareDNS") &&
    fixtureInputs(saved.ddns) === fixtureInputs(expected.ddns)
  );
}
function forFixtureAction(shown: Spec, sync: boolean) {
  // Capture what the row showed, not a reference to a mutable live spec.
  const original = { ...shown, ddns: shown.ddns && { ...shown.ddns } };
  const { version, appliedVersion, identityVersion, ownerStamp, sessionStamp } =
    props.state;
  const current = () => {
    const live = props.currentState ? props.currentState() : props.state;
    if (
      !live ||
      live.version !== version ||
      live.appliedVersion !== appliedVersion ||
      live.identityVersion !== identityVersion ||
      live.ownerStamp !== ownerStamp ||
      live.sessionStamp !== sessionStamp ||
      (sync && !original.enabled)
    )
      return false;
    const rows = live.services.filter((row) => row.name === original.name);
    return rows.length === 1 && sameFixtureRow(rows[0], original);
  };
  return () => {
    if (!current()) return;
    return prepare(
      sync ? original : { ...original, enabled: !original.enabled },
      sync,
      { original, current },
    );
  };
}
function edit(s: Spec) {
  const current = props.currentState ? props.currentState() : props.state;
  if (
    !current ||
    current.services.some(
      (row) => row.name === s.name && Object.hasOwn(row, "cloudflareDNS"),
    )
  )
    return;
  if (
    held.value ||
    !s.ddns ||
    s.ddns.provider !== "fixture-v1" ||
    Object.hasOwn(s, "cloudflareDNS")
  )
    return;
  editingFixture.value = { name: s.name, inputs: fixtureInputs(s.ddns) };
  error.value = "";
  Object.assign(draft, {
    name: s.name,
    endpoint: s.ddns.endpoint,
    domain: s.ddns.domain,
    ipv4: s.ddns.ipv4,
    ipv6: s.ddns.ipv6,
    ttl: s.ddns.ttl,
  });
  document.getElementById("ddns-name")?.focus();
}
async function prepare(
  spec?: Spec,
  sync = false,
  fromRow?: { original: Spec; current: () => boolean },
) {
  const current = props.currentState ? props.currentState() : props.state;
  if (
    !current ||
    current.version !== props.state.version ||
    current.identityVersion !== props.state.identityVersion ||
    current.sessionStamp !== props.state.sessionStamp ||
    current.ownerStamp !== props.state.ownerStamp ||
    current.canWrite !== true ||
    current.writeBlocked ||
    current.services.some(
      (s) =>
        s.name === (spec?.name ?? draft.name) &&
        Object.hasOwn(s, "cloudflareDNS"),
    )
  )
    return;
  if (
    held.value ||
    (spec &&
      (spec.kind !== "ddns" ||
        spec.ddns?.provider !== "fixture-v1" ||
        Object.hasOwn(spec, "cloudflareDNS")))
  )
    return;
  const edited = editingFixture.value;
  if (!spec && edited?.name === draft.name) {
    const live = current.services.find(
      (row) => row.name === edited.name && row.kind === "ddns",
    );
    // Enabled is deliberately not part of the fingerprint. The form uses
    // the current enabled value and must not revert a separate toggle.
    if (!live?.ddns || fixtureInputs(live.ddns) !== edited.inputs) {
      invalidate();
      error.value = "ddns_fixture_edit_conflict";
      return;
    }
  }
  error.value = "";
  notice.value = "";
  plan.value = null;
  rowReview = undefined;
  busy.value = true;
  const request = gate.begin(props.state.version);
  try {
    const result = await api<Plan>(
      sync ? "ddns/fixture-preview" : "preview",
      sync
        ? { name: spec!.name }
        : (spec ?? fixturePayload(draft, current.services)),
    );
    const latest = props.currentState ? props.currentState() : props.state;
    if (
      !latest ||
      latest.version !== current.version ||
      latest.identityVersion !== current.identityVersion ||
      latest.sessionStamp !== current.sessionStamp ||
      latest.ownerStamp !== current.ownerStamp ||
      !alive ||
      !gate.accepts(request, props.state.version) ||
      result.version !== props.state.version ||
      !result.after ||
      Object.hasOwn(result.after, "cloudflareDNS") ||
      latest.services.some(
        (s) =>
          s.name === result.after.name && Object.hasOwn(s, "cloudflareDNS"),
      )
    )
      return;
    if (fromRow) {
      if (!fromRow.current()) return;
      if (
        !spec ||
        !sameFixtureRow(result.before, fromRow.original) ||
        !sameFixtureRow(result.after, spec) ||
        (sync
          ? result.operation !== "ddns.fixture_sync"
          : !!result.operation && result.operation !== "ddns.configure")
      )
        throw new APIError("approval_binding");
      rowReview = fromRow.current;
    }
    plan.value = result;
    key = crypto.randomUUID();
    await nextTick();
    document.getElementById("ddns-review")?.focus();
  } catch (e) {
    if (
      alive &&
      gate.accepts(request, props.state.version) &&
      (!fromRow || fromRow.current())
    )
      report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function execute() {
  if (held.value || !plan.value) return;
  const current = props.currentState ? props.currentState() : props.state;
  if (
    !current ||
    (rowReview && !rowReview()) ||
    current.version !== plan.value.version ||
    current.identityVersion !== props.state.identityVersion ||
    current.sessionStamp !== props.state.sessionStamp ||
    current.ownerStamp !== props.state.ownerStamp ||
    current.canWrite !== true ||
    current.writeBlocked ||
    !plan.value.after ||
    Object.hasOwn(plan.value.after, "cloudflareDNS") ||
    current.services.some(
      (s) =>
        s.name === plan.value!.after.name && Object.hasOwn(s, "cloudflareDNS"),
    )
  ) {
    invalidate();
    return;
  }
  const id = plan.value.id;
  busy.value = true;
  error.value = "";
  emit("receipt", id);
  try {
    const job = await api<Job>("execute", { planId: id, key, confirm: true });
    if (!alive) return;
    const status = fixtureOutcome(job);
    notice.value = status;
    error.value = job.code ?? "";
    if (status === "unknown") uncertain.value = id;
    else {
      emit("receipt", "");
      plan.value = null;
    }
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    )
      uncertain.value = id;
    else {
      emit("receipt", "");
      plan.value = null;
    }
    emit("refresh");
  } finally {
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (
    props.state.canWrite !== true ||
    busy.value ||
    !plan.value ||
    uncertain.value
  )
    return;
  busy.value = true;
  try {
    await api("cancel", { planId: plan.value.id });
    if (alive) plan.value = null;
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
let verificationEpoch = 0;
watch(
  [
    () => props.state.version,
    () => props.state.appliedVersion,
    () => props.state.canWrite,
    () => props.state.writeBlocked,
  ],
  () => {
    verificationEpoch++;
  },
  { flush: "sync" },
);
watch(
  [
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
    () => props.state.identityVersion,
  ],
  () => {
    verificationEpoch++;
    verifiedFixtures.clear();
    notice.value = "";
    error.value = "";
  },
  { flush: "sync" },
);
function fixtureVerificationScope(state: State | null, job: Job, key: string) {
  if (
    !state ||
    state.canWrite !== true ||
    state.writeBlocked ||
    !/^[0-9a-f]{64}$/.test(state.sessionStamp ?? "") ||
    !/^[0-9a-f]{64}$/.test(state.ownerStamp ?? "") ||
    !Number.isSafeInteger(state.identityVersion) ||
    !state.jobs.some(
      (row) =>
        fixtureReceiptKey(row) === key && fixtureOutcome(row) === "unknown",
    )
  )
    return "";
  const rows = state.services.filter((row) => row.name === job.service);
  const service = rows[0];
  if (
    rows.length !== 1 ||
    service?.kind !== "ddns" ||
    service.ddns?.provider !== "fixture-v1" ||
    Object.hasOwn(service, "cloudflareDNS")
  )
    return "";
  return JSON.stringify([
    state.version,
    state.appliedVersion,
    state.sessionStamp,
    state.ownerStamp,
    state.identityVersion,
    service.enabled,
    fixtureInputs(service.ddns),
  ]);
}
function fixtureVerificationAction(job: Job) {
  const epoch = verificationEpoch;
  return () => {
    if (epoch === verificationEpoch) return verify(job);
  };
}
async function verify(job: Job) {
  const receiptKey = fixtureReceiptKey(job);
  if (
    !alive ||
    busy.value ||
    !receiptKey ||
    !pending.value.some((row) => fixtureReceiptKey(row) === receiptKey)
  )
    return;
  const scope = (state: State | null) =>
    fixtureVerificationScope(state, job, receiptKey);
  const before = scope(props.state);
  const epoch = verificationEpoch;
  const current = () =>
    alive &&
    epoch === verificationEpoch &&
    !!before &&
    scope(props.state) === before &&
    (!props.currentState || scope(props.currentState()) === before);
  if (!current()) return;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const result = await api<Job>("ddns/verify-fixture", { jobId: job.id });
    if (!current()) return;
    if (!result || fixtureReceiptKey(result) !== receiptKey)
      throw Error("fixture_receipt_mismatch");
    const status = fixtureOutcome(result);
    notice.value = status;
    if (status !== "unknown") {
      // The native verification already saved this terminal receipt. A
      // failed dashboard refresh must not resurrect only this job as unknown.
      if (verifiedFixtures.size >= 128) {
        const oldest = verifiedFixtures.keys().next().value;
        if (oldest) verifiedFixtures.delete(oldest);
      }
      verifiedFixtures.set(receiptKey, {
        status,
        code:
          status === "failed" &&
          (result.code === "ddns_fixture_rejected" ||
            result.code === "ddns_fixture_unavailable")
            ? result.code
            : undefined,
      });
    }
    emit("refresh");
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
onUnmounted(() => {
  alive = false;
  cancelFinder();
  gate.invalidate();
});
</script>
<template>
  <div class="ddns-view">
    <section class="surface">
      <h2>{{ t("ddns") }}</h2>
      <p>{{ t("ddnsBoundary") }}</p>
      <p v-if="!configs.length && !cloudflareConfigs.length" class="muted">
        {{ t("empty") }}
      </p>
      <div v-for="s in configs" :key="s.name" class="service-row">
        <div>
          <strong>{{ s.name }}</strong>
          <p>
            <code>{{ s.ddns?.domain }}</code> ·
            {{ s.enabled ? t("ddns_fixture_configured") : t("ddnsDisabled") }}
          </p>
          <p class="muted">
            <code
              >{{ s.ddns?.endpoint }} · A {{ s.ddns?.ipv4 || "—" }} · AAAA
              {{ s.ddns?.ipv6 || "—" }} · TTL {{ s.ddns?.ttl }}</code
            >
          </p>
        </div>
        <div class="actions">
          <button :disabled="held" @click="edit(s)">{{ t("ddnsEdit") }}</button
          ><button
            :disabled="held || !s.enabled"
            v-on="{ click: forFixtureAction(s, true) }"
          >
            {{ t("ddnsSyncPreview") }}</button
          ><button
            :disabled="held"
            v-on="{ click: forFixtureAction(s, false) }"
          >
            {{ s.enabled ? t("ddnsDisable") : t("ddnsEnable") }}
          </button>
        </div>
      </div>
    </section>
    <section
      v-if="cloudflareConfigs.length"
      class="surface"
      aria-labelledby="cloudflare-dns-readonly"
    >
      <h2 id="cloudflare-dns-readonly">{{ cloudflareText.title }}</h2>
      <p>{{ cloudflareText.boundary }}</p>
      <div v-if="lookupCatalog" :key="finderEpoch">
        <button
          type="button"
          id="ddns-find-check"
          :disabled="checking"
          :onClick="findChecks"
        >
          {{
            checking ? t("pending") : offset ? finderCopy.next : finderCopy.find
          }}
        </button>
        <p v-if="found" role="status">
          {{ finderCopy.found }} <code id="ddns-check-found">{{ found }}</code>
        </p>
        <p
          v-else-if="incomplete && !checking"
          id="ddns-check-incomplete"
          role="status"
        >
          {{ finderCopy.partial }}
        </p>
        <p v-else-if="exhausted" role="status">{{ finderCopy.none }}</p>
      </div>
      <div v-for="s in cloudflareConfigs" :key="s.name" class="service-row">
        <div>
          <strong>{{ s.name }}</strong>
          <p>
            <code
              >{{ s.cloudflareDNS?.recordName }} ·
              {{ s.cloudflareDNS?.recordType }} ·
              {{ s.cloudflareDNS?.content }}</code
            >
          </p>
          <p
            v-if="typeof s.enabled === 'boolean'"
            :data-ddns-config-state="s.enabled ? 'enabled' : 'disabled'"
          >
            {{ s.enabled ? cloudflareText.enabled : cloudflareText.disabled }}
          </p>
          <DDNSReadCheck
            v-if="s.cloudflareDNS"
            :name="s.name"
            :other-check="otherCheck"
            ref="checkRows"
            @interacting="cancelFinder"
            @check-state="checkState"
            :current-state="currentState"
            @unauthorized="emit('unauthorized')"
            :record-name="s.cloudflareDNS.recordName"
            :record-type="s.cloudflareDNS.recordType"
            :enabled="s.enabled"
            :state="state"
            :blocked="blocked"
            :locale="locale"
          />
        </div>
      </div>
    </section>
    <section v-if="pending.length" class="surface" aria-live="polite">
      <h2>{{ t("ddnsUnresolved") }}</h2>
      <p>{{ t("ddnsVerifyBoundary") }}</p>
      <div
        v-for="job in pending"
        :key="job.id"
        :data-observation-id="job.id"
        class="service-row"
      >
        <code>{{ job.service ? job.service + " · " : "" }}{{ job.id }}</code
        ><button
          :disabled="busy || state.writeBlocked || state.canWrite !== true"
          :onClick="fixtureVerificationAction(job)"
        >
          {{ t("ddnsVerify") }}
        </button>
      </div>
    </section>
    <section v-if="history.available || historyService" class="surface">
      <h2>{{ t("ddnsFixtureHistory") }}</h2>
      <ObservationHistoryControls
        module-id="ddns"
        :locale="locale"
        :service="historyService"
        :history="history"
        @service="historyService = $event"
        @page="historyPage = $event"
      />
      <div
        v-for="job in history.rows"
        :key="job.id"
        :data-observation-id="job.id"
        class="service-row"
      >
        <div class="technical-wrap">
          <strong v-if="job.service">{{ job.service }} · </strong
          ><code>{{ job.id }}</code>
          <p>
            <time :datetime="job.at">{{ job.at }}</time> ·
            {{ t(fixtureOutcome(job)) }}
          </p>
          <code v-if="job.code" class="danger">{{ job.code }}</code>
        </div>
      </div>
    </section>
    <section class="surface">
      <h2>{{ t("ddnsConfigure") }}</h2>
      <form novalidate @submit.prevent="prepare()">
        <fieldset :disabled="held">
          <div class="fields">
            <label for="ddns-name"
              >{{ t("name")
              }}<input
                id="ddns-name"
                v-model="draft.name"
                required
                maxlength="48"
                pattern="[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}"
                autocomplete="off"
            /></label>
            <label for="ddns-endpoint"
              >{{ t("ddnsEndpoint")
              }}<input
                id="ddns-endpoint"
                v-model="draft.endpoint"
                required
                maxlength="64"
                autocomplete="off"
            /></label>
            <label for="ddns-domain"
              >{{ t("ddnsDomain")
              }}<input
                id="ddns-domain"
                v-model="draft.domain"
                required
                maxlength="253"
                autocomplete="off"
            /></label>
            <label for="ddns-ttl"
              >TTL · {{ t("ddnsSeconds")
              }}<input
                id="ddns-ttl"
                v-model.number="draft.ttl"
                type="number"
                min="60"
                max="86400"
                required
            /></label>
            <label for="ddns-ipv4"
              >A · IPv4<input
                id="ddns-ipv4"
                v-model="draft.ipv4"
                maxlength="64"
                autocomplete="off"
            /></label>
            <label for="ddns-ipv6"
              >AAAA · IPv6<input
                id="ddns-ipv6"
                v-model="draft.ipv6"
                maxlength="64"
                autocomplete="off"
            /></label>
          </div>
          <label
            v-if="!state.services.some((s) => s.name === draft.name)"
            for="ddns-initial-enabled"
          >
            <input
              id="ddns-initial-enabled"
              v-model="draft.initiallyEnabled"
              type="checkbox"
            />
            {{ t("enabled") }}
          </label>
          <p class="muted">{{ t("ddnsInputHelp") }}</p>
          <button class="primary" type="submit">
            {{ busy ? t("pending") : t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <p v-if="error" role="alert" class="danger">{{ errorText }}</p>
    <p v-if="notice" role="status">
      {{ t(notice in messages.en ? (notice as MessageKey) : "unknown") }}
    </p>
    <button
      v-if="uncertain || pending.length"
      :disabled="busy"
      @click="$emit('refresh')"
    >
      {{ t("refresh") }}
    </button>
    <ConfigurationReview
      v-if="plan"
      review-id="ddns-review"
      :plan="plan"
      :locale="locale"
      :busy="held"
      :uncertain="!!uncertain"
      @execute="execute"
      @cancel="cancel"
    />
  </div>
</template>
