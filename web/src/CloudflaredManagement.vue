<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import type { Locale } from "./preferences";
import {
  cloudflaredMessages,
  type CloudflaredMessageKey,
} from "./cloudflared-locales";
import {
  decodeCloudflaredStatus,
  decodeCloudflaredReview,
  decodeCloudflaredJob,
  decodeCloudflaredContext,
  decodeCloudflaredSources,
  decodeCloudflaredEvidence,
  decodeCloudflaredCancelled,
  validateCloudflaredRequest,
  sameCloudflaredContext,
  cloudflaredEvidence,
  cloudflaredEvidenceKey,
  cloudflaredReceiptJob,
  pinCloudflaredEvidence,
  mergeCloudflaredRecovery,
  type CloudflaredStatus,
  type CloudflaredReview,
  type CloudflaredReviewExpected,
  type CloudflaredContext,
  type CloudflaredSource,
  type CloudflaredService,
  type CloudflaredEvidence,
  type CloudflaredJob,
  type CloudflaredAction,
  type CloudflaredTransport,
} from "./cloudflared-model";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  canManage: boolean;
  externallyBlocked: boolean;
  context: CloudflaredContext;
  currentContext: () => CloudflaredContext | null;
  authorityContext: () => CloudflaredContext | null;
  sources: CloudflaredSource[];
  recoveries: CloudflaredEvidence[];
  transport: CloudflaredTransport;
}>();
const emit = defineEmits<{
  unresolved: [CloudflaredEvidence[]];
  settled: [CloudflaredEvidence, CloudflaredJob];
  refresh: [];
  unauthorized: [CloudflaredContext];
  "mutation-state": [boolean, boolean, boolean];
}>();
const t = (key: CloudflaredMessageKey) =>
  cloudflaredMessages[props.locale][key];
const view = ref<CloudflaredStatus | null>(null),
  review = ref<CloudflaredReview | null>(null),
  records = ref<CloudflaredEvidence[]>([]),
  invalidEvidence = ref(false),
  reading = ref(false),
  busy = ref(false),
  error = ref<CloudflaredMessageKey | null>(null),
  notice = ref<CloudflaredMessageKey | null>(null),
  field = ref(""),
  draftName = ref(""),
  sourceName = ref(""),
  tunnelID = ref(""),
  hostname = ref(""),
  composing = ref(false);
let alive = true,
  epoch = 0,
  controller: AbortController | undefined,
  expiry: ReturnType<typeof setTimeout> | undefined,
  focusEpoch = 0,
  focusTicket = 0,
  returnFocus = "cloudflared-prepare";
const closed = new Set<string>();
function ctxKey(v: CloudflaredContext | null) {
  return v === null
    ? ""
    : JSON.stringify([
        v.sessionStamp,
        v.ownerStamp,
        v.identityVersion,
        v.configVersion,
      ]);
}
function readContext(fn: () => CloudflaredContext | null) {
  try {
    const v = fn();
    return v === null ? null : decodeCloudflaredContext(v);
  } catch {
    return null;
  }
}
function scope() {
  return decodeCloudflaredContext(props.context);
}
function matches(fn: () => CloudflaredContext | null, c: CloudflaredContext) {
  const v = readContext(fn);
  return v !== null && sameCloudflaredContext(v, c);
}
function authorized() {
  try {
    return (
      alive &&
      props.active &&
      props.canManage &&
      matches(props.authorityContext, scope())
    );
  } catch {
    return false;
  }
}
const fresh = computed(() => {
  try {
    return (
      authorized() &&
      !props.externallyBlocked &&
      matches(props.currentContext, scope())
    );
  } catch {
    return false;
  }
});
const own = computed(() =>
  authorized()
    ? records.value.filter((e) => e.ownerStamp === props.context.ownerStamp)
    : [],
);
const held = computed(
  () =>
    !fresh.value ||
    !view.value ||
    busy.value ||
    reading.value ||
    own.value.length > 0 ||
    invalidEvidence.value,
);
const sourceOptions = computed(() => {
  try {
    return decodeCloudflaredSources(props.sources);
  } catch {
    return [];
  }
});
const chosenSource = computed(() =>
  sourceOptions.value.find((s) => s.name === sourceName.value),
);
function current(run: { context: CloudflaredContext; id: number }) {
  return (
    alive &&
    fresh.value &&
    run.id === epoch &&
    sameCloudflaredContext(run.context, props.context) &&
    matches(props.currentContext, run.context)
  );
}
function cancelRequests() {
  epoch++;
  controller?.abort();
  controller = undefined;
  reading.value = false;
  busy.value = false;
  focusEpoch++;
}
function clearReview() {
  review.value = null;
  if (expiry !== undefined) clearTimeout(expiry);
  expiry = undefined;
}
function invalidate() {
  cancelRequests();
  clearReview();
  view.value = null;
  draftName.value = "";
  sourceName.value = "";
  tunnelID.value = "";
  hostname.value = "";
  field.value = "";
  error.value = null;
  notice.value = null;
}
function begin(read = false) {
  controller?.abort();
  controller = new AbortController();
  const run = {
    context: scope(),
    id: ++epoch,
    signal: controller.signal,
    focusLease: focusEpoch,
  };
  if (read) reading.value = true;
  else busy.value = true;
  error.value = null;
  notice.value = null;
  return run;
}
function report(e: unknown, run: { context: CloudflaredContext; id: number }) {
  if (!current(run)) return;
  error.value = "failure";
  if (e && typeof e === "object" && "code" in e && e.code === "unauthorized")
    emit("unauthorized", { ...run.context });
}
function publish() {
  emit(
    "unresolved",
    JSON.parse(
      JSON.stringify(records.value.map(decodeCloudflaredEvidence)),
    ) as CloudflaredEvidence[],
  );
}
function retain(e: CloudflaredEvidence) {
  if (closed.has(cloudflaredEvidenceKey(e))) return;
  records.value = mergeCloudflaredRecovery(records.value, [e]);
  publish();
}
function absorb(value: unknown) {
  try {
    if (value === null || value === undefined) return;
    records.value = mergeCloudflaredRecovery(records.value, value).filter(
      (e) => !closed.has(cloudflaredEvidenceKey(e)),
    );
  } catch {
    invalidEvidence.value = true;
  }
}
absorb(props.recoveries);
async function loadStatus() {
  if (!fresh.value || busy.value || reading.value) return;
  const run = begin(true);
  try {
    const value = decodeCloudflaredStatus(
      await props.transport("status", {}, run.context, run.signal),
      run.context,
    );
    if (!current(run)) return;
    if (
      review.value &&
      (review.value.configVersion !== value.configVersion ||
        (review.value.operation === "cloudflared.prepare"
          ? review.value.component.sha256
          : review.value.componentSHA256) !== value.component.sha256 ||
        (review.value.operation !== "cloudflared.prepare" &&
          !liveReady(
            value,
            value.services.find((row) => row.name === review.value?.name),
            review.value.operation,
          )))
    )
      clearReview();
    view.value = value;
  } catch (e) {
    if (current(run)) {
      view.value = null;
      clearReview();
      report(e, run);
    }
  } finally {
    if (current(run)) reading.value = false;
  }
}
function focusChanged(event: FocusEvent) {
  // Removal may leave focus on body; it does not grant a late response the
  // right to overwrite a user's intervening focus on another control.
  if (event.target !== document.body) focusEpoch++;
}
async function focus(
  id: string,
  run?: { context: CloudflaredContext; id: number; focusLease: number },
) {
  const ticket = ++focusTicket,
    lease = run?.focusLease ?? focusEpoch;
  await nextTick();
  if (
    alive &&
    authorized() &&
    ticket === focusTicket &&
    lease === focusEpoch &&
    (!run || current(run))
  )
    document.getElementById(id)?.focus();
}
function install(
  value: CloudflaredReview,
  run: { context: CloudflaredContext; id: number; focusLease: number },
) {
  clearReview();
  review.value = value;
  expiry = setTimeout(
    () => {
      if (review.value?.id === value.id) {
        clearReview();
        cancelRequests();
        notice.value = "expired";
      }
    },
    Math.max(0, Date.parse(value.expires) - Date.now()),
  );
  void focus("cloudflared-review", run);
}
function expected(
  operation: CloudflaredReviewExpected["operation"],
  name: string,
  sourceService: string,
  definition: CloudflaredReviewExpected["definition"],
  c: CloudflaredContext,
): CloudflaredReviewExpected {
  if (!view.value) throw Error("cloudflared_invalid");
  return {
    operation,
    name,
    sourceService,
    definition: { ...definition },
    version: c.configVersion,
    configVersion: view.value.configVersion,
    identityVersion: c.identityVersion,
    componentSHA256: view.value.component.sha256,
  };
}
async function prepare() {
  if (held.value || !view.value?.componentAvailable || composing.value) return;
  const ids = ["name", "source", "tunnel", "hostname"];
  field.value = "";
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(draftName.value))
    field.value = "name";
  else if (!chosenSource.value) field.value = "source";
  else if (
    !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(
      tunnelID.value,
    ) ||
    tunnelID.value === "00000000-0000-0000-0000-000000000000"
  )
    field.value = "tunnel";
  else {
    try {
      validateCloudflaredRequest("prepare/preview", {
        name: draftName.value,
        version: props.context.configVersion,
        sourceService: sourceName.value,
        tunnelID: tunnelID.value,
        hostname: hostname.value,
      });
    } catch {
      field.value = "hostname";
    }
  }
  if (field.value) {
    error.value = "invalid";
    if (ids.includes(field.value)) await focus("cloudflared-" + field.value);
    return;
  }
  const source = chosenSource.value!;
  const body = {
    name: draftName.value,
    version: props.context.configVersion,
    sourceService: source.name,
    tunnelID: tunnelID.value,
    hostname: hostname.value,
  };
  const run = begin();
  returnFocus = "cloudflared-prepare";
  const want = expected(
    "cloudflared.prepare",
    body.name,
    source.name,
    {
      tunnelID: body.tunnelID,
      hostname: body.hostname,
      origin: source.origin,
      originHost: source.originHost,
    },
    run.context,
  );
  try {
    const value = await props.transport(
      "prepare/preview",
      body,
      run.context,
      run.signal,
    );
    if (current(run)) install(decodeCloudflaredReview(value, want), run);
  } catch (e) {
    report(e, run);
  } finally {
    if (current(run)) busy.value = false;
  }
}
function canLive(
  row: CloudflaredService,
  operation: "cloudflared.start" | "cloudflared.stop",
) {
  return !held.value && !!view.value && liveReady(view.value, row, operation);
}
// Runtime can change independently of the saved configuration version.
function liveReady(
  status: CloudflaredStatus,
  row: CloudflaredService | undefined,
  operation: "cloudflared.start" | "cloudflared.stop",
) {
  if (!status.liveAvailable || !row) return false;
  if (operation === "cloudflared.stop") return row.runtime === "not_connected";
  const source = sourceOptions.value.find((s) => s.name === row.sourceService);
  return (
    row.runtime === "closed" &&
    row.blockedReason === "provider_connectivity_unverified" &&
    source?.ready === true &&
    source.origin === row.definition.origin &&
    source.originHost === row.definition.originHost
  );
}
async function prepareLive(
  row: CloudflaredService,
  operation: "cloudflared.start" | "cloudflared.stop",
) {
  if (!canLive(row, operation) || !view.value) return;
  const run = begin();
  returnFocus =
    "cloudflared-live-" +
    (operation === "cloudflared.start" ? "start" : "stop") +
    "-" +
    row.name;
  const want = expected(
      operation,
      row.name,
      row.sourceService,
      row.definition,
      run.context,
    ),
    body = {
      operation,
      name: row.name,
      configVersion: view.value.configVersion,
    };
  try {
    const value = await props.transport(
      "live/preview",
      body,
      run.context,
      run.signal,
    );
    if (current(run)) install(decodeCloudflaredReview(value, want), run);
  } catch (e) {
    report(e, run);
  } finally {
    if (current(run)) busy.value = false;
  }
}
async function cancelReview() {
  if (held.value || !review.value) return;
  const value = review.value,
    run = begin();
  // Withdrawing consent is local even if the cleanup reply is lost.
  clearReview();
  try {
    const result = await props.transport(
      value.operation === "cloudflared.prepare"
        ? "prepare/cancel"
        : "live/cancel",
      { planId: value.id },
      run.context,
      run.signal,
    );
    if (current(run)) decodeCloudflaredCancelled(result);
  } catch (e) {
    report(e, run);
  } finally {
    if (current(run)) {
      busy.value = false;
      if (!review.value) await focus(returnFocus, run);
    }
  }
}
async function readOriginal(
  e: CloudflaredEvidence,
  run: { context: CloudflaredContext; id: number; signal: AbortSignal },
) {
  const original = decodeCloudflaredEvidence(e),
    key = cloudflaredEvidenceKey(original);
  if (
    !current(run) ||
    original.ownerStamp !== run.context.ownerStamp ||
    original.identityVersion > run.context.identityVersion ||
    !records.value.some((x) => cloudflaredEvidenceKey(x) === key)
  )
    throw Error("cloudflared_invalid");
  const action: CloudflaredAction =
    original.operation === "cloudflared.prepare"
      ? "prepare/receipt"
      : "live/receipt";
  const raw = await props.transport(
    action,
    { planId: original.planId },
    run.context,
    run.signal,
  );
  if (!current(run)) return;
  const job = cloudflaredReceiptJob(raw, original),
    pinned = pinCloudflaredEvidence(original, job);
  retain(pinned);
  if (job.status !== "succeeded") return;
  emit("settled", decodeCloudflaredEvidence(pinned), { ...job });
  closed.add(key);
  records.value = records.value.filter(
    (x) => cloudflaredEvidenceKey(x) !== key,
  );
  publish();
  notice.value =
    original.operation === "cloudflared.prepare"
      ? "prepared"
      : original.operation === "cloudflared.start"
        ? "started"
        : "stopped";
  emit("refresh");
}
async function executeReview() {
  if (
    held.value ||
    !review.value ||
    Date.parse(review.value.expires) <= Date.now()
  )
    return;
  const value = review.value,
    run = begin(),
    original = cloudflaredEvidence(value, run.context),
    key = "k-" + crypto.randomUUID().replaceAll("-", "");
  if (!/^k-[a-f0-9]{32}$/.test(key)) {
    busy.value = false;
    error.value = "failure";
    return;
  }
  let dispatched = false;
  const hook = () => {
    if (
      dispatched ||
      !current(run) ||
      props.externallyBlocked ||
      Date.parse(value.expires) <= Date.now() ||
      own.value.length > 0 ||
      view.value?.configVersion !== value.configVersion
    )
      throw Error("cloudflared_dispatch_superseded");
    dispatched = true;
    retain(original);
    clearReview();
  };
  try {
    const raw = await props.transport(
      value.operation === "cloudflared.prepare"
        ? "prepare/execute"
        : "live/execute",
      { planId: value.id, key, confirm: true },
      run.context,
      run.signal,
      hook,
    );
    if (!current(run)) return;
    const job = decodeCloudflaredJob(raw, value);
    if (!dispatched) throw Error("cloudflared_dispatch_missing");
    const pinned = pinCloudflaredEvidence(original, job);
    retain(pinned);
    await readOriginal(pinned, run);
  } catch (e) {
    report(e, run);
  } finally {
    if (current(run)) busy.value = false;
  }
}
async function verify(e: CloudflaredEvidence) {
  if (
    !fresh.value ||
    busy.value ||
    reading.value ||
    e.ownerStamp !== props.context.ownerStamp ||
    e.identityVersion > props.context.identityVersion
  )
    return;
  const run = begin();
  try {
    await readOriginal(e, run);
  } catch (error) {
    report(error, run);
  } finally {
    if (current(run)) busy.value = false;
  }
}
function runtimeLabel(
  value: CloudflaredService["runtime"],
): CloudflaredMessageKey {
  return value === "not_connected"
    ? "runtimeNotConnected"
    : value === "closed"
      ? "runtimeClosed"
      : value === "unknown"
        ? "runtimeUnknown"
        : "runtimeUnavailable";
}
watch(
  () =>
    JSON.stringify([
      props.active,
      props.canManage,
      ctxKey(readContext(() => props.context)),
      ctxKey(readContext(props.authorityContext)),
    ]),
  () => invalidate(),
  { flush: "sync" },
);
watch(
  () => (fresh.value ? ctxKey(readContext(props.currentContext)) : ""),
  () => {
    cancelRequests();
    if (fresh.value) void loadStatus();
  },
  { flush: "sync" },
);
watch(() => props.recoveries, absorb, { deep: true });
watch(
  () => JSON.stringify(props.sources),
  () => {
    cancelRequests();
    clearReview();
    if (!chosenSource.value) sourceName.value = "";
    if (fresh.value) void loadStatus();
  },
  { flush: "sync" },
);
watch(
  () => [draftName.value, sourceName.value, tunnelID.value, hostname.value],
  () => {
    cancelRequests();
    clearReview();
    error.value = null;
    field.value = "";
  },
  { flush: "sync" },
);
watch(
  () => [
    busy.value,
    own.value.length > 0 || invalidEvidence.value,
    !!review.value,
  ],
  () =>
    emit(
      "mutation-state",
      busy.value,
      own.value.length > 0 || invalidEvidence.value,
      !!review.value,
    ),
);
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  if (fresh.value) void loadStatus();
});
onUnmounted(() => {
  document.removeEventListener("focusin", focusChanged);
  alive = false;
  cancelRequests();
  clearReview();
  view.value = null;
});
</script>
<template>
  <section class="surface cloudflared-management" :aria-label="t('title')">
    <h2 id="cloudflared-heading">{{ t("title") }}</h2>
    <p>{{ t("boundary") }}</p>
    <p role="status">
      {{
        busy || reading
          ? t("loading")
          : !fresh
            ? t("waiting")
            : notice
              ? t(notice)
              : ""
      }}
    </p>
    <p v-if="error" id="cloudflared-error" class="danger" role="alert">
      {{ t(error) }}
    </p>
    <button
      type="button"
      :disabled="!fresh || busy || reading"
      @click="loadStatus"
    >
      {{ t("refresh") }}
    </button>
    <p v-if="view && !view.componentAvailable" class="muted">
      {{ t("unavailable") }}
    </p>
    <p v-if="view && !view.liveAvailable" class="muted">
      {{ t("liveDisabled") }}
    </p>
    <form
      v-if="view?.componentAvailable"
      id="cloudflared-prepare-form"
      novalidate
      @submit.prevent="prepare"
    >
      <fieldset :disabled="held">
        <legend>{{ t("prepareTitle") }}</legend>
        <label for="cloudflared-name">{{ t("name") }}</label
        ><input
          id="cloudflared-name"
          v-model="draftName"
          maxlength="48"
          autocomplete="off"
          :aria-invalid="field === 'name'"
          aria-describedby="cloudflared-error"
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <label for="cloudflared-source">{{ t("source") }}</label
        ><select
          id="cloudflared-source"
          v-model="sourceName"
          :aria-invalid="field === 'source'"
          aria-describedby="cloudflared-source-help cloudflared-error"
        >
          <option value="">{{ t("chooseSource") }}</option>
          <option v-for="s in sourceOptions" :key="s.name" :value="s.name">
            {{ s.name }}
          </option>
        </select>
        <p id="cloudflared-source-help" class="muted">{{ t("sourceHelp") }}</p>
        <dl v-if="chosenSource" class="cloudflared-details">
          <dt>{{ t("sourceAddress") }}</dt>
          <dd>
            <code>{{ chosenSource.origin }}</code>
          </dd>
          <dt>{{ t("originHost") }}</dt>
          <dd>
            <code>{{ chosenSource.originHost }}</code>
          </dd>
        </dl>
        <label for="cloudflared-tunnel">{{ t("tunnel") }}</label
        ><input
          id="cloudflared-tunnel"
          v-model="tunnelID"
          maxlength="36"
          autocomplete="off"
          spellcheck="false"
          :aria-invalid="field === 'tunnel'"
          aria-describedby="cloudflared-error"
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <label for="cloudflared-hostname">{{ t("hostname") }}</label
        ><input
          id="cloudflared-hostname"
          v-model="hostname"
          maxlength="253"
          autocomplete="off"
          spellcheck="false"
          :aria-invalid="field === 'hostname'"
          aria-describedby="cloudflared-error"
          @compositionstart="composing = true"
          @compositionend="composing = false"
        />
        <button
          id="cloudflared-prepare"
          class="primary"
          :disabled="held || composing"
        >
          {{ t("prepare") }}
        </button>
      </fieldset>
    </form>
    <ApprovalReview
      v-if="review"
      :locale="locale"
      :busy="busy || !fresh || externallyBlocked"
      :uncertain="own.length > 0 || invalidEvidence"
      :expires="review.expires"
      :version="review.version"
      :identity-version="review.identityVersion"
      review-id="cloudflared-review"
      @execute="executeReview"
      @cancel="cancelReview"
    >
      <template #impact
        ><p data-orb-avoid>
          {{
            t(
              review.operation === "cloudflared.prepare"
                ? "prepareImpact"
                : review.operation === "cloudflared.start"
                  ? "startImpact"
                  : "stopImpact",
            )
          }}
        </p></template
      >
      <template #diff
        ><p>
          <code>{{ review.operation }} · {{ review.name }}</code>
        </p>
        <dl class="cloudflared-details">
          <dt>{{ t("source") }}</dt>
          <dd>{{ review.sourceService }}</dd>
          <dt>{{ t("tunnel") }}</dt>
          <dd>
            <code>{{ review.definition.tunnelID }}</code>
          </dd>
          <dt>{{ t("hostname") }}</dt>
          <dd>
            <code>{{ review.definition.hostname }}</code>
          </dd>
          <dt>{{ t("sourceAddress") }}</dt>
          <dd>
            <code>{{ review.definition.origin }}</code>
          </dd>
          <dt>{{ t("originHost") }}</dt>
          <dd>
            <code>{{ review.definition.originHost }}</code>
          </dd>
          <dt>{{ t("component") }}</dt>
          <dd>
            <code>{{
              review.operation === "cloudflared.prepare"
                ? review.component.sha256
                : review.componentSHA256
            }}</code>
          </dd>
          <template v-if="review.operation !== 'cloudflared.prepare'"
            ><dt>{{ t("trust") }}</dt>
            <dd>
              <code>{{ review.trustSHA256 }}</code>
            </dd></template
          ><template v-if="review.operation === 'cloudflared.stop'"
            ><dt>{{ t("runID") }}</dt>
            <dd>
              <code>{{ review.runID }}</code>
            </dd></template
          >
          <dt>{{ t("moduleVersion") }}</dt>
          <dd>{{ review.configVersion }}</dd>
          <dt>{{ t("digest") }}</dt>
          <dd>
            <code>{{ review.digest }}</code>
          </dd>
        </dl></template
      >
    </ApprovalReview>
    <section v-if="own.length || invalidEvidence" class="cloudflared-receipts">
      <h3>{{ t("unknown") }}</h3>
      <ul>
        <li v-for="e in own" :key="e.planId">
          <p>
            <code>{{ e.operation }} · {{ e.name }} · {{ e.planId }}</code>
          </p>
          <code>{{ e.digest }}</code
          ><button
            :id="'cloudflared-receipt-' + e.planId"
            type="button"
            :disabled="
              !fresh ||
              busy ||
              reading ||
              e.identityVersion > context.identityVersion
            "
            @click="verify(e)"
          >
            {{ t("checkReceipt") }}
          </button>
        </li>
      </ul>
    </section>
    <section v-if="view">
      <h3>{{ t("inventory") }}</h3>
      <p v-if="!view.services.length">{{ t("empty") }}</p>
      <ul class="cloudflared-inventory">
        <li v-for="s in view.services" :key="s.name">
          <h4>{{ s.name }}</h4>
          <p>{{ t(runtimeLabel(s.runtime)) }}</p>
          <p>
            <code
              >{{ s.sourceService }} · {{ s.definition.hostname }} ·
              {{ s.definition.origin }}</code
            >
          </p>
          <p
            v-if="s.blockedReason === 'cloudflared_source_invalid'"
            class="danger"
          >
            {{ t("sourceInvalid") }}
          </p>
          <div class="actions">
            <button
              :id="'cloudflared-live-start-' + s.name"
              type="button"
              :disabled="!canLive(s, 'cloudflared.start')"
              @click="prepareLive(s, 'cloudflared.start')"
            >
              {{ t("start") }}</button
            ><button
              :id="'cloudflared-live-stop-' + s.name"
              type="button"
              :disabled="!canLive(s, 'cloudflared.stop')"
              @click="prepareLive(s, 'cloudflared.stop')"
            >
              {{ t("stop") }}
            </button>
          </div>
        </li>
      </ul>
    </section>
  </section>
</template>
<style scoped>
.cloudflared-management form fieldset {
  display: grid;
  gap: 8px;
  margin-block: 16px;
}
.cloudflared-management code {
  overflow-wrap: anywhere;
}
.cloudflared-details {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 8px 16px;
}
.cloudflared-details dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.cloudflared-inventory,
.cloudflared-receipts ul {
  padding-inline-start: 20px;
}
.cloudflared-inventory li,
.cloudflared-receipts li {
  margin-block: 16px;
}
@media (max-width: 760px) {
  .cloudflared-details {
    grid-template-columns: minmax(0, 1fr);
    gap: 4px;
  }
  .cloudflared-details dd {
    margin-block-end: 12px;
  }
}
</style>
