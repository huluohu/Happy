<script setup lang="ts">
import { ref, computed, watch, onUnmounted, nextTick } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import {
  sameDeviceContext,
  decodeDevicePage,
  decodeDeviceReview,
  deviceEvidence,
  deviceReceiptJob,
  pinDeviceEvidence,
  mergeDeviceRecovery,
  deviceEvidenceKey,
  validateDeviceRequest,
  type DeviceContext,
  type DeviceTransport,
  type DeviceReview,
  type DevicePage,
  type DeviceRecord,
  type DeviceEvidence,
  type DeviceJob,
} from "./device-identity-model";
import {
  deviceIdentityMessages,
  type DeviceMessageKey,
} from "./device-identity-locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  active: boolean;
  blocked: boolean;
  canManage: boolean;
  context: DeviceContext;
  currentContext: () => DeviceContext | null;
  authorityContext: () => DeviceContext | null;
  request: DeviceTransport;
  recoveries: DeviceEvidence[];
}>();
const emit = defineEmits<{
  unresolved: [DeviceEvidence[]];
  settled: [DeviceEvidence, DeviceJob];
  unauthorized: [];
  refresh: [];
  "mutation-state": [boolean, boolean, boolean];
}>();
const t = (k: DeviceMessageKey) => deviceIdentityMessages[props.locale][k];
const page = ref<DevicePage | null>(null),
  offset = ref(0),
  review = ref<DeviceReview | null>(null),
  evidence = ref<DeviceEvidence[]>([]),
  invalidRecovery = ref(false),
  code = ref(""),
  expires = ref(new Date(Date.now() + 3600000).toISOString()),
  busy = ref(false),
  composing = ref(false),
  message = ref<DeviceMessageKey | null>(null);
let alive = true,
  epoch = 0,
  controller: AbortController | null = null,
  reviewContext: DeviceContext | null = null;
const snapshot = () => ({ ...props.context });
function live(c: DeviceContext) {
  const now = props.currentContext();
  return (
    alive &&
    props.active &&
    props.canManage &&
    now !== null &&
    sameDeviceContext(c, now) &&
    sameDeviceContext(c, props.context)
  );
}
const ownEvidence = computed(() =>
  evidence.value.filter((e) => e.ownerStamp === props.context.ownerStamp),
);
const canAct = computed(
  () =>
    props.active &&
    props.canManage &&
    !busy.value &&
    !props.blocked &&
    !invalidRecovery.value &&
    !ownEvidence.value.length &&
    live(snapshot()) &&
    page.value?.available === true,
);
function publish() {
  emit("unresolved", mergeDeviceRecovery([], evidence.value));
}
function merge(v: unknown) {
  try {
    evidence.value = mergeDeviceRecovery(evidence.value, v);
  } catch {
    invalidRecovery.value = true;
  }
}
merge(props.recoveries);
function retain(e: DeviceEvidence) {
  evidence.value = mergeDeviceRecovery(evidence.value, [e]);
  publish();
}
function run() {
  controller?.abort();
  controller = new AbortController();
  busy.value = true;
  message.value = null;
  return { id: ++epoch, c: snapshot(), signal: controller.signal };
}
const current = (r: { id: number; c: DeviceContext }) =>
  r.id === epoch && live(r.c);
function invalidate() {
  epoch++;
  controller?.abort();
  controller = null;
  busy.value = false;
  page.value = null;
  offset.value = 0;
  review.value = null;
  reviewContext = null;
  code.value = "";
  expires.value = new Date(Date.now() + 3600000).toISOString();
  message.value = null;
}
function failure(e: unknown) {
  message.value = "failure";
  if (e && typeof e === "object" && "code" in e && e.code === "unauthorized")
    emit("unauthorized");
}
async function load(next = 0, version = 0) {
  if (busy.value || !live(snapshot())) return;
  const own = run();
  try {
    const value = decodeDevicePage(
      await props.request("devices", { offset: next, version }, own.signal),
      next,
      version,
    );
    if (current(own)) {
      if (review.value && value.version !== review.value.deviceVersion) {
        review.value = null;
        reviewContext = null;
      }
      page.value = value;
      offset.value = next;
    }
  } catch (e) {
    if (current(own)) {
      page.value = null;
      failure(e);
    }
  } finally {
    if (current(own)) busy.value = false;
  }
}
async function prepare(record?: DeviceRecord) {
  if (!canAct.value || composing.value) return;
  const expected = record
    ? { deviceId: record.id }
    : { code: code.value.trim().toUpperCase(), expiresAt: expires.value };
  const action = record ? "revoke/preview" : "approve/preview";
  if (
    !validateDeviceRequest(action, expected) ||
    (!record &&
      (Date.parse(expires.value) <= Date.now() ||
        Date.parse(expires.value) - Date.now() > 86400000))
  ) {
    message.value = "invalid";
    await nextTick();
    document.getElementById("device-approve-code")?.focus();
    return;
  }
  const own = run();
  try {
    const value = decodeDeviceReview(
      await props.request(action, expected, own.signal),
      own.c,
    );
    if (!current(own)) return;
    if (record) {
      if (
        value.operation !== "identity.device.revoke" ||
        value.deviceId !== record.id ||
        value.keyDigest !== record.keyDigest ||
        value.label !== record.label ||
        value.grantExpires !== record.expires
      )
        throw Error("device_invalid");
    } else if (
      value.operation !== "identity.device.approve" ||
      value.code !== (expected as { code: string }).code ||
      Date.parse(value.grantExpires) !== Date.parse(expires.value)
    )
      throw Error("device_invalid");
    if (
      value.deviceVersion !== page.value?.version ||
      Date.parse(value.expires) <= Date.now()
    )
      throw Error("device_invalid");
    review.value = value;
    reviewContext = own.c;
  } catch (e) {
    if (current(own)) failure(e);
  } finally {
    if (current(own)) busy.value = false;
  }
}
async function cancelReview() {
  if (!review.value || !reviewContext || busy.value || !live(reviewContext))
    return;
  const target = review.value.id,
    own = run();
  try {
    const result = await props.request(
      "cancel",
      { planId: target },
      own.signal,
    );
    if (!current(own)) return;
    if (
      !result ||
      typeof result !== "object" ||
      Object.keys(result).length !== 1 ||
      !("cancelled" in result) ||
      result.cancelled !== true
    )
      throw Error("device_invalid");
    review.value = null;
    reviewContext = null;
  } catch (e) {
    if (current(own)) failure(e);
  } finally {
    if (current(own)) busy.value = false;
  }
}
async function readOriginal(e: DeviceEvidence, own: ReturnType<typeof run>) {
  const job = deviceReceiptJob(
    await props.request("receipt", { planId: e.planId }, own.signal),
    e,
  );
  if (!current(own)) return;
  const pinned = pinDeviceEvidence(e, job);
  retain(pinned);
  if (job.status !== "succeeded") return;
  emit("settled", pinned, job);
  page.value = null;
  evidence.value = evidence.value.filter(
    (v) => deviceEvidenceKey(v) !== deviceEvidenceKey(e),
  );
  review.value = null;
  reviewContext = null;
  emit("refresh");
}
async function execute() {
  if (
    !canAct.value ||
    !review.value ||
    !reviewContext ||
    !live(reviewContext) ||
    !sameDeviceContext(reviewContext, props.context) ||
    Date.parse(review.value.expires) <= Date.now()
  )
    return;
  const r = decodeDeviceReview(review.value, reviewContext),
    original = deviceEvidence(r, reviewContext),
    key = "k-" + crypto.randomUUID().replaceAll("-", "");
  if (!/^k-[a-f0-9]{32}$/.test(key)) {
    message.value = "failure";
    return;
  }
  const own = run();
  let dispatched = false;
  try {
    const reply = await props.request(
      "execute",
      { planId: r.id, key, confirm: true },
      own.signal,
      () => {
        if (dispatched || !current(own) || props.blocked)
          throw Error("device_not_dispatched");
        dispatched = true;
        retain(original);
      },
    );
    if (!current(own)) return;
    const pinned = pinDeviceEvidence(original, reply);
    retain(pinned);
    review.value = null;
    reviewContext = null;
    await readOriginal(pinned, own);
  } catch (e) {
    if (current(own)) failure(e);
  } finally {
    if (current(own)) {
      busy.value = false;
      if (!page.value) void load();
    }
  }
}
async function verify(e: DeviceEvidence) {
  if (
    busy.value ||
    !live(snapshot()) ||
    e.ownerStamp !== props.context.ownerStamp ||
    e.identityVersion > props.context.identityVersion
  )
    return;
  const own = run();
  try {
    await readOriginal(e, own);
  } catch (error) {
    if (current(own)) failure(error);
  } finally {
    if (current(own)) {
      busy.value = false;
      if (!page.value) void load();
    }
  }
}
function key(v: DeviceContext | null) {
  return v === null
    ? ""
    : JSON.stringify([
        v.sessionStamp,
        v.ownerStamp,
        v.identityVersion,
        v.configVersion,
      ]);
}
watch(
  [
    () => props.active,
    () => props.canManage,
    () => props.context.sessionStamp,
    () => props.context.ownerStamp,
    () => props.context.identityVersion,
    () => props.context.configVersion,
    () => key(props.authorityContext()),
  ],
  () => {
    invalidate();
    if (props.active && props.canManage && props.currentContext()) void load();
  },
  { immediate: true, flush: "sync" },
);
watch(
  () => key(props.currentContext()),
  (value) => {
    if (!value) {
      epoch++;
      controller?.abort();
      busy.value = false;
    } else if (!page.value && !busy.value) void load();
  },
  { flush: "sync" },
);
watch(
  [code, expires],
  () => {
    if (!busy.value) {
      review.value = null;
      reviewContext = null;
    }
  },
  { flush: "sync" },
);
watch(
  () => props.recoveries,
  (value) => merge(value),
);
watch(
  [
    busy,
    () => ownEvidence.value.length > 0 || invalidRecovery.value,
    () => review.value !== null,
  ],
  () =>
    emit(
      "mutation-state",
      busy.value,
      ownEvidence.value.length > 0 || invalidRecovery.value,
      review.value !== null,
    ),
  { immediate: true },
);
onUnmounted(() => {
  alive = false;
  invalidate();
});
</script>
<template>
  <section class="surface" :aria-label="t('title')">
    <h2>{{ t("title") }}</h2>
    <p>{{ t("boundary") }}</p>
    <p>{{ t("independent") }}</p>
    <p>{{ t("expiryBoundary") }}</p>
    <p role="status">{{ busy ? t("loading") : message ? t(message) : "" }}</p>
    <button :disabled="busy || !live(context)" @click="load()">
      {{ t("refresh") }}
    </button>
    <p v-if="page && !page.available">{{ t("disabled") }}</p>
    <p v-if="invalidRecovery || ownEvidence.length" class="danger" role="alert">
      {{ t("unknown") }}
    </p>
    <ul>
      <li v-for="e in ownEvidence" :key="deviceEvidenceKey(e)">
        <p :id="'device-original-' + e.planId" class="technical-wrap">
          <code>{{ e.operation }} · {{ e.deviceId }} · {{ e.planId }}</code>
        </p>
        <div class="actions">
          <button
            type="button"
            :aria-describedby="'device-original-' + e.planId"
            :disabled="
              busy ||
              !live(context) ||
              e.identityVersion > context.identityVersion
            "
            @click="verify(e)"
          >
            {{ t("verify") }}
          </button>
        </div>
      </li>
    </ul>
    <form
      id="device-approve-form"
      novalidate
      @submit.prevent="prepare()"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <label for="device-approve-code">{{ t("code") }}</label
      ><input
        id="device-approve-code"
        v-model="code"
        autocomplete="off"
        :disabled="!canAct"
        :aria-invalid="message === 'invalid'"
        aria-describedby="device-approve-help"
      />
      <label for="device-approve-expires">{{ t("expires") }}</label
      ><input
        id="device-approve-expires"
        v-model="expires"
        :disabled="!canAct"
        :aria-invalid="message === 'invalid'"
        aria-describedby="device-approve-help"
      />
      <p id="device-approve-help">{{ t("invalid") }}</p>
      <button class="primary" :disabled="!canAct">{{ t("prepare") }}</button>
    </form>
    <ApprovalReview
      v-if="review"
      review-id="device-approval-review"
      :locale="locale"
      :busy="busy || blocked || !live(context)"
      :uncertain="ownEvidence.length > 0 || invalidRecovery"
      :expires="review.expires"
      :version="review.version"
      :identity-version="review.identityVersion"
      @execute="execute"
      @cancel="cancelReview"
      ><template #impact
        ><p>{{ t("risk") }}</p>
        <p>{{ t("independent") }}</p></template
      ><template #diff
        ><dl>
          <dt>{{ t("account") }}</dt>
          <dd class="technical-wrap">{{ review.account }}</dd>
          <dt>{{ t("label") }}</dt>
          <dd class="technical-wrap">{{ review.label }}</dd>
          <dt>{{ t("keyDigest") }}</dt>
          <dd class="technical-wrap">
            <code>{{ review.keyDigest }}</code>
          </dd>
          <dt>{{ t("code") }}</dt>
          <dd class="technical-wrap">
            <code>{{ review.code }}</code>
          </dd>
          <dt>{{ t("role") }}</dt>
          <dd class="technical-wrap">
            {{ review.role }} · {{ review.scoped }} ·
            {{ review.serviceNames.join(", ") }}
          </dd>
          <dt>{{ t("expires") }}</dt>
          <dd class="technical-wrap">{{ review.grantExpires }}</dd>
          <dt>{{ t("device") }}</dt>
          <dd class="technical-wrap">
            <code>{{ review.deviceId }}</code>
          </dd>
        </dl>
        <p class="technical-wrap">
          <code>{{ review.operation }} · {{ review.digest }}</code>
        </p></template
      ></ApprovalReview
    >
    <p v-if="page && !page.total">{{ t("empty") }}</p>
    <template v-if="page"
      ><p>
        {{ offset + Math.min(1, page.devices.length) }}–{{
          offset + page.devices.length
        }}
        / {{ page.total }}
      </p>
      <ul>
        <li v-for="d in page.devices" :key="d.id">
          <h3 class="technical-wrap">{{ d.label }}</h3>
          <p class="technical-wrap">
            <code>{{ d.id }}</code>
          </p>
          <p class="technical-wrap">
            {{ t("keyDigest") }}: <code>{{ d.keyDigest }}</code>
          </p>
          <p class="technical-wrap">
            {{ t("role") }}: {{ d.role }} · {{ d.scoped }} ·
            {{ d.serviceNames.join(", ") }}
          </p>
          <p>
            {{ t("created") }}: {{ d.created }} · {{ t("expires") }}:
            {{ d.expires }}
          </p>
          <p>
            {{
              d.revoked ? t("revoked") : d.active ? t("active") : t("inactive")
            }}
            <time v-if="d.revoked">{{ d.revokedAt }}</time>
          </p>
          <button
            class="danger"
            :disabled="!canAct || d.revoked"
            @click="prepare(d)"
          >
            {{ t("revoke") }}
          </button>
        </li>
      </ul>
      <div class="actions">
        <button
          :disabled="busy || offset === 0 || !live(context)"
          @click="load()"
        >
          {{ t("first") }}</button
        ><button
          :disabled="busy || !page.nextOffset || !live(context)"
          @click="load(page.nextOffset, page.version)"
        >
          {{ t("next") }}
        </button>
      </div></template
    >
  </section>
</template>
