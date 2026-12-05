<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import {
  readComparedCertificate,
  APIError,
  authenticationTransaction,
  type Spec,
  type State,
} from "./api";
import {
  compareCertificateRef,
  pairedCertificateRow,
  type CertificateCompareSide,
} from "./certificate-compare-model";
import { certificateCompareCopy } from "./certificate-compare-locales";
import { messages } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  state: State;
  visible: Spec[];
  active: boolean;
  readStatus: string;
  locale: Locale;
  blocked: boolean;
}>();
const emit = defineEmits<{ unauthorized: [] }>();
const copy = computed(() => certificateCompareCopy[props.locale]);
const rows = computed(() =>
  props.visible.filter((row) => compareCertificateRef(row) !== null),
);
const first = ref(""),
  second = ref("");
const result = ref<[CertificateCompareSide, CertificateCompareSide]>();
const reading = ref(false),
  failed = ref(false);
const scope = computed(() => {
  const {
    sessionStamp,
    ownerStamp,
    version,
    identityVersion,
    canManageAccounts,
    writeBlocked,
  } = props.state;
  if (
    !props.active ||
    props.blocked ||
    props.readStatus !== "current" ||
    writeBlocked ||
    canManageAccounts !== true ||
    !/^[a-f0-9]{64}$/.test(sessionStamp ?? "") ||
    !/^[a-f0-9]{64}$/.test(ownerStamp ?? "") ||
    !Number.isSafeInteger(version) ||
    !Number.isSafeInteger(identityVersion) ||
    (identityVersion ?? 0) < 1
  )
    return "";
  return [sessionStamp, ownerStamp, version, identityVersion].join(":");
});
const fingerprint = computed(() =>
  JSON.stringify(rows.value.map(compareCertificateRef)),
);
const chosen = computed(() => {
  const a = rows.value.find((row) => row.name === first.value),
    b = rows.value.find((row) => row.name === second.value);
  return a && b && a.name !== b.name ? ([a, b] as const) : null;
});
let aborter: AbortController | undefined;
function retire() {
  aborter?.abort();
  aborter = undefined;
  result.value = undefined;
  reading.value = failed.value = false;
}
function clear() {
  retire();
  first.value = second.value = "";
}
watch([scope, fingerprint], clear, { flush: "sync" });
watch([first, second], retire, { flush: "sync" });
onBeforeUnmount(clear);

async function compare() {
  if (!scope.value || !chosen.value || reading.value) return;
  retire();
  const version = props.state.version,
    original = scope.value,
    session = props.state.sessionStamp ?? "",
    identity = fingerprint.value,
    selected = chosen.value;
  const owned = new AbortController();
  aborter = owned;
  const current = () =>
    aborter === owned &&
    !owned.signal.aborted &&
    scope.value === original &&
    fingerprint.value === identity;
  reading.value = true;
  try {
    const pair = await authenticationTransaction(async () => {
      const read = async (row: Spec) => {
        if (!current()) throw Error("certificate_comparison_superseded");
        const observed = await readComparedCertificate(
          row.name,
          session,
          owned.signal,
        );
        const projected = pairedCertificateRow(row, version, observed);
        if (!current() || !projected)
          throw Error("certificate_comparison_unavailable");
        return projected;
      };
      const a = await read(selected[0]);
      const b = await read(selected[1]);
      return [a, b] as const;
    }, current);
    if (current()) result.value = [...pair];
  } catch (e) {
    if (current()) {
      failed.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (current()) reading.value = false;
  }
}
</script>
<template>
  <section v-if="scope && rows.length >= 2" class="surface technical-wrap">
    <h2>{{ copy[0] }}</h2>
    <p class="caption">{{ copy[5] }}</p>
    <label for="cert-compare-first">{{ copy[1] }}</label>
    <select id="cert-compare-first" v-model="first" :disabled="reading">
      <option value="">{{ messages[locale].none }}</option>
      <option
        v-for="row in rows"
        :key="row.name"
        :value="row.name"
        :disabled="row.name === second"
      >
        {{ row.name }}
      </option>
    </select>
    <label for="cert-compare-second">{{ copy[2] }}</label>
    <select id="cert-compare-second" v-model="second" :disabled="reading">
      <option value="">{{ messages[locale].none }}</option>
      <option
        v-for="row in rows"
        :key="row.name"
        :value="row.name"
        :disabled="row.name === first"
      >
        {{ row.name }}
      </option>
    </select>
    <div class="actions">
      <button
        id="cert-compare-run"
        type="button"
        :disabled="reading || !chosen"
        @click="compare"
      >
        {{ copy[3] }}
      </button>
      <button type="button" :disabled="!first && !second" @click="clear">
        {{ copy[4] }}
      </button>
    </div>
    <p v-if="failed || reading" role="status">
      {{ failed ? copy[6] : messages[locale].pending }}
    </p>
    <div v-if="result" id="cert-compare-result" aria-live="polite">
      <p>
        {{ copy[5] }}
        {{
          result[0].bundleSHA256 === result[1].bundleSHA256 ? copy[8] : copy[9]
        }}
      </p>
      <article v-for="side in result" :key="side.name">
        <h3>{{ side.name }}</h3>
        <dl>
          <dt>SHA-256</dt>
          <dd>
            <code>{{ side.bundleSHA256 }}</code>
          </dd>
          <dt>{{ copy[7] }}</dt>
          <dd>
            <code>{{ side.firstSHA256 }}</code>
          </dd>
          <dt>{{ messages[locale].certificateValidity }}</dt>
          <dd>
            <time :datetime="side.notBefore">{{ side.notBefore }}</time> ·
            <time :datetime="side.notAfter">{{ side.notAfter }}</time>
          </dd>
          <dt>{{ messages[locale].certificateSAN }}</dt>
          <dd>{{ side.names.join(", ") || messages[locale].none }}</dd>
        </dl>
      </article>
    </div>
  </section>
</template>
