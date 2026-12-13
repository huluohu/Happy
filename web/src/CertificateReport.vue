<script setup lang="ts">
import { computed } from "vue";
import type { CertificateReport as CertificateReportData } from "./api";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{ report: CertificateReportData; locale: Locale }>();
const t = (key: MessageKey) => messages[props.locale][key];
function date(value: string) {
  return new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(value));
}
// Compare UTC observations, not the browser clock. Preserve sub-millisecond
// precision: the server treats the leaf's exact expiry instant as inclusive.
function instant(value: unknown, fractional = false) {
  if (typeof value !== "string") return null;
  const parts = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(
    value,
  );
  if (!parts || (!fractional && parts[2])) return null;
  const time = new Date(parts[1] + "Z");
  if (
    !Number.isFinite(time.valueOf()) ||
    time.toISOString() !== parts[1] + ".000Z"
  )
    return null;
  return parts[1] + "." + (parts[2] ?? "").padEnd(9, "0");
}
const renewal = computed(() => {
  const { renewalWindow: hint, certificates, observedAt } = props.report;
  if (!hint || !["upcoming", "due", "expired"].includes(hint.status))
    return null;
  const start = instant(hint.startsAt);
  if (!start) return null;
  const leaf = certificates[0];
  if (!leaf) return observedAt === undefined ? hint : null;
  const issued = instant(leaf.notBefore),
    end = instant(leaf.notAfter);
  if (!issued || !end || start <= issued || start > end || leaf.isCA)
    return null;
  if (observedAt === undefined) return hint;
  const seen = instant(observedAt, true);
  if (!seen || seen < issued) return null;
  const status = seen > end ? "expired" : seen >= start ? "due" : "upcoming";
  return status === hint.status ? hint : null;
});
</script>
<template>
  <div class="certificate-report-detail">
    <p>
      {{
        t(
          report.currentlyValid
            ? "certificateTimeValid"
            : "certificateTimeInvalid",
        )
      }}
    </p>
    <p>
      {{ t("certificateHostname") }}:
      {{ t(("certificateHost_" + report.hostnameStatus) as MessageKey) }}
    </p>
    <p>
      {{ t("certificateChain") }}:
      {{ t(("certificateChain_" + report.chainStatus) as MessageKey) }}
    </p>
    <div
      v-if="renewal"
      data-testid="certificate-renewal-window"
      :data-status="renewal.status"
    >
      <p>
        {{ t("certificateRenewalWindow") }}:
        <time :datetime="renewal.startsAt">{{
          date(renewal.startsAt)
        }}</time>
        ·
        {{
          t(
            `certificateRenewalWindow_${renewal.status}` as MessageKey,
          )
        }}
      </p>
      <p class="caption">{{ t("certificateRenewalWindowHint") }}</p>
    </div>
    <p class="caption">{{ t("certificateNotTrusted") }}</p>
    <p v-if="report.inputFormat === 'der'" class="caption">
      {{ t("certificateDERNormalized") }}
    </p>
    <p v-if="report.inputFormat === 'der'" class="break-value">
      {{ t("certificateDERInputHash") }}<br /><code
        >SHA-256 {{ report.inputSHA256 }}</code
      >
    </p>
    <p class="break-value">
      <span v-if="report.inputFormat === 'der'"
        >{{ t("certificatePEMMaterialHash") }}<br /></span
      ><code>SHA-256 {{ report.sha256 }}</code>
    </p>
    <article
      v-for="(c, index) in report.certificates"
      :key="c.sha256"
      class="certificate-detail"
    >
      <h3>{{ t("certificateItem") }} {{ index + 1 }}</h3>
      <dl>
        <dt>{{ t("certificateSubject") }}</dt>
        <dd>{{ c.subject || t("none") }}</dd>
        <dt>{{ t("certificateIssuer") }}</dt>
        <dd>{{ c.issuer || t("none") }}</dd>
        <dt>{{ t("certificateSAN") }}</dt>
        <dd>
          {{ [...c.dnsNames, ...c.ipAddresses].join(", ") || t("none") }}
        </dd>
        <dt>{{ t("certificateValidity") }}</dt>
        <dd>
          {{ date(c.notBefore) }} — {{ date(c.notAfter) }} ·
          {{ t(("certificateTime_" + c.timeStatus) as MessageKey) }}
        </dd>
        <dt>{{ t("certificateAlgorithm") }}</dt>
        <dd>{{ c.signatureAlgorithm }} / {{ c.publicKeyAlgorithm }}</dd>
        <dt>SHA-256</dt>
        <dd>
          <code>{{ c.sha256 }}</code>
        </dd>
      </dl>
    </article>
  </div>
</template>
