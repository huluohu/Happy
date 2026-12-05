<script setup lang="ts">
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
      v-if="report.renewalWindow"
      data-testid="certificate-renewal-window"
      :data-status="report.renewalWindow.status"
    >
      <p>
        {{ t("certificateRenewalWindow") }}:
        <time :datetime="report.renewalWindow.startsAt">{{
          date(report.renewalWindow.startsAt)
        }}</time>
        ·
        {{
          t(
            `certificateRenewalWindow_${report.renewalWindow.status}` as MessageKey,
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
