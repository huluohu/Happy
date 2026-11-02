<script setup lang="ts">
import { redirectPathMode } from "./service-redirect-model";
import ApprovalReview from "./ApprovalReview.vue";
import type { Plan } from "./api";
import { reviewImpact, reviewRecovery } from "./ddns-model";
import { configurationEvidence } from "./certificate-model";
import { messages } from "./locales";
import { type Locale } from "./preferences";
const props = defineProps<{
  plan: Plan;
  locale: Locale;
  busy: boolean;
  uncertain: boolean;
  reviewId?: string;
}>();
defineEmits<{ execute: []; cancel: [] }>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
</script>
<template>
  <ApprovalReview
    :locale="locale"
    :busy="busy"
    :uncertain="uncertain"
    :expires="plan.expires"
    :version="plan.version"
    :review-id="reviewId"
    @execute="$emit('execute')"
    @cancel="$emit('cancel')"
  >
    <template #impact>
      <p
        v-if="
          plan.operation === 'ipdb.restore' ||
          plan.operation === 'certificate.restore'
        "
      >
        {{ t("ipdbRestoreFrom") }} {{ plan.restoreVersion ?? 0 }}
      </p>
      <p>{{ t(reviewImpact(plan)) }}</p>
      <p
        v-if="plan.after.kind === 'http' && plan.after.target.startsWith('[')"
        data-orb-avoid
      >
        {{ t("backendDNSIPv6Help") }}
      </p>
      <template v-if="plan.after.backendDNS || plan.before?.backendDNS">
        <p id="review-backend-dns-impact" data-orb-avoid>
          {{ t("backendDNSHelp") }}
        </p>
        <p
          v-if="plan.backendDNS"
          id="review-backend-dns-pins"
          class="technical-wrap"
          data-orb-avoid
        >
          {{ t("backendDNSPins") }}
          <code>{{ plan.backendDNS.addresses.join(", ") }}</code
          ><br />
          <template v-if="plan.backendDNS.cnameChain?.length">
            {{ t("backendDNSChain") }}
            <code id="review-backend-dns-chain">{{
              plan.backendDNS.cnameChain.join(" → ")
            }}</code
            ><br />
          </template>
          <span v-if="plan.backendDNS.cnameChain?.length"
            >{{ t("backendDNSChainSchema") }}<br
          /></span>
          <template v-if="plan.backendDNS.selectedAddress"
            >{{ t("backendDNSSelected") }}
            <code id="review-backend-dns-selected">{{
              plan.backendDNS.selectedAddress
            }}</code
            ><br
          /></template>
          <span
            v-if="
              plan.after.backendDNS?.family === 'ipv6' ||
              plan.after.backendDNS?.family === 'dual' ||
              plan.after.backendDNS?.resolver.startsWith('[')
            "
            >{{ t("backendDNSIPv6Help") }}<br
          /></span>
          {{ t("backendDNSTTL") }} {{ plan.backendDNS.ttlSeconds }} s ·
          {{ plan.backendDNS.expiresAt }}
        </p>
      </template>
      <p
        v-if="
          plan.after.httpHost?.startsWith('*.') ||
          plan.before?.httpHost?.startsWith('*.')
        "
        id="review-wildcard-impact"
        data-orb-avoid
      >
        {{ t("wildcardHelp") }}
      </p>
      <p
        v-if="plan.after.kind === 'http' && plan.after.httpHost"
        class="technical-wrap"
        data-orb-avoid
      >
        {{
          t(
            plan.httpDomainMode === "canonical"
              ? "domainCanonicalReview"
              : plan.httpDomainMode === "legacy-retained"
                ? "domainLegacyReview"
                : "domainUnverifiedReview",
          )
        }}
        <code
          :id="
            plan.httpDomainMode === 'canonical'
              ? 'review-domain-canonical'
              : 'review-domain-legacy'
          "
          >{{ plan.after.httpHost }}</code
        >
      </p>
      <p
        v-if="plan.after.kind === 'http' && plan.after.httpHost"
        data-orb-avoid
      >
        {{ t("domainSafetyHelp") }}
      </p>
      <p
        v-if="plan.after.kind === 'http' || plan.before?.kind === 'http'"
        id="review-shared-http-impact"
        data-orb-avoid
      >
        {{ t("sharedHTTPHelp") }}
      </p>
      <template
        v-if="
          plan.after.httpAction === 'redirect' ||
          plan.before?.httpAction === 'redirect'
        "
        ><p>{{ t("redirectHelp") }}</p>
        <p>{{ t("redirectRisk") }}</p>
        <p
          v-if="
            redirectPathMode(plan.after.httpRedirectURL ?? '') !== 'fixed' ||
            redirectPathMode(plan.before?.httpRedirectURL ?? '') !== 'fixed'
          "
        >
          {{ t("redirectPathHelp") }}
        </p></template
      >
      <p
        v-if="
          plan.after.httpResponseHeaders?.length ||
          plan.before?.httpResponseHeaders?.length
        "
      >
        {{ t("responseHeadersHelp") }}
      </p>
      <p
        v-if="plan.after.httpPlaintext || plan.before?.httpPlaintext"
        data-orb-avoid
      >
        {{ t("plaintextRouteHelp") }}
      </p>
      <p v-if="plan.after.httpCORS || plan.before?.httpCORS">
        {{ t("corsHint") }} {{ t("corsHelp") }}
      </p>
      <p
        v-if="
          plan.after.httpCORS?.exposeHeaders?.length ||
          plan.before?.httpCORS?.exposeHeaders?.length
        "
      >
        {{ t("corsExposeHint") }} {{ t("corsExposeRules") }}
      </p>
      <p v-if="plan.after.network || plan.before?.network">
        {{ t("networkRisk") }}
      </p>
    </template>
    <template #diff>
      <div>
        <h3>{{ t("before") }}</h3>
        <pre>{{
          plan.before
            ? JSON.stringify(configurationEvidence(plan.before), null, 2)
            : t("none")
        }}</pre>
      </div>
      <div>
        <h3>{{ t("after") }}</h3>
        <pre>{{
          JSON.stringify(configurationEvidence(plan.after), null, 2)
        }}</pre>
      </div>
    </template>
    <template #recovery
      ><p>{{ t(reviewRecovery(plan)) }}</p></template
    >
  </ApprovalReview>
</template>
