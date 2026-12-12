<script setup lang="ts">
import { computed } from "vue";
import { cloudflareConfigText } from "./cloudflare-config-locales";
import { grpcMessages } from "./grpc-locales";
import { ordinaryTCP, tcpResourceEffective } from "./tcp-resource-model.ts";
import HTTPTextReview from "./HTTPTextReview.vue";
import { additionalSourceIPs } from "./service-network-model";
import { isHTTPProxy, isHTTPTextAction } from "./service-http-model";
import BackendPoolReview from "./BackendPoolReview.vue";
import { redirectPathMode } from "./service-redirect-model";
import ApprovalReview from "./ApprovalReview.vue";
import { staticIndexOrder } from "./static-site-policy";
import type { HTTPTransferPolicy, Plan, Spec } from "./api";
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
function forwardingProtocol(spec: Spec) {
  if (ordinaryTCP(spec)) return "TCP";
  return spec.kind === "udp" ? "UDP" : null;
}
const addedSources = computed(() =>
  additionalSourceIPs(props.plan.before, props.plan.after),
);
function webListener(s: Spec) {
  return s.kind === "http" || s.kind === "static";
}
function transferSummary(p?: HTTPTransferPolicy) {
  return p
    ? `${p.version} · ${t("transferTotal")}: ${p.totalSeconds} · ${t("transferUpload")}: ${p.uploadSeconds} · ${t("transferHeader")}: ${p.responseHeaderSeconds}`
    : t("transferLegacy");
}
const staticIndexRows = computed(() =>
  (
    [
      ["before", props.plan.before],
      ["after", props.plan.after],
    ] as const
  )
    .filter(([, side]) => side?.kind === "static")
    .map(([key, side]) => ({
      key,
      state: side?.staticPolicy
        ? staticIndexOrder(side.staticPolicy)
        : undefined,
    })),
);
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
        v-if="plan.after.kind === 'stun' && plan.after.stun"
        class="technical-wrap"
      >
        {{ t("protocol") }}:
        {{ plan.after.stun.transport === "tcp" ? "TCP" : "UDP" }} ·
        {{ t("stunServer") }}: <bdi>{{ plan.after.stun.server }}</bdi> ·
        {{ t("stunTimeoutLabel") }}: {{ plan.after.stun.timeoutMs }} ·
        {{ t("stunAttempts") }}: {{ plan.after.stun.attempts }}
      </p>
      <template
        v-if="plan.after.kind === 'grpc' || plan.before?.kind === 'grpc'"
      >
        <p
          v-for="key in [
            'access',
            'tls',
            'effect',
            'protocol',
            'limits',
            'recovery',
          ] as const"
          :key="key"
          data-orb-avoid
        >
          {{ grpcMessages[locale][key] }}
        </p>
      </template>
      <template
        v-if="
          ordinaryTCP(plan.after) || (plan.before && ordinaryTCP(plan.before))
        "
      >
        <p
          v-if="plan.before && ordinaryTCP(plan.before)"
          id="review-tcp-before"
          class="technical-wrap"
          data-orb-avoid
        >
          {{ t("before") }} · {{ t("tcpResourceEffective") }} ·
          {{ t("tcpMaxConnections") }}:
          {{ tcpResourceEffective(plan.before).maxConnections }} ·
          {{ t("tcpIdleSeconds") }}:
          {{ tcpResourceEffective(plan.before).idleSeconds }}
        </p>
        <p
          v-if="ordinaryTCP(plan.after)"
          id="review-tcp-after"
          class="technical-wrap"
          data-orb-avoid
        >
          {{ t("after") }} · {{ t("tcpResourceEffective") }} ·
          {{ t("tcpMaxConnections") }}:
          {{ tcpResourceEffective(plan.after).maxConnections }} ·
          {{ t("tcpIdleSeconds") }}:
          {{ tcpResourceEffective(plan.after).idleSeconds }}
        </p>
        <p data-orb-avoid>{{ t("tcpResourceHelp") }}</p>
        <p data-orb-avoid>{{ t("tcpResourceCompatibility") }}</p>
      </template>
      <dl
        v-if="forwardingProtocol(plan.after)"
        class="technical-wrap"
        data-orb-avoid
      >
        <template
          v-for="[phase, spec] in [
            ['before', plan.before],
            ['after', plan.after],
          ] as const"
          :key="phase"
        >
          <dt>{{ t(phase) }}</dt>
          <dd :id="'review-forwarding-' + phase">
            <template v-if="spec && forwardingProtocol(spec)">
              {{ t("protocol") }}: {{ forwardingProtocol(spec) }} ·
              {{ t("name") }}: <code>{{ spec.name }}</code> · {{ t("listen") }}:
              <code>{{ spec.listen }}</code> · {{ t("target") }}:
              <code>{{ spec.target }}</code> ·
              {{
                t(spec.enabled ? "ipdbHistoryEnabled" : "ipdbHistoryDisabled")
              }}
            </template>
            <template v-else>{{ t("none") }}</template>
          </dd>
        </template>
      </dl>
      <template v-if="plan.after.kind === 'wol' || plan.before?.kind === 'wol'">
        <p data-orb-avoid>{{ t("wolBoundary") }}</p>
        <p data-orb-avoid>
          {{
            t(plan.operation === "wol.send" ? "wolReviewTarget" : "wolSaveHelp")
          }}
        </p>
        <p
          v-if="plan.before?.wol?.group || plan.after.wol?.group"
          data-orb-avoid
        >
          {{ t("wolGroup") }}:
          <bdi>{{ plan.before?.wol?.group || t("wolUngrouped") }}</bdi> →
          <bdi>{{ plan.after.wol?.group || t("wolUngrouped") }}</bdi>
        </p>
        <pre v-if="plan.wol" class="technical-wrap" data-orb-avoid>{{
          JSON.stringify(plan.wol, null, 2)
        }}</pre>
        <p v-if="plan.wol?.frontier.unknownCount" data-orb-avoid>
          {{ t("wolUnknownWarning") }}
        </p>
      </template>
      <template
        v-if="
          !isHTTPTextAction(plan.after) &&
          (plan.after.httpTransfer ||
            plan.before?.httpTransfer ||
            isHTTPProxy(plan.after))
        "
      >
        <p id="review-transfer-before" class="technical-wrap" data-orb-avoid>
          {{ t("before") }} · {{ t("transferTitle") }}:
          {{ transferSummary(plan.before?.httpTransfer) }}
        </p>
        <p id="review-transfer-after" class="technical-wrap" data-orb-avoid>
          {{ t("after") }} · {{ t("transferTitle") }}:
          {{ transferSummary(plan.after.httpTransfer) }}
        </p>
        <p data-orb-avoid>{{ t("transferHelp") }}</p>
        <p data-orb-avoid>{{ t("transferCost") }}</p>
        <p data-orb-avoid>{{ t("transferRestart") }}</p>
      </template>
      <template v-if="plan.after.httpAuth || plan.before?.httpAuth">
        <template v-if="plan.after.httpAuth && plan.after.enabled">
          <p id="review-business-auth-count" data-orb-avoid>
            {{
              Number.isInteger(plan.businessAuthUserCount) &&
              (plan.businessAuthUserCount ?? 0) >= 1 &&
              (plan.businessAuthUserCount ?? 0) <= 8
                ? t(
                    uncertain
                      ? "businessAuthOriginalCount"
                      : "businessAuthStagedCount",
                  ).replace("{count}", String(plan.businessAuthUserCount))
                : t("businessAuthCountUnavailable")
            }}
          </p>
          <p data-orb-avoid>{{ t("businessAuthReplaceImpact") }}</p>
        </template>
        <p data-orb-avoid>{{ t("businessAuthHelp") }}</p>
        <p data-orb-avoid>{{ t("businessAuthCache") }}</p>
        <p data-orb-avoid>{{ t("businessAuthLifecycle") }}</p>
      </template>
      <template
        v-if="
          staticIndexRows.length &&
          (plan.before?.staticPolicy || plan.after.staticPolicy)
        "
      >
        <div
          v-for="row in staticIndexRows"
          :id="`review-static-index-${row.key}`"
          :key="row.key"
          data-orb-avoid
        >
          <p>
            <strong>{{ t(row.key) }} · {{ t("staticIndexPriority") }}</strong>
          </p>
          <ol v-if="row.state?.length">
            <li v-for="name in row.state" :key="name">
              <code>{{ name }}</code>
            </li>
          </ol>
          <p v-else>
            {{
              t(
                row.state === undefined
                  ? "staticIndexNoPolicy"
                  : row.state === null
                    ? "staticIndexUnavailable"
                    : "none",
              )
            }}
          </p>
        </div>
        <p class="caption">{{ t("staticIndexPriorityHelp") }}</p>
      </template>
      <p
        v-if="plan.after.staticPolicy || plan.before?.staticPolicy"
        data-orb-avoid
      >
        {{ t("staticCache") }}:
        {{ plan.after.staticPolicy?.cacheMode ?? t("none") }}.
        {{ t("staticPolicyHelp") }}
      </p>
      <p
        v-if="
          plan.after.httpAuth ||
          plan.before?.httpAuth ||
          plan.after.kind === 'static' ||
          plan.before?.kind === 'static'
        "
        data-orb-avoid
      >
        {{ t("authStaticSchema") }} {{ t("authStaticStop") }}
      </p>

      <HTTPTextReview
        v-if="
          isHTTPTextAction(plan.after) ||
          (plan.before && isHTTPTextAction(plan.before))
        "
        :before="plan.before?.httpText"
        :after="plan.after.httpText"
        :locale="locale"
      />
      <BackendPoolReview :spec="plan.after" :locale="locale" />
      <p
        v-if="
          plan.operation === 'ipdb.restore' ||
          plan.operation === 'certificate.restore'
        "
      >
        {{ t("ipdbRestoreFrom") }} {{ plan.restoreVersion ?? 0 }}
      </p>
      <div
        v-if="plan.after.kind === 'ipdb' && plan.after.database"
        class="technical-wrap"
        data-orb-avoid
      >
        <p>{{ t("ipdbPriority") }}</p>
        <dl>
          <dt>{{ t("before") }}</dt>
          <dd id="review-ipdb-priority-before">
            <template
              v-if="plan.before?.kind === 'ipdb' && plan.before.database"
            >
              {{ plan.before.name }} · IPv{{ plan.before.database.family }} ·
              {{ plan.before.ipdbPriority || t("ipdbUnordered") }}
            </template>
            <template v-else>{{ t("none") }}</template>
          </dd>
          <dt>{{ t("after") }}</dt>
          <dd id="review-ipdb-priority-after">
            {{ plan.after.name }} · IPv{{ plan.after.database.family }} ·
            {{ plan.after.ipdbPriority || t("ipdbUnordered") }}
          </dd>
        </dl>
      </div>
      <p v-if="plan.after.cloudflareDNS">
        {{ cloudflareConfigText[locale].boundary }}
      </p>
      <p v-else-if="plan.after.kind !== 'wol'">{{ t(reviewImpact(plan)) }}</p>
      <p
        v-if="isHTTPProxy(plan.after) && plan.after.target.startsWith('[')"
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
        v-if="
          (plan.after.kind === 'http' || plan.after.kind === 'static') &&
          plan.after.httpHost
        "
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
        v-if="
          (plan.after.kind === 'http' || plan.after.kind === 'static') &&
          plan.after.httpHost
        "
        data-orb-avoid
      >
        {{ t("domainSafetyHelp") }}
      </p>
      <p
        v-if="
          ['http', 'static'].includes(plan.after.kind ?? '') ||
          ['http', 'static'].includes(plan.before?.kind ?? '')
        "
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
      <template v-if="plan.after.network || plan.before?.network">
        <dl
          class="technical-wrap"
          data-orb-avoid
          v-if="forwardingProtocol(plan.after) || webListener(plan.after)"
        >
          <template
            v-for="[phase, spec] in [
              ['before', plan.before],
              ['after', plan.after],
            ] as const"
            :key="phase"
          >
            <dt>{{ t(phase) }}</dt>
            <dd :id="'review-network-' + phase">
              <template
                v-if="spec && (forwardingProtocol(spec) || webListener(spec))"
              >
                {{
                  t(spec.enabled ? "ipdbHistoryEnabled" : "ipdbHistoryDisabled")
                }}
                ·
                {{
                  forwardingProtocol(spec) ??
                  (spec.frontendProtocol === "https" ? "HTTPS" : "HTTP")
                }}
                <code>{{ spec.listen }}</code>
                <template v-if="webListener(spec)">
                  · Host:
                  <code>{{
                    spec.httpHost || spec.network?.httpAuthority || spec.listen
                  }}</code>
                </template>
                <template v-if="spec.network">
                  <div>
                    {{ t("reviewSourceCIDRs") }}:
                    <code>{{
                      Array.isArray(spec.network.sourceCIDRs)
                        ? spec.network.sourceCIDRs.join(", ")
                        : t("unknown")
                    }}</code>
                  </div>
                  <div v-if="spec.network.targetCIDR">
                    {{ t("networkTarget") }}:
                    <code>{{
                      [spec.network.targetCIDR, spec.network.targetIPv6CIDR]
                        .filter(Boolean)
                        .join(", ")
                    }}</code>
                  </div>
                </template>
                <template v-else> · {{ t("networkLoopback") }}</template>
              </template>
              <template v-else>{{ t("none") }}</template>
            </dd>
          </template>
        </dl>
        <p v-if="addedSources" class="danger" data-orb-avoid>
          {{ t("reviewAddedSources") }}:
          <strong id="review-source-added">{{ addedSources }}</strong
          >.
          {{ t("reviewSourceLimits") }}
        </p>
        <p>{{ t("networkRisk") }}</p>
      </template>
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
      ><p>
        {{
          t(plan.after.kind === "wol" ? "wolUnverified" : reviewRecovery(plan))
        }}
      </p></template
    >
  </ApprovalReview>
</template>
