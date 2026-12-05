<script setup lang="ts">
import { computed } from "vue";
import type { Spec } from "./api";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
import {
  forwardingObservation,
  type ForwardingCode,
  type StateReadStatus,
} from "./forwarding-diagnostics";
const props = defineProps<{
  service: Spec;
  diagnostics?: unknown;
  readStatus: StateReadStatus;
  locale: Locale;
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const view = computed(() =>
  forwardingObservation(props.service, props.diagnostics),
);
const number = (value: number) =>
  new Intl.NumberFormat(formatLocale(props.locale)).format(value);
const labels: Record<string, MessageKey> = {
  accepted: "forwardingAccepted",
  connected: "forwardingConnected",
  bytesToTarget: "forwardingToTarget",
  bytesToClient: "forwardingToClient",
  dialFailures: "forwardingDialFailures",
  transferFailures: "forwardingTransferFailures",
  sourceRejected: "forwardingSourceRejected",
  localRejected: "forwardingLocalRejected",
  globalRejected: "forwardingGlobalRejected",
  received: "forwardingReceived",
  forwarded: "forwardingForwarded",
  replied: "forwardingReplied",
  oversized: "forwardingOversized",
  sessionRejected: "forwardingSessionRejected",
  writeFailures: "forwardingWriteFailures",
  readFailures: "forwardingReadFailures",
  replyFailures: "forwardingReplyFailures",
  replyOversized: "forwardingReplyOversized",
};
const reasons: Record<ForwardingCode, MessageKey> = {
  no_traffic: "forwardingNoTraffic",
  traffic_observed: "forwardingReasonTraffic",
  source_rejected: "forwardingReasonSource",
  local_budget_rejected: "forwardingReasonLocal",
  global_budget_rejected: "forwardingReasonGlobal",
  dial_failed: "forwardingReasonDial",
  transfer_failed: "forwardingReasonTransfer",
  datagram_oversized: "forwardingReasonOversized",
  session_budget_rejected: "forwardingReasonSession",
  upstream_write_failed: "forwardingReasonWrite",
  upstream_read_failed: "forwardingReasonRead",
  client_write_failed: "forwardingReasonReply",
  reply_oversized: "forwardingReasonReplySize",
  listener_failed: "forwardingReasonListener",
  unknown: "forwardingReasonUnknown",
};
</script>
<template>
  <details
    :id="`forwarding-diagnostics-${service.name}`"
    class="service-published"
    :aria-busy="readStatus === 'reading'"
  >
    <summary>{{ t("forwardingTitle") }}</summary>
    <p class="caption" data-orb-avoid>{{ t("forwardingHelp") }}</p>
    <p :id="`forwarding-status-${service.name}`" role="status">
      {{
        t(
          readStatus === "reading"
            ? "forwardingReading"
            : readStatus === "failed"
              ? "forwardingReadFailed"
              : readStatus !== "current" || view.state === "unavailable"
                ? "forwardingUnavailable"
                : view.state === "no_instance"
                  ? "forwardingNoInstance"
                  : view.state === "no_traffic"
                    ? "forwardingNoTraffic"
                    : "forwardingObserved",
        )
      }}
    </p>
    <template
      v-if="
        readStatus === 'current' &&
        (view.state === 'observed' || view.state === 'no_traffic')
      "
    >
      <p class="caption" data-orb-avoid>{{ t("forwardingGenerationHelp") }}</p>
      <p class="caption" data-orb-avoid>
        {{
          t(view.protocol === "tcp" ? "forwardingTCPHelp" : "forwardingUDPHelp")
        }}
      </p>
      <dl class="proxy-observations" data-orb-avoid>
        <div v-for="(value, key) in view.counters" :key="key">
          <dt>
            {{
              t(
                key === "active"
                  ? view.protocol === "tcp"
                    ? "forwardingTCPActive"
                    : "forwardingUDPActive"
                  : labels[key],
              )
            }}
          </dt>
          <dd :id="`forwarding-counter-${service.name}-${key}`">
            {{ number(value) }}
          </dd>
        </div>
      </dl>
      <p
        v-if="view.state === 'observed'"
        :id="`forwarding-reason-${service.name}`"
      >
        {{ t(reasons[view.code]) }}
      </p>
      <dl>
        <dt>{{ t("forwardingInstance") }}</dt>
        <dd>
          <code
            :id="`forwarding-instance-${service.name}`"
            class="technical-wrap"
            >{{ view.instance }}</code
          >
        </dd>
        <dt>{{ t("forwardingStarted") }}</dt>
        <dd>
          <time :datetime="view.startedAt">{{ view.startedAt }}</time>
        </dd>
        <dt>{{ t("forwardingSampled") }}</dt>
        <dd>
          <time :datetime="view.sampledAt">{{ view.sampledAt }}</time>
        </dd>
        <template v-if="view.at">
          <dt>{{ t("forwardingEventAt") }}</dt>
          <dd>
            <time :datetime="view.at">{{ view.at }}</time>
          </dd>
        </template>
      </dl>
    </template>
  </details>
</template>
