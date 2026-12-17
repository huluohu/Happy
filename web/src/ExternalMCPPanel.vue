<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import ExternalMCPOAuthPanel from "./ExternalMCPOAuthPanel.vue";
import { messages } from "./locales";
import { davRegistryCopy } from "./dav-registry-locales";
import {
  mcpExternalCopy,
  mcpClearOutputCopy,
  mcpUnconfirmedReviewCopy,
  mcpOwnerActivationCopy,
  mcpAssistantCopy,
  mcpAssistantDisconnectCopy,
  mcpAssistantResourceCopy,
  mcpProviderCredentialsRejectedCopy,
  mcpResourceCopy,
  mcpResourcePagesCopy,
  mcpResourceReadCopy,
  mcpResourceApprovalExpiredCopy,
  mcpResourceChangedCopy,
} from "./mcp-external-locales";
import { sameMCPContext, type MCPContext } from "./mcp-model";
import type { Locale } from "./preferences";
import {
  cancelExternalMCP,
  executeExternalMCP,
  previewExternalMCP,
  readExternalMCP,
  type AssistantExternalMode,
  type ExternalAction,
  type ExternalResult,
  type ExternalReview,
  type ExternalState,
} from "./mcp-external-api";

const props = defineProps<{
  active: boolean;
  blocked: boolean;
  assistantMode?: AssistantExternalMode | null;
  locale: Locale;
  context: MCPContext;
  current: () => MCPContext | null;
}>();
const copy = computed(() => mcpExternalCopy[props.locale]);
const activationCopy = computed(() => mcpOwnerActivationCopy[props.locale]);
const resourcePagesCopy = computed(() => mcpResourcePagesCopy[props.locale]);
const resourcesCopy = computed(() => mcpResourceCopy[props.locale]);
const resourceReadCopy = computed(() => mcpResourceReadCopy[props.locale]);
const privateIPv4Label = computed(() => davRegistryCopy[props.locale].private);
const common = computed(() => messages[props.locale]);
const authority = computed(() => {
  if (!props.active) return "inactive";
  const current = props.current();
  if (!current) return "unavailable";
  return sameMCPContext(props.context, current) ? "live" : "inactive";
});
const authorityLive = computed(() => authority.value === "live");
const state = ref<ExternalState | null>(null);
const review = ref<ExternalReview | null>(null);
const result = ref<ExternalResult | null>(null);
const busy = ref(false);
const uncertain = ref(false);
const checkedAfterUncertainty = ref(false);
const lastReadUnconfirmed = ref(false);
const notice = ref("");
const statusButton = ref<HTMLButtonElement | null>(null);
let pending: AbortController | null = null;
let confirming: ExternalAction | null = null;
let reviewFence = 0;
let statusVisit = 0;
// Only provider payloads belong to this view. Clearing them must not dismiss
// a disconnect receipt, an uncertain outcome, or a pending approval.
function isProviderOutput(r: ExternalResult | null) {
  return (
    r?.state === "listed" ||
    r?.state === "resources_listed" ||
    r?.state === "resource_pages_listed" ||
    r?.state === "called" ||
    r?.state === "resource_read"
  );
}
function clearOutput() {
  if (isProviderOutput(result.value)) result.value = null;
}
watch(
  () => props.blocked,
  (blocked) => {
    if (!blocked) return;
    reviewFence++;
    clearOutput();
    // A displayed but unused approval belongs to the view before the hold.
    // Retire the local plan, never the endpoint connection.
    if (review.value && !busy.value) void cancelReview(true);
  },
  { flush: "sync" },
);

function reset(keepWarning = false) {
  pending?.abort();
  pending = null;
  state.value = review.value = result.value = null;
  busy.value = false;
  uncertain.value = keepWarning && (uncertain.value || confirming !== null);
  lastReadUnconfirmed.value =
    keepWarning &&
    (lastReadUnconfirmed.value ||
      confirming === "call" ||
      confirming === "resource-read");
  confirming = null;
  checkedAfterUncertainty.value = false;
  notice.value = "";
}
// A fresh context object is not an authority change. Losing current state,
// even briefly, still destroys all approvals and any displayed provider data.
// Keep only unresolved warnings across a same-scope dashboard refresh.
watch(
  [
    authority,
    () => props.context.owner,
    () => props.context.session,
    () => props.context.identityVersion,
    () => props.context.configVersion,
  ],
  ([now, ...scope], [before, ...prior]) => {
    reset(
      now !== "inactive" &&
        before !== "inactive" &&
        scope.every((value, i) => value === prior[i]),
    );
  },
  { flush: "sync" },
);
onUnmounted(reset);

function allowsAssistantAction(action: ExternalAction) {
  if (action === "authorize") return props.assistantMode !== "disconnect";
  if (props.assistantMode === "tool") return action === "call";
  if (props.assistantMode === "disconnect") return action === "disconnect";
  if (props.assistantMode === "resource")
    return (
      action === "resources" ||
      action === "resource-preview" ||
      action === "resource-read"
    );
  return true;
}
const actions = computed(() => {
  if (state.value?.state === "approval_required") {
    return [
      ...(!state.value.accessExpired
        ? [
            {
              action: "authorize" as const,
              label: activationCopy.value[1],
              impact: activationCopy.value[2],
            },
          ]
        : []),
      {
        action: "disconnect" as const,
        label: copy.value[4],
        impact: copy.value[13],
      },
    ].filter((a) => allowsAssistantAction(a.action));
  }
  return [
    ...(!state.value?.accessExpired
      ? [
          {
            action: "list" as const,
            label: copy.value[3],
            impact: copy.value[15],
          },
        ]
      : []),
    ...(!state.value?.accessExpired && state.value?.resourceNames
      ? [
          {
            action: "resources" as const,
            label: resourcesCopy.value[0],
            impact: resourcesCopy.value[1],
          },
          {
            action: "resource-pages" as const,
            label: resourcePagesCopy.value[0],
            impact: resourcePagesCopy.value[1],
          },
        ]
      : []),
    {
      action: "disconnect" as const,
      label: copy.value[4],
      impact: copy.value[13],
    },
    ...(!state.value?.accessExpired && state.value?.tool
      ? [
          {
            action: "call" as const,
            label: copy.value[18],
            impact: copy.value[19],
          },
        ]
      : []),
    ...(state.value?.revocationEndpoint
      ? [
          {
            action: "revoke" as const,
            label: copy.value[5],
            impact: copy.value[14],
          },
        ]
      : []),
  ].filter((item) => allowsAssistantAction(item.action));
});
const selected = computed(() => {
  switch (review.value?.action) {
    case "resource-preview":
      return {
        label: resourceReadCopy.value[0],
        impact: resourceReadCopy.value[1],
      };
    case "resource-read":
      return {
        label: resourceReadCopy.value[2],
        impact: resourceReadCopy.value[3],
      };
    default:
      return actions.value.find((a) => a.action === review.value?.action);
  }
});
const held = computed(
  () =>
    !authorityLive.value ||
    props.blocked ||
    busy.value ||
    uncertain.value ||
    !!review.value,
);
const resultLabel = computed(() =>
  result.value?.state === "provider_request_accepted"
    ? copy.value[11]
    : result.value?.state === "disconnected"
      ? copy.value[6]
      : "",
);
const stateLabel = computed(() =>
  state.value?.state === "disconnected"
    ? copy.value[6]
    : state.value?.state === "refresh_unconfirmed"
      ? copy.value[7]
      : state.value?.accessExpired
        ? copy.value[16]
        : "",
);
function start() {
  if (!authorityLive.value || pending) return null;
  pending = new AbortController();
  busy.value = true;
  notice.value = "";
  return pending;
}
function live(op: AbortController) {
  return pending === op && !op.signal.aborted && authorityLive.value;
}
function statusObservation(op: AbortController) {
  const visit = statusVisit;
  const fence = reviewFence;
  return () =>
    live(op) &&
    visit === statusVisit &&
    fence === reviewFence &&
    !props.blocked;
}
function finish(op: AbortController) {
  if (pending !== op) return;
  pending = null;
  busy.value = false;
}
function code(error: unknown) {
  return typeof error === "object" && error && "message" in error
    ? String(error.message)
    : "";
}
function label(code: string) {
  if (code === "mcp_external_not_enabled") return copy.value[8];
  if (code === "mcp_external_access_expired") return copy.value[16];
  if (code === "mcp_external_resource_approval_expired")
    return mcpResourceApprovalExpiredCopy[props.locale];
  if (code === "mcp_external_resource_changed")
    return mcpResourceChangedCopy[props.locale];
  if (code === "mcp_external_provider_credentials_rejected")
    return mcpProviderCredentialsRejectedCopy[props.locale];
  return copy.value[17];
}
function retainExpiredConnection(error: string) {
  if (
    error !== "mcp_external_access_expired" ||
    state.value?.state !== "connected"
  )
    return false;
  clearOutput();
  state.value = { ...state.value, accessExpired: true };
  notice.value = "";
  return true;
}
async function check() {
  if (props.blocked || review.value) return;
  const op = start();
  if (!op) return;
  const currentStatus = statusObservation(op);
  // Connection status is not a receipt for an earlier external operation.
  checkedAfterUncertainty.value = false;
  review.value = result.value = null;
  // A superseded refresh must not silently restore the previous resource
  // actions. Keep any separate browser authorization workflow mounted.
  if (
    state.value?.state === "approval_required" ||
    (state.value?.state === "connected" && !state.value.browserReauthorize)
  )
    state.value = null;
  try {
    const r = await readExternalMCP(props.context, op.signal);
    if (currentStatus()) {
      state.value = r;
      checkedAfterUncertainty.value = uncertain.value;
    }
  } catch (error) {
    if (currentStatus()) {
      state.value = null;
      notice.value = code(error);
    }
  } finally {
    finish(op);
  }
}
function acknowledgeUnconfirmed() {
  if (
    !authorityLive.value ||
    props.blocked ||
    busy.value ||
    !uncertain.value ||
    !checkedAfterUncertainty.value
  )
    return;
  uncertain.value = checkedAfterUncertainty.value = false;
}
const resourceRows = computed(() => {
  const listed = result.value;
  return listed?.state === "resources_listed" ||
    listed?.state === "resource_pages_listed"
    ? listed.names.map((name) => ({ name }))
    : [];
});
function previewResource(row: { name: string }, event: MouseEvent) {
  // Same-name resources may belong to different lists or provider sessions.
  // An old row cannot select a resource from a replacement list.
  if (resourceRows.value.includes(row))
    return preview("resource-preview", event, row.name);
}
function previewVisible(item: { action: ExternalAction }, event: MouseEvent) {
  // A queued click belongs to its displayed grant, not a replacement tool.
  if (actions.value.some((current) => current === item))
    return preview(item.action, event);
}
async function preview(
  action: ExternalAction,
  event?: MouseEvent,
  resource?: string,
) {
  const target =
    action === "revoke"
      ? state.value?.revocationEndpoint
      : state.value?.endpoint;
  if (held.value || !target || !allowsAssistantAction(action)) return;
  // A queued click may outlive the action buttons after local expiry.
  if (
    state.value?.accessExpired &&
    action !== "disconnect" &&
    action !== "revoke"
  )
    return;
  // A removed listing can still have a queued selection handler.
  if (
    action === "resource-preview" &&
    (!resource ||
      result.value?.state !== "resources_listed" ||
      result.value.limited ||
      !result.value.names.includes(resource))
  )
    return;
  const op = start();
  if (!op) return;
  const starter = event?.currentTarget;
  const originMode = props.assistantMode;
  const fence = reviewFence;
  if (action === "resource-preview") result.value = null;
  try {
    const r = await previewExternalMCP(
      action,
      target,
      props.context,
      op.signal,
      action === "call" ? state.value?.tool : undefined,
      state.value?.privateIP,
      resource,
    );
    if (!live(op)) return;
    if (
      fence !== reviewFence ||
      props.blocked ||
      (originMode && props.assistantMode !== originMode)
    ) {
      // This local plan was never shown for confirmation. Retire it even
      // when a management block has already cleared by the time it arrives.
      await cancelExternalMCP(r.id, props.context, op.signal);
    } else {
      review.value = r;
      void nextTick(() => {
        if (
          authorityLive.value &&
          review.value?.id === r.id &&
          starter &&
          document.activeElement === starter
        )
          document.getElementById("mcp-external-review")?.focus();
      });
    }
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      if (retainExpiredConnection(notice.value)) return;
      // Another owner view may have disconnected, or the operation may no
      // longer be offered. Require a fresh check; this is not a revoke receipt.
      if (
        notice.value === "mcp_external_not_available" ||
        notice.value === "mcp_external_forbidden" ||
        notice.value === "mcp_external_not_enabled" ||
        notice.value === "mcp_external_review_required" ||
        notice.value === "mcp_external_unconfirmed"
      ) {
        clearOutput();
        state.value = null;
      }
    }
  } finally {
    finish(op);
  }
}
async function execute() {
  const approved = review.value;
  if (
    !approved ||
    !authorityLive.value ||
    busy.value ||
    props.blocked ||
    uncertain.value ||
    !allowsAssistantAction(approved.action)
  )
    return;
  // The provider body approval is separate from identifying its resource.
  // An expired read does not dispatch, retry or cancel anything remotely.
  if (
    approved.action === "resource-read" &&
    !(Date.parse(approved.expires) > Date.now())
  ) {
    review.value = result.value = null;
    notice.value = "mcp_external_resource_approval_expired";
    return;
  }
  const op = start();
  if (!op) return;
  const originMode = props.assistantMode;
  const fence = reviewFence;
  const currentStatus = statusObservation(op);
  result.value = null;
  try {
    confirming = approved.action;
    const r = await executeExternalMCP(approved, props.context, op.signal);
    if (live(op)) {
      confirming = null;
      // Even when the orb closed, a consumed authorization is not reusable.
      if (r.state === "authorized") state.value = null;
      if (originMode && props.assistantMode !== originMode) {
        // Metadata approval can create a second, still-unused local approval
        // after the assistant is closed. Retire it too. Do not surface results
        // from a closed visit.
        if (r.state === "resource_review")
          await cancelExternalMCP(r.review.id, props.context, op.signal);
        if (r.state === "disconnected") state.value = { state: "disconnected" };
        return;
      }
      if (r.state === "authorized") {
        // A hold or visit change requires a new manual status check.
        if (!currentStatus()) return;
        let next: ExternalState;
        try {
          next = await readExternalMCP(props.context, op.signal);
        } catch (error) {
          if (!currentStatus()) return;
          throw error;
        }
        if (!currentStatus()) return;
        if (next.state !== "connected")
          throw Error("mcp_external_review_required");
        state.value = next;
        return;
      }
      if (r.state === "resource_review") {
        // Metadata approval is not body approval. If management became
        // blocked while identifying this resource, retire the unused plan.
        if (fence !== reviewFence || props.blocked) {
          await cancelExternalMCP(r.review.id, props.context, op.signal);
          return;
        }
        review.value = r.review;
        void nextTick(() => {
          if (authorityLive.value && review.value?.id === r.review.id)
            document.getElementById("mcp-external-review")?.focus();
        });
        return;
      }
      // The read may already have happened. Never replay it or display its
      // payload to a view restored after a management hold.
      if (isProviderOutput(r) && (fence !== reviewFence || props.blocked))
        return;
      result.value = r;
      if (r.state === "called" || r.state === "resource_read")
        lastReadUnconfirmed.value = false;
      if (r.state === "disconnected" || r.state === "provider_request_accepted")
        state.value = { state: "disconnected" };
    }
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      if (retainExpiredConnection(notice.value)) return;
      // The saved source is unchanged. Offer a fresh, separately approved
      // listing, but never retain the previous review or send a new read.
      if (notice.value === "mcp_external_resource_changed") return;
      state.value = null;
      if (
        notice.value === "mcp_external_provider_unconfirmed_local_disconnected"
      )
        state.value = { state: "disconnected" };
      if (
        notice.value === "mcp_external_unconfirmed" ||
        notice.value === "mcp_external_call_unconfirmed" ||
        notice.value === "mcp_external_resource_unconfirmed" ||
        notice.value ===
          "mcp_external_provider_unconfirmed_local_disconnected" ||
        !notice.value.startsWith("mcp_external_")
      ) {
        uncertain.value = true;
        if (approved.action === "call" || approved.action === "resource-read")
          lastReadUnconfirmed.value = true;
      }
    }
  } finally {
    if (pending === op) confirming = null;
    if (live(op) && approved.id === review.value?.id) review.value = null;
    finish(op);
  }
}
async function cancelReview(retireImmediately = false) {
  const approved = review.value;
  if (!approved) return;
  const op = start();
  if (!op) return;
  const session = props.context.session;
  if (retireImmediately) review.value = null;
  try {
    await cancelExternalMCP(approved.id, props.context, op.signal);
  } catch (error) {
    if (live(op)) {
      notice.value = code(error);
      state.value = null;
    }
  } finally {
    if (live(op)) review.value = null;
    finish(op);
  }
  void nextTick(() => {
    if (
      authorityLive.value &&
      session === props.context.session &&
      document.activeElement === document.body
    )
      statusButton.value?.focus();
  });
}
function prepareAssistantRead() {
  if (
    busy.value ||
    review.value ||
    uncertain.value ||
    lastReadUnconfirmed.value ||
    state.value?.state === "oauth_pending" ||
    props.blocked
  )
    return false;
  // A new assistant visit never inherits a previous call's payload.
  state.value = result.value = null;
  notice.value = "";
  return true;
}
defineExpose({ prepareAssistantRead });
watch(
  () => props.assistantMode,
  (mode, previousMode) => {
    // Closing the orb can leave the same owner and MCP tab active.
    statusVisit++;
    if (previousMode && mode !== previousMode) {
      result.value = null;
      if (review.value && !busy.value) void cancelReview();
    }
  },
  { flush: "sync" },
);
</script>

<template>
  <section
    v-if="authorityLive"
    class="surface"
    aria-labelledby="mcp-external-title"
    data-testid="external-mcp"
  >
    <h2 id="mcp-external-title" tabindex="-1">{{ copy[0] }}</h2>
    <p>
      {{
        assistantMode === "resource"
          ? mcpAssistantResourceCopy[locale][1]
          : assistantMode === "tool"
            ? mcpAssistantCopy[locale][1]
            : assistantMode === "disconnect"
              ? mcpAssistantDisconnectCopy[locale][1]
              : copy[1]
      }}
    </p>
    <div class="actions">
      <button
        ref="statusButton"
        type="button"
        :disabled="blocked || busy || !!review"
        data-testid="external-mcp-check"
        @click="check"
      >
        {{ copy[2] }}
      </button>
      <template
        v-if="
          state?.state === 'connected' || state?.state === 'approval_required'
        "
      >
        <button
          v-for="a in actions"
          :key="a.action"
          type="button"
          :disabled="held"
          :data-testid="'external-mcp-' + a.action"
          @click="previewVisible(a, $event)"
        >
          {{ a.label }}
        </button>
      </template>
    </div>
    <p v-if="state?.state === 'approval_required'" role="status">
      {{ activationCopy[0] }}
    </p>
    <p v-if="busy" role="status">{{ common.pending }}</p>
    <p v-if="state?.endpoint" class="technical-wrap">
      <bdi>{{ state.endpoint }}</bdi>
      <span v-if="state.privateIP">
        · {{ privateIPv4Label }}: <bdi>{{ state.privateIP }}</bdi></span
      >
    </p>
    <ExternalMCPOAuthPanel
      v-if="
        !assistantMode &&
        state &&
        (state.state === 'oauth_pending' || state.browserReauthorize)
      "
      :locale="locale"
      :identity="context"
      :source="state"
      :blocked="blocked || busy || !!review"
      @connected="check"
    />
    <p v-if="notice && !uncertain" role="alert">{{ label(notice) }}</p>
    <!-- Reading local connection status cannot confirm a provider's result. -->
    <p v-if="uncertain || lastReadUnconfirmed" role="alert">
      {{
        checkedAfterUncertainty ? mcpUnconfirmedReviewCopy[locale][0] : copy[12]
      }}
    </p>
    <button
      v-if="uncertain && checkedAfterUncertainty"
      type="button"
      :disabled="busy || blocked"
      data-testid="external-mcp-acknowledge-unconfirmed"
      @click="acknowledgeUnconfirmed"
    >
      {{ mcpUnconfirmedReviewCopy[locale][1] }}
    </button>
    <p v-if="resultLabel || stateLabel" role="status">
      {{ resultLabel || stateLabel }}
    </p>
    <button
      v-if="isProviderOutput(result)"
      type="button"
      :disabled="held"
      data-testid="external-mcp-clear-output"
      @click="clearOutput"
    >
      {{ mcpClearOutputCopy[locale] }}
    </button>
    <template v-if="result?.state === 'listed'">
      <p v-if="result.limited" role="status">{{ copy[10] }}</p>
      <p v-if="!result.names.length" role="status">{{ copy[9] }}</p>
      <ul v-else>
        <li v-for="name in result.names" :key="name" class="technical-wrap">
          <bdi>{{ name }}</bdi>
        </li>
      </ul>
    </template>
    <section
      v-if="
        result?.state === 'resources_listed' ||
        result?.state === 'resource_pages_listed'
      "
      aria-labelledby="mcp-external-resources-result"
    >
      <h3 id="mcp-external-resources-result">{{ resourcesCopy[2] }}</h3>
      <p v-if="result.limited" role="status">
        {{
          result.state === "resource_pages_listed"
            ? resourcePagesCopy[2]
            : resourcesCopy[3]
        }}
      </p>
      <p v-if="!result.names.length" role="status">{{ resourcesCopy[4] }}</p>
      <ul v-else>
        <li v-for="row in resourceRows" :key="row.name" class="technical-wrap">
          <button
            v-if="result.state === 'resources_listed' && !result.limited"
            type="button"
            :disabled="held"
            data-testid="external-mcp-resource-select"
            @click="previewResource(row, $event)"
          >
            <bdi>{{ row.name }}</bdi>
          </button>
          <bdi v-else>{{ row.name }}</bdi>
        </li>
      </ul>
    </section>
    <section
      v-if="result?.state === 'resource_read'"
      aria-labelledby="mcp-external-text-result"
    >
      <h3 id="mcp-external-text-result">
        {{ resourceReadCopy[4] }} <bdi>{{ result.resource }}</bdi>
      </h3>
      <pre class="technical-wrap external-mcp-text">{{ result.text }}</pre>
    </section>
    <section
      v-if="result?.state === 'called'"
      aria-labelledby="mcp-external-tool-result"
    >
      <h3 id="mcp-external-tool-result">
        {{ copy[20] }} <bdi>{{ result.tool }}</bdi>
      </h3>
      <pre class="technical-wrap external-mcp-text">{{ result.text }}</pre>
    </section>
    <ApprovalReview
      v-if="review && selected"
      :key="review.id"
      :locale="locale"
      :busy="busy || blocked"
      :uncertain="false"
      :expires="review.expires"
      :version="context.configVersion"
      :identity-version="context.identityVersion"
      :execute-label="selected.label"
      :intent="
        review.action === 'list' ||
        review.action === 'resources' ||
        review.action === 'resource-pages' ||
        review.action === 'resource-preview' ||
        review.action === 'resource-read'
          ? undefined
          : 'danger'
      "
      review-id="mcp-external-review"
      @execute="execute"
      @cancel="cancelReview"
    >
      <template #impact
        ><p>{{ selected.impact }}</p></template
      >
      <template #diff
        ><p class="technical-wrap">
          <bdi>{{ review.target }}</bdi>
          <bdi v-if="review.tool"> · {{ review.tool }}</bdi>
          <bdi v-if="review.resource"> · {{ review.resource }}</bdi>
          <bdi v-if="review.resourceURI">{{ review.resourceURI }}</bdi>
          <span v-if="review.privateIP">
            · {{ privateIPv4Label }}: <bdi>{{ review.privateIP }}</bdi></span
          >
        </p></template
      >
    </ApprovalReview>
  </section>
</template>

<style scoped>
.external-mcp-text {
  max-inline-size: 100%;
  white-space: pre-wrap;
}
</style>
