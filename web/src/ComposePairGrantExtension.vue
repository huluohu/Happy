<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import {
  api,
  APIError,
  ManagementAPIError,
  authenticationTransaction,
  frontendGrantRecoveryPreview,
} from "./api";
import type {
  FrontendGrantReadback,
  FrontendPairRenewal,
} from "./frontend-tls-model";
import type { Locale } from "./preferences";

const props = defineProps<{
  pair: FrontendPairRenewal;
  active: boolean;
  blocked: boolean;
  locale: Locale;
  authority: string;
  recovery?: FrontendGrantReadback;
}>();
const emit = defineEmits<{
  changed: [];
  submitted: [FrontendGrantReadback];
  rejected: [FrontendGrantReadback];
  superseded: [FrontendGrantReadback];
  unauthorized: [];
}>();
type Review = NonNullable<FrontendPairRenewal["grantReview"]>;
type Action = "extend-preview" | "extend-confirm" | "extend-cancel";
const copy = {
  "zh-Hans": [
    "续批自动续签",
    "从现在起授权多少天（1–730）",
    "核对续批",
    "原到期时间",
    "新到期时间",
    "确认续批",
    "取消",
    "续批后仍保持暂停。确认启用后才会继续下单。",
    "续批未确认。请刷新后核对，新的期限必须晚于原期限。",
  ],
  "zh-Hant": [
    "續批自動續簽",
    "從現在起授權多少天（1–730）",
    "查核續批",
    "原到期時間",
    "新到期時間",
    "確認續批",
    "取消",
    "續批後仍保持暫停。確認啟用後才會繼續建立訂單。",
    "續批未確認。請重新整理後查核，新期限須晚於原期限。",
  ],
  "lzh-Hant": [
    "續准自續",
    "自今許幾日（一至七百三十）",
    "覆核續准",
    "舊准之終",
    "新准之終",
    "確認續准",
    "罷",
    "續准仍止，另啟乃下單。",
    "未可確證。請重載覆核，新限須逾舊限。",
  ],
  en: [
    "Extend automatic renewal authorization",
    "Days from now (1–730)",
    "Review extension",
    "Current expiry",
    "New expiry",
    "Confirm extension",
    "Cancel",
    "Renewal stays paused. Enable it separately to resume ordering.",
    "The extension was not confirmed. Refresh to check. The new expiry must be later.",
  ],
  fr: [
    "Prolonger l’autorisation de renouvellement",
    "Jours à partir de maintenant (1–730)",
    "Vérifier la prolongation",
    "Échéance actuelle",
    "Nouvelle échéance",
    "Confirmer la prolongation",
    "Annuler",
    "Le renouvellement reste en pause. Activez-le séparément pour reprendre les commandes.",
    "Prolongation non confirmée. Actualisez. La nouvelle échéance doit être ultérieure.",
  ],
  eo: [
    "Plilongigi la renovigan permeson",
    "Tagoj ekde nun (1–730)",
    "Kontroli la plilongigon",
    "Nuna limdato",
    "Nova limdato",
    "Konfirmi plilongigon",
    "Nuligi",
    "Renovigo restas paŭzita. Ebligu ĝin aparte por remendi.",
    "La plilongigo ne estas konfirmita. Reŝargu. La nova limdato devas esti posta.",
  ],
} as const satisfies Record<Locale, readonly string[]>;
const t = computed(() => copy[props.locale]);
const days = ref<number | string>("");
const review = ref<Review>();
const busy = ref(false),
  problem = ref(false);
let epoch = 0;
// A local hold clears the review, not the fact a confirmation was sent.
// Only the same continuously active owner and pair may request its readback.
let confirming: number | undefined;
watch(
  [() => props.active, () => props.authority, () => props.pair.binding],
  () => {
    confirming = undefined;
  },
  { flush: "sync" },
);
function clear() {
  ++epoch;
  review.value = undefined;
  busy.value = confirming !== undefined;
  problem.value = false;
  days.value = "";
}
const scope = computed(() =>
  JSON.stringify([
    props.pair.binding,
    props.pair.revision,
    props.pair.activeLeafSHA256,
    props.pair.grantExpires,
    props.pair.enabled,
    props.pair.phase,
    props.pair.grantExtendable,
    props.active,
    props.blocked,
    props.authority,
  ]),
);
watch(scope, clear, { flush: "sync" });
onUnmounted(() => {
  confirming = undefined;
  clear();
});
// Expire the displayed review too, not only the dispatch permission.
watch(
  review,
  (value, _, cleanup) => {
    if (!value) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    cleanup(() => clearTimeout(timer));
    const check = () => {
      if (review.value !== value) return;
      const remaining = Date.parse(value.confirmationUntil) - Date.now();
      if (!(remaining > 0)) {
        review.value = undefined;
        if (!busy.value) problem.value = true;
        return;
      }
      timer = setTimeout(check, Math.min(remaining, 2147483647));
    };
    check();
  },
  { flush: "sync" },
);
function canReview(): boolean {
  return (
    props.active &&
    !props.blocked &&
    props.pair.grantExtendable === true &&
    !props.pair.enabled &&
    props.pair.phase === "paused"
  );
}
function exactReview(
  value: Review | undefined,
  scope: FrontendPairRenewal,
): value is Review {
  if (
    !value ||
    !/^[0-9a-f]{48}$/.test(value.token) ||
    !/^[0-9a-f]{64}$/.test(scope.activeLeafSHA256) ||
    value.activeLeafSHA256 !== scope.activeLeafSHA256
  )
    return false;
  const current = Date.parse(value.current);
  const next = Date.parse(value.proposed);
  const now = Date.now();
  return (
    value.current === scope.grantExpires &&
    next > Math.max(current, now) &&
    Date.parse(value.confirmationUntil) > now
  );
}
// A rendered button owns one review. A delayed click must not confirm or
// cancel a replacement review after the same owner refreshes this pair.
function reviewedAction(action: Exclude<Action, "extend-preview">) {
  const shown = review.value;
  return () => {
    if (shown && shown === review.value) return act(action);
  };
}
async function act(action: Action) {
  const recovery = props.recovery;
  if (!canReview() || busy.value || (recovery && action !== "extend-preview"))
    return;
  const original = props.pair;
  const approved = review.value;
  const count = Number(days.value);
  if (
    action === "extend-preview"
      ? !Number.isSafeInteger(count) || count < 1 || count > 730
      : !exactReview(approved, original)
  ) {
    review.value = undefined;
    problem.value = true;
    return;
  }
  const started = ++epoch;
  const base = scope.value;
  const current = () =>
    started === epoch &&
    base === scope.value &&
    props.recovery === recovery &&
    canReview();
  const dispatchable = () =>
    current() &&
    (action === "extend-preview" || exactReview(approved, original));
  const data = {
    action,
    binding: original.binding,
    revision: original.revision,
    ...(action === "extend-preview"
      ? { renewalDays: count }
      : { review: approved?.token, confirm: action === "extend-confirm" }),
  };
  busy.value = true;
  problem.value = false;
  const proof =
    action === "extend-confirm" && approved
      ? {
          binding: original.binding,
          revision: original.revision,
          activeLeafSHA256: approved.activeLeafSHA256,
          current: approved.current,
          proposed: approved.proposed,
        }
      : undefined;
  let denied = false;
  try {
    const result = await authenticationTransaction(() => {
      if (proof) {
        confirming = started;
        emit("submitted", proof);
      }
      return recovery
        ? frontendGrantRecoveryPreview<FrontendPairRenewal>(
            original.binding,
            original.revision,
            count,
          )
        : api<FrontendPairRenewal>("http/tls/pair-renewal", data);
    }, dispatchable);
    if (!current()) return;
    if (
      !result ||
      result.binding !== original.binding ||
      result.activeLeafSHA256 !== original.activeLeafSHA256 ||
      result.enabled ||
      result.phase !== "paused"
    )
      throw new Error("unexpected renewal status");
    if (action === "extend-preview") {
      if (
        result.revision !== original.revision ||
        !exactReview(result.grantReview, original)
      )
        throw new Error("unexpected extension review");
      if (recovery) emit("superseded", recovery);
      review.value = result.grantReview;
    } else if (action === "extend-confirm") {
      if (
        !approved ||
        result.revision !== original.revision + 1 ||
        result.grantExpires !== approved.proposed
      ) {
        throw new Error("unexpected extension result");
      }
      review.value = undefined;
      days.value = "";
    } else review.value = undefined;
  } catch (e) {
    denied = e instanceof APIError && e.code === "unauthorized";
    if (!current() && confirming !== started) return;
    review.value = undefined;
    if (denied) emit("unauthorized");
    else {
      if (
        proof &&
        confirming === started &&
        typeof ManagementAPIError !== "undefined" &&
        e instanceof ManagementAPIError &&
        ((e.status === 403 && e.code === "approval_binding") ||
          (e.status === 409 && e.code === "config_conflict"))
      )
        emit("rejected", proof);
      if (current()) problem.value = true;
    }
  } finally {
    if (confirming === started) {
      confirming = undefined;
      busy.value = false;
      if (!denied && props.active && props.authority) emit("changed");
    } else if (started === epoch) busy.value = false;
  }
}
</script>

<template>
  <section
    id="compose-pair-grant-extension"
    aria-labelledby="compose-grant-extension-heading"
  >
    <h4 id="compose-grant-extension-heading">{{ t[0] }}</h4>
    <p>{{ t[7] }}</p>
    <form v-if="!review" @submit.prevent="act('extend-preview')">
      <label for="compose-grant-extend-days">{{ t[1] }}</label>
      <input
        id="compose-grant-extend-days"
        v-model.number="days"
        type="number"
        min="1"
        max="730"
        step="1"
        required
        :disabled="blocked || busy"
      />
      <button
        id="compose-grant-extend-review"
        type="submit"
        :disabled="blocked || busy"
      >
        {{ t[2] }}
      </button>
    </form>
    <template v-else>
      <p id="compose-grant-extension-review">
        {{ t[3] }}:
        <time :datetime="review.current">{{
          new Date(review.current).toLocaleString()
        }}</time>
        · {{ t[4] }}:
        <time :datetime="review.proposed">{{
          new Date(review.proposed).toLocaleString()
        }}</time>
      </p>
      <p class="technical-wrap">
        TLS SHA-256: <bdi>{{ review.activeLeafSHA256 }}</bdi>
      </p>
      <button
        id="compose-grant-extend-confirm"
        type="button"
        :disabled="blocked || busy"
        v-on="{ click: reviewedAction('extend-confirm') }"
      >
        {{ t[5] }}
      </button>
      <button
        id="compose-grant-extend-cancel"
        type="button"
        :disabled="blocked || busy"
        v-on="{ click: reviewedAction('extend-cancel') }"
      >
        {{ t[6] }}
      </button>
    </template>
    <p v-if="problem" role="alert">{{ t[8] }}</p>
  </section>
</template>
