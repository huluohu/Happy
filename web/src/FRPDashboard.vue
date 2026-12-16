<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import FRPPeerPanel from "./FRPPeerPanel.vue";
import FRPOrdinaryTCPPanel from "./FRPOrdinaryTCPPanel.vue";
import FRPNamedPairPanel from "./FRPNamedPairPanel.vue";
import FRPManagedSTCPPanel from "./FRPManagedSTCPPanel.vue";
import FRPVisitorPanel from "./FRPVisitorPanel.vue";
import type { FRPDashboardStatus, FRPRetirementLink } from "./frp-dashboard";
import type { FRPManagedRole } from "./frp-operator-outcome";
import type { Locale } from "./preferences";

const props = defineProps<{
  owner: string;
  session: string;
  identityVersion?: number;
  locale: Locale;
}>();
const roles = [
  "relay",
  "connector",
  "visitor",
  "relay-secondary",
  "connector-secondary",
  "visitor-secondary",
] as const;
const observations = reactive<
  Partial<Record<FRPManagedRole, FRPDashboardStatus>>
>({});
type DashboardCopy = readonly [string, string, string, string, string];
const copy: Record<Locale, DashboardCopy> = {
  "zh-Hans": [
    "私有 FRP 运行总览",
    "这里显示本机各角色的状态。只有访客的远端检查成功，才表示目标已通过本次检查。",
    "已保存的监听地址",
    "可预览单项撤销 · 点击前往",
    "保留",
  ],
  "zh-Hant": [
    "私有 FRP 運行總覽",
    "這裡顯示本機各角色的狀態。只有訪客的遠端檢查成功，才表示目標已通過本次檢查。",
    "已儲存的監聽位址",
    "可預覽單項撤銷 · 點選前往",
    "保留",
  ],
  "lzh-Hant": [
    "私用 FRP 諸役",
    "此列本機諸役之狀。惟訪客遠驗有成，方證此驗之所向可達。",
    "所藏之聽址",
    "可獨撤者 · 按此前往預覽",
    "保留",
  ],
  en: [
    "Private FRP overview",
    "These are local role states. A successful visitor probe confirms only the remote check shown for that visitor.",
    "Saved listener address",
    "Individual retirement · Jump to a review button",
    "Keep",
  ],
  fr: [
    "Vue d’ensemble du FRP privé",
    "Voici les états des rôles locaux. Seule une vérification réussie du visiteur confirme le contrôle distant affiché pour ce visiteur.",
    "Adresse d’écoute enregistrée",
    "Retrait individuel · Accéder au bouton de vérification",
    "Conserver",
  ],
  eo: [
    "Superrigardo de privata FRP",
    "Jen la statoj de la lokaj roloj. Sukcesa vizitanta kontrolo konfirmas nur la montritan foran kontrolon por tiu vizitanto.",
    "Konservita aŭskulta adreso",
    "Aparta malrajtigo · Iri al antaŭrigardo",
    "Konservi",
  ],
};
const clientGuide: Record<Locale, string> = {
  "zh-Hans":
    "在 A、B 分别填写本机端口。共用旧中继时，用不同的服务标识；具名入口用各自的 TLS 名称。只想停止一端，请点对应的连接端或访客核对后停止。停止旧共享中继会同时断开两项。",
  "zh-Hant":
    "在 A、B 分別填入本機連接埠。共用舊中繼時用不同的服務識別碼；具名入口用各自的 TLS 名稱。只停一端，請點選對應的連接端或訪客核對後停止。停止舊共用中繼會同時中斷兩項。",
  "lzh-Hant":
    "甲乙各錄本機埠。共一舊中繼者，各別其役名；具名者，各用其 TLS 名。欲止一端，請擇所屬接端或訪客，核之乃止。若止舊共用中繼，二役俱斷。",
  en: "Enter the local port for each slot, A and B. Use distinct service IDs on a legacy shared relay or separate TLS names on named ingress. To stop one client, select its connector or visitor and verify the route. Stopping the legacy shared relay disconnects both services.",
  fr: "Saisissez le port local de A et B. Utilisez des identifiants distincts sur l’ancien relais partagé ou des noms TLS distincts sur l’entrée nommée. Pour arrêter un client, choisissez son connecteur ou son visiteur et vérifiez la route. Arrêter l’ancien relais partagé coupe les deux services.",
  eo: "Enigu lokan pordon por A kaj B. Uzu malsamajn servo-identigilojn ĉe malnova komuna relajso aŭ apartajn TLS-nomojn ĉe nomita enirejo. Por haltigi unu klienton, elektu ĝian konektilon aŭ vizitanton kaj kontrolu la vojon. Haltigi la malnovan komunan relajson malkonektas ambaŭ servojn.",
};
const migration: Record<Locale, readonly [string, string]> = {
  "zh-Hans": [
    "旧共享中继已保存，停着也仍占用配置中的端口。请为命名入口另选空闲端口；若必须沿用旧端口，先备份并安排一次离线切换。旧中继停止会同时断开两项。",
    "查看这项旧中继",
  ],
  "zh-Hant": [
    "舊共用中繼已儲存，停止時仍保留設定的連接埠。請為具名入口另選空閒連接埠；若必須沿用舊埠，請先備份並安排一次離線切換。停止舊中繼會同時中斷兩項。",
    "查看這項舊中繼",
  ],
  "lzh-Hant": [
    "舊共中繼之設定尚存，雖停仍據其埠。具名之門宜另擇空埠；若必仍舊，先備份，乃約一度離線切換。停舊中繼，兩役俱斷。",
    "察此舊中繼",
  ],
  en: [
    "This saved shared relay still reserves its port when stopped. Choose an unused port for named ingress, or back up the configuration and schedule a one-time offline cutover. Stopping the old relay disconnects both services.",
    "View this legacy relay",
  ],
  fr: [
    "Ce relais partagé conserve son port même à l’arrêt. Choisissez un port libre pour l’entrée nommée ou sauvegardez la configuration et prévoyez une bascule hors ligne. Arrêter l’ancien relais coupe les deux services.",
    "Voir cet ancien relais",
  ],
  eo: [
    "Ĉi tiu konservita komuna relajso rezervas sian pordon eĉ haltigita. Elektu liberan pordon por la nomita enirejo, aŭ sekurkopiu la agordon kaj planu unu eksterretan transiron. Haltigi la malnovan relajson malkonektas ambaŭ servojn.",
    "Vidi ĉi tiun malnovan relajson",
  ],
};
function savedSharedRelay(row?: FRPDashboardStatus) {
  return (
    !!row?.savedListener &&
    row.savedSharedRelay?.(props.owner, props.session) === true
  );
}
function legacyRelayLink(role: FRPManagedRole, row?: FRPDashboardStatus) {
  return () => {
    if (observations[role] !== row || !savedSharedRelay(row) || !row) return;
    focusRole(row.target);
  };
}
const t = computed(() => copy[props.locale]);
const managed = ref<InstanceType<typeof FRPManagedSTCPPanel>>();
const named = ref<InstanceType<typeof FRPNamedPairPanel>>();
const retirements = computed(() =>
  [
    ...(managed.value?.retirements ?? []),
    ...(named.value?.retirements ?? []),
  ].filter((row) => row.current(props.owner, props.session)),
);

function focusReview(row: FRPRetirementLink) {
  if (
    !retirements.value.includes(row) ||
    !row.current(props.owner, props.session)
  )
    return;
  const button = document.getElementById(row.target);
  if (!button || button.matches?.(":disabled")) return;
  button.focus();
  button.scrollIntoView?.({ block: "center" });
}
function focusRole(id: string) {
  const heading = document.getElementById(id);
  heading?.focus();
  heading?.scrollIntoView?.({ block: "start" });
}
</script>

<template>
  <section class="surface" aria-labelledby="frp-dashboard-heading">
    <h2 id="frp-dashboard-heading">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <p>{{ clientGuide[locale] }}</p>
    <template v-if="retirements.length">
      <h3>{{ t[3] }}</h3>
      <ul class="fields">
        <li v-for="row in retirements" :key="row.target">
          <button
            type="button"
            :data-retirement-target="row.target"
            @click="focusReview(row)"
          >
            {{ row.title }} · <code>127.0.0.1:{{ row.port }}</code> ·
            <bdi>{{ row.service }}</bdi>
          </button>
          <span
            >{{ t[4] }}: <bdi>{{ row.sibling }}</bdi></span
          >
        </li>
      </ul>
    </template>
    <dl class="fields">
      <div v-for="role in roles" :key="role" :data-frp-role="role">
        <template v-if="observations[role]">
          <dt>
            <a
              :href="'#' + observations[role]?.target"
              @click.prevent="focusRole(observations[role]!.target)"
            >
              {{ observations[role]?.title }}
              <bdi v-if="observations[role]?.clientRoute" data-frp-client-route>
                {{ observations[role]?.clientRoute }}
              </bdi>
            </a>
          </dt>
          <dd
            :data-state="observations[role]?.state"
            :data-readiness="observations[role]?.readiness"
          >
            {{ observations[role]?.label }}
            <div
              v-if="observations[role]?.savedListener"
              data-frp-saved-listener
            >
              {{ t[2] }}: <code>{{ observations[role]?.savedListener }}</code>
            </div>
            <div
              v-if="savedSharedRelay(observations[role])"
              :data-frp-migration-guide="role"
            >
              <p>{{ migration[locale][0] }}</p>
              <button
                type="button"
                :data-frp-migration-target="role"
                v-on="{ click: legacyRelayLink(role, observations[role]) }"
              >
                {{ migration[locale][1] }}
              </button>
            </div>
            <div v-if="observations[role]?.detail">
              {{ observations[role]?.detail }}
            </div>
          </dd>
        </template>
      </div>
    </dl>
  </section>
  <FRPManagedSTCPPanel
    ref="managed"
    :locale="locale"
    :owner="owner"
    :session="session"
    :identity-version="identityVersion"
  />
  <FRPNamedPairPanel
    ref="named"
    :locale="locale"
    :owner="owner"
    :session="session"
  />
  <FRPPeerPanel :locale="locale" :owner="owner" :session="session" />
  <FRPOrdinaryTCPPanel :locale="locale" :owner="owner" :session="session" />
  <FRPVisitorPanel
    v-for="role in roles"
    :key="role"
    :role="role"
    :locale="locale"
    :owner="owner"
    :session="session"
    @status="observations[role] = $event"
  />
</template>

<style scoped>
[data-retirement-target] {
  max-width: 100%;
  white-space: normal;
}
[data-frp-client-route] {
  display: block;
  overflow-wrap: anywhere;
}
li bdi {
  overflow-wrap: anywhere;
}
</style>
