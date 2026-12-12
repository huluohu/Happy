<script setup lang="ts">
import { computed, reactive } from "vue";
import FRPPeerPanel from "./FRPPeerPanel.vue";
import FRPNamedPairPanel from "./FRPNamedPairPanel.vue";
import FRPManagedSTCPPanel from "./FRPManagedSTCPPanel.vue";
import FRPVisitorPanel from "./FRPVisitorPanel.vue";
import type { FRPDashboardStatus } from "./frp-dashboard";
import type { FRPManagedRole } from "./frp-operator-outcome";
import type { Locale } from "./preferences";

const props = defineProps<{ owner: string; session: string; locale: Locale }>();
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
const copy: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "私有 FRP 运行总览",
    "这里显示本机各角色的状态。只有访客的远端检查成功，才表示目标已通过本次检查。",
    "已保存的监听地址",
  ],
  "zh-Hant": [
    "私有 FRP 運行總覽",
    "這裡顯示本機各角色的狀態。只有訪客的遠端檢查成功，才表示目標已通過本次檢查。",
    "已儲存的監聽位址",
  ],
  "lzh-Hant": [
    "私用 FRP 諸役",
    "此列本機諸役之狀。惟訪客遠驗有成，方證此驗之所向可達。",
    "所藏之聽址",
  ],
  en: [
    "Private FRP overview",
    "These are local role states. A successful visitor probe confirms only the remote check shown for that visitor.",
    "Saved listener address",
  ],
  fr: [
    "Vue d’ensemble du FRP privé",
    "Voici les états des rôles locaux. Seule une vérification réussie du visiteur confirme le contrôle distant affiché pour ce visiteur.",
    "Adresse d’écoute enregistrée",
  ],
  eo: [
    "Superrigardo de privata FRP",
    "Jen la statoj de la lokaj roloj. Sukcesa vizitanta kontrolo konfirmas nur la montritan foran kontrolon por tiu vizitanto.",
    "Konservita aŭskulta adreso",
  ],
};
const t = computed(() => copy[props.locale]);
function focusRole(id: string) {
  const heading = document.getElementById(id);
  heading?.focus();
  heading?.scrollIntoView({ block: "start" });
}
</script>

<template>
  <section class="surface" aria-labelledby="frp-dashboard-heading">
    <h2 id="frp-dashboard-heading">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <dl class="fields">
      <div v-for="role in roles" :key="role" :data-frp-role="role">
        <template v-if="observations[role]">
          <dt>
            <a
              :href="'#' + observations[role]?.target"
              @click.prevent="focusRole(observations[role]!.target)"
            >
              {{ observations[role]?.title }}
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
            <div v-if="observations[role]?.detail">
              {{ observations[role]?.detail }}
            </div>
          </dd>
        </template>
      </div>
    </dl>
  </section>
  <FRPManagedSTCPPanel :locale="locale" :owner="owner" :session="session" />
  <FRPNamedPairPanel :locale="locale" :owner="owner" :session="session" />
  <FRPPeerPanel :locale="locale" :owner="owner" :session="session" />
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
