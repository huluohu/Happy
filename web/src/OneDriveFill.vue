<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import {
  fillRequest,
  openLocalFolder,
  type LocalFolderListing,
} from "./onedrive-fill-api";
import type { Locale } from "./preferences";

const props = defineProps<{ active: boolean; locale: Locale }>();
type PlanItem = {
  name: string;
  bytes: number;
  sha256: string;
  decision: string;
};
type Plan = {
  reviewId: string;
  sourceName: string;
  plan: { destinationName: string; items: PlanItem[] };
};
type Receipt = { complete: boolean; items: { name: string; state: string }[] };
const localeRows = {
  "zh-Hans": [
    "从 Happy 文件夹补齐",
    "只新建缺失文件；不覆盖、不删除。每次最多 8 个当前目录文件。",
    "选择本地文件夹",
    "返回上一级",
    "核对这一文件夹",
    "确认补齐",
    "取消",
    "新建",
    "相同，跳过",
    "同名冲突，保留原件",
    "已新建并读回核对",
    "先前已验证，不重传",
    "结果不明，不重试",
    "源文件变动，未传",
    "未开始",
    "未执行",
    "来源已变化，请重新预览。",
    "此文件夹超出本次可处理范围。",
    "暂时无法完成，未重试。",
    "本次处理结果",
  ],
  "zh-Hant": [
    "從 Happy 資料夾補齊",
    "只建立缺少的檔案；不覆蓋、不刪除。每次最多八個目前資料夾檔案。",
    "選擇本機資料夾",
    "回到上層",
    "核對此資料夾",
    "確認補齊",
    "取消",
    "建立新檔",
    "相同，略過",
    "同名衝突，保留原件",
    "已建立並讀回核對",
    "先前已驗證，不重傳",
    "結果不明，不重試",
    "來源變動，未傳",
    "尚未開始",
    "未執行",
    "來源已變動，請重新預覽。",
    "此資料夾超出本次處理範圍。",
    "暫時無法完成，未重試。",
    "本次結果",
  ],
  "lzh-Hant": [
    "自 Happy 補檔",
    "惟補其缺，不覆不刪，至多八檔。",
    "選本機之目",
    "返上一目",
    "核此目",
    "准其補",
    "罷",
    "新立",
    "同物略之",
    "同名存舊",
    "已立而復核",
    "前已核者不復傳",
    "果未明，不重傳",
    "源變，未傳",
    "未始",
    "未行",
    "源已變，請再核。",
    "此目過限。",
    "未濟，不重傳。",
    "此行之果",
  ],
  en: [
    "Fill from a Happy folder",
    "Create missing files only. No replaces or deletes. At most eight immediate files per run.",
    "Select a local folder",
    "Parent folder",
    "Review this folder",
    "Confirm fill",
    "Cancel",
    "Create",
    "Identical, skip",
    "Name conflict, original kept",
    "Created and read back",
    "Previously verified, not retransmitted",
    "Unknown outcome, no retry",
    "Source changed; no transfer",
    "Not started",
    "Not executed",
    "The source changed. Review it again.",
    "The folder exceeds this operation's limits.",
    "Could not complete; no retry was made.",
    "Run results",
  ],
  fr: [
    "Compléter depuis un dossier Happy",
    "Crée uniquement les fichiers manquants. Aucun remplacement ni suppression. Huit fichiers au maximum.",
    "Choisir un dossier local",
    "Dossier parent",
    "Examiner ce dossier",
    "Confirmer l’ajout",
    "Annuler",
    "Créer",
    "Identique, ignoré",
    "Conflit de nom, original conservé",
    "Créé et vérifié en lecture",
    "Déjà vérifié, non retransmis",
    "Résultat inconnu, sans nouvelle tentative",
    "Source modifiée, non envoyé",
    "Non commencé",
    "Non exécuté",
    "La source a changé. Examinez-la de nouveau.",
    "Ce dossier dépasse les limites.",
    "Opération non terminée, aucun nouvel essai.",
    "Résultats",
  ],
  eo: [
    "Kompletigi el Happy-dosierujo",
    "Nur kreas mankantajn dosierojn. Neniu anstataŭigo aŭ forigo. Maksimume ok dosieroj.",
    "Elekti lokan dosierujon",
    "Gepatra dosierujo",
    "Kontroli ĉi tiun dosierujon",
    "Konfirmi kompletigon",
    "Nuligi",
    "Krei",
    "Identa, preterlasita",
    "Nomkonflikto, originalo konservita",
    "Kreita kaj relegita",
    "Jam kontrolita, ne resendita",
    "Rezulto nekonata, sen reprovo",
    "Fonto ŝanĝiĝis, ne sendita",
    "Ne komencita",
    "Ne plenumita",
    "La fonto ŝanĝiĝis. Rekontrolu ĝin.",
    "La dosierujo superas la limojn.",
    "Ne plenumita, sen reprovo.",
    "Rezultoj",
  ],
} satisfies Record<Locale, string[]>;
const t = computed(() => localeRows[props.locale]);
const stateLabels: Record<string, number> = {
  "create-missing": 7,
  "skip-identical": 8,
  conflict: 9,
  created: 10,
  "previously-verified": 11,
  "outcome-unknown": 12,
  "source-changed": 13,
  "not-started": 14,
  blocked: 15,
};
const local = ref<LocalFolderListing>();
const plan = ref<Plan>();
const result = ref<Receipt>();
const problem = ref("");
const busy = ref(false);
let controller: AbortController | undefined;
function clean() {
  controller?.abort();
  controller = undefined;
  local.value = undefined;
  plan.value = undefined;
  result.value = undefined;
  problem.value = "";
  busy.value = false;
}
watch(() => props.active, clean);
onBeforeUnmount(clean);
async function run(fn: (signal: AbortSignal) => Promise<void>) {
  if (!props.active || busy.value) return;
  const c = new AbortController();
  controller = c;
  busy.value = true;
  problem.value = "";
  try {
    await fn(c.signal);
  } catch (e) {
    if (!c.signal.aborted)
      problem.value = e instanceof Error ? e.message : "unknown";
  } finally {
    if (controller === c) {
      controller = undefined;
      busy.value = false;
    }
  }
}
function browse(id: string) {
  return run(async (signal) => {
    const next = await openLocalFolder(id, signal);
    if (!signal.aborted) {
      local.value = next;
      result.value = undefined;
    }
  });
}
function prepare() {
  return run(async (signal) => {
    if (!local.value) return;
    result.value = undefined;
    const reviewed = (await fillRequest(
      "preview",
      { folderId: local.value.current.id },
      signal,
    )) as Plan;
    if (!signal.aborted) plan.value = reviewed;
  });
}
function cancel() {
  return run(async (signal) => {
    if (!plan.value) return;
    await fillRequest("cancel", { reviewId: plan.value.reviewId }, signal);
    if (!signal.aborted) plan.value = undefined;
  });
}
function commit() {
  return run(async (signal) => {
    if (!plan.value) return;
    const id = plan.value.reviewId;
    plan.value = undefined;
    const applied = (await fillRequest(
      "commit",
      { reviewId: id, confirm: true },
      signal,
    )) as Receipt;
    if (!signal.aborted) result.value = applied;
  });
}
</script>

<template>
  <section
    v-if="active"
    class="onedrive-fill-pane"
    aria-labelledby="onedrive-fill-title"
    :aria-busy="busy"
  >
    <h4 id="onedrive-fill-title">{{ t[0] }}</h4>
    <p>{{ t[1] }}</p>
    <p v-if="problem" role="alert">
      {{
        t[
          problem === "files_fill_changed"
            ? 16
            : problem === "files_fill_limit"
              ? 17
              : 18
        ]
      }}
    </p>
    <button
      v-if="!local"
      data-testid="onedrive-fill-choose"
      type="button"
      :disabled="busy"
      @click="browse('root')"
    >
      {{ t[2] }}
    </button>
    <template v-else-if="!plan">
      <p>{{ local.current.name || local.current.id }}</p>
      <button
        v-if="local.current.parent"
        type="button"
        :disabled="busy"
        @click="browse(local.current.parent)"
      >
        {{ t[3] }}
      </button>
      <ul v-if="local.children.length">
        <li v-for="child in local.children" :key="child.id">
          <button
            type="button"
            class="onedrive-fill-folder"
            :disabled="busy"
            @click="browse(child.id)"
          >
            {{ child.name }}
          </button>
        </li>
      </ul>
      <button
        data-testid="onedrive-fill-preview"
        type="button"
        :disabled="busy"
        @click="prepare"
      >
        {{ t[4] }}
      </button>
    </template>
    <section v-if="plan" data-testid="onedrive-fill-review">
      <p>{{ plan.sourceName }} → {{ plan.plan.destinationName }}</p>
      <ul>
        <li v-for="item in plan.plan.items" :key="item.name">
          <strong>{{ item.name }}</strong> ·
          {{ t[stateLabels[item.decision] ?? 15] }} · {{ item.bytes }} B
          <code>{{ item.sha256 }}</code>
        </li>
      </ul>
      <button
        type="button"
        data-testid="onedrive-fill-commit"
        :disabled="busy"
        @click="commit"
      >
        {{ t[5] }}
      </button>
      <button
        type="button"
        data-testid="onedrive-fill-cancel"
        :disabled="busy"
        @click="cancel"
      >
        {{ t[6] }}
      </button>
    </section>
    <section v-if="result" role="status" data-testid="onedrive-fill-receipt">
      <p>{{ t[19] }}</p>
      <ul>
        <li v-for="item in result.items" :key="item.name">
          {{ item.name }} · {{ t[stateLabels[item.state] ?? 15] }}
        </li>
      </ul>
    </section>
  </section>
</template>

<style scoped>
.onedrive-fill-pane {
  border-block-start: 1px solid currentColor;
  margin-block-start: 0.95rem;
  padding-block-start: 0.65rem;
  overflow-wrap: anywhere;
}
button {
  margin-block: 0.15rem;
  margin-inline-end: 0.45rem;
}
</style>
