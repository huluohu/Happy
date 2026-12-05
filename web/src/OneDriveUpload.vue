<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import type { Locale } from "./preferences";
import { uploadConsentLink, uploadRequest } from "./onedrive-upload-api";
import OneDriveSchedule from "./OneDriveSchedule.vue";
import OneDriveFill from "./OneDriveFill.vue";

const props = defineProps<{
  active: boolean;
  locale: Locale;
  scheduleSource?: string;
  scheduleId?: string;
}>();
type Status = {
  available?: boolean;
  phase: "idle" | "read" | "write" | "connected";
  ready?: boolean;
  folder?: string;
  maximumBytes?: number;
  pairAvailable?: boolean;
  pairConfigured?: boolean;
};
type Step = { phase: Status["phase"]; authorizationUrl?: string };
type Review = {
  reviewId: string;
  name: string;
  folder: string;
  sha256: string;
  size: number;
};
type Receipt = { name: string; sha256: string; size: number };
const rows = {
  "zh-Hans": [
    "上传新文件",
    "仅新建，不覆盖。需用同一微软账号分别确认读取身份和写入权限。",
    "准备上传授权",
    "在 Microsoft 核对读取账号",
    "在 Microsoft 授权写入",
    "回到 Happy 继续",
    "断开上传授权",
    "选择文件",
    "查看上传确认",
    "确认上传",
    "取消",
    "已上传并读回验证",
    "同名文件未被覆盖。",
    "结果不明，Happy 不会自动重传。",
    "操作未成功，请重新核对授权和目录。",
  ],
  "zh-Hant": [
    "上傳新檔",
    "只建立新檔，不覆蓋。請以同一 Microsoft 帳戶分別確認讀取身分與寫入權限。",
    "準備上傳授權",
    "在 Microsoft 核對讀取帳戶",
    "在 Microsoft 授權寫入",
    "回到 Happy 繼續",
    "中斷上傳授權",
    "選取檔案",
    "查看上傳確認",
    "確認上傳",
    "取消",
    "已上傳並讀回核對",
    "同名檔未被覆蓋。",
    "結果不明，Happy 不會自動重傳。",
    "作業未成功，請重新核對授權與資料夾。",
  ],
  "lzh-Hant": [
    "上載新檔",
    "惟立新檔，不覆舊物。Microsoft 讀者與寫者當為同一帳。",
    "備上載之許",
    "往 Microsoft 驗讀者",
    "往 Microsoft 求寫許",
    "返 Happy 而續",
    "解上載之許",
    "選檔",
    "覽上載之核",
    "准其上載",
    "罷",
    "已上載而復讀核之",
    "同名舊檔未覆。",
    "其果未明，Happy 不自重傳。",
    "未濟，請驗許可與所選之目。",
  ],
  en: [
    "Upload a new file",
    "Creates new files only; never replaces a namesake. Confirm read identity and write permission separately with the same Microsoft account.",
    "Prepare upload authorization",
    "Verify the read account in Microsoft",
    "Authorize writing in Microsoft",
    "Continue in Happy",
    "Disconnect upload permission",
    "Choose file",
    "Review upload",
    "Confirm upload",
    "Cancel",
    "Uploaded and verified by reading back",
    "The existing file was not overwritten.",
    "Outcome unknown. Happy will not retry automatically.",
    "The action did not succeed. Check the account and folder.",
  ],
  fr: [
    "Téléverser un nouveau fichier",
    "Crée un fichier sans en écraser un autre. Confirmez séparément l’identité de lecture et l’autorisation d’écriture avec le même compte Microsoft.",
    "Préparer l’autorisation",
    "Vérifier le compte de lecture chez Microsoft",
    "Autoriser l’écriture chez Microsoft",
    "Continuer dans Happy",
    "Déconnecter l’autorisation d’envoi",
    "Choisir un fichier",
    "Examiner l’envoi",
    "Confirmer l’envoi",
    "Annuler",
    "Fichier envoyé et relu pour contrôle",
    "Le fichier homonyme n’a pas été écrasé.",
    "Résultat inconnu. Happy ne réessaiera pas automatiquement.",
    "L’opération a échoué. Vérifiez le compte et le dossier.",
  ],
  eo: [
    "Alŝuti novan dosieron",
    "Nur kreas dosierojn, sen anstataŭigo. Konfirmu la legan identecon kaj la skriban rajton aparte per la sama Microsoft-konto.",
    "Prepari alŝutan rajtigon",
    "Kontroli la legan konton ĉe Microsoft",
    "Rajtigi skribadon ĉe Microsoft",
    "Daŭrigi en Happy",
    "Malkonekti la alŝutan rajton",
    "Elekti dosieron",
    "Kontroli alŝuton",
    "Konfirmi alŝuton",
    "Nuligi",
    "Alŝutita kaj relegita por kontrolo",
    "Samnoma dosiero ne estis anstataŭigita.",
    "Rezulto nekonata. Happy ne aŭtomate reprovos.",
    "La ago malsukcesis. Kontrolu la konton kaj dosierujon.",
  ],
} satisfies Record<Locale, string[]>;
const l = computed(() => rows[props.locale]);
const status = ref<Status>({ phase: "idle" });
const journalBlocked = computed(
  () => status.value.pairConfigured && !status.value.pairAvailable,
);
const journalMessages: Record<Locale, string> = {
  "zh-Hans": "找不到原始上传记录目录，上传和双向补齐已停用，不会重传旧文件。",
  "zh-Hant": "找不到原始上傳記錄資料夾，上傳和雙向補齊已停用，不會重傳舊檔。",
  "lzh-Hant": "傳錄之原目未驗，傳與兩向補闕皆止，不重傳舊檔。",
  en: "The original upload record directory could not be verified. Upload and two-way fill are disabled; old files will not be resent.",
  fr: "Le dossier d’origine du journal d’envoi n’a pas pu être vérifié. L’envoi et le complément bidirectionnel sont désactivés ; aucun fichier ancien ne sera renvoyé.",
  eo: "La originala alŝuta registro ne estas kontrolebla. Alŝuto kaj dudirekta kompletigo estas malŝaltitaj; malnovaj dosieroj ne estos resenditaj.",
};
const choice = ref<File>();
const review = ref<Review>();
const receipt = ref<Receipt>();
const busy = ref(false);
const link = ref("");
const problem = ref("");
let abort: AbortController | undefined;
function clearView() {
  abort?.abort();
  abort = undefined;
  status.value = { phase: "idle" };
  choice.value = undefined;
  review.value = undefined;
  receipt.value = undefined;
  busy.value = false;
  link.value = "";
  problem.value = "";
}
async function run(f: (signal: AbortSignal) => Promise<void>) {
  if (!props.active || busy.value) return;
  const c = new AbortController();
  abort = c;
  busy.value = true;
  problem.value = "";
  try {
    await f(c.signal);
  } catch (e) {
    if (!c.signal.aborted)
      problem.value = e instanceof Error ? e.message : "unknown";
  } finally {
    if (abort === c) {
      abort = undefined;
      busy.value = false;
    }
  }
}
async function statusNow(signal: AbortSignal) {
  const v = (await uploadRequest("status", signal)) as Status;
  if (!signal.aborted) status.value = v;
  return v;
}
watch(
  () => props.active,
  (active) => {
    clearView();
    if (active)
      void run(async (signal) => {
        await statusNow(signal);
      });
  },
  { immediate: true },
);
onBeforeUnmount(clearView);
function showStep(v: Step) {
  status.value.phase = v.phase;
  link.value =
    v.authorizationUrl && (v.phase === "read" || v.phase === "write")
      ? uploadConsentLink(v.authorizationUrl, v.phase)
      : "";
}
function start() {
  return run(async (signal) => {
    const step = (await uploadRequest("connect", signal)) as Step;
    if (!signal.aborted) showStep(step);
  });
}
function advance() {
  return run(async (signal) => {
    if (!(await statusNow(signal)).ready || signal.aborted)
      throw new Error("waiting_for_consent");
    const step = (await uploadRequest("advance", signal)) as Step;
    if (signal.aborted) return;
    showStep(step);
    await statusNow(signal);
  });
}
function disconnect() {
  return run(async (signal) => {
    await uploadRequest("disconnect", signal);
    if (signal.aborted) return;
    choice.value = undefined;
    receipt.value = undefined;
    review.value = undefined;
    link.value = "";
    await statusNow(signal);
  });
}
function select(e: Event) {
  choice.value = (e.target as HTMLInputElement).files?.[0];
  receipt.value = undefined;
}
function preview() {
  return run(async (signal) => {
    const file = choice.value;
    if (!file || file.size < 1 || file.size > (status.value.maximumBytes ?? 0))
      throw new Error("onedrive_upload_invalid");
    const v = (await uploadRequest("preview", signal, file)) as Review;
    if (!signal.aborted) review.value = v;
  });
}
function cancel() {
  return run(async (signal) => {
    if (!review.value) return;
    await uploadRequest("cancel", signal, { reviewId: review.value.reviewId });
    if (!signal.aborted) review.value = undefined;
  });
}
function commit() {
  return run(async (signal) => {
    const v = review.value;
    if (!v) return;
    review.value = undefined;
    const r = (await uploadRequest("commit", signal, {
      reviewId: v.reviewId,
      confirm: true,
    })) as Receipt;
    if (!signal.aborted) {
      receipt.value = r;
      choice.value = undefined;
    }
  });
}
</script>

<template>
  <section
    v-if="status.available"
    class="onedrive-upload-pane"
    aria-labelledby="onedrive-upload-title"
    :aria-busy="busy"
  >
    <h3 id="onedrive-upload-title">{{ l[0] }}</h3>
    <p>{{ l[1] }}</p>
    <p v-if="problem" role="alert">
      {{
        l[
          problem === "onedrive_upload_conflict"
            ? 12
            : problem === "onedrive_upload_unconfirmed"
              ? 13
              : 14
        ]
      }}
    </p>
    <p
      v-if="journalBlocked"
      role="status"
      data-testid="onedrive-journal-blocked"
    >
      {{ journalMessages[locale] }}
    </p>
    <div class="actions">
      <button
        v-if="status.phase === 'idle' && !journalBlocked"
        type="button"
        data-testid="onedrive-upload-start"
        :disabled="busy"
        @click="start"
      >
        {{ l[2] }}
      </button>
      <a
        v-if="link && !busy"
        :href="link"
        target="_blank"
        rel="noopener noreferrer"
        data-testid="onedrive-upload-consent"
        >{{ l[status.phase === "write" ? 4 : 3] }}</a
      >
      <button
        v-if="status.phase === 'read' || status.phase === 'write'"
        type="button"
        :disabled="busy"
        data-testid="onedrive-upload-advance"
        @click="advance"
      >
        {{ l[5] }}
      </button>
      <button
        v-if="status.phase !== 'idle'"
        type="button"
        :disabled="busy"
        data-testid="onedrive-upload-disconnect"
        @click="disconnect"
      >
        {{ l[6] }}
      </button>
    </div>
    <template v-if="status.phase === 'connected' && !journalBlocked">
      <p>{{ status.folder }}</p>
      <label
        >{{ l[7] }}
        <input
          type="file"
          data-testid="onedrive-upload-file"
          :disabled="busy || !!review"
          @change="select"
      /></label>
      <button
        type="button"
        data-testid="onedrive-upload-preview"
        :disabled="busy || !choice || !!review"
        @click="preview"
      >
        {{ l[8] }}
      </button>
      <section v-if="review" data-testid="onedrive-upload-review">
        <p>{{ review.folder }} / {{ review.name }} · {{ review.size }} B</p>
        <code>{{ review.sha256 }}</code>
        <div class="actions">
          <button
            type="button"
            data-testid="onedrive-upload-commit"
            :disabled="busy"
            @click="commit"
          >
            {{ l[9] }}
          </button>
          <button
            type="button"
            data-testid="onedrive-upload-cancel"
            :disabled="busy"
            @click="cancel"
          >
            {{ l[10] }}
          </button>
        </div>
      </section>
      <p v-if="receipt" role="status" data-testid="onedrive-upload-receipt">
        {{ l[11] }}：{{ receipt.name }} · {{ receipt.size }} B<br /><code>{{
          receipt.sha256
        }}</code>
      </p>
    </template>
    <OneDriveSchedule
      paired
      :active="
        active &&
        status.phase === 'connected' &&
        !!scheduleId &&
        !!status.pairAvailable
      "
      :locale="locale"
      :source="scheduleSource ?? ''"
      :source-id="scheduleId ?? ''"
    />
    <OneDriveFill
      :active="active && status.phase === 'connected' && !journalBlocked"
      :locale="locale"
    />
  </section>
</template>

<style scoped>
.onedrive-upload-pane {
  padding-block: 0.8rem;
  margin-block-start: 1rem;
  border-block-start: 1px solid currentColor;
  overflow-wrap: anywhere;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
  margin-block: 0.5rem;
}
</style>
