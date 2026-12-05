<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { managementHeaders } from "./api";
import { openLocalFolder, type LocalFolderListing } from "./onedrive-fill-api";
import type { Locale } from "./preferences";

const props = defineProps<{
  active: boolean;
  locale: Locale;
  source: string;
  sourceId: string;
  paired?: boolean;
}>();
const words: Record<Locale, string[]> = {
  "zh-Hans": [
    "定时导入到 Happy",
    "选本机目录",
    "本轮只读 OneDrive，最多新建 8 个文件、合计 32 MiB。同名不覆盖，不递归。立即检查，之后每 5 分钟一次，最多 30 分钟；断开或重启后停止。",
    "确认启动",
    "停止定时导入",
    "返回上一级",
    "取消",
    "操作未确认，请刷新查看。",
    "新增",
    "同名保留",
    "跳过",
    "下次",
    "待开始",
    "检查中",
    "本轮完成",
    "本轮不完整",
    "服务限流，已延后",
    "已停止",
    "已停止，请核对本机目录",
  ],
  "zh-Hant": [
    "定時匯入到 Happy",
    "選擇本機資料夾",
    "唯讀 OneDrive。每輪最多新增 8 個檔案、共 32 MiB，同名不覆蓋，不含子目錄。立即檢查，之後每 5 分鐘一次，最多 30 分鐘。斷線或重啟後停止。",
    "確認啟動",
    "停止定時匯入",
    "返回上一層",
    "取消",
    "未能確認，請重新整理。",
    "新增",
    "保留同名",
    "略過",
    "下次",
    "等待中",
    "檢查中",
    "此輪完成",
    "此輪未完成",
    "服務限流，已延後",
    "已停止",
    "已停止，請檢查本機資料夾",
  ],
  "lzh-Hant": [
    "定時入藏於大喜",
    "擇本機之目",
    "惟閱 OneDrive，每輪至八檔，合三十二 MiB。不覆同名，不入子目。即察，其後每五分，至三十分止。解聯或重啟則罷。",
    "允啟",
    "止定時入藏",
    "返上一目",
    "罷",
    "未得確報，宜重覽。",
    "新作",
    "存同名",
    "略",
    "下次",
    "待命",
    "察中",
    "此輪已畢",
    "此輪未完",
    "服務限流，已緩",
    "已止",
    "已止，請察本機之目",
  ],
  en: [
    "Schedule import into Happy",
    "Choose local folder",
    "Reads OneDrive only. Up to 8 new files and 32 MiB per round, no subfolders or replacements. Checks now and every 5 minutes for up to 30 minutes. Stops on disconnect or restart.",
    "Start scheduled import",
    "Stop scheduled import",
    "Parent folder",
    "Cancel",
    "Action not confirmed. Refresh to check.",
    "Added",
    "Names kept",
    "Skipped",
    "Next",
    "Waiting",
    "Checking",
    "Round complete",
    "Round incomplete",
    "Rate limited; delayed",
    "Stopped",
    "Stopped; check the local folder",
  ],
  fr: [
    "Planifier l’import dans Happy",
    "Choisir un dossier local",
    "OneDrive en lecture seule. Au plus 8 nouveaux fichiers et 32 Mio par passage, sans écrasement ni sous-dossiers. Vérification immédiate, puis toutes les 5 minutes pendant 30 minutes au maximum. Arrêt à la déconnexion ou au redémarrage.",
    "Démarrer l’import planifié",
    "Arrêter l’import planifié",
    "Dossier parent",
    "Annuler",
    "Action non confirmée. Actualisez pour vérifier.",
    "Ajoutés",
    "Noms conservés",
    "Ignorés",
    "Suivant",
    "En attente",
    "Vérification",
    "Passage terminé",
    "Passage incomplet",
    "Limité, reporté",
    "Arrêté",
    "Arrêté, vérifier le dossier local",
  ],
  eo: [
    "Plani importon en Happy",
    "Elekti lokan dosierujon",
    "Nur legas OneDrive. Ĝis 8 novaj dosieroj kaj 32 MiB en ĉiu rondo, sen anstataŭigo aŭ subdosierujoj. Kontrolo nun kaj ĉiun 5-an minuton ĝis 30 minutoj. Haltas ĉe malkonekto aŭ restartigo.",
    "Komenci planitan importon",
    "Haltigi planitan importon",
    "Gepatra dosierujo",
    "Nuligi",
    "Ago ne konfirmita. Refreŝigu por kontroli.",
    "Aldonitaj",
    "Nomoj konservitaj",
    "Preterlasitaj",
    "Sekva",
    "Atendas",
    "Kontrolas",
    "Rondo finita",
    "Rondo nekompleta",
    "Prokrastita pro limigo",
    "Haltigita",
    "Haltigita; kontrolu la lokan dosierujon",
  ],
};
const pairWords: Record<Locale, string[]> = {
  "zh-Hans": [
    "OneDrive 定时双向补齐",
    "两边只补缺失文件，不覆盖、不删除。断开任一授权或重启即停。",
    "停止双向补齐",
    "上传",
    "导入",
    "两次目录清单不一致，已停止",
    "已有上传待核对，不会重传",
    "服务商拒绝授权，已停止",
    "已停止，已核对结果保留",
    "已核对",
    "未执行",
    "导入停止",
  ],
  "zh-Hant": [
    "OneDrive 定時雙向補齊",
    "只補上兩邊缺少的檔案，不覆蓋、不刪除。中斷任一授權或重新啟動即停止。",
    "停止雙向補齊",
    "上傳",
    "匯入",
    "兩次資料夾清單不一致，已停止",
    "先前上傳待核對，不會重傳",
    "服務拒絕授權，已停止",
    "已停止，保留已核對的結果",
    "已核對",
    "未執行",
    "匯入停止",
  ],
  "lzh-Hant": [
    "OneDrive 定時兩向補闕",
    "唯補兩方所闕，不覆不刪。解任一許可或復啟即止。",
    "止兩向補闕",
    "上載",
    "入藏",
    "兩錄不合，事已止",
    "前傳待驗，勿復傳",
    "彼端拒其許，已止",
    "已止，所驗仍存",
    "已驗",
    "未行",
    "入藏已止",
  ],
  en: [
    "Scheduled two-way OneDrive fill",
    "Only missing files are added on either side. No replacements or deletions. Disconnecting either permission or restarting stops the job.",
    "Stop two-way fill",
    "Uploaded",
    "Imported",
    "Stopped: the two folder listings differ",
    "Earlier upload needs checking; no resend",
    "Stopped: the provider refused authorization",
    "Stopped; verified results are kept",
    "Verified",
    "Not started",
    "Import stopped",
  ],
  fr: [
    "Complément bidirectionnel OneDrive planifié",
    "Seuls les fichiers manquants sont ajoutés de chaque côté, sans remplacement ni suppression. La déconnexion de l’une des autorisations ou le redémarrage arrête la tâche.",
    "Arrêter le complément bidirectionnel",
    "Envoyés",
    "Importés",
    "Arrêt : les catalogues diffèrent",
    "Envoi précédent à vérifier, sans renvoi",
    "Autorisation refusée par le service",
    "Arrêt ; résultats vérifiés conservés",
    "Vérifié",
    "Non effectué",
    "Import arrêté",
  ],
  eo: [
    "Planita dudirekta kompletigo en OneDrive",
    "Nur mankantaj dosieroj estas aldonitaj ambaŭflanke. Nek anstataŭigo nek forigo. Malkonekto de unu rajtigo aŭ rekomenco haltigas la taskon.",
    "Halti dudirektan kompletigon",
    "Alŝutitaj",
    "Importitaj",
    "Haltis: la du listoj malsamas",
    "Kontrolu antaŭan alŝuton, sen resendo",
    "La provizanto rifuzis la rajtigon",
    "Haltis; kontrolitaj rezultoj restas",
    "Kontrolita",
    "Ne komencita",
    "Importo haltis",
  ],
};
const pair = computed(() => pairWords[props.locale]);
const testid = (name: string) =>
  "onedrive-" + (props.paired ? "pair-" : "") + "schedule-" + name;
const arrow = computed(() => (props.paired ? "↔" : "→"));
const pairStateKeys = [
  "check-remote-roster",
  "check-prior",
  "auth-failed",
  "pair-stopped",
];
const labels = computed(() => words[props.locale]);
const stateOrder = [
  "waiting",
  "scanning",
  "complete",
  "incomplete",
  "throttled",
  "stopped",
  "check-local",
];
type Status = {
  active: boolean;
  state: string;
  source?: string;
  destination?: string;
  rounds: number;
  copied: number;
  kept: number;
  skipped: number;
  next?: string;
  totalUploaded?: number;
  totalImported?: number;
  pairRows?: { name: string; direction: string; state: string }[];
};
type Listing = Omit<LocalFolderListing, "current"> & {
  current: LocalFolderListing["current"] & { revision: number };
  version: number;
  generation: number;
};
const listing = ref<Listing>();
const status = ref<Status>();
const busy = ref(false);
const error = ref(false);
let timer: number | undefined;
let scope = new AbortController();

async function request(
  action: "start" | "stop" | "status",
  data?: object,
): Promise<Status> {
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error();
  const r = await fetch(
    "/api/onedrive/" + (props.paired ? "pair-" : "") + "schedule/" + action,
    {
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      signal: scope.signal,
      method: action === "status" ? "GET" : "POST",
      headers:
        action === "status"
          ? headers
          : { ...headers, "Content-Type": "application/json" },
      body: action === "status" ? undefined : JSON.stringify(data ?? {}),
    },
  );
  if (!r.ok) throw new Error();
  return (await r.json()) as Status;
}
async function refresh() {
  if (!props.active || busy.value) return;
  const current = scope;
  try {
    const x = await request("status");
    if (current === scope && !current.signal.aborted) status.value = x;
  } catch {
    /* a poll never authorizes or retries an operation */
  }
}
async function perform(op: () => Promise<void>) {
  const current = scope;
  busy.value = true;
  error.value = false;
  try {
    await op();
  } catch {
    if (!current.signal.aborted) error.value = true;
  } finally {
    if (current === scope) busy.value = false;
  }
}
function select(id = "root") {
  return perform(async () => {
    const current = scope;
    const x = (await openLocalFolder(id, current.signal)) as Listing;
    if (
      !current.signal.aborted &&
      x.current.id === id &&
      Array.isArray(x.children)
    )
      listing.value = x;
  });
}
function start() {
  return perform(async () => {
    const current = scope;
    const x = listing.value;
    if (
      !x ||
      ![x.current.revision, x.version, x.generation].every(Number.isSafeInteger)
    )
      throw new Error();
    const local = {
      parent: x.current.id,
      parentRevision: x.current.revision,
      version: x.version,
      generation: x.generation,
    };
    const result = await request(
      "start",
      props.paired
        ? { confirm: true, remoteFolder: props.sourceId, localSource: local }
        : { confirm: true, sourceFolder: props.sourceId, destination: local },
    );
    if (current.signal.aborted) return;
    status.value = result;
    listing.value = undefined;
  });
}
function stop() {
  return perform(async () => {
    await request("stop");
    status.value = await request("status");
  });
}
function reset() {
  scope.abort();
  scope = new AbortController();
  if (timer !== undefined) window.clearInterval(timer);
  timer = undefined;
  listing.value = undefined;
  status.value = undefined;
  busy.value = false;
  error.value = false;
}
watch(
  () => [props.active, props.source, props.sourceId],
  () => {
    reset();
    if (props.active) {
      void refresh();
      timer = window.setInterval(() => void refresh(), 1500);
    }
  },
  { immediate: true },
);
onBeforeUnmount(reset);
</script>

<template>
  <section
    v-if="active"
    class="schedule-import"
    :aria-labelledby="testid('label')"
  >
    <h3 :id="testid('label')">{{ paired ? pair[0] : labels[0] }}</h3>
    <p>{{ paired ? pair[1] : labels[2] }}</p>
    <button
      v-if="!status?.active && !listing"
      :data-testid="testid('choose')"
      type="button"
      :disabled="busy"
      @click="select()"
    >
      {{ labels[1] }}
    </button>
    <button
      v-if="status?.active"
      :data-testid="testid('stop')"
      type="button"
      :disabled="busy"
      @click="stop"
    >
      {{ paired ? pair[2] : labels[4] }}
    </button>
    <div v-if="listing && !status?.active">
      <p>
        {{ paired ? listing.current.name : source }} {{ arrow }}
        {{ paired ? source : listing.current.name }}
      </p>
      <button
        v-if="listing.current.id !== 'root'"
        type="button"
        :disabled="busy"
        @click="select(listing.current.parent || 'root')"
      >
        {{ labels[5] }}
      </button>
      <button
        v-for="child in listing.children"
        :key="child.id"
        type="button"
        :disabled="busy"
        @click="select(child.id)"
      >
        {{ child.name }}
      </button>
      <button
        :data-testid="testid('start')"
        type="button"
        :disabled="busy"
        @click="start"
      >
        {{ labels[3] }}
      </button>
      <button type="button" :disabled="busy" @click="listing = undefined">
        {{ labels[6] }}
      </button>
    </div>
    <p
      v-if="
        status &&
        (stateOrder.includes(status.state) ||
          (paired && pairStateKeys.includes(status.state)))
      "
      :data-testid="testid('status')"
      :data-state="status.state"
      :data-rounds="status.rounds"
      :data-up="status.totalUploaded"
      :data-down="status.totalImported"
      role="status"
    >
      {{
        paired && pairStateKeys.includes(status.state)
          ? pair[5 + pairStateKeys.indexOf(status.state)]
          : labels[12 + stateOrder.indexOf(status.state)]
      }}
      · {{ status.source }} {{ arrow }} {{ status.destination }}<br />
      <template v-if="paired"
        >{{ pair[3] }} {{ status.totalUploaded }} · {{ pair[4] }}
        {{ status.totalImported }} · {{ labels[9] }} {{ status.kept }}</template
      >
      <template v-else
        >{{ labels[8] }} {{ status.copied }} · {{ labels[9] }}
        {{ status.kept }} · {{ labels[10] }} {{ status.skipped }}</template
      >
      <template v-if="status.next">
        · {{ labels[11] }}
        {{ new Date(status.next).toLocaleTimeString() }}</template
      >
    </p>
    <ul v-if="paired && status?.pairRows">
      <li
        v-for="row in status.pairRows"
        :key="row.name"
        :data-outcome="row.state"
      >
        {{ row.name }} ·
        <template v-if="row.direction"
          >{{ pair[row.direction === "upload" ? 3 : 4] }} · </template
        >{{
          row.state === "check-prior" || row.state === "unknown"
            ? pair[6]
            : row.state === "import-stopped"
              ? pair[11]
              : row.state === "kept"
                ? labels[9]
                : row.state === "verified"
                  ? pair[9]
                  : pair[10]
        }}
      </li>
    </ul>
    <p v-if="error" role="alert">{{ labels[7] }}</p>
  </section>
</template>

<style scoped>
.schedule-import {
  margin-block: 1rem;
  padding-block: 0.8rem;
  border-top: 1px solid currentColor;
}
.schedule-import button {
  margin-inline-end: 0.5rem;
  margin-block-end: 0.35rem;
}
</style>
