<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import {
  consentLink,
  downloadOneDriveReviewed,
  oneDriveDownloadable,
  oneDriveReadReview,
  exportOneDriveFolder,
  oneDriveRequest,
  oneDriveImportRequest,
  safeDownloadName,
} from "./onedrive-api";
import type {
  OneDriveExportEntry as Entry,
  OneDriveImportTarget,
  OneDriveReadReview,
} from "./onedrive-api";
import type { Locale } from "./preferences";
import { openLocalFolder, type LocalFolderListing } from "./onedrive-fill-api";
import OneDriveUpload from "./OneDriveUpload.vue";
import OneDriveSchedule from "./OneDriveSchedule.vue";

const props = defineProps<{
  active: boolean;
  blocked: boolean;
  locale: Locale;
}>();
type Status = {
  available?: boolean;
  connected?: boolean;
  awaitingCallback?: boolean;
  readyToConfirm?: boolean;
  folder?: string;
  scheduleFolder?: string;
};

const labels = {
  "zh-Hans": [
    "Microsoft 授予账户级只读权限。Happy 仅访问配置中选定的文件夹；服务重启后需重新连接。",
    "准备连接",
    "前往 Microsoft 授权",
    "授权后完成连接",
    "断开 Happy 连接",
    "刷新",
    "返回上一级",
    "下载",
    "此目录没有可浏览项目。",
    "操作未成功。请确认授权已完成，或断开后重新连接。",
  ],
  "zh-Hant": [
    "Microsoft 授予帳戶層級唯讀權限。Happy 只存取設定中選定的資料夾；服務重啟後需重新連線。",
    "準備連線",
    "前往 Microsoft 授權",
    "授權後完成連線",
    "中斷 Happy 連線",
    "重新整理",
    "回到上一層",
    "下載",
    "此資料夾沒有可瀏覽項目。",
    "作業未成功。請確認已授權，或中斷後重新連線。",
  ],
  "lzh-Hant": [
    "Microsoft 許讀其帳。Happy 惟覽所選之目；重啟須再聯。",
    "備聯",
    "往 Microsoft 求許",
    "既許而聯",
    "解 Happy 之聯",
    "重覽",
    "返上一目",
    "下載",
    "此目無可覽之物。",
    "未濟。請驗其許，或解而復聯。",
  ],
  en: [
    "Microsoft grants read access at the account level. Happy limits access to the configured folder. Reconnect after a restart.",
    "Prepare connection",
    "Authorize in Microsoft",
    "Finish connecting after consent",
    "Disconnect from Happy",
    "Refresh",
    "Parent folder",
    "Download",
    "No browsable items in this folder.",
    "The action did not succeed. Check consent or disconnect and try again.",
  ],
  fr: [
    "Microsoft autorise la lecture au niveau du compte. Happy limite l’accès au dossier configuré. Reconnectez-vous après un redémarrage.",
    "Préparer la connexion",
    "Autoriser dans Microsoft",
    "Terminer après autorisation",
    "Déconnecter de Happy",
    "Actualiser",
    "Dossier parent",
    "Télécharger",
    "Aucun élément consultable dans ce dossier.",
    "L’opération a échoué. Vérifiez l’autorisation ou reconnectez-vous.",
  ],
  eo: [
    "Microsoft permesas legadon je konta nivelo. Happy limigas aliron al la agordita dosierujo. Rekonektu post restartigo.",
    "Prepari konekton",
    "Rajtigi ĉe Microsoft",
    "Fini konekton post rajtigo",
    "Malkonekti de Happy",
    "Refreŝigi",
    "Gepatra dosierujo",
    "Elŝuti",
    "Neniu foliumebla ero en ĉi tiu dosierujo.",
    "La ago malsukcesis. Kontrolu la rajtigon aŭ rekonektu.",
  ],
} satisfies Record<Locale, string[]>;
const narrowLabels: Record<Locale, string> = {
  "zh-Hans": "仅访问此文件夹",
  "zh-Hant": "僅存取此資料夾",
  "lzh-Hant": "惟覽此目",
  en: "Restrict access to this folder",
  fr: "Limiter l’accès à ce dossier",
  eo: "Limigi aliron al ĉi tiu dosierujo",
};
const exportLabels: Record<Locale, [string, string]> = {
  "zh-Hans": ["选择文件打包（最多 8 个、合计 32 MiB）", "下载所选文件 ZIP"],
  "zh-Hant": ["選取檔案打包（最多 8 個、合計 32 MiB）", "下載所選檔案 ZIP"],
  "lzh-Hant": ["擇件成卷（至八件，合三十二 MiB）", "取所擇之 ZIP"],
  en: [
    "Select files for ZIP (up to 8 files, 32 MiB total)",
    "Download selected files as ZIP",
  ],
  fr: [
    "Choisir des fichiers (8 maximum, 32 Mio au total)",
    "Télécharger la sélection en ZIP",
  ],
  eo: [
    "Elektu dosierojn (ĝis 8 dosieroj, 32 MiB entute)",
    "Elŝuti elektitajn dosierojn kiel ZIP",
  ],
};
const importLabels: Record<Locale, string[]> = {
  "zh-Hans": [
    "存入 Happy",
    "选择本机文件库目录",
    "预览导入",
    "确认存入此目录",
    "已存入并校验",
    "已有同名，不覆盖",
    "取消",
    "返回本机根目录",
  ],
  "zh-Hant": [
    "存入 Happy",
    "選擇本機檔案庫目錄",
    "預覽匯入",
    "確認存入此目錄",
    "已存入並驗證",
    "已有同名，不覆蓋",
    "取消",
    "返回本機根目錄",
  ],
  "lzh-Hant": [
    "藏於 Happy",
    "擇本機藏目",
    "覽所將藏",
    "允藏於此目",
    "既藏覆核",
    "有同名者不覆",
    "罷",
    "返本機根目",
  ],
  en: [
    "Save into Happy",
    "Choose a local Happy folder",
    "Review import",
    "Confirm saving to this folder",
    "Saved and verified",
    "Same name exists; kept it unchanged",
    "Cancel",
    "Local root",
  ],
  fr: [
    "Enregistrer dans Happy",
    "Choisir un dossier local Happy",
    "Prévisualiser l’import",
    "Confirmer dans ce dossier",
    "Enregistré et vérifié",
    "Nom déjà présent, aucun remplacement",
    "Annuler",
    "Racine locale",
  ],
  eo: [
    "Konservi en Happy",
    "Elekti lokan Happy-dosierujon",
    "Antaŭrigardi importon",
    "Konfirmi en ĉi tiu dosierujo",
    "Konservita kaj kontrolita",
    "Sama nomo ekzistas; ne anstataŭigita",
    "Nuligi",
    "Loka radiko",
  ],
};
type ImportListing = Omit<LocalFolderListing, "current"> & {
  current: LocalFolderListing["current"] & { revision: number };
  version: number;
  generation: number;
};
const incoming = ref<{
  file: Entry;
  sourceFolder: string;
  listing: ImportListing;
}>();
const reviewed = ref<{ target: OneDriveImportTarget; key: string }>();
const importMessage = ref("");
function clearImport() {
  incoming.value = undefined;
  reviewed.value = undefined;
  importMessage.value = "";
}
function localTarget(x: ImportListing): OneDriveImportTarget {
  if (
    ![x.current.revision, x.version, x.generation].every(Number.isSafeInteger)
  )
    throw new Error("unsafe_local_revision");
  return {
    parent: x.current.id,
    parentRevision: x.current.revision,
    version: x.version,
    generation: x.generation,
  };
}
function importChoose(
  file: Entry,
  folder = "root",
  sourceFolder = path.value.at(-1)?.id ?? "",
) {
  return task(async (signal) => {
    clearImport();
    const x = (await openLocalFolder(folder, signal)) as ImportListing;
    if (x.current.id !== folder || !Array.isArray(x.children))
      throw new Error("wrong_destination");
    localTarget(x);
    if (!signal.aborted) incoming.value = { file, sourceFolder, listing: x };
  });
}
function importPreview() {
  return task(async (signal) => {
    const input = incoming.value;
    if (!input) return;
    reviewed.value = undefined;
    importMessage.value = "";
    const bound = localTarget(input.listing);
    const result = await oneDriveImportRequest(
      false,
      input.file,
      input.sourceFolder,
      bound,
      "",
      signal,
    );
    if (signal.aborted) return;
    if (result.status === "exists") {
      importMessage.value = importLabels[props.locale][5];
      return;
    }
    if (
      result.status !== "available" ||
      !/^[A-Za-z0-9_-]{43}$/.test(result.review ?? "")
    )
      throw new Error("invalid_review");
    reviewed.value = { target: bound, key: result.review! };
  });
}
function importConfirm() {
  return task(async (signal) => {
    const input = incoming.value,
      token = reviewed.value;
    if (!input || !token) return;
    reviewed.value = undefined;
    const result = await oneDriveImportRequest(
      true,
      input.file,
      input.sourceFolder,
      token.target,
      token.key,
      signal,
    );
    if (signal.aborted) return;
    if (result.status === "exists") {
      importMessage.value = importLabels[props.locale][5];
      return;
    }
    if (
      result.status !== "stored" ||
      result.name !== input.file.name ||
      !/^[a-f0-9]{64}$/.test(result.sha256 ?? "")
    )
      throw new Error("unknown_result");
    importMessage.value =
      importLabels[props.locale][4] +
      ": " +
      result.name +
      " · SHA-256 " +
      result.sha256;
  });
}
const selectedIDs = ref<string[]>([]);
const selected = computed(() =>
  entries.value.filter((e) => selectedIDs.value.includes(e.id)),
);
function canSelect(e: Entry) {
  return (
    selectedIDs.value.includes(e.id) ||
    (selected.value.length < 8 &&
      selected.value.reduce((n, f) => n + f.size, 0) + e.size <= 32 << 20)
  );
}
const l = computed(() => labels[props.locale]);
const status = ref<Status>({});
const link = ref("");
const path = ref<Entry[]>([]);
const entries = ref<Entry[]>([]);
const readReview = ref<OneDriveReadReview>();
const loaded = ref(false);
const working = ref(false);
const failed = ref(false);
let controller: AbortController | undefined;

function clean() {
  clearImport();
  controller?.abort();
  controller = undefined;
  status.value = {};
  link.value = "";
  path.value = [];
  entries.value = [];
  readReview.value = undefined;
  selectedIDs.value = [];
  loaded.value = false;
  working.value = false;
  failed.value = false;
}

async function task(f: (signal: AbortSignal) => Promise<void>) {
  if (!props.active || props.blocked || working.value) return;
  const current = new AbortController();
  controller = current;
  working.value = true;
  failed.value = false;
  try {
    await f(current.signal);
  } catch {
    if (!current.signal.aborted) failed.value = true;
  } finally {
    if (controller === current) {
      working.value = false;
      controller = undefined;
    }
  }
}
async function readStatus(signal: AbortSignal) {
  const r = await oneDriveRequest("status", "", signal);
  const v = (await r.json()) as Status;
  if (!signal.aborted) status.value = v;
  return v;
}
async function readFolder(target: Entry[], signal: AbortSignal) {
  const folder = target.at(-1)?.id ?? "";
  const r = await oneDriveRequest("list", folder, signal);
  const v = (await r.json()) as { entries: Entry[] };
  if (signal.aborted) return;
  clearImport();
  path.value = target;
  entries.value = v.entries;
  readReview.value = oneDriveReadReview(r, folder);
  selectedIDs.value = [];
  loaded.value = true;
}

watch(
  () => [props.active, props.blocked],
  () => {
    clean();
    if (props.active && !props.blocked)
      void task(async (signal) => {
        if ((await readStatus(signal)).connected && !signal.aborted)
          await readFolder([], signal);
      });
  },
  { immediate: true },
);
onBeforeUnmount(clean);

function begin() {
  return task(async (signal) => {
    const r = await oneDriveRequest("connect", "", signal);
    const v = (await r.json()) as { authorizationUrl: string };
    if (!signal.aborted) {
      link.value = consentLink(v.authorizationUrl);
      status.value.awaitingCallback = true;
    }
  });
}
function finish() {
  return task(async (signal) => {
    if (!(await readStatus(signal)).readyToConfirm || signal.aborted)
      throw new Error("awaiting");
    await oneDriveRequest("confirm", "", signal);
    if (signal.aborted) return;
    link.value = "";
    await readStatus(signal);
    await readFolder([], signal);
  });
}
function disconnect() {
  return task(async (signal) => {
    await oneDriveRequest("disconnect", "", signal);
    clearImport();
    if (signal.aborted) return;
    link.value = "";
    path.value = [];
    entries.value = [];
    readReview.value = undefined;
    selectedIDs.value = [];
    loaded.value = false;
    await readStatus(signal);
  });
}
function openFolder(target: Entry[]) {
  return task((signal) => readFolder(target, signal));
}
function narrow() {
  return task(async (signal) => {
    const folder = path.value.at(-1);
    if (!folder) return;
    const r = await oneDriveRequest("narrow", folder.id, signal);
    const next = (await r.json()) as Status;
    if (signal.aborted) return;
    status.value = { ...next, available: true };
    path.value = [];
    entries.value = [];
    readReview.value = undefined;
    selectedIDs.value = [];
    loaded.value = false;
    await readFolder([], signal);
  });
}
function saveDownload(body: Blob, name: string) {
  const url = URL.createObjectURL(body);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function download(entry: Entry) {
  const review = readReview.value;
  if (!review || !entries.value.includes(entry) || !oneDriveDownloadable(entry))
    return;
  return task(async (signal) => {
    const body = await downloadOneDriveReviewed(review, entry, signal);
    if (
      !signal.aborted &&
      readReview.value === review &&
      entries.value.includes(entry)
    )
      saveDownload(body, safeDownloadName(entry.name));
  });
}
function exportSelected() {
  return task(async (signal) => {
    const body = await exportOneDriveFolder(
      path.value.at(-1)?.id ?? "",
      selected.value,
      signal,
    );
    if (!signal.aborted) saveDownload(body, "Happy-OneDrive.zip");
  });
}
</script>

<template>
  <section
    v-if="status.available"
    class="onedrive-panel"
    aria-labelledby="onedrive-title"
    :aria-busy="working"
  >
    <h2 id="onedrive-title">OneDrive Personal</h2>
    <p>{{ l[0] }}</p>
    <p v-if="failed" role="alert">{{ l[9] }}</p>
    <div class="onedrive-actions">
      <button
        v-if="
          !status.connected &&
          !status.awaitingCallback &&
          !status.readyToConfirm
        "
        type="button"
        :disabled="working"
        @click="begin"
      >
        {{ l[1] }}
      </button>
      <a
        v-if="link && !working"
        :href="link"
        target="_blank"
        rel="noopener noreferrer"
        >{{ l[2] }}</a
      >
      <button
        v-if="status.awaitingCallback || status.readyToConfirm"
        type="button"
        :disabled="working"
        @click="finish"
      >
        {{ l[3] }}
      </button>
      <button
        v-if="
          status.connected || status.awaitingCallback || status.readyToConfirm
        "
        type="button"
        :disabled="working"
        @click="disconnect"
      >
        {{ l[4] }}
      </button>
      <template v-if="status.connected">
        <button type="button" :disabled="working" @click="openFolder(path)">
          {{ l[5] }}
        </button>
        <button
          v-if="path.length"
          type="button"
          :disabled="working"
          @click="openFolder(path.slice(0, -1))"
        >
          {{ l[6] }}
        </button>
        <button
          v-if="path.length"
          type="button"
          :disabled="working"
          data-testid="onedrive-narrow"
          @click="narrow"
        >
          {{ narrowLabels[locale] }}
        </button>
      </template>
    </div>
    <template v-if="status.connected">
      <h3>
        {{ [status.folder, ...path.map((folder) => folder.name)].join(" / ") }}
      </h3>
      <p v-if="loaded && !entries.length">{{ l[8] }}</p>
      <p v-if="entries.some((e) => e.revision)" id="onedrive-export-help">
        {{ exportLabels[locale][0] }}
      </p>
      <button
        v-if="entries.some((e) => e.revision)"
        type="button"
        data-testid="onedrive-export"
        aria-describedby="onedrive-export-help"
        :disabled="working || !selected.length"
        @click="exportSelected"
      >
        {{ exportLabels[locale][1] }} ({{ selected.length }})
      </button>
      <ul v-if="entries.length" class="onedrive-entries">
        <li v-for="entry in entries" :key="entry.id">
          <button
            v-if="entry.folder"
            type="button"
            :disabled="working"
            @click="openFolder([...path, entry])"
          >
            {{ entry.name }}
          </button>
          <template v-else>
            <label v-if="entry.revision">
              <input
                v-model="selectedIDs"
                type="checkbox"
                :value="entry.id"
                :disabled="working || !canSelect(entry)"
              />
              <span>{{ entry.name }}</span>
            </label>
            <span v-else>{{ entry.name }}</span>
            <button
              type="button"
              :disabled="working || !readReview || !oneDriveDownloadable(entry)"
              @click="download(entry)"
            >
              {{ l[7] }}
            </button>
            <button
              v-if="entry.revision && entry.size <= 16 * 1024 * 1024"
              type="button"
              :disabled="working"
              data-testid="onedrive-import-file"
              @click="importChoose(entry)"
            >
              {{ importLabels[locale][0] }}
            </button>
          </template>
        </li>
      </ul>

      <section v-if="incoming" data-testid="onedrive-import-panel">
        <h4>{{ importLabels[locale][1] }}</h4>
        <p>{{ incoming.file.name }} → {{ incoming.listing.current.name }}</p>
        <button
          v-if="incoming.listing.current.id !== 'root'"
          type="button"
          :disabled="working"
          @click="importChoose(incoming.file, 'root', incoming.sourceFolder)"
        >
          {{ importLabels[locale][7] }}
        </button>
        <button
          v-for="child in incoming.listing.children"
          :key="child.id"
          type="button"
          :disabled="working"
          @click="importChoose(incoming.file, child.id, incoming.sourceFolder)"
        >
          {{ child.name }}
        </button>
        <button
          v-if="!reviewed"
          type="button"
          :disabled="working"
          data-testid="onedrive-import-preview"
          @click="importPreview"
        >
          {{ importLabels[locale][2] }}
        </button>
        <button
          v-else
          type="button"
          :disabled="working"
          data-testid="onedrive-import-confirm"
          @click="importConfirm"
        >
          {{ importLabels[locale][3] }}
        </button>
        <button type="button" :disabled="working" @click="clearImport">
          {{ importLabels[locale][6] }}
        </button>
        <p v-if="importMessage" role="status">{{ importMessage }}</p>
      </section>
    </template>
    <OneDriveSchedule
      :active="active && !blocked && !!status.scheduleFolder && !path.length"
      :locale="locale"
      :source="status.folder ?? ''"
      :source-id="status.scheduleFolder ?? ''"
    />
    <OneDriveUpload
      :active="active && !blocked && !!status.connected"
      :locale="locale"
      :schedule-source="status.folder ?? ''"
      :schedule-id="!path.length ? (status.scheduleFolder ?? '') : ''"
    />
  </section>
</template>

<style scoped>
.onedrive-panel {
  margin-block: 1rem;
  padding: 1.1rem 1.25rem;
  border: 1px solid currentColor;
  border-radius: 1rem;
  overflow-wrap: anywhere;
}
.onedrive-panel h2 {
  margin-block: 0 0.35rem;
}
.onedrive-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.55rem;
  align-items: center;
}
.onedrive-entries {
  padding-inline-start: 1.25rem;
}
.onedrive-entries li {
  margin-block: 0.35rem;
}
.onedrive-entries span {
  margin-inline-end: 0.65rem;
}
</style>
