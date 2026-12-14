<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { managementHeaders } from "./api.ts";
import type { Locale } from "./preferences.ts";

const props = defineProps<{
  session: string;
  locale: Locale;
  disabled: boolean;
}>();
const labels: Record<Locale, string[]> = {
  "zh-Hans": [
    "只读核对群晖备份",
    "文件",
    "备份回执",
    "目标设备",
    "暂存目录",
    "确认并再次核对",
    "取消",
    "已核对，未授权迁移。",
    "未完成核对。请重新登录后再试。",
    "正在核对…",
    "仅检查，不会移动文件。",
  ],
  "zh-Hant": [
    "唯讀核對群暉備份",
    "檔案",
    "備份回執",
    "目標裝置",
    "暫存目錄",
    "確認並再次核對",
    "取消",
    "已核對，未授權移轉。",
    "核對未完成，請重新登入再試。",
    "核對中…",
    "僅檢查，不會移動檔案。",
  ],
  "lzh-Hant": [
    "核群暉備本",
    "檔",
    "備本憑據",
    "所往之機",
    "暫存之目",
    "確認復核",
    "撤",
    "已核，未許遷移。",
    "未竟，請復登入再試。",
    "核驗中…",
    "但核其同異，不遷其檔。",
  ],
  en: [
    "Check DSM backup",
    "Files",
    "Backup receipt",
    "Target device",
    "Staging directory",
    "Confirm and recheck",
    "Cancel",
    "Checked. Migration was not authorized.",
    "Check incomplete. Sign in again to retry.",
    "Checking…",
    "Read only. No files will be moved.",
  ],
  fr: [
    "Vérifier la sauvegarde DSM",
    "Fichiers",
    "Reçu",
    "Appareil cible",
    "Dossier temporaire",
    "Confirmer et revérifier",
    "Annuler",
    "Vérifié. Migration non autorisée.",
    "Vérification incomplète. Reconnectez-vous.",
    "Vérification…",
    "Lecture seule. Aucun fichier ne sera déplacé.",
  ],
  eo: [
    "Kontroli la sekurkopion de DSM",
    "Dosieroj",
    "Kvitanco",
    "Cela aparato",
    "Provizora dosierujo",
    "Konfirmi kaj rekontroli",
    "Nuligi",
    "Kontrolita. Migrado ne estis rajtigita.",
    "Kontrolo ne finita. Ensalutu denove.",
    "Kontrolante…",
    "Nurlegaj datumoj. Neniu dosiero estos movita.",
  ],
};
const text = computed(() => labels[props.locale]);
type Review = {
  id: string;
  expires: string;
  files: number;
  bytes: number;
  receipt: string;
  target: string;
  directory: string;
};
const pending = ref<Review | null>(null);
const status = ref<"idle" | "busy" | "failed" | "checked">("idle");
let controller: AbortController | undefined;
let expiry: ReturnType<typeof setTimeout> | undefined;
let gone = false;
function clear() {
  controller?.abort();
  controller = undefined;
  clearTimeout(expiry);
  pending.value = null;
  status.value = "idle";
}
watch(() => [props.session, props.disabled], clear, { flush: "sync" });
onUnmounted(() => {
  gone = true;
  clear();
});
async function run(action: "preview" | "confirm" | "cancel", id?: string) {
  if (
    gone ||
    props.disabled ||
    status.value === "busy" ||
    id !== pending.value?.id ||
    (action !== "preview" && !id)
  )
    return;
  const stamp = props.session;
  const active = new AbortController();
  controller = active;
  status.value = "busy";
  const expired =
    pending.value && Date.now() >= Date.parse(pending.value.expires);
  pending.value = null;
  clearTimeout(expiry);
  try {
    const path = "files/folders/dsm-readback/" + action;
    const headers = managementHeaders(path);
    if (
      expired ||
      !/^[0-9a-f]{64}$/.test(stamp) ||
      headers["X-Happy-Session"] !== stamp
    )
      throw Error();
    if (id) headers["X-Happy-DSM-Review"] = id;
    const response = await fetch("/api/" + path, {
      method: "POST",
      headers,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([active.signal, AbortSignal.timeout(51000)]),
    });
    const length = Number(response.headers.get("Content-Length"));
    if (
      response.status !== 200 ||
      response.redirected ||
      response.headers.get("Content-Type") !== "application/json" ||
      !Number.isInteger(length) ||
      length < 1 ||
      length > 1024
    )
      throw Error();
    const raw = await response.text();
    if (controller !== active || active.signal.aborted) return;
    if (
      raw.length !== length ||
      stamp !== managementHeaders(path)["X-Happy-Session"]
    )
      throw Error();
    const out = JSON.parse(raw);
    if (action === "preview") {
      const ttl = Date.parse(out.expires) - Date.now();
      if (
        Object.keys(out).length !== 7 ||
        typeof out.id !== "string" ||
        !/^[0-9a-f]{48}$/.test(out.id) ||
        ![out.receipt, out.target, out.directory].every(
          (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v),
        ) ||
        !Number.isInteger(out.files) ||
        out.files < 0 ||
        out.files > 64 ||
        !Number.isInteger(out.bytes) ||
        out.bytes < 0 ||
        out.bytes > 124 * 1024 * 1024 ||
        typeof out.expires !== "string" ||
        !(ttl > 0 && ttl <= 90000)
      )
        throw Error();
      pending.value = out;
      expiry = setTimeout(() => {
        clear();
        status.value = "failed";
      }, ttl);
      status.value = "idle";
    } else if (
      action === "cancel" &&
      out.cancelled === true &&
      Object.keys(out).length === 1
    )
      status.value = "idle";
    else if (
      action === "confirm" &&
      out.checked === true &&
      out.authorized === false &&
      Object.keys(out).length === 2
    )
      status.value = "checked";
    else throw Error();
  } catch {
    if (controller === active) status.value = "failed";
  }
}
</script>

<template>
  <section class="dsm-check" :aria-label="text[0]">
    <button
      v-if="!pending"
      id="dsm-preview"
      type="button"
      :disabled="disabled || status === 'busy'"
      @click="run('preview')"
    >
      {{ text[0] }}
    </button>
    <span
      role="status"
      :id="status === 'checked' ? 'dsm-checked' : undefined"
      >{{
        text[
          status === "checked"
            ? 7
            : status === "failed"
              ? 8
              : status === "busy"
                ? 9
                : 10
        ]
      }}</span
    >
    <div v-for="review in pending ? [pending] : []" :key="review.id">
      <p>
        {{ text[1] }}: {{ review.files }} · {{ review.bytes }} B ·
        {{ new Date(review.expires).toLocaleTimeString() }}
      </p>
      <dl>
        <template
          v-for="(digest, i) in [
            review.receipt,
            review.target,
            review.directory,
          ]"
          :key="i"
          ><dt>{{ text[i + 2] }} · SHA-256</dt>
          <dd>
            <code>{{ digest }}</code>
          </dd></template
        >
      </dl>
      <button
        type="button"
        id="dsm-confirm"
        :disabled="disabled"
        @click="run('confirm', review.id)"
      >
        {{ text[5] }}
      </button>
      <button
        type="button"
        id="dsm-cancel"
        :disabled="disabled"
        @click="run('cancel', review.id)"
      >
        {{ text[6] }}
      </button>
    </div>
  </section>
</template>
<style scoped>
.dsm-check {
  margin-block: 1rem;
  line-height: 1.6;
}
button {
  margin-inline-end: 0.75rem;
}
dd {
  margin: 0 0 0.5rem;
  overflow-wrap: anywhere;
}
</style>
