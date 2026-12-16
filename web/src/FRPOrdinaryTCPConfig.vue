<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from "vue";
import { managementHeaders } from "./api";
import { parseFileJSON } from "./file-browser-model";
import { messages } from "./locales";
import type { Locale } from "./preferences";

type Grant = { id: string; relayPort: number; targetPort: number };
type Row = { id: string; grant: string; label: string; busy: boolean };
type View = {
  available: boolean;
  blocked: boolean;
  revision: string;
  grants: Grant[];
  rows: Row[];
};
type Draft = {
  id: string;
  grant: string;
  label: string;
  action: "add" | "edit" | "remove";
};
type Plan = Draft & { revision: string; plan: string };

const props = defineProps<{
  owner: string;
  session: string;
  locale: Locale;
  blocked: boolean;
}>();
const emit = defineEmits<{ changed: [] }>();
const copy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "配置服务",
    "只能从本机已授权的端口组合中选择。保存不会启动服务。",
    "请先在本机启用第 2 版授权，确认私有配置区可用。",
    "新增",
    "编辑",
    "移除",
    "服务 ID",
    "名称",
    "授权端口",
    "预览",
    "确认保存",
    "取消",
    "已保存。",
    "结果未知，请先刷新；不会自动重试。",
    "配置写入已停用，请核对本机存储。",
    "运行中的服务请先停止。",
  ],
  "zh-Hant": [
    "設定服務",
    "只能從本機已授權的連接埠組合選擇。儲存不會啟動服務。",
    "請先在本機啟用第 2 版授權，確認私有設定區可用。",
    "新增",
    "編輯",
    "移除",
    "服務 ID",
    "名稱",
    "授權連接埠",
    "預覽",
    "確認儲存",
    "取消",
    "已儲存。",
    "結果未知，請先重新整理；不會自動重試。",
    "已停用設定寫入，請檢查本機儲存。",
    "請先停止正在執行的服務。",
  ],
  "lzh-Hant": [
    "設諸役",
    "惟擇本機所許之埠組；藏設不啟役。",
    "請先啟本機第二版之許，且備私藏。",
    "增",
    "改",
    "去",
    "役號",
    "名",
    "許用之埠",
    "預覽",
    "許藏",
    "罷",
    "已藏。",
    "果未明，宜先重讀，不自再行。",
    "藏設已禁，請察本機之藏。",
    "行役先止。",
  ],
  en: [
    "Configure services",
    "Choose only port pairs approved on this computer. Saving does not start a service.",
    "Enable version 2 of the local authority profile and ensure private configuration storage is available.",
    "Add",
    "Edit",
    "Remove",
    "Service ID",
    "Name",
    "Approved port pair",
    "Review",
    "Confirm save",
    "Cancel",
    "Saved.",
    "Outcome unknown. Refresh first; nothing is retried automatically.",
    "Configuration writes are blocked. Check local storage.",
    "Stop a running service before editing it.",
  ],
  fr: [
    "Configurer les services",
    "Choisissez uniquement des paires de ports approuvées sur cet ordinateur. La sauvegarde ne démarre pas de service.",
    "Activez le profil d’autorisation local version 2 et vérifiez le stockage privé.",
    "Ajouter",
    "Modifier",
    "Retirer",
    "Identifiant",
    "Nom",
    "Paire de ports approuvée",
    "Vérifier",
    "Confirmer la sauvegarde",
    "Annuler",
    "Enregistré.",
    "Résultat inconnu. Actualisez d’abord ; aucune relance automatique.",
    "Écriture bloquée. Vérifiez le stockage local.",
    "Arrêtez le service avant de le modifier.",
  ],
  eo: [
    "Agordi servojn",
    "Elektu nur pordparojn aprobitajn en ĉi tiu komputilo. Konservado ne startigas servon.",
    "Ŝaltu la lokan aŭtoritatprofilon de versio 2 kaj kontrolu la privatan konservejon.",
    "Aldoni",
    "Redakti",
    "Forigi",
    "Serva identigilo",
    "Nomo",
    "Aprobita pordparo",
    "Revizii",
    "Konfirmi konservadon",
    "Nuligi",
    "Konservita.",
    "Nekonata rezulto. Unue refreŝigu; ne estos aŭtomata reprovo.",
    "Agordskribo estas blokita. Kontrolu la lokan konservejon.",
    "Haltigu la servon antaŭ redaktado.",
  ],
};
const t = computed(() => copy[props.locale]);
const words = computed(() => messages[props.locale]);
const open = ref(false);
const busy = ref(false);
const failed = ref(false);
const notice = ref<"saved" | "unknown">();
const view = shallowRef<View>();
const draft = ref<Draft>();
const plan = shallowRef<Plan>();
let life: AbortController | undefined;
const base = "frp-peer/ordinary-tcp/config";
const stamp = /^[a-f0-9]{64}$/;
const rev = /^[a-f0-9]{32}$/;
const identifier = /^[a-z][a-z0-9-]{0,23}$/;
const disabled = computed(
  () =>
    props.blocked ||
    busy.value ||
    !view.value?.available ||
    view.value.blocked ||
    notice.value === "unknown",
);
const choices = computed(
  () =>
    view.value?.grants.filter(
      (g) =>
        !view.value?.rows.some(
          (r) => r.grant === g.id && r.id !== draft.value?.id,
        ),
    ) ?? [],
);
const planGrant = computed(() => {
  if (!plan.value) return;
  const id =
    plan.value.action === "remove"
      ? view.value?.rows.find((r) => r.id === plan.value?.id)?.grant
      : plan.value.grant;
  return view.value?.grants.find((g) => g.id === id);
});

function viewOf(value: unknown): View {
  if (!value || typeof value !== "object") throw Error("unavailable");
  const v = value as View;
  if (v.available === false)
    return {
      available: false,
      blocked: false,
      revision: "",
      grants: [],
      rows: [],
    };
  const port = (v: number) =>
    Number.isSafeInteger(v) && v >= 1024 && v <= 65535;
  if (
    v.available !== true ||
    typeof v.blocked !== "boolean" ||
    typeof v.revision !== "string" ||
    !rev.test(v.revision) ||
    !Array.isArray(v.grants) ||
    !Array.isArray(v.rows) ||
    v.grants.length > 8 ||
    v.rows.length > v.grants.length ||
    !v.grants.every(
      (g) =>
        g &&
        typeof g.id === "string" &&
        identifier.test(g.id) &&
        port(g.relayPort) &&
        port(g.targetPort),
    ) ||
    new Set(v.grants.map((g) => g.id)).size !== v.grants.length ||
    !v.rows.every(
      (r) =>
        r &&
        typeof r.id === "string" &&
        identifier.test(r.id) &&
        v.grants.some((g) => g.id === r.grant) &&
        typeof r.label === "string" &&
        [...r.label].length <= 48 &&
        typeof r.busy === "boolean",
    ) ||
    new Set(v.rows.map((r) => r.id)).size !== v.rows.length ||
    new Set(v.rows.map((r) => r.grant)).size !== v.rows.length
  )
    throw Error("unavailable");
  return v;
}

async function request(current: AbortController, path = base, body?: object) {
  const headers = managementHeaders(path);
  if (headers["X-Happy-Session"] !== props.session || !stamp.test(props.owner))
    throw Error("unavailable");
  const signal = AbortSignal.any([current.signal, AbortSignal.timeout(5000)]);
  const response = await fetch("/api/" + path, {
    method: body ? "POST" : "GET",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
    headers: {
      ...headers,
      "X-Happy-Owner": props.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!body && response.status === 404) return { available: false };
  const length = Number(response.headers.get("Content-Length"));
  if (
    response.status !== 200 ||
    response.headers.get("Content-Type") !== "application/json" ||
    !response.body ||
    !Number.isSafeInteger(length) ||
    length < 1 ||
    length > 8192
  )
    throw Error("unavailable");
  const r = response.body.getReader(),
    bytes = new Uint8Array(length);
  let offset = 0;
  try {
    for (;;) {
      const part = await r.read();
      signal.throwIfAborted();
      if (part.done) break;
      if (!part.value.length || part.value.length > length - offset)
        throw Error("unavailable");
      bytes.set(part.value, offset);
      offset += part.value.length;
    }
    if (offset !== length) throw Error("unavailable");
    return parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      8192,
    );
  } finally {
    if (offset !== length) void r.cancel().catch(() => {});
    r.releaseLock();
  }
}

async function refresh() {
  if (busy.value || !stamp.test(props.owner) || !stamp.test(props.session))
    return;
  open.value = true;
  life?.abort();
  const current = new AbortController();
  life = current;
  draft.value = plan.value = undefined;
  busy.value = true;
  failed.value = false;
  try {
    const next = viewOf(await request(current));
    if (life !== current) return;
    view.value = next;
    if (notice.value === "unknown") {
      // This is a status read, not evidence of which request applied.
      notice.value = undefined;
      emit("changed");
    }
  } catch {
    if (life === current) {
      failed.value = true;
      view.value = undefined;
    }
  } finally {
    if (life === current) busy.value = false;
  }
}

function edit(action: Draft["action"], r?: Row) {
  if (disabled.value || plan.value || r?.busy) return;
  notice.value = undefined;
  draft.value = {
    action,
    id: r?.id ?? "",
    grant: action === "remove" ? "" : (r?.grant ?? ""),
    label: action === "remove" ? "" : (r?.label ?? ""),
  };
}

async function preview() {
  const current = life,
    edit = draft.value,
    before = view.value;
  if (
    !current ||
    !before ||
    !edit ||
    disabled.value ||
    plan.value ||
    !identifier.test(edit.id) ||
    (edit.action !== "remove" &&
      !choices.value.some((g) => g.id === edit.grant))
  )
    return;
  const body = { ...edit, label: edit.label.trim(), revision: before.revision };
  busy.value = true;
  failed.value = false;
  try {
    const p = (await request(current, base + "/preview", {
      ...body,
      confirm: false,
    })) as Plan;
    if (life !== current) return;
    if (
      !p ||
      p.id !== body.id ||
      p.grant !== body.grant ||
      p.label !== body.label ||
      p.action !== body.action ||
      p.revision !== body.revision ||
      typeof p.plan !== "string" ||
      !rev.test(p.plan)
    )
      throw Error("unavailable");
    plan.value = p;
  } catch {
    if (life === current) failed.value = true;
  } finally {
    if (life === current) busy.value = false;
  }
}

async function confirm() {
  const current = life,
    p = plan.value;
  if (!current || !p || disabled.value || p.revision !== view.value?.revision)
    return;
  plan.value = undefined;
  busy.value = true;
  try {
    const response = (await request(current, base, {
      id: p.id,
      grant: p.grant,
      label: p.label,
      action: p.action,
      revision: p.revision,
      plan: p.plan,
      confirm: true,
    })) as { applied: string; view: unknown };
    if (life !== current) return;
    if (!response || response.applied !== p.plan) throw Error("unavailable");
    const next = viewOf(response.view),
      row = next.rows.find((r) => r.id === p.id);
    if (
      !next.available ||
      next.revision === p.revision ||
      (p.action === "remove"
        ? row
        : !row || row.grant !== p.grant || row.label !== p.label)
    )
      throw Error("unavailable");
    view.value = next;
    draft.value = undefined;
    notice.value = "saved";
    emit("changed");
  } catch {
    if (life === current) notice.value = "unknown";
  } finally {
    if (life === current) busy.value = false;
  }
}
function reset() {
  life?.abort();
  life = undefined;
  open.value = busy.value = failed.value = false;
  draft.value = plan.value = notice.value = view.value = undefined;
}
watch(() => [props.owner, props.session], reset, { flush: "sync" });
onUnmounted(reset);
</script>

<template>
  <button
    v-if="!open"
    id="frp-ordinary-config-open"
    type="button"
    :disabled="blocked"
    @click="refresh"
  >
    {{ t[0] }}
  </button>
  <section v-else class="surface" aria-labelledby="frp-ordinary-config-heading">
    <h3 id="frp-ordinary-config-heading">{{ t[0] }}</h3>
    <p>{{ t[1] }}</p>
    <button
      id="frp-ordinary-config-refresh"
      type="button"
      :disabled="busy || blocked"
      @click="refresh"
    >
      {{ words.refresh }}
    </button>
    <p v-if="failed" role="alert">{{ words.unknown }}</p>
    <p v-if="view && !view.available">{{ t[2] }}</p>
    <p v-if="view?.blocked" role="alert">{{ t[14] }}</p>
    <p
      v-if="notice"
      id="frp-ordinary-config-notice"
      role="status"
      :data-outcome="notice"
    >
      {{ t[notice === "saved" ? 12 : 13] }}
    </p>
    <template v-if="view?.available">
      <button
        id="frp-ordinary-config-add"
        type="button"
        :disabled="
          disabled || !!plan || view.rows.length === view.grants.length
        "
        @click="edit('add')"
      >
        {{ t[3] }}
      </button>
      <ul>
        <li v-for="r in view.rows" :key="r.id">
          <bdi>{{ r.label || r.id }}</bdi> · <code>{{ r.grant }}</code>
          <button
            :id="'frp-ordinary-config-edit-' + r.id"
            type="button"
            :disabled="disabled || !!plan || r.busy"
            @click="edit('edit', r)"
          >
            {{ t[4] }}
          </button>
          <button
            :id="'frp-ordinary-config-remove-' + r.id"
            type="button"
            :disabled="disabled || !!plan || r.busy"
            @click="edit('remove', r)"
          >
            {{ t[5] }}
          </button>
          <span v-if="r.busy">{{ t[15] }}</span>
        </li>
      </ul>
    </template>
    <fieldset v-if="draft && !plan" :disabled="disabled">
      <label v-if="draft.action === 'add'"
        >{{ t[6] }}
        <input id="frp-ordinary-config-id" v-model="draft.id" maxlength="24"
      /></label>
      <p v-else>
        <bdi>{{ draft.id }}</bdi>
      </p>
      <template v-if="draft.action !== 'remove'">
        <label
          >{{ t[7] }}
          <input
            id="frp-ordinary-config-label"
            v-model="draft.label"
            maxlength="48"
        /></label>
        <label
          >{{ t[8] }}
          <select id="frp-ordinary-config-grant" v-model="draft.grant">
            <option value="">—</option>
            <option v-for="g in choices" :key="g.id" :value="g.id">
              {{ g.id }} · {{ g.relayPort }} → {{ g.targetPort }}
            </option>
          </select>
        </label>
      </template>
      <button id="frp-ordinary-config-preview" type="button" @click="preview">
        {{ t[9] }}
      </button>
      <button type="button" @click="draft = undefined">{{ t[11] }}</button>
    </fieldset>
    <div v-if="plan" role="group">
      <p>
        {{ t[plan.action === "add" ? 3 : plan.action === "edit" ? 4 : 5] }} ·
        <bdi>{{ plan.id }}</bdi> · <bdi>{{ plan.grant }}</bdi> ·
        <bdi>{{ plan.label }}</bdi
        ><template v-if="planGrant">
          ·
          <code
            >{{ planGrant.relayPort }} → {{ planGrant.targetPort }}</code
          ></template
        >
      </p>
      <button
        id="frp-ordinary-config-confirm"
        type="button"
        :disabled="disabled"
        @click="confirm"
      >
        {{ t[10] }}
      </button>
      <button type="button" @click="plan = undefined">{{ t[11] }}</button>
    </div>
  </section>
</template>
