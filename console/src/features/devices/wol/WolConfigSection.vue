<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  previewService,
  executeService,
  cancelService,
  type ServicePlan,
} from "../../services/model";
import AppAlert from "../../../components/ui/AppAlert.vue";
import AppCard from "../../../components/ui/AppCard.vue";
import AppButton from "../../../components/ui/AppButton.vue";
import AppField from "../../../components/ui/AppField.vue";
import AppInput from "../../../components/ui/AppInput.vue";
import AppSelect from "../../../components/ui/AppSelect.vue";
import AppSwitch from "../../../components/ui/AppSwitch.vue";
import ChangeReviewDialog from "../../services/ChangeReviewDialog.vue";
import { wolProblem, type WOLInterfaces } from "./model";

const { t } = useI18n();
const props = defineProps<{
  interfaces: WOLInterfaces;
  writable: boolean;
  existing: {
    name: string;
    mac: string;
    enabled: boolean;
    spec: Record<string, unknown>;
  }[];
}>();

const emit = defineEmits<{ changed: [] }>();

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the draft -----------------------------------------------------------------

const draft = ref({
  name: "",
  mac: "",
  interfaceName: "",
  mode: "unicast" as "unicast" | "directed-broadcast",
  destinationIPv4: "",
  port: 9,
  group: "",
  enabled: false,
});
const editorOpen = ref(false);
const editingName = ref<string | null>(null);

function openCreate(): void {
  draft.value = {
    name: "",
    mac: "",
    interfaceName: props.interfaces.interfaces[0]?.name ?? "",
    mode: "unicast",
    destinationIPv4: "",
    port: 9,
    group: "",
    enabled: false,
  };
  editingName.value = null;
  editorOpen.value = true;
  notice.value = null;
}

function openEdit(entry: {
  name: string;
  mac: string;
  enabled: boolean;
  spec: Record<string, unknown>;
}): void {
  const wol = entry.spec.wol as Record<string, unknown> | undefined;
  draft.value = {
    name: entry.name,
    mac: typeof wol?.mac === "string" ? wol.mac : entry.mac,
    interfaceName:
      typeof wol?.interfaceName === "string" ? wol.interfaceName : "",
    mode: wol?.mode === "directed-broadcast" ? "directed-broadcast" : "unicast",
    destinationIPv4:
      typeof wol?.destinationIPv4 === "string" ? wol.destinationIPv4 : "",
    port: typeof wol?.port === "number" ? wol.port : 9,
    group: typeof wol?.group === "string" ? wol.group : "",
    enabled: entry.enabled,
  };
  editingName.value = entry.name;
  editorOpen.value = true;
  notice.value = null;
}

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;

// The instance takes the canonical MAC: lowercase, colon separated, a unicast
// address (multicast bit clear), never all zeros.
function canonicalMAC(raw: string): string | null {
  if (
    !/^(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}$|^(?:[\da-fA-F]{2}-){5}[\da-fA-F]{2}$/.test(
      raw,
    )
  )
    return null;
  const mac = raw.toLowerCase().replaceAll("-", ":");
  if (mac === "00:00:00:00:00:00") return null;
  return parseInt(mac.slice(0, 2), 16) & 1 ? null : mac;
}

const ipv4 = (value: string): number | null => {
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(value)) return null;
  const parts = value.split(".").map(Number);
  return parts.every((n) => n <= 255)
    ? parts.reduce((a, n) => a * 256 + n, 0)
    : null;
};

const subnetOf = (cidr: string) => {
  const m = /^(.+)\/(\d{1,2})$/.exec(cidr);
  if (!m) return null;
  const base = ipv4(m[1]!);
  const bits = Number(m[2]);
  if (base === null || bits > 32) return null;
  const size = 2 ** (32 - bits);
  if (base % size !== 0) return null;
  return { base, bits, end: base + size - 1 };
};

const broadcastOf = (cidr: string): string => {
  const net = subnetOf(cidr);
  if (!net) return "";
  const end = net.end;
  return [24, 16, 8, 0].map((shift) => (end >>> shift) & 255).join(".");
};

const problems = computed(() => {
  const found: Record<string, string> = {};
  if (!namePattern.test(draft.value.name)) found.name = "name_invalid";
  else if (
    editingName.value !== draft.value.name &&
    props.existing.some((e) => e.name === draft.value.name)
  ) {
    found.name = "name_taken";
  }
  if (canonicalMAC(draft.value.mac) === null) found.mac = "mac_invalid";
  if (!draft.value.interfaceName) found.interface = "interface_required";
  const chosen = props.interfaces.interfaces.find(
    (i) => i.name === draft.value.interfaceName,
  );
  const net = chosen ? subnetOf(chosen.subnetCIDR) : null;
  const source = chosen ? ipv4(chosen.sourceIPv4) : null;
  const dest = ipv4(draft.value.destinationIPv4);
  if (
    dest === null ||
    net === null ||
    source === null ||
    dest < net.base ||
    dest > net.end ||
    dest === source ||
    (draft.value.mode === "directed-broadcast"
      ? net.bits > 30 || dest !== net.end
      : net.bits <= 30 && (dest === net.base || dest === net.end))
  ) {
    found.destination = "destination_required";
  }
  return found;
});

// Switching the interface prefills the broadcast address its subnet offers.
async function onModeChange(): Promise<void> {
  if (draft.value.mode === "directed-broadcast") {
    const chosen = props.interfaces.interfaces.find(
      (i) => i.name === draft.value.interfaceName,
    );
    draft.value.destinationIPv4 = chosen ? broadcastOf(chosen.subnetCIDR) : "";
  }
}

// ---- the review ----------------------------------------------------------------

const review = ref<{
  plan: ServicePlan;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("devices.wol.change.name"),
  mac: t("devices.wol.change.mac"),
  mode: t("devices.wol.change.mode"),
}));

async function submitDraft(): Promise<void> {
  if (busy.value || !draft.value) return;
  if (Object.keys(problems.value).length > 0) return;
  busy.value = true;
  notice.value = null;
  const wol: Record<string, unknown> = {
    mac: canonicalMAC(draft.value.mac) ?? "",
    interfaceName: draft.value.interfaceName,
    sourceIPv4:
      props.interfaces.interfaces.find(
        (i) => i.name === draft.value.interfaceName,
      )?.sourceIPv4 ?? "",
    subnetCIDR:
      props.interfaces.interfaces.find(
        (i) => i.name === draft.value.interfaceName,
      )?.subnetCIDR ?? "",
    mode: draft.value.mode,
    destinationIPv4: draft.value.destinationIPv4,
    port: draft.value.port,
  };
  if (draft.value.group) wol.group = draft.value.group;
  try {
    const spec: Record<string, unknown> = {
      kind: "wol",
      name: draft.value.name,
      enabled: draft.value.enabled,
      wol,
    };
    const plan = await previewService(spec);
    review.value = {
      plan,
      changes: [
        {
          field: "name",
          before: editingName.value ?? "",
          after: draft.value.name,
        },
        { field: "mac", before: "", after: draft.value.mac },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(wolProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    await executeService(current.plan);
    review.value = null;
    editorOpen.value = false;
    notice.value = { tone: "notice", text: t("devices.wol.result.applied") };
    emit("changed");
  } catch (e) {
    reviewProblem.value = t(wolProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelService(current.plan.id).catch(() => undefined);
}

defineExpose({ openCreate, openEdit });
</script>
<template>
  <AppCard v-if="!editorOpen" :title="t('devices.wol.config.title')">
    <template #actions>
      <AppButton variant="primary" :loading="busy" @click="openCreate">
        {{ t("devices.wol.config.create") }}
      </AppButton>
    </template>
    <template v-if="existing.length" #badge>
      <span class="count">{{ existing.length }}</span>
    </template>
    <ul v-if="existing.length" class="grid">
      <li
        v-for="entry in existing"
        :key="entry.name"
        class="flex items-center gap-3 border-b border-hair px-5 py-3 last:border-b-0 text-[13px]"
      >
        <span class="font-medium">{{ entry.name }}</span>
        <span class="font-mono text-muted">{{ entry.mac }}</span>
        <span v-if="!entry.enabled" class="text-muted">{{
          t("devices.wol.condition.disabled")
        }}</span>
        <span class="flex-1" />
        <button
          type="button"
          class="linkbtn"
          :disabled="busy"
          @click="openEdit(entry)"
        >
          {{ t("devices.wol.config.edit") }}
        </button>
      </li>
    </ul>
    <p v-else class="px-5 py-3 text-[13px] text-muted">
      {{ t("devices.wol.config.empty") }}
    </p>
  </AppCard>
  <AppCard v-else :title="t('devices.wol.config.title')">
    <form class="grid gap-4 px-5 py-4" novalidate @submit.prevent="submitDraft">
      <AppField v-slot="{ id }" :label="t('devices.wol.field.name')">
        <AppInput
          :id="id"
          v-model="draft.name"
          name="wol-cfg-name"
          autocomplete="off"
          autocapitalize="off"
          :spellcheck="false"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('devices.wol.field.mac')">
        <AppInput
          :id="id"
          v-model="draft.mac"
          name="wol-cfg-mac"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
          placeholder="AA:BB:CC:DD:EE:FF"
        />
      </AppField>
      <AppField v-slot="{ id }" :label="t('devices.wol.field.interface')">
        <AppSelect
          :id="id"
          v-model="draft.interfaceName"
          name="wol-cfg-if"
          :label="t('devices.wol.field.interface')"
          fill
        >
          <option
            v-for="i in interfaces.interfaces"
            :key="i.index"
            :value="i.name"
          >
            {{ i.name }} ({{ i.sourceIPv4 }})
          </option>
        </AppSelect>
      </AppField>
      <AppField v-slot="{ id }" :label="t('devices.wol.field.mode')">
        <AppSelect
          :id="id"
          v-model="draft.mode"
          name="wol-cfg-mode"
          :label="t('devices.wol.field.mode')"
          fill
          @update:model-value="onModeChange"
        >
          <option value="unicast">{{ t("devices.wol.caps.unicast") }}</option>
          <option value="directed-broadcast">
            {{ t("devices.wol.caps.broadcast") }}
          </option>
        </AppSelect>
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('devices.wol.field.destination')"
        :hint="
          draft.mode === 'directed-broadcast'
            ? t('devices.wol.hint.broadcast')
            : t('devices.wol.hint.destination')
        "
      >
        <AppInput
          :id="id"
          v-model="draft.destinationIPv4"
          name="wol-cfg-dest"
          autocomplete="off"
          :spellcheck="false"
          class="font-mono"
        />
      </AppField>
      <div class="flex items-center gap-3">
        <AppSwitch
          v-model="draft.enabled"
          :label="t('devices.wol.field.enabled')"
        />
        <span class="text-[13px]">{{ t("devices.wol.field.enabled") }}</span>
      </div>
      <AppAlert v-if="Object.keys(problems).length" tone="error">
        {{
          Object.values(problems)
            .map((k) => t("devices.wol.problem." + k, k))
            .join(" ")
        }}
      </AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="editorOpen = false">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="primary" :loading="busy">{{
          t("common.save")
        }}</AppButton>
      </div>
    </form>
  </AppCard>
  <ChangeReviewDialog
    :open="review !== null"
    :title="t('devices.wol.review.title')"
    :description="t('devices.wol.review.body')"
    :changes="review?.changes ?? []"
    :labels="reviewLabels"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />
  <style scoped>
    .count {
      margin-left: 8px;
      padding: 1px 7px;
      border-radius: 999px;
      background: var(--raised);
      font-size: 12px;
      font-weight: 500;
      color: var(--count);
    }
    .linkbtn {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      margin: -4px -6px;
      padding: 4px 6px;
      border-radius: 6px;
      color: var(--muted);
      font-size: 13px;
      font-weight: 500;
      white-space: nowrap;
    }
    .linkbtn:hover {
      background: var(--raised);
      color: var(--ink);
    }
  </style>
</template>
