<script setup lang="ts">
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  shallowRef,
  toRaw,
  watch,
} from "vue";
import type { Spec, State } from "./api";
import type { Locale } from "./preferences";
import { cloudflareConfigText } from "./cloudflare-config-locales";
import {
  cloudflareProposal,
  type CloudflareProposal,
} from "./cloudflare-config-model";
import {
  decodeCloudflareDNSSpec,
  type CloudflareDNSSpec,
} from "./cloudflare-dns-model";
const props = defineProps<{
  active: boolean;
  locale: Locale;
  state: State;
  blocked: boolean;
  currentState: () => State | null;
  savedDraft?: symbol;
}>();
const emit = defineEmits<{
  preview: [proposal: CloudflareProposal, draftId: symbol];
  change: [];
}>();
const t = computed(() => cloudflareConfigText[props.locale]);
const empty = () => ({
  name: "",
  enabled: false,
  credentialRef: "",
  zoneId: "",
  recordId: "",
  recordName: "",
  recordType: "A",
  content: "",
});
const draft = reactive(empty()),
  original = shallowRef<CloudflareDNSSpec | null>(null),
  error = ref<"invalid" | "stale" | "">(""),
  invalid = ref("");
const composing = ref(false);
const baseline = ref(JSON.stringify(draft)),
  replacement = shallowRef<{ discard: () => void; keep: () => void } | null>(
    null,
  );
let submitted: { id: symbol; version: number } | undefined;
watch(
  () => props.savedDraft,
  (id) => {
    if (!id || submitted?.id !== id || !props.active || composing.value) return;
    const version = submitted.version;
    submitted = undefined;
    const current = props.currentState();
    if (!current || current.version !== version) return;
    try {
      // Advance only the baseline, never replace the editable fields.
      const raw = payload();
      original.value = cloudflareProposal(raw, raw, current.services).after;
      baseline.value = JSON.stringify(draft);
    } catch {
      // A different live target still requires explicit reselection.
    }
  },
);
watch(
  [() => props.active, () => props.state.identityVersion, composing],
  () => {
    submitted = undefined;
  },
  { flush: "sync" },
);
const dirty = computed(() => JSON.stringify(draft) !== baseline.value);
const rows = computed(() =>
  props.state.services.filter((s) => Object.hasOwn(s, "cloudflareDNS")),
);
const fields = [
  "credentialRef",
  "zoneId",
  "recordId",
  "recordName",
  "content",
] as const;
const blocked = computed(
  () => props.blocked || !props.active || !props.currentState(),
);
watch(
  draft,
  () => {
    submitted = undefined;
    replacement.value = null;
    error.value = "";
    invalid.value = "";
    emit("change");
  },
  { deep: true, flush: "sync" },
);
watch(
  [
    () => props.active,
    () => props.state.identityVersion,
    () => props.state.version,
  ],
  () => {
    viewEpoch++;
    composing.value = false;
    emit("change");
    replacement.value = null;
  },
  { flush: "sync" },
);
watch(
  [composing, () => props.blocked],
  () => {
    replacement.value = null;
  },
  { flush: "sync" },
);
let focusEpoch = 0,
  viewEpoch = 0;
function focusEvent(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
onMounted(() => document.addEventListener("focusin", focusEvent));
onUnmounted(() => {
  replacement.value = null;
  viewEpoch++;
  document.removeEventListener("focusin", focusEvent);
});
function focusLease() {
  return { focusEpoch, viewEpoch, focused: document.activeElement };
}
async function focusField(id: string, lease: ReturnType<typeof focusLease>) {
  await nextTick();
  if (
    props.active &&
    props.currentState() &&
    lease.focusEpoch === focusEpoch &&
    lease.viewEpoch === viewEpoch &&
    (document.activeElement === lease.focused ||
      document.activeElement === document.body)
  )
    document.getElementById(id)?.focus();
}
function load(spec: Spec | null, current = props.currentState()) {
  if (blocked.value) return;
  const lease = focusLease();
  if (!current) return;
  try {
    const live = spec
      ? current.services.find((s) => s.name === spec.name)
      : null;
    if (spec && !live) throw Error();
    const row = live ? decodeCloudflareDNSSpec(toRaw(live)) : null;
    submitted = undefined;
    original.value = row;
    Object.assign(
      draft,
      row
        ? { name: row.name, enabled: row.enabled, ...row.cloudflareDNS }
        : empty(),
    );
    // Do not carry the fixed provider into the editable draft's key set.
    if (Object.hasOwn(draft, "provider"))
      delete (draft as unknown as Record<string, unknown>).provider;
    baseline.value = JSON.stringify(draft);
    replacement.value = null;
    error.value = "";
    emit("change");
    void focusField(row ? "cf-config-credentialRef" : "cf-config-name", lease);
  } catch {
    error.value = "stale";
  }
}
function replace(spec: Spec | null) {
  if (blocked.value || composing.value) return;
  if (!dirty.value) return load(spec);
  // Bind both buttons to this request, not the next prompt in the same DOM.
  replacement.value = null;
  const { version, identityVersion } = props.state;
  try {
    const target = spec ? decodeCloudflareDNSSpec(toRaw(spec)) : null;
    const request = {
      keep() {
        if (replacement.value === request) replacement.value = null;
      },
      discard() {
        if (replacement.value !== request || blocked.value || composing.value)
          return;
        replacement.value = null;
        const current = props.currentState();
        if (
          !current ||
          current.version !== version ||
          current.identityVersion !== identityVersion
        ) {
          error.value = "stale";
          return;
        }
        try {
          if (target) cloudflareProposal(target, target, current.services);
          load(target, current);
        } catch {
          error.value = "stale";
        }
      },
    };
    replacement.value = request;
  } catch {
    error.value = "stale";
  }
}
function payload() {
  return {
    kind: "ddns",
    name: draft.name,
    enabled: draft.enabled,
    listen: "",
    target: "",
    cloudflareDNS: {
      provider: "cloudflare-v1",
      credentialRef: draft.credentialRef,
      zoneId: draft.zoneId,
      recordId: draft.recordId,
      recordName: draft.recordName,
      recordType: draft.recordType,
      content: draft.content,
    },
  };
}
async function preview(event?: Event) {
  if (
    composing.value ||
    (event as KeyboardEvent | undefined)?.isComposing ||
    blocked.value ||
    replacement.value
  )
    return;
  error.value = "";
  invalid.value = "";
  const raw = payload();
  const lease = focusLease();
  try {
    decodeCloudflareDNSSpec(raw);
  } catch {
    error.value = "invalid";
    invalid.value = "name";
    if (/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(draft.name)) {
      invalid.value = "content";
      for (const field of fields) {
        const probe = {
          kind: "ddns",
          name: "probe",
          enabled: false,
          listen: "",
          target: "",
          cloudflareDNS: {
            provider: "cloudflare-v1",
            credentialRef: "probe",
            zoneId: "a".repeat(32),
            recordId: "b".repeat(32),
            recordName: "probe.example",
            recordType: field === "content" ? draft.recordType : "A",
            content: "192.0.2.1",
            [field]: draft[field],
          },
        };
        try {
          decodeCloudflareDNSSpec(probe);
        } catch {
          invalid.value = field;
          break;
        }
      }
    }
    await focusField("cf-config-" + invalid.value, lease);
    return;
  }
  const current = props.currentState();
  if (!current) {
    error.value = "stale";
    return;
  }
  try {
    const proposal = cloudflareProposal(raw, original.value, current.services);
    submitted = { id: Symbol(), version: current.version + 1 };
    emit("preview", proposal, submitted.id);
  } catch {
    error.value = "stale";
  }
}
</script>
<template>
  <section
    v-if="active"
    id="cloudflare-config"
    class="surface"
    aria-labelledby="cf-config-title"
  >
    <h2 id="cf-config-title" tabindex="-1">{{ t.title }}</h2>
    <p>{{ t.boundary }}</p>
    <div class="actions">
      <button id="cf-config-new" :disabled="blocked" @click="replace(null)">
        {{ t.create }}
      </button>
      <button
        v-for="row in rows"
        :id="'cf-config-edit-' + row.name"
        :key="row.name"
        :disabled="blocked"
        @click="replace(row)"
      >
        {{ t.edit }} · {{ row.name }}
      </button>
    </div>
    <div v-if="replacement" role="group" :aria-label="t.replace">
      <p>{{ t.replace }}</p>
      <button :disabled="blocked" v-on="{ click: replacement.discard }">
        {{ t.discard }}</button
      ><button v-on="{ click: replacement.keep }">{{ t.keep }}</button>
    </div>
    <form
      novalidate
      @compositionstart="composing = true"
      @compositionend="composing = false"
      @submit.prevent="preview"
    >
      <p>Cloudflare · cloudflare-v1</p>
      <div class="fields">
        <label for="cf-config-name"
          >{{ t.name }}
          <input
            id="cf-config-name"
            v-model="draft.name"
            :readonly="!!original"
            :disabled="blocked"
            :aria-invalid="invalid === 'name'"
            :aria-describedby="
              invalid === 'name' ? 'cf-config-error' : undefined
            "
            required
            maxlength="48"
            autocomplete="off"
          />
        </label>
        <label v-for="field in fields" :key="field" :for="'cf-config-' + field"
          >{{ t[field] }}
          <input
            :id="'cf-config-' + field"
            v-model="draft[field]"
            :disabled="blocked"
            :aria-invalid="invalid === field"
            :aria-describedby="
              invalid === field ? 'cf-config-error' : undefined
            "
            required
            autocomplete="off"
            spellcheck="false"
          />
        </label>
        <label for="cf-config-recordType"
          >{{ t.recordType }}
          <select
            id="cf-config-recordType"
            v-model="draft.recordType"
            :disabled="blocked"
          >
            <option>A</option>
            <option>AAAA</option>
          </select>
        </label>
      </div>
      <label class="check" for="cf-config-enabled"
        ><input
          id="cf-config-enabled"
          v-model="draft.enabled"
          type="checkbox"
          :disabled="blocked"
        />{{ t.enabled }}</label
      >
      <p v-if="error" id="cf-config-error" role="alert">{{ t[error] }}</p>
      <div class="actions">
        <button
          id="cf-config-preview"
          type="button"
          class="primary"
          :disabled="blocked || !!replacement"
          @click="preview"
        >
          {{ t.preview }}</button
        ><button type="button" :disabled="blocked" @click="replace(null)">
          {{ t.cancel }}
        </button>
      </div>
    </form>
  </section>
</template>
