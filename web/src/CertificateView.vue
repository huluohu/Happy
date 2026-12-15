<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from "vue";
import {
  api,
  APIError,
  type State,
  type Spec,
  type Plan,
  type Job,
  authenticationTransaction,
  readComparedCertificate,
  type CertificateInventoryReport,
  type CertificateReport as CertificateReportData,
  exportCertificate,
  type CertificateArtifact,
} from "./api";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
import { PreviewGate, ReadEpoch } from "./request-gate";
import {
  certificateHistory,
  certificateDownloadCurrent,
  type CertificateDownloadToken,
  type CertificateInspection,
} from "./certificate-model";
import { BlobArtifact } from "./download-artifact";
import { resolveOutcome } from "./outcome";
import ConfigurationReview from "./ConfigurationReview.vue";
import {
  certificateFileInput,
  type CertificateFormat,
} from "./certificate-input";
import {
  compareCertificateRef,
  pairedCertificateRow,
} from "./certificate-compare-model";
import {
  certificateCompareCopy,
  leafReceiptCopy,
} from "./certificate-compare-locales";
import CertificateReport from "./CertificateReport.vue";
import CertificateCompare from "./CertificateCompare.vue";
const props = defineProps<{
  state: State;
  locale: Locale;
  blocked: boolean;
  active: boolean;
  readStatus?: string;
}>();
const emit = defineEmits<{
  refresh: [];
  unauthorized: [];
  receipt: [id: string];
  "mutation-state": [pending: boolean, unknown: boolean, awaiting: boolean];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const certificates = computed(() =>
  props.state.services.filter((s) => s.kind === "certificate"),
);
const certificateQuery = ref("");
const certificateConfigured = ref<"all" | "enabled" | "disabled">("all");
const visibleCertificates = computed(() => {
  const query = certificateQuery.value.trim().slice(0, 64).toLowerCase();
  return certificates.value.filter((row) => {
    const stateMatches =
      certificateConfigured.value === "all" ||
      row.enabled === (certificateConfigured.value === "enabled");
    return (
      stateMatches &&
      (!query ||
        row.name.toLowerCase().includes(query) ||
        row.certificateSHA256?.toLowerCase().includes(query))
    );
  });
});
watch(
  () => [
    props.active,
    props.state.sessionStamp,
    props.state.ownerStamp,
    props.state.identityVersion,
  ],
  () => {
    certificateQuery.value = "";
    certificateConfigured.value = "all";
  },
  { flush: "sync" },
);
const draft = reactive({
    name: "",
    hostname: "",
    format: "pem" as CertificateFormat,
  }),
  file = ref<File | null>(null),
  fileInput = ref<HTMLInputElement>(),
  filePhase = ref<"idle" | "reading" | "sent">("idle"),
  selection = reactive({ name: "", hostname: "", version: "" });
watch(
  [
    () => props.state.ownerStamp,
    () => props.state.sessionStamp,
    () => props.state.identityVersion,
  ],
  () => {
    selection.name = "";
    selection.hostname = "";
    file.value = null;
    if (fileInput.value) fileInput.value.value = "";
    draft.name = draft.hostname = "";
    draft.format = "pem";
    tried.value = fileTried.value = false;
    invalidatePreview();
  },
  { flush: "sync" },
);
const history = computed(() => certificateHistory(props.state, selection.name));
const busy = ref(false),
  reading = ref(false),
  plan = ref<Plan | null>(null),
  result = ref<CertificateInspection | null>(null),
  error = ref(""),
  notice = ref(""),
  uncertain = ref(""),
  tried = ref(false),
  fileTried = ref(false);
const previewGate = new PreviewGate(),
  readGate = new ReadEpoch();
const exportGate = new PreviewGate(),
  download = reactive(new BlobArtifact()),
  artifact = ref<CertificateArtifact | null>(null),
  downloadToken = ref<CertificateDownloadToken | null>(null),
  exportBusy = ref("");
let exportTimer: ReturnType<typeof setTimeout> | undefined;
function clearExport() {
  exportGate.invalidate();
  if (exportTimer) clearTimeout(exportTimer);
  exportTimer = undefined;
  download.clear();
  artifact.value = null;
  downloadToken.value = null;
  exportBusy.value = "";
}
const canExposeExport = () =>
  props.active && !props.blocked && !props.state.writeBlocked;
watch(
  [
    () => props.active,
    () => props.blocked,
    () => props.state.writeBlocked,
    () => props.state.sessionStamp,
    () => props.state.ownerStamp,
  ],
  clearExport,
  { flush: "sync" },
);
watch(
  () =>
    downloadToken.value &&
    certificateDownloadCurrent(
      downloadToken.value,
      props.state,
      Date.now(),
      canExposeExport(),
    ),
  (valid) => {
    if (valid === false) clearExport();
  },
  { flush: "sync" },
);
let alive = true,
  key = "";
const validName = computed(() =>
  /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(draft.name),
);
const validFile = computed(
  () =>
    !!file.value &&
    file.value.size > 0 &&
    file.value.size <= (draft.format === "der" ? 16384 : 65536),
);
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : "certificate_request_failed",
  ),
);
function report(e: unknown) {
  error.value = e instanceof APIError ? e.code : "certificate_request_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
watch(
  [busy, filePhase, uncertain, plan],
  // App reflects a pending mutation back as blocked. Local file reading
  // and waiting for the auth lock are not yet a dispatched operation.
  () =>
    emit(
      "mutation-state",
      busy.value && filePhase.value !== "reading",
      !!uncertain.value,
      !!plan.value,
    ),
  { immediate: true },
);
function invalidatePreview() {
  previewGate.invalidate();
  if (!uncertain.value) plan.value = null;
}
watch(
  () => selection.name,
  () => {
    // The same global snapshot may contain revisions for several aliases.
    selection.version = "";
    invalidatePreview();
  },
  { flush: "sync" },
);
const selectedRow = computed(() => {
  const rows = certificates.value.filter((s) => s.name === selection.name);
  return rows.length === 1 ? rows[0] : undefined;
});
const inspectionScope = computed(() => {
  const { sessionStamp, ownerStamp, identityVersion, version, writeBlocked } =
    props.state;
  if (
    !props.active ||
    props.blocked ||
    writeBlocked ||
    props.readStatus !== "current" ||
    !/^[a-f0-9]{64}$/.test(sessionStamp ?? "") ||
    !/^[a-f0-9]{64}$/.test(ownerStamp ?? "")
  )
    return "";
  return JSON.stringify([sessionStamp, ownerStamp, identityVersion, version]);
});
const canReview = computed(
  () => !!inspectionScope.value && props.state.canWrite === true,
);
watch(
  [
    () => props.readStatus,
    () => props.state.canWrite,
    () => props.state.writeBlocked,
  ],
  ([status, writable, blocked]) => {
    // A normal same-version refresh only pauses confirmation. A failed read
    // or lost authority retires the review, never an uncertain execution.
    if (
      (status !== "current" && status !== "reading") ||
      writable !== true ||
      blocked
    )
      invalidatePreview();
  },
  { flush: "sync" },
);
const leafCopy = computed(() => leafReceiptCopy[props.locale]);
const leafResult = ref<"match" | "different" | "invalid" | "">("");
const leafFingerprint = computed(() => {
  const inspected = result.value;
  if (!inspectionScope.value || inspected?.source !== "inventory") return "";
  const first = inspected.report.certificates[0];
  return first?.isCA === false ? first.sha256 : "";
});
watch(
  result,
  () => {
    leafResult.value = "";
  },
  { flush: "sync" },
);
const compareLeafReceipt = computed(() => {
  const snapshot = result.value,
    fingerprint = leafFingerprint.value;
  return (event: ClipboardEvent) => {
    event.preventDefault();
    if (
      !alive ||
      !fingerprint ||
      snapshot !== result.value ||
      fingerprint !== leafFingerprint.value
    )
      return;
    // Do not put clipboard text in the DOM, reactive state or a request.
    const line = event.clipboardData?.getData("text/plain") ?? "";
    const match = /^live-leaf-confirmed ([a-f0-9]{64})(?:\r?\n)?$/.exec(line);
    leafResult.value = !match
      ? "invalid"
      : match[1] === fingerprint
        ? "match"
        : "different";
  };
});
function clearLeafInput(event: Event) {
  (event.target as HTMLTextAreaElement).value = "";
  leafResult.value = "";
}
let inventoryAbort: AbortController | undefined;
watch([draft, file, () => selection.version], invalidatePreview, {
  deep: true,
  flush: "sync",
});
watch(
  [
    () => props.active,
    () => props.readStatus,
    () => props.state.writeBlocked,
    () => props.state.canWrite,
    () => props.state.version,
  ],
  () => {
    if (filePhase.value !== "idle") previewGate.invalidate();
  },
  { flush: "sync" },
);
watch(
  () => props.blocked,
  () => {
    if (filePhase.value === "reading") previewGate.invalidate();
  },
  { flush: "sync" },
);
watch(
  [
    () => selection.name,
    () => selection.hostname,
    inspectionScope,
    () =>
      selectedRow.value &&
      JSON.stringify(compareCertificateRef(selectedRow.value)),
    file,
    () => draft.hostname,
    () => draft.format,
  ],
  () => {
    inventoryAbort?.abort();
    inventoryAbort = undefined;
    readGate.invalidate();
    result.value = null;
    reading.value = false;
  },
  { flush: "sync" },
);
watch([() => props.state.version, () => props.state.identityVersion], () => {
  clearExport();
  invalidatePreview();
  readGate.invalidate();
  result.value = null;
  reading.value = false;
});
watch(
  () => props.state.jobs,
  () => {
    if (!uncertain.value) return;
    const status = resolveOutcome(uncertain.value, props.state.jobs);
    if (status !== "unknown") {
      uncertain.value = "";
      plan.value = null;
      notice.value = status;
      error.value = "";
      emit("receipt", "");
    }
  },
);
async function prepare(spec?: Spec, restore = false) {
  if (
    !canReview.value ||
    (!spec && !restore && reading.value) ||
    (restore && !selection.version) ||
    busy.value ||
    uncertain.value
  )
    return;
  error.value = "";
  notice.value = "";
  plan.value = null;
  if (!spec && !restore) {
    tried.value = true;
    if (!validName.value || !validFile.value) {
      error.value = !validName.value
        ? "certificate_invalid"
        : "certificate_limit";
      await nextTick();
      document
        .getElementById(
          !validName.value ? "certificate-name" : "certificate-file",
        )
        ?.focus();
      return;
    }
  }
  const request = previewGate.begin(props.state.version);
  const current = () =>
    alive && previewGate.accepts(request, props.state.version);
  const canSend = () => current() && canReview.value;
  if (!spec && !restore) filePhase.value = "reading";
  busy.value = true;
  try {
    if (
      restore &&
      !history.value.some((h) => String(h.version) === selection.version)
    )
      throw new APIError("certificate_history_missing");
    let prepared: Plan;
    if (restore) {
      prepared = await api<Plan>("certificates/restore-preview", {
        name: selection.name,
        version: Number(selection.version),
      });
    } else if (spec) {
      prepared = await api<Plan>("certificates/preview", {
        name: spec.name,
        pem: spec.certificatePEM,
        enabled: spec.enabled,
      });
    } else {
      const name = draft.name;
      const input = await certificateFileInput(file.value!, draft.format);
      if (!canSend()) return;
      prepared = await authenticationTransaction(() => {
        filePhase.value = "sent";
        return api<Plan>("certificates/preview", {
          name,
          ...input,
          enabled: true,
        });
      }, canSend);
    }
    if (!current() || prepared.version !== props.state.version) return;
    plan.value = prepared;
    key = crypto.randomUUID();
    await nextTick();
    document.getElementById("certificate-review")?.focus();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive) {
      filePhase.value = "idle";
      busy.value = false;
    }
  }
}
async function execute() {
  if (!canReview.value || busy.value || !plan.value || uncertain.value) return;
  const id = plan.value.id;
  busy.value = true;
  error.value = "";
  emit("receipt", id);
  try {
    const job = await api<Job>("execute", { planId: id, key, confirm: true });
    if (!alive) return;
    emit("receipt", "");
    notice.value = job.status;
    error.value = job.code ?? "";
    plan.value = null;
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    )
      uncertain.value = id;
    else {
      emit("receipt", "");
      plan.value = null;
    }
    emit("refresh");
  } finally {
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (!canReview.value || busy.value || !plan.value) return;
  busy.value = true;
  try {
    await api("cancel", { planId: plan.value.id });
    if (alive) plan.value = null;
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function inspectFile() {
  if (!inspectionScope.value || reading.value || busy.value) return;
  fileTried.value = true;
  if (!validFile.value) {
    error.value = "certificate_limit";
    await nextTick();
    document.getElementById("certificate-file")?.focus();
    return;
  }
  const selected = file.value!,
    request = readGate.begin();
  reading.value = true;
  error.value = "";
  result.value = null;
  try {
    const hostname = draft.hostname;
    const current = () =>
      alive && !!inspectionScope.value && readGate.accepts(request);
    const input = await certificateFileInput(selected, draft.format);
    if (!current()) return;
    const response = await authenticationTransaction(
      () =>
        api<CertificateReportData>("certificates/inspect", {
          ...input,
          hostname,
        }),
      current,
    );
    if (current()) {
      result.value = {
        source: "file",
        filename: selected.name,
        report: response,
      };
      await nextTick();
      document.getElementById("certificate-inspection-result")?.focus();
    }
  } catch (e) {
    if (alive && readGate.accepts(request)) report(e);
  } finally {
    if (alive && readGate.accepts(request)) reading.value = false;
  }
}
function inspectRow(row: Spec) {
  const scope = inspectionScope.value;
  return () => {
    if (
      !scope ||
      inspectionScope.value !== scope ||
      reading.value ||
      busy.value ||
      plan.value ||
      uncertain.value ||
      !visibleCertificates.value.includes(row)
    )
      return;
    selection.name = row.name;
    selection.hostname = "";
    return inspect();
  };
}
async function inspect() {
  if (reading.value || !inspectionScope.value) return;
  const row = selectedRow.value;
  if (!row || !compareCertificateRef(row)) {
    error.value = "certificate_unavailable";
    await nextTick();
    document.getElementById("certificate-selection")?.focus();
    return;
  }
  const request = readGate.begin();
  const session = props.state.sessionStamp!,
    version = props.state.version;
  const hostname = selection.hostname;
  const controller = new AbortController();
  inventoryAbort = controller;
  const current = () =>
    alive && readGate.accepts(request) && !controller.signal.aborted;
  reading.value = true;
  error.value = "";
  result.value = null;
  try {
    const response = await authenticationTransaction(
      () =>
        readComparedCertificate(row.name, session, controller.signal, hostname),
      current,
    );
    if (!current()) return;
    const inspected = response as CertificateInventoryReport;
    if (
      !pairedCertificateRow(row, version, response) ||
      (hostname
        ? !["matched", "mismatch"].includes(inspected.report.hostnameStatus)
        : inspected.report.hostnameStatus !== "not_checked")
    ) {
      error.value = "config_conflict";
      emit("refresh");
      return;
    }
    result.value = {
      source: "inventory",
      name: row.name,
      enabled: row.enabled,
      version,
      report: inspected.report,
    };
    await nextTick();
    if (current())
      document.getElementById("certificate-inspection-result")?.focus();
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (current()) {
      inventoryAbort = undefined;
      reading.value = false;
    }
  }
}
function selectFile(event: Event) {
  file.value = (event.target as HTMLInputElement).files?.[0] ?? null;
}
async function prepareExport(spec: Spec) {
  if (!canExposeExport() || busy.value || exportBusy.value) return;
  clearExport();
  error.value = "";
  notice.value = "";
  const request = exportGate.begin(props.state.version),
    sha = spec.certificateSHA256 ?? "";
  exportBusy.value = spec.name;
  try {
    const response = await exportCertificate(spec.name, request.version, sha);
    if (
      !alive ||
      !canExposeExport() ||
      !exportGate.accepts(request, props.state.version)
    )
      return;
    const token = {
      name: spec.name,
      version: request.version,
      sha256: sha,
      expiresAt: Date.now() + 60000,
    };
    if (
      !certificateDownloadCurrent(
        token,
        props.state,
        Date.now(),
        canExposeExport(),
      )
    )
      return;
    artifact.value = response;
    downloadToken.value = token;
    download.replace(
      new Blob([response.content], { type: "application/x-pem-file" }),
    );
    exportTimer = setTimeout(() => {
      clearExport();
      notice.value = "certificateExportExpired";
    }, 60000);
  } catch (e) {
    if (alive && exportGate.accepts(request, props.state.version)) report(e);
  } finally {
    if (alive && exportGate.accepts(request, props.state.version))
      exportBusy.value = "";
  }
}
function downloadClick(event: MouseEvent) {
  if (
    !downloadToken.value ||
    !certificateDownloadCurrent(
      downloadToken.value,
      props.state,
      Date.now(),
      canExposeExport(),
    )
  ) {
    event.preventDefault();
    clearExport();
    error.value = "certificateExportExpired";
  }
}
onUnmounted(() => {
  alive = false;
  inventoryAbort?.abort();
  clearExport();
  previewGate.invalidate();
  readGate.invalidate();
});
</script>
<template>
  <div class="certificate-view">
    <p class="caption">{{ t("certificateHelp") }}</p>
    <p
      v-show="error"
      id="certificate-error"
      class="feedback danger"
      role="alert"
    >
      {{ errorText }} <code>{{ error }}</code>
    </p>
    <p v-if="state.writeBlocked" class="feedback danger" role="alert">
      {{ t("recovery_required") }}
    </p>
    <p class="live" role="status" aria-live="polite">
      {{
        busy || reading
          ? t("pending")
          : notice
            ? t(notice in messages.en ? (notice as MessageKey) : "status")
            : ""
      }}
    </p>
    <section class="surface">
      <h2>{{ t("certificates") }}</h2>
      <button :disabled="busy" @click="emit('refresh')">
        {{ t("refresh") }}
      </button>
      <p v-if="!certificates.length" class="muted">
        {{ t("certificateEmpty") }}
      </p>
      <div v-if="certificates.length" class="fields">
        <div>
          <label for="certificate-inventory-search">{{
            t("certificateInventorySearch")
          }}</label>
          <input
            id="certificate-inventory-search"
            v-model="certificateQuery"
            type="search"
            maxlength="64"
          />
        </div>
        <div>
          <label for="certificate-inventory-configured">{{
            t("certificateInventoryState")
          }}</label>
          <select
            id="certificate-inventory-configured"
            v-model="certificateConfigured"
          >
            <option value="all">{{ t("auditAll") }}</option>
            <option value="enabled">
              {{ t("certificateInventoryEnabled") }}
            </option>
            <option value="disabled">{{ t("certificateDisabled") }}</option>
          </select>
        </div>
      </div>
      <p
        v-if="certificates.length && !visibleCertificates.length"
        class="muted"
        role="status"
      >
        {{ t("layoutNoResults") }}
      </p>
      <div
        v-if="certificates.length"
        v-show="visibleCertificates.length"
        class="table-scroll"
      >
        <table id="certificate-inventory">
          <thead>
            <tr>
              <th>{{ t("certificateName") }}</th>
              <th>{{ t("status") }}</th>
              <th>SHA-256</th>
              <th>{{ t("certificateActions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in visibleCertificates" :key="s.name">
              <td>{{ s.name }}</td>
              <td>
                {{ t(s.enabled ? "certificateStored" : "certificateDisabled") }}
              </td>
              <td class="break-value">
                <code>{{ s.certificateSHA256 }}</code>
              </td>
              <td>
                <button
                  :disabled="
                    blocked || busy || !!exportBusy || state.writeBlocked
                  "
                  @click="prepareExport(s)"
                >
                  {{
                    t(exportBusy === s.name ? "pending" : "certificateExport")
                  }}
                  · {{ s.name }}
                </button>
                <button
                  :disabled="!canReview || busy || !!uncertain"
                  @click="prepare({ ...s, enabled: !s.enabled })"
                >
                  {{
                    t(s.enabled ? "certificateDisable" : "certificateEnable")
                  }}
                  · {{ s.name }}
                </button>
                <button
                  :id="'certificate-inspect-' + s.name"
                  type="button"
                  :disabled="
                    !inspectionScope || reading || busy || !!plan || !!uncertain
                  "
                  :onClick="inspectRow(s)"
                >
                  {{ t("certificateInspect") }} · {{ s.name }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <CertificateCompare
        :state="state"
        :visible="visibleCertificates"
        :active="active"
        :read-status="readStatus ?? 'unavailable'"
        :locale="locale"
        :blocked="blocked || busy || reading || !!plan"
        @unauthorized="emit('unauthorized')"
      />
      <div v-if="artifact && downloadToken" class="certificate-download">
        <h3>{{ t("certificateDownloadReady") }} · {{ downloadToken.name }}</h3>
        <p>
          {{ t("version") }} {{ downloadToken.version }} ·
          {{ t("certificateExportHelp") }}
        </p>
        <p class="break-value">
          <code>SHA-256 {{ downloadToken.sha256 }}</code>
        </p>
        <a
          class="download-link"
          :href="download.url"
          :download="artifact.filename"
          @click="downloadClick"
          >{{ t("certificateDownload") }} · {{ artifact.filename }}</a
        >
      </div>
    </section>
    <section class="surface">
      <h2>{{ t("certificateImport") }}</h2>
      <form novalidate class="form-grid" @submit.prevent="prepare()">
        <label for="certificate-name"
          >{{ t("certificateName")
          }}<input
            id="certificate-name"
            v-model="draft.name"
            autocomplete="off"
            maxlength="48"
            :disabled="busy"
            :aria-invalid="tried && !validName"
            aria-describedby="certificate-error certificate-name-help"
          /><span id="certificate-name-help" class="caption">{{
            t("certificateNameHelp")
          }}</span></label
        >
        <label for="certificate-format"
          >{{ t("certificateFormat")
          }}<select
            id="certificate-format"
            v-model="draft.format"
            :disabled="busy"
            aria-describedby="certificate-format-help"
          >
            <option value="pem">PEM</option>
            <option value="der">DER</option></select
          ><span id="certificate-format-help" class="caption">{{
            t("certificateFormatHelp")
          }}</span></label
        >
        <label for="certificate-file"
          >{{ t("certificateFile")
          }}<input
            id="certificate-file"
            ref="fileInput"
            type="file"
            accept=".pem,.crt,.cer,.der"
            :disabled="busy"
            :aria-invalid="(tried || fileTried) && !validFile"
            aria-describedby="certificate-error certificate-file-help"
            @change="selectFile"
          /><span id="certificate-file-help" class="caption">{{
            t("certificateFileHelp")
          }}</span></label
        >
        <label for="certificate-file-hostname"
          >{{ t("certificateHostname")
          }}<input
            id="certificate-file-hostname"
            v-model="draft.hostname"
            autocomplete="off"
            maxlength="253"
            spellcheck="false"
          /><span class="caption">{{
            t("certificateHostnameHelp")
          }}</span></label
        >
        <div class="actions">
          <button
            type="button"
            :disabled="!inspectionScope || reading || busy"
            @click="inspectFile"
          >
            {{ t("certificateInspectFile") }}
          </button>
          <button
            class="primary"
            :disabled="!canReview || busy || reading || !!uncertain"
          >
            {{ t("preview") }}
          </button>
        </div>
      </form>
    </section>
    <ConfigurationReview
      v-if="plan"
      :plan="plan"
      :locale="locale"
      :busy="busy || !canReview"
      :uncertain="!!uncertain"
      review-id="certificate-review"
      @execute="execute"
      @cancel="cancel"
    />
    <p v-if="uncertain" class="feedback danger" role="alert">
      {{ t("unknown") }}
      <button @click="emit('refresh')">{{ t("refresh") }}</button>
    </p>
    <section class="surface">
      <h2>{{ t("certificateInspect") }}</h2>
      <form novalidate class="form-grid" @submit.prevent="inspect">
        <label for="certificate-selection"
          >{{ t("certificates")
          }}<select id="certificate-selection" v-model="selection.name">
            <option value="">{{ t("certificateSelect") }}</option>
            <option v-for="s in certificates" :key="s.name" :value="s.name">
              {{ s.name }}
            </option>
          </select></label
        >
        <label for="certificate-hostname"
          >{{ t("certificateHostname")
          }}<input
            id="certificate-hostname"
            v-model="selection.hostname"
            autocomplete="off"
            maxlength="253"
            spellcheck="false"
          /><span class="caption">{{
            t("certificateHostnameHelp")
          }}</span></label
        >
        <div class="actions">
          <button
            :disabled="!inspectionScope || reading || !certificates.length"
          >
            {{ t("certificateInspect") }}
          </button>
        </div>
      </form>
      <div
        v-if="result"
        id="certificate-inspection-result"
        class="certificate-report"
        tabindex="-1"
      >
        <h3 v-if="result.source === 'inventory'">
          {{ result.name }} · {{ t("version") }} {{ result.version }}
        </h3>
        <h3 v-else>
          {{ t("certificateFileInspection") }} · {{ result.filename }}
        </h3>
        <p v-if="result.source === 'inventory'">
          {{ t(result.enabled ? "certificateStored" : "certificateDisabled") }}
        </p>
        <p v-else class="caption">{{ t("certificateFileOnly") }}</p>
        <div v-if="leafFingerprint" class="fields">
          <label for="certificate-leaf-paste">{{ leafCopy.prompt }}</label>
          <p id="certificate-leaf-hint" class="caption">{{ leafCopy.hint }}</p>
          <code class="break-value">DER SHA-256 {{ leafFingerprint }}</code>
          <textarea
            id="certificate-leaf-paste"
            rows="1"
            placeholder="live-leaf-confirmed …"
            aria-describedby="certificate-leaf-hint"
            autocomplete="off"
            spellcheck="false"
            :onPaste="compareLeafReceipt"
            @drop.prevent="leafResult = ''"
            @input="clearLeafInput"
          />
          <p
            v-if="leafResult"
            id="certificate-leaf-comparison"
            role="status"
            :data-result="leafResult"
          >
            {{ leafCopy[leafResult] }}
          </p>
          <button
            v-if="leafResult"
            id="certificate-leaf-clear"
            type="button"
            @click="leafResult = ''"
          >
            {{ certificateCompareCopy[locale][4] }}
          </button>
        </div>
        <CertificateReport :report="result.report" :locale="locale" />
      </div>
    </section>
    <section class="surface">
      <h2>{{ t("certificateRestore") }}</h2>
      <label for="certificate-revision"
        >{{ t("version")
        }}<select
          id="certificate-revision"
          v-model="selection.version"
          :disabled="busy"
        >
          <option value="">{{ t("certificateSelect") }}</option>
          <option
            v-for="h in history"
            :key="h.version"
            :value="String(h.version)"
          >
            {{ h.version }} · {{ h.spec.certificateSHA256 }} ·
            {{
              t(h.spec.enabled ? "certificateStored" : "certificateDisabled")
            }}
          </option>
        </select></label
      >
      <p class="caption">{{ t("certificateRestoreHelp") }}</p>
      <button
        :disabled="!canReview || busy || !!uncertain || !selection.version"
        @click="prepare(undefined, true)"
      >
        {{ t("preview") }}
      </button>
    </section>
  </div>
</template>
