<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from "vue";
import type { Locale } from "./preferences";
import { runningBuildMessages } from "./running-build-locales";
import { decodeRunningBuild, type RunningBuild } from "./running-build-model";
const props = defineProps<{
  scope: string;
  currentScope: () => string;
  locale: Locale;
  assistant?: boolean;
  request: (scope: string, signal: AbortSignal) => Promise<unknown>;
}>();
const c = computed(() => runningBuildMessages[props.locale]);
const id = (part: string) =>
  (props.assistant ? "assistant-" : "") + "running-build-" + part;
const authorized = computed(
  () => !!props.scope && props.scope === props.currentScope(),
);
const result = shallowRef<RunningBuild | null>(null);
const busy = ref(false),
  failed = ref(false);
let current: AbortController | null = null;
function clear() {
  current?.abort();
  current = null;
  result.value = null;
  busy.value = failed.value = false;
}
watch(() => [props.scope, props.currentScope()], clear, { flush: "sync" });
// The server can be replaced while Settings is in the background. Do not
// carry the last observation or its request over to the next foreground.
function visibilityChanged() {
  if (document.visibilityState === "hidden") clear();
}
onMounted(() =>
  document.addEventListener("visibilitychange", visibilityChanged),
);
onUnmounted(() => {
  document.removeEventListener("visibilitychange", visibilityChanged);
  clear();
});
async function read() {
  if (!authorized.value || busy.value || document.visibilityState === "hidden")
    return;
  clear();
  const scope = props.scope,
    owned = new AbortController();
  current = owned;
  busy.value = true;
  const live = () =>
    current === owned &&
    document.visibilityState !== "hidden" &&
    !owned.signal.aborted &&
    scope === props.scope &&
    scope === props.currentScope();
  try {
    const value = await props.request(scope, owned.signal);
    if (live()) result.value = decodeRunningBuild(value);
  } catch {
    if (live()) failed.value = true;
  } finally {
    if (current === owned) {
      busy.value = false;
      current = null;
    }
  }
}
const known = (value: string) => (value === "unknown" ? c.value[11] : value);
</script>

<template>
  <section v-if="authorized" :aria-labelledby="id('heading')">
    <h3 :id="id('heading')">{{ c[0] }}</h3>
    <p class="caption" :id="id('boundary')">{{ c[1] }}</p>
    <button
      :id="id('read')"
      type="button"
      :disabled="busy"
      :aria-describedby="id('boundary')"
      @click="read"
    >
      {{ c[2] }}
    </button>
    <p v-if="busy" role="status">{{ c[3] }}</p>
    <p v-if="failed" role="alert">{{ c[4] }}</p>
    <dl v-if="result">
      <dt>{{ c[5] }}</dt>
      <dd>
        <code>{{ result.goos }}/{{ result.goarch }}</code>
      </dd>
      <dt>{{ c[6] }}</dt>
      <dd>
        <code>{{ known(result.goVersion) }}</code>
      </dd>
      <dt>{{ c[7] }}</dt>
      <dd class="technical-wrap">
        <code :id="id('revision')">{{ known(result.revision) }}</code>
      </dd>
      <dt>{{ c[8] }}</dt>
      <dd>
        {{
          result.source === "clean"
            ? c[9]
            : result.source === "modified"
              ? c[10]
              : c[11]
        }}
      </dd>
    </dl>
  </section>
</template>
