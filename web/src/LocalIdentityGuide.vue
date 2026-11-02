<script setup lang="ts">
import { messages } from "./locales";
import type { AuthMode } from "./login-model";
import type { Locale } from "./preferences";
const props = defineProps<{ mode: AuthMode; locale: Locale }>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
</script>
<template>
  <details class="local-identity-guide">
    <summary>
      {{
        t(
          mode === "bootstrap-token"
            ? "localGuideInitialize"
            : "localGuideRecover",
        )
      }}
    </summary>
    <p>
      {{
        t(
          mode === "bootstrap-token"
            ? "localGuideInitialLead"
            : "localGuideRecoverLead",
        )
      }}
    </p>
    <ol v-if="mode === 'bootstrap-token'">
      <li>{{ t("localGuideStop") }}</li>
      <li>{{ t("localGuidePrivate") }}</li>
      <li>{{ t("localGuideReview") }}</li>
    </ol>
    <code v-if="mode === 'bootstrap-token'"
      >happy -data DATADIR -identity-action initialize -identity-input INPUTJSON
      -password-policy POLICYJSON</code
    >
    <p role="note">{{ t("localGuideInterrupted") }}</p>
    <code>happy -data DATADIR -recovery-inspect PRIVATE_CANDIDATE_JSON</code>
    <p class="muted">{{ t("localGuideStartup") }}</p>
  </details>
</template>
<style scoped>
.local-identity-guide {
  margin-top: 1.25rem;
  border-top: 1px solid var(--line);
  padding-top: 1rem;
}
summary {
  cursor: pointer;
  font-weight: 600;
}
p,
ol {
  margin-block: 0.75rem;
}
li + li {
  margin-top: 0.5rem;
}
code {
  display: block;
  font-size: 0.85em;
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
