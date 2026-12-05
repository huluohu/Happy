<script setup lang="ts">
import { backendTLSIdentity, poolModeMessage } from "./backend-pool-model";
import type { Spec } from "./api";
import { messages } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{ spec: Spec; locale: Locale }>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
</script>
<template>
  <section v-if="spec.backendPool" class="surface">
    <h3>{{ t("poolEnable") }}</h3>
    <p>
      {{ t("poolMode") }}:
      <span data-pool-mode>{{
        t(poolModeMessage(spec.backendPool.mode))
      }}</span>
      · HEAD {{ spec.backendPool.healthPath }} ·
      {{ spec.backendPool.intervalSeconds }} s /
      {{ spec.backendPool.timeoutMillis }} ms
    </p>
    <p class="muted">{{ t("poolHealthHelp") }}</p>
    <ol>
      <li
        v-for="(member, i) in [
          {
            target: spec.target,
            backendDNS: spec.backendDNS,
            tlsServerName: spec.tlsServerName,
          },
          ...spec.backendPool.targets,
        ]"
        :key="i"
      >
        <code>{{ member.target }}</code> · {{ spec.upstreamScheme || "http" }}
        <template v-if="spec.upstreamScheme === 'https'">
          · {{ t("tlsServerName") }}:
          <span :data-pool-tls="i">{{ backendTLSIdentity(member) }}</span>
        </template>
        <template v-if="member.backendDNS">
          ·
          {{
            t(
              member.backendDNS.family === "dual"
                ? "backendDNSDual"
                : member.backendDNS.family === "ipv6"
                  ? "backendDNSIPv6"
                  : "backendDNSIPv4",
            )
          }}
          · {{ member.backendDNS.resolver }} ·
          {{ member.backendDNS.addresses.join(", ") }}
          <template v-if="member.backendDNS.family === 'dual'">
            ·
            <span :data-pool-preference="i">{{
              t(member.backendDNS.preferIPv6 ? "poolPrefer6" : "poolPrefer4")
            }}</span></template
          >
        </template>
      </li>
    </ol>
  </section>
</template>
