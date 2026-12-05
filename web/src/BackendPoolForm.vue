<script setup lang="ts">
import type { Spec } from "./api";
import { messages } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{ locale: Locale; disabled: boolean }>();
const draft = defineModel<Spec>("draft", { required: true });
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
function toggle(value: boolean) {
  draft.value.backendPool = value
    ? {
        mode: "priority",
        healthPath: "/health",
        intervalSeconds: 2,
        timeoutMillis: 100,
        targets: [{ target: "127.0.0.1:19091" }],
      }
    : undefined;
}
</script>
<template>
  <fieldset
    :disabled="disabled"
    v-if="draft.kind === 'http' && draft.httpAction !== 'redirect'"
  >
    <legend>{{ t("poolEnable") }}</legend>
    <label class="check"
      ><input
        id="pool-enabled"
        type="checkbox"
        :checked="!!draft.backendPool"
        @change="toggle(($event.target as HTMLInputElement).checked)"
      />{{ t("poolEnable") }}</label
    >
    <template v-if="draft.backendPool">
      <p class="muted">{{ t("poolHealthHelp") }}</p>
      <label for="pool-mode">{{ t("poolMode") }}</label>
      <select id="pool-mode" v-model="draft.backendPool.mode">
        <option value="primary">{{ t("poolPrimary") }}</option>
        <option value="priority">{{ t("poolPriority") }}</option>
        <option value="round-robin">{{ t("poolRoundRobin") }}</option>
      </select>
      <label for="pool-path">{{ t("poolPath") }}</label
      ><input
        id="pool-path"
        v-model="draft.backendPool.healthPath"
        maxlength="256"
      />
      <label for="pool-interval">{{ t("poolInterval") }}</label
      ><input
        id="pool-interval"
        v-model.number="draft.backendPool.intervalSeconds"
        type="number"
        min="2"
        max="60"
        step="1"
      />
      <label for="pool-timeout">{{ t("poolTimeout") }}</label
      ><input
        id="pool-timeout"
        v-model.number="draft.backendPool.timeoutMillis"
        type="number"
        min="100"
        max="1000"
        step="1"
      />
      <fieldset
        v-for="(member, index) in draft.backendPool.targets"
        :key="index"
      >
        <legend>{{ t("poolMember") }} {{ index + 2 }}</legend>
        <label :for="`pool-target-${index}`">{{ t("target") }}</label
        ><input :id="`pool-target-${index}`" v-model="member.target" />
        <label class="check"
          ><input
            type="checkbox"
            :checked="!!member.backendDNS"
            @change="
              member.backendDNS = ($event.target as HTMLInputElement).checked
                ? { resolver: '127.0.0.1:19053', addresses: [] }
                : undefined
            "
          />{{ t("backendDNSEnable") }}</label
        >
        <template v-if="member.backendDNS">
          <label :for="`pool-resolver-${index}`">{{
            t("backendDNSResolver")
          }}</label
          ><input
            :id="`pool-resolver-${index}`"
            v-model="member.backendDNS.resolver"
          />
          <label :for="`pool-family-${index}`">{{
            t("backendDNSFamily")
          }}</label
          ><select
            :id="`pool-family-${index}`"
            :value="member.backendDNS.family || 'ipv4'"
            @change="
              member.backendDNS.family = ($event.target as HTMLSelectElement)
                .value as 'ipv4' | 'ipv6' | 'dual';
              member.backendDNS.preferIPv6 = false;
            "
          >
            <option
              value="ipv4"
              :selected="
                !member.backendDNS.family || member.backendDNS.family === 'ipv4'
              "
            >
              {{ t("backendDNSIPv4") }}
            </option>
            <option
              value="ipv6"
              :selected="member.backendDNS.family === 'ipv6'"
            >
              {{ t("backendDNSIPv6") }}
            </option>
            <option
              value="dual"
              :selected="member.backendDNS.family === 'dual'"
            >
              {{ t("backendDNSDual") }}
            </option>
          </select>
          <label v-if="member.backendDNS.family === 'dual'" class="check"
            ><input v-model="member.backendDNS.preferIPv6" type="checkbox" />{{
              t("backendDNSPrefer6")
            }}</label
          >
        </template>
        <template v-if="draft.upstreamScheme === 'https' && !member.backendDNS"
          ><label :for="`pool-tls-${index}`">{{ t("tlsServerName") }}</label
          ><input :id="`pool-tls-${index}`" v-model="member.tlsServerName"
        /></template>
        <button
          type="button"
          :disabled="draft.backendPool.targets.length <= 1"
          @click="draft.backendPool.targets.splice(index, 1)"
        >
          {{ t("poolRemove") }}
        </button>
      </fieldset>
      <button
        type="button"
        :disabled="draft.backendPool.targets.length >= 3"
        @click="draft.backendPool.targets.push({ target: '' })"
      >
        {{ t("poolAdd") }}
      </button>
    </template>
  </fieldset>
</template>
