<script setup lang="ts">
import type { BackendTarget, Spec } from "./api";
import { messages } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  disabled: boolean;
  canReorder?: boolean;
}>();
const draft = defineModel<Spec>("draft", { required: true });
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
function reorder(
  member: BackendTarget,
  index: number,
  action: "up" | "down" | "promote",
) {
  const source = draft.value;
  const pool = source.backendPool;
  if (
    props.disabled ||
    !props.canReorder ||
    !pool ||
    pool.targets[index] !== member
  )
    return;
  const targets = [...pool.targets];
  if (action === "promote") {
    // The primary lives on the route, not in pool.targets. Move only its
    // endpoint identity; route-wide TLS roots, headers and policy stay put.
    const { target, backendDNS, tlsServerName } = source;
    targets[index] = { target, backendDNS, tlsServerName };
    draft.value = {
      ...source,
      target: member.target,
      backendDNS: member.backendDNS,
      tlsServerName: member.tlsServerName,
      backendPool: { ...pool, targets },
    };
    return;
  }
  const to = index + (action === "up" ? -1 : 1);
  if (!targets[to]) return;
  targets[index] = targets[to];
  targets[to] = member;
  draft.value = { ...source, backendPool: { ...pool, targets } };
}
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
      <p class="muted">{{ t("poolOrderHelp") }}</p>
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
        <div class="actions">
          <button
            :id="`pool-promote-${index}`"
            type="button"
            :disabled="disabled || !canReorder"
            @click="reorder(member, index, 'promote')"
          >
            {{ t("poolSwapPrimary") }}
          </button>
          <template v-if="draft.backendPool.targets.length > 1">
            <button
              :id="`pool-up-${index}`"
              type="button"
              :disabled="disabled || !canReorder || index === 0"
              @click="reorder(member, index, 'up')"
            >
              {{ t("poolMoveUp") }}
            </button>
            <button
              :id="`pool-down-${index}`"
              type="button"
              :disabled="
                disabled ||
                !canReorder ||
                index === draft.backendPool.targets.length - 1
              "
              @click="reorder(member, index, 'down')"
            >
              {{ t("poolMoveDown") }}
            </button>
          </template>
          <button
            type="button"
            :disabled="draft.backendPool.targets.length <= 1"
            @click="draft.backendPool.targets.splice(index, 1)"
          >
            {{ t("poolRemove") }}
          </button>
        </div>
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
