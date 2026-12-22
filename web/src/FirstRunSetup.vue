<script setup lang="ts">
import { computed, ref } from "vue";
import { api } from "./api";
import { firstRunError, firstRunPayload } from "./first-run-model";
import type { Locale } from "./preferences";
const props = defineProps<{ locale: Locale; finished?: boolean }>();
const emit = defineEmits<{ done: [] }>();
const ticket = ref(""),
  username = ref(""),
  displayName = ref(""),
  password = ref(""),
  confirm = ref(""),
  busy = ref(false),
  errorCode = ref(""),
  complete = ref(false);
const settled = computed(() => complete.value || props.finished === true);

// One-time setup copy. The setup code is read from the host's container log,
// which is the proof that the person at the browser also operates this host.
const copy = {
  "zh-Hans": {
    lead: "这是这台实例第一次启动。请创建第一个管理员账号，之后用它登录。",
    ticket: "设置码",
    ticketHelp:
      "的输出里有一行设置码，把它复制到这里。只有能查看这台主机容器日志的人才拿得到它。",
    username: "用户名",
    displayName: "显示名",
    password: "密码",
    confirm: "再输一次密码",
    passwordHint: "15 到 128 个字符，建议用几个不相关的词组成的长短语。",
    submit: "创建管理员并完成设置",
    pending: "正在设置…",
    done: "设置完成。",
    restartHint: "服务正在重新启动，稍候会显示登录页，用刚创建的账号登录。",
  },
  "zh-Hant": {
    lead: "這是這台實例第一次啟動。請建立第一個管理員帳號，之後用它登入。",
    ticket: "設定碼",
    ticketHelp:
      "的輸出裡有一行設定碼，把它複製到這裡。只有能查看這台主機容器日誌的人才拿得到它。",
    username: "使用者名稱",
    displayName: "顯示名稱",
    password: "密碼",
    confirm: "再輸一次密碼",
    passwordHint: "15 到 128 個字元，建議用幾個不相關的詞組成的長短語。",
    submit: "建立管理員並完成設定",
    pending: "正在設定…",
    done: "設定完成。",
    restartHint: "服務正在重新啟動，稍候會顯示登入頁，用剛建立的帳號登入。",
  },
  "lzh-Hant": {
    lead: "此例初啟。請立首管理者之帳，後以之登入。",
    ticket: "設置之碼",
    ticketHelp: "之輸出有一行設置之碼，錄之於此。惟能觀此機容器日誌者得之。",
    username: "帳名",
    displayName: "顯名",
    password: "密語",
    confirm: "密語再錄",
    passwordHint: "密語十五至百二十八字，宜取數不相干之詞，綴為長語。",
    submit: "立管理者而成設置",
    pending: "設置中…",
    done: "設置已成。",
    restartHint: "服務方重啟，頃刻見登入之頁，以新立之帳登入。",
  },
  en: {
    lead: "This instance is starting for the first time. Create the first administrator account, then use it to sign in.",
    ticket: "Setup code",
    ticketHelp:
      "prints a setup code; copy it here. Only someone who can read this host's container logs can obtain it.",
    username: "Username",
    displayName: "Display name",
    password: "Password",
    confirm: "Repeat the password",
    passwordHint:
      "15 to 128 characters. A long phrase made of unrelated words works well.",
    submit: "Create the administrator and finish setup",
    pending: "Setting up…",
    done: "Setup complete.",
    restartHint:
      "The service is restarting; the sign-in page follows. Sign in with the account you just created.",
  },
  fr: {
    lead: "Cette instance démarre pour la première fois. Créez le premier compte administrateur, puis connectez-vous avec.",
    ticket: "Code de configuration",
    ticketHelp:
      "affiche un code de configuration ; copiez-le ici. Seule une personne qui peut lire les journaux de conteneurs de cet hôte peut l’obtenir.",
    username: "Nom d’utilisateur",
    displayName: "Nom affiché",
    password: "Mot de passe",
    confirm: "Répétez le mot de passe",
    passwordHint:
      "De 15 à 128 caractères. Une longue phrase de mots sans rapport convient bien.",
    submit: "Créer l’administrateur et terminer la configuration",
    pending: "Configuration en cours…",
    done: "Configuration terminée.",
    restartHint:
      "Le service redémarre ; la page de connexion arrive. Connectez-vous avec le compte que vous venez de créer.",
  },
  eo: {
    lead: "Ĉi tiu ekzemplo startas unuafoje. Kreu la unuan administrantan konton kaj poste ensalutu per ĝi.",
    ticket: "Agorda kodo",
    ticketHelp:
      "presas agordan kodon; kopiu ĝin ĉi tie. Nur iu, kiu povas legi la kontejnajn protokolojn de ĉi tiu gastiganto, povas akiri ĝin.",
    username: "Uzantnomo",
    displayName: "Montrata nomo",
    password: "Pasvorto",
    confirm: "Ripetu la pasvorton",
    passwordHint:
      "15 ĝis 128 signoj. Longa frazo el nerilataj vortoj taŭgas bone.",
    submit: "Krei la administranton kaj fini la agordon",
    pending: "Agordante…",
    done: "Agordo finiĝis.",
    restartHint:
      "La servo restartas; la ensaluta paĝo sekvas. Ensalutu per la konto, kiun vi ĵus kreis.",
  },
} as const satisfies Record<
  Locale,
  {
    lead: string;
    ticket: string;
    ticketHelp: string;
    username: string;
    displayName: string;
    password: string;
    confirm: string;
    passwordHint: string;
    submit: string;
    pending: string;
    done: string;
    restartHint: string;
  }
>;
const text = computed(() => copy[props.locale]);

// A refusal can arrive as an error from another realm, so the stable code is
// read structurally; anything that is not code-shaped counts as a refusal.
function refusalCode(e: unknown): string {
  const message =
    typeof e === "object" && e !== null && "message" in e
      ? e.message
      : undefined;
  return typeof message === "string" && /^[a-z0-9_]{1,64}$/.test(message)
    ? message
    : "unauthorized";
}

async function submit() {
  if (busy.value || settled.value) return;
  busy.value = true;
  errorCode.value = "";
  try {
    await api(
      "setup/claim",
      firstRunPayload({
        ticket: ticket.value,
        username: username.value,
        displayName: displayName.value,
        password: password.value,
        confirm: confirm.value,
      }),
    );
    complete.value = true;
    ticket.value = "";
    password.value = "";
    confirm.value = "";
    emit("done");
  } catch (e) {
    errorCode.value = refusalCode(e);
  } finally {
    busy.value = false;
  }
}
</script>
<template>
  <div class="first-run">
    <p class="muted">{{ text.lead }}</p>
    <form
      v-if="!settled"
      id="first-run-form"
      novalidate
      @submit.prevent="submit"
    >
      <fieldset :disabled="busy">
        <label for="first-run-ticket">{{ text.ticket }}</label>
        <input
          id="first-run-ticket"
          v-model="ticket"
          type="password"
          autocomplete="off"
          autocapitalize="characters"
          :spellcheck="false"
          maxlength="64"
          required
        />
        <p class="muted">
          <code>docker compose logs happy</code> {{ text.ticketHelp }}
        </p>
        <label for="first-run-username">{{ text.username }}</label>
        <input
          id="first-run-username"
          v-model="username"
          autocomplete="username"
          autocapitalize="none"
          :spellcheck="false"
          maxlength="48"
          required
        />
        <label for="first-run-display-name">{{ text.displayName }}</label>
        <input
          id="first-run-display-name"
          v-model="displayName"
          autocomplete="nickname"
          maxlength="320"
          required
        />
        <label for="first-run-password">{{ text.password }}</label>
        <input
          id="first-run-password"
          v-model="password"
          type="password"
          autocomplete="new-password"
          required
        />
        <p class="muted">{{ text.passwordHint }}</p>
        <label for="first-run-confirm">{{ text.confirm }}</label>
        <input
          id="first-run-confirm"
          v-model="confirm"
          type="password"
          autocomplete="new-password"
          required
        />
        <p v-if="errorCode" role="alert" class="feedback danger">
          {{ firstRunError(errorCode, locale) }}
        </p>
        <button class="primary" type="submit">
          {{ busy ? text.pending : text.submit }}
        </button>
      </fieldset>
    </form>
    <p v-else role="status" aria-live="polite">
      {{ text.done }} {{ text.restartHint }}
    </p>
  </div>
</template>
<style scoped>
.first-run {
  text-align: left;
}
fieldset {
  display: grid;
  gap: 0.35rem;
  border: 0;
  padding: 0;
  margin: 0;
  min-width: 0;
}
input {
  width: 100%;
  min-height: 44px;
  box-sizing: border-box;
}
p {
  margin: 0.35rem 0 0;
}
code {
  overflow-wrap: anywhere;
}
</style>
