<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { messages } from "./locales";
import type { AuthMode } from "./login-model";
import type { Locale } from "./preferences";
const props = defineProps<{ mode: AuthMode; locale: Locale }>();
const t = (key: keyof typeof messages.en) => messages[props.locale][key];
const fileInput = ref(false);
watch(
  () => props.mode,
  () => {
    fileInput.value = false;
  },
);

const setup = {
  "zh-Hans": [
    "将 DATADIR、POLICYJSON 换成私有数据目录和密码策略文件的路径。先检查策略，结果为 valid 再继续。",
    "Linux / macOS：在本机终端依次输入用户名、显示名和两次密码。密码不回显，不用写入文件或网页。",
    "改用私有 JSON 文件",
    "改回终端输入",
  ],
  "zh-Hant": [
    "將 DATADIR、POLICYJSON 換成私有資料目錄與密碼原則檔案的路徑。先檢查原則，結果為 valid 再繼續。",
    "Linux / macOS：在本機終端機依序輸入使用者名稱、顯示名稱及兩次密碼。密碼不回顯，不用寫入檔案或網頁。",
    "改用私有 JSON 檔案",
    "改回終端機輸入",
  ],
  "lzh-Hant": [
    "以私有資料目錄、密語之則檔徑易 DATADIR、POLICYJSON。先驗其則，得 valid 乃進。",
    "Linux / macOS：於本機終端依次輸帳名、顯名，密語輸再。密語不顯，毋錄於檔及網頁。",
    "改用私有 JSON 檔",
    "復用終端輸入",
  ],
  en: [
    "Replace DATADIR and POLICYJSON with the paths to your private data directory and password policy file. Check the policy first. Continue only if the status is valid.",
    "Linux / macOS: enter your username and display name, then type your password twice in the local terminal. Both password prompts are hidden. No password file or web entry is needed.",
    "Use a private JSON file instead",
    "Switch back to terminal input",
  ],
  fr: [
    "Remplacez DATADIR et POLICYJSON par les chemins du dossier privé et du fichier de politique des mots de passe. Vérifiez la politique et ne continuez que si le statut est valid.",
    "Linux / macOS : dans le terminal local, saisissez le nom d’utilisateur, le nom affiché puis deux fois le mot de passe. Il reste masqué et n’est à saisir ni dans un fichier ni sur le web.",
    "Utiliser plutôt un fichier JSON privé",
    "Revenir à la saisie dans le terminal",
  ],
  eo: [
    "Anstataŭigu DATADIR kaj POLICYJSON per la vojoj al la privata datuma dosierujo kaj la dosiero de pasvortaj reguloj. Kontrolu la regulojn kaj daŭrigu nur se la stato estas valid.",
    "Linux / macOS: en la loka terminalo tajpu la uzantnomon, la montratan nomon kaj poste la pasvorton dufoje. La pasvorto restas kaŝita. Ne necesas tajpi ĝin en dosieron aŭ retpaĝon.",
    "Uzi privatan JSON-dosieron anstataŭe",
    "Reiri al terminala enigo",
  ],
} as const satisfies Record<Locale, readonly [string, string, string, string]>;
const copy = computed(() => setup[props.locale]);
const command = computed(() =>
  fileInput.value
    ? "happy -data DATADIR -identity-action initialize -identity-input INPUTJSON -password-policy POLICYJSON"
    : "happy -data DATADIR -identity-action initialize-interactive -password-policy POLICYJSON",
);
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
      <li>
        {{ copy[0] }}
        <code>happy password-policy-check --file POLICYJSON</code>
      </li>
      <li>
        <div aria-live="polite">
          {{ fileInput ? t("localGuidePrivate") : copy[1] }}
          <code>{{ command }}</code>
        </div>
        <button type="button" class="secondary" @click="fileInput = !fileInput">
          {{ fileInput ? copy[3] : copy[2] }}
        </button>
      </li>
      <li>{{ t("localGuideReview") }}</li>
    </ol>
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
li + li,
li code,
li button {
  margin-top: 0.5rem;
}
code {
  display: block;
  font-size: 0.85em;
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
