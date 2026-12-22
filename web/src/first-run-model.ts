import { locales, type Locale } from "./preferences.ts";

export type FirstRunDraft = {
  ticket: string;
  username: string;
  displayName: string;
  password: string;
  confirm: string;
};
export type FirstRunPayload = FirstRunDraft;

// The setup code is base32 without the ambiguous glyphs, printed in groups.
const ticketPattern = /^[A-Z2-7]{32}$/;
// The same rule the service applies when it creates the first account.
const usernamePattern = /^[a-z0-9][a-z0-9_-]{2,47}$/;
const displayNameMaximum = 80;
const passwordMinimum = 15;
const passwordMaximum = 128;

const codePoints = (value: string) => [...value].length;

export function normalizeTicket(value: string): string {
  return value.replace(/[\s-]/g, "").toUpperCase();
}

// firstRunPayload checks everything the service would refuse, so a typo is
// reported before the one-time setup code is spent on a doomed request.
export function firstRunPayload(draft: FirstRunDraft): FirstRunPayload {
  const ticket = normalizeTicket(draft.ticket);
  if (!ticketPattern.test(ticket) || !usernamePattern.test(draft.username))
    throw new Error("invalid_input");
  const displayName = draft.displayName.trim();
  if (displayName === "" || codePoints(displayName) > displayNameMaximum)
    throw new Error("invalid_input");
  if (draft.password !== draft.confirm) throw new Error("invalid_input");
  const length = codePoints(draft.password);
  if (
    length < passwordMinimum ||
    length > passwordMaximum ||
    new TextEncoder().encode(draft.password).length > 1024
  )
    throw new Error("invalid_input");
  return {
    ticket,
    username: draft.username,
    displayName,
    password: draft.password,
    confirm: draft.confirm,
  };
}

const errors = {
  first_run_ticket_invalid: [
    "设置码不正确。请从 docker compose logs happy 的输出里重新复制。",
    "設定碼不正確。請從 docker compose logs happy 的輸出裡重新複製。",
    "設置之碼有誤。請自 docker compose logs happy 之輸出重錄之。",
    "That setup code is not accepted. Copy it again from docker compose logs happy.",
    "Ce code de configuration n’est pas accepté. Copiez-le à nouveau depuis docker compose logs happy.",
    "Tiu agorda kodo ne estas akceptata. Kopiu ĝin denove el docker compose logs happy.",
  ],
  invalid_input: [
    "请检查各项内容：用户名只用小写字母、数字、下划线和短横线，显示名不超过 80 个字，两次密码一致。",
    "請檢查各項內容：使用者名稱只用小寫字母、數字、底線與連字號，顯示名稱不超過 80 個字，兩次密碼一致。",
    "請核諸項：帳名惟用小寫字母、數字、下劃線與連字符，顯名毋逾八十字，密語二者須同。",
    "Check each field: the username uses lowercase letters, digits, underscore or hyphen; the display name has at most 80 characters; both passwords match.",
    "Vérifiez chaque champ : le nom d’utilisateur n’utilise que des minuscules, des chiffres, un trait de soulignement ou un tiret ; le nom affiché compte au plus 80 caractères ; les deux mots de passe sont identiques.",
    "Kontrolu ĉiun kampon: la uzantnomo uzas nur minusklojn, ciferojn, substrekon aŭ haltostrekon; la montrata nomo havas maksimume 80 signojn; ambaŭ pasvortoj estas samaj.",
  ],
  password_blocked: [
    "这个密码太常见，换一个更长的、别人猜不到的短语。",
    "這個密碼太常見，換一個更長、別人猜不到的短語。",
    "此密語太常，請易以更長而人莫能測之語。",
    "That password is too common. Choose a longer phrase nobody could guess.",
    "Ce mot de passe est trop courant. Choisissez une phrase plus longue que personne ne pourrait deviner.",
    "Tiu pasvorto estas tro ofta. Elektu pli longan frazon, kiun neniu povus diveni.",
  ],
  password_invalid: [
    "密码需要 15 到 128 个字符。",
    "密碼需要 15 到 128 個字元。",
    "密語須十五至百二十八字。",
    "The password needs 15 to 128 characters.",
    "Le mot de passe doit compter de 15 à 128 caractères.",
    "La pasvorto bezonas 15 ĝis 128 signojn.",
  ],
  rate_limited: [
    "尝试次数太多，请一分钟后再试。",
    "嘗試次數太多，請一分鐘後再試。",
    "試之過頻，請俟一分鐘再試。",
    "Too many attempts. Try again in a minute.",
    "Trop de tentatives. Réessayez dans une minute.",
    "Tro multaj provoj. Reprovu post unu minuto.",
  ],
  folders_enrollment_unavailable: [
    "管理员已创建，但文件目录没能登记为文件库。请查看 docker compose logs happy，确认文件目录是单独挂载的空目录。",
    "管理員已建立，但檔案目錄未能登記為檔案庫。請查看 docker compose logs happy，確認檔案目錄是單獨掛載的空目錄。",
    "管理者已立，然檔案目錄未得登為檔案庫。請閱 docker compose logs happy，核檔案目錄乃別掛之空目錄。",
    "The administrator was created, but the files directory could not be enrolled as the file library. Check docker compose logs happy and confirm it is mounted separately and empty.",
    "L’administrateur a été créé, mais le dossier des fichiers n’a pas pu être inscrit comme bibliothèque. Vérifiez docker compose logs happy et confirmez qu’il est monté séparément et vide.",
    "La administranto estis kreita, sed la dosierujo de dosieroj ne povis esti enskribita kiel la dosierbiblioteko. Kontrolu docker compose logs happy kaj konfirmu, ke ĝi estas muntita aparte kaj malplena.",
  ],
  unauthorized: [
    "请求未被接受，请刷新页面后重试。",
    "請求未被接受，請重新整理頁面後再試。",
    "所請未納，請刷新頁面再試。",
    "The request was not accepted. Reload the page and try again.",
    "La requête n’a pas été acceptée. Rechargez la page et réessayez.",
    "La peto ne estis akceptita. Reŝargu la paĝon kaj reprovu.",
  ],
  identity_invalid: [
    "用户名或显示名不符合要求：用户名 3 到 48 个字符，以小写字母或数字开头，只用小写字母、数字、下划线和短横线；显示名 1 到 80 个字，不能全是空白。",
    "使用者名稱或顯示名稱不符合要求：使用者名稱 3 到 48 個字元，以小寫字母或數字開頭，只用小寫字母、數字、底線和連字號；顯示名稱 1 到 80 個字，不能全是空白。",
    "帳名或顯名不合其式：帳名三至四十八字，首為小寫字母或數字，惟用小寫字母、數字、下劃線與連字符；顯名一至八十字，不可皆為空白。",
    "The username or display name is not acceptable: the username has 3 to 48 characters, starts with a lowercase letter or digit and uses only lowercase letters, digits, underscore or hyphen; the display name has 1 to 80 characters and is not blank.",
    "Le nom d’utilisateur ou le nom affiché n’est pas accepté : le nom d’utilisateur compte de 3 à 48 caractères, commence par une minuscule ou un chiffre et n’utilise que des minuscules, des chiffres, un trait de soulignement ou un tiret ; le nom affiché compte de 1 à 80 caractères et n’est pas vide.",
    "La uzantnomo aŭ montrata nomo ne estas akceptebla: la uzantnomo havas 3 ĝis 48 signojn, komenciĝas per minusklo aŭ cifero kaj uzas nur minusklojn, ciferojn, substrekon aŭ haltostrekon; la montrata nomo havas 1 ĝis 80 signojn kaj ne estas malplena.",
  ],
  first_run_unavailable: [
    "设置没有完成。请查看 docker compose logs happy 找出原因后重试；重启服务后可以继续设置。",
    "設定沒有完成。請查看 docker compose logs happy 找出原因後重試；重新啟動服務後可以繼續設定。",
    "設置未成。請閱 docker compose logs happy 以究其因，而後再試；重啟服務可續設置。",
    "Setup did not finish. Check docker compose logs happy for the cause and try again; setup can continue after the service restarts.",
    "La configuration n’a pas abouti. Recherchez la cause dans docker compose logs happy et réessayez ; la configuration peut reprendre après un redémarrage du service.",
    "La agordo ne finiĝis. Serĉu la kaŭzon en docker compose logs happy kaj reprovu; la agordo povas daŭri post restarto de la servo.",
  ],
  first_run_complete: [
    "设置已经完成，服务正在重新启动。",
    "設定已經完成，服務正在重新啟動。",
    "設置已成，服務方重啟。",
    "Setup is already complete and the service is restarting.",
    "La configuration est déjà terminée et le service redémarre.",
    "La agordo jam finiĝis kaj la servo restartas.",
  ],
} as const satisfies Record<
  string,
  readonly [string, string, string, string, string, string]
>;

// firstRunError explains a refusal the service reported. An unknown code is
// shown as received rather than guessed at.
export function firstRunError(code: string, locale: Locale): string {
  const row = (errors as Record<string, readonly string[]>)[code];
  return row ? row[locales.indexOf(locale)] : code;
}
