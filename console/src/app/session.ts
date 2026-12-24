import { defineStore } from "pinia";
import { computed, ref } from "vue";
import { request, setSessionStamps } from "./api";
import { isLanguage, type Language } from "./i18n";
import { themes, brands, type Appearance } from "./preferences";

/** What the instance answers to "has anybody set it up?" */
export type AuthMode = "setup" | "local-account" | "recovery";

export interface Profile {
  username: string;
  label: string;
  role: "owner" | "viewer";
  capabilities: {
    profileEdit: boolean;
    accountsManage: boolean;
    sessionsManage: boolean;
  };
}

/** Settings anyone may read: what the setup and sign-in pages show. */
export interface PublicSettings {
  instanceName: string;
  language: Language;
  appearance: Appearance;
  passwordMinLength: number;
}

/** The server's own default, used until it has answered. */
export const defaultPasswordMinLength = 12;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const isText = (value: unknown): value is string => typeof value === "string";

export function parseAuthMode(value: unknown): AuthMode {
  if (
    !isRecord(value) ||
    (value.kind !== "setup" &&
      value.kind !== "local-account" &&
      value.kind !== "recovery")
  ) {
    throw new Error("auth_mode_invalid");
  }
  return value.kind;
}

export function parsePublicSettings(value: unknown): PublicSettings {
  const invalid = () => new Error("public_settings_invalid");
  if (
    !isRecord(value) ||
    !isText(value.instanceName) ||
    !value.instanceName.trim()
  )
    throw invalid();
  if (
    typeof value.passwordMinLength !== "number" ||
    !Number.isInteger(value.passwordMinLength)
  )
    throw invalid();
  if (
    !isRecord(value.appearance) ||
    !isText(value.appearance.theme) ||
    !isText(value.appearance.brand)
  )
    throw invalid();
  if (
    !(themes as readonly unknown[]).includes(value.appearance.theme) ||
    !(brands as readonly unknown[]).includes(value.appearance.brand)
  )
    throw invalid();
  if (!isLanguage(value.language)) throw invalid();
  return {
    instanceName: value.instanceName,
    language: value.language,
    appearance: {
      theme: value.appearance.theme as Appearance["theme"],
      brand: value.appearance.brand as Appearance["brand"],
    },
    passwordMinLength: value.passwordMinLength,
  };
}

export function parseProfile(value: unknown): Profile {
  const invalid = () => new Error("profile_invalid");
  if (
    !isRecord(value) ||
    !isRecord(value.identity) ||
    !isRecord(value.capabilities)
  )
    throw invalid();
  const { identity, capabilities } = value;
  if (
    !isText(identity.username) ||
    !isText(identity.label) ||
    (identity.role !== "owner" && identity.role !== "viewer")
  )
    throw invalid();
  const flag = (name: string) => capabilities[name] === true;
  return {
    username: identity.username,
    label: identity.label,
    role: identity.role,
    capabilities: {
      profileEdit: flag("profileEdit"),
      accountsManage: flag("accountsManage"),
      sessionsManage: flag("sessionsManage"),
    },
  };
}

/**
 * The two stamps the session carries: what the management namespaces ask for
 * beside the session cookie itself. Absent or malformed means none is known.
 */
function stampsOf(value: unknown): { session: string; owner: string } | null {
  if (!isRecord(value) || !isRecord(value.session)) return null;
  const session = value.session;
  const stamp = (name: string) => {
    const raw = session[name];
    return typeof raw === "string" && /^[0-9a-f]{64}$/.test(raw) ? raw : "";
  };
  const stampValue = stamp("stamp");
  const owner = stamp("ownerStamp");
  return stampValue && owner ? { session: stampValue, owner } : null;
}

export const useSession = defineStore("session", () => {
  const mode = ref<AuthMode | null>(null);
  const profile = ref<Profile | null>(null);
  const settings = ref<PublicSettings | null>(null);
  /** When the instance last said what it is; it hands out the login intent with that. */
  const modeReadAt = ref<number | null>(null);
  let inFlight: Promise<void> | null = null;

  const signedIn = computed(
    () => mode.value === "local-account" && profile.value !== null,
  );
  const instanceName = computed(() => settings.value?.instanceName ?? "Happy");
  const passwordMinLength = computed(
    () => settings.value?.passwordMinLength ?? defaultPasswordMinLength,
  );

  /**
   * Reads the mode, the public settings and, when an owner exists, who is
   * signed in. Asked for on every navigation, it asks the instance once; only
   * a failure is tried again. `refresh` reads again on purpose.
   */
  function load(): Promise<void> {
    inFlight ??= refresh().catch((error: unknown) => {
      inFlight = null;
      throw error;
    });
    return inFlight;
  }

  async function refresh(): Promise<void> {
    const [modeValue, publicValue] = await Promise.all([
      request("/api/auth/mode"),
      // The public settings only polish the page; without them defaults are used.
      request("/api/settings/public").catch(() => null),
    ]);
    mode.value = parseAuthMode(modeValue);
    settings.value = publicValue === null ? null : parseOrNull(publicValue);
    profile.value =
      mode.value === "local-account" ? await currentProfile() : null;
    modeReadAt.value = Date.now();
  }

  /**
   * Makes sure a sign-in may be posted. The server takes one only with the
   * login intent it hands out with the mode, which lasts five minutes: it is
   * gone after signing out, and stale on a page left open. So the instance is
   * asked again unless it answered a moment ago.
   */
  async function ensureIntent(): Promise<void> {
    const read = modeReadAt.value;
    if (read !== null && Date.now() - read < intentFreshFor) return;
    await refresh();
  }

  /** Reads the public settings again, after the instance's own settings changed. */
  async function reloadSettings(): Promise<void> {
    const publicValue = await request("/api/settings/public").catch(() => null);
    settings.value = publicValue === null ? null : parseOrNull(publicValue);
  }

  async function currentProfile(): Promise<Profile | null> {
    let learned: { session: string; owner: string } | null = null;
    try {
      const me = await request("/api/account/me");
      learned = stampsOf(me);
      return parseProfile(me);
    } catch {
      return null;
    } finally {
      setSessionStamps(learned);
    }
  }

  /** Takes the profile of a session just opened by setup or sign-in. */
  async function opened(): Promise<void> {
    const current = await currentProfile();
    if (!current) throw new Error("session_not_opened");
    profile.value = current;
    // Setup has just created the owner: the instance is no longer in setup.
    mode.value = "local-account";
  }

  async function signOut(): Promise<void> {
    try {
      await request("/api/logout", { method: "POST", body: {} });
    } finally {
      profile.value = null;
      setSessionStamps(null);
    }
  }

  return {
    mode,
    profile,
    settings,
    modeReadAt,
    signedIn,
    instanceName,
    passwordMinLength,
    load,
    refresh,
    reloadSettings,
    ensureIntent,
    opened,
    signOut,
  };
});

/** The login intent lasts five minutes; a minute is left for the reader to submit. */
const intentFreshFor = 4 * 60_000;

function parseOrNull(value: unknown): PublicSettings | null {
  try {
    return parsePublicSettings(value);
  } catch {
    return null;
  }
}
