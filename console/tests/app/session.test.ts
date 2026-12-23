import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { ApiError } from "../../src/app/api";
import {
  parseAuthMode,
  parseProfile,
  parsePublicSettings,
  useSession,
} from "../../src/app/session";
import {
  profile,
  publicSettings,
  serveRoutes,
  signedInFetch,
} from "../support/harness";

describe("reading what the server sends", () => {
  it("accepts the three modes and nothing else", () => {
    expect(parseAuthMode({ kind: "setup" })).toBe("setup");
    expect(parseAuthMode({ kind: "local-account" })).toBe("local-account");
    expect(parseAuthMode({ kind: "recovery" })).toBe("recovery");
    for (const bad of [{}, { kind: "first-run" }, null, "local-account"]) {
      expect(() => parseAuthMode(bad)).toThrow("auth_mode_invalid");
    }
  });

  it("reads public settings and a profile", () => {
    expect(parsePublicSettings(publicSettings)).toEqual(publicSettings);
    expect(parseProfile(profile)).toEqual({
      username: "admin",
      label: "管理员",
      role: "owner",
      capabilities: {
        profileEdit: true,
        accountsManage: true,
        sessionsManage: true,
      },
    });
  });

  it("refuses public settings or a profile it cannot trust", () => {
    const refused = [
      { ...publicSettings, language: "de" },
      { ...publicSettings, passwordMinLength: "12" },
      { ...publicSettings, passwordMinLength: 12.5 },
      { ...publicSettings, appearance: { theme: "neon", brand: "jize" } },
      { ...publicSettings, appearance: null },
      { ...publicSettings, instanceName: "" },
      null,
    ];
    for (const bad of refused)
      expect(() => parsePublicSettings(bad)).toThrow("public_settings_invalid");
    const wrong = [
      { ...profile, identity: { ...profile.identity, role: "root" } },
      { ...profile, identity: {} },
      { ...profile, capabilities: "yes" },
      null,
    ];
    for (const bad of wrong)
      expect(() => parseProfile(bad)).toThrow("profile_invalid");
  });
});

describe("the session", () => {
  beforeEach(() => setActivePinia(createPinia()));
  afterEach(() => vi.unstubAllGlobals());

  it("asks again before a sign-in when what it knows has gone stale", async () => {
    const server = signedInFetch();
    const session = useSession();
    await session.load();
    await session.ensureIntent();
    expect(server).toHaveBeenCalledTimes(3);
    // The login intent lasts five minutes; a page left open longer needs a new one.
    session.modeReadAt = Date.now() - 5 * 60_000;
    await session.ensureIntent();
    expect(server).toHaveBeenCalledTimes(6);
  });

  it("reads the mode, the public settings and who is signed in, once", async () => {
    const server = signedInFetch();
    const session = useSession();
    await Promise.all([session.load(), session.load()]);
    await session.load();
    expect(session.mode).toBe("local-account");
    expect(session.signedIn).toBe(true);
    expect(session.profile?.username).toBe("admin");
    expect(session.instanceName).toBe("Happy");
    expect(session.passwordMinLength).toBe(12);
    expect(server).toHaveBeenCalledTimes(3);
  });

  it("reads again only when asked", async () => {
    const server = signedInFetch();
    const session = useSession();
    await session.load();
    server.table["/api/account/me"] = { status: 401 };
    await session.refresh();
    expect(server).toHaveBeenCalledTimes(6);
    expect(session.signedIn).toBe(false);
  });

  it("uses defaults when the public settings are missing or unreadable", async () => {
    serveRoutes({
      "/api/auth/mode": { kind: "setup" },
      "/api/settings/public": { status: 500, body: {} },
    });
    const session = useSession();
    await session.load();
    expect(session.mode).toBe("setup");
    expect(session.settings).toBeNull();
    expect(session.passwordMinLength).toBe(12);
    expect(session.instanceName).toBe("Happy");
    setActivePinia(createPinia());
    serveRoutes({
      "/api/auth/mode": { kind: "setup" },
      "/api/settings/public": { instanceName: 42 },
    });
    const malformed = useSession();
    await malformed.load();
    expect(malformed.settings).toBeNull();
    expect(malformed.mode).toBe("setup");
  });

  it("is signed out when the profile is refused, and does not ask for one in setup", async () => {
    serveRoutes({
      "/api/auth/mode": { kind: "local-account" },
      "/api/account/me": { status: 401 },
    });
    const signedOut = useSession();
    await signedOut.load();
    expect(signedOut.signedIn).toBe(false);
    setActivePinia(createPinia());
    const server = serveRoutes({ "/api/auth/mode": { kind: "setup" } });
    const setup = useSession();
    await setup.load();
    expect(setup.signedIn).toBe(false);
    expect(
      server.mock.calls.some((call) =>
        String(call[0]).includes("/api/account/me"),
      ),
    ).toBe(false);
  });

  it("stops when the mode cannot be read, and tries again when asked", async () => {
    const server = serveRoutes({
      "/api/auth/mode": { status: 503, body: { code: "login_unavailable" } },
    });
    const session = useSession();
    await expect(session.load()).rejects.toMatchObject({
      code: "login_unavailable",
    });
    expect(session.mode).toBeNull();
    await expect(session.load()).rejects.toMatchObject({
      code: "login_unavailable",
    });
    expect(server).toHaveBeenCalledTimes(4);
  });

  it("turns setup into a signed-in session once the owner exists", async () => {
    signedInFetch();
    const session = useSession();
    session.mode = "setup";
    await session.opened();
    expect(session.mode).toBe("local-account");
    expect(session.signedIn).toBe(true);
  });

  it("does not pretend a session opened when it did not", async () => {
    serveRoutes({ "/api/account/me": { status: 401 } });
    const session = useSession();
    await expect(session.opened()).rejects.toThrow("session_not_opened");
    expect(session.signedIn).toBe(false);
  });

  it("ends locally even when the server cannot be told", async () => {
    const server = signedInFetch();
    const session = useSession();
    await session.load();
    server.table["/api/logout"] = { status: 500, body: {} };
    await expect(session.signOut()).rejects.toBeInstanceOf(ApiError);
    expect(session.signedIn).toBe(false);
  });
});
