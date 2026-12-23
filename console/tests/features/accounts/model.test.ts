import { describe, expect, it } from "vitest";
import {
  parseAccountsState,
  parseMember,
  parseOwnProfile,
  parseSessionSubject,
  parseSettings,
} from "../../../src/features/accounts/model";

const member = {
  id: "m-1",
  username: "alice",
  displayName: "Alice",
  role: "viewer",
  scoped: false,
  serviceNames: [],
  disabled: false,
  revision: 1,
};

const settings = {
  instanceName: "home-server",
  appearance: { theme: "system", brand: "jize" },
  language: "zh-Hans",
  passwordMinLength: 16,
};

describe("members", () => {
  it("reads the list the server sends", () => {
    expect(
      parseAccountsState({
        canWriteCredentials: true,
        passwordPolicy: {
          fingerprint: "f".repeat(64),
          source: "s",
          license: "l",
        },
        accounts: [member],
        identityVersion: 7,
      }),
    ).toEqual({
      canWriteCredentials: true,
      accounts: [member],
      identityVersion: 7,
    });
  });

  it("refuses a member or list it cannot trust", () => {
    for (const bad of [
      { ...member, role: "root" },
      { ...member, disabled: "no" },
      { ...member, revision: -1 },
      { ...member, serviceNames: "web" },
      null,
    ]) {
      expect(() => parseMember(bad)).toThrow("member_invalid");
    }
    for (const bad of [
      { canWriteCredentials: true },
      null,
      { ...settings, accounts: "all" },
    ]) {
      expect(() => parseAccountsState(bad)).toThrow("accounts_invalid");
    }
  });
});

describe("sessions of one member", () => {
  it("reads the subject with its sessions", () => {
    const subject = {
      account: member,
      sessions: [
        {
          id: "s-1",
          current: true,
          createdAt: "2026-12-23T09:00:00Z",
          expiresAt: "2026-12-23T21:00:00Z",
        },
        {
          id: "s-2",
          current: false,
          createdAt: "2026-12-20T09:00:00Z",
          expiresAt: "2027-01-19T09:00:00Z",
        },
      ],
      identityVersion: 7,
      jobs: [],
      more: false,
    };
    expect(parseSessionSubject(subject)).toEqual({
      account: member,
      sessions: subject.sessions,
      identityVersion: 7,
    });
    for (const bad of [
      {},
      { ...subject, sessions: [{ id: "s-1" }] },
      { ...subject, identityVersion: "7" },
      null,
    ]) {
      expect(() => parseSessionSubject(bad)).toThrow();
    }
  });
});

describe("the signed-in member's own projection", () => {
  it("reads it and refuses the rest", () => {
    expect(
      parseOwnProfile({ username: "alice", displayName: "Alice", revision: 3 }),
    ).toEqual({
      username: "alice",
      displayName: "Alice",
      revision: 3,
    });
    for (const bad of [{ revision: -1 }, { revision: "3" }]) {
      expect(() =>
        parseOwnProfile({
          username: "a",
          displayName: "b",
          ...bad,
        }),
      ).toThrow("profile_invalid");
    }
    expect(() => parseOwnProfile(null)).toThrow("profile_invalid");
  });
});

describe("settings as an owner reads them", () => {
  it("reads a full object", () => {
    expect(parseSettings(settings)).toEqual(settings);
    for (const bad of [
      { ...settings, appearance: { theme: "neon", brand: "jize" } },
      { ...settings, passwordMinLength: 12.5 },
      null,
    ]) {
      expect(() => parseSettings(bad)).toThrow("settings_invalid");
    }
  });
});
