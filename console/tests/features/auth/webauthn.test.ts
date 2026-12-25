import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertionJSON,
  ceremonyAborted,
  creationOptions,
  encodeBase64,
  registrationJSON,
  requestOptions,
  webAuthnSupported,
  WebAuthnOptionsError,
} from "../../../src/features/auth/webauthn";

afterEach(() => vi.unstubAllGlobals());

const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const octets = (source: BufferSource) => [
  ...new Uint8Array(source as ArrayBuffer),
];

describe("base64url as the server spells it", () => {
  it("encodes without padding and with the URL alphabet", () => {
    // 0xfb, 0xff and 0xbf would be "+", "/" and "+" in plain base64.
    expect(encodeBase64(bytes(0xfb, 0xff, 0xbf))).toBe("-_-_");
    expect(encodeBase64(new Uint8Array([0xfb, 0xff, 0xbf]))).toBe("-_-_");
    expect(encodeBase64(bytes(0x68, 0x69))).toBe("aGk");
  });

  it("reads what it wrote, padded or not", () => {
    const decoded = creationOptions({
      challenge: "aGk",
      rp: { name: "Happy" },
      user: { id: "AAECAwQ", name: "owner", displayName: "Owner" },
    });
    expect(octets(decoded.challenge)).toEqual([0x68, 0x69]);
    expect(octets(decoded.user.id)).toEqual([0, 1, 2, 3, 4]);
  });
});

describe("the registration options", () => {
  const offered = {
    rp: { name: "Happy", id: "example.com" },
    user: { id: "AAECAwQF", name: "owner", displayName: "Owner" },
    challenge: "AQID",
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: 60000,
    excludeCredentials: [
      { type: "public-key", id: "BAY", transports: ["internal"] },
      { type: "public-key", id: 7 },
    ],
    authenticatorSelection: { residentKey: "required" },
    attestation: "none",
  };

  it("come to the browser with every byte field decoded", () => {
    const options = creationOptions(offered);
    expect(options.rp).toEqual({ name: "Happy", id: "example.com" });
    expect(octets(options.challenge)).toEqual([1, 2, 3]);
    expect(octets(options.user.id)).toEqual([0, 1, 2, 3, 4, 5]);
    expect(options.timeout).toBe(60000);
    expect(options.attestation).toBe("none");
    expect(options.authenticatorSelection).toEqual({
      residentKey: "required",
    });
    expect(options.pubKeyCredParams).toEqual([{ type: "public-key", alg: -7 }]);
  });

  it("keep a descriptor the browser can use and drop one it cannot", () => {
    const options = creationOptions(offered);
    expect(options.excludeCredentials).toHaveLength(1);
    expect(octets(options.excludeCredentials![0]!.id)).toEqual([4, 6]);
    expect(options.excludeCredentials![0]!.transports).toEqual(["internal"]);
  });

  it("fall back to the two algorithms every browser offers", () => {
    const options = creationOptions({
      rp: { name: "Happy" },
      user: { id: "AA", name: "owner", displayName: "Owner" },
      challenge: "AQ",
      pubKeyCredParams: [{ type: "public-key", alg: "es256" }],
    });
    expect(options.pubKeyCredParams.map((p) => p.alg)).toEqual([-7, -257]);
  });

  it("refuse options without a challenge, a user or a name", () => {
    const without = (key: string) => {
      const copy = { ...offered } as Record<string, unknown>;
      delete copy[key];
      return () => creationOptions(copy);
    };
    expect(without("challenge")).toThrow(WebAuthnOptionsError);
    expect(without("user")).toThrow(WebAuthnOptionsError);
    expect(without("rp")).toThrow(WebAuthnOptionsError);
    expect(() =>
      creationOptions({ ...offered, challenge: "not base64 !!" }),
    ).toThrow(WebAuthnOptionsError);
  });
});

describe("the sign-in options", () => {
  it("carry the challenge, the relying party and what may answer", () => {
    const options = requestOptions({
      challenge: "AQID",
      rpId: "example.com",
      timeout: 30000,
      allowCredentials: [{ type: "public-key", id: "BAY" }],
      userVerification: "required",
    });
    expect(octets(options.challenge)).toEqual([1, 2, 3]);
    expect(options.rpId).toBe("example.com");
    expect(options.userVerification).toBe("required");
    expect(options.allowCredentials).toHaveLength(1);
  });

  it("refuse options without a challenge", () => {
    expect(() => requestOptions({ rpId: "example.com" })).toThrow(
      WebAuthnOptionsError,
    );
  });
});

const credential = {
  id: "Y3JlZC1pZA",
  rawId: bytes(0x63, 0x72, 0x65, 0x64),
  type: "public-key",
  authenticatorAttachment: "platform",
  getClientExtensionResults: () => ({}),
} as unknown as PublicKeyCredential;

describe("a credential as it goes back", () => {
  it("is a created credential with its attestation", () => {
    const made = {
      ...credential,
      response: {
        clientDataJSON: bytes(1, 2),
        attestationObject: bytes(3, 4),
        getTransports: () => ["internal", "hybrid"],
      },
    } as unknown as PublicKeyCredential;
    const json = registrationJSON(made);
    expect(json).toEqual({
      id: "Y3JlZC1pZA",
      rawId: "Y3JlZA",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: {
        clientDataJSON: "AQI",
        attestationObject: "AwQ",
        transports: ["internal", "hybrid"],
      },
    });
    // The server refuses a credential with any other member at the top.
    expect(Object.keys(json).sort()).toEqual([
      "authenticatorAttachment",
      "clientExtensionResults",
      "id",
      "rawId",
      "response",
      "type",
    ]);
  });

  it("is a proof with its signature, and no user handle when none came", () => {
    const proved = {
      ...credential,
      authenticatorAttachment: null,
      response: {
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: null,
      },
    } as unknown as PublicKeyCredential;
    const json = assertionJSON(proved);
    expect(json.response).toEqual({
      clientDataJSON: "AQ",
      authenticatorData: "Ag",
      signature: "Aw",
    });
    expect(json).not.toHaveProperty("authenticatorAttachment");
  });

  it("carries the user handle when one came", () => {
    const proved = {
      ...credential,
      response: {
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: bytes(9),
      },
    } as unknown as PublicKeyCredential;
    expect(assertionJSON(proved).response.userHandle).toBe("CQ");
  });
});

describe("what the browser can do", () => {
  it("is not WebAuthn while the page has no public-key credential type", () => {
    expect(webAuthnSupported()).toBe(false);
  });

  it("is WebAuthn once the page can create credentials", () => {
    vi.stubGlobal("PublicKeyCredential", class {});
    Object.defineProperty(navigator, "credentials", {
      value: { create: () => Promise.resolve(null) },
      configurable: true,
    });
    expect(webAuthnSupported()).toBe(true);
  });

  it("tells a dismissed prompt from a fault", () => {
    expect(ceremonyAborted(new DOMException("x", "NotAllowedError"))).toBe(
      true,
    );
    expect(ceremonyAborted(new DOMException("x", "SecurityError"))).toBe(false);
    expect(ceremonyAborted(new TypeError("x"))).toBe(false);
  });
});
