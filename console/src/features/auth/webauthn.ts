/**
 * WebAuthn as the server's library spells it on the wire. The options arrive
 * under `publicKey` with every byte field in base64url; the browser wants
 * those as bytes, so they are decoded here. A credential goes back as the
 * JSON form of a public-key credential, with every byte field encoded again.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const record = (value: unknown): Record<string, unknown> =>
  isRecord(value) ? value : {};
const text = (value: unknown): string => (isText(value) ? value : "");

/** The options were not what a browser can be asked; nothing was sent. */
export class WebAuthnOptionsError extends Error {
  constructor() {
    super("webauthn_options");
    this.name = "WebAuthnOptionsError";
  }
}

function decode(value: string): ArrayBuffer {
  try {
    return Uint8Array.from(
      atob(pad(value.replaceAll("-", "+").replaceAll("_", "/"))),
      (character) => character.charCodeAt(0),
    ).buffer;
  } catch {
    throw new WebAuthnOptionsError();
  }
}

function pad(value: string): string {
  return value + "=".repeat((4 - (value.length % 4)) % 4);
}

/** Encodes bytes as unpadded base64url. */
export function encodeBase64(source: ArrayBuffer | Uint8Array): string {
  const bytes = source instanceof Uint8Array ? source : new Uint8Array(source);
  let binary = "";
  // A spread of the whole array overflows the call stack on long attestations.
  for (let i = 0; i < bytes.length; i += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

const PARAMETERS: PublicKeyCredentialParameters[] = [
  { type: "public-key", alg: -7 },
  { type: "public-key", alg: -257 },
];

function parameters(value: unknown): PublicKeyCredentialParameters[] {
  if (!Array.isArray(value)) return PARAMETERS;
  const kept = value.flatMap((entry) => {
    const v = record(entry);
    return typeof v.alg === "number" && Number.isInteger(v.alg)
      ? [{ type: "public-key" as const, alg: v.alg }]
      : [];
  });
  return kept.length ? kept : PARAMETERS;
}

function descriptors(value: unknown): PublicKeyCredentialDescriptor[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((entry) => {
    const v = record(entry);
    if (!isText(v.id)) return [];
    return [
      {
        type: "public-key" as const,
        id: decode(v.id),
        ...(Array.isArray(v.transports) && v.transports.every(isText)
          ? {
              transports: v.transports as NonNullable<
                PublicKeyCredentialDescriptor["transports"]
              >,
            }
          : {}),
      },
    ];
  });
}

function extensions(
  value: unknown,
): AuthenticationExtensionsClientInputs | undefined {
  return isRecord(value)
    ? (value as AuthenticationExtensionsClientInputs)
    : undefined;
}

/** The server's registration options, in the shape `credentials.create()` takes. */
export function creationOptions(
  value: unknown,
): PublicKeyCredentialCreationOptions {
  const v = record(value);
  const rp = record(v.rp);
  const user = record(v.user);
  if (!isText(v.challenge) || !isText(user.id) || !text(rp.name))
    throw new WebAuthnOptionsError();
  const selection = record(v.authenticatorSelection);
  const options: PublicKeyCredentialCreationOptions = {
    rp: { name: text(rp.name), ...(isText(rp.id) ? { id: rp.id } : {}) },
    user: {
      id: decode(user.id),
      name: text(user.name),
      displayName: text(user.displayName),
    },
    challenge: decode(v.challenge),
    pubKeyCredParams: parameters(v.pubKeyCredParams),
    excludeCredentials: descriptors(v.excludeCredentials),
  };
  if (typeof v.timeout === "number") options.timeout = v.timeout;
  if (Object.keys(selection).length)
    options.authenticatorSelection =
      selection as AuthenticatorSelectionCriteria;
  if (isText(v.attestation))
    options.attestation = v.attestation as AttestationConveyancePreference;
  const extra = extensions(v.extensions);
  if (extra) options.extensions = extra;
  return options;
}

/** The server's sign-in options, in the shape `credentials.get()` takes. */
export function requestOptions(
  value: unknown,
): PublicKeyCredentialRequestOptions {
  const v = record(value);
  if (!isText(v.challenge)) throw new WebAuthnOptionsError();
  const options: PublicKeyCredentialRequestOptions = {
    challenge: decode(v.challenge),
    allowCredentials: descriptors(v.allowCredentials),
  };
  if (isText(v.rpId)) options.rpId = v.rpId;
  if (typeof v.timeout === "number") options.timeout = v.timeout;
  if (isText(v.userVerification))
    options.userVerification =
      v.userVerification as UserVerificationRequirement;
  const extra = extensions(v.extensions);
  if (extra) options.extensions = extra;
  return options;
}

/**
 * A created credential, in the form the server reads it back. The server
 * takes exactly these members at the top: a credential with anything else
 * beside them is refused whole.
 */
export interface RegistrationResponse {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment?: string;
  clientExtensionResults: Record<string, unknown>;
  response: {
    clientDataJSON: string;
    attestationObject: string;
    /** Where the server's library reads them; the newer top-level place is not accepted. */
    transports?: string[];
  };
}

/** A proof of possession, in the form the server reads it back. */
export interface AuthenticationResponse {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment?: string;
  clientExtensionResults: Record<string, unknown>;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string;
  };
}

const attachment = (credential: PublicKeyCredential): Record<string, string> =>
  credential.authenticatorAttachment
    ? { authenticatorAttachment: credential.authenticatorAttachment }
    : {};

/** A created credential, as the server reads it back. */
export function registrationJSON(
  credential: PublicKeyCredential,
): RegistrationResponse {
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: encodeBase64(credential.rawId),
    type: "public-key",
    ...attachment(credential),
    clientExtensionResults: { ...credential.getClientExtensionResults() },
    response: {
      clientDataJSON: encodeBase64(response.clientDataJSON),
      attestationObject: encodeBase64(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    },
  };
}

/** A proof of possession, as the server reads it back. */
export function assertionJSON(
  credential: PublicKeyCredential,
): AuthenticationResponse {
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: encodeBase64(credential.rawId),
    type: "public-key",
    ...attachment(credential),
    clientExtensionResults: { ...credential.getClientExtensionResults() },
    response: {
      clientDataJSON: encodeBase64(response.clientDataJSON),
      authenticatorData: encodeBase64(response.authenticatorData),
      signature: encodeBase64(response.signature),
      ...(response.userHandle
        ? { userHandle: encodeBase64(response.userHandle) }
        : {}),
    },
  };
}

/** The credential the browser made, or a fault when it made none. */
export function theCredential(made: Credential | null): PublicKeyCredential {
  if (!made || made.type !== "public-key") throw new Error("passkey_invalid");
  return made as PublicKeyCredential;
}

/** Whether this browser can hold a passkey for this page at all. */
export function webAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator?.credentials?.create === "function"
  );
}

/**
 * The user dismissed the prompt, or the authenticator had nothing to offer.
 * The prompt is the one step a person can leave; everything else is a fault.
 */
export function ceremonyAborted(error: unknown): boolean {
  return error instanceof DOMException && error.name === "NotAllowedError";
}
