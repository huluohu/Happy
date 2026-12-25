import { ApiError, request } from "../../app/api";
import type { Message } from "./model";

/**
 * Signing in through an external identity provider. The server names the
 * providers, starts one sign-in, and the browser leaves for the provider's
 * own page; it comes back to the callback the server owns, which finishes
 * the sign-in.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface SignInProvider {
  providerID: string;
  issuer: string;
}

/** The providers people can sign in with here; none until the owner adds one. */
export async function fetchSignInProviders(): Promise<SignInProvider[]> {
  const value = await request<unknown>("/api/oidc/providers");
  if (!Array.isArray(value)) throw new Error("oidc_state_invalid");
  return value.flatMap((row) => {
    const v = record(row);
    return isText(v.providerID) && isText(v.issuer)
      ? [{ providerID: v.providerID, issuer: v.issuer }]
      : [];
  });
}

/** Starts one sign-in and says where the provider's own page is. */
export async function thirdPartySignInURL(providerId: string): Promise<string> {
  const begun = record(
    await request<unknown>("/api/oidc/begin", {
      method: "POST",
      body: { providerId },
    }),
  );
  if (!isText(begun.url)) throw new Error("oidc_authentication_failed");
  return begun.url;
}

export function thirdPartySignInProblem(error: unknown): Message {
  if (!(error instanceof ApiError)) return { key: "common.error.generic" };
  switch (error.code) {
    case "network_error":
      return { key: "common.error.network" };
    case "rate_limited":
      return { key: "common.error.rate_limited" };
  }
  if (error.code === "oidc_authentication_failed" || error.status === 401)
    return { key: "auth.login.thirdParty.failed" };
  return { key: "common.error.generic" };
}
