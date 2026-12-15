// This is a local transcription aid, not authorization or evidence of a live relay.
// Only consume the non-secret v1 projection from build-managed-stcp.py review.
type Input = Record<string, unknown>;
function fields(value: unknown, keys: string): value is Input {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.split(" ").length &&
    keys.split(" ").every((key) => Object.hasOwn(value, key))
  );
}

function entry(row: unknown, secondary: boolean) {
  if (!fields(row, "certificateSHA256 retirementTarget roles serviceName slot"))
    return;
  const { slot, roles, serviceName, certificateSHA256, retirementTarget } = row;
  const suffix = secondary ? "-secondary" : "";
  if (
    slot !== (secondary ? "b" : "a") ||
    !Array.isArray(roles) ||
    roles.length !== 2 ||
    roles[0] !== "connector" + suffix ||
    roles[1] !== "visitor" + suffix ||
    typeof serviceName !== "string" ||
    !/^[a-z][a-z0-9-]{0,31}$/.test(serviceName) ||
    ["happy-peer-stcp", "happy-peer-xtcp", "happy-peer-access"].includes(
      serviceName,
    ) ||
    typeof certificateSHA256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(certificateSHA256) ||
    /^0+$/.test(certificateSHA256) ||
    typeof retirementTarget !== "boolean"
  )
    return;
  return { roles, serviceName, certificateSHA256, retirementTarget };
}

export function selectClientPlan(source: string, role: string) {
  if (!source || source.length > 2048) return;
  let plan: unknown;
  try {
    plan = JSON.parse(source);
    // The CLI emits printable ASCII with ordinary JSON separator spaces.
    // Reject duplicate keys and noncanonical encodings, even if the last wins.
    if (JSON.stringify(plan) !== source.trim().replace(/[:,] /g, (v) => v[0]))
      return;
  } catch {
    return;
  }
  if (!fields(plan, "clients format namedTLSHost relayIP relayPort")) return;
  const { clients, format, namedTLSHost, relayIP, relayPort } = plan;
  if (
    namedTLSHost !== "" ||
    relayIP !== "127.0.0.1" ||
    typeof relayPort !== "number" ||
    !Number.isInteger(relayPort) ||
    relayPort < 1024 ||
    relayPort > 65535 ||
    !Array.isArray(clients)
  )
    return;
  if (format === "happy-managed-stcp-client-plan-v2") {
    // Only the original non-retired slot. Never infer it from the position
    // of the single remaining entry, and never silently fall back to v1.
    if (clients.length !== 1) return;
    const client = entry(clients[0], clients[0]?.slot === "b");
    if (!client || client.retirementTarget || !client.roles.includes(role))
      return;
    return {
      relayIP,
      relayPort,
      serviceName: client.serviceName,
      certificateSHA256: client.certificateSHA256,
    };
  }
  if (format !== "happy-managed-stcp-client-plan-v1" || clients.length !== 2)
    return;
  const a = entry(clients[0], false);
  const b = entry(clients[1], true);
  if (
    !a ||
    !b ||
    a.serviceName === b.serviceName ||
    a.certificateSHA256 === b.certificateSHA256 ||
    a.retirementTarget === b.retirementTarget
  )
    return;
  const client = [a, b].find((item) => item.roles.includes(role));
  if (client)
    return {
      relayIP,
      relayPort,
      serviceName: client.serviceName,
      certificateSHA256: client.certificateSHA256,
    };
}

// Only compare the reviewed DER fingerprint. Happy still validates identity,
// certificate purpose, key pair, trust and validity at save and start.
export async function matchesPlannedCertificate(pem: string, pin: string) {
  if (!pem || pem.length > 16384) return false;
  const body =
    /^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----$/.exec(
      pem.trim(),
    );
  if (!body) return false;
  try {
    const payload = body[1].replace(/[\r\n]/g, "");
    const raw = atob(payload);
    if (!raw || btoa(raw) !== payload) return false;
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return (
      Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("") ===
      pin
    );
  } catch {
    return false;
  }
}
