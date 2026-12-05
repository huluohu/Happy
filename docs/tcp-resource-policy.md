# TCP per-service resource policy

Ordinary TCP forwarding (omitted kind or `tcp`) accepts two optional integer fields:

| Field | Nonzero range | Zero or omitted |
|---|---|---|
| `tcpMaxConnections` | 1–64 | 64 admitted worker sessions |
| `tcpIdleSeconds` | 1–300 | 60 seconds shared idle |

Non-TCP kinds reject nonzero values. Explicit JSON null, strings, fractions,
duplicates and case aliases are not alternate default encodings. Existing valid
private-v1 TCP may use these limits under its unchanged deployment, owner,
source and management-port checks. No address, permission or native adapter
capability is added. The global 128 connection budget remains authoritative.

Each running TCP listener owns its local admission channel. Each admitted
session captures the effective idle policy, target and observation generation.
Shared positive-I/O renewal, half-close, partial-write accounting, administrative
close and exact original budget release retain their existing behavior. Counts
mean local socket activity, not delivery or application health. There is no
rate limiter, connection-eviction endpoint or automatic polling.

An enabled saved TCP service cannot change its effective resource policy,
even in a request also disabling it. It must first complete a separately approved
stop. Once stopped, an approved edit may save the new policy and enable it in the
same operation. Equivalent omitted/explicit-default values do not require a
stop and do not disconnect existing sessions. Target-only hot changes retain
existing connection ownership. The fixed errors are `tcp_policy_invalid` and
`tcp_policy_change_requires_stop`.

The backend keeps exact explicit nonzero fields in preview, digest, state,
history, public summary and saved stop. It does not strip defaults after
approval. The UI normally omits 64/60. For pure stops only, a temporary effective
comparison accepts equivalent defaults; the saved result is the exact prior
Spec with only Enabled changed. Fields remain included in ordinary capacity
calculation and uncertain-write fencing.

## Persistence compatibility

No new schema or identity family is introduced. The initial proposed 21/22
migration was withdrawn after inspecting and running the actual old reader:
Spec.UnmarshalJSON already recursively enforces an exact reflected field
whitelist, including every ConfigSnapshot. Unknown TCP fields fail closed in
that tested reader instead of silently becoming defaults. Current/history
encoded nonzero policies therefore prevent that reader from loading them;
removing every encoded field from current state and history legitimately removes
that incompatibility. Existing schema, identity marker, custody, recovery and
native capability rules are unchanged. Compatibility qualification is specific
to the exact old build and actual fixtures tested, not every historical version.

Default/current/history fixtures from authorized Gateway Preview/Execute are
separate from synthetic existing-account codec fixtures. The latter do not
prove real enrollment or native storage custody. Full-product, browser,
performance and physical private-network qualification remain separate.
