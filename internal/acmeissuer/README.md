# Explicit ACME protocol candidate (not M05 completion)

This package is isolated from Gateway, main, schema, HTTP management and UI. It
uses existing official golang.org/x/crypto/acme v0.58.0 and standard Go crypto.
No runtime listeners, downloads, files or external provider accounts are created.
Constructor accepts only a fixed HTTPS origin with explicit port and a literal
loopback dial address at that port. Transport TLS roots and certificate issuance
roots are separate cloned pools. This is intentionally **owned-loopback qualified
only**, not a generic public CA connector.

## Caller contract

`New(Options)` requires a nonnil Authority, durable Journal, a fresh Broker,
explicit directory/address/roots, trusted P256 account signer and finite timeout
(<=30s)/HTTP request budget (8..64). No default CA, proxy, redirect, implicit
filesystem key, anonymous authority, or in-memory production journal fallback.

`Issue(ctx, Request)` takes an explicit unique operation ID, owner/session/revision,
sorted exact non-wildcard ASCII DNS identifiers, independent P256 leaf signer,
and (for a second explicit renewal) the exact prior fingerprint. Authority.Check
receives a detached immutable-by-copy Intent including all these public bindings,
CA directory/address/Terms URL and both key SPKI hashes. Journal records the hash
of that complete intent before any mutating network request. Caller is responsible
for validating actual prior approval, not merely matching a session; this package
does not manufacture Gateway approvals. Tests' permissive authority is test-only.

Account/leaf signers are distinct, caller-owned, trusted bounded software signer
leases. Private bytes are never persisted or included in public records/errors.
Options/Request formatting and JSON are redacted. Close/Revoke cancels HTTP and
joins the entire active operation including Public()/Sign() leases; it does not
claim an arbitrary HSM/external Signer or an uncooperative Authority/Journal can be
forcibly interrupted or joined within a fixed wall time. The network/protocol
budget does not override this trusted callback contract. No OS-memory secrecy or
persistent key custody is provided.

Journal.Load must return prior durable records. This first version **rejects any
nonempty journal on constructor/reopen**: it cannot resume even a previously
successful installation. A failed Save must never be treated as successful
commit. Accepted-EOF may have no KID/order URL at all; unknown records allow an
empty locator and do not infer one from names or a cached account. There is no
read-only reconciliation API yet. Unknown effects fence this controller; no
replacement ID can replay. This is deliberately conservative, not crash recovery.

## Protocol and endpoint authority

One fresh client per issuance carries only a previously successful registered KID
from this same active controller. No failed/unknown operation may reuse it. After
Discover, unapproved nonempty ToS or EAB requirement rejects before account POST.
Only an explicitly configured exact synthetic/approved Terms URL can be agreed;
configuration itself must not be treated as user permission for external terms.

All `RetryBackoff` responses return -1, including badNonce. This intentionally
sacrifices automatic nonce recovery instead of risking effectful POST replay.
Normal pending-state POST-as-GET polling still exists in the official library;
every attempt crosses the same finite HTTP count/deadline/authority guard.
3xx redirects are rejected by both client and transport, no keepalive reuse.

Before returning successful JSON to the library, the transport checks byte limits,
UTF8/scalar escapes, recursive duplicate/case-alias keys, trailing JSON, depth and
required phase fields. RFC extension members not used for authority remain
allowed; this is not a fully closed all-fields RFC DTO validator. A private role
ledger binds directory endpoints, original order URI/identifiers/finalize/authz
locators, challenge tokens and a certificate locator only after finalized+valid.
A response cannot authorize a different order/finalize or an arbitrary same-origin
route; all locators additionally remain in the fixed issuer origin/path prefix.

Broker opens no listener. One broker is claimed by one controller for its lifetime.
Serving requires exact hostname/path, canonical base64url token with >=16 decoded
bytes (length check does not prove CA entropy), active authority and finite TTL.
The broker clears on completion, failure, revoke and Close. HTTP01 production
port80 ingress integration is not implemented.

Returned certificates are checked against separate issuer roots, exact SAN set,
approved leaf SPKI, current validity and serverAuth. They are not automatically
installed. A second explicit renewal uses a new request ID and leaf key, same
owner/session/revision/names and prior fingerprint; no scheduler/background job
is enabled. Inventory/private material publication requires later separately
approved Gateway integration.

## Actual evidence and boundaries

Focused `go test -race -count=1 -timeout=30s -v ./internal/acmeissuer`:
21 root tests pass, package 2.865s, no skip; `go vet ./internal/acmeissuer` exit0.
Evidence outside source: acme-engineering-review/evidence/21-scope-and-key-final-race.log and
22-scope-final-vet.log. Original REDs preserved for missing package, reopen/owner
renewal, foreign finalization Location, shared Broker and short token/surrogate.
One intermediate test-file generation failed due to Python surrogate encoding;
the file was restored from the committed checkpoint and additions reconstructed,
then the complete final package was retested. No interrupted run counted as PASS.

Owned fixture verifies actual ES256 JWS protected URL/one-use nonce/JWK→KID,
actual independent HTTP challenge GET/key authorization, CSR signature and CA
certificate creation; the issued certificate completes real verified Go TLS.
Explicit second order renews. Negative tests cover wrong trust/SAN/SPKI/expiry,
ToS/EAB, endpoint substitution, malformed/oversized JSON, request/time budgets,
503/429/3xx/badNonce no automatic replay, accepted EOF, journal/revoke late outcome,
Close joining signer and actual HTTP, and challenge scope/TTL cleanup.

This is not real CA/domain/DNS interoperability, complete persistent custody,
automated renewal/deployment, ARI/revocation, PKCS7/PFX support, full-product gate
or browser/platform qualification. Independent review remains required.

## Scope correction and exact original RED

Authority now receives explicit `Purpose` (issue/renew) plus complete immutable
intent, not Binding alone. On exact052bbdd, the independent scope probe was run
with ONLY a type alias changed from Intent to the former Binding API (assertions
and protocol code unchanged). Real old result: complete=false, error=nil,
8 signed POSTs before required domain/key/purpose information existed at authority.
Evidence18-approved-scope-original-red.log preserves that failure. Final identical
assertions reject a substituted leaf BEFORE any account/order POST and permit
an exact approved positive issuance. Scope-carrier compatibility alias is test-only.

An additional actual pointer-mutation RED20 produced a certificate finalize for
a caller-replaced leaf before old post-validation rejected it. Current dispatch
checks compare both current signer public keys against captured SPKI, account
identity is pinned at New, and guarded signer Public returns a separately parsed
approved public key. Signatures are verified locally against that key before
being returned to the ACME library. Original mutation now causes zero finalize
requests. Signer implementations must still be trusted bounded, concurrency-safe
leases; this does not make a data-racing external signer into a safe OS sandbox.

## Independent review correction batch

Reviewer test-only f245799 (retained unchanged) reproduced three actual protocol
failures on502: cancellation inside the final Authority callback still published
an issued result; terminal-invalid authorization or its HTTP01 challenge was
incorrectly accepted/reactivated. Original author reproduction is log23. The fix
rechecks ctx/closed after external authority/Public calls and ctx inside final
publication lock; both transport and issuer accept only supported nonterminal
challenge states and never Accept a terminal authorization/challenge. A separate
real positive fixture proves an already-valid authorization skips Accept but
still finalizes properly. Final24 root tests all pass -race in3.309s, vet0;
logs24-independent-fixed-race.log and25-independent-fixed-vet.log. Independent
reviewer's exact-tree re-verification is still pending, not self-awarded.

### Due-only renewal on the same controller

`Controller.RenewWhenDue` is an in-process entry point for a caller's approved
timer. It accepts only the exact prior fingerprint, account, owner/session,
revision and names of a successful live controller. Before the last third of
the valid leaf's lifetime, it returns `ErrRenewalNotDue` without spending the
request ID, writing a journal entry, signing, or contacting the CA. A dispatched
uncertain operation still fences the controller. It does not persist or reseed
a controller across restart, grant permission to install a private key, or wire
a production scheduler.

The synthetic fixture below runs separate owned loopback CA and HTTP-01
listeners, and can additionally pass the returned certificate into a real
native Happy instance for a trusted fresh handshake. That final fixture step
explicitly runs the operator deployment command; it is not automatic
publication by the ACME controller.

```sh
HAPPY_ACME_RENEW_WITNESS_BINARY=/absolute/path/to/happy \
  go test ./internal/acmeissuer -run '^TestDueRenewal' -count=1 -v
```

For the managed TLS component, `RenewVerifiedWhenDue` yields a read-only
`VerifiedRenewal` after the authorized renewal commits its issued receipt.
Happy's native management TLS component can use that result to derive the
replacement fingerprint directly instead of accepting a guessed value or a
candidate file. It still verifies the currently served predecessor, exact
name, existing key, pinned CA, and later expiry before an atomic update.
These are component entry points, not an enrollment or daemon-startup
configuration, and do not reopen a renewal authorization after restart.

A verified CA response may end before the root. The activation step can
complete that chain only with the exact root already pinned in the active
native input, and then checks the full path again. It does not replace a
different self-issued root or relax the separate preapproved-PEM mode.
If publication is temporarily unavailable, the old certificate remains in
service and the live caller may retry activation of the identical receipt
without running a new ACME order.

The terminal due-renewal journal record also carries the bounded public DER
chain. A caller with the authenticated durable journal, exact approved
intent, and enrolled issuer trust can reconstruct the same publication
receipt with `RestoreVerifiedRenewal`. It is a read-only operation with no
account signer or CA connection. Missing, uncertain, conflicting or
nonterminal records cannot authorize publication. This does not open a
controller on a nonempty journal, resume unissued orders, or configure a
native daemon to schedule issuance or read that journal.

The native core also has a bounded adapter for the encrypted vault recovery
store. It pins one owner/session/revision, initial request ID and renewal
request ID; compare-and-swap does not rebase stale writers. After the enrolled
vault is reopened, this journal is inspectable for publication but is not a
signing or journal-write grant. The CLI daemon does not yet install an
issuance scheduler using this adapter.

### Existing authorization in a new resumed order

The default resumed renewal still requires a new HTTP-01 proof. An explicitly
sealed `AllowPriorValidAuthorization` approval may permit the pinned private CA
to reuse the exact authorization from the authenticated issued predecessor. The
original account and exact DNS name are unchanged, the issuer must bind the
authorization to a **new** order, and its explicit expiry must cover the whole
bounded attempt. A different, missing-expiry, or expired authorization does not
reach finalization. The new order checkpoint is still durable and single-use.
This is a private-CA renewal-controller option, not a daemon or public-CA
configuration.

An approved one-shot resumed order status check may include
`retryAfterSeconds` if the exact pinned CA's order is processing and supplies
a single usable HTTP Retry-After hint up to 24 hours. This is advisory; the
check does not poll again, finalize, fetch a certificate, or alter the
original renewal result. Missing, stale, ambiguous or out-of-range hints are
not shown.

A resumed issuer records the exact order's `finalize-intent` before the
finalize request can leave the process. If that checkpoint cannot be saved,
finalize is not sent. A separately approved one-shot status command may
report `valid` only when the same order has that recorded intent and the
CA's response has a distinct same-origin certificate reference. The command
does not fetch that certificate or prove local issuance, installation, or
wire delivery of a particular finalization attempt. A marker is not a second
permit to finalize; older issued records remain readable and older incomplete
records without this marker cannot claim `valid`.

### Recovering certificate bytes from an interrupted finalization

The status command is still read-only and does not download certificates. The
component-level `FetchResumedOrderCertificate` path requires a separate
certificate-read authority and a durable, independent audit store. It queries
the exact finalized order with the original account. Only if the order is
valid and returns the exact approved certificate resource does it make one
signed certificate request. It checks the approved leaf key, exact DNS names,
original issuer trust, and a later expiration than the identified predecessor.
An uncertain attempt is not retried by renaming the grant in the same audit
store. The result is a candidate, not an installation permit. The original
journal is unchanged; there is no polling, daemon integration, or deployment
through this API.

The Linux operator entry point is now `happy acme-resumed-certificate` with
its own private policy. See
[the operator procedure](../../docs/acme/native-resumed-controller.md#取回已完成订单的证书候选linux自有本机-ca)
for prerequisites and safe PEM output.
