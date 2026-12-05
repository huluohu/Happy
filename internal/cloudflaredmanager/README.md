# Verified official cloudflared component boundary

This package currently admits the pinned official Linux connector and performs
bounded **offline** version/ingress validation. It has no live tunnel, login,
route/DNS, account, arbitrary-command, shell or raw-extra-args public API. This is
M22 infrastructure, not complete Cloudflare Tunnel delivery.

Official release2026.11.0: https://github.com/cloudflare/cloudflared/releases/tag/2026.11.0

Verified release-API asset digests:
- linux/amd64: `51f7c68b57ed7269164075d7e789efce5b59355982f06392deeb037d982a51fd`
- linux/arm64 metadata: `abe54a006acf9faf2d19ee9d953cb0d0804e92f59c5382a162e57b84d086f56f`

Only amd64 was actually executed in this development environment. Digest plus
official HTTPS provenance is not a signature-verification or live-edge claim.
License: https://github.com/cloudflare/cloudflared/blob/2026.11.0/LICENSE
Upstream CLI also references Cloudflare Terms/Privacy; real account/deployment
flows must preserve that notice. No account was used here.

`Open(ctx, Installation)` requires an explicit canonical absolute binary path
and a trusted native descriptor-custody callback. Core integration must use the
existing reviewed ancestry/ACL primitives, not a public flag accepting a path
or disabling checks. Native checks reject nonregular, symlink, hardlink,
wrong-owner, setuid/setgid, writable-by-others, wrong-architecture/hash binaries. Every command
rechecks the admitted descriptor; pathname replacement does not replace it.
No PATH lookup, update/download or dependency install occurs in this package.

`ValidateIngress(ctx, Definition)` renders only one explicit loopback HTTP
origin/exact hostname plus a catch-all404. JSON configuration is passed through
a sealed owner-readable anonymous Linux file descriptor to the official
`cloudflared tunnel --config ... ingress validate` command. No raw JSON, token,
credential contents or custom argv are accepted. Core must derive origins from
an approved Happy service and reject management targets; this DTO alone gives
no authority to run anything live. HTTPS-origin/public-provider scope remains
part of the later managed lifecycle, not silently weakened here.

Commands have a five-second context, two-slot budget,32KiB stdout bound, no raw
stderr, no inherited environment/credential search HOME, process-group cleanup
and joined shutdown. Context-bound hashing checks between reads. Native file
I/O itself has the normal kernel/filesystem limits. NonLinux fails closed.
`Metadata` distinguishes component metadata from live qualification. Format and
JSON encoding do not expose local handles/paths.

Focused qualification uses only an explicitly provisioned exact official
artifact: set `HAPPY_TEST_CLOUDFLARED_BINARY` to its owner-controlled0500 path,
then run `go test -race ./internal/cloudflaredmanager`. Without that fixture the
official CLI cases explicitly skip; a passing skipped suite is NOT official
qualification. Tests cover real official version/validator, path replacement,
invalid admission, config injection, cancellation and joined Close. No live
connector/account/public route is created.

Next: durable owner-bound review/accepted jobs, private credential startup
snapshot using core private-input primitives, controlled live-process/stop and
restart unknown fence, HTTP/UI integration and schema28 coordinated centrally.
Synthetic process fixtures will qualify only those lifecycle mechanisms, never
Cloudflare account authentication, edge health, quotas or public reachability.

## Reviewed modified candidate and sealed launch primitive

`OpenRestricted` is a separate hardcoded linux/amd64 candidate: source
9c29d765a3b39d86e0f41da77f1a95aedb0f0bc9, version
2026.11.0-happy-localonly.2, SHA256
f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec.
Metadata explicitly says Modified; SourceURL/LicenseURL describe upstream, not
an official signature on the modified artifact. Original `Open` remains official
and cannot admit this artifact. No current prepared action is a live grant.

The native `Start` primitive can make provider connections and MUST be called
only after a separate durable explicit live approval. It fixes argv, environment,
config and named-tunnel credential descriptors; no caller-selected command flags
or environment are accepted. Config/credentials are sealed memfds. Two shared
component slots bound execution, child output is counted/discarded, and component
Close cancels and joins children. The maximum per-launch duration is ten minutes,
further limited by caller authority cancellation/deadline. ProcessStatus means
only process state, never connected/healthy/public request success.

Actual .2 offline version and ingress validation, strong private native custody,
sealed descriptor writes, fixed argument contract and official/modified separation
were tested. Existing real owned subprocess/loopback termination tests validate
the joined process primitive. The `.2 Start` path itself has NOT been run because
it would contact an external provider; no Cloudflare credentials/account/edge
traffic were used. Gateway start/stop approval and native/HTTP integration remain
in progress and need an independent reviewer before any managed live qualification.

Edge trust is now mandatory explicit bounded CA PEM input, sealed as inherited
FD6 and selected with fixed `--cacert`. No missing/invalid/trailing-garbage trust
falls back to ambient roots. The reviewed upstream CreateTunnelConfig branch
creates a new pool from this file; only an absent flag uses system+Cloudflare
roots. Thus edge trust is exactly this CA set, NOT a leaf-certificate pin. No
InsecureSkipVerify is used. The runtime still reads ordinary OS resolver files;
fixed HTTP loopback origin construction can load unused system root metadata.
Native CA private-file snapshot and approval digest binding are the next core
layer, not yet exposed in a CLI or management endpoint.

Happy core integration now has separate live start/stop review and journal, plus
owned-process source/revoke/fence/expiry closure tests. Native setup and HTTPS live endpoints are now explicitly opt-in. A successful start job means
process creation, not a connected/healthy tunnel; status is `not_connected`.
The actual modified connector's provider Start remains unexecuted in qualification.

Native preparation (explicit opt-in, does not run the provider connector):

```
happy -listen 127.0.0.1:16666 \
  -management-origin https://manage.example:16666 \
  -management-tls-input /private/management-tls.json \
  -cloudflared-binary /private/cloudflared-localonly-2 \
  -cloudflared-credentials /private/named-tunnel.json \
  -cloudflared-edge-ca /private/edge-ca.pem
```

All three cloudflared flags must be supplied together; they conflict with
healthcheck, offline inspection and local identity initialization modes. Inputs
are admitted by existing private native custody rules, not arbitrary API paths.
The binary must match the exact modified `.2` digest above. The edge CA snapshot
is exclusive edge trust, not a leaf pin or proof of external connectivity.
No provider connection has been made in validation. Live HTTP dispatch is installed at `/api/cloudflared/live/{preview,execute,cancel,receipt}`; the namespace explicitly refuses plaintext.
Replacing a prepared record closes its old process before returning. A stop
review is bound to the exact original start job ID and cannot stop a newer run.

Native production-entry subprocess acceptance covers formal login, HTTPS, actual
pinned component/offline preparation, live review/cancel and invalid execution.
Valid live execution is tested with owned subprocesses only. This is not proof
of Cloudflare connectivity, provider account compatibility, DNS or public ingress.
