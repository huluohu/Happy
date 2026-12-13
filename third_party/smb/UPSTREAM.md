# SMB server source and redistribution

Upstream: https://github.com/go-filesystems/smb/tree/v0.22.0
Commit 09c32e65cddd75692998f7605faaf7da128dd72a, BSD-3-Clause.
The original LICENSE is included unchanged and also ships in the runtime notices.

- Module: h1:TuRmMhCbcl7vwe6KdfQX0iD+yAA6FUQ5vrt6aokE6XE=
- go.mod: h1:i6zbpsjLmKUWzDuBTsLbHnvcNrZSH+s9BXgv13/WlbY=

The Go replacement is version-specific. Only the server's top-level production
Go files, LICENSE, go.mod and go.sum are retained. No additional CLI, client subpackage,
CI files or examples are distributed here. UPSTREAM.sha256 covers the original
files before modification. Verify the original module against both sums,
copy the listed files, verify with sha256sum -c UPSTREAM.sha256, then apply
the exact zero-context diff with git apply --unidiff-zero UPSTREAM.patch.

Happy adds a local administrator admission fence, per-connection retirement
mailboxes, bounded socket read coordination and per-session asynchronous worker
joins. RetireLocalAccount reports a local completion only after all connection
owners admitted before the fence have acknowledged the cleanup. It does not
modify any credential files or persist a ban across a service restart.

NewDedicatedLocalServer is an explicit local NTLM policy, not a change
to New. Each transport stays bound to its first authenticated account.
Hard retirement closes only the original account's dedicated transports,
and waits for their owner releases before reporting local completion.
A mixed or unproven binding cannot authorize that disconnect. The separate
data-only operation retains the original sessions and transport.
