# Local password admission policy

Credential writes are available only to an already enrolled unrestricted owner with an explicitly configured local policy. First initialization is available through the explicit local controlling-terminal procedure in local-identity.md (Docker instructions in docker.md). Forgotten-password/identity recovery remains unavailable without independent proof; do not hand-edit private identity files to bypass these boundaries.

Start the built service with an explicitly selected private file:

```sh
./bin/happy -listen 127.0.0.1:16666 -data /path/to/private-data -password-policy /path/to/private-data/password-policy.json
```

Omitting this flag disables account creation/password writes. A missing, unreadable, malformed or unsafe configured file also disables these writes and emits only a safe diagnostic; it does not prevent existing enrolled sign-in. Role/profile changes retain their separate permissions and approval contract.

## Import a first policy from an offline Linux package

Current Linux amd64 and arm64 portable and native packages include
`scripts/import-linux-first-policy.py` as 0644 data. Neither packaging nor
startup runs it. Only after independently checking the release, script,
installed product and policy pins, as the dedicated non-root service user,
keep Happy stopped and boot disabled. Use an empty private 0700 data
directory, a separate 0700 source directory and a 0600 policy. Keep all
paths under exclusive control; the product opens the source by name.
From the unpacked release or the selected installed release directory:

```sh
/usr/bin/python3 -IBS scripts/import-linux-first-policy.py \
  --happy "$ABSOLUTE_RELEASE/happy" --binary-sha256 "$PRODUCT_SHA256" \
  --policy /PRIVATE/policy/password-policy.json --policy-sha256 "$POLICY_SHA256" \
  --data "$EMPTY_DATA" --data-id "$DEV_INO_MOUNT" --confirm import-first-policy-only
```

Independently record the destination's decimal device, inode and mount ID
as `DEV:INO:MOUNT_ID` using `stat -c '%d:%i'` and `findmnt -n -o ID -T`
in the same mount namespace. Requires Python 3.11+, procfs and O_TMPFILE.
This creates only the policy, never an owner or permission to launch.
If interrupted, inspect the directory and do not overwrite an existing file.

## Check a policy before first initialization

Run the read-only check as the same OS user who will use the policy:

```sh
happy password-policy-check --file /path/to/private-data/password-policy.json
```

It uses the startup loader for this one explicitly selected file and checks the same private-file and format rules, including the presence and format of the required source and license declarations. On success it prints a single JSON line containing only `status: "valid"` and `entryCount`. Invalid, missing, or unsupported inputs report only `password_policy_unavailable` and exit nonzero. The command does not open state, initialize an account, start Happy, load the policy into a running process, or verify the declarations, dataset quality, or usage rights.

## Format and provenance

UTF-8 JSON, exact unique keys, version1, nonempty source/license declarations and1–50,000 string entries. Maximum file4MiB; labels at most256 printable Unicode characters; each entry at most1024 raw UTF-8 bytes and1–128 code points after NFC. Duplicate normalized entries, invalid Unicode escapes, unknown keys and trailing values are rejected. The policy file must be a private regular0600 file without symlinks/hard links; its parent must not be group/world writable. Descriptor/link safety is currently qualified on Linux/macOS only; Windows native security remains unverified.

Illustrative syntax only, **not a production common/compromised-password dataset**:

```json
{
  "version": 1,
  "source": "Your approved common/compromised-password source and release",
  "license": "Your verified permission to use that source",
  "entries": ["replace this example with your approved data"]
}
```

The project does not bundle or certify a comprehensive production dataset. Source/license are operator declarations, displayed as such; they do not establish completeness, safety or legal rights. Use data you are authorized to use. Tests use only project-authored synthetic entries, never user secrets or external breach lookups.

The loaded policy is immutable until process restart. A canonical SHA256 fingerprint covers version/source/license/sorted NFC entries and binds each credential approval. Changing the on-disk file does not silently modify the active policy; restart to load it. Restart invalidates RAM sessions and sealed approvals.

## Admission and secret lifetime

New passwords use15–128 Unicode code points after NFC and at most1024 raw UTF-8 bytes. Whitespace and case are preserved. No character-mixture rule, forced periodic reset or cloud breach API is used. The local list checks complete normalized values; account username/display-name context is also checked without changing authentication semantics. Existing fixed Argon2id verifiers remain usable even if admission policy becomes unavailable.

After actual actor reauthentication, the new password is admitted and hashed outside the gateway lock. Only the fixed encoded verifier is retained in a one-use, three-minute AES-GCM envelope bound to exact actor/session/epoch/authVersion/identity/configuration/policy/operation metadata. No plaintext password, verifier, envelope reference or deterministic password digest enters public plans, jobs, audit, configuration snapshots or model results. Buffers and UI references have best-effort lifetimes; physical erasure of Go/JavaScript-managed memory is not guaranteed.

Save the chosen secret in your own password manager before confirmation. The product never returns it. Password changes invalidate target sessions and pending approvals immediately; changing your own password requires signing in again. Unknown saves must be reconciled using the original authorized receipt; do not automatically resubmit, repeat a reset, or roll identity state back through network configuration.

## Verification boundary

Native core/HTTP tests perform synthetic creation, login and password replacement, including cancellation, expiry, actor/version changes, unknown save and restart. Actual browser checks cover rendered modes, missing-policy disablement, existing reauthentication-field clearing, focus, languages/themes and narrow layout. Browser entry/confirmation of a new credential requires human handoff under computer-use rules; this protected GUI submission is a pending manual acceptance item, not claimed as verified.
