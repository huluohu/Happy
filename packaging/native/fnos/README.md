# Happy native package for fnOS (x86-64)

## Build the source project

Start with a reviewed Happy Linux amd64 native bundle, **not** a container
image. Use the SHA-256 of the entire native archive, its full source commit,
an explicit dotted version, and reviewed Happy artwork (80×80 `ICON.PNG`
and 256×256 `ICON_256.PNG`). Use Python 3.11+ on Linux in a private build
directory. The output directory must not exist.

```sh
python3 -IB packaging/native/fnos/stage-project.py \
  --bundle "$NATIVE_BUNDLE" --sha256 "$BUNDLE_SHA256" \
  --source "$SOURCE_COMMIT" --version "$HAPPY_VERSION" \
  --icons "$ICONS" --icon-sha256 "$ICON_SHA256" \
  --large-icon-sha256 "$ICON_256_SHA256" --output "$BUILD"
```

The command writes the complete no-UI project under `$BUILD/Happy`.
It takes only the native executable and indexed runtime notices from the
bundle, adds package-owned commands, helpers, icons and metadata, then reads
back each file's mode, size and SHA-256. The detached `$BUILD/Happy.lock.json`
records these values and the native source commit, tree and archive digest.
Require a completed lock, review it against the approved inputs, and keep it
outside the project. Discard incomplete output; never pack it or overlay a
stock template. The lock records build inputs and is not a signature.

With an independently reviewed official fnpack tool, the local debugging
command is `fnpack build --directory "$BUILD/Happy" --nosign`. Unsigned
output is not an App Center release. Staging does not execute fnpack, sign
the project, install it, or start any application.

## Installed commands

The package runs as the dedicated non-root `happy_fnos` user and group.
It requires /usr/bin/python3 (3.11+), Linux procfs, pidfd support and private
Unix SOCK_SEQPACKET sockets. The package manager must supply canonical,
non-symlink paths and the corresponding TRIM identity labels. This package
does not create shares, add privileges or open an external management port.

* `install_callback` initializes only a private stopped record under a fresh
  empty `TRIM_PKGVAR`. No installation or configuration hook starts Happy.
  Upgrade, configuration and pre-removal hooks require a known stopped state.
  They neither migrate data nor remove files. The manager's own retention
  policy remains a separate deployment decision.
* `cmd/main start` is disabled without explicit private approval. It requires
  an existing enrolled owner, verified password policy and trusted loopback
  TLS. It does not initialize accounts. It verifies the pinned executable
  and runs read-only checks before spawning that executable. Success requires
  the owned child to hold 127.0.0.1:16666 before and after a trusted HTTPS
  health probe. This is not an owner login.
* `cmd/main status` reports 0 for a live owned process, 3 for confirmed
  stopped, and 1 for unknown or failed custody. `cmd/main stop` asks the
  surviving supervisor to terminate only its own child via pidfd and waits
  for a durable stopped record. It does not signal a PID read from disk.
  An unclean supervisor exit can leave a pending record. Do not delete it
  and retry: reconcile the package and process ownership independently.

## Review and enable the installed configuration

Run the installed CLI as the dedicated package actor in a trusted manager
environment. Use canonical absolute paths. The administrator must first
grant the chosen user-files directory, review the package and storage
independently, and supply the trusted release lock digest separately. Do
not compute that approval digest from whatever file is on the device.

```sh
setup_happy() {
    /usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
        setup "$1" --files "$AUTHORIZED_FILES" \
        --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256"
}
setup_happy preview
```

Preview displays the proposed UID/GID, directory paths and filesystem
identities, version, native source and executable pins. It never writes
records. The disabled proposal is **not** a reading of current approval.
After checking those details, run `setup_happy approve` with the package
stopped. It shows the exact proposal again and requires typing its approval
phrase on the controlling terminal. Press Enter to cancel. No unattended
option exists. The command rechecks the inputs, creates the two private
records below without replacing an approval, then validates both with the
launcher's own readers. It does not start Happy.

Use `setup_happy verify` for read-only verification of this generated pair.
Verification does not attest account enrollment, TLS, platform identity
or service health. If an interruption leaves only the exact reviewed file,
repeat the interactive review. If an existing approval or changed review
blocks setup, reconcile those records separately; never grant access by
simply selecting a newly detected mount.

## Private inputs, never inside the FPK

Use the manager's dedicated private directories (0700), with regular,
single-link 0600 files owned by the package actor. Keep these four roots
separate: installed target `TRIM_APPDEST`, application state `TRIM_PKGVAR`,
configuration `TRIM_PKGETC`, and an independently approved user-files path
in `TRIM_DATA_ACCESSIBLE_PATHS`. A label alone does not establish manager
identity, storage ACLs or physically separate mounts.

The existing enrolled state belongs under `$TRIM_PKGVAR/state`, including
`state.json`, `state.json.identity-required`, `management-tls.json` and
`management-ca.pem`. The private policy is
`$TRIM_PKGETC/happy/password-policy.json`. Provision both private JSON
records below separately, only after verifying the selected storage and
installed release. No packaged example enables launch.

* `$TRIM_PKGETC/launch-review.json`: exact fields `format`
  (`happy-fnos-installer-path-input-v1`), `appname` (`Happy`), integer
  `uid`, integer `gid` and `roots`. Each of `target`, `app`, `etc` and
  `files` in `roots` has an absolute `path`, integer `dev` and integer
  `ino` for that directory.
* `$TRIM_PKGETC/launch-approval.json`: exact fields `enabled` (only Boolean
  true opts in), `reviewSHA256` (SHA-256 of the exact review bytes),
  `payloadSHA256` and integer `payloadBytes` from the reviewed
  `app/bin/happy` lock entry. Use lowercase hex digests. A changed payload
  or directory identity requires a fresh review. Withdrawing approval
  blocks the next launch; use `stop` to end an active instance.

References: [fnpack CLI](https://developer.fnnas.com/docs/cli/fnpack/),
[application framework](https://developer.fnnas.com/docs/core-concepts/framework/),
[manifest](https://developer.fnnas.com/docs/core-concepts/manifest/),
and [privilege configuration](https://developer.fnnas.com/docs/core-concepts/privilege/).
