# Happy native QNAP QDK project

Use the project generator to prepare one native architecture for QDK 2.5.4.
This is distinct from the [Container Station route](../../../docs/nas-qnap-compose.md).

```sh
python3 -IB packaging/native/qnap/prepare-qdk-project.py \
  --input "$ABSOLUTE_REVIEWED_INPUT" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" \
  --output "$NEW_ABSOLUTE_QDK_PROJECT" --qbuild-output "$NEW_ABSOLUTE_BUILD_DIRECTORY"
```

The input directory contains exactly these regular files:

- `happy`: the approved static, loadable Linux ELF for the selected QDK target.
  The assembler preserves its exact bytes and does not strip it.
- `Happy.sh`: the reviewed native service script. QDK expects the installed
  script to implement `start`, `stop`, and `remove`. Do not use a script that
  returns success without starting, stopping, or settling the intended service.
- `package_routines`: reviewed QDK routines including `pkg_pre_install`,
  `pkg_post_install` and the explicit `PKG_PRE_REMOVE` block. The assembler
  checks syntax only, without sourcing or executing either script.
- `THIRD_PARTY_NOTICES.md`: the reviewed notice document, including the license
  texts required for the exact binary being packaged.

The review is a JSON object with exactly these keys:

| Key | Value |
| --- | --- |
| `format` | `happy-qdk-project-input-v1` |
| `revision`, `tree` | Full independently reviewed Git commit and tree IDs |
| `qdkArch` | Vendor selector `x86_64` or `arm_64`, not a Go architecture name |
| `version` | Numeric dotted package version, at most 10 characters |
| `minimumQTS` | Explicit reviewed minimum QTS in three-part numeric form |
| `storage` | `application-state-and-user-files-outside-package-root` |
| `files` | Object mapping the four input file names to their exact SHA-256 values |

Use independent absolute directories for the input, new project and future
build. No spaces or shell punctuation in QDK output paths. The generator
creates `qpkg.cfg`, `package_routines`, `shared/`, and exactly one platform
payload subtree. It reads back all files and prints their SHA-256 values
and the vendor argument vector, but **does not run qbuild**. Do not run the
argument vector with the unguarded vendor installer.

QDK 2.5.4 can replace the install-tree `.list` before it loads
`package_routines`; checking only `pkg_pre_install` is too late. First
generate Happy's fresh-only installer source from the exact vendor
`/usr/share/QDK/scripts/qinstall.sh` supplied by the reviewed [QDK 2.5.4
amd64 toolset](https://github.com/qnap-dev/QDK/releases/tag/v2.5.4). The output
must be a new absolute path named `qinstall.sh`, outside the project.

```sh
python3 -IB packaging/native/qnap/prepare-fresh-qinstall.py \
  --vendor-installer "$REVIEWED_VENDOR_QINSTALL" --output "$NEW_GUARDED_QINSTALL"
```

After verifying the prepared script's digest, on a separately reviewed
isolated Linux build host with the verified QDK dependencies use:

```sh
QDK_INSTALL_SCRIPT="$NEW_GUARDED_QINSTALL" \
qbuild --root "$NEW_ABSOLUTE_QDK_PROJECT" --build-arch "$QDK_ARCH" \
  --build-dir "$NEW_ABSOLUTE_BUILD_DIRECTORY"
```

Use a clean build environment without any other inherited `QDK_*` overrides. Review the
resulting QPKG non-executably before use. The project receipt pins the expected
vendor amd64 Debian asset digest for tooling review, not a publisher signature
or proof that a tool found on PATH came from that asset. It does not claim a
built, signed, installable, or runtime-qualified QPKG.

## Persistent roots and removal

QDK removes the installed package tree during uninstall. Keep immutable
package files under that tree and place both application state and user
files outside it, in two distinct authorized persistent roots. Never default
either root to the package directory. Require both exact roots before lifecycle
operations; a missing, changed, read-only, or overlapping root is a refusal, not
a reason to create, adopt, or repermission a share. Leave both persistent
roots untouched during routine package removal. A separate approved operation
is required for any data deletion.

The storage review value records that this layout is required. It is not
evidence that a particular QTS/QuTS installation exposes the roots, that a
hook preserves them, or that the vendor manager reports callback failure
accurately. Qualify those behaviors separately.

## Fresh-install refusal

The guard refuses if the selected package path already exists (including a
dangling link), the package is listed in QTS's registry, or the installer
cannot establish a usable package directory and readable registry. This
applies even if the existing package lives on a different volume. It leaves
both persistent roots untouched and does not start, stop, or remove a service.
There is no in-place upgrade path with this guard.

This check runs inside the generated `qinstall.sh`, before its
package-tree mutations. It does not lock the QTS manager or establish
package identity across concurrent installs. The outer vendor wrapper may
normalize the inner exit status; do not interpret the wrapper's exit code as
proof of registration or of refusal. Device and manager behavior remain
unverified. In any package readback, independently verify the exact guarded
installer bytes; a project-preparation receipt alone is not sufficient.
