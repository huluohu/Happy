# DSM 7 SPK staging metadata preflight

On the Linux build host, with kernel procfs available at `/proc`, pass the proposed staging directory and the package target
you intend to build. Use the exact DSM SDK architecture and minimum version
for your selected device; the preflight does not pick either one.

```sh
python3 -I packaging/native/synology/build-input-preflight.py /absolute/path/to/stage \
  --package "$PACKAGE_ID" --version "$PACKAGE_VERSION" \
  --dsm-arch "$DSM_ARCH" --minimum-dsm "$DSM_MINIMUM"
```

Without a payload pin, exit 0 means the two staged metadata files match the
explicit target. The JSON receipt includes the SHA-256 of each file. Exit 1 gives a typed refusal. This narrow
Happy profile requires one architecture string, DSM 7, package-user execution,
and no resource worker or privilege overrides. The only accepted INFO fields
are `package`, `version`, `arch`, `os_min_ver`, `maintainer` and `description`;
other fields (including install or lifecycle options) are rejected.
Architecture checking is a literal string match to the supplied target, not
validation against Synology's device or SDK mapping. It is not a generic
SPK linter.

Before creating `package.tgz`, put the unpacked Happy binary at
`package/bin/happy` in the stage and add `--payload-sha256 "$APPROVED_ELF_SHA256"`
to check its bytes against an independently approved hash and its ELF machine
against the selected DSM family. This optional check accepts the exact family/platform strings
`x86_64` or `geminilake` for ELF x86-64 and `armv8` or `rtd1619b` for
ELF AArch64, per Synology's [architecture mapping](https://help.synology.com/developer-guide/appendix/platarchs.html).
Keep the exact selected platform in INFO; the check does not rewrite it to
a family. Other target strings still work for metadata-only checks.

The preflight does not pack, sign, install, start, or verify the resulting
SPK or DSM device compatibility. It does not establish a package user's
runtime identity or authorize access to user folders.

See Synology's [required INFO fields](https://help.synology.com/developer-guide/synology_package/INFO_necessary_fields.html)
and [privilege configuration](https://help.synology.com/developer-guide/privilege/privilege_config.html).

## Assemble an unsigned review SPK

On Linux, use a prepared, private DSM 7 stage and a separately reviewed JSON
roster. The assembler does not generate or execute lifecycle hooks, invoke the
SDK, install the package, or sign it.

```sh
python3 -IB packaging/native/synology/build-spk.py \
  --stage "$ABSOLUTE_STAGE" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --output "$NEW_ABSOLUTE_SPK"
```

The stage must contain exactly these files. Use modes `0644` for metadata,
icons and the payload archive, and `0755` for the seven lifecycle scripts.

- `INFO`, `conf/privilege` (package user, not root), `package.tgz`.
- `PACKAGE_ICON.PNG` (64 × 64), `PACKAGE_ICON_256.PNG` (256 × 256).
- `scripts/preinst`, `scripts/postinst`, `scripts/preuninst`,
  `scripts/postuninst`, `scripts/preupgrade`, `scripts/postupgrade`,
  and `scripts/start-stop-status`. Supply reviewed DSM scripts, not a
  placeholder that reports success without managing the service.

In `package.tgz`, include the reviewed, executable `bin/happy` and
`share/source.json` with exactly `revision`, `tree`, and `sha256` (the
Happy executable's SHA-256). Store ordinary files and directories only;
do not include credentials, live application state, or user files.
The JSON review uses exactly these keys:

| Key | Value |
| --- | --- |
| `format` | `happy-synology-spk-input-v1` |
| `package` | `Happy` |
| `version`, `dsmArch`, `minimumDSM` | Exact values from the reviewed `INFO` |
| `elfArch` | `amd64` or `arm64`, checked against the reviewed DSM target mapping |
| `revision`, `tree` | Full reviewed Git commit and tree IDs |
| `binarySHA256` | SHA-256 of the exact packaged Happy ELF |
| `files` | Object mapping every stage file path listed above to its SHA-256 |

The independent review digest is required, not inferred from the stage.
Assembly checks the approved bytes and ELF layout, then reads back the exact
SPK member set before creating the output. The source marker records the
reviewed source-to-binary binding; it is not signed build provenance.
The receipt does not establish Package Center acceptance, signing,
installation, runtime, or device compatibility.

Lifecycle scripts must keep packaged code under the DSM target directory,
persistent Happy state in package-owned storage, and user files in a
separately selected, authorized directory. Neither a switch of package target
nor removal of the package authorizes touching the user directory. The
assembler does not create or repermission a share, infer mount independence,
or implement the vendor lifecycle.

See Synology's [SPK structure](https://help.synology.com/developer-guide/synology_package/introduction.html)
and [required lifecycle scripts](https://help.synology.com/developer-guide/synology_package/scripts.html).
