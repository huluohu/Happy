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
