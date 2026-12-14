#!/bin/sh
set -eu
usage() {
  printf '%s\n' 'Usage: sh scripts/package.sh [VERSION] | --linux-only VERSION | --linux-amd64 VERSION | --linux-arm64 VERSION' >&2
  exit 1
}
linux_only=no
single=
if [ "${1-}" = --linux-only ] || [ "${1-}" = --linux-amd64 ] || [ "${1-}" = --linux-arm64 ]; then
  if [ "$1" != --linux-only ]; then single=${1#--linux-}; fi
  [ "$#" -eq 2 ] || usage
  linux_only=yes
  # The Linux handoff refuses writable-by-others stages and evidence.
  # Add restrictions only; preserve stricter caller masks and existing modes.
  umask g-w,o-w
  shift
fi
[ "$#" -le 1 ] || usage
if [ "$#" -eq 1 ]; then
  case "$1" in -*|'') usage;; esac
fi
version=${1:-candidate-local}
case "$version" in *[!A-Za-z0-9._-]*|'') printf '%s\n' 'Invalid package version'; exit 1;; esac
# One closed target list drives both collision checks and the actual builds.
if [ -n "$single" ]; then
  set -- "linux/$single"
else
  set -- linux/amd64 linux/arm64
fi
if [ "$linux_only" = no ]; then
  set -- "$@" darwin/amd64 darwin/arm64
fi
# Check the exact set that will be archived before touching any product.
python3 -IB - "$version" "$linux_only" "$@" <<'PY'
import os
import stat
import sys
from contextlib import contextmanager

version, mode, *targets = sys.argv[1:]
linux_only = mode == "yes"

def check(name, parent, expected):
    info = os.lstat(name, dir_fd=parent)
    if (not os.path.samestat(info, expected) or not stat.S_ISDIR(info.st_mode)
            or (linux_only and (info.st_uid != os.geteuid() or info.st_mode & 0o722 != 0o700))):
        raise ValueError("directory changed or unsafe")

@contextmanager
def directory(name, parent=None, *, create=True):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        if create:
            raise
        yield None
        return
    try:
        held = os.fstat(fd)
        check(name, parent, held)
        yield fd
        check(name, parent, held)
    finally:
        os.close(fd)

def check_stages(packages):
    # tar packs the entire product directory. Never mix leftovers from a
    # failed run into a new archive or clean them up on the user's behalf.
    for target in targets:
        name = f"happy-{version}-{target.replace('/', '-')}"
        path = "bin/packages/" + name
        try:
            with directory(path if packages is None else name, packages, create=False) as stage:
                if stage is not None and os.listdir(stage):
                    raise ValueError("nonempty product stage")
        except (OSError, ValueError):
            sys.exit(f"Unsafe or nonempty {path}. Use a fresh VERSION or clean private checkout.")

def check_linux_inputs(base, packages):
    # Fresh shell builds regenerate records and helpers. Keep retained
    # inputs for native / native-complete recovery, even without archives.
    def vacant(parent, name):
        try:
            os.lstat(name, dir_fd=parent)
        except FileNotFoundError:
            return
        raise ValueError("occupied build input")

    arches = [target.split('/')[1] for target in targets]
    try:
        with directory("native-helper", base, create=False) as helpers:
            if helpers is not None:
                for arch in arches:
                    vacant(helpers, f"happy-native-{version}-linux-{arch}")
        with directory("native-evidence", packages, create=False) as evidence:
            if evidence is not None:
                with directory(f"happy-{version}", evidence, create=False) as records:
                    if records is not None:
                        for arch in arches:
                            for role in ("product", "helper", "inventory"):
                                vacant(records, f"{arch}-{role}.json")
    except (OSError, ValueError):
        sys.exit("Retained Linux build input or unsafe native-helper/native-evidence path. "
                 "Use a fresh VERSION or clean private checkout.")

if linux_only:
    # Downstream builders require owned parent directories without group/other writes.
    try:
        with directory("bin") as base, directory("packages", base) as packages:
            check_stages(packages)
            check_linux_inputs(base, packages)
    except (OSError, ValueError):
        sys.exit("Unsafe or inaccessible bin/ or bin/packages/. Use a clean private checkout "
                 "with owned directories, owner rwx, no symlinks or group/other writes.")
else:
    # Keep ordinary builds' existing directory creation and permission policy.
    check_stages(None)
PY
# Refuse before writing any archive: native packaging cannot replace an
# existing candidate, and a failed rerun must not replace portable siblings.
refuse_occupied() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    printf '%s\n' "Package artifact name already occupied: $1" >&2
    exit 1
  fi
}
for target in "$@"; do
  refuse_occupied "bin/packages/happy-$version-${target%/*}-${target#*/}.tar.gz"
done
for target in "$@"; do
  case "$target" in
    linux/*) refuse_occupied "bin/packages/happy-native-$version-linux-${target#*/}.tar.gz" ;;
  esac
done
if [ "$linux_only" = no ]; then
  mkdir -p bin/packages
fi
web_build_sbom=$(mktemp "${TMPDIR:-/tmp}/happy-web-sbom.XXXXXXXX")
trap 'rm -f "$web_build_sbom"' 0
python3 -B scripts/web_build_sbom.py > "$web_build_sbom"
for target in "$@"; do
  target_os=${target%/*}; target_arch=${target#*/}
  name="happy-$version-$target_os-$target_arch"
  directory="bin/packages/$name"
  mkdir -p "$directory/licenses" "$directory/docs"
  python3 scripts/native-packages.py product "$version" "$directory/happy" "$target_os" "$target_arch"
  cp README.md THIRD_PARTY_NOTICES.md "$directory/"
  cp docs/rollback.md docs/local-identity.md docs/password-policy.md "$directory/docs/"
  python3 -B scripts/native-packages.py operator-guides "$directory"
  cp web/public/brand/licenses/* "$directory/licenses/"
  cp web/node_modules/vue/LICENSE "$directory/licenses/Vue-MIT.txt"
  cp web/public/licenses/ip2region-MIT.md "$directory/licenses/"
  cp docs/reference/licenses/go-x-*-LICENSE.md "$directory/licenses/"
  sh scripts/go.sh run scripts/sbom.go "$directory/happy" > "$directory/core.cdx.json"
  cat "$web_build_sbom" > "$directory/web.cdx.json"
  COPYFILE_DISABLE=1 tar --no-xattrs -czf "bin/packages/$name.tar.gz" -C bin/packages "$name"
done
# The native bundles read these exact Linux product binaries, never rebuild them.
if [ -n "$single" ]; then
  python3 scripts/native-packages.py native "--linux-$single" "$version"
  python3 scripts/native-packages.py checksums "--linux-$single" "$version"
else
  python3 scripts/native-packages.py native "$version"
  if [ "$linux_only" = yes ]; then
    python3 scripts/native-packages.py checksums --linux-only "$version"
  else
    python3 scripts/native-packages.py checksums "$version"
  fi
fi
