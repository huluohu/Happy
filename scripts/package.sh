#!/bin/sh
set -eu
usage() {
  printf '%s\n' 'Usage: sh scripts/package.sh [VERSION] | --linux-only VERSION' >&2
  exit 1
}
linux_only=no
if [ "${1-}" = --linux-only ]; then
  [ "$#" -eq 2 ] || usage
  linux_only=yes
  shift
fi
[ "$#" -le 1 ] || usage
if [ "$#" -eq 1 ]; then
  case "$1" in -*|'') usage;; esac
fi
version=${1:-candidate-local}
case "$version" in *[!A-Za-z0-9._-]*|'') printf '%s\n' 'Invalid package version'; exit 1;; esac
# One closed target list drives both collision checks and the actual builds.
set -- linux/amd64 linux/arm64
if [ "$linux_only" = no ]; then
  set -- "$@" darwin/amd64 darwin/arm64
else
  # Downstream builders require canonical output without group/other writes.
  # Check each component before descending; never chmod an existing path.
  python3 -IB - "$version" <<'PY'
import os
import stat
import sys
from contextlib import contextmanager

def check(name, parent, expected):
    info = os.lstat(name, dir_fd=parent)
    if (not os.path.samestat(info, expected) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o722 != 0o700):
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

try:
    with directory("bin") as base, directory("packages", base) as packages:
        # tar packs the entire product directory. Never mix leftovers from a
        # failed run into either Linux archive or clean them up on the user's behalf.
        for arch in ("amd64", "arm64"):
            name = f"happy-{sys.argv[1]}-linux-{arch}"
            try:
                with directory(name, packages, create=False) as stage:
                    if stage is not None and os.listdir(stage):
                        raise ValueError("nonempty product stage")
            except (OSError, ValueError):
                sys.exit(f"Unsafe or nonempty bin/packages/{name}. Use a fresh VERSION or clean private checkout.")
except (OSError, ValueError):
    sys.exit("Unsafe or inaccessible bin/ or bin/packages/. Use a clean private checkout "
             "with owned directories, owner rwx, no symlinks or group/other writes.")
PY
fi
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
for arch in amd64 arm64; do
  refuse_occupied "bin/packages/happy-native-$version-linux-$arch.tar.gz"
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
  # These three generated files moved to docs/. Repeated local packaging must
  # not retain obsolete copies from a prior build of the same candidate.
  rm -f "$directory/rollback.md" "$directory/local-identity.md" "$directory/password-policy.md"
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
python3 scripts/native-packages.py native "$version"
if [ "$linux_only" = yes ]; then
  python3 scripts/native-packages.py checksums --linux-only "$version"
else
  python3 scripts/native-packages.py checksums "$version"
fi
