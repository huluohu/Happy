#!/bin/sh
set -eu
version=${1:-candidate-local}
case "$version" in *[!A-Za-z0-9._-]*|'') printf '%s\n' 'Invalid package version'; exit 1;; esac
mkdir -p bin/packages
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  target_os=${target%/*}; target_arch=${target#*/}
  name="happy-$version-$target_os-$target_arch"
  directory="bin/packages/$name"
  mkdir -p "$directory/licenses" "$directory/docs"
  # These three generated files moved to docs/. Repeated local packaging must
  # not retain obsolete copies from a prior build of the same candidate.
  rm -f "$directory/rollback.md" "$directory/local-identity.md" "$directory/password-policy.md"
  CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" sh scripts/go.sh build -trimpath -ldflags "-s -w" -o "$directory/happy" ./cmd/happy
  cp README.md THIRD_PARTY_NOTICES.md "$directory/"
  cp docs/rollback.md docs/local-identity.md docs/password-policy.md "$directory/docs/"
  cp web/public/brand/licenses/* "$directory/licenses/"
  cp web/node_modules/vue/LICENSE "$directory/licenses/Vue-MIT.txt"
  cp web/public/licenses/ip2region-MIT.md "$directory/licenses/"
  cp docs/reference/licenses/go-x-*-LICENSE.md "$directory/licenses/"
  sh scripts/go.sh run scripts/sbom.go "$directory/happy" > "$directory/core.cdx.json"
  (cd web && npm sbom --sbom-format cyclonedx --omit dev) > "$directory/web.cdx.json"
  COPYFILE_DISABLE=1 tar --no-xattrs -czf "bin/packages/$name.tar.gz" -C bin/packages "$name"
done
python3 - <<'PY'
from pathlib import Path
import hashlib
root=Path('bin/packages')
archives=sorted(root.glob('*.tar.gz'))
(root/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in archives))
PY
