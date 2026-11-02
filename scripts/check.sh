#!/bin/sh
set -eu
sdk_root=$(sh scripts/go.sh env GOROOT)
unformatted=$("$sdk_root/bin/gofmt" -l cmd internal web/embed.go)
if [ -n "$unformatted" ]; then printf '%s\n' "$unformatted"; exit 1; fi
(cd web && npm run format && npm run lint && npm run typecheck && npm test && npm run build)
dependencies=$(sh scripts/go.sh list -deps ./cmd/... ./internal/... ./web)
for dependency in $dependencies; do
  case "$dependency" in
    golang.org/x/crypto/openpgp|golang.org/x/crypto/openpgp/*)
      printf '%s\n' 'Unsupported OpenPGP package is forbidden (GO-2026-5932).' >&2
      exit 1
      ;;
  esac
done
sh scripts/go.sh vet ./cmd/... ./internal/... ./web
sh scripts/go.sh test -race -count=1 ./cmd/... ./internal/... ./web
