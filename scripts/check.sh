#!/bin/sh
set -eu
# Hosted mode runs only the non-core races here. Require the exact same-run
# core inventory before success. Public previews may skip the local Linux
# and web source checks only after the separate same-run jobs pass.
mode=${1-}
case "$#:$mode" in
  0:|1:--hosted-core-complete|1:--hosted-preview-core-and-native-complete|\
  1:--hosted-preview-web-only|1:--hosted-preview-core-native-web-complete) ;;
  *)
    printf '%s\n' 'Usage: sh scripts/check.sh [--hosted-core-complete | --hosted-preview-core-and-native-complete | --hosted-preview-web-only | --hosted-preview-core-native-web-complete]' >&2
    exit 2
    ;;
esac
web_source_checks() {
  (cd web && npm run format && npm run lint && npm run typecheck && npm test)
}
# The new console is a second frontend behind the same gate. Callers install the
# old console's dependencies themselves; this script installs the new console's,
# so every caller checks and embeds the same locked tree.
console_install() {
  (cd console && npm ci --ignore-scripts)
}
console_source_checks() {
  (cd console && npm run format && npm run lint && npm run typecheck && npm test)
}
if [ "$mode" = --hosted-preview-web-only ]; then
  console_install
  web_source_checks
  console_source_checks
  exit 0
fi
sdk_root=$(sh scripts/go.sh env GOROOT)
unformatted=$("$sdk_root/bin/gofmt" -l cmd internal web/embed.go console/embed.go)
if [ -n "$unformatted" ]; then printf '%s\n' "$unformatted"; exit 1; fi
# Visitor resources are independent of the management bundle, but share its gate.
node scripts/generate-business-auth-theme.mjs --check
node --test scripts/business-auth-theme.test.mjs scripts/business-auth-page.test.mjs scripts/fixture-go-environment.test.cjs
node web/node_modules/prettier/bin/prettier.cjs --check \
  scripts/generate-business-auth-theme.mjs \
  scripts/business-auth-theme.test.mjs scripts/business-auth-page.test.mjs \
  scripts/fixture-go-environment.cjs scripts/fixture-go-environment.test.cjs \
  internal/core/business_auth_ui/page.js internal/core/business_auth_ui/page.css \
  internal/core/business_auth_ui/messages.json internal/core/business_auth_ui/theme-names.generated.json
# Generated CSS is byte-checked above. Go-template HTML is parsed/executed by the
# Go page tests; Prettier's HTML parser does not support its conditional attributes.
if [ "$mode" != --hosted-preview-core-native-web-complete ]; then
  web_source_checks
  # The console's own checks need its locked dependencies; the caller installs
  # only the old console's, so install here before checking.
  console_install
  console_source_checks
fi
(cd web && npm run build)
# The Go build embeds both frontends and refuses a missing one.
if [ "$mode" = --hosted-preview-core-native-web-complete ]; then
  console_install
fi
(cd console && npm run build)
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
# Local and extended checks default to the entire Go race suite.
python3 -B scripts/test-core-race.py
if [ "$#" -eq 0 ]; then
  python3 -B scripts/core-race.py
else
  python3 -B scripts/core-race.py --noncore
fi

# Portable source/owned-tree checks and compile-only Linux artifacts. The native
# qualification tag is never executed, and no service/account/install runs.
python3 -B scripts/test-native-packages.py
python3 -B scripts/test-package-output-preflight.py
case "$mode" in
  --hosted-preview-core-and-native-complete|--hosted-preview-core-native-web-complete) ;;
  *) sh packaging/native/linux-systemd/check.sh ;;
esac
