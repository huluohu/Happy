#!/bin/sh
# Official wire shapes served by an owned HTTPS fixture. No vendor login.
set -eu
if [ "$#" -ne 1 ] || [ ! -x "$1" ]; then
  echo "Usage: $0 /absolute/path/to/Chromium" >&2
  exit 2
fi
case "$1" in /*) ;; *) echo "Use an absolute Chromium path" >&2; exit 2;; esac
export HAPPY_TEST_115_OFFICIAL=1 HAPPY_REGIONAL_CHROMIUM="$1"
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)"
exec sh scripts/go.sh test ./internal/server -run '^TestRegionalOwnedChromiumConsentListDownloadDisconnect$' -count=1 -v
