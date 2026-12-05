#!/bin/sh
# Exercise the native, signed-identity owned Graph fixture and Chromium.
set -eu
[ "$#" -eq 1 ] && [ -x "$1" ] || { echo "Pass an absolute Chromium executable" >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
export HAPPY_TEST_OWNED_CHROMIUM="$1" HAPPY_TEST_OWNED_PAIR_BROWSER=1
unset HAPPY_TEST_OWNED_FILL_BROWSER HAPPY_TEST_OWNED_IMPORT_BROWSER HAPPY_TEST_OWNED_UPLOAD_BROWSER HAPPY_TEST_OWNED_SCHEDULE_BROWSER
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)"
exec sh scripts/go.sh test ./cmd/happy -run '^TestOneDriveActualBrowserDownloadDisconnectRestart$' -timeout=230s -count=1 -v
