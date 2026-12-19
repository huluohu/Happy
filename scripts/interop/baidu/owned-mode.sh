#!/bin/sh
# Isolate one owned test mode while retaining compiler/cache environment.
set -eu
if [ "$#" -ne 2 ] || [ ! -x "$2" ]; then
  echo "Usage: Baidu fixture wrapper /absolute/path/to/Chromium" >&2
  exit 2
fi
mode=$1 chromium=$2
case "$chromium" in /*) ;; *) echo "Use an absolute Chromium path" >&2; exit 2;; esac

early=${HAPPY_TEST_BAIDU_EARLY_WRITE-} preset=${HAPPY_TEST_BAIDU_PRESET-}
if [ "$mode" = scheduled-upload ]; then early=${early:-lost}; fi
case "$mode:$early" in
  first-use:|owned-lifecycle:|owned-lifecycle:lost|owned-lifecycle:instant|scheduled-upload:lost|scheduled-upload:instant|scheduled-upload-grant-loss:*|scheduled-pair:*|two-way-fill:*) ;;
  *) echo "Unknown Baidu fixture mode or early-write option" >&2; exit 2;;
esac
# Consume names only, never values or shell syntax. Reserved test namespaces
# include future switches so adding a Go fixture doesn't alter existing wrappers.
exported=$(env | LC_ALL=C awk -F= '/^(HAPPY_TEST_[A-Z0-9_]+|HAPPY_REGIONAL_[A-Z0-9_]+|HAPPY_GOOGLE_UPLOAD_SCREENSHOT)=/ {print $1}')
for name in $exported; do unset "$name"; done
export HAPPY_REGIONAL_CHROMIUM="$chromium"
case "$mode" in
  first-use)
    export HAPPY_TEST_BAIDU_DIRECTORY=1 HAPPY_TEST_BAIDU_SETUP_UI=1
    export HAPPY_TEST_BAIDU_AUTH_TAB=1 HAPPY_TEST_BAIDU_AUTH_END=1;;
  owned-lifecycle) export HAPPY_TEST_BAIDU_LIFECYCLE=1;;
  scheduled-upload) export HAPPY_TEST_BAIDU_LIFECYCLE=1 HAPPY_TEST_BAIDU_TIMED_UPLOAD=1;;
  scheduled-upload-grant-loss)
    export HAPPY_TEST_BAIDU_LIFECYCLE=1 HAPPY_TEST_BAIDU_TIMED_UPLOAD=1 HAPPY_TEST_BAIDU_TIMED_UPLOAD_GRANT_LOSS=1;;
  scheduled-pair)
    export HAPPY_TEST_BAIDU_TIMED_PAIR=1
    if [ "$preset" = 1 ]; then export HAPPY_TEST_BAIDU_PRESET=1; fi;;
  two-way-fill) export HAPPY_TEST_BAIDU_PAIR=1;;
esac
case "$mode" in
  owned-lifecycle|scheduled-upload) if [ -n "$early" ]; then export HAPPY_TEST_BAIDU_EARLY_WRITE="$early"; fi;;
esac
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)"
exec sh scripts/go.sh test ./internal/server -run '^TestRegionalOwnedChromiumConsentListDownloadDisconnect$' -count=1 -v
