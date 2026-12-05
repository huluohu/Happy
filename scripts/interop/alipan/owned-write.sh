#!/bin/sh
# Run with an actual Chromium. No provider accounts or vendor endpoints.
set -eu
if [ "$#" -ne 1 ] || [ ! -x "$1" ]; then
  echo "Usage: $0 /absolute/path/to/Chromium" >&2
  exit 2
fi
case "$1" in /*) ;; *) echo "Use an absolute Chromium path" >&2;exit 2;; esac
export HAPPY_REGIONAL_CHROMIUM="$1" HAPPY_TEST_ALIPAN_WRITE=1
unset HAPPY_TEST_BAIDU_UPLOAD HAPPY_TEST_BAIDU_IMPORT HAPPY_TEST_BAIDU_COMPARE HAPPY_TEST_BAIDU_FILL HAPPY_TEST_BAIDU_SCHEDULE
unset HAPPY_TEST_BAIDU_LIFECYCLE HAPPY_TEST_BAIDU_TIMED_UPLOAD HAPPY_TEST_BAIDU_EARLY_WRITE HAPPY_TEST_BAIDU_ROSTER_DRIFT HAPPY_TEST_BAIDU_PAIR HAPPY_TEST_BAIDU_TIMED_PAIR
unset HAPPY_TEST_GOOGLE_UPLOAD HAPPY_TEST_GOOGLE_IMPORT HAPPY_TEST_DROPBOX_FILL HAPPY_TEST_DROPBOX_IMPORT HAPPY_TEST_ALIPAN_QR HAPPY_TEST_ALIPAN_REFERENCE
unset HAPPY_REGIONAL_TEST_PICKER HAPPY_TEST_REGIONAL_EXPORT HAPPY_TEST_115_WRITE HAPPY_TEST_115_REFERENCE
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)"
test_timeout=10m
if [ "${HAPPY_TEST_ALIPAN_WALL_CADENCE:-}" = 1 ]; then test_timeout=24m; fi
exec sh scripts/go.sh test -timeout "$test_timeout" ./internal/server -run '^TestRegionalOwnedChromiumConsentListDownloadDisconnect$' -count=1 -v
