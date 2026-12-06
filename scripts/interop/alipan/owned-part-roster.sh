#!/bin/sh
# Real Chromium, synthetic account and owned HTTPS, never the real service.
set -eu
export HAPPY_TEST_ALIPAN_PART_ROSTER=1
exec sh "$(dirname -- "$0")/owned-write.sh" "$@"
