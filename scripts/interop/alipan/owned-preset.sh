#!/bin/sh
# Real Chromium against owned QR and file services; no vendor or user account.
set -eu
export HAPPY_TEST_ALIPAN_PRESET=1
exec sh "$(dirname -- "$0")/owned-write.sh" "$@"
