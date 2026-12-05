#!/bin/sh
# Actual Chromium and two authorized windows of self-owned HTTPS fixtures.
set -eu
export HAPPY_TEST_ALIPAN_CONSECUTIVE=1
exec sh "$(dirname -- "$0")/owned-write-profile.sh" "$@"
