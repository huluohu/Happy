#!/bin/sh
# Real Chromium and owned HTTPS: a timed pair stops at an uncertain upload.
set -eu
export HAPPY_TEST_ALIPAN_PAIR_RECEIPT=1
exec sh "$(dirname -- "$0")/owned-preset.sh" "$@"
