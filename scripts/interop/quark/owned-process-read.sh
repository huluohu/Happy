#!/bin/sh
# Exercise a measured owned executable through actual Chromium on Linux.
set -eu
export HAPPY_TEST_QUARK_PROCESS=1
unset HAPPY_TEST_QUARK_WRITE HAPPY_TEST_QUARK_OUTBOUND HAPPY_TEST_QUARK_PAIR HAPPY_TEST_QUARK_TIMED_PAIR HAPPY_TEST_QUARK_COLD_PAIR
exec sh "$(dirname -- "$0")/owned-read.sh" "$@"
