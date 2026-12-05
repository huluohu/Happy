#!/bin/sh
# Exercise the entire isolated Quark flow using a real Chromium executable.
set -eu
export HAPPY_TEST_QUARK_WRITE=1 HAPPY_TEST_QUARK_OUTBOUND=1 HAPPY_TEST_QUARK_PAIR=1 HAPPY_TEST_QUARK_TIMED_PAIR=1
exec sh "$(dirname -- "$0")/owned-read.sh" "$@"
