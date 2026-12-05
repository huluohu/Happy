#!/bin/sh
# Full owned browser upload, import, outbound schedule and cold replay fence.
# The test does not contact Quark or use a real account.
set -eu
export HAPPY_TEST_QUARK_WRITE=1 HAPPY_TEST_QUARK_OUTBOUND=1
exec sh "$(dirname -- "$0")/owned-read.sh" "$@"
