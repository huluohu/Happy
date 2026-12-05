#!/bin/sh
# Make and stage an independent cold copy through supported local restore.
set -eu
export HAPPY_TEST_QUARK_COLD_PAIR=1
exec sh "$(dirname -- "$0")/owned-timed-pair.sh" "$@"
