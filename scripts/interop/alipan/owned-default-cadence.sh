#!/bin/sh
# This owned browser test uses real five-minute intervals and takes about 15 minutes.
set -eu
export HAPPY_TEST_ALIPAN_WALL_CADENCE=1
exec sh "$(dirname -- "$0")/owned-write-profile.sh" "$@"
