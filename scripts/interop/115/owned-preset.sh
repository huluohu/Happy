#!/bin/sh
# Verify the paired-directory preference and cold recovery with owned test identities.
set -eu
export HAPPY_TEST_115_PRESET=1
exec sh "$(dirname -- "$0")/owned-write.sh" "$@"
