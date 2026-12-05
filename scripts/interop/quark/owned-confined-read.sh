#!/bin/sh
# Exercise kernel file and socket restrictions before the trusted reader starts.
set -eu
export HAPPY_TEST_QUARK_PROCESS_CONFINED=1
exec sh "$(dirname -- "$0")/owned-process-read.sh" "$@"
