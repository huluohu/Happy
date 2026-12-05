#!/bin/sh
# Full browser workflow using the same startup profile loader as the native binary.
set -eu
export HAPPY_TEST_ALIPAN_NATIVE_WRITE=1
exec sh "$(dirname -- "$0")/owned-preset.sh" "$@"
