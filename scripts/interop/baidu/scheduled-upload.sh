#!/bin/sh
# Run with an actual Chromium; no real Baidu account or credentials are used.
set -eu
if [ "$#" -ne 1 ]; then
  echo "Usage: $0 /absolute/path/to/Chromium" >&2
  exit 2
fi
export HAPPY_TEST_BAIDU_TIMED_UPLOAD=1
export HAPPY_TEST_BAIDU_EARLY_WRITE="${HAPPY_TEST_BAIDU_EARLY_WRITE:-lost}"
exec "$(dirname -- "$0")/owned-lifecycle.sh" "$1"
