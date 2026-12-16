#!/bin/sh
# Select one owned Baidu fixture; no real provider accounts.
set -eu
exec sh "$(dirname -- "$0")/owned-mode.sh" scheduled-upload-grant-loss "$@"
