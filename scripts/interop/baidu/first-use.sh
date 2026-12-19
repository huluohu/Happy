#!/bin/sh
# Exercise first-use directory consent in a separate tab with no real accounts.
set -eu
exec sh "$(dirname -- "$0")/owned-mode.sh" first-use "$@"
