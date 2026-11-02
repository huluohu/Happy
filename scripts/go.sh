#!/bin/sh
# Project-only selection; never writes PATH, Homebrew or global Go settings.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(tr -d '\r\n' < "$root/.go-version")
export GOTOOLCHAIN="go$version"
export GOMODCACHE="${GOMODCACHE:-$root/.cache/go-mod}"
export GOCACHE="${GOCACHE:-$root/.cache/go-build}"
exec go "$@"
