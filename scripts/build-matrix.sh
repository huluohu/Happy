#!/bin/sh
set -eu
mkdir -p bin/compile-only
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  target_os=${target%/*}
  target_arch=${target#*/}
  extension=
  if [ "$target_os" = windows ]; then extension=.exe; fi
  CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" sh scripts/go.sh build -trimpath -o "bin/compile-only/happy-$target_os-$target_arch$extension" ./cmd/happy
  CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" sh scripts/go.sh test -c -o "bin/compile-only/identity-$target_os-$target_arch.test$extension" ./internal/identity
  CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" sh scripts/go.sh test -c -o "bin/compile-only/recovery-proof-$target_os-$target_arch.test$extension" ./internal/recoveryauth
 done
