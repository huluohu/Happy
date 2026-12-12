#!/bin/sh
set -eu
arch=$1
variant=$2
dest=$3
mkdir -p "$dest/usr/local/libexec/happy" "$dest/usr/share/doc/happy/licenses"
case "$arch:$variant" in
  amd64:*) sum=daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804 ;;
  arm64:*) sum=02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf ;;
  arm:v7) sum=d0531b20c7fef4c7d2efb281931e62f0612bb7f0de62d200fa9020fd58d319ca ;;
  *) exit 0 ;;
esac
version=0.72.0
name=frp_${version}_linux_$arch
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "${HAPPY_FRP_INPUT-download}" in
  local)
    archive=./frp.tar.gz
    test -f "$archive" && test ! -L "$archive" || exit 1
    ;;
  download)
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 90 \
      "https://github.com/fatedier/frp/releases/download/v$version/$name.tar.gz" -o "$work/source.tar.gz"
    archive="$work/source.tar.gz"
    ;;
  *) exit 1 ;;
esac
printf '%s  %s\n' "$sum" "$archive" | sha256sum -c -
tar -xzf "$archive" -C "$work" "$name/frpc" "$name/frps" "$name/LICENSE"
for binary in frpc frps; do
  install -m 0755 "$work/$name/$binary" "$dest/usr/local/libexec/happy/$binary"
  sha256sum "$work/$name/$binary" | cut -d ' ' -f 1 > "$dest/usr/local/libexec/happy/$binary.sha256"
  chmod 0644 "$dest/usr/local/libexec/happy/$binary.sha256"
done
install -m 0644 "$work/$name/LICENSE" "$dest/usr/share/doc/happy/licenses/frp-Apache-2.0.txt"
