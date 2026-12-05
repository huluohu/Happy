#!/usr/bin/env bash
# Disposable owned loopback smoke for a compiled Happy and stock Samba client.
# No credentials are supplied by the caller, and no outside hosts are contacted.
set -euo pipefail
[[ $# == 2 ]]
bin=$(realpath -- "$1")
stock=$(realpath -- "$2")
p=$(mktemp -d /tmp/happy-stock-smb-peer.XXXXXX)
pid=''
stop() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  pid=''
}
clean() { stop; rm -rf -- "$p"; }
trap clean EXIT
umask 077
mkdir -m 700 "$p/work" "$p/readonly"
printf '%s\n' '{"username":"native-fixture","password":"owned-workbench-samba-fixture-credential"}' >"$p/smb.json"
printf '%s\n' 'username = native-fixture' 'password = owned-workbench-samba-fixture-credential' 'domain = WORKGROUP' >"$p/samba.auth"
printf '%s\n' 'username = native-fixture' 'password = deliberately-not-the-fixture-credential' 'domain = WORKGROUP' >"$p/wrong.auth"
printf '%s\n' '[global]' 'workgroup = WORKGROUP' 'client min protocol = SMB3_11' 'client max protocol = SMB3_11' 'client signing = mandatory' 'name resolve order = host' 'interfaces = 127.0.0.1/8' 'bind interfaces only = yes' >"$p/client.conf"
start() {
  port=$(python3 - <<'PY'
import socket
with socket.socket() as s:
    s.bind(("127.0.0.1",0))
    print(s.getsockname()[1])
PY
)
  "$bin" smb-local "$@" --credentials="$p/smb.json" --port="$port" >"$p/happy.log" 2>&1 &
  pid=$!
  for _ in {1..100}; do
    if grep -q 'listening on' "$p/happy.log"; then return; fi
    if ! kill -0 "$pid" 2>/dev/null; then cat "$p/happy.log"; exit 2; fi
    sleep 0.05
  done
  return 1
}
client() {
  (cd "$p"; timeout 12 env HOME="$p" LD_LIBRARY_PATH="${HAPPY_SMBCLIENT_LIBRARY_PATH:-}" \
    "$stock" "//127.0.0.1/$1" -I 127.0.0.1 -p "$port" -s "$p/client.conf" \
    -A "$p/$2" --use-kerberos=off --client-protection=sign -c "$3")
}
start --scratch-store="$p/work" --workbench-rename=on
client happy-workbench samba.auth 'ls'
printf 'owned native interoperability fixture\n' >"$p/source.bin"
# A valid signed session, not a general-purpose mount or a host-path access test.
client happy-workbench samba.auth 'put source.bin Source.bin; rename Source.bin Destination.bin; get Destination.bin result.bin'
cmp "$p/source.bin" "$p/result.bin"
if client happy-workbench wrong.auth 'ls' >"$p/wrong.log" 2>&1; then
  echo 'Wrong password unexpectedly admitted' >&2; exit 1
fi
grep -q 'NT_STATUS_LOGON_FAILURE\|NT_STATUS_ACCESS_DENIED' "$p/wrong.log"
stop
cp "$p/source.bin" "$p/readonly/original.bin"
start --directory="$p/readonly"
client happy samba.auth 'get original.bin readonly-result.bin'
cmp "$p/source.bin" "$p/readonly-result.bin"
if client happy samba.auth 'put source.bin should-not-exist.bin' >"$p/write-denied.log" 2>&1; then
  echo 'Read-only directory accepted a write' >&2; exit 1
fi
grep -q 'NT_STATUS_ACCESS_DENIED\|NT_STATUS_MEDIA_WRITE_PROTECTED' "$p/write-denied.log"
test ! -e "$p/readonly/should-not-exist.bin"
cmp "$p/source.bin" "$p/readonly/original.bin"
echo 'Stock Samba signed workbench rename, wrong-password rejection and read-only snapshot passed'
