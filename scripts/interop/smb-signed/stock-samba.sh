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
reject_tree() {
  if client "$1" samba.auth 'ls' >"$p/tree-denied.log" 2>&1; then
    echo "Other-mode share $1 unexpectedly admitted" >&2; exit 1
  fi
  grep -q 'NT_STATUS_BAD_NETWORK_NAME' "$p/tree-denied.log"
}
start --scratch-store="$p/work" --workbench-rename=on
client happy-workbench samba.auth 'ls'
reject_tree happy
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
reject_tree happy-workbench
client happy samba.auth 'get original.bin readonly-result.bin'
cmp "$p/source.bin" "$p/readonly-result.bin"
if client happy samba.auth 'put source.bin should-not-exist.bin' >"$p/write-denied.log" 2>&1; then
  echo 'Read-only directory accepted a write' >&2; exit 1
fi
grep -q 'NT_STATUS_ACCESS_DENIED\|NT_STATUS_MEDIA_WRITE_PROTECTED' "$p/write-denied.log"
test ! -e "$p/readonly/should-not-exist.bin"
printf 'different owned bytes\n' >"$p/replacement.bin"
if client happy samba.auth 'put replacement.bin original.bin' >"$p/replace-denied.log" 2>&1; then
  echo 'Read-only directory replaced an existing file' >&2; exit 1
fi
grep -q 'NT_STATUS_ACCESS_DENIED\|NT_STATUS_MEDIA_WRITE_PROTECTED' "$p/replace-denied.log"
# Some smbclient commands report an NTSTATUS but still exit zero. Require
# explicit server refusal and verify the original file itself below.
client happy samba.auth 'del original.bin' >"$p/delete-denied.log" 2>&1 || true
if ! grep -q 'NT_STATUS_ACCESS_DENIED\|NT_STATUS_MEDIA_WRITE_PROTECTED' "$p/delete-denied.log"; then
  cat "$p/delete-denied.log" >&2
  echo 'No server refusal witnessed for a read-only deletion' >&2; exit 1
fi
cmp "$p/source.bin" "$p/readonly/original.bin"
client happy samba.auth 'get original.bin readonly-after-denial.bin'
cmp "$p/source.bin" "$p/readonly-after-denial.bin"
echo 'Stock Samba signed workbench rename, wrong-password rejection, share-mode isolation and read-only protection passed'
