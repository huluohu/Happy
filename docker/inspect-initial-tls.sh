#!/bin/sh
# Embedded before receive-private-file.sh only for an explicitly resumed fresh pair.
set -eu
set +x
cd /var/lib/happy
tls=management-tls.json
ca=management-ca.pem
files=$(LC_ALL=C ls -1Ab .)
case "$files" in
    "$tls") status=missing ;;
    "$ca
$tls") status=present ;;
    *) exit 1 ;;
esac
check_file() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c %u:%g:%a:%h "$1")" = 10001:10001:600:1 ] || exit 1
    actual=$(sha256sum < "$1")
    [ "${actual%% *}" = "$2" ] || exit 1
}
check_file "$tls" "$2"
if [ "$status" = present ]; then check_file "$ca" "$3"; fi
# Keep a second, independent discriminator even on same-second volume reuse.
identity=$(stat -c '%i:%s:%z' "$tls")
fingerprint=$(printf '%s' "$identity" | sha256sum)
fingerprint=${fingerprint%% *}
if [ "$1" = inspect ]; then
    printf '%s %s\n' "$status" "$fingerprint"
    exit 0
fi
[ "$1" = complete ] && [ "$status" = missing ] && [ "$fingerprint" = "$4" ] || exit 1
set -- "$ca" "$3"
# Fall through to the original exclusive digest-checking receiver.
