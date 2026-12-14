#!/bin/sh
# Used only by the initial split installation, within the pinned nonroot image.
set -eu
set +x
state_root=/var/lib/happy
media_root=/var/lib/happy-storage
for root in "$state_root" "$media_root"; do
    [ ! -L "$root" ] && [ -d "$root" ] && [ "$(stat -c %u:%g:%a "$root")" = 10001:10001:700 ] || exit 1
done
app=$(stat -c %d:%i "$state_root")
media=$(stat -c %d:%i "$media_root")
[ "$media" = "$5" ] && [ "$app" != "$media" ] || exit 1
cd "$state_root"
[ "$#" = 5 ] || exit 1
if [ "$1" = management-tls.json ]; then
    listing=$(LC_ALL=C ls -1Ab .)
    [ -z "$listing" ] || exit 1
    printf '%s\n' "$app"
    set -- "$1" "$2"
else
    tls=management-tls.json
    ca=management-ca.pem
    if [ "$1" = verify-next ]; then
        status=present
    else
    files=$(LC_ALL=C ls -1Ab .)
    case "$files" in
        "$tls") status=missing ;;
        "$ca
$tls
password-policy.json")
            [ "$1" = verify-owner ] && [ -f password-policy.json ] && [ ! -L password-policy.json ] &&
                [ "$(stat -c %u:%g:%a:%h password-policy.json)" = 10001:10001:600:1 ] || exit 1
            status=present ;;
        "$ca
$tls") [ "$1" != verify-owner ] || exit 1; status=present ;;
        *) exit 1 ;;
    esac
    fi
    check_file() {
        [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c %u:%g:%a:%h "$1")" = 10001:10001:600:1 ] || exit 1
        actual=$(sha256sum < "$1")
        [ "${actual%% *}" = "$2" ] || exit 1
    }
    check_file "$tls" "$2"
    if [ "$status" = present ]; then check_file "$ca" "$3"; fi
    # Keep a second, independent discriminator even on same-second volume reuse.
    identity=$app:$media:$(stat -c '%i:%s:%z' "$tls")
    fingerprint=$(printf '%s' "$identity" | sha256sum)
    fingerprint=${fingerprint%% *}
    case "$1" in
        verify-policy|verify-owner|verify-next)
            [ "$status" = present ] && [ "$fingerprint" = "$4" ] || exit 1
            exit 0 ;;
    esac
    if [ "$1" = inspect ]; then
        [ -z "$4" ] || [ "$4" = "$app" ] || exit 1
        printf '%s %s\n' "$status" "$fingerprint"
        exit 0
    fi
    [ "$1" = complete ] && [ "$status" = missing ] && [ "$fingerprint" = "$4" ] || exit 1
    set -- "$ca" "$3"
fi
# Fall through to the original exclusive digest-checking receiver.
