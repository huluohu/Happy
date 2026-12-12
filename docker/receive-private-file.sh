#!/bin/sh
# Invoked explicitly through a one-off nonroot container; stdin is private.
set -eu
[ "$#" -ge 1 ] || { printf '%s\n' 'input_name_required' >&2; exit 1; }
case "$1" in
  owner-input.json|password-policy.json) limit=0 ;;
  management-tls.json) limit=98304 ;;  # LoadManagementTLS: 96 KiB
  management-ca.pem) limit=1048576 ;;  # Container HTTPS health probe: 1 MiB
  *) printf '%s\n' 'input_name_denied' >&2; exit 1 ;;
esac
if [ "$limit" -gt 0 ]; then
    [ "$#" -eq 2 ] && [ "${#2}" -eq 64 ] || {
        printf '%s\n' 'management_digest_required' >&2
        exit 1
    }
    case "$2" in *[!0123456789abcdef]*) printf '%s\n' 'management_digest_invalid' >&2; exit 1;; esac
else
    [ "$#" -eq 1 ] || { printf '%s\n' 'input_name_required' >&2; exit 1; }
fi
umask 077
happy_private_tmp=$(mktemp /var/lib/happy/.private-input.XXXXXX)
happy_private_cleanup() { rm -f -- "$happy_private_tmp"; }
trap happy_private_cleanup 0
trap 'exit 1' HUP INT TERM
if [ "$limit" -gt 0 ]; then
    # Never truncate an oversized stream into an apparently valid input.
    # Happy and its health probe still check the actual TLS material.
    head -c "$((limit + 1))" > "$happy_private_tmp"
    size=$(wc -c < "$happy_private_tmp")
    [ "$size" -gt 0 ] && [ "$size" -le "$limit" ] || {
        printf '%s\n' 'management_input_size_invalid' >&2
        exit 1
    }
    # An early EOF need not make head fail. Require the complete host input.
    actual=$(sha256sum < "$happy_private_tmp")
    [ "${actual%% *}" = "$2" ] || {
        printf '%s\n' 'management_input_mismatch' >&2
        exit 1
    }
    chmod 0600 "$happy_private_tmp"
    # One exclusive link, never a replacement or a link into a directory.
    # The exit trap removes the temporary name before the launcher reads it.
    ln -T -- "$happy_private_tmp" "/var/lib/happy/$1" 2>/dev/null || {
        printf '%s\n' 'management_input_not_created' >&2
        exit 1
    }
    exit 0
fi
cat > "$happy_private_tmp"
chmod 0600 "$happy_private_tmp"
mv -fT -- "$happy_private_tmp" "/var/lib/happy/$1"
