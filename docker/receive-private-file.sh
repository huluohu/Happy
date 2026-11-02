#!/bin/sh
# Invoked explicitly through a one-off nonroot container; stdin is private.
set -eu
[ "$#" -eq 1 ] || { printf '%s\n' 'input_name_required' >&2; exit 1; }
case "$1" in owner-input.json|password-policy.json) ;; *) printf '%s\n' 'input_name_denied' >&2; exit 1;; esac
umask 077
happy_private_tmp=$(mktemp /var/lib/happy/.private-input.XXXXXX)
happy_private_cleanup() { rm -f -- "$happy_private_tmp"; }
trap happy_private_cleanup 0
trap 'exit 1' HUP INT TERM
cat > "$happy_private_tmp"
chmod 0600 "$happy_private_tmp"
mv -fT -- "$happy_private_tmp" "/var/lib/happy/$1"
