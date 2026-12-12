#!/bin/sh
# Explicit, read-only comparison with the approved installed init entry.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

refuse() { printf 'Happy boot registration check refused: %s\n' "$1" >&2; exit 1; }
[ "$#" -eq 1 ] || refuse 'expected the approved init SHA-256 as the only argument'
approved=$1
case "$approved" in *[!0-9a-f]*) refuse 'invalid approved init SHA-256';; esac
[ "${#approved}" -eq 64 ] || refuse 'invalid approved init SHA-256'

start=/etc/rc.d/S95happy
stop=/etc/rc.d/K10happy
init=/etc/init.d/happy
fmt='%u:%g:%a:%h:%d:%i:%s:%Y:%Z'

protected_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    r=$(stat -c "$fmt" "$1") || return 1
    case "$r" in 0:0:755:*|0:0:555:*) printf '%s\n' "$r";; *) return 1;; esac
}

exact_alias() {
    [ -L "$1" ] || return 1
    r=$(stat -c "$fmt" "$1") || return 1
    case "$r" in 0:0:*:1:*) ;; *) return 1;; esac
    # Preserve readlink's newline in the comparison: command substitution alone
    # would strip even a malicious newline in the literal link target.
    actual=$(readlink "$1" && printf '.') || return 1
    [ "$actual" = "$(printf '../init.d/happy\n.')" ] || return 1
    printf '%s\n' "$r"
}

unique_happy_aliases() {
    local rcdir=${start%/*} alias
    [ -r "$rcdir" ] && [ -x "$rcdir" ] || return 1
    # Match rc.common's Happy alias family, including dangling aliases.
    for alias in "$rcdir"/[SK]??happy; do
        [ "$alias" = "$start" ] || [ "$alias" = "$stop" ] || {
            [ ! -e "$alias" ] && [ ! -L "$alias" ] || return 1
        }
    done
}

snapshot() {
    protected_dir /etc && protected_dir /etc/rc.d && protected_dir /etc/init.d || return 1
    unique_happy_aliases || return 1
    [ -f "$init" ] && [ ! -L "$init" ] || return 1
    r=$(stat -c "$fmt" "$init") || return 1
    case "$r" in 0:0:755:1:*|0:0:555:1:*) printf '%s\n' "$r";; *) return 1;; esac
    exact_alias "$start" && exact_alias "$stop"
}

before=$(snapshot) || refuse 'canonical init or exact S95/K10 aliases not protected'
approved_target_stamp=$(printf '%s\n' "$before" | sed -n '4p')
hash=$(
    opened=$(stat -Lc "$fmt" /proc/self/fd/3) || exit 1
    named=$(stat -c "$fmt" "$init") || exit 1
    [ "$opened" = "$named" ] && [ "$opened" = "$approved_target_stamp" ] || exit 1
    value=$(sha256sum <&3) || exit 1
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$opened" ] || exit 1
    printf '%s\n' "${value%% *}"
) 3<"$init" || refuse 'cannot pin or hash canonical init'
[ "$hash" = "$approved" ] || refuse 'canonical init differs from approved package'
after=$(snapshot) || refuse 'registration changed during observation'
[ "$before" = "$after" ] || refuse 'registration changed during observation'
printf '%s\n' 'Happy boot aliases match the approved init (registration only).'
