#!/bin/sh
# Explicit, read-only comparison with the approved installed init entry.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

refuse() { printf 'Happy boot registration check refused: %s\n' "$1" >&2; exit 1; }
mode=boot
if [ "${1:-}" = --after-removal ]; then
    [ "$#" -eq 1 ] || refuse 'expected --after-removal alone'
    mode=removed
else
    if [ "${1:-}" = --maintenance ]; then
        mode=maintenance
        shift
    fi
    [ "$#" -eq 1 ] || refuse 'expected [--maintenance] APPROVED_INIT_SHA256'
    approved=$1
    case "$approved" in *[!0-9a-f]*) refuse 'invalid approved init SHA-256';; esac
    [ "${#approved}" -eq 64 ] || refuse 'invalid approved init SHA-256'
fi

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
    local rcdir=${start%/*} alias name priority target
    [ -r "$rcdir" ] && [ -x "$rcdir" ] || return 1
    # procd's rcS expands S* and K*, not just rc.common's two-position
    # disable pattern. Never execute an entry or follow foreign targets.
    for alias in "$rcdir"/[SK]*; do
        if [ "$mode" = boot ] && { [ "$alias" = "$start" ] || [ "$alias" = "$stop" ]; }; then
            continue
        fi
        name=${alias##*/}
        case "$name" in
            [SK]??happy) return 1 ;;
            [SK]*happy)
                priority=${name#?}
                case "${priority%happy}" in *[!0-9]*) ;; *) return 1 ;; esac ;;
        esac
        # The name need not mention Happy. Include literal dangling links
        # to the standard init path, even when the init has been removed.
        if [ -L "$alias" ]; then
            target=$(readlink "$alias") || return 1
            case "$target" in ../init.d/happy|"$init") return 1 ;; esac
        fi
    done
}

snapshot() {
    protected_dir /etc && protected_dir /etc/rc.d && protected_dir /etc/init.d || return 1
    unique_happy_aliases || return 1
    [ -f "$init" ] && [ ! -L "$init" ] || return 1
    r=$(stat -c "$fmt" "$init") || return 1
    case "$r" in 0:0:755:1:*|0:0:555:1:*) printf '%s\n' "$r";; *) return 1;; esac
    [ "$mode" = maintenance ] || { exact_alias "$start" && exact_alias "$stop"; }
}

manager_clear() {
    # Failure to query is not evidence of an absent service. Even a stopped
    # but still registered instance is outside this maintenance profile.
    local reply
    reply=$(timeout -k 1 3 ubus call service list '{"name":"happy"}') || return 1
    [ "$(printf '%s' "$reply" | tr -d ' \t\n\r')" = '{}' ]
}

absent() {
    [ ! -e "$1" ] && [ ! -L "$1" ]
}

removed_snapshot() {
    local usr=/usr
    protected_dir /etc && protected_dir /etc/rc.d && protected_dir /etc/init.d || return 1
    protected_dir "$usr" && protected_dir "$usr/sbin" || return 1
    unique_happy_aliases && absent "$init" && absent "$usr/sbin/happy" || return 1
    # Package managers may remove now-empty helper directories. Never follow
    # a leftover link or infer absence through an untrusted parent.
    absent "$usr/libexec" && return 0
    protected_dir "$usr/libexec" || return 1
    absent "$usr/libexec/happy" && return 0
    protected_dir "$usr/libexec/happy" && absent "$usr/libexec/happy/openwrt-split-uci.uc"
}

if [ "$mode" = removed ]; then
    before=$(removed_snapshot) || refuse 'check remaining Happy entry points, boot aliases and protected directories'
    manager_clear && sleep 1 && manager_clear ||
        refuse 'cannot confirm removal of the Happy procd registration'
    after=$(removed_snapshot) && [ "$before" = "$after" ] ||
        refuse 'installation paths changed during observation'
    printf '%s\n' 'No standard Happy startup files, boot aliases or procd entry observed (package database and process exit not verified).'
    exit 0
fi

before=$(snapshot) || refuse "check protected init and boot aliases for $mode mode"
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
if [ "$mode" = maintenance ]; then
    manager_clear && sleep 1 && manager_clear ||
        refuse 'cannot confirm removal of the Happy procd registration; do not replace the package'
fi
after=$(snapshot) || refuse 'registration changed during observation'
[ "$before" = "$after" ] || refuse 'registration changed during observation'
if [ "$mode" = maintenance ]; then
    printf '%s\n' 'No standard Happy boot aliases or procd entry observed (registration only; process exit not verified).'
else
    printf '%s\n' 'Happy boot aliases match the approved init (registration only).'
fi
