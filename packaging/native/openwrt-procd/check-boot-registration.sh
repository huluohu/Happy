#!/bin/sh
# Explicit, read-only comparison with the approved installed init entry.
# After deliberate activation and boot registration, for split HTTPS only:
# sh ./check-boot-registration.sh --activated-split "$INIT_SHA256" \
#     "$ENABLED_CONFIG_SHA256" "$PORT" "$APP_UUID" "$FILES_UUID"
# Use independent pins for the approved package init and exact enabled
# /etc/config/happy bytes, never derive approval from the inspected files.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

refuse() { printf 'Happy boot registration check refused: %s\n' "$1" >&2; exit 1; }
mode=boot prior_pid= firmware=no
activated=no
legacy=no
if [ "${1:-}" = --manual-split ] || [ "${1:-}" = --activated-split ] || [ "${1:-}" = --maintenance-legacy ]; then
    activation=1 transport=https
    if [ "$1" = --manual-split ]; then
        [ "$#" -eq 9 ] || refuse 'expected --manual-split INIT_SHA256 ENABLED_SHA256 PORT APP_UUID FILES_UUID ELF_SHA256 OBSERVATION BINDING_SHA256'
        mode=manual
        elf_pin=$7 observation=$8 binding=$9 pid=
        for digest in "$elf_pin" "$binding"; do
            case "$digest" in *[!0-9a-f]*) refuse 'invalid manual SHA-256';; esac
            [ "${#digest}" -eq 64 ] || refuse 'invalid manual SHA-256'
        done
        number=${observation#*:}
        case "$number" in ''|0?*|*[!0-9]*) refuse 'invalid controller number';; esac
        [ "${#number}" -le 10 ] || refuse 'invalid controller number'
        case "$observation" in
            running:*) pid=$number; [ "$pid" -gt 1 ] && [ "$pid" -le 4194304 ] || refuse 'invalid PID';;
            stopped:*) [ "$number" -le 4294967295 ] || refuse 'invalid exit code';;
            *) refuse 'invalid manual observation';;
        esac
    elif [ "$1" = --activated-split ]; then
        [ "$#" -eq 6 ] || refuse 'expected --activated-split INIT_SHA256 CONFIG_SHA256 PORT APP_UUID FILES_UUID'
        activated=yes
    else
        [ "$#" -eq 6 ] || [ "$#" -eq 7 ] ||
            refuse 'expected --maintenance-legacy INIT_SHA256 DISABLED_SHA256 PORT https|HTTP_ORIGIN overlay|mounted [APP_UUID]'
        mode=maintenance legacy=yes activation=plan
    fi
    config_pin=$3 port=$4
    case "$config_pin" in *[!0-9a-f]*) refuse 'invalid approved config SHA-256';; esac
    [ "${#config_pin}" -eq 64 ] || refuse 'invalid approved config SHA-256'
    case "$port" in ''|0*|*[!0-9]*) refuse 'invalid port';; esac
    [ "${#port}" -le 5 ] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || refuse 'invalid port'
    # Compare exactly with the pinned reader's disabled-plan or enabled view.
    valid_role() {
        case "$1" in *[!0-9a-fA-F-]*) refuse 'invalid UUID';; esac
        [ "${#1}" -eq 36 ] || refuse 'invalid UUID'
    }
    if [ "$legacy" = yes ]; then
        case "$5" in
            https) ;;
            "http://127.0.0.1:$port") transport=http ;;
            *) refuse 'approve HTTPS or the exact original HTTP loopback origin' ;;
        esac
        case "$6:$#" in
            overlay:6) required='legacy overlay' ;;
            mounted:7)
                valid_role "$7"
                required=$(printf 'legacy mounted %s' "$7" | tr 'A-F' 'a-f') || refuse 'invalid UUID' ;;
            *) refuse 'keep original layout and supply UUID for mounted storage only' ;;
        esac
    else
        valid_role "$5"
        valid_role "$6"
        required=$(printf 'split %s %s' "$5" "$6" | tr 'A-F' 'a-f') || refuse 'invalid UUID'
    fi
    approved=$2
elif [ "${1:-}" = --after-sysupgrade-apk ]; then
    [ "$#" = 3 ] || refuse 'expected --after-sysupgrade-apk CONFIG_SHA256 FSTAB_SHA256'
    mode=removed firmware=yes
    config_pin=$2 fstab_pin=$3
    for digest in "$config_pin" "$fstab_pin"; do
        case "$digest" in *[!0-9a-f]*) refuse 'invalid saved configuration SHA-256';; esac
        [ "${#digest}" = 64 ] || refuse 'invalid saved configuration SHA-256'
    done
    [ "$config_pin" != "$fstab_pin" ] || refuse 'separate saved files required'
elif [ "${1:-}" = --after-removal-apk ]; then
    [ "$#" = 2 ] || refuse 'expected --after-removal-apk PRIOR_PID'
    prior_pid=$2 mode=removed
    case "$prior_pid" in ''|0*|*[!0-9]*) refuse 'invalid prior PID';; esac
    [ "${#prior_pid}" -le 7 ] && [ "$prior_pid" -gt 1 ] && [ "$prior_pid" -le 4194304 ] ||
        refuse 'invalid prior PID'
elif [ "${1:-}" = --after-removal ]; then
    [ "$#" -eq 1 ] || refuse 'expected --after-removal alone'
    mode=removed
else
    if [ "${1:-}" = --maintenance ]; then
        mode=maintenance
        shift
    fi
    [ "$#" -eq 1 ] || refuse 'expected [--maintenance] APPROVED_INIT_SHA256'
    approved=$1
fi
if [ "$mode" != removed ]; then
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

# Hold the approved bytes for the same committed/effective view used by
# happy.init. Do not run the installed service, or expose UCI diagnostics.
config_snapshot() (
    local usr=/usr config=/etc/config/happy helper=/usr/libexec/happy/openwrt-split-uci.uc
    local dir c h value view
    for dir in "$usr" "$usr/libexec" "$usr/libexec/happy" /etc/config; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
        value=$(stat -c "$fmt" "$dir") || exit 1
        case "$value" in 0:0:700:*|0:0:711:*|0:0:750:*|0:0:755:*) printf '%s\n' "$value";; *) exit 1;; esac
    done
    [ -f "$config" ] && [ ! -L "$config" ] && [ -f "$helper" ] && [ ! -L "$helper" ] || exit 1
    c=$(stat -c "$fmt" "$config") && h=$(stat -c "$fmt" "$helper") || exit 1
    case "$c" in 0:0:600:1:*|0:0:644:1:*) ;; *) exit 1;; esac
    case "$h" in 0:0:644:1:*) ;; *) exit 1;; esac
    [ "$(stat -c %s "$config")" -le 4096 ] && [ "$(stat -c %s "$helper")" -le 8192 ] || exit 1
    exec 3<"$config" 4<"$helper" || exit 1
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$c" ] &&
        [ "$(stat -Lc "$fmt" /proc/self/fd/4)" = "$h" ] || exit 1
    value=$(sha256sum /proc/self/fd/3) && [ "${value%% *}" = "$config_pin" ] || exit 1
    value=$(sha256sum /proc/self/fd/4) &&
        [ "${value%% *}" = 096d0a52cdcbd70367c2c94836b7b62a06ac563e13f9f427490fc2e337e0dcdc ] || exit 1
    view=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HAPPY_OPENWRT_REQUIRE_ENABLED="$activation" \
        HAPPY_OPENWRT_ENDPOINT="$port:$transport" /usr/bin/ucode - <&4 2>/dev/null) || exit 1
    value=$(sha256sum /proc/self/fd/3) && [ "${value%% *}" = "$config_pin" ] || exit 1
    [ "$view" = "$required" ] && [ "$(stat -c "$fmt" "$config")" = "$c" ] &&
        [ "$(stat -c "$fmt" "$helper")" = "$h" ] || exit 1
    printf '%s\n' "$c" "$h"
)

snapshot() {
    protected_dir /etc && protected_dir /etc/rc.d && protected_dir /etc/init.d || return 1
    unique_happy_aliases || return 1
    [ -f "$init" ] && [ ! -L "$init" ] || return 1
    r=$(stat -c "$fmt" "$init") || return 1
    case "$r" in 0:0:755:1:*|0:0:555:1:*) printf '%s\n' "$r";; *) return 1;; esac
    [ "$mode" != boot ] || { exact_alias "$start" && exact_alias "$stop"; }
}

# Two fresh ubus replies must match the *reviewed* dual-disk HTTPS
# captures byte for byte. The hash binds the label; it is not a signature.
manual_query() (
    local reply value
    reply=$(timeout -k 1 3 ubus call service list '{"name":"happy"}' && printf .) || exit 1
    [ "${#reply}" -le 32769 ] || exit 1
    value=$(printf 'happy-manual-split-v1\n%s\n%s\n%s' "$port" "$observation" "${reply%.}" | sha256sum) || exit 1
    [ "${value%% *}" = "$binding" ]
)

manual_process() (
    local exe=/usr/sbin/happy info value proc tick
    protected_dir /usr && protected_dir /usr/sbin || exit 1
    [ -f "$exe" ] && [ ! -L "$exe" ] || exit 1
    info=$(stat -c "$fmt" "$exe") || exit 1
    case "$info" in 0:0:755:1:*) ;; *) exit 1;; esac
    [ "$(stat -c %s "$exe")" -le 67108864 ] || exit 1
    exec 3<"$exe"
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$info" ] || exit 1
    value=$(timeout -k 1 8 sha256sum /proc/self/fd/3) || exit 1
    [ "${value%% *}" = "$elf_pin" ] && [ "$(stat -c "$fmt" "$exe")" = "$info" ] || exit 1
    printf '%s\n' "$info"
    [ -n "$pid" ] || exit 0
    proc=/proc/$pid
    [ "$(readlink "$proc/exe")" = "$exe" ] && [ "$(stat -Lc "$fmt" "$proc/exe")" = "$info" ] || exit 1
    # /proc/PID/stat field 22 is the process start time in ticks. Accept the
    # exact Happy comm only; do not guess offsets for arbitrary names.
    tick=$(awk -v pid="$pid" '
        $1 == pid && $2 == "(happy)" && $3 ~ /^[RSD]$/ && $22 ~ /^[0-9]+$/ { good++; print $22 }
        END { exit !(NR == 1 && good == 1) }
    ' "$proc/stat") || exit 1
    stat -c '%d:%i' "$proc" && printf '%s\n' "$tick"
)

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

prior_pid_clear() (
    local proc=/proc
    [ "$(id -u)" = 0 ] && [ "$(stat -f -c %T "$proc")" = proc ] &&
        [ -r "$proc/1/stat" ] && [ -x "$proc" ] || exit 1
    awk '$5=="/proc" {
        n++
        if (NF>=10 && $4=="/" && $(NF-2)=="proc" && $0 !~ /hidepid=/) ok++
    } END {exit !(n==1 && ok==1)}' "$proc/self/mountinfo" || exit 1
    absent "$proc/$prior_pid"
)

removed_apk() (
    local row status
    # A PID from before a firmware reboot has no meaning in this boot.
    if [ "$firmware" = yes ]; then
        [ "$(id -u)" = 0 ] || exit 1
    else
        prior_pid_clear || exit 1
    fi
    # apk list returns zero for an empty database too. Require the stock
    # 25.12.6 base-files and procd rows (both targets), newline and no warnings.
    row=$(timeout -k 1 5 apk --no-network --no-cache --no-logfile list --installed --manifest base-files happy procd 2>&1 &&
        printf .) || exit 1
    [ "$row" = 'base-files 1718~981c978eff
procd 2026.03.13~58eb263d-r1
.' ] || exit 1
    status=$(if timeout -k 1 5 apk --no-network --no-cache --no-logfile info --installed happy 2>&1; then
        printf present
    else
        printf 'exit:%s' "$?"
    fi)
    [ "$status" = exit:1 ] || exit 1
    [ "$firmware" = yes ] || prior_pid_clear || exit 1
    printf '%s\n' "$row"
)

# Original bytes only. No execution, libuci projection or mount access.
saved_config() (
    local dir=/etc/config file before size value
    protected_dir "$dir" || exit 1
    file=$dir/$1
    absent "$file.apk-new" && [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    before=$(stat -c "$fmt" "$file") || exit 1
    case "$before" in 0:0:600:1:*|0:0:644:1:*) ;; *) exit 1;; esac
    size=$(stat -c %s "$file") || exit 1
    [ "$size" -gt 0 ] && [ "$size" -le 1048576 ] || exit 1
    exec 3<"$file"
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] || exit 1
    value=$(sha256sum /proc/self/fd/3) && [ "${value%% *}" = "$2" ] &&
        [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] &&
        [ ! -L "$file" ] && [ "$(stat -c "$fmt" "$file")" = "$before" ] &&
        absent "$file.apk-new" || exit 1
    printf '%s\n' "$before"
)

removed_snapshot() {
    if [ -n "$prior_pid" ] || [ "$firmware" = yes ]; then removed_apk || return 1; fi
    local usr=/usr
    protected_dir /etc && protected_dir /etc/rc.d && protected_dir /etc/init.d || return 1
    protected_dir "$usr" && protected_dir "$usr/sbin" || return 1
    unique_happy_aliases && absent "$init" && absent "$usr/sbin/happy" || return 1
    if [ "$firmware" = yes ]; then
        saved_config happy "$config_pin" && saved_config fstab "$fstab_pin" || return 1
    fi
    # Package managers may remove now-empty helper directories. Never follow
    # a leftover link or infer absence through an untrusted parent.
    absent "$usr/libexec" && return 0
    protected_dir "$usr/libexec" || return 1
    absent "$usr/libexec/happy" && return 0
    protected_dir "$usr/libexec/happy" && absent "$usr/libexec/happy/openwrt-split-uci.uc"
}

if [ "$mode" = removed ]; then
    before=$(removed_snapshot) || refuse 'check remaining Happy entries, permissions and requested APK/PID observations'
    manager_clear && sleep 1 && manager_clear ||
        refuse 'cannot confirm removal of the Happy procd registration'
    after=$(removed_snapshot) && [ "$before" = "$after" ] ||
        refuse 'installation paths changed during observation'
    if [ "$firmware" = yes ]; then
        printf '%s\n' 'No Happy APK, standard startup entries or procd registration observed; saved Happy and fstab bytes match. Review trusted reinstallation; do not initialize. Effective settings, processes, disks, owner and TLS not verified.'
        exit 0
    fi
    if [ -n "$prior_pid" ]; then
        printf '%s\n' 'No Happy APK row, standard entry, procd registration or prior PID observed (other processes, database integrity and data not verified).'
        exit 0
    fi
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
if [ "$mode" = manual ]; then
    first=$(config_snapshot) && proc_before=$(manual_process) &&
        manual_query && sleep 1 && manual_query &&
        proc_after=$(manual_process) && [ "$proc_before" = "$proc_after" ] &&
        last=$(config_snapshot) && [ "$first" = "$last" ] ||
        refuse 'manual split observation unconfirmed; do not replay activation'
elif [ "$activated" = yes ]; then
    first=$(config_snapshot) && last=$(config_snapshot) && [ "$first" = "$last" ] ||
        refuse 'check approved enabled split HTTPS configuration and reader'
elif [ "$mode" = maintenance ]; then
    if [ "$legacy" = yes ]; then
        first=$(config_snapshot) || refuse 'check original disabled legacy configuration and reader'
    fi
    manager_clear && sleep 1 && manager_clear ||
        refuse 'cannot confirm removal of the Happy procd registration; do not replace the package'
    if [ "$legacy" = yes ]; then
        last=$(config_snapshot) && [ "$first" = "$last" ] ||
            refuse 'legacy restore changed during maintenance'
    fi
fi
after=$(snapshot) || refuse 'registration changed during observation'
[ "$before" = "$after" ] || refuse 'registration changed during observation'
if [ "$mode" = manual ]; then
    printf 'Enabled split HTTPS matches without boot aliases; procd reported %s (launch, readiness, mounts and process exit not verified).\n' "$observation"
elif [ "$legacy" = yes ]; then
    printf '%s\n' 'Approved disabled legacy config matches; no Happy boot aliases or procd entry observed (mount, TLS and process exit not verified).'
elif [ "$mode" = maintenance ]; then
    printf '%s\n' 'No standard Happy boot aliases or procd entry observed (registration only; process exit not verified).'
elif [ "$activated" = yes ]; then
    printf '%s\n' 'Happy boot aliases and enabled split HTTPS configuration match (mounts, process and actual boot not verified).'
else
    printf '%s\n' 'Happy boot aliases match the approved init (registration only).'
fi
