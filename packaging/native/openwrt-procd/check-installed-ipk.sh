#!/bin/sh
# Compare the stock root opkg database and immutable Happy files, not user data.
# Even "opkg status" creates a lock and scratch directory. Do not run it here.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
base=/

refuse() { printf 'Happy installed IPK check refused: %s\n' "$1" >&2; exit 1; }
uuid() {
    case "$1" in 00000000-0000-0000-0000-000000000000|*[!0-9a-fA-F-]*) return 1 ;; esac
    printf '%s\n' "$1" | awk -F- '
        NF==5 && length($1)==8 && length($2)==4 && length($3)==4 && length($4)==4 && length($5)==12 {
            print tolower($0); ok=1
        }
        END {exit !(NR==1 && ok)}'
}
plan= firmware=no
if [ "${1:-}" = --after-sysupgrade-ipk ]; then
    [ "$#" = 4 ] || refuse 'expected --after-sysupgrade-ipk TARGET SAVED_HAPPY_SHA256 SAVED_FSTAB_SHA256'
    firmware=yes
    [ "$3" != "$4" ] || refuse 'separate saved approvals required'
    shift
elif [ "$#" = 10 ] || [ "$#" = 11 ]; then
    [ "$7" = --disabled-https ] || refuse 'expected --disabled-https after the package approvals'
    config_pin=$8
    port=$9
    case "$config_pin" in *[!0-9a-f]*) refuse 'invalid disabled copy digest' ;; esac
    case "$port" in ''|0*|*[!0-9]*) refuse 'invalid port' ;; esac
    [ "${#config_pin}" = 64 ] && [ "${#port}" -le 5 ] &&
        [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || refuse 'invalid disabled HTTPS approvals'
    if [ "$#" = 11 ]; then
        app=$(uuid "${10}") && files=$(uuid "${11}") && [ "$app" != "$files" ] ||
            refuse 'expected distinct application and user-files UUIDs'
        plan="split $app $files"
    elif [ "${10}" = overlay ]; then
        plan='legacy overlay'
    else
        app=$(uuid "${10}") || refuse 'expected overlay or original application UUID'
        plan="legacy mounted $app"
    fi
    set -- "$1" "$2" "$3" "$4" "$5" "$6"
fi
[ "$firmware" = yes ] || [ "$#" -eq 6 ] || refuse 'expected TARGET VERSION ELF_SHA256 INIT_SHA256 READER_SHA256 MANIFEST_SHA256'
[ "$(id -u)" = 0 ] || refuse 'run as the authorized administrator'
target=$1
shift
version=
if [ "$firmware" = no ]; then
    version=$1
    shift
fi
case "$target" in
    linux-amd64) board=x86/64; arch=x86_64; machine=x86_64 ;;
    linux-arm64) board=armsr/armv8; arch=aarch64_generic; machine=aarch64 ;;
    *) refuse 'unsupported target' ;;
esac
if [ "$firmware" = no ]; then
    case "$version" in ''|*[!0-9.r-]*) refuse 'invalid version' ;; esac
    printf '%s\n' "$version" | awk -F '[.r-]' '
        NF!=5 || $4!="" || $0!~/^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/ {exit 1}
        {for (i=1;i<=5;i++) if (length($i)>6 || $i~/^0[0-9]/) exit 1}
    ' || refuse 'invalid version'
fi
for pin do
    case "$pin" in *[!0-9a-f]*) refuse 'invalid file approval' ;; esac
    [ "${#pin}" -eq 64 ] || refuse 'invalid file approval'
done

release() {
    awk -v b="$board" -v a="$arch" -v q="'" '
        BEGIN {
            r[1]="DISTRIB_ID=" q "OpenWrt" q
            r[2]="DISTRIB_RELEASE=" q "24.10.8" q
            r[3]="DISTRIB_REVISION=" q "r29233-443ec4032a" q
            r[4]="DISTRIB_TARGET=" q b q
            r[5]="DISTRIB_ARCH=" q a q
            r[6]="DISTRIB_DESCRIPTION=" q "OpenWrt 24.10.8 r29233-443ec4032a" q
            r[7]="DISTRIB_TAINTS=" q q
        }
        NR>8 || $0!=r[NR] {bad=1}
        END {exit (bad || NR<7)}'
}

root_config() {
    awk '
        $0=="dest root /" {root++; next}
        $0=="option check_signature" {trust++; next}
        $0=="dest ram /tmp" || $0=="lists_dir ext /var/opkg-lists" || $0=="option overlay_root /overlay" {next}
        NF && $1!~/^#/ {bad=1}
        END {exit (bad || root!=1 || trust!=1)}'
}

# The two stock 24.10.8 target manifests agree on these three anchors.
# Require complete stanzas, including for unrelated packages. In particular,
# a residual config-files or partially removed happy record is NOT absence.
stock_without_happy() {
    awk -v arch="$arch" '
        BEGIN {
            pin["opkg"]="2024.10.16~38eccbb1-r1"
            pin["base-files"]="1674~443ec4032a"
            pin["procd"]="2026.03.14~c59f2d80-r1"
        }
        /^$/ {
            if (p!="" && (v!=1 || a!=1 || s!=1)) bad=1
            p=""; v=a=s=0; next
        }
        p=="" {
            if ($0!~/^Package: [A-Za-z0-9+._-]+$/) bad=1
            p=tolower($2)
            if (p=="happy" || seen[p]++ || (p in pin && p!=$2)) bad=1
            next
        }
        {
            key=tolower($0)
            if (key~/^[[:space:]]*package[[:space:]]*:/) bad=1
            if (key~/^[[:space:]]*version[[:space:]]*:/) {
                if ($0!~/^Version: [^[:space:]]+$/ || (p in pin && $2!=pin[p])) bad=1
                v++
            }
            if (key~/^[[:space:]]*architecture[[:space:]]*:/) {
                if ($0!="Architecture: " arch && (p in pin || $0!="Architecture: all")) bad=1
                a++
            }
            if (key~/^[[:space:]]*status[[:space:]]*:/) {
                if ($0!~/^Status: install (user|ok|hold) installed$/ || (p in pin && $3=="hold")) bad=1
                s++
            }
        }
        END {
            for (k in pin) if (seen[k]!=1) bad=1
            exit (bad || p!="")
        }'
}

installed() {
    awk -v ver="$version" -v arch="$arch" '
        /^$/ {p=""; next}
        tolower($0)~/^[[:space:]]*package[[:space:]]*:/ {
            if (p!="" || $0!~/^Package: [^[:space:]]+$/) bad=1
            p=$2
            if ((tolower(p)=="happy" || tolower(p)=="opkg") && p!=tolower(p)) bad=1
            if (p=="happy" || p=="opkg") seen[p]++
            next
        }
        p=="happy" || p=="opkg" {
            key=tolower($0)
            if (key~/^[[:space:]]*version[[:space:]]*:/) {
                if ($0!~/^Version: [^[:space:]]+$/ || (p=="happy" && $2!=ver)) bad=1
                v[p]++
            }
            if (key~/^[[:space:]]*architecture[[:space:]]*:/) {
                if ($0!="Architecture: " arch) bad=1
                a[p]++
            }
            if (key~/^[[:space:]]*status[[:space:]]*:/) {
                if ($0!~/^Status: install (user|ok) installed$/) bad=1
                s[p]++
            }
        }
        END {
            if (bad || seen["happy"]!=1 || seen["opkg"]!=1) exit 1
            for (p in seen) if (v[p]!=1 || a[p]!=1 || s[p]!=1) exit 1
        }'
}

# An independently approved digest can still belong to the other target.
# Compare ELF64 little-endian identification and ET_EXEC/e_machine/e_version
# on the held file. Keep binary bytes out of shell variables and leave the
# descriptor offset untouched for the separate full-file approval below.
elf_target() (
    case "$target" in
        linux-amd64) em='\0076' ;;
        linux-arm64) em='\0267' ;;
        *) exit 1 ;;
    esac
    expected=$(printf '\177ELF\002\001\001\002\000%b\000\001\000\000\000' "$em" | sha256sum) || exit 1
    actual=$({
        dd if=/proc/self/fd/3 bs=1 count=7 2>/dev/null || printf 'read failed'
        dd if=/proc/self/fd/3 bs=1 skip=16 count=8 2>/dev/null || printf 'read failed'
    } | sha256sum) || exit 1
    [ "$actual" = "$expected" ]
)

fmt='%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
inspect() (
    file="$base$1"
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    before=$(stat -c "$fmt" "$file") || exit 1
    case "$before" in
        "0:0:$2:1:"*) ;;
        0:0:600:1:*) case "$1" in etc/config/happy|etc/config/fstab) ;; *) exit 1 ;; esac ;;
        *) exit 1 ;;
    esac
    bytes=${before##*:}
    [ "$bytes" -gt 0 ] && [ "$bytes" -le "$3" ] || exit 1
    exec 3<"$file"
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] || exit 1
    if [ "$firmware" = yes ]; then
        stamp=$(sha256sum /proc/self/fd/3) || exit 1
        case "$1" in
            etc/openwrt_release|etc/opkg.conf|usr/lib/opkg/status)
                clean=$(tr -d '\000\r' < /proc/self/fd/3 | sha256sum) || exit 1
                [ "${stamp%% *}" = "${clean%% *}" ] || exit 1 ;;
        esac
    fi
    if [ "$1" = usr/sbin/happy ]; then
        [ "$bytes" -ge 64 ] && elf_target || exit 1
    fi
    case "$1" in
        etc/openwrt_release) release <&3 || exit 1 ;;
        etc/opkg.conf) root_config <&3 || exit 1 ;;
        usr/lib/opkg/status)
            if [ "$firmware" = yes ]; then stock_without_happy <&3 || exit 1
            else installed <&3 || exit 1; fi ;;
        bin/opkg) [ -x "$file" ] || exit 1 ;;
        *)
            hash=$(sha256sum <&3) || exit 1
            [ "${hash%% *}" = "$4" ] || exit 1 ;;
    esac
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] &&
        [ ! -L "$file" ] && [ "$(stat -c "$fmt" "$file")" = "$before" ] || exit 1
    if [ "$firmware" = yes ]; then
        again=$(sha256sum /proc/self/fd/3) && [ "$again" = "$stamp" ] || exit 1
        printf '%s\n' "$stamp"
    fi
    printf '%s\n' "$before"
)

# Only the separately approved committed copy and this exact plan-aware
# reader may participate. Never evaluate paths, config or shell from a receipt.
disabled_view() (
    helper="${base}usr/libexec/happy/openwrt-split-uci.uc"
    config="${base}etc/config/happy"
    [ -d "${base}etc/config" ] && [ ! -L "${base}etc/config" ] || exit 1
    case "$(stat -c "$fmt" "${base}etc/config")" in 0:0:755:*|0:0:750:*|0:0:700:*) ;; *) exit 1 ;; esac
    for file in "$config" "$helper"; do
        [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    done
    c=$(stat -c "$fmt" "$config") && h=$(stat -c "$fmt" "$helper") || exit 1
    case "$c" in 0:0:600:1:*|0:0:644:1:*) ;; *) exit 1 ;; esac
    case "$h" in 0:0:644:1:*) ;; *) exit 1 ;; esac
    [ "${c##*:}" -gt 0 ] && [ "${c##*:}" -le 1024 ] && [ "${h##*:}" -le 8192 ] || exit 1
    exec 3<"$config" 4<"$helper"
    stable() {
        # Stock opkg preserves the local conffile and parks a differing
        # candidate alongside it. Do not inspect or dismiss that conflict.
        if ! absent "$config-opkg" || ! absent "${base}etc/init.d/happy-opkg"; then
            printf '%s\n' 'Unresolved Happy opkg conflict; keep the service disabled.' >&2
            return 1
        fi
        [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$c" ] && [ "$(stat -Lc "$fmt" /proc/self/fd/4)" = "$h" ] &&
            [ "$(stat -c "$fmt" "$config")" = "$c" ] && [ "$(stat -c "$fmt" "$helper")" = "$h" ]
    }
    stable || exit 1
    data=$(sha256sum /proc/self/fd/3) && code=$(sha256sum /proc/self/fd/4) || exit 1
    [ "${data%% *}" = "$config_pin" ] && [ "${code%% *}" = "$1" ] &&
        [ "$1" = 096d0a52cdcbd70367c2c94836b7b62a06ac563e13f9f427490fc2e337e0dcdc ] || exit 1
    view=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HAPPY_OPENWRT_REQUIRE_ENABLED=plan \
        HAPPY_OPENWRT_ENDPOINT="$port:https" /usr/bin/ucode - <&4 2>/dev/null) || exit 1
    [ "$view" = "$plan" ] && stable || exit 1
    printf '%s\n' "$c" "$h"
)

idle() {
    [ -d "${base}var/lock" ] && [ -x "${base}var/lock" ] &&
        [ ! -e "${base}var/lock/opkg.lock" ] && [ ! -L "${base}var/lock/opkg.lock" ]
}

absent() {
    [ ! -e "$1" ] && [ ! -L "$1" ]
}

# Empty parents may not exist after a firmware replacement. Do not follow
# a link to another tree or infer absence through an inaccessible parent.
missing_file() (
    path=$base
    for part do
        path=$path$part
        absent "$path" && exit 0
        [ ! -L "$path" ] && [ -d "$path" ] || exit 1
        row=$(stat -c "$fmt" "$path") || exit 1
        case "$row" in 0:0:755:*|0:0:555:*|0:0:700:*) printf '%s\n' "$row" ;; *) exit 1 ;; esac
        path=$path/
    done
    exit 1
)

snapshot() (
    idle && [ "$(uname -m)" = "$machine" ] || exit 1
    dirs='usr/libexec usr/libexec/happy usr/share usr/share/doc usr/share/doc/happy'
    if [ "$firmware" = yes ]; then dirs='etc/config usr/lib/opkg/info'; fi
    for d in '' bin etc etc/init.d usr usr/sbin usr/lib usr/lib/opkg $dirs; do
        [ -d "$base$d" ] && [ ! -L "$base$d" ] || exit 1
        row=$(stat -c "$fmt" "$base$d") || exit 1
        case "$row" in 0:0:755:*|0:0:555:*|0:0:700:*) printf '%s\n' "$row" ;; *) exit 1 ;; esac
    done
    inspect etc/openwrt_release 644 4096 || exit 1
    inspect bin/opkg 755 4194304 || exit 1
    inspect etc/opkg.conf 644 65536 || exit 1
    inspect usr/lib/opkg/status 644 16777216 || exit 1
    if [ "$firmware" = yes ]; then
        absent "${base}usr/sbin/happy" && absent "${base}etc/init.d/happy" &&
            missing_file usr libexec happy openwrt-split-uci.uc &&
            missing_file usr share doc happy manifest.json || exit 1
        for f in "${base}usr/lib/opkg/info/happy".* "${base}etc/config/happy"[-.]* "${base}etc/config/fstab"[-.]*; do
            absent "$f" || exit 1
        done
        inspect etc/config/happy 644 1048576 "$1" && inspect etc/config/fstab 644 1048576 "$2" &&
            idle || exit 1
        exit 0
    fi
    inspect usr/sbin/happy 755 67108864 "$1" || exit 1
    inspect etc/init.d/happy 755 22528 "$2" || exit 1
    inspect usr/libexec/happy/openwrt-split-uci.uc 644 8192 "$3" || exit 1
    inspect usr/share/doc/happy/manifest.json 644 4096 "$4" || exit 1
    if [ -n "$plan" ]; then disabled_view "$3" || exit 1; fi
    idle
)

clear_registration() (
    idle || exit 1
    reply=$(timeout -k 1 3 ubus call service list '{"name":"happy"}') || exit 1
    [ "$(printf '%s' "$reply" | tr -d ' \t\r\n')" = '{}' ] && idle
)

first=$(snapshot "$@") && clear_registration || refuse 'check firmware, installed opkg state, maintenance and approved files'
sleep 1 || refuse 'observation interrupted'
last=$(snapshot "$@") && [ "$first" = "$last" ] && clear_registration ||
    refuse 'installation changed or unavailable'
# The last procd query may have waited while the package or disabled
# configuration changed. Do not report its pre-query state as current.
final=$(snapshot "$@") && [ "$first" = "$final" ] || refuse 'installation changed during final observation'
if [ "$firmware" = yes ]; then
    printf 'OpenWrt 24.10.8 %s: No Happy IPK record, standard package files or procd registration observed; saved Happy and fstab bytes match. Check boot aliases separately; do not initialize. No disk, account, TLS, process or reinstallation approval implied.\n' "$arch"
    exit 0
fi
if [ -n "$plan" ]; then
    printf '%s\n' 'Approved disabled HTTPS copy and UCI layout match; no disk, TLS or state compatibility check.'
fi
printf 'OpenWrt 24.10.8 %s happy %s: opkg record and four files match; no process exit or rollback authorization implied.\n' "$arch" "$version"
