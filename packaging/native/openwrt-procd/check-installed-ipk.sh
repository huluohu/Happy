#!/bin/sh
# Compare the stock root opkg database and immutable Happy files, not user data.
# Even "opkg status" creates a lock and scratch directory. Do not run it here.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
base=/

refuse() { printf 'Happy installed IPK check refused: %s\n' "$1" >&2; exit 1; }
[ "$#" -eq 6 ] || refuse 'expected TARGET VERSION ELF_SHA256 INIT_SHA256 READER_SHA256 MANIFEST_SHA256'
[ "$(id -u)" = 0 ] || refuse 'run as the authorized administrator'
target=$1
version=$2
shift 2
case "$target" in
    linux-amd64) board=x86/64; arch=x86_64; machine=x86_64 ;;
    linux-arm64) board=armsr/armv8; arch=aarch64_generic; machine=aarch64 ;;
    *) refuse 'unsupported target' ;;
esac
case "$version" in ''|*[!0-9.r-]*) refuse 'invalid version' ;; esac
printf '%s\n' "$version" | awk -F '[.r-]' '
    NF!=5 || $4!="" || $0!~/^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/ {exit 1}
    {for (i=1;i<=5;i++) if (length($i)>6 || $i~/^0[0-9]/) exit 1}
' || refuse 'invalid version'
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

fmt='%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
inspect() (
    file="$base$1"
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    before=$(stat -c "$fmt" "$file") || exit 1
    case "$before" in "0:0:$2:1:"*) ;; *) exit 1 ;; esac
    bytes=${before##*:}
    [ "$bytes" -gt 0 ] && [ "$bytes" -le "$3" ] || exit 1
    exec 3<"$file"
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] || exit 1
    case "$1" in
        etc/openwrt_release) release <&3 || exit 1 ;;
        etc/opkg.conf) root_config <&3 || exit 1 ;;
        usr/lib/opkg/status) installed <&3 || exit 1 ;;
        bin/opkg) [ -x "$file" ] || exit 1 ;;
        *)
            hash=$(sha256sum <&3) || exit 1
            [ "${hash%% *}" = "$4" ] || exit 1 ;;
    esac
    [ "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before" ] &&
        [ ! -L "$file" ] && [ "$(stat -c "$fmt" "$file")" = "$before" ] || exit 1
    printf '%s\n' "$before"
)

idle() {
    [ -d "${base}var/lock" ] && [ -x "${base}var/lock" ] &&
        [ ! -e "${base}var/lock/opkg.lock" ] && [ ! -L "${base}var/lock/opkg.lock" ]
}

snapshot() (
    idle && [ "$(uname -m)" = "$machine" ] || exit 1
    for d in '' bin etc etc/init.d usr usr/sbin usr/lib usr/lib/opkg usr/libexec usr/libexec/happy \
             usr/share usr/share/doc usr/share/doc/happy; do
        [ -d "$base$d" ] && [ ! -L "$base$d" ] || exit 1
        row=$(stat -c "$fmt" "$base$d") || exit 1
        case "$row" in 0:0:755:*|0:0:555:*|0:0:700:*) printf '%s\n' "$row" ;; *) exit 1 ;; esac
    done
    inspect etc/openwrt_release 644 4096 || exit 1
    inspect bin/opkg 755 4194304 || exit 1
    inspect etc/opkg.conf 644 65536 || exit 1
    inspect usr/lib/opkg/status 644 16777216 || exit 1
    inspect usr/sbin/happy 755 67108864 "$1" || exit 1
    inspect etc/init.d/happy 755 16384 "$2" || exit 1
    inspect usr/libexec/happy/openwrt-split-uci.uc 644 8192 "$3" || exit 1
    inspect usr/share/doc/happy/manifest.json 644 4096 "$4" || exit 1
    reply=$(timeout -k 1 3 ubus call service list '{"name":"happy"}') || exit 1
    [ "$(printf '%s' "$reply" | tr -d ' \t\r\n')" = '{}' ] && idle
)

first=$(snapshot "$@") || refuse 'check firmware, installed opkg state, maintenance and approved files'
sleep 1 || refuse 'observation interrupted'
last=$(snapshot "$@") && [ "$first" = "$last" ] || refuse 'installation changed or unavailable'
printf 'OpenWrt 24.10.8 %s happy %s: opkg record and four files match; no process exit or rollback authorization implied.\n' "$arch" "$version"
