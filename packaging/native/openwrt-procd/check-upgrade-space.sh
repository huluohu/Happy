#!/bin/sh
# Read-only preflight for an already installed Happy APK on OpenWrt 25.12.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

refuse() { printf 'Happy APK space check refused: %s\n' "$1" >&2; exit 1; }

[ "$#" -eq 2 ] || refuse 'usage: check-upgrade-space.sh /absolute/package.apk APPROVED_SHA256'
[ "$(id -u)" = 0 ] || refuse 'run as the authorized OpenWrt administrator'
candidate=$1
approved=$2
case "$candidate" in /*.apk) ;; *) refuse 'provide an absolute APK path' ;; esac
case "$approved" in *[!0-9a-f]*) refuse 'invalid approved SHA-256' ;; esac
[ "${#approved}" -eq 64 ] || refuse 'invalid approved SHA-256'
# Check the entire pathname before opening it as root: an unchecked path
# could resolve through a writable directory or replace the final object.
canonical="$(readlink -f "$candidate")" || refuse 'cannot resolve the canonical APK path'
[ "$canonical" = "$candidate" ] || refuse 'use the canonical APK path without symlinks'
check_directory() {
	directory="$(stat -c '%u:%a:%F' "$1")" || refuse 'cannot read trusted directory ancestry'
	case "$directory" in 0:*:directory) ;; *) refuse 'APK requires trusted directory ancestry' ;; esac
	mode=${directory#0:}
	mode=${mode%:directory}
	case "$mode" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
		*) refuse 'invalid trusted directory ancestry mode' ;; esac
	[ "$((0$mode & 022))" -eq 0 ] || refuse 'APK requires trusted directory ancestry'
}
parent=/
check_directory "$parent"
remaining=${candidate#/}
while [ "${remaining#*/}" != "$remaining" ]; do
	parent=${parent%/}/${remaining%%/*}
	check_directory "$parent"
	remaining=${remaining#*/}
done
file_shape='%F:%u:%a:%h:%s:%d:%i'
shape="$(stat -c "$file_shape" "$candidate")" || refuse 'cannot inspect APK before opening'
case "$shape" in
	'regular file:0:400:1:'*|'regular file:0:440:1:'*|'regular file:0:444:1:'*|	'regular file:0:600:1:'*|'regular file:0:640:1:'*|'regular file:0:644:1:'*) ;;
	*) refuse 'APK must be an administrator-owned, non-writable-to-others regular file' ;;
esac
size=${shape#regular file:}
size=${size#*:*:*:}
size=${size%%:*}
case "$size" in ''|*[!0-9]*) refuse 'invalid APK file size' ;; esac
[ "$size" -gt 0 ] && [ "$size" -lt 83886080 ] || refuse 'invalid APK file size'
exec 3< "$candidate"
held=/proc/self/fd/3
[ "$(stat -Lc "$file_shape" "$held")" = "$shape" ] || refuse 'opened APK is not the inspected file'
check_digest() {
	digest="$(sha256sum "$held")" && [ "${digest%% *}" = "$approved" ]
}
check_digest || refuse 'APK does not match the independently approved SHA-256'

# Never feed unverified metadata into the space calculation.
apk_local() { apk --no-network --no-cache --no-logfile "$@"; }
apk_local verify "$held" >/dev/null 2>&1 || refuse 'APK not verified by the existing OpenWrt trust store'
arch="$(apk_local --print-arch)" || refuse 'cannot identify installed OpenWrt APK architecture'
case "$arch" in x86_64|aarch64_generic) ;; *) refuse 'OpenWrt APK architecture not supported' ;; esac
candidate_metadata="$(
	{ apk_local adbdump "$held" 2>/dev/null || printf '\nINVALID_APK_DUMP\n'; } |
	awk -v arch="$arch" '
		/^#%SCHEMA: 676[Bb]6370$/ { schema++ }
		/^info:$/ { section = 1; info++; next }
		/^paths: #[[:space:]]+[0-9]+ items?$/ { section = 0; paths++; next }
		/^INVALID_APK_DUMP$/ { invalid = 1 }
		section && /^  name:/ { names++; pkg = $2; name_fields = NF }
		section && /^  version:/ { versions++; version = $2; version_fields = NF }
		section && /^  arch:/ { arches++; actual = $2; arch_fields = NF }
		section && /^  installed-size:/ { sizes++; size = $2; size_fields = NF }
		END {
			if (schema != 1 || info != 1 || paths != 1 || invalid ||
			    names != 1 || versions != 1 || arches != 1 || sizes != 1 || name_fields != 2 ||
			    version_fields != 2 || version !~ /^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/ || length(version)>32 ||
			    arch_fields != 2 || size_fields != 2 ||
			    pkg != "happy" || actual != arch || size !~ /^[1-9][0-9]*$/ || size > 83886080)
				exit 1
			print version, size
		}
	'
)" || refuse 'unsupported signed Happy APK metadata'
candidate_version=${candidate_metadata%% *}
installed=${candidate_metadata#* }
check_digest && [ "$(stat -Lc "$file_shape" "$held")" = "$shape" ] || refuse 'APK changed during inspection'
for pkg in happy procd uci coreutils-stat; do
	apk_local info --installed "$pkg" >/dev/null 2>&1 ||
		refuse 'expected installed Happy and original dependencies; this is not a fresh-install check'
done

# A valid signature, ABI and available space do not make a package newer.
# Read the actual installed row (apk info -v need not include its version)
# and let apk compare versions using its own package ordering.
installed_version="$(
	{ apk_local list --installed happy 2>/dev/null || printf '\nINVALID_INSTALLED_HAPPY\n'; } |
	awk -v arch="$arch" '
		{
			rows++
			if ($1 !~ /^happy-[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/ ||
			    length($1)>38 || $2!=arch || $NF!="[installed]") exit 1
			v=substr($1,7)
		}
		END { if(rows!=1 || v=="") exit 1; print v }
	'
)" || refuse 'cannot identify one supported installed Happy APK version'
ordering="$(apk_local version --test "$installed_version" "$candidate_version")" ||
	refuse 'cannot compare installed and candidate Happy APK versions'
[ "$ordering" = '<' ] || refuse 'normal upgrade requires a strictly newer Happy APK'

safe_installed_happy_config() {
	# The conffile may survive APK upgrade. Match the native launcher's
	# custody contract before the operator takes the current service down.
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	case "$(stat -c '%u:%g:%a' "$1" 2>/dev/null)" in
		0:0:600|0:0:644) return 0 ;;
		*) return 1 ;;
	esac
}
safe_installed_happy_config /etc/config/happy || refuse 'installed Happy UCI is not safe for a managed upgrade'

# This workflow is qualified for one firmware filesystem. Do not estimate
# space for separate package destination mounts or other installations.
device="$(stat -Lc '%F:%d' /usr/sbin)" || refuse 'cannot identify the package filesystem'
case "$device" in directory:[0-9]*) ;; *) refuse 'cannot identify the package filesystem' ;; esac
# st_dev and statfs do not identify per-mount read-only bind flags.
# Inspect the effective mount for each canonical destination without writing
# a probe file. An unidentifiable/stacked mount is outside this preflight.
check_package_mount() {
	target="$(readlink -f "$1")" || refuse 'cannot resolve package destination mount'
	[ "$target" = "$1" ] || refuse 'package destination uses an unsupported symlink alias'
	case "$target" in
		/*) ;;
		*) refuse 'cannot resolve package destination mount' ;;
	esac
	case "$target" in
		*[!a-zA-Z0-9_./-]*) refuse 'unsupported package destination mount path' ;;
	esac
	if awk -v path="$target" -v subtree="${2:-0}" -v leaves="${3:-}" '
		BEGIN {
			depth = -1
			n = split(leaves, leaf, " ")
			for (j = 1; j <= n; j++) owned[path "/" leaf[j]] = 1
		}
		($5 in owned) || (subtree == 1 && index($5, path "/") == 1) { payload_mount = 1 }
		$5 == "/" || $5 == path || index(path, $5 "/") == 1 {
			if (seen[$5]++) ambiguous = 1
			if (length($5) <= depth) next
			depth = length($5)
			valid = 0
			for (i = 7; i <= NF; i++) {
				if ($i != "-") continue
				if (i + 3 != NF) break
				valid = 1
				opts = "," $6 ","
				super = "," $(i + 3) ","
				break
			}
		}
		END {
			if (payload_mount) exit 4
			if (ambiguous || !valid) exit 2
			if (opts ~ /,ro,/ || super ~ /,ro,/) exit 3
			if (opts !~ /,rw,/ || super !~ /,rw,/) exit 2
		}
	' /proc/self/mountinfo; then
		return 0
	else
		case "$?" in
			3) refuse 'package destination is on a read-only mount' ;;
			4) refuse 'package payload crosses an explicit mount' ;;
			*) refuse 'cannot determine a writable package destination mount' ;;
		esac
	fi
}
for dir in / /usr/sbin /usr/share/doc/happy /etc/config /etc/init.d /etc/apk /lib/apk /lib/apk/db /lib/apk/packages; do
	[ "$(stat -Lc '%F:%d' "$dir")" = "$device" ] ||
		refuse 'package paths are not on one supported firmware filesystem'
	# A direct file mount may prevent replacement even when writable.
	# Docs and the package database also have managed nested content.
	case "$dir" in
		/usr/share/doc/happy|/lib/apk/db) check_package_mount "$dir" 1 ;;
		/usr/sbin|/etc/config|/etc/init.d) check_package_mount "$dir" 0 happy ;;
		/etc/apk) check_package_mount "$dir" 0 world ;;
		/lib/apk/packages) check_package_mount "$dir" 0 'happy.conffiles happy.conffiles_static happy.list' ;;
		*) check_package_mount "$dir" ;;
	esac
done
available="$(stat -fLc '%a %S' /usr/sbin)" || refuse 'cannot read available package filesystem space'
# The new unpacked package must fit beside the old program. The reserve
# covers filesystem allocation, package bookkeeping and backup/config
# overhead for this bounded package, not a claim that upgrade will succeed.
report="$(printf '%s\n' "$available" | awk -v installed="$installed" '
	NR != 1 || NF != 2 || $1 !~ /^[0-9]+$/ || $2 !~ /^[1-9][0-9]*$/ { bad = 1 }
	{ free = $1 * $2; needed = installed + 8 * 1024 * 1024 }
	END {
		if (NR != 1 || bad || free < 0 || free > 9007199254740991) exit 2
		printf "available=%.0f bytes, required=%.0f bytes (includes 8 MiB reserve)", free, needed
		if (free < needed) exit 1
	}'
)" || refuse "${report:+insufficient available space: }${report:-invalid filesystem capacity reading}"
printf 'Happy APK space-only check passed: %s\n' "$report"
