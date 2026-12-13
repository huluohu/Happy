#!/bin/sh
# Read-only.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

check_mode=first-install
refuse() { printf 'Happy %s check refused: %s\n' "$check_mode" "$1" >&2; exit 1; }

valid_uuid() {
	case "$1" in 00000000-0000-0000-0000-000000000000|*[!0-9a-fA-F-]*) return 1 ;; esac
	printf '%s\n' "$1" | awk -F- 'NF==5 && length($1)==8 && length($2)==4 && length($3)==4 && length($4)==4 && length($5)==12 { ok=1 } END{exit !(NR==1 && ok)}'
}

mount_record() {
	awk -v path="$2" '
		function rw(x){return x ~ /(^|,)rw(,|$)/ && x !~ /(^|,)ro(,|$)/}
		$5 == path {
			n++
			for(i=7;i<=NF && $i!="-";i++) {}
			if(i+3==NF && $1 ~ /^[1-9][0-9]*$/ && $3 ~ /^[0-9]+:[0-9]+$/ && $4=="/" && $(i+1)=="ext4" &&
			   rw($6) && rw($(i+3)) && $(i+2) ~ /^\/dev\/[A-Za-z0-9][A-Za-z0-9._-]*$/){
				ok++; device=$3; source=$(i+2); mount_id=$1
			}
		}
		index($5,path "/")==1 { nested++ }
		END {if(n!=1 || ok!=1 || nested)exit 1; print device, source, mount_id}
	' "$1"
}

check_block() {
	row=$1; expected=$2; source=${row#* }; device=${row%% *}
	[ -b "$source" ] && [ ! -L "$source" ] || return 1
	local before after devhex
	before=$(stat -c '%t:%T:%d:%i' "$source") || return 1
	case "$before" in *:*:*:*) ;; *) return 1 ;; esac
	devhex=${before%:*:*}
	major=${devhex%:*}; minor=${devhex#*:}
	[ "$devhex" = "$major:$minor" ] || return 1
	case "$major:$minor" in :*|*:|*[!a-fA-F0-9:]*) return 1 ;; esac
	[ "${#major}" -le 8 ] && [ "${#minor}" -le 8 ] || return 1
	[ "$(printf '%d:%d' "0x$major" "0x$minor")" = "$device" ] || return 1
	info=$(/sbin/block info "$source") || return 1
	printf '%s\n' "$info" | awk -v dev="$source" -v uuid="$expected" '
		$1 == dev ":" && tolower($2) == "uuid=\"" tolower(uuid) "\"" && $NF == "TYPE=\"ext4\"" {ok=1}
		END{exit !(NR==1 && ok)}' || return 1
	[ -b "$source" ] && [ ! -L "$source" ] || return 1
	after=$(stat -c '%t:%T:%d:%i' "$source") || return 1
	[ "$before" = "$after" ] || return 1
	printf '%s\n' "$before"
}

account_custody() {
	userid=$1; groupid=$2
	case "$userid:$groupid" in 0:*|*:0|:*|*:) return 1 ;; esac
	awk -F: -v uid="$userid" -v gid="$groupid" '
		$3 ~ /^[0-9]+$/ && $3+0 == uid+0 { uids++ }
		$4 ~ /^[0-9]+$/ && $4+0 == gid+0 { gids++ }
		$1 == "happy" {
			names++
			if (NF==7 && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ &&
			    $3+0 == uid+0 && $4+0 == gid+0 && $7=="/bin/false") good++
		}
		END {exit !(names==1 && good==1 && uids==1 && gids==1)}
	' "$3" || return 1
	awk -F: -v gid="$groupid" '
		# The stock manager initgroups() applies supplemental memberships.
		$1 != "happy" && NF==4 && ("," $4 ",") ~ /,happy,/ { extras++ }
		$3 ~ /^[0-9]+$/ && $3+0 == gid+0 { gids++ }
		$1 == "happy" {
			names++
			if (NF==4 && $3 ~ /^[0-9]+$/ && $3+0 == gid+0 && ($4=="" || $4=="happy")) good++
		}
		END {exit !(names==1 && good==1 && gids==1 && !extras)}
	' "$4" || return 1
	awk -F: '
		$1=="happy" {names++; if($2 ~ /^[!*]/) locked++}
		END{exit !(names==1 && locked==1)}
	' "$5"
}

parse_openwrt_release() {
	awk -v quote="'" '
		BEGIN {
			allow["DISTRIB_ID"]=allow["DISTRIB_RELEASE"]=allow["DISTRIB_REVISION"]=1
			allow["DISTRIB_TARGET"]=allow["DISTRIB_ARCH"]=allow["DISTRIB_DESCRIPTION"]=allow["DISTRIB_TAINTS"]=1
		}
		{
			if (length($0)>256 || NR>8) {bad=1; next}
			if ($0=="") {if (NR!=8) bad=1; next}
			eq=index($0,"=")
			if (eq<2) {bad=1; next}
			key=substr($0,1,eq-1); literal=substr($0,eq+1)
			if (!(key in allow) || seen[key]++ || length(literal)<2 ||
			    substr(literal,1,1)!=quote || substr(literal,length(literal),1)!=quote) {bad=1; next}
			v[key]=substr(literal,2,length(literal)-2)
			if (v[key] ~ /[^-A-Za-z0-9 ._+\/]/) bad=1
		}
		END {
			for (k in allow) if (seen[k]!=1) bad=1
			if (bad || v["DISTRIB_ID"]!="OpenWrt" || v["DISTRIB_RELEASE"]!="25.12.6" ||
			    v["DISTRIB_REVISION"]!="r33311-981c978eff" || v["DISTRIB_TAINTS"]!="" ||
			    v["DISTRIB_DESCRIPTION"]!="OpenWrt 25.12.6 r33311-981c978eff") exit 1
			pair=v["DISTRIB_TARGET"] ":" v["DISTRIB_ARCH"]
			if (pair!="x86/64:x86_64" && pair!="armsr/armv8:aarch64_generic") exit 1
			print v["DISTRIB_RELEASE"] ":" pair
		}'
}

stock_header() {
	[ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 1
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before=$(stat -c "$shape" "$file") || exit 1
	case "$before" in 'regular file:0:0:644:1:'*|'regular file:0:0:444:1:'*|'regular file:0:0:600:1:'*|'regular file:0:0:400:1:'*) ;; *) exit 1 ;; esac
}

read_stock_release() (
	file=/etc/openwrt_release
	for dir in / /etc; do
		[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
		case "$(stat -c '%u:%g:%a' "$dir")" in 0:0:755|0:0:750|0:0:711|0:0:700) ;; *) exit 1 ;; esac
	done
	stock_header || exit 1
	bytes=${before##*:}
	case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
	[ "$bytes" -gt 0 ] && [ "$bytes" -le 4096 ] || exit 1
	exec 3< "$file"
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] || exit 1
	fields=$(parse_openwrt_release <&3) || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] || exit 1
	[ ! -L "$file" ] && [ "$(stat -c "$shape" "$file")" = "$before" ] || exit 1
	printf '%s\n' "$fields"
)

verify_stock_package_arch() (
	file=/etc/apk/arch
	for dir in / /etc /etc/apk; do
		[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
		case "$(stat -c '%u:%g:%a' "$dir")" in 0:0:755|0:0:750|0:0:711|0:0:700) ;; *) exit 1 ;; esac
	done
	stock_header || exit 1
	[ "${before##*:}" = "$(( ${#1} + 1 ))" ] || exit 1
	exec 3< "$file"
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] || exit 1
	printf '%s\n' "$1" | cmp -s - /proc/self/fd/3 || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] &&
		[ ! -L "$file" ] && [ "$(stat -c "$shape" "$file")" = "$before" ]
)

lower_uuid() { printf '%s' "$1" | tr 'A-F' 'a-f'; }

# Pin helper and config via FDs.
happy_split_uci() (
	local helper=/usr/libexec/happy/openwrt-split-uci.uc config=/etc/config/happy
	local shape='%u:%g:%a:%h:%d:%i:%s:%Y:%Z' dir helper_id config_id digest projection
	for dir in / /usr /usr/libexec /usr/libexec/happy /etc /etc/config; do
		[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
		case "$(stat -c '%u:%g:%a' "$dir")" in
			0:0:700|0:0:711|0:0:750|0:0:755) ;;
			*) exit 1 ;;
		esac
	done
	[ -f "$helper" ] && [ ! -L "$helper" ] &&
		[ -f "$config" ] && [ ! -L "$config" ] || exit 1
	helper_id="$(stat -c "$shape" "$helper")" && config_id="$(stat -c "$shape" "$config")" || exit 1
	case "$helper_id" in 0:0:644:1:*) ;; *) exit 1 ;; esac
	case "$config_id" in 0:0:600:1:*|0:0:644:1:*) ;; *) exit 1 ;; esac
	exec 3< "$config" 4< "$helper" || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$config_id" ] &&
		[ "$(stat -Lc "$shape" /proc/self/fd/4)" = "$helper_id" ] || exit 1
	digest="$(sha256sum /proc/self/fd/4)" || exit 1
	[ "${digest%% *}" = 096d0a52cdcbd70367c2c94836b7b62a06ac563e13f9f427490fc2e337e0dcdc ] || exit 1
	projection="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HAPPY_OPENWRT_REQUIRE_ENABLED="${1:-0}" HAPPY_OPENWRT_ENDPOINT="${2-}" /usr/bin/ucode - <&4 2>/dev/null)" || exit 1
	[ ! -L "$config" ] && [ ! -L "$helper" ] &&
		[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$config_id" ] &&
		[ "$(stat -c "$shape" "$config")" = "$config_id" ] &&
		[ "$(stat -c "$shape" "$helper")" = "$helper_id" ] || exit 1
	printf '%s\n' "$projection"
)

recovery_config() (
	local view
	if [ -n "${pin:-}" ]; then
		view="$(happy_split_uci plan "$port:https")" || return 1
	else
		view="$(happy_split_uci)" || return 1
	fi
	[ "$view" = "split $(lower_uuid "$1") $(lower_uuid "$2")" ]
)

receipt() (
	file=/etc/config/happy
	stock_header || exit 1
	exec 3<"$file"
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] &&
	recovery_config "$1" "$2" && sum=$(sha256sum <&3) &&
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] &&
	[ "$(stat -c "$shape" "$file")" = "$before" ] || exit 1
	sum=${sum%% *}
	[ "${pin:-$sum}" = "$sum" ] && echo "$sum"
)

first_enrollment_clear() {
	path=$1/state.json.identity-pending
	[ ! -e "$path" ] && [ ! -L "$path" ] ||
		refuse 'unfinished local identity enrollment; do not initialize again'
	path=$1/state.json.identity-required
	[ ! -e "$path" ] && [ ! -L "$path" ] ||
		refuse 'already enrolled; do not run first initialization again'
}

restored_enrollment_custody() (
	directory=$1; owner=$2; group=$3
	marker="$directory/state.json.identity-required"
	pending="$directory/state.json.identity-pending"
	[ ! -e "$pending" ] && [ ! -L "$pending" ] || exit 1
	for file in "$directory/state.json" "$marker" "$directory/password-policy.json"; do
		[ -f "$file" ] && [ ! -L "$file" ] &&
			[ "$(stat -c '%u:%g:%a:%h' "$file" 2>/dev/null)" = "$owner:$group:600:1" ] || exit 1
	done
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before=$(stat -c "$shape" "$marker") || exit 1
	case "$before" in "regular file:$owner:$group:600:1:"*':27') ;; *) exit 1 ;; esac
	exec 3< "$marker"
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] || exit 1
	printf 'happy-identity-required-v1\n' | cmp -s - /proc/self/fd/3 || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ] &&
		[ ! -L "$marker" ] && [ "$(stat -c "$shape" "$marker")" = "$before" ] &&
		[ ! -e "$pending" ] && [ ! -L "$pending" ]
)

restored_files() (
	local dir="$2/private-files-v1" reg="$1/file-folders-enrolled-v1.json" f
	[ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c '%u:%g:%a' "$dir")" = "$3:$4:700" ] || exit 1
	for f in "$reg" "$dir/index.json"; do
		[ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] &&
			[ "$(stat -c '%u:%g:%a:%h' "$f")" = "$3:$4:600:1" ] || exit 1
	done
	stat -c '%u:%g:%a:%h:%d:%i:%s:%Y:%Z' "$dir" "$reg" "$dir/index.json"
)

elf_stamp() (
	f=/usr/sbin/happy fd=/proc/self/fd/3 fmt='%u:%g:%a:%h:%d:%i:%y:%z:%s'
	[ -f "$f" ] && [ "$(readlink -f "$f")" = "$f" ] || exit 1
	for d in / /usr /usr/sbin; do
		case $(stat -c '%u:%g:%a' "$d") in 0:0:755|0:0:711) ;; *) exit 1;; esac
	done
	s=$(stat -c "$fmt" "$f") || exit 1
	case "$s" in 0:0:755:1:*) ;; *) exit 1;; esac
	[ "${s##*:}" -gt 0 ] && [ "${s##*:}" -le 67108864 ] || exit 1
	exec 3<"$f"
	[ "$(stat -Lc "$fmt" "$fd")" = "$s" ] || exit 1
	h=$(timeout -k 1 8 sha256sum "$fd") || exit 1
	[ "${h%% *}" = "$1" ] && [ "$(stat -Lc "$fmt" "$fd")" = "$s" ] &&
	[ "$(stat -c "$fmt" "$f")" = "$s" ] || exit 1
	printf '%s\n' "$s"
)

elf= pin=
if [ "${1:-}" = --verify-split-recovery ]; then
	check_mode=split-recovery
	shift
elif [ "${1:-}" = --verify-disabled-restore ]; then
	[ "$#" = 6 ] || refuse 'expected APP_UUID FILES_UUID PORT UCI_SHA256 ELF_SHA256'
	check_mode=split-recovery
	port=$4 pin=$5 elf=$6
	case "$port" in ''|0*|*[!0-9]*) refuse 'invalid port';; esac
	[ "${#port}" -le 5 ] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] &&
		[ "${#pin}" = 64 ] || refuse 'invalid restore approvals'
	set -- "$2" "$3" "$elf"
fi
if [ "$#" = 3 ] && { [ "$check_mode" = first-install ] || [ -n "$pin" ]; }; then
	elf=$3
	case "$elf" in *[!0-9a-f]*) refuse 'invalid approved ELF digest';; esac
	[ "${#elf}" = 64 ] || refuse 'invalid approved ELF digest'
fi
[ "$#" = 2 ] || [ -n "$elf" ] || refuse 'usage: check-first-install.sh [--verify-split-recovery] APP_EXT4_UUID USER_FILES_EXT4_UUID'
[ "$(id -u)" = 0 ] || refuse 'run as the authorized administrator'
command -v stat >/dev/null || refuse 'install the original coreutils-stat package'
release=$(read_stock_release) || refuse 'cannot establish protected literal stock release metadata'
compiled_arch=$(apk --network=no --print-arch) || refuse 'cannot read compiled stock APK architecture'
case "$release:$(uname -m):$compiled_arch" in
	25.12.6:x86/64:x86_64:x86_64:x86_64) abi=x86_64 ;;
	25.12.6:armsr/armv8:aarch64_generic:aarch64:aarch64) abi=aarch64_generic ;;
	*) refuse 'unsupported firmware target or APK architecture' ;;
esac
verify_stock_package_arch "$abi" || refuse 'cannot establish protected stock APK package architecture'
app=/mnt/happy-data; state=$app/state; files=/mnt/happy-user-files
valid_uuid "$1" && valid_uuid "$2" || refuse 'two valid independently approved ext4 UUIDs are required'
[ "$(printf '%s' "$1" | tr 'A-F' 'a-f')" != "$(printf '%s' "$2" | tr 'A-F' 'a-f')" ] || refuse 'data and user-files UUIDs must differ'
for tool in start-stop-daemon uci; do
	command -v "$tool" >/dev/null || refuse "missing target tool $tool"
done
timeout -k 1 1 /bin/sh -c : >/dev/null 2>&1 || refuse 'working coreutils-timeout -k required'
[ -x /sbin/block ] || refuse 'install the original target block-mount package'
[ -f /usr/sbin/happy ] && [ ! -L /usr/sbin/happy ] && [ -x /usr/sbin/happy ] || refuse 'missing installed Happy binary'
[ "$(stat -c '%u:%g:%a' /usr/sbin/happy)" = 0:0:755 ] || refuse 'invalid installed Happy binary ownership'
[ -z "$elf" ] || elf_before=$(elf_stamp "$elf") || refuse 'installed Happy differs from approved ELF'
if [ "$check_mode" = split-recovery ]; then
	restored_config=$(receipt "$1" "$2") || refuse 'restored UCI does not match approval'
else
	[ "$(happy_split_uci disabled)" = disabled ] ||
		refuse 'keep Happy disabled in both committed and effective UCI during first enrollment'
fi
uid=$(id -u happy) && gid=$(id -g happy) || refuse 'first prepare the dedicated happy account and group'
[ "$(id -gn happy)" = happy ] || refuse 'Happy must use its own group'
account_custody "$uid" "$gid" /etc/passwd /etc/group /etc/shadow || refuse 'Happy needs one locked non-login account with dedicated UID and GID'
ar=$(mount_record /proc/self/mountinfo "$app") || refuse 'cannot prove dedicated writable ext4 app data mount'
ur=$(mount_record /proc/self/mountinfo "$files") || refuse 'cannot prove dedicated writable ext4 user-files mount'
app_device=${ar% *}; files_device=${ur% *}
[ "${app_device%% *}" != "${files_device%% *}" ] && [ "${app_device#* }" != "${files_device#* }" ] ||
	refuse 'two independent filesystem devices required'
app_block=$(check_block "$app_device" "$1") && files_block=$(check_block "$files_device" "$2") ||
	refuse 'filesystem UUID or block-device identity does not match'
for p in /mnt "$app" "$state" "$files"; do
	[ -d "$p" ] && [ ! -L "$p" ] && [ "$(readlink -f "$p")" = "$p" ] || refuse 'mount/state path is unavailable or aliased'
done
for p in /mnt "$app"; do
	case "$(stat -c '%u:%g:%a' "$p")" in 0:0:755|0:0:711) ;; *) refuse 'mount parent must belong to root' ;; esac
done
for p in "$state" "$files"; do
	[ "$(stat -c '%u:%g:%a' "$p")" = "$uid:$gid:700" ] || refuse 'state and user-files roots must be private happy-owned directories'
done
if [ "$check_mode" = split-recovery ]; then
	restored_enrollment_custody "$state" "$uid" "$gid" ||
		refuse 'restored enrollment files are incomplete or unsafe, or identity recovery is unfinished'
	folder_stamp="$(restored_files "$state" "$files" "$uid" "$gid")" ||
		refuse 'restored file library is missing or unsafe'
else
	first_enrollment_clear "$state"
fi
verify_stock_package_arch "$abi" || refuse 'stock APK package architecture changed during inspection'
if [ "$check_mode" = split-recovery ]; then
	again=$(receipt "$1" "$2") && [ "$again" = "$restored_config" ] || refuse 'restored Happy UCI changed during inspection'
	restored_enrollment_custody "$state" "$uid" "$gid" || refuse 'restored enrollment changed during inspection'
fi
[ "$(check_block "$app_device" "$1")" = "$app_block" ] &&
	[ "$(check_block "$files_device" "$2")" = "$files_block" ] ||
	refuse 'filesystem UUID or block-device identity changed during inspection'
mounts_ok() {
	[ "$(mount_record /proc/self/mountinfo "$app")" = "$ar" ] &&
		[ "$(mount_record /proc/self/mountinfo "$files")" = "$ur" ] ||
		refuse 'mount identities changed during inspection'
}
mounts_ok
if [ -n "$elf" ]; then
	[ "$(elf_stamp "$elf")" = "$elf_before" ] || refuse 'installed Happy ELF changed during preflight'
fi
if [ "$check_mode" = split-recovery ]; then
	[ "$(restored_files "$state" "$files" "$uid" "$gid")" = "$folder_stamp" ] ||
		refuse 'restored file library changed during inspection'
	mounts_ok
	if [ -n "$pin" ]; then
		printf 'Approved disabled HTTPS settings and ELF match.\n'
	fi
	printf 'Happy split-recovery configuration and mounts passed for %s; UI files and service were not tested.\n' "$abi"
else
	first_enrollment_clear "$state"
	[ "$(happy_split_uci disabled)" = disabled ] ||
		refuse 'committed or effective activation changed during inspection'
	mounts_ok
	if [ -n "$elf" ]; then
		printf 'Installed Happy matches the independently approved ELF.\n'
	fi
	printf 'Happy first-install preflight passed for %s; no files modified and no service started.\n' "$abi"
fi
