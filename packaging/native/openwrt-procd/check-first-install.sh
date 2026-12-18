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
	awk -F"'" '
	length($0)>256 {bad=1}
	BEGIN {
		r["ID"]="OpenWrt"; r["RELEASE"]="25.12.6"; r["REVISION"]="r33311-981c978eff"
		r["DESCRIPTION"]="OpenWrt 25.12.6 r33311-981c978eff"; r["TAINTS"]=""
	}
	NR==8 && NF==0 {next}
	{
		if (NR>7 || NF!=3 || $3!="" || $1!~/^DISTRIB_[A-Z]+=$/) bad=1
		k=substr($1,9,length($1)-9)
		if (seen[k]++ || (k!="TARGET" && k!="ARCH" && (!(k in r) || $2!=r[k]))) bad=1
		v[k]=$2
	}
	END {
		p=v["TARGET"] ":" v["ARCH"]
		if (bad || NR<7 || (p!="x86/64:x86_64" && p!="armsr/armv8:aarch64_generic")) exit 1
		print v["RELEASE"] ":" p
	}'
}

same_fd() { [ "$(stat -Lc "$shape" /proc/self/fd/3)" = "$before" ]; }

same_file() {
	same_fd && [ ! -L "$1" ] && [ "$(stat -c "$shape" "$1")" = "$before" ]
}

stock_header() {
	[ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 1
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before=$(stat -c "$shape" "$file") || exit 1
	case "$before" in 'regular file:0:0:'[46]44:1:*|'regular file:0:0:'[46]00:1:*) ;; *) exit 1 ;; esac
}

stock_dir() {
	[ -d "$1" ] && [ ! -L "$1" ] || exit 1
	case "$(stat -c '%u:%g:%a' "$1")" in 0:0:755|0:0:750|0:0:711|0:0:700) ;; *) exit 1;; esac
}

read_stock_release() (
	file=/etc/openwrt_release
	for dir in / /etc; do
		stock_dir "$dir"
	done
	stock_header || exit 1
	bytes=${before##*:}
	case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
	[ "$bytes" -gt 0 ] && [ "$bytes" -le 4096 ] || exit 1
	exec 3< "$file"
	same_fd || exit 1
	fields=$(parse_openwrt_release <&3) || exit 1
	same_file "$file" || exit 1
	printf '%s\n' "$fields"
)

verify_stock_package_arch() (
	file=/etc/apk/arch
	for dir in / /etc /etc/apk; do
		stock_dir "$dir"
	done
	stock_header || exit 1
	[ "${before##*:}" = "$(( ${#1} + 1 ))" ] || exit 1
	exec 3< "$file"
	same_fd || exit 1
	printf '%s\n' "$1" | cmp -s - /proc/self/fd/3 || exit 1
	same_file "$file"
)

lower_uuid() { printf '%s' "$1" | tr 'A-F' 'a-f'; }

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
	same_fd &&
	recovery_config "$1" "$2" && sum=$(sha256sum <&3) &&
	same_file "$file" || exit 1
	sum=${sum%% *}
	[ "${pin:-$sum}" = "$sum" ] && echo "$sum"
)

absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }

# The disabled APK restore receipt must not clear an unresolved conffile
# merge. Only inspect entry names in the fixed, protected package folders.
check_restore_apk_merges() (
	local dir entries
	(stock_dir /etc) || refuse 'cannot verify APK merge status; keep Happy disabled'
	for dir in /etc/config /etc/init.d; do
		(stock_dir "$dir") && [ "$(readlink -f "$dir")" = "$dir" ] &&
			[ -r "$dir" ] && [ -x "$dir" ] && entries="$(ls -1 "$dir")" ||
			refuse 'cannot verify APK merge status; keep Happy disabled'
		printf '%s\n' "$entries" | awk '$0 == "happy.apk-new" {exit 1}' &&
			absent "$dir/happy.apk-new" ||
			refuse 'unresolved Happy APK merge; preserve happy.apk-new and keep Happy disabled'
	done
)
# An old instance or even a retained procd registration is not a fresh
# installation. A failed query is not an empty registration.
check_first_apk_idle() (
	check_restore_apk_merges || exit 1
	reply=$(timeout -k 1 3 ubus call service list '{"name":"happy"}') ||
		refuse 'cannot read Happy procd registration; keep Happy disabled'
	[ "$(printf '%s' "$reply" | tr -d ' \t\r\n')" = '{}' ] ||
		refuse 'Happy procd registration is not empty; keep Happy disabled'
)
no_stage() { set -- "$1"/.folders-enrollment-*; [ "$#" = 1 ] && absent "$1"; }
fresh() {
	absent "$1/state.json.identity-pending" && no_stage "$1" || refuse 'unfinished enrollment'
	absent "$1/state.json.identity-required" || refuse 'already enrolled'
	absent "$1/state.json" || refuse 'existing application state; not a fresh installation'
	absent "$1/file-folders-enrolled-v1.json" && absent "$1/private-folders-v1" &&
		absent "$2/private-files-v1" || refuse 'old file library'
}

enrollment_ok() (
	marker="$1/state.json.identity-required"
	pending="$1/state.json.identity-pending"
	absent "$pending" || exit 1
	for file in "$1/state.json" "$marker" "$1/password-policy.json"; do
		[ -f "$file" ] && [ ! -L "$file" ] &&
			[ "$(stat -c '%u:%g:%a:%h' "$file" 2>/dev/null)" = "$2:$3:600:1" ] || exit 1
	done
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before=$(stat -c "$shape" "$marker") || exit 1
	case "$before" in "regular file:$2:$3:600:1:"*':27') ;; *) exit 1 ;; esac
	exec 3< "$marker"
	same_fd || exit 1
	printf 'happy-identity-required-v1\n' | cmp -s - /proc/self/fd/3 || exit 1
	same_file "$marker" && absent "$pending"
)

restored_files() (
	no_stage "$1" || exit 1
	local dir="$2/private-files-v1" reg="$1/file-folders-enrolled-v1.json" f
	[ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c '%u:%g:%a' "$dir")" = "$3:$4:700" ] || exit 1
	for f in "$reg" "$dir/index.json"; do
		[ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] &&
			[ "$(stat -c '%u:%g:%a:%h' "$f")" = "$3:$4:600:1" ] || exit 1
	done
	[ "$(stat -c %s "$reg")" -le 4096 ] &&
		[ "$(stat -c %s "$dir/index.json")" -le 2097152 ] || exit 1
	stat -c '%u:%g:%a:%h:%d:%i:%s:%y:%z' "${1%/*}" "$1" "$2" "$dir" "$reg" "$dir/index.json" \
		"$1/state.json" "$1/state.json.identity-required" "$1/password-policy.json"
)

elf_stamp() (
	f=/usr/sbin/happy fd=/proc/self/fd/3 fmt='%u:%g:%a:%h:%d:%i:%y:%z:%s'
	[ -f "$f" ] && [ "$(readlink -f "$f")" = "$f" ] || exit 1
	for d in / /usr /usr/sbin; do
		case $(stat -c '%u:%g:%a' "$d") in 0:0:755|0:0:711) ;; *) exit 1;; esac
	done
	s=$(stat -c "$fmt" "$f") || exit 1
	case "$s" in 0:0:755:1:*) ;; *) exit 1;; esac
	[ "${s##*:}" -ge 64 ] && [ "${s##*:}" -le 67108864 ] || exit 1
	exec 3<"$f"
	[ "$(stat -Lc "$fmt" "$fd")" = "$s" ] || exit 1
	# ELF64 LE v1.
	want=$(printf '\177ELF\002\001\001\002\000%b\000\001\000\000\000' "$em" | sha256sum) || exit 1
	got=$({
		dd if="$fd" bs=1 count=7 2>/dev/null || echo error
		dd if="$fd" bs=1 skip=16 count=8 2>/dev/null || echo error
	} | sha256sum) || exit 1
	[ "$got" = "$want" ] || exit 1
	h=$(timeout -k 1 8 sha256sum "$fd") || exit 1
	[ "${h%% *}" = "$1" ] && [ "$(stat -Lc "$fmt" "$fd")" = "$s" ] &&
	[ "$(stat -c "$fmt" "$f")" = "$s" ] || exit 1
	printf '%s\n' "$s"
)

ipk_check() (
	[ -f ./check-installed-ipk.sh ] && [ ! -L ./check-installed-ipk.sh ] || exit 1
	code=$(dd if=./check-installed-ipk.sh bs=16385 count=1 2>/dev/null && echo .) || exit 1
	code=${code%.}
	hash=$(printf %s "$code" | sha256sum) || exit 1
	[ "${hash%% *}" = bac546d674bfb5b3d0a08ca4dd557b5334d503bea683a5ee2b396b857e799265 ] || exit 1
	if [ -n "$pin" ]; then
		set -- --disabled-https "$pin" "$port" "$1" "$2"
	else
		set --
	fi
	sh -c "$code" ipk "$ipk" "$ver" "$elf" "$init" "$reader" "$manifest" "$@" >/dev/null
)

approved_cohort_member() (
	# Only the three fixed members below use this content-reading path.
	file=$1 limit=$2 expected=$3
	shape='%F:%u:%g:%a:%h:%d:%i:%y:%z:%s'
	[ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 1
	before=$(stat -c "$shape" "$file") || exit 1
	case "$before" in "regular file:$uid:$gid:600:1:"*) ;; *) exit 1 ;; esac
	bytes=${before##*:}
	case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
	[ "$bytes" -gt 0 ] && [ "$bytes" -le "$limit" ] || exit 1
	exec 3<"$file" || exit 1
	same_file "$file" || exit 1
	# Read at most the observed length plus one growth byte. The separate
	# success line rejects a reader error even if its partial bytes hash.
	sum=$(
		{
			{ timeout -k 1 8 head -c "$((bytes+1))" /proc/self/fd/3 &&
				printf 'complete\n' >&4; } | sha256sum
		} 4>&1
	) || exit 1
	[ "$sum" = "complete
$expected  -" ] && same_file "$file" || exit 1
	printf '%s\n' "$before"
)

cohort_members() {
	# Match runtime bounds for state, enrollment registration and catalog.
	approved_cohort_member "$state/state.json" 8388608 "$state_pin" &&
	approved_cohort_member "$state/file-folders-enrolled-v1.json" 4096 "$registration_pin" &&
	approved_cohort_member "$files/private-files-v1/index.json" 2097152 "$index_pin"
}

elf= pin= ipk= port= state_pin= approved_restore=no
if [ "${1:-}" = --verify-split-recovery ]; then
	check_mode=split-recovery
	shift
elif [ "${1:-}" = --first-ipk ] || [ "${1:-}" = --verify-disabled-restore-ipk ]; then
	if [ "$1" = --verify-disabled-restore-ipk ]; then
		[ "$#" = 11 ] || refuse 'expected package approvals, APP_UUID FILES_UUID PORT UCI_SHA256'
		approved_restore=yes check_mode=split-recovery port=${10} pin=${11}
	else
		[ "$#" = 9 ] || refuse 'expected eight IPK arguments'
	fi
	ipk=$2 ver=$3 init=$5 reader=$6 manifest=$7
	case "$ipk" in
		linux-amd64) abi=x86_64; em='\0076' ;;
		linux-arm64) abi=aarch64_generic; em='\0267' ;;
		*) refuse 'invalid IPK target' ;;
	esac
	set -- "$8" "$9" "$4"
elif [ "${1:-}" = --verify-disabled-restore ] || [ "${1:-}" = --verify-disabled-restore-cohort ]; then
	if [ "$1" = --verify-disabled-restore-cohort ]; then
		[ "$#" = 9 ] || refuse 'expected APP_UUID FILES_UUID PORT UCI_SHA256 ELF_SHA256 and three cold-backup digests'
		state_pin=$7 registration_pin=$8 index_pin=$9
		for digest in "$state_pin" "$registration_pin" "$index_pin"; do
			case "$digest" in *[!0-9a-f]*) refuse 'invalid cold-backup digest';; esac
			[ "${#digest}" = 64 ] || refuse 'invalid cold-backup digest'
		done
	else
		[ "$#" = 6 ] || refuse 'expected APP_UUID FILES_UUID PORT UCI_SHA256 ELF_SHA256'
	fi
	approved_restore=yes check_mode=split-recovery port=$4 pin=$5 elf=$6
	set -- "$2" "$3" "$elf"
fi
if [ "$approved_restore" = yes ]; then
	case "$port" in ''|0*|*[!0-9]*) refuse 'invalid port';; esac
	case "$pin" in *[!0-9a-f]*) refuse 'invalid restore digest';; esac
	[ "${#port}" -le 5 ] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] &&
		[ "${#pin}" = 64 ] || refuse 'invalid restore approvals'
fi
if [ "$#" = 3 ] && { [ "$check_mode" = first-install ] || [ -n "$pin" ]; }; then
	elf=$3
	case "$elf" in *[!0-9a-f]*) refuse 'invalid approved ELF digest';; esac
	[ "${#elf}" = 64 ] || refuse 'invalid approved ELF digest'
fi
[ "$#" = 2 ] || [ -n "$elf" ] || refuse 'expected app and files UUIDs'
[ "$(id -u)" = 0 ] || refuse 'administrator required'
command -v stat >/dev/null || refuse 'install coreutils-stat'
if [ -n "$ipk" ]; then
	ipk_check "$@" || refuse 'IPK check failed'
else
	release=$(read_stock_release) || refuse 'invalid stock release metadata'
	compiled_arch=$(apk --network=no --print-arch) || refuse 'cannot read APK arch'
	case "$release:$(uname -m):$compiled_arch" in
		25.12.6:x86/64:x86_64:x86_64:x86_64) abi=x86_64; em='\0076' ;;
		25.12.6:armsr/armv8:aarch64_generic:aarch64:aarch64) abi=aarch64_generic; em='\0267' ;;
		*) refuse 'unsupported firmware target or APK architecture' ;;
	esac
	verify_stock_package_arch "$abi" || refuse 'invalid stock APK architecture'
fi
app=/mnt/happy-data; state=$app/state; files=/mnt/happy-user-files
valid_uuid "$1" && valid_uuid "$2" || refuse 'invalid ext4 UUIDs'
[ "$(lower_uuid "$1")" != "$(lower_uuid "$2")" ] || refuse 'data and user-files UUIDs must differ'
for tool in start-stop-daemon uci; do
	command -v "$tool" >/dev/null || refuse "missing target tool $tool"
done
timeout -k 1 1 /bin/sh -c : >/dev/null 2>&1 || refuse 'working coreutils-timeout -k required'
[ -x /sbin/block ] || refuse 'install block-mount'
[ -f /usr/sbin/happy ] && [ ! -L /usr/sbin/happy ] && [ -x /usr/sbin/happy ] || refuse 'missing installed Happy binary'
[ "$(stat -c '%u:%g:%a' /usr/sbin/happy)" = 0:0:755 ] || refuse 'invalid installed Happy binary ownership'
[ -z "$elf" ] || elf_before=$(elf_stamp "$elf") || refuse 'installed Happy differs from approved ELF or target'
if [ "$check_mode" = split-recovery ]; then
	[ -z "$pin" ] || [ -n "$ipk" ] || check_restore_apk_merges || exit 1
	uci_id=$(receipt "$1" "$2") || refuse 'restored UCI does not match approval'
else
	[ "$(happy_split_uci disabled)" = disabled ] ||
		refuse 'keep committed and effective UCI disabled'
	[ -n "$ipk" ] || check_first_apk_idle || exit 1
fi
uid=$(id -u happy) && gid=$(id -g happy) || refuse 'prepare happy account and group'
[ "$(id -gn happy)" = happy ] || refuse 'Happy must use its own group'
account_custody "$uid" "$gid" /etc/passwd /etc/group /etc/shadow || refuse 'check Happy login lock and dedicated UID/GID'
ar=$(mount_record /proc/self/mountinfo "$app") || refuse 'invalid ext4 app mount'
ur=$(mount_record /proc/self/mountinfo "$files") || refuse 'invalid ext4 user-files mount'
app_device=${ar% *}; files_device=${ur% *}
[ "${app_device%% *}" != "${files_device%% *}" ] && [ "${app_device#* }" != "${files_device#* }" ] ||
	refuse 'separate devices required'
app_block=$(check_block "$app_device" "$1") && files_block=$(check_block "$files_device" "$2") ||
	refuse 'filesystem UUID or block-device identity does not match'
roots() {
	for p in /mnt "$app" "$state" "$files"; do
		[ -d "$p" ] && [ ! -L "$p" ] && [ "$(readlink -f "$p")" = "$p" ] || refuse 'mount/state path is unavailable or aliased'
	done
	for p in /mnt "$app"; do
		case "$(stat -c '%u:%g:%a' "$p")" in 0:0:755|0:0:711) ;; *) refuse 'mount parent must belong to root' ;; esac
	done
	for p in "$state" "$files"; do
		[ "$(stat -c '%u:%g:%a' "$p")" = "$uid:$gid:700" ] || refuse 'state and user-files roots must be private happy-owned directories'
	done
}
root_ids() { stat -c '%d:%i:%f:%u:%g' /mnt "$app" "$state" "$files"; }
roots
if [ "$check_mode" = split-recovery ]; then
	enrollment_ok "$state" "$uid" "$gid" ||
		refuse 'unsafe or unfinished restored enrollment'
	saved="$(restored_files "$state" "$files" "$uid" "$gid")" ||
		refuse 'restored file library is missing or unsafe'
	if [ -n "$state_pin" ]; then
		check_first_apk_idle || exit 1
		cohort_before=$(cohort_members) || refuse 'original cold-backup content does not match'
	fi
	roots
else
	fresh_ids=$(root_ids) || refuse 'cannot identify roots'
	roots
	fresh "$state" "$files"
fi
[ -n "$ipk" ] || verify_stock_package_arch "$abi" || refuse 'APK architecture changed'
recheck() {
	again=$(receipt "$1" "$2") && [ "$again" = "$uci_id" ] || refuse 'restored Happy UCI changed during inspection'
	enrollment_ok "$state" "$uid" "$gid" || refuse 'restored enrollment changed during inspection'
}
[ "$check_mode" != split-recovery ] || recheck "$@"
blocks_ok() {
	[ "$(check_block "$app_device" "$1")" = "$app_block" ] &&
		[ "$(check_block "$files_device" "$2")" = "$files_block" ] ||
		refuse 'filesystem UUID or block-device identity changed during inspection'
}
blocks_ok "$@"
mounts_ok() {
	[ "$(mount_record /proc/self/mountinfo "$app")" = "$ar" ] &&
		[ "$(mount_record /proc/self/mountinfo "$files")" = "$ur" ] ||
		refuse 'mount identities changed during inspection'
}
mounts_ok
if [ -n "$elf" ]; then
	[ "$(elf_stamp "$elf")" = "$elf_before" ] || refuse 'installed Happy ELF changed during preflight'
	[ -z "$ipk" ] || ipk_check "$@" || refuse 'IPK recheck failed'
	blocks_ok "$@"
fi
if [ "$check_mode" = split-recovery ]; then
	[ -z "$pin" ] || recheck "$@"
	[ "$(restored_files "$state" "$files" "$uid" "$gid")" = "$saved" ] ||
		refuse 'restored file library, roots or identity changed during inspection'
	roots
	mounts_ok
	if [ -n "$state_pin" ]; then
		[ "$(cohort_members)" = "$cohort_before" ] || refuse 'original cold-backup content changed during inspection'
		check_first_apk_idle || exit 1
		recheck "$@"
		blocks_ok "$@"
		mounts_ok
		roots
		[ "$(restored_files "$state" "$files" "$uid" "$gid")" = "$saved" ] ||
			refuse 'restored file library, roots or identity changed during inspection'
		# Opaque custody observation for the signed installed-package caller;
		# neither actor credentials, private bytes nor mount details are printed.
		observation=$(printf '%s\n' "$ar" "$ur" "$app_block" "$files_block" "$elf_before" "$uci_id" \
			"$saved" "$cohort_before" "$state_pin" "$registration_pin" "$index_pin" | sha256sum) ||
			refuse 'cannot bind the observed recovery cohort'
		printf '%s\n' "${observation%% *}"
		exit 0
	fi
	if [ -n "$pin" ]; then
		[ -n "$ipk" ] || check_restore_apk_merges || exit 1
		printf 'Approved disabled HTTPS settings and ELF match.\n'
	fi
	printf 'Happy split-recovery configuration and mounts passed for %s; UI files and service were not tested.\n' "$abi"
else
	[ -n "$ipk" ] || check_first_apk_idle || exit 1
	[ "$(happy_split_uci disabled)" = disabled ] ||
		refuse 'committed or effective activation changed during inspection'
	roots
	ids=$(root_ids) && [ "$ids" = "$fresh_ids" ] || refuse 'first-install roots changed'
	mounts_ok
	fresh "$state" "$files"
	if [ -n "$elf" ]; then
		printf 'Installed Happy matches the independently approved ELF.\n'
	fi
	printf 'Happy first-install preflight passed for %s; no files modified and no service started.\n' "$abi"
fi
