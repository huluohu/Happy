#!/bin/sh
# Read-only preflight for an already installed Happy APK on OpenWrt 25.12.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

refuse() { printf 'Happy APK space check refused: %s\n' "$1" >&2; exit 1; }

# Read the stock release record as data. This checker never sources it.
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

read_stock_release() (
	file=/etc/openwrt_release
	# Fixed path, no symlink components, and no unprivileged directory writers.
	for dir in / /etc; do
		[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
		case "$(stat -c '%u:%g:%a' "$dir")" in 0:0:755|0:0:750|0:0:711|0:0:700) ;; *) exit 1 ;; esac
	done
	[ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 1
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before=$(stat -c "$shape" "$file") || exit 1
	case "$before" in 'regular file:0:0:644:1:'*|'regular file:0:0:444:1:'*|'regular file:0:0:600:1:'*|'regular file:0:0:400:1:'*) ;; *) exit 1 ;; esac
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

resolve_offline=0
prior_checksum=
applied_checksum=
config_approved=
verify_split_cohort=0
valid_q1() {
	# apk-tools 3.0.5 stores Q1 followed by canonical base64 of 20 bytes.
	printf '%s\n' "$1" | awk '
		NR!=1 || length($0)!=30 || $0 !~ /^Q1[A-Za-z0-9+\/]+[AEIMQUYcgkosw048]=$/ { bad=1 }
		END { exit !(NR==1 && !bad) }
	'
}
if [ "${1:-}" = '--resolve-offline-bound' ]; then
	[ "$#" -eq 4 ] || refuse 'bound offline check requires prior Q1, APK path and approved SHA-256'
	prior_checksum=$2
	valid_q1 "$prior_checksum" || refuse 'invalid independently approved prior APK checksum'
	resolve_offline=1
	shift 2
elif [ "${1:-}" = '--verify-applied-bound' ] || [ "${1:-}" = '--verify-applied-split-bound' ]; then
	if [ "$1" = '--verify-applied-split-bound' ]; then
		[ "$#" -eq 11 ] || refuse 'split readback requires local Q1, original UCI, two UUIDs, port, three cold-backup digests and approved APK'
		verify_split_cohort=1
		app_uuid=$4 files_uuid=$5 approved_port=$6 state_pin=$7 registration_pin=$8 index_pin=$9
	else
		[ "$#" -eq 5 ] || refuse 'applied check requires approved local Q1, UCI SHA-256, APK path and APK SHA-256'
	fi
	applied_checksum=$2
	config_approved=$3
	valid_q1 "$applied_checksum" || refuse 'invalid independently approved local APK checksum'
	case "$config_approved" in *[!0-9a-f]*) refuse 'invalid approved UCI SHA-256' ;; esac
	[ "${#config_approved}" -eq 64 ] || refuse 'invalid approved UCI SHA-256'
	if [ "$verify_split_cohort" -eq 1 ]; then shift 9; else shift 3; fi
elif [ "${1:-}" = '--resolve-offline' ]; then
	resolve_offline=1
	shift
fi
[ "$#" -eq 2 ] || refuse 'usage: check-upgrade-space.sh [--resolve-offline | --resolve-offline-bound PRIOR_Q1 | --verify-applied-bound LOCAL_Q1 UCI_SHA256] /absolute/package.apk APPROVED_SHA256'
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
check_candidate_ancestry() {
	local parent remaining
	parent=/
	check_directory "$parent"
	remaining=${candidate#/}
	while [ "${remaining#*/}" != "$remaining" ]; do
		parent=${parent%/}/${remaining%%/*}
		check_directory "$parent"
		remaining=${remaining#*/}
	done
}
check_candidate_ancestry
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

recheck_candidate() {
	[ "$(stat -Lc "$file_shape" "$held")" = "$shape" ] && check_digest &&
		[ "$(stat -Lc "$file_shape" "$held")" = "$shape" ] &&
		check_candidate_ancestry &&
		[ "$(readlink -f "$candidate")" = "$candidate" ] &&
		[ "$(stat -c "$file_shape" "$candidate")" = "$shape" ]
}

# Never feed unverified metadata into the space calculation.
apk_local() { apk --no-network --no-cache --no-logfile "$@"; }
apk_local verify "$held" >/dev/null 2>&1 || refuse 'APK not verified by the existing OpenWrt trust store'
# apk --print-arch reports the compiled APK_DEFAULT_ARCH. The local database
# instead reads /etc/apk/arch, which stock armsr/armv8 sets to aarch64_generic.
compiled_arch="$(apk_local --print-arch)" || refuse 'cannot identify compiled OpenWrt APK architecture'
stock_upgrade_arch() (
	local release machine
	release="$(read_stock_release)" && machine="$(uname -m)" || exit 1
	case "$release:$machine:$1" in
		25.12.6:x86/64:x86_64:x86_64:x86_64) printf '%s\n' x86_64 ;;
		25.12.6:armsr/armv8:aarch64_generic:aarch64:aarch64) printf '%s\n' aarch64_generic ;;
		*) exit 1 ;;
	esac
)
arch="$(stock_upgrade_arch "$compiled_arch")" || refuse 'unsupported firmware target or APK architecture'
recheck_stock_release() {
	local current_compiled
	# The final capacity sample can outlive both the initial check and the
	# solver. Re-read both architecture sources, not just the release file.
	current_compiled="$(apk_local --print-arch)" &&
		[ "$current_compiled" = "$compiled_arch" ] && verify_package_arch ||
		refuse 'APK architecture unavailable or changed during inspection; keep Happy running'
	[ "$(stock_upgrade_arch "$current_compiled")" = "$arch" ] ||
		refuse 'firmware classification changed during inspection; keep Happy running'
}
verify_package_arch() {
	architecture_file=/etc/apk/arch
	[ -f "$architecture_file" ] && [ ! -L "$architecture_file" ] &&
	[ "$(readlink -f "$architecture_file")" = "$architecture_file" ] &&
	printf '%s\n' "$arch" | cmp -s - "$architecture_file"
}
verify_package_arch || refuse 'configured OpenWrt APK architecture is missing or inconsistent'
candidate_metadata="$(
	{ apk_local adbdump "$held" 2>/dev/null || printf '\nINVALID_APK_DUMP\n'; } |
	awk -v arch="$arch" '
		BEGIN {
			split("coreutils-stat coreutils-timeout procd uci ucode ucode-mod-uci", required, " ")
			for (i in required) expected[required[i]] = 1
			mode["etc/config/happy"] = "0644"; limit["etc/config/happy"] = 4096
			mode["etc/init.d/happy"] = "0755"; limit["etc/init.d/happy"] = 22528
			mode["usr/sbin/happy"] = "0755"; limit["usr/sbin/happy"] = 67108864
			mode["usr/libexec/happy/openwrt-split-uci.uc"] = "0644"
			limit["usr/libexec/happy/openwrt-split-uci.uc"] = 8192
		}
		/^#%SCHEMA: 676[Bb]6370$/ { schema++ }
		/^info:$/ { section = 1; info++; next }
		/^paths: #[[:space:]]+[0-9]+ items?$/ { section = 0; dep_array = 0; paths++; next }
		# The signed Happy APK profile has only info and paths at the root.
		# Refuse lifecycle hooks, triggers or collision overrides: the
		# offline solver deliberately does not exercise those effects.
		/^[^[:space:]#]/ { invalid = 1 }
		# Match the current signed candidate dependencies, not those of its
		# installed predecessor. Only literal package names belong here.
		section && /^  depends:/ {
			dep_sections++
			if ($0 != "  depends: # 6 items") invalid = 1
			dep_array = 1
			next
		}
		section && /^  [^ ]/ { dep_array = 0 }
		section && dep_array && /^[[:space:]]*$/ { next }
		section && dep_array {
			if ($0 !~ /^    - [a-z0-9-]+$/ || !($2 in expected) || seen_dep[$2]++)
				invalid = 1
			deps++
			next
		}
		# Match the complete mkpkg info profile in build-signed-apk.py. In
		# particular, provides/install-if can affect package selection
		# even if the runtime dependencies and payload look identical.
		section && /^[[:space:]]*$/ { next }
		section && /^  name:/ { names++; pkg = $2; name_fields = NF; next }
		section && /^  version:/ { versions++; version = $2; version_fields = NF; next }
		section && /^  arch:/ { arches++; actual = $2; arch_fields = NF; next }
		section && /^  installed-size:/ { sizes++; size = $2; size_fields = NF; next }
		section && /^  hashes: [0-9a-f]+$/ && length($2)==40 { hashes++; apk_id=$2; next }
		section && $0=="  description: Happy native private network management" { descriptions++; next }
		section && $0=="  license: LicenseRef-Happy" { licenses++; next }
		section && $0=="  origin: happy" { origins++; next }
		section { invalid = 1; next }
		# Stock ADB3 YAML nests named protected files under their directory.
		# Check only the incoming install entries, not the currently installed bytes.
		paths && /^  - / {
			if (need_size) invalid = 1
			dir = ""; owned = ""
			if ($0 ~ /^  - name: [A-Za-z0-9_./-]+$/) dir = $3
			next
		}
		paths && /^    [^ ]/ { owned = "" }
		# Match the mkpkg installed-size contract for every regular member,
		# including notices and configuration records outside the boot set.
		paths && /^      - / {
			if (need_size) invalid = 1
			need_size = 1
			owned = ""
			if ($0 ~ /^      - name: [A-Za-z0-9_.-]+$/ &&
			    (dir "/" $3) in mode) {
				owned = dir "/" $3
				member[owned]++
			}
			next
		}
		paths && /^        size:/ {
			if (!need_size || $0 !~ /^        size: [1-9][0-9]*$/ || $2 > 83886080) invalid = 1
			need_size = 0
			total += $2
		}
		paths && owned != "" && /^(#|[[:space:]]*$)/ { next }
		paths && owned != "" {
			if ($0 == "        acl:") acl[owned]++
			else if ($0 == "          mode: " mode[owned]) permissions[owned]++
			else if ($0 == "          user: root") owner[owned]++
			else if ($0 == "          group: root") group[owned]++
			else if ($0 ~ /^        size: [1-9][0-9]*$/ && $2 <= limit[owned]) {
				bytes[owned]++
				exact_size[owned] = $2
			}
			else if ($0 ~ /^        mtime: [^[:space:]].*$/) time[owned]++
			else if ($0 ~ /^        hash: [0-9a-f]+$/ && length($2) == 64) {
				digest[owned]++
				exact_hash[owned] = $2
			}
			else invalid = 1
		}
		END {
			for (f in mode) {
				if (member[f] != 1 || acl[f] != 1 || permissions[f] != 1 ||
				    owner[f] != 1 || group[f] != 1 || bytes[f] != 1 ||
				    time[f] > 1 || digest[f] != 1) invalid = 1
			}
			if (schema != 1 || info != 1 || paths != 1 || invalid ||
			    need_size || total != size || dep_sections != 1 || deps != 6 ||
			    hashes != 1 || descriptions != 1 || licenses != 1 || origins != 1 ||
			    names != 1 || versions != 1 || arches != 1 || sizes != 1 || name_fields != 2 ||
			    version_fields != 2 || version !~ /^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/ || length(version)>32 ||
			    arch_fields != 2 || size_fields != 2 ||
			    pkg != "happy" || actual != arch || size !~ /^[1-9][0-9]*$/ || size > 83886080)
				exit 1
			binary = "usr/sbin/happy"; init = "etc/init.d/happy"
			reader = "usr/libexec/happy/openwrt-split-uci.uc"
			print version, size, apk_id, exact_size[binary], exact_hash[binary],
			      exact_size[init], exact_hash[init], exact_size[reader], exact_hash[reader]
		}
	'
)" || refuse 'unsupported signed Happy APK metadata'
# The parser emits only validated version/decimal/hex fields in fixed order.
set -- $candidate_metadata
[ "$#" -eq 9 ] || refuse 'incomplete signed Happy APK metadata'
candidate_version=$1
installed=$2
candidate_id=$3
binary_bytes=$4 binary_pin=$5 init_bytes=$6 init_pin=$7 reader_bytes=$8 reader_pin=$9
runtime_binary=/usr/sbin/happy
runtime_init=/etc/init.d/happy
runtime_reader=/usr/libexec/happy/openwrt-split-uci.uc

installed_runtime_member() (
	local file="$1" boot_mode="$2" bytes="$3" expected="$4" parent shape before hash
	parent=${file%/*}
	while [ -n "$parent" ]; do
		check_directory "$parent"
		parent=${parent%/*}
	done
	check_directory /
	[ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 1
	shape='%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'
	before="$(stat -c "$shape" "$file")" || exit 1
	case "$before" in "regular file:0:0:$boot_mode:1:"*) ;; *) exit 1 ;; esac
	[ "${before##*:}" = "$bytes" ] || exit 1
	exec 4<"$file" || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/4)" = "$before" ] || exit 1
	hash="$(timeout -k 1 30 sha256sum /proc/self/fd/4)" || exit 1
	[ "${hash%% *}" = "$expected" ] &&
		[ "$(stat -Lc "$shape" /proc/self/fd/4)" = "$before" ] &&
		[ -f "$file" ] && [ ! -L "$file" ] &&
		[ "$(readlink -f "$file")" = "$file" ] &&
		[ "$(stat -c "$shape" "$file")" = "$before" ] || exit 1
	printf '%s\n' "$before"
)

observed_split_cohort() (
	# Reuse the checked source's root-only, fixed-path dual-volume verifier.
	# Run only the exact bounded sibling bytes, never a device/package callback.
	script=./check-first-install.sh
	[ -f "$script" ] && [ ! -L "$script" ] || exit 1
	code=$(dd if="$script" bs=22529 count=1 2>/dev/null && printf .) || exit 1
	code=${code%.}
	digest=$(printf '%s' "$code" | sha256sum) || exit 1
	[ "${digest%% *}" = be89d616646a7d0d5e2e08ff46a3671f077da51f778185a28021b5e8bd6d7470 ] || exit 1
	result=$(timeout -k 1 75 /bin/sh -c "$code" cohort --verify-disabled-restore-cohort \
		"$app_uuid" "$files_uuid" "$approved_port" "$config_approved" "$binary_pin" \
		"$state_pin" "$registration_pin" "$index_pin") || exit 1
	case "$result" in *[!0-9a-f]*) exit 1;; esac
	[ "${#result}" -eq 64 ] || exit 1
	printf '%s\n' "$result"
)

snapshot_installed_runtime() {
	installed_runtime_member "$runtime_binary" 755 "$binary_bytes" "$binary_pin" &&
		installed_runtime_member "$runtime_init" 755 "$init_bytes" "$init_pin" &&
		installed_runtime_member "$runtime_reader" 644 "$reader_bytes" "$reader_pin"
}
if [ -n "$applied_checksum" ]; then
	# Cross-check the independently verified local-file identity against the
	# verified candidate bytes, not against the current database alone.
	applied_id=$(printf '%s' "${applied_checksum#Q1}" | base64 -d | od -An -v -tx1 | tr -d ' \t\r\n')
	[ "$applied_id" = "$candidate_id" ] || refuse 'approved local-file identity differs from signed candidate APK'
fi
check_digest && [ "$(stat -Lc "$file_shape" "$held")" = "$shape" ] || refuse 'APK changed during inspection'
check_installed_dependencies() {
	local pkg
	for pkg in happy procd uci coreutils-stat coreutils-timeout ucode ucode-mod-uci; do
		apk_local info --installed "$pkg" >/dev/null 2>&1 || return 1
	done
}
check_installed_dependencies ||
	refuse 'expected installed Happy and original dependencies; this is not a fresh-install check'

# A valid signature, ABI and available space do not make a package newer.
# Read the actual installed row (apk info -v need not include its version)
# and let apk compare versions using its own package ordering.
read_installed_version() {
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
}
installed_version="$(read_installed_version)" || refuse 'cannot identify one supported installed Happy APK version'
# Both extracted versions already have the X.Y.Z-rN shape. Match the
# producer's four canonical decimal components before trusting APK ordering.
printf '%s\n' "$installed_version" "$candidate_version" | awk -F '[.r-]' '
	{
		if (NF != 5 || $4 != "") exit 1
		for (i=1; i<=5; i++)
			if (length($i)>6 || $i~/^0[0-9]/) exit 1
	}
	END { if (NR!=2) exit 1 }
' || refuse 'installed or candidate version is outside the Happy APK build format'
if [ -n "$applied_checksum" ]; then
	[ "$installed_version" = "$candidate_version" ] || refuse 'installed Happy version differs from approved APK'
else
	ordering="$(apk_local version --test "$installed_version" "$candidate_version")" ||
		refuse 'cannot compare installed and candidate Happy APK versions'
	[ "$ordering" = '<' ] || refuse 'normal upgrade requires a strictly newer Happy APK'
fi

# Stock libuci checks /var/run/uci before /etc/config, and an unreadable
# or malformed delta can disappear from "changes". Do not accept either.
# A successful commit may leave an empty saved delta file.
check_uci_layers() (
	local override=/var/run/uci/happy delta=/tmp/.uci/happy file dir
	for file in "$override" "$delta"; do
		dir=${file%/*}
		[ ! -L "$dir" ] && [ ! -L "$file" ] || exit 1
		if [ -e "$dir" ]; then
			[ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] || exit 1
		fi
	done
	[ ! -e "$override" ] || exit 1
	if [ -e "$delta" ]; then
		[ -f "$delta" ] && [ "$(stat -c '%u:%h:%s' "$delta")" = 0:1:0 ] || exit 1
	fi
)
check_committed_uci() (
	check_uci_layers || exit 1
	local section
	section="$(uci -q get happy.main 3<&- 4<&- 2>/dev/null)" && [ "$section" = happy ] || exit 1
	{ uci -q changes happy 3<&- 4<&- 2>/dev/null || printf 'failed\n'; } |
		awk 'END {exit (NR != 0)}' || exit 1
	check_uci_layers
)

snapshot_installed_happy_config() (
	# APK may preserve administrator UCI, but a changed setting cannot share
	# the earlier space/solver receipt. Hash the held file and bracket libuci's
	# normal path lookup with identity checks.
	local config="$1" shape='%u:%g:%a:%h:%d:%i:%s:%Y:%Z' before size digest
	[ -f "$config" ] && [ ! -L "$config" ] &&
		[ "$(readlink -f "$config")" = "$config" ] || exit 1
	before="$(stat -c "$shape" "$config")" || exit 1
	case "$before" in 0:0:600:1:*|0:0:644:1:*) ;; *) exit 1 ;; esac
	size="${before%:*:*}"
	size="${size##*:}"
	case "$size" in ''|*[!0-9]*) exit 1 ;; esac
	[ "${#size}" -le 7 ] && [ "$size" -gt 0 ] && [ "$size" -le 1048576 ] || exit 1
	exec 4<"$config" || exit 1
	[ "$(stat -Lc "$shape" /proc/self/fd/4)" = "$before" ] || exit 1
	check_committed_uci || exit 1
	digest="$(sha256sum /proc/self/fd/4)" || exit 1
	[ ! -L "$config" ] && [ "$(readlink -f "$config")" = "$config" ] &&
		[ "$(stat -c "$shape" "$config")" = "$before" ] &&
		[ "$(stat -Lc "$shape" /proc/self/fd/4)" = "$before" ] || exit 1
	printf '%s %s\n' "$before" "${digest%% *}"
)
config_path=/etc/config/happy
config_snapshot="$(snapshot_installed_happy_config "$config_path")" ||
	refuse 'installed Happy UCI unavailable, invalid, overridden or pending; review before stopping Happy'
recheck_installed_config() {
	[ "$(snapshot_installed_happy_config "$config_path")" = "$config_snapshot" ] ||
		refuse 'installed Happy UCI changed during inspection; keep Happy running'
}

# This workflow is qualified for one firmware filesystem. Do not estimate
# space for separate package destination mounts or other installations.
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
# A preserved /etc file can leave a pending merge at the APK conflict
# destination. Never treat an unreadable directory as evidence of absence.
check_pending_merges() {
	local path dir entries
	for path in /etc/config/happy.apk-new /etc/init.d/happy.apk-new; do
		dir=${path%/*}
		[ -d "$dir" ] && [ ! -L "$dir" ] && [ -x "$dir" ] &&
			entries="$(ls -1 "$dir")" ||
			refuse "cannot verify absence of $path; keep Happy running"
		printf '%s\n' "$entries" | awk '$0 == "happy.apk-new" { exit 1 }' &&
			[ ! -L "$path" ] && [ ! -e "$path" ] ||
			refuse "preserve and review $path before upgrading; keep Happy running"
	done
}
check_package_destinations() {
	local device dir helper_parent helper_dir
	device="$(stat -Lc '%F:%d' /usr/sbin)" || refuse 'cannot identify the package filesystem'
	case "$device" in directory:[0-9]*) ;; *) refuse 'cannot identify the package filesystem' ;; esac
	for dir in / /usr/sbin /usr/share/doc/happy /etc/config /etc/init.d /etc/apk /lib/apk /lib/apk/db /lib/apk/packages; do
		[ "$(stat -Lc '%F:%d' "$dir")" = "$device" ] ||
			refuse 'package paths are not on one supported firmware filesystem'
		# A direct file mount may prevent replacement even when writable.
		# Docs and the package database also have managed nested content.
		case "$dir" in
			/usr/share/doc/happy|/lib/apk/db) check_package_mount "$dir" 1 ;;
			# Protected /etc files may also be written to the stock APK
			# conflict destination when local contents are preserved.
			/etc/config|/etc/init.d) check_package_mount "$dir" 0 'happy happy.apk-new' ;;
			/usr/sbin) check_package_mount "$dir" 0 happy ;;
			/etc/apk) check_package_mount "$dir" 0 world ;;
			/lib/apk/packages) check_package_mount "$dir" 0 'happy.conffiles happy.conffiles_static happy.list' ;;
			*) check_package_mount "$dir" ;;
		esac
	done
	# The current package installs the typed UCI reader in a private libexec
	# directory. An older installed APK may legitimately not have this directory
	# yet; in that case, check the existing parent and the future destination.
	helper_parent=/usr/libexec
	helper_dir=$helper_parent/happy
	[ "$(stat -Lc '%F:%d' "$helper_parent")" = "$device" ] ||
		refuse 'package paths are not on one supported firmware filesystem'
	check_package_mount "$helper_parent" 0 happy
	if [ -e "$helper_dir" ] || [ -L "$helper_dir" ]; then
		[ "$(stat -Lc '%F:%d' "$helper_dir")" = "$device" ] ||
			refuse 'package paths are not on one supported firmware filesystem'
	fi
	check_package_mount "$helper_dir" 0 openwrt-split-uci.uc
	check_pending_merges
}
check_package_destinations
read_package_capacity() {
	local available report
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
	printf '%s\n' "$report"
}
if [ -z "$applied_checksum" ]; then
	report="$(read_package_capacity)" || exit 1
else
	[ "${config_snapshot##* }" = "$config_approved" ] || refuse 'committed Happy UCI differs from independently approved copy'
fi
if [ "$resolve_offline" -eq 1 ] || [ -n "$applied_checksum" ]; then
	# The stock applet uses a local .apk pathname, not an anonymous FD.
	# Recheck the safe pathname and held bytes around the no-commit plan.
	snapshot_package_state() {
		[ -f /etc/apk/world ] && [ ! -L /etc/apk/world ] &&
			[ -f /lib/apk/db/installed ] && [ ! -L /lib/apk/db/installed ] &&
			sha256sum /etc/apk/world /lib/apk/db/installed
	}
	version="$(apk_local --version)" || refuse 'cannot identify the stock offline solver'
	case "$version" in
		'apk-tools 3.0.5, compiled for '*) ;;
		*) refuse 'offline resolver is supported only with the verified apk-tools 3.0.5 interface' ;;
	esac
	before="$(snapshot_package_state)" || refuse 'cannot verify the installed APK state for offline resolution'
	world_binding="$(awk -v installed="$installed_version" -v prior="$prior_checksum" '
		$0 == "happy" { entries++; good++; binding="repo"; next }
		# The documented signed-source install pins the exact version.
		# Unlike a local APK constraint, this does not bind package bytes;
		# require the independently approved installed repository identity.
		prior != "" && $0 == "happy=" installed { entries++; good++; binding="repo"; next }
		substr($0,1,7) == "happy><" {
			entries++
			p = substr($0,8)
			if (length(p)==30 && p ~ /^Q1[A-Za-z0-9+\/]+=$/) { good++; binding=p }
			next
		}
		/^[[:space:]]*!?happy([[:space:]@<>=!~]|$)/ { entries++ }
		END {if (entries!=1 || good!=1) exit 1; print binding}
	' /etc/apk/world)" || refuse 'installed Happy APK and world entry do not form one supported installation'
	# apk-tools 3.0.5's stock installed DB uses paragraph records. A direct
	# local APK pins its installed package checksum in world.
	awk -v expected_version="$installed_version" -v expected_arch="$arch" -v binding="$world_binding" -v prior="$prior_checksum" '
		BEGIN { RS=""; FS="\n" }
		{
			p=hp=v=a=c=0
			vv=aa=cc=""
			for(i=1;i<=NF;i++) {
				tag=substr($i,1,2); y=substr($i,3)
				if (tag=="P:") { p++; if(y=="happy") hp++ }
				if (tag=="V:") { v++; vv=y }
				if (tag=="A:") { a++; aa=y }
				if (tag=="C:") { c++; cc=y }
			}
			if (hp) {
				n++
				if (hp==1 && p==1 && v==1 && a==1 && c==1 &&
				    vv==expected_version && aa==expected_arch && length(cc)==30 &&
				    cc ~ /^Q1[A-Za-z0-9+\/]+=$/ && (binding=="repo" || cc==binding) &&
				    (prior=="" || cc==prior)) good++
			}
		}
		END {exit !(n==1 && good==1)}
	' /lib/apk/db/installed || refuse 'installed Happy APK version, architecture or checksum is inconsistent with the approved input'
	if [ -n "$applied_checksum" ]; then
		[ "$world_binding" = "$applied_checksum" ] ||
			refuse 'expected exactly the approved local-file Happy world constraint'
		recheck_stock_release
		check_package_destinations
		runtime_snapshot="$(snapshot_installed_runtime 2>/dev/null)" ||
			refuse 'installed Happy runtime files differ from approved APK; keep Happy stopped'
		if [ "$verify_split_cohort" -eq 1 ]; then
			old_cohort=$(observed_split_cohort) || refuse 'cannot verify original split recovery cohort; preserve both volumes'
		fi
		check_installed_dependencies && [ "$(read_installed_version)" = "$candidate_version" ] ||
			refuse 'installed Happy or its dependencies changed during readback'
		recheck_candidate || refuse 'approved APK pathname or bytes changed during readback'
		recheck_installed_config
		[ "$(snapshot_installed_runtime 2>/dev/null)" = "$runtime_snapshot" ] ||
			refuse 'installed Happy runtime files changed during readback; keep Happy stopped'
		recheck_stock_release
		check_package_destinations
		recheck_installed_config
		if [ "$verify_split_cohort" -eq 1 ]; then
			[ "$(observed_split_cohort)" = "$old_cohort" ] ||
				refuse 'original split recovery cohort changed or is unconfirmed; preserve both volumes'
			[ "$(snapshot_installed_runtime 2>/dev/null)" = "$runtime_snapshot" ] ||
				refuse 'installed Happy runtime files changed during split readback'
			recheck_candidate || refuse 'approved APK changed during split readback'
			recheck_installed_config
		fi
		[ "$(snapshot_package_state)" = "$before" ] ||
			refuse 'installed package state changed during readback'
		if [ "$verify_split_cohort" -eq 1 ]; then
			printf 'Happy APK readback matched %s, signed runtime files, approved UCI and three approved cold-backup members on the original split volumes; no package or service operation applied\n' "$candidate_version"
		else
			printf 'Happy APK readback matched %s, signed runtime files and the approved UCI; no package operation applied\n' "$candidate_version"
		fi
		exit 0
	fi
	recheck_candidate || refuse 'approved APK pathname or bytes changed before offline resolution'
	{
		apk_local add --simulate --scripts=no --commit-hooks=no --progress=no "$candidate" 2>&1 ||
			printf '\nHAPPY_OFFLINE_SOLVER_REFUSED\n'
	} | awk -v prior="$installed_version" -v nextv="$candidate_version" '
		/^\([0-9]+\/[0-9]+\) / {
			actions++
			if ($0 == "(1/1) Upgrading happy (" prior " -> " nextv ")") exact++
			next
		}
		/^OK: / { summaries++; next }
		/^[[:space:]]*$/ { next }
		{ bad=1 }
		END {exit !(actions==1 && exact==1 && summaries==1 && !bad)}
	' || refuse 'offline solver did not produce only the approved Happy upgrade; keep Happy running'
	after="$(snapshot_package_state)" || refuse 'cannot recheck installed APK state after offline resolution'
	[ "$before" = "$after" ] && verify_package_arch && recheck_candidate || refuse 'installed state or approved APK changed during offline resolution'
	# The solver may have waited while another process changed the mount
	# or consumed space. Do not return the old checks as a current pass.
	check_package_destinations
	report="$(read_package_capacity)" || exit 1
	recheck_candidate || refuse 'approved APK pathname or bytes changed during inspection'
	recheck_stock_release
	recheck_package_state() {
		local final
		final="$(snapshot_package_state)" && [ "$before" = "$final" ] ||
			refuse 'installed APK state changed before the offline plan receipt; keep Happy running'
	}
	# Keep the bound check before the final UCI read. Neither plan may
	# reuse the solver's result if world or installed changed meanwhile.
	if [ -n "$prior_checksum" ]; then recheck_package_state; fi
	check_pending_merges
	recheck_installed_config
	recheck_package_state
	if [ -n "$prior_checksum" ]; then
		printf 'Happy APK offline plan verified and bound to the independently approved prior package: %s -> %s; no package operation applied\n' "$installed_version" "$candidate_version"
	else
		printf 'Happy APK offline plan verified: %s -> %s; prior package not independently bound; no package operation applied\n' "$installed_version" "$candidate_version"
	fi
else
	recheck_candidate || refuse 'approved APK pathname or bytes changed during inspection'
	recheck_stock_release
	check_pending_merges
	recheck_installed_config
	# Space-only mode has no solver database snapshot. Do not advise a
	# stop using an obsolete version or an already removed dependency.
	check_installed_dependencies && current_version="$(read_installed_version)" &&
		[ "$current_version" = "$installed_version" ] ||
		refuse 'installed Happy version or dependencies changed or unavailable; keep Happy running'
fi
printf 'Happy APK space-only check passed: %s\n' "$report"
