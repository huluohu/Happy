#!/usr/bin/env python3
"""Add Happy's fresh-only guard to the exact QDK 2.5.4 amd64 installer source."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("qdk_project", HERE/"prepare-qdk-project.py")
QDK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QDK)
INSTALLER_SHA256 = "273f0f46fc18620680e67d6096c59fc8cbe81359877147045a424d7d79dd86b1"
INIT = b"\ninit(){\n"
BEFORE_LIST = b"\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
PRE_INSTALL = b"\npre_install(){\n"

# QDK expands this here-document when it creates .uninstall.sh. Escape
# command substitution and exit codes for the later service calls.
REMOVE_CALLBACKS = b"""
if [ -x $SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM ]; then
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM stop
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM remove
	$CMD_SLEEP 5
	$CMD_SYNC
fi
"""
CHECKED_CALLBACKS = rb"""
(
    happy_hook="$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM"
    happy_alias="$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM"
    for action in stop remove; do
        [ -L "\$happy_alias" ] && [ -f "\$happy_hook" ] &&
            [ ! -L "\$happy_hook" ] && [ -x "\$happy_hook" ] || exit 1
        target=\$(PATH=/bin:/usr/bin readlink -f "\$happy_alias") || exit 1
        [ -n "\$target" ] && [ "\$target" = "\$happy_hook" ] || exit 1
        "\$happy_hook" "\$action" || exit \$?
    done
) || exit \$?
$CMD_SLEEP 5
$CMD_SYNC
"""


# QDK expands the reviewed fragment in this same here-document. Start
# with a successful no-op for empty or comment-only hooks. Preserve shell
# scope and check the final status at removal time, not generation time.
PRE_REMOVE = b"\n$PKG_PRE_REMOVE\n"
CHECKED_PRE_REMOVE = rb"""
:
$PKG_PRE_REMOVE
case \$? in
    0) ;;
    *) exit \$? ;;
esac
"""


# Build fields may now occupy our own registry section. Do not repeat
# registry admission here. Claim just the fresh leaf; never accept an
# intervening directory or let a failed mkdir run a hook or extraction.
FRESH_DIRECTORY = rb"""
    (
        base=$SYS_QPKG_INSTALL_PATH
        case "$base" in /*) ;; *) exit 1 ;; esac
        canonical=$(CDPATH= cd -P -- "$base" && pwd -P) || exit 1
        [ "$canonical" = "$base" ] && [ "$base" != / ] &&
            [ "$QPKG_NAME" = Happy ] && [ "$SYS_QPKG_DIR" = "$base/Happy" ] || exit 1
        /bin/mkdir "$SYS_QPKG_DIR"
    ) || exit 1
"""


def insert_guard(vendor, guard):
    pairs = (
        (REMOVE_CALLBACKS, CHECKED_CALLBACKS),
        (b"\n\t$CMD_MKDIR -p $SYS_QPKG_DIR\n", FRESH_DIRECTORY),
        (PRE_REMOVE, CHECKED_PRE_REMOVE),
        (INIT, b"\n" + guard.rstrip() + b"\n" + INIT
         + b"\tassign_base\n\thappy_qdk_require_fresh_target\n"),
        (BEFORE_LIST, b"\n\tassign_arch\n\n\thappy_qdk_require_fresh_target\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"),
        (PRE_INSTALL, PRE_INSTALL + b"\thappy_qdk_require_fresh_target\n"),
    )
    for old, new in pairs:
        QDK.need(vendor.count(old) == 1, "unexpected vendor installer structure")
        vendor = vendor.replace(old, new, 1)
    return vendor


# Fresh only: a service left by another install is not ours to stop or
# replace. Verify the actual host tool before QDK begins registration.
SERVICE_LINKS = rb"""		$CMD_LN -sf "$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM" "$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM"
		$CMD_LN -sf "$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM" "$SYS_STARTUP_DIR/QS${QPKG_RC_NUM}${QPKG_NAME}"
		local shutdown_rc_num="$(printf "%03d" $($CMD_EXPR 1000 - $QPKG_RC_NUM))"
		$CMD_LN -sf "$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM" "$SYS_SHUTDOWN_DIR/QK${shutdown_rc_num}${QPKG_NAME}"
		$CMD_CHMOD 755 "$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM"
"""
SERVICE_CHECKS = rb"""
happy_qdk_require_link_tool() {
    # Unknown BusyBox versions or stripped usage must not fall back to
    # ln -s (which can follow a directory) or ln -sf (which can unlink).
    if ! LC_ALL=C /bin/ln --help 2>&1 | LC_ALL=C /bin/awk '
        /^[[:space:]]*-T,[[:space:]]+--no-target-directory([[:space:]]|$)/ { ok = 1 }
        /^Usage: ln \[-[a-zA-Z]*T[a-zA-Z]*\][[:space:]]/ { ok = 1 }
        END { exit !ok }
    '; then
        printf '%s\n' 'Happy QPKG refused: /bin/ln must explicitly support -T.' >&2
        exit 1
    fi
}

happy_qdk_require_unused_links() (
    [ "$QPKG_NAME" = Happy ] && [ "$QPKG_RC_NUM" = 101 ] &&
        [ "$QPKG_SERVICE_PROGRAM" = Happy.sh ] || exit 1
    for dir in "$SYS_INIT_DIR" "$SYS_STARTUP_DIR" "$SYS_SHUTDOWN_DIR"; do
        [ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] && [ -w "$dir" ] || exit 1
    done
    # A retained numeric-priority alias may become active again when the
    # new service is registered. Do not adopt or unlink such an alias.
    set +f
    for entry in "$SYS_STARTUP_DIR"/QS*Happy "$SYS_SHUTDOWN_DIR"/QK*Happy; do
        [ -L "$entry" ] || [ -e "$entry" ] || continue
        number=${entry##*/}
        number=${number#??}
        case "${number%Happy}" in ''|*[!0-9]*) continue ;; esac
        printf '%s\n' 'Happy QPKG refused: existing service priority entry; check prior registration.' >&2
        exit 1
    done
    for file in "$SYS_INIT_DIR/Happy.sh" "$SYS_STARTUP_DIR/QS101Happy" "$SYS_SHUTDOWN_DIR/QK899Happy"; do
        [ ! -e "$file" ] && [ ! -L "$file" ] || exit 1
    done
)

happy_qdk_register_links() (
    case "$SYS_CPU_ARCH" in x86_64|arm_64) ;; *) exit 1 ;; esac
    happy_qdk_require_unused_links || exit 1
    hook="$SYS_QPKG_DIR/Happy.sh"
    service="$SYS_INIT_DIR/Happy.sh"
    [ -f "$hook" ] && [ ! -L "$hook" ] || exit 1
    /bin/chmod 755 "$hook" || exit 1
    # Never remove an entry on failure. A partial install needs review.
    /bin/ln -sT "$hook" "$service" || exit 1
    /bin/ln -sT "$service" "$SYS_STARTUP_DIR/QS101Happy" || exit 1
    /bin/ln -sT "$service" "$SYS_SHUTDOWN_DIR/QK899Happy" || exit 1
)
"""


def guard_registration(vendor):
    before = b"\nmain(){\n\tset_progress_begin\n"
    pairs = (
        (before, SERVICE_CHECKS + b"\nmain(){\n\thappy_qdk_require_link_tool\n"
         b"\thappy_qdk_require_unused_links || exit 1\n\tset_progress_begin\n"),
        (PRE_INSTALL, PRE_INSTALL + b"\thappy_qdk_require_unused_links || exit 1\n"),
        (b"\n\tstop_service\n", b"\n\thappy_qdk_require_unused_links || exit 1\n"),
        (SERVICE_LINKS, b"\t\thappy_qdk_register_links || exit 1\n"),
    )
    for old, new in pairs:
        QDK.need(vendor.count(old) == 1, "unexpected vendor service registration")
        vendor = vendor.replace(old, new, 1)
    return vendor


# The stock dispatcher returns cd's result, and service callbacks can be
# masked by sleep/sync. Only patch the byte-pinned fresh installer.
INSTALL_LOG = b"\n\t##system pop up log when QPKG has installed\n"
STATUS_CALL = b"\n\t# This also starts the service program if the QPKG is enabled.\n\tset_qpkg_status\n"
CHECK_ROUTINE = rb"""
call_defined_routine(){
    if command -v "$1" >/dev/null 2>&1; then
        "$1" || exit "$?"
    else
        case "$1" in pkg_pre_install|pkg_post_install) exit 1 ;; esac
    fi
    cd "$SYS_EXTRACT_DIR" || exit 1
}
"""
START_HOOK = rb"""
happy_qdk_start_hook() (
    [ "$QPKG_SERVICE_PROGRAM" = Happy.sh ] || exit 1
    hook="$SYS_QPKG_DIR/Happy.sh"
    alias_path="$SYS_INIT_DIR/Happy.sh"
    [ -L "$alias_path" ] && [ -f "$hook" ] && [ ! -L "$hook" ] && [ -x "$hook" ] || exit 1
    resolved=$(PATH=/bin:/usr/bin readlink -f "$alias_path") || exit 1
    [ "$resolved" = "$hook" ] || exit 1
    # Enabling the package is a separate registry operation after the
    # outer payload check; verify immutable bytes at the callback boundary.
    happy_qdk_profile_matches || exit 1
    "$hook" start
)
"""
CHECK_START = rb"""
start_service(){
    happy_qdk_start_hook || return 1
    $CMD_SLEEP 5 || return 1
    $CMD_SYNC || return 1
    if ! happy_qdk_profile_matches; then
        printf '%s\n' 'Happy payload not confirmed after start. The service may already be running; inspect before retrying.' >&2
        return 1
    fi
}
"""
# register_qpkg returns the last optional setter's result, not evidence
# that the required App Center fields were actually persisted.
REGISTRY = rb"""
happy_qdk_field() (
    # As on removal, preserve line endings across command substitution.
    [ -n "$2" ] || exit 1
    actual=$("$CMD_GETCFG" Happy "$1" -f "$SYS_QPKG_CONFIG_FILE" && printf '.') || exit 1
    [ "$actual" = "$2." ] || [ "$actual" = "$(printf '%s\n.' "$2")" ]
)

happy_qdk_registry() (
    [ "$QPKG_NAME" = Happy ] && [ "$QPKG_SERVICE_PROGRAM" = Happy.sh ] &&
    [ "$QPKG_RC_NUM" = 101 ] && [ "$SYS_QPKG_DIR" = "$SYS_QPKG_INSTALL_PATH/Happy" ] &&
    happy_qdk_field Name Happy &&
    happy_qdk_field Version "$QPKG_VER" &&
    happy_qdk_field FW_Ver_Min "$QTS_MINI_VERSION" &&
    happy_qdk_field Install_Path "$SYS_QPKG_DIR" &&
    happy_qdk_field Shell "$SYS_QPKG_DIR/Happy.sh" &&
    happy_qdk_field RC_Number 101 &&
    happy_qdk_links_match &&
    { [ "$#" = 0 ] || happy_qdk_field Enable "$1"; } && exit 0
    printf '%s\n' 'Happy registration not confirmed. Check App Center and service state before retrying.' >&2
    exit 1
)
"""
CHECK_STATUS = rb"""
set_qpkg_status(){
    happy_qdk_registry || return 1
    case "$SYS_QPKG_SERVICE_ENABLED" in
        TRUE)
            enable_qpkg && happy_qdk_registry TRUE || return 1
            if ! start_service; then
                happy_qdk_registry && disable_qpkg
                return 1
            fi
            ;;
        FALSE) disable_qpkg || return 1 ;;
        *) return 1 ;;
    esac
    happy_qdk_registry "$SYS_QPKG_SERVICE_ENABLED"
}
"""


def guard_callback_results(vendor):
    for function, replacement in (
        (b"call_defined_routine", CHECK_ROUTINE),
        (b"start_service", START_HOOK + CHECK_START),
        # Reuse the uninstaller's literal-link comparison. Here the code
        # runs directly, outside that script's expanding here-document.
        (b"set_qpkg_status", LINK_CHECKS.replace(rb"\$", b"$") + REGISTRY + CHECK_STATUS),
    ):
        header = b"\n" + function + b"(){\n"
        QDK.need(vendor.count(header) == 1, "unexpected vendor callback header")
        start = vendor.index(header)
        end = vendor.find(b"\n}\n", start + len(header))
        QDK.need(end >= 0, "missing vendor callback end")
        vendor = vendor[:start] + replacement + vendor[end + 3:]
    pairs = (
        (b"\n\tregister_qpkg\n", b"\n\tregister_qpkg\n\thappy_qdk_registry || exit 1\n"),
        (STATUS_CALL, b"\n"),
        (INSTALL_LOG, b"\n\tset_qpkg_status || exit 1\n" + INSTALL_LOG),
    )
    for old, new in pairs:
        QDK.need(vendor.count(old) == 1, "unexpected vendor callback structure")
        vendor = vendor.replace(old, new, 1)
    return vendor


# Only our exact registration belongs to this package. QDK's recursive
# suffix match can also select another application's QS101OtherHappy.
CLEANUP_HEADER = b"# Remove QPKG directory, init-scripts, and icons.\n"
REMOVE_LINKS = rb"""$CMD_RM -f "$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM"
$CMD_FIND $SYS_STARTUP_DIR -type l -name 'QS*${QPKG_NAME}' | $CMD_XARGS $CMD_RM -f
$CMD_FIND $SYS_SHUTDOWN_DIR -type l -name 'QK*${QPKG_NAME}' | $CMD_XARGS $CMD_RM -f
"""
# As for the callback guards, defer the checks to uninstall time.
LINK_CHECKS = rb"""
happy_qdk_link_matches() (
    [ -L "\$1" ] || exit 1
    actual=\$(PATH=/bin:/usr/bin readlink "\$1" && printf '.') || exit 1
    [ "\$actual" = "\$(printf '%s\n.' "\$2")" ]
)
happy_qdk_links_match() (
    happy_qdk_link_matches "$SYS_INIT_DIR/Happy.sh" "$SYS_QPKG_DIR/Happy.sh" &&
    happy_qdk_link_matches "$SYS_STARTUP_DIR/QS101Happy" "$SYS_INIT_DIR/Happy.sh" &&
    happy_qdk_link_matches "$SYS_SHUTDOWN_DIR/QK899Happy" "$SYS_INIT_DIR/Happy.sh"
)
"""
EXACT_REMOVAL = rb"""
happy_qdk_links_match || exit 1
$CMD_RM -f "$SYS_STARTUP_DIR/QS101Happy" || exit 1
$CMD_RM -f "$SYS_SHUTDOWN_DIR/QK899Happy" || exit 1
$CMD_RM -f "$SYS_INIT_DIR/Happy.sh" || exit 1
"""


def guard_unregistration(vendor):
    loop = b"for action in stop remove; do\n"
    QDK.need(CHECKED_CALLBACKS.count(loop) == 1, "missing uninstall callback loop")
    callbacks = CHECKED_CALLBACKS.replace(
        loop,
        b"for action in stop remove; do\n        happy_qdk_links_match || exit 1\n")
    for old, new in (
        (CHECKED_CALLBACKS, LINK_CHECKS + callbacks),
        (CLEANUP_HEADER, b"happy_qdk_links_match || exit 1\n" + CLEANUP_HEADER),
        (REMOVE_LINKS, EXACT_REMOVAL),
    ):
        QDK.need(vendor.count(old) == 1, "unexpected vendor uninstall structure")
        vendor = vendor.replace(old, new, 1)
    return vendor



# Pin the same six ownership fields as fresh registration, not Enable:
# a legitimate stop can disable a service. Re-read at uninstall time. The
# surrounding file observations catch visible drift, not an atomic QTS
# transaction, generation receipt or independent proof of worker shutdown.
REMOVAL_REGISTRATION = rb"""
happy_qdk_registration_matches() (
    registry="$SYS_QPKG_CONFIG_FILE"
    reader="$CMD_GETCFG"
    version="$QPKG_VER"
    minimum="$QTS_MINI_VERSION"
    target="$SYS_QPKG_DIR"
""" + rb"""
    stamp() {
        [ -f "$registry" ] && [ ! -L "$registry" ] && [ -r "$registry" ] || return 1
        /bin/stat -c '%d:%i:%s' "$registry" || return 1
        PATH=/bin:/usr/bin sha256sum < "$registry"
    }
    field() {
        [ -n "$2" ] || return 1
        # Preserve trailing newlines so a second, empty line isn't ignored.
        got=$("$reader" Happy "$1" -f "$registry" && printf '.') || return 1
        [ "$got" = "$2." ] || [ "$got" = "$(printf '%s\n.' "$2")" ]
    }
    first=$(stamp) || exit 1
    field Name Happy && field Version "$version" && field FW_Ver_Min "$minimum" &&
        field Install_Path "$target" && field Shell "$target/Happy.sh" &&
        field RC_Number 101 || exit 1
    last=$(stamp) || exit 1
    [ "$first" = "$last" ]
)
""".replace(b"$", rb"\$")


# These tests are embedded in QDK's here-document. Expand the physical
# installation name and identity once, not the uninstaller's shell variables.
TREE_BOUNDARY = rb"""
happy_qdk_removal_ready() (
    root="$SYS_QPKG_DIR"
    installed="$identity"
""" + rb"""
    happy_qdk_registration_matches && happy_qdk_links_match || exit 1
    [ -n "$installed" ] && [ -d "$root" ] && [ ! -L "$root" ] &&
        [ "$(CDPATH= cd -P "$root" && pwd -P)" = "$root" ] &&
        [ "$(/bin/stat -c '%d:%i' "$root")" = "$installed" ] || exit 1
    # A bind mount can have the same device number as the package.
    # Compare complete, decoded mount points, not devices or substrings.
    LC_ALL=C HAPPY_PACKAGE="$root" /bin/awk '
        BEGIN {
            pkg = ENVIRON["HAPPY_PACKAGE"]
            slash = sprintf("%c", 92)
            charmap["040"]=" "; charmap["011"]=sprintf("%c",9)
            charmap["012"]=sprintf("%c",10); charmap["134"]=slash
        }
        function decoded(s,    pos, out, code) {
            while ((pos=index(s,slash)) != 0) {
                code=substr(s,pos+1,3)
                if (!(code in charmap)) { bad=1; return "" }
                out=out substr(s,1,pos-1) charmap[code]
                s=substr(s,pos+4)
            }
            return out s
        }
        {
            for (i=7; i<=NF && $i!="-"; i++) {}
            if (i+3!=NF || $1!~/^[0-9]+$/ || $2!~/^[0-9]+$/ || $3!~/^[0-9]+:[0-9]+$/ ||
                substr($4,1,1)!="/" || substr($5,1,1)!="/") { bad=1; exit }
            point=decoded($5)
            if (point=="/") root_seen=1
            if (point==pkg || index(point,pkg "/")==1) { bad=1; exit }
        }
        END { exit (bad || !root_seen || substr(pkg,1,1)!="/") }
    ' < /proc/self/mountinfo || exit 1
    [ ! -L "$root" ] && [ "$(CDPATH= cd -P "$root" && pwd -P)" = "$root" ] &&
        [ "$(/bin/stat -c '%d:%i' "$root")" = "$installed" ]
)
""".replace(b"$", rb"\$")

OLD_TREE_CLEANUP = rb"""if which rsync >/dev/null 2>&1; then
	$CMD_MKDIR -p /tmp/qpkg_blankdir
	rsync -a --delete /tmp/qpkg_blankdir "$SYS_QPKG_DIR"
	$CMD_RM -fr "$SYS_QPKG_DIR"
fi
$CMD_RM -fr "$SYS_QPKG_DIR"
"""
# No second recursive pass after the original package root is gone.
CHECKED_TREE_CLEANUP = rb"""happy_qdk_removal_ready || exit 1
# Only remove the original checked tree. No shared scratch directory, copy,
# or preliminary recursive pass is needed for a fresh-only package.
$CMD_RM -fr "$SYS_QPKG_DIR" || exit 1
"""


REMOVE_ICONS = rb"""$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}.gif"
$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}_80.gif"
$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}_gray.gif"
"""


def guard_removal_tree(vendor):
    assets = EXACT_REMOVAL + REMOVE_ICONS
    loop = b"for action in stop remove; do\n        happy_qdk_links_match || exit 1\n"
    for old, new in (
        (LINK_CHECKS, LINK_CHECKS + REMOVAL_REGISTRATION + TREE_BOUNDARY),
        (assets, assets.replace(b"$CMD_RM", b"happy_qdk_registration_matches || exit 1\n$CMD_RM")),
        (b"\n$CMD_SLEEP 5\n$CMD_SYNC\n", b"\n$CMD_SLEEP 5 || exit 1\n$CMD_SYNC || exit 1\n"),
        (loop, loop.replace(b"happy_qdk_links_match", b"happy_qdk_removal_ready")),
        (CHECKED_PRE_REMOVE, b"\nhappy_qdk_removal_ready || exit 1\n" + CHECKED_PRE_REMOVE),
        (CLEANUP_HEADER + OLD_TREE_CLEANUP, CLEANUP_HEADER + CHECKED_TREE_CLEANUP),
    ):
        QDK.need(vendor.count(old) == 1, "unexpected QDK package-tree removal")
        vendor = vendor.replace(old, new, 1)
    return vendor


# QDK copies qpkg.cfg into the control archive. Clear inherited state
# before sourcing that reviewed file. A missing marker cannot convert a
# staged local actor into an ordinary auto-start installation.
LOCAL_CONTROL = rb"""
happy_actor_v1=
happy_vendor_v1=
. qpkg.cfg
readonly happy_actor_v1 happy_vendor_v1

happy_qdk_profile_matches() (
    root=$SYS_QPKG_DIR
    if [ -z "$happy_actor_v1" ]; then
        for item in "$root/Happy-local-actor.sh" "$root/bin/happy-qnap-owned-start"; do
            [ ! -e "$item" ] && [ ! -L "$item" ] || exit 1
        done
        expected=$happy_vendor_v1
        set -- bin/happy share/source.json Happy.sh
    else
        [ -z "$happy_vendor_v1" ] && [ "$SYS_QPKG_SERVICE_ENABLED" = FALSE ] || exit 1
        expected=$happy_actor_v1
        set -- bin/happy share/source.json Happy.sh Happy-local-actor.sh bin/happy-qnap-owned-start
    fi
    [ "$root" = "$SYS_QPKG_INSTALL_PATH/Happy" ] || exit 1
    for dir in "$root" "$root/bin" "$root/share"; do
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(cd -P "$dir" && pwd -P)" = "$dir" ] || exit 1
        case "$(/bin/stat -c '%u:%a' "$dir")" in 0:755|0:750|0:700) ;; *) exit 1 ;; esac
    done
    observed=$SYS_CPU_ARCH
    for name in "$@"; do
        file=$root/$name
        mode=755
        [ "$name" != share/source.json ] || mode=644
        [ -f "$file" ] && [ ! -L "$file" ] &&
            [ "$(/bin/stat -c '%u:%a:%h' "$file")" = "0:$mode:1" ] || exit 1
        digest=$(PATH=/bin:/usr/bin sha256sum < "$file") || exit 1
        observed=$observed:${digest%% *}
    done
    [ "$observed" = "$expected" ]
)
"""
FRESH_STATUS_SELECTION = rb"""
happy_qdk_select_fresh_status() {
    if [ -n "$happy_actor_v1" ]; then
        SYS_QPKG_SERVICE_ENABLED=FALSE
    else
        get_qpkg_status || return 1
    fi
    happy_qdk_initial_status=$SYS_QPKG_SERVICE_ENABLED
    readonly happy_qdk_initial_status
}
"""
LOCAL_LINKS = rb"""
    [ "$SYS_QPKG_SERVICE_ENABLED" = "$happy_qdk_initial_status" ] || exit 1
    happy_qdk_profile_matches || exit 1
    if [ "$SYS_QPKG_SERVICE_ENABLED" = FALSE ]; then
        disable_qpkg && happy_qdk_field Enable FALSE || exit 1
    fi
    link_start_stop_script
"""
LOCAL_STATUS = rb"""
set_qpkg_status(){
    [ "$SYS_QPKG_SERVICE_ENABLED" = "$happy_qdk_initial_status" ] || return 1
    happy_qdk_profile_matches || return 1
    if [ -n "$happy_actor_v1" ]; then
        happy_qdk_registry FALSE
        return $?
    fi
    if [ "$happy_qdk_initial_status" = FALSE ]; then
        happy_qdk_registry FALSE || return 1
    fi
"""


def guard_status_read(vendor):
    # The installer is fresh-only, and installation does not authorize a
    # start. Keep explicit values, but a missing Enable selects stopped.
    # A failed reader, including one that printed TRUE, never authorizes a start.
    old = rb"""
get_qpkg_status(){
	SYS_QPKG_SERVICE_ENABLED="$($CMD_GETCFG $QPKG_NAME $SYS_QPKG_CONF_FIELD_ENABLE -d "TRUE" -f $SYS_QPKG_CONFIG_FILE)"
}
"""
    new = rb"""
get_qpkg_status(){
    local observed
    observed=$("$CMD_GETCFG" "$QPKG_NAME" "$SYS_QPKG_CONF_FIELD_ENABLE" -d FALSE -f "$SYS_QPKG_CONFIG_FILE" && printf '.') || return 1
    case "$observed" in
        TRUE.|"$(printf 'TRUE\n.')") SYS_QPKG_SERVICE_ENABLED=TRUE ;;
        FALSE.|"$(printf 'FALSE\n.')") SYS_QPKG_SERVICE_ENABLED=FALSE ;;
        *) return 1 ;;
    esac
}
"""
    QDK.need(vendor.count(old) == 1, "unexpected QDK service selection")
    return vendor.replace(old, new, 1)


def guard_local_actor(vendor):
    for old, new in (
        (b"\n. qpkg.cfg\n", LOCAL_CONTROL + FRESH_STATUS_SELECTION),
        (b"\n\tget_qpkg_status\n", b"\n\thappy_qdk_select_fresh_status || exit 1\n"),
        (b"\n\tlink_start_stop_script\n", LOCAL_LINKS),
        (b"\n\thappy_qdk_registry || exit 1\n",
         b'\n\tif [ "$SYS_QPKG_SERVICE_ENABLED" = FALSE ]; then happy_qdk_registry FALSE; else happy_qdk_registry; fi || exit 1\n'),
        (b"\nset_qpkg_status(){\n", LOCAL_STATUS),
    ):
        QDK.need(vendor.count(old) == 1, "unexpected QDK activation structure")
        vendor = vendor.replace(old, new, 1)
    return vendor


# Fresh targets have no earlier removal script. Do not truncate a file
# left by a hook, or let chmod/sync hide a failed here-document write.
# Keep the reviewed QDK removal body intact; only change its writer.
REMOVAL_WRITER = rb"""
create_uninstall_script() (
    uninstall_script="$SYS_QPKG_DIR/.uninstall.sh"
    . ./package_routines || exit 1
    [ "$SYS_QPKG_DIR" = "$SYS_QPKG_INSTALL_PATH/Happy" ] &&
        [ "$uninstall_script" = "$SYS_QPKG_DIR/.uninstall.sh" ] || exit 1
    [ -d "$SYS_QPKG_DIR" ] && [ ! -L "$SYS_QPKG_DIR" ] &&
        [ "$(cd -P "$SYS_QPKG_DIR" && pwd -P)" = "$SYS_QPKG_DIR" ] || exit 1
    [ ! -e "$uninstall_script" ] && [ ! -L "$uninstall_script" ] || exit 1
    umask 077
    work="$SYS_QPKG_DIR/.happy-remove-stage"
    /bin/mkdir "$work" || exit 1
    draft="$work/script"
    identity=$(/bin/stat -c '%d:%i' "$SYS_QPKG_DIR") || exit 1
    "$CMD_CAT" > "$draft" <<-EOF || exit 1
"""
REMOVAL_PUBLISH = rb"""
# Happy removal script complete
EOF
    [ -f "$draft" ] && [ ! -L "$draft" ] &&
        /bin/awk 'NR==1 && $0=="#!/bin/sh" { ok=1 }
            END { exit !(ok && $0=="# Happy removal script complete") }' "$draft" &&
        /bin/sh -n "$draft" || exit 1
    "$CMD_CHMOD" 755 "$draft" || exit 1
    [ "$(/bin/stat -c '%a:%h' "$draft")" = 755:1 ] || exit 1
    digest=$(PATH=/bin:/usr/bin sha256sum < "$draft") || exit 1
    /bin/ln -T "$draft" "$uninstall_script" || exit 1
    /bin/rm "$draft" && /bin/rmdir "$work" || exit 1
    "$CMD_SYNC" || exit 1
    [ -f "$uninstall_script" ] && [ ! -L "$uninstall_script" ] &&
        [ "$(/bin/stat -c '%a:%h' "$uninstall_script")" = 755:1 ] || exit 1
    actual=$(PATH=/bin:/usr/bin sha256sum < "$uninstall_script") || exit 1
    [ "$actual" = "$digest" ]
)
"""
REMOVAL_CALL = rb"""
    [ ! -e "$SYS_QPKG_DIR/.uninstall.sh" ] && [ ! -L "$SYS_QPKG_DIR/.uninstall.sh" ] || exit 1
    create_uninstall_script || exit 1
    [ -f "$SYS_QPKG_DIR/.uninstall.sh" ] && [ ! -L "$SYS_QPKG_DIR/.uninstall.sh" ] &&
        [ -x "$SYS_QPKG_DIR/.uninstall.sh" ] || exit 1
"""


def guard_removal_writer(vendor):
    header = b"\ncreate_uninstall_script(){\n"
    opening = b"\n\t$CMD_CAT <<-EOF\n"
    closing = b"\n$PKG_POST_REMOVE\n"
    end = b'\n\t$CMD_CHMOD 755 "$uninstall_script"\n}\n'
    call = b"\n\tcreate_uninstall_script\n\n\t$CMD_SYNC\n"
    for token in (header, opening, closing, end, call):
        QDK.need(vendor.count(token) == 1, "unexpected vendor removal writer")
    start, body, last, finish, invoke = (vendor.index(key) for key in (header, opening, closing, end, call))
    QDK.need(start < body < last < finish < invoke, "unexpected vendor removal order")
    return (vendor[:start] + REMOVAL_WRITER + vendor[body+len(opening):last+len(closing)-1]
            + REMOVAL_PUBLISH + vendor[finish+len(end):invoke] + REMOVAL_CALL + vendor[invoke+len(call):])


# Only the reviewed config supplies the service digest, never the file
# being installed. Both profiles put the vendor Happy.sh in field four.
SERVICE_EVIDENCE = rb"""
    service_pin=$(
        set -f
        IFS=:
        if [ -n "$happy_actor_v1" ]; then
            [ -z "$happy_vendor_v1" ] || exit 1
            profile=$happy_actor_v1
            count=6
        else
            profile=$happy_vendor_v1
            count=4
        fi
        set -- $profile
        [ "$#" = "$count" ] && [ "$*" = "$profile" ] && [ "$1" = "$SYS_CPU_ARCH" ] || exit 1
        case "$1" in x86_64|arm_64) ;; *) exit 1 ;; esac
        pin=$4
        shift
        for field do
            [ "${#field}" = 64 ] || exit 1
            case "$field" in *[!0123456789abcdef]*) exit 1 ;; esac
        done
        printf '%s' "$pin"
    ) || exit 1
    service="$SYS_QPKG_DIR/Happy.sh"
    [ "$QPKG_SERVICE_PROGRAM" = Happy.sh ] && [ -f "$service" ] && [ ! -L "$service" ] || exit 1
    service_stamp=$(/bin/stat -c '%d:%i:%u:%a:%h' "$service") || exit 1
    package_uid=$(/bin/stat -c '%u' "$SYS_QPKG_DIR") || exit 1
    case "$service_stamp" in *[!0123456789:]*) exit 1 ;; *:"$package_uid":755:1) ;; *) exit 1 ;; esac
    service_sum=$(PATH=/bin:/usr/bin sha256sum < "$service") || exit 1
    [ "${service_sum%% *}" = "$service_pin" ] && [ ! -L "$service" ] &&
        [ "$(/bin/stat -c '%d:%i:%u:%a:%h' "$service")" = "$service_stamp" ] || exit 1
"""

# Only literal, validated substitutions are expanded by the installer.
# Preserve the vendor hook's original $0. This is a pathname recheck,
# not atomic exec; the maintenance caller must exclude concurrent writers.
SERVICE_CHECK = rb"""
    happy_qdk_service_matches() (
        [ -f "\$happy_hook" ] && [ ! -L "\$happy_hook" ] &&
            [ "\$(/bin/stat -c '%d:%i:%u:%a:%h' "\$happy_hook")" = "$service_stamp" ] || exit 1
        sum=\$(PATH=/bin:/usr/bin sha256sum < "\$happy_hook") || exit 1
        [ "\${sum%% *}" = "$service_pin" ] && [ ! -L "\$happy_hook" ] &&
            [ "\$(/bin/stat -c '%d:%i:%u:%a:%h' "\$happy_hook")" = "$service_stamp" ]
    )
"""


def guard_removal_service(vendor):
    opening = b'    identity=$(/bin/stat -c \'%d:%i\' "$SYS_QPKG_DIR") || exit 1\n'
    loop = b"    for action in stop remove; do\n"
    invoke = rb'        "\$happy_hook" "\$action" || exit \$?' + b"\n"
    check = b"        happy_qdk_service_matches || exit 1\n"
    for before, after in ((opening, SERVICE_EVIDENCE + opening), (loop, SERVICE_CHECK + loop),
                          (invoke, check + invoke + check)):
        QDK.need(vendor.count(before) == 1, "unexpected vendor removal service boundary")
        vendor = vendor.replace(before, after, 1)
    return vendor


def guard_firmware_read(vendor):
    # A local declaration hides getcfg failure. The stock is_less treats
    # an empty version like a supported one. Keep QDK's own comparison of
    # MAJOR.MINOR.BUILD, including its handling of extra numeric components.
    old = b'\ncheck_qts_version(){\n\tlocal now_version=`/sbin/getcfg System Version -f "$SYS_DEFAULT_ULINUX_CONF"`\n'
    new = rb"""
check_qts_version(){
    local now_version
    now_version=$(/sbin/getcfg System Version -f "$SYS_DEFAULT_ULINUX_CONF") || exit 1
    case "$now_version" in
        .*|*.|*..*|*[!0123456789.]*) exit 1 ;;
        *.*.*) ;;
        *) exit 1 ;;
    esac
"""
    QDK.need(vendor.count(old) == 1, "unexpected QDK firmware read")
    return vendor.replace(old, new, 1)


def guard_control_paths(vendor):
    # The pinned QDK header runs /bin/sh in the extracted control directory.
    # A bare dot operand searches PATH, and source is not a POSIX builtin.
    # The removal writer has already replaced its separate re-read.
    for old, name in ((b"\n. qpkg.cfg\n", b"qpkg.cfg"),
                      (b"\n\tsource package_routines\n", b"package_routines")):
        QDK.need(vendor.count(old) == 1, "unexpected QDK control include")
        path = b"./" + name
        checked = (b"\n[ -f " + path + b" ] && [ ! -L " + path + b" ] || exit 1\n"
                   b". " + path + b" || exit 1\n")
        vendor = vendor.replace(old, checked, 1)
    return vendor


# The fresh profile cannot have an earlier file inventory. Never convert
# one to .oldlist, append to a retained .list or run upgrade-only pruning.
UPGRADE_LIST = (b"\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
                b"\t\t$CMD_SORT -r $SYS_QPKG_DIR/.list > $SYS_QPKG_DIR/.oldlist\n"
                b"\t\t$CMD_RM $SYS_QPKG_DIR/.list\n\tfi\n")


def guard_fresh_lists(vendor):
    no_old = b'    [ ! -e "$SYS_QPKG_DIR/.oldlist" ] && [ ! -L "$SYS_QPKG_DIR/.oldlist" ] || exit 1\n'
    no_lists = no_old + b'    [ ! -e "$SYS_QPKG_DIR/.list" ] && [ ! -L "$SYS_QPKG_DIR/.list" ] || exit 1\n'
    install = b"\ninstall(){\n"
    for before, after in ((UPGRADE_LIST, no_lists), (install, install + no_lists),
                          (b"\n\tremove_obsolete_files\n", b"\n" + no_old)):
        QDK.need(vendor.count(before) == 1, "unexpected QDK upgrade inventory flow")
        vendor = vendor.replace(before, after, 1)
    return vendor


# Neither approved Happy profile declares QPKG_CONFIG. QDK therefore
# creates no extra config archive or old-config backup for this install.
# Keep the normal data extraction and new build field setters, but never
# consume a pre-existing PID-named tar or edit an earlier registry range.
FRESH_CONFIG = rb"""
happy_qdk_fresh_config() (
    [ "$QPKG_NAME" = Happy ] && [ -n "$SYS_QPKG_INSTALL_PATH" ] &&
        [ "$SYS_QPKG_DIR" = "$SYS_QPKG_INSTALL_PATH/Happy" ] &&
        [ -z "$QPKG_CONFIG" ] && [ "$SYS_QPKG_DATA_CONFIG_FILE" = ./conf.tar.gz ] || exit 1
    for item in "$SYS_QPKG_INSTALL_PATH/Happy_$$.tar" ./conf.tar.gz; do
        [ ! -e "$item" ] && [ ! -L "$item" ] || exit 1
    done
)
"""


def guard_fresh_config(vendor):
    for name in (b"add_config_prefix", b"store_config", b"extract_config", b"restore_config"):
        header = b"\n" + name + b"(){\n"
        QDK.need(vendor.count(header) == 1, "unexpected QDK configuration header")
        start = vendor.index(header) + len(header)
        end = vendor.find(b"\n}\n", start)
        QDK.need(end >= 0, "missing QDK configuration end")
        # err_log calls restore_config even before assign_base. Preserve
        # its failure reporting, without attempting any restore.
        body = b"    happy_qdk_fresh_config"
        if name != b"restore_config":
            body += b" || exit 1"
        vendor = vendor[:start] + body + vendor[end:]
    before = b"\n\textract_config\n\trestore_config\n"
    QDK.need(vendor.count(before) == 1, "unexpected QDK restore flow")
    vendor = vendor.replace(before, b"\n\textract_config\n\trestore_config || exit 1\n")
    for comment in (b"Tag buildVer for later removal.", b"Remove obsolete buildVer."):
        marker = b"\n\t# " + comment + b"\n\t$CMD_SED -i "
        QDK.need(vendor.count(marker) == 1, "unexpected QDK build-version cleanup")
        start = vendor.index(marker)
        end = vendor.index(b"\n", start + len(marker))
        QDK.need(b"buildVer:" in vendor[start:end], "unexpected QDK build-version range")
        vendor = vendor[:start] + vendor[end:]
    return vendor.replace(b"\nstore_config(){\n", FRESH_CONFIG + b"\nstore_config(){\n", 1)


def patch_approved(vendor, guard):
    QDK.need(QDK.digest(vendor) == INSTALLER_SHA256, "vendor installer is not the exact QDK 2.5.4 input")
    vendor = guard_status_read(guard_firmware_read(vendor))
    cooked = guard_unregistration(guard_callback_results(guard_registration(insert_guard(vendor, guard))))
    cooked = guard_removal_writer(guard_local_actor(guard_removal_tree(cooked)))
    cooked = guard_fresh_config(guard_fresh_lists(cooked))
    return guard_control_paths(guard_removal_service(cooked))


def write_output(output, raw):
    QDK.output_path(output)
    QDK.need(output.name == "qinstall.sh", "output must be named qinstall.sh")
    with tempfile.TemporaryDirectory(prefix=".happy-qinstall-", dir=output.parent) as private:
        path = Path(private)/"validated"
        with path.open("xb") as f:
            f.write(raw)
            os.fchmod(f.fileno(), 0o755)
        with path.open("rb") as f:
            QDK.need(hashlib.file_digest(f, "sha256").hexdigest() == QDK.digest(raw), "output bytes differ")
        os.link(path, output)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--vendor-installer", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    try:
        vendor = QDK.read_regular(args.vendor_installer, None, 128 << 10)
        guard = QDK.read_regular(str(HERE/"fresh-install-guard.sh"), None, 16 << 10)
        cooked = patch_approved(vendor, guard)
        checked = subprocess.run(["/bin/sh", "-n"], input=cooked, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env={"PATH":"/bin:/usr/bin","LC_ALL":"C"}, timeout=5)
        QDK.need(checked.returncode == 0, "guarded installer shell syntax invalid")
        write_output(args.output, cooked)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.exit(1, f"QDK guard preparation refused: {error}\n")
    print(json.dumps({"status":"guarded-qinstall-source-only","vendorInstallerSHA256":INSTALLER_SHA256,
                      "guardSHA256":QDK.digest(guard),"outputSHA256":QDK.digest(cooked),
                      "buildEnvironment":{"QDK_INSTALL_SCRIPT":str(args.output)},
                      "qbuildExecuted":False,"vendorInstallerExecuted":False,"runtimeVerified":False},sort_keys=True))


if __name__ == "__main__":
    main()
