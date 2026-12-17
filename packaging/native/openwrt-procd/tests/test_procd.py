#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

UUID = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
SCRIPT = Path(__file__).resolve().parents[1] / "files" / "happy.init"


def invoke(enabled, port, custody="0", config_custody="0", storage="overlay", mounted="0", uuid=UUID, transport="http", tls="0", action="start_service", files_uuid="", files_disk="0", managed_instance_status="0", identity_clear="0", tls_preflight="0", split_projection=None, typed_activation="1", plan_drift="", health_mode="", expected_checks=None, args=()):
    shell = r"""
. "$1"
stat() {
    if [ "$*" = '-c %d:%i:%f /mnt/happy-data/state /mnt/happy-user-files/private-files-v1' ]; then
        [ ! -f "$TEST_CHANGE" ] || [ "$TEST_HEALTH_MODE" != late-stat-failure ] || return 1
        /usr/bin/stat -c '%d:%i:%f' "${TEST_CHANGE%/*}/state" "${TEST_CHANGE%/*}/library"
    else command stat "$@"; fi
}
happy_config_custody() { return "$TEST_CONFIG_CUSTODY"; }
happy_split_uci() {
    if [ "$1" = disabled ]; then
        [ "$#" = 1 ] && [ "$TEST_ACTION" = restart ] &&
            [ "$TEST_TYPED_ACTIVATION" = 0 ] && [ "$TEST_ENABLED" = 0 ] &&
            [ "$TEST_SPLIT_PROJECTION" != REFUSE ] || return 1
        echo disabled
        return 0
    fi
    if [ "$TEST_ACTION" = check_storage ] || [ "$TEST_ACTION" = check_https ]; then
        [ "$1" = plan ] && [ "$TEST_TYPED_ACTIVATION" = 0 ] || return 1
    else
        [ "$1" = 1 ] && [ "$TEST_TYPED_ACTIVATION" = 1 ] || return 1
    fi
    [ "$#" = 2 ] &&
        [ "$2" = "$TEST_PORT:$TEST_TRANSPORT" ] || return 1
    [ "$TEST_SPLIT_PROJECTION" != REFUSE ] || return 1
    if [ "$TEST_SPLIT_PROJECTION" != AUTO ]; then printf '%s\n' "$TEST_SPLIT_PROJECTION"
    elif [ -n "$TEST_FILES_UUID" ]; then printf 'split %s %s\n' "$TEST_UUID" "$TEST_FILES_UUID" | tr 'A-F' 'a-f'
    elif [ "$TEST_STORAGE" = mounted ]; then printf 'legacy mounted %s\n' "$TEST_UUID" | tr 'A-F' 'a-f'
    else printf 'legacy overlay\n'; fi
}
config_load() {
    if [ -f "$TEST_CHANGE" ] && [ "$TEST_HEALTH_MODE" = late-config-change ]; then TEST_PORT=17008; fi
    [ "$1" = happy ] && [ "$TEST_CONFIG_CUSTODY" = 0 ]; }
config_get() {
    case "$1" in
        enabled) enabled="$TEST_ENABLED";;
        port) port="$TEST_PORT";;
        storage) storage="$TEST_STORAGE";;
        files_uuid) files_uuid="$TEST_FILES_UUID";;
        mount_uuid) mount_uuid="$TEST_UUID";;
        management_transport) management_transport="$TEST_TRANSPORT";;
        *) return 21;;
    esac
}
happy_service_custody() {
    [ "$1" = "/etc/happy/state" ] || [ "$1" = "/mnt/happy-data/state" ] || return 23
    return "$TEST_CUSTODY"
}
happy_mounted_custody() {
    [ "$1" = "$TEST_UUID" ] || return 24
    [ "$TEST_MOUNTED" = "0" ] || return "$TEST_MOUNTED"
    printf '%s\n' "${TEST_APP_MOUNT_ID:-21} 8:1 /dev/vda"
}
happy_user_disk_custody() {
    if [ -f "$TEST_CHANGE" ] && [ "$TEST_HEALTH_MODE" = late-files-change ]; then TEST_FILES_MOUNT_ID=36; fi
    [ "$1" = "${TEST_APP_MOUNT_ID:-21} 8:1 /dev/vda" ] && [ "$2" = "$TEST_FILES_UUID" ] || return 31
    [ "$TEST_FILES_DISK" = 0 ] || return "$TEST_FILES_DISK"
    printf '%s\n' "${TEST_FILES_MOUNT_ID:-22} 8:2 /dev/vdb"
}
initscript=/etc/init.d/happy
phase=before
[ "$TEST_ACTION" != restart ] || phase=prior
old_reads=0
happy_split_lock() {
    [ "$phase" != prior ] || old_reads=$((old_reads+1))
    [ "$TEST_HEALTH_MODE" != no-lock ] && [ "$TEST_HEALTH_MODE:$old_reads" != late-lock:2 ]
}
happy_prior_gone() { [ "$1" = 143 ] && [ "$TEST_HEALTH_MODE" != still-alive ]; }
procd_open_service() {
    [ "$*" = "happy $initscript" ] || return 1
    [ "$TEST_HEALTH_MODE" != registration-drift ] || TEST_FILES_MOUNT_ID=35
    phase=prepared
}
procd_close_service() {
    [ "$1" = set ] && [ "$phase" = prepared ] || return 1
    echo submit
    phase=sent
    if [ -z "${assembled-}" ]; then phase=empty; fi
}
happy_split_identity() {
    if [ "$1" = 143 ]; then
        [ "$phase" != prior ] || [ "$2" = ready ] || return 1
        [ "$TEST_HEALTH_MODE" != wrong-exe ] || return 1
        if [ "$TEST_HEALTH_MODE:$old_reads" = tick:2 ]; then echo '143 42:104 898'
        else echo '143 42:104 894'; fi
        return
    fi
    [ "$1" = 147 ] || return 1
    case "$checks:$TEST_HEALTH_MODE" in
        1:reused) echo '147 42:121 908';;
        1:gone) return 1;;
        *) echo '147 42:119 901';;
    esac
}
procd_open_instance() { assembled=1; printf '%s\n' 'open'; }
procd_close_instance() { printf '%s\n' 'close'; }
procd_set_param() {
    if [ "$1" = data ]; then recorded=${2#happy_attempt=}; fi
    printf 'parameter'; for v in "$@"; do printf '|%s' "$v"; done; printf '\n'; }
happy_https_custody() { [ "$1" = "/etc/happy/state" ] || [ "$1" = "/mnt/happy-data/state" ] || return 25; return "$TEST_TLS"; }
if [ "$TEST_HEALTH_MODE" = check-cli ]; then
    mktemp() {
        [ "$*" = "-d /tmp/.happy-https.XXXXXX" ] || return 1
        echo /tmp/.happy-https.MOCKED
    }
    rmdir() { [ "$*" = /tmp/.happy-https.MOCKED ]; }
    command() { [ "$*" = "-v start-stop-daemon" ] || [ "$*" = "-v timeout" ]; }
else
happy_https_preflight() {
    [ "$TEST_HEALTH_MODE" != restart-trace ] || echo tls >&9
    [ "$1" = "/etc/happy/state" ] || [ "$1" = "/mnt/happy-data/state" ] || return 29
    [ "$2" = "127.0.0.1:$TEST_PORT" ] || return 30
    case "$TEST_PLAN_DRIFT" in
        port) TEST_PORT=16667;;
        storage) TEST_STORAGE=mounted;;
        recovery) TEST_IDENTITY_CLEAR=1;;
        app-unavailable) TEST_MOUNTED=1;;
        files-unavailable) TEST_FILES_DISK=1;;
        disabled) TEST_ENABLED=0;;
        enabled) TEST_ENABLED=1;;
        transport) TEST_TRANSPORT=http;;
        app-remounted) TEST_APP_MOUNT_ID=33;;
        files-remounted) TEST_FILES_MOUNT_ID=34;;
    esac
    return "$TEST_TLS_PREFLIGHT"
}
fi
_procd_status() {
    [ "$*" = "happy instance1" ] || return 1
    [ "$TEST_MANAGED_INSTANCE_STATUS" = 0 ] || return 1
    printf '%s\n' "${TEST_MANAGER_STATE:-running}"
}
# This fixture models only mount/config transitions; test_listener_readiness
# exercises the actual proc/socket attribution on owned HTTP and TLS workers.
happy_managed_listener() {
    [ "$(_procd_status happy instance1)" = running ] && echo "fixture socket"
}
happy_identity_transition_clear() { return "${TEST_IDENTITY_CLEAR:-0}"; }
happy_probe() {
    printf 'probe'; for v in "$@"; do printf '|%s' "$v"; done; printf '\n'
    case "$TEST_HEALTH_MODE" in
        probe-app-remount) TEST_APP_MOUNT_ID=39;;
        probe-files-remount) TEST_FILES_MOUNT_ID=40;;
        probe-files-uuid) TEST_FILES_UUID=aceeae14-5755-42ed-8874-abf44d347250;;
        probe-app-missing) TEST_MOUNTED=1;;
        probe-files-missing) TEST_FILES_DISK=1;;
        probe-disabled) TEST_ENABLED=0;;
        probe-port) TEST_PORT=18008;;
        vanished) TEST_MANAGER_STATE=stopped;;
    esac
    [ "$TEST_HEALTH_MODE" != refused ]
}
checks=0
timeout() {
    if [ "$*" = '-k 1 3 ubus call service list {"name":"happy"}' ]; then
        case "$phase:$TEST_HEALTH_MODE" in
            prepared:late-config-change|prepared:late-files-change)
                : >"$TEST_CHANGE"; echo '{}'; return;;
            prepared:late-app-dir|prepared:late-media-dir|prepared:late-media-alias|prepared:late-stat-failure|prepared:late-state-write)
                d=${TEST_CHANGE%/*}
                case "$TEST_HEALTH_MODE" in
                    late-app-dir) mv "$d/state" "$d/original"; mkdir -m700 "$d/state";;
                    late-media-dir) mv "$d/library" "$d/original"; mkdir -m700 "$d/library";;
                    late-media-alias) mv "$d/library" "$d/original"; ln -s "$d/original" "$d/library";;
                    late-state-write) printf '{}' >"$d/temp"; mv "$d/temp" "$d/state/state.json";;
                esac
                : >"$TEST_CHANGE"; echo '{}'; return;;
            before:prior-running|prepared:late-prior) echo '{"happy":{"instances":{"instance1":{"running":true}}}}'; return;;
            empty:*) echo '{"happy":{}}'; return;;
            before:stopped) echo '{"happy":{"instances":{}}}'; return;;
            before:unreadable|prepared:late-failed|sent:lost-read) return 124;;
            before:malformed) echo '{}{}'; return;;
            prior:missing) echo '{}'; return;;
            prior:failed) return 124;;
            before:uncleared) echo '{"happy":{"instances":{}}}'; return;;
            prior:*|sent:*) ;;
            *) printf '{\n}\n'; return;;
        esac
        nonce=${recorded:-none}
        pid=147
        extra=
        case "$checks:$TEST_HEALTH_MODE" in
            *:foreign|1:swapped) nonce=11111111-2222-4333-8444-555555555555;;
            1:new-pid) pid=149;;
            *:duplicate) extra=',"pid":147';;
            *:wrong-endpoint) TEST_PORT=17008;;
            *:unconfirmed) echo '{}'; return;;
        esac
        if [ "$phase" = prior ]; then
            pid=143
            nonce=11111111-2222-4333-8444-555555555555
            case "$TEST_HEALTH_MODE:$old_reads" in
                attempt:2) nonce=21111111-2222-4333-8444-555555555555;;
                owner:2) pid=147;;
                extra:*) extra=',"user":"root"';;
                bad-id:*) nonce=broken;;
            esac
        elif [ "$TEST_HEALTH_MODE" = same-process ]; then pid=143; fi
        meta="\"data\":{\"happy_attempt\":\"$nonce\"},"
        case "$phase:$TEST_HEALTH_MODE" in
            prior:no-marker|sent:unmarked) meta=;;
        esac
        cat <<EOF
{"happy":{"instances":{"instance1":{
 "running": true, "pid": $pid,
 "command": ["\/usr\/sbin\/happy","--data","/mnt/happy-data/state","--listen","127.0.0.1:$TEST_PORT",
 "--password-policy","/mnt/happy-data/state/password-policy.json","--management-origin","https://127.0.0.1:$TEST_PORT",
 "--management-tls-input","/mnt/happy-data/state/management-tls.json","--management-trust-ca",
 "--require-enrolled-media-root=/mnt/happy-user-files"],
 "term_timeout":5, $meta "user":"happy", "group":"happy"$extra
}}}}
EOF
        return
    fi
    if [ "$TEST_HEALTH_MODE" = check-cli ]; then
        checked_data=/mnt/happy-data/state
        [ "$TEST_STORAGE" != overlay ] || checked_data=/etc/happy/state
        [ "$#" = 15 ] && [ "$*" = "-k 1 8 start-stop-daemon -S -c happy:happy -p /tmp/.happy-https.MOCKED/not-running.pid -x /usr/sbin/happy -- management-tls-check --data=$checked_data --listen=127.0.0.1:16666" ] || return 125
        return "$TEST_TLS_PREFLIGHT"
    fi
    if [ "$*" = "-k 1 1 /bin/sh -c :" ]; then
        # The restart command checks timeout once before stop. Change only
        # the final check inside start_service, after the mount plan was read.
        if [ "${happy_start:-}" = refused ]; then
            case "$TEST_HEALTH_MODE" in
                timeout-app-remount) TEST_APP_MOUNT_ID=33;;
                timeout-files-remount) TEST_FILES_MOUNT_ID=34;;
                timeout-files-missing) TEST_FILES_DISK=1;;
            esac
        fi
        [ "$TEST_HEALTH_MODE" != no-timeout ]
        return
    fi
    [ "$1 $2 $3 $4 $5" = "-k 1 12 /etc/init.d/happy health" ] || return 125
    shift 5
    case "$#" in
        0) ;; # Earlier init: no plan binding. Still exercise actual old behavior.
        1) [ "${#1}" = 64 ] || return 125; case "$1" in *[!0-9a-f]*) return 125;; esac ;;
        *) return 125 ;;
    esac
    checks=$((checks + 1))
    case "$TEST_HEALTH_MODE" in
        delayed) [ "$checks" -gt 1 ] || return 124;;
        timeout) return 124;;
        health-drift) TEST_PLAN_DRIFT=disabled;;
        handoff-port) TEST_PORT=18008;;
        handoff-protocol) TEST_TRANSPORT=http;;
        handoff-files) TEST_FILES_UUID=aceeae14-5755-42ed-8874-abf44d347250;;
        handoff-app-remount) TEST_APP_MOUNT_ID=37;;
        handoff-files-remount) TEST_FILES_MOUNT_ID=38;;
        retry-port) [ "$checks" -gt 1 ] || return 124; TEST_PORT=18008;;
        empty) TEST_MANAGER_STATE='active with no instances';;
    esac
    (health "$@")
}
sleep() { [ "$*" = 1 ]; }
stock_rc_start_shape() {
    # rc.common dispatches start_service before closing its procd request,
    # then uses service_started for the visible exit status.
    start_service "$@"
    case "$TEST_HEALTH_MODE" in
        prior-running|prior-rebound)
            # A prior instance still answers at the same endpoint. Model an
            # unsuccessful service set masked by the stock JSON cleanup.
            TEST_MANAGER_STATE=running
            if [ "$TEST_HEALTH_MODE" = prior-rebound ]; then
                TEST_FILES_UUID=aceeae14-5755-42ed-8874-abf44d347250
            fi
            false
            ;;
    esac
    :
    if command -v service_started >/dev/null; then service_started; else return 90; fi
    result=$?
    [ -z "$TEST_EXPECTED_CHECKS" ] || [ "$TEST_EXPECTED_CHECKS" = "$checks" ] || return 91
    return "$result"
}
start() {
    case "$TEST_ACTION" in
        boot|boot_then_mount)
            # Both stock rc.common versions submit even when start_service
            # refuses. Stock procd reports an empty service as {"happy":{}}.
            procd_open_service happy "$initscript"
            start_service "$@"
            procd_close_service set
            service_started
            return;;
    esac
    if [ "$TEST_ACTION" = start_split_https ]; then
        [ "$#" = 0 ] || return 100
    fi
    [ "$TEST_HEALTH_MODE" != registration-drift ] || TEST_FILES_MOUNT_ID=35
    [ "$TEST_HEALTH_MODE" != registration-enable ] || TEST_TYPED_ACTIVATION=1
    stock_rc_start_shape "$@"
}
if ! command -v boot >/dev/null; then boot() { start "$@"; }; fi
boot_then_mount() {
    boot
    printf 'boot=%s\n' "$?"
    TEST_MOUNTED=0
    start_split_https "$@"
}
stop() {
    phase=before
    [ "$TEST_HEALTH_MODE" != restart-trace ] || echo stop >&9
    echo stop
    case "$TEST_HEALTH_MODE" in
        stop-failed) return 1;;
        stop-lost-timeout) TEST_HEALTH_MODE=no-timeout;;
        stop-tls) TEST_TLS_PREFLIGHT=1;;
        stop-disabled) TEST_ENABLED=0;;
        stop-enabled) TEST_ENABLED=1; TEST_TYPED_ACTIVATION=1;;
        stop-commit-enabled) TEST_TYPED_ACTIVATION=1;;
        stop-port) TEST_PORT=18008;;
        stop-transport) TEST_TRANSPORT=http;;
        stop-files) TEST_FILES_UUID=aceeae14-5755-42ed-8874-abf44d347250;;
        stop-app) TEST_UUID=aceeae14-5755-42ed-8874-abf44d347250;;
        stop-app-remount) TEST_APP_MOUNT_ID=33;;
        stop-files-remount) TEST_FILES_MOUNT_ID=34;;
        stop-legacy) TEST_FILES_UUID=;;
        stop-overlay) TEST_FILES_UUID= TEST_STORAGE=overlay;;
        stop-pending) TEST_SPLIT_PROJECTION=REFUSE;;
        uncleared|no-marker|still-alive)
            action=restart
            service_stopped || return 1;;

    esac
    return 0
}
shift
[ "$TEST_HEALTH_MODE" != restart-trace ] || exec 9>&2
if [ "$TEST_ACTION" = start_split_https ]; then
    case " $EXTRA_COMMANDS " in *" start_split_https "*) ;; *) exit 127 ;; esac
fi
if [ "$TEST_ACTION" = check_https ]; then
    case " $EXTRA_COMMANDS " in *" check_https "*) ;; *) exit 127 ;; esac
fi
"$TEST_ACTION" "$@"
"""
    with tempfile.TemporaryDirectory() as d:
        (Path(d)/"state").mkdir(mode=0o700)
        (Path(d)/"library").mkdir(mode=0o700)
        (Path(d)/"state/state.json").write_text("previous")
        return subprocess.run(
            ["sh", "-c", shell, "scope-test", str(SCRIPT), *args],
            env={**os.environ, "TEST_CHANGE": str(Path(d)/"changed"), "TEST_HEALTH_MODE": health_mode, "TEST_EXPECTED_CHECKS": "" if expected_checks is None else str(expected_checks), "TEST_ENABLED": enabled, "TEST_PORT": port, "TEST_CUSTODY": custody, "TEST_CONFIG_CUSTODY": config_custody,
                 "TEST_STORAGE": storage, "TEST_MOUNTED": mounted, "TEST_UUID": uuid,
                 "TEST_TRANSPORT": transport, "TEST_TLS": tls, "TEST_PLAN_DRIFT": plan_drift, "TEST_ACTION": action, "TEST_TLS_PREFLIGHT": tls_preflight, "TEST_IDENTITY_CLEAR": identity_clear, "TEST_MANAGED_INSTANCE_STATUS": managed_instance_status, "TEST_FILES_UUID": files_uuid, "TEST_FILES_DISK": files_disk, "TEST_SPLIT_PROJECTION": split_projection or "AUTO", "TEST_TYPED_ACTIVATION": typed_activation},
            capture_output=True, text=True, check=False,
        )



class ProcdContract(unittest.TestCase):
    def test_stock_start_does_not_replace_incumbent_when_unadmitted(self):
        # rc.common is identical on 24.10.8 and 25.12.6 (abf72ea3).
        # Both procd versions flush unmentioned instances on an empty set.
        # No router is used: only the final ubus write is modeled.
        shell = SCRIPT.read_text() + r"""
initscript=/etc/init.d/happy
incumbent=yes
happy_service_context() {
    enabled=1 port=16666 storage=overlay management_transport=http
    data=/etc/happy/state files_uuid= happy_plan=plan
    case "$CASE" in
        denied) return 1 ;;
        disabled) enabled=0 ;;
    esac
}
happy_timeout() { return 0; }
procd_open_service() { :; }
procd_open_instance() { instance=1; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_close_service() {
    [ "$1" = set ] || return 1
    if [ -z "$instance" ]; then incumbent=no; fi
    printf 'set incumbent:%s new:%s\n' "$incumbent" "${instance:-0}"
}
service_started() { [ "$happy_start" != refused ]; }
rc_procd() {
    local method="set"
    [ -n "$2" ] && method="add"
    procd_open_service "$(basename ${basescript:-$initscript})" "$initscript"
    "$@"
    procd_close_service "$method"
}
start() {
    rc_procd start_service "$@"
    if eval "type service_started" 2>/dev/null >/dev/null; then
        service_started
    fi
}
"$ENTRY"
"""
        for entry in ("start", "boot"):
            for scenario, expected_status, expected_write in (
                ("valid", 0, "set incumbent:yes new:1\n"),
                ("disabled", 0, ""),
                ("denied", 1, ""),
            ):
                with self.subTest(entry=entry, scenario=scenario):
                    run = subprocess.run(["sh", "-c", shell],
                                         env={**os.environ, "ENTRY": entry, "CASE": scenario},
                                         capture_output=True, text=True)
                    self.assertEqual((run.returncode, run.stdout), (expected_status, expected_write), run.stderr)

    def test_explicit_split_https_start_preserves_the_approved_layout(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        args = (UUID.upper(), files, "17007")
        params = dict(enabled="1", port="17007", action="start_split_https",
                      storage="mounted", transport="https", files_uuid=files,
                      uuid=UUID, args=args)
        checked = invoke(**dict(params, enabled="0", typed_activation="0", action="check_https"))
        self.assertEqual(checked.returncode, 0, checked.stderr)
        ok = invoke(**params, expected_checks=1)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.count("open\n"), 1)
        self.assertIn("--management-origin|https://127.0.0.1:17007|", ok.stdout)
        self.assertIn("--require-enrolled-media-root=/mnt/happy-user-files", ok.stdout)
        self.assertNotIn("stop\n", ok.stdout)
        for change in (
            dict(enabled="0", typed_activation="0"), dict(typed_activation="0"),
            dict(port="17008"), dict(files_uuid=""), dict(storage="overlay", files_uuid=""),
            dict(transport="http"), dict(split_projection="REFUSE"), dict(tls_preflight="1"),
            dict(files_disk="1"), dict(mounted="1"), dict(identity_clear="1"),
            dict(health_mode="registration-drift"), dict(plan_drift="files-remounted"),
            dict(plan_drift="app-remounted"), dict(plan_drift="port"),
            dict(args=()), dict(args=args[:2]), dict(args=args+("other",)),
            dict(args=(files, UUID, "17007")), dict(args=(UUID, files, "17008")),
            dict(args=(UUID, files+"\n", "17007")),
        ):
            with self.subTest(change=change):
                failed = invoke(**dict(params, **change))
                self.assertNotEqual(failed.returncode, 127)
                self.assertNotEqual(failed.returncode, 0)
                self.assertEqual(failed.stdout, "")
        late = invoke(**params, health_mode="handoff-port")
        self.assertNotEqual(late.returncode, 0)
        self.assertEqual(late.stdout.count("open\n"), 1)

    def test_explicit_launch_requires_a_new_matching_registration(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        def launch(mode):
            return invoke("1", "17007", storage="mounted", transport="https", files_uuid=files,
                          action="start_split_https", args=(UUID, files, "17007"), health_mode=mode)
        for mode in ("no-lock", "prior-running", "stopped", "unreadable", "malformed", "late-prior", "late-failed"):
            with self.subTest(mode=mode):
                result = launch(mode)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("submit", result.stdout)
                self.assertNotIn("stop\n", result.stdout)
                if not mode.startswith("late-"):
                    self.assertEqual(result.stdout, "")
        for mode in ("foreign", "swapped", "new-pid", "duplicate", "wrong-endpoint",
                     "lost-read", "unconfirmed", "reused", "gone", "refused"):
            with self.subTest(mode=mode):
                result = launch(mode)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout.splitlines().count("submit"), 1)
        seen = set()
        for mode in ("", "delayed"):
            result = launch(mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines().count("submit"), 1)
            nonce, = [x.split("=")[1] for x in result.stdout.splitlines()
                      if x.startswith("parameter|data|happy_attempt=")]
            seen.add(nonce)
        self.assertEqual(len(seen), 2)

    def test_late_empty_manager_reply_does_not_submit_a_changed_split_plan(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for action, args in (("start_split_https", (UUID, files, "17007")), ("restart", ())):
            for change in ("", "late-config-change", "late-files-change"):
                with self.subTest(action=action, change=change):
                    got = invoke("1", "17007", storage="mounted", transport="https", files_uuid=files,
                                 action=action, args=args, health_mode=change)
                    self.assertEqual(got.stdout.splitlines().count("stop"), int(action == "restart"))
                    self.assertEqual(got.stdout.splitlines().count("submit"), int(not change))
                    self.assertEqual(got.returncode, int(bool(change)), got.stderr)

    def test_request_keeps_split_roots_but_allows_atomic_writes(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for action, args in (("start_split_https", (UUID, files, "17007")), ("restart", ())):
            for mode in ("late-app-dir", "late-media-dir", "late-media-alias", "late-stat-failure", "late-state-write"):
                with self.subTest(action=action, mode=mode):
                    got = invoke("1", "17007", storage="mounted", transport="https", files_uuid=files,
                                 action=action, args=args, health_mode=mode)
                    want = mode == "late-state-write"
                    self.assertEqual(got.stdout.splitlines().count("submit"), int(want))
                    self.assertEqual(got.returncode, int(not want), got.stderr)

    def test_boot_missing_split_volume_does_not_block_later_manual_start(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        opts = dict(storage="mounted", transport="https", files_uuid=files)
        got = invoke("1", "17007", **opts, action="boot_then_mount", mounted="1",
                     args=(UUID, files, "17007"))
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout.splitlines().count("submit"), 1)
        self.assertTrue(got.stdout.startswith("boot=1\nopen\n"), got.stdout)
        for changes, code, sent in (({}, 0, 1), ({"files_disk": "1"}, 1, 0),
                                    ({"tls_preflight": "1"}, 1, 0)):
            got = invoke("1", "17007", **opts, action="boot", **changes)
            self.assertEqual((got.returncode, got.stdout.splitlines().count("submit")), (code, sent))
        off = invoke("0", "17007", **opts, action="boot", mounted="1")
        self.assertEqual((off.returncode, off.stdout), (0, ""))
        for storage in ("mounted", "overlay"):
            old = invoke("1", "16666", storage=storage, action="boot")
            self.assertEqual(old.returncode, 0, old.stderr)
            self.assertEqual(old.stdout.splitlines().count("submit"), 1)

    def test_split_process_identity_includes_start_tick_and_executable(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            task = root / "147"
            task.mkdir()
            binary = root / "happy"
            binary.write_bytes(b"fixture")
            exe = task / "exe"
            exe.symlink_to(binary)
            script = SCRIPT.read_text().replace("/proc/$1", str(root) + "/$1")
            script = script.replace("/usr/sbin/happy", str(binary))
            def check(tick):
                (task / "stat").write_text("147 (happy) S " + "0 " * 18 + tick + " 42\n")
                return subprocess.run(["sh", "-c", script + "\nhappy_split_identity 147 ready"],
                                      text=True, capture_output=True)
            self.assertTrue(check("901").stdout.endswith(" 901\n"))
            self.assertTrue(check("902").stdout.endswith(" 902\n"))
            self.assertNotEqual(check("?").returncode, 0)
            exe.unlink()
            exe.symlink_to(task / "stat")
            self.assertNotEqual(check("901").returncode, 0)

    def test_stop_checks_procd_without_changing_boot_intent(self):
        # Both stock rc.common dispatchers call service_stopped after procd_kill.
        # rc.common 24.10.8 / 25.12.6 defines restart before sourcing
        # the service, then dispatches through the procd stop hook below.
        shell = r"""
restart() {
    trap '' TERM
    stop "$@"
    trap - TERM
    start "$@"
}
""" + SCRIPT.read_text() + r"""
initscript=/etc/init.d/happy
action=$1
shift
happy_service_context() { happy_plan=stable; }
procd_lock() { :; }
stop_service() { :; }
procd_kill() { echo "delete $*"; return 1; }
stop() {
    procd_lock
    stop_service "$@"
    procd_kill "$(basename $initscript)" "$1"
    if eval "type service_stopped" 2>/dev/null >/dev/null; then
        service_stopped
    fi
}
sleep() { echo "wait $1"; sample=$((sample+1)); }
timeout() {
    [ "$*" != '-k 1 1 /bin/sh -c :' ] || return "${PROBE:-0}"
    [ "$*" = '-k 1 3 ubus call service list {"name":"happy"}' ] || return 99
    case "$sample" in
        1) printf '%s\n' "$FIRST"; return "$CODE" ;;
        2) printf '%s\n' "$SECOND"; return "$LATE" ;;
        *) return 99 ;;
    esac
}
start() { echo "start $*"; return "$START_CODE"; }
if [ "$action" = restart ]; then
    restart "$@"
else
    stop
fi
"""
        empty = "{\n}\n"
        exiting = '{"happy":{"instances":{"instance1":{"running":false}}}}'
        new = '{"happy":{"instances":{"instance1":{"running":true,"pid":42}}}}'
        for action, first, code, second, late, expected, waits in (
            ("stop", empty, 0, "{}", 0, 0, 2),
            ("stop", "{}", 6, "{}", 0, 1, 1),
            ("stop", "", 124, "{}", 0, 1, 1),
            ("stop", "", 0, "{}", 0, 1, 1),
            ("stop", "[]", 0, "{}", 0, 1, 1),
            ("stop", '{"happy":{}}', 0, "{}", 0, 1, 1),
            ("stop", exiting, 0, "{}", 0, 1, 1),
            ("stop", new, 0, "{}", 0, 1, 1),
            ("stop", "{}", 0, new, 0, 1, 2),
            ("stop", "{}", 0, "{}", 124, 1, 2),
            ("shutdown", "", 124, "", 124, 0, 0),
            ("restart", "", 124, "", 124, 1, 1),
            ("restart", exiting, 0, empty, 0, 1, 1),
            ("restart", empty, 0, new, 0, 1, 2),
            ("restart", empty, 0, "", 124, 1, 2),
            ("restart", empty, 0, empty, 0, 0, 2),
        ):
            with self.subTest(action=action, first=first, code=code, second=second, late=late):
                result = subprocess.run(
                    ["sh", "-c", shell, "fixture", action], text=True, capture_output=True,
                    env={"PATH": "/bin:/usr/bin", "FIRST": first, "SECOND": second,
                         "CODE": str(code), "LATE": str(late), "START_CODE": "0"})
                self.assertEqual(result.returncode, expected, result.stderr)
                trace = ["delete happy "] + ["wait 1"] * waits
                if action == "restart" and expected == 0:
                    trace.append("start ")
                self.assertEqual(result.stdout.splitlines(), trace)

        # A rejected restart must not even dispatch procd_kill. A separate
        # stop is still permitted to request deletion and check its result.
        for action, code, calls in (("restart", 1, []), ("stop", 0, ["delete happy ", "wait 1", "wait 1"])):
            result = subprocess.run(
                ["sh", "-c", shell, "fixture", action], text=True, capture_output=True,
                env={"PATH": "/bin:/usr/bin", "FIRST": empty, "SECOND": empty,
                     "CODE": "0", "LATE": "0", "PROBE": "125", "START_CODE": "0"})
            self.assertEqual((result.returncode, result.stdout.splitlines()), (code, calls), result.stderr)

        # Preserve the request argument and surface a failed subsequent start.
        result = subprocess.run(
            ["sh", "-c", shell, "fixture", "restart", "instance1"], text=True, capture_output=True,
            env={"PATH": "/bin:/usr/bin", "FIRST": empty, "SECOND": empty,
                 "CODE": "0", "LATE": "0", "START_CODE": "9"})
        self.assertEqual(result.returncode, 9, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "delete happy instance1", "wait 1", "wait 1", "start instance1"])

    def test_restart_requires_working_timeout_before_stop_and_again_at_start(self):
        for protocol in ("http", "https"):
            for storage in ("overlay", "mounted"):
                with self.subTest(protocol=protocol, storage=storage):
                    def restart(mode):
                        return invoke("1", "16666", transport=protocol, storage=storage,
                                      action="restart", health_mode=mode)

                    # stop() emits a trace on entry, even if deletion later fails.
                    refused = restart("no-timeout")
                    self.assertEqual((refused.returncode, refused.stdout), (1, ""), refused.stderr)
                    self.assertIn("timeout", refused.stderr)
                    changed = restart("stop-lost-timeout")
                    self.assertEqual((changed.returncode, changed.stdout), (1, "stop\n"), changed.stderr)
                    self.assertIn("timeout", changed.stderr)
                    good = restart("")
                    self.assertEqual(good.returncode, 0, good.stderr)
                    self.assertTrue(good.stdout.startswith("stop\nopen\n"))
                    self.assertEqual(good.stdout.splitlines().count("stop"), 1)
                    self.assertEqual(good.stdout.splitlines().count("close"), 1)

    def test_restart_only_stops_for_a_disabled_snapshot_when_both_layers_agree(self):
        # config_get supplies 0 for a missing effective option too. Model the
        # existing typed reader's independent on-disk and live checks.
        def disabled(committed, mode="", **options):
            return invoke("0", "16666", action="restart", typed_activation=committed,
                          health_mode=mode, **options)

        for committed in ("1", "", "ambiguous"):
            with self.subTest(committed=committed):
                denied = disabled(committed)
                self.assertEqual((denied.returncode, denied.stdout), (1, ""), denied.stderr)
        denied = disabled("0", split_projection="REFUSE")
        self.assertEqual((denied.returncode, denied.stdout), (1, ""), denied.stderr)
        for mode in ("stop-commit-enabled", "registration-enable"):
            with self.subTest(drift=mode):
                changed = disabled("0", mode)
                self.assertEqual((changed.returncode, changed.stdout), (1, "stop\n"), changed.stderr)
        # Deliberate disable can stop even when disk custody is unavailable.
        stopped = disabled("0", storage="mounted", mounted="1", custody="1")
        self.assertEqual((stopped.returncode, stopped.stdout), (0, "stop\n"), stopped.stderr)
        noop = invoke("0", "16666", action="stock_rc_start_shape", typed_activation="1")
        self.assertEqual((noop.returncode, noop.stdout), (0, ""), noop.stderr)

    def test_restart_keeps_the_pre_stop_plan_or_refuses_without_replacement(self):
        self.assertLessEqual(SCRIPT.stat().st_size, 22528)
        def restart(mode="", **overrides):
            options = dict(enabled="1", port="17007", storage="mounted", transport="https",
                           files_uuid="cce37de5-d7af-43c4-a847-bd50537e242d")
            options.update(overrides)
            return invoke(action="restart", health_mode=mode, **options)

        for options in (dict(mounted="1"), dict(files_disk="1"), dict(typed_activation="0"),
                        dict(split_projection="REFUSE"), dict(identity_clear="1")):
            with self.subTest(before=options):
                rejected = restart(**options)
                self.assertEqual((rejected.returncode, rejected.stdout), (1, ""), rejected.stderr)
        for mode in ("stop-failed", "stop-disabled", "stop-port", "stop-transport", "stop-files",
                     "stop-app", "stop-app-remount", "stop-files-remount", "stop-legacy",
                     "stop-overlay", "stop-pending", "stop-enabled"):
            with self.subTest(during=mode):
                initial = dict(enabled="0", typed_activation="0") if mode == "stop-enabled" else {}
                rejected = restart(mode, **initial)
                self.assertEqual((rejected.returncode, rejected.stdout), (1, "stop\n"), rejected.stderr)
                if mode != "stop-failed":
                    self.assertIn("stop", rejected.stderr)
        drift = restart("registration-drift")
        self.assertEqual((drift.returncode, drift.stdout), (1, "stop\n"))
        disabled = restart(enabled="0", typed_activation="0")
        self.assertEqual((disabled.returncode, disabled.stdout), (0, "stop\n"))
        for options in ({}, dict(files_uuid=""), dict(storage="overlay", files_uuid="", transport="http")):
            with self.subTest(stable=options):
                good = restart(**options)
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertEqual(good.stdout.splitlines().count("open"), 1)
                self.assertTrue(good.stdout.startswith("stop\nopen\n"))
                self.assertEqual(good.stdout.count("--require-enrolled-media-root=/mnt/happy-user-files"),
                                 int(not options))

    def test_split_restart_only_stops_a_known_instance_and_proves_replacement(self):
        def restart(mode, args=()):
            return invoke("1", "17007", action="restart", transport="https", storage="mounted",
                          files_uuid="cce37de5-d7af-43c4-a847-bd50537e242d", health_mode=mode, args=args)
        for mode in ("no-lock", "late-lock", "missing", "failed", "duplicate", "wrong-exe", "wrong-endpoint",
                     "extra", "bad-id", "tick", "owner", "attempt"):
            with self.subTest(refused=mode):
                result = restart(mode)
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
        unknown = restart("", ("unrelated",))
        self.assertEqual((unknown.returncode, unknown.stdout), (1, ""))
        for mode in ("still-alive", "uncleared", "late-prior", "foreign", "same-process", "swapped", "lost-read", "unmarked"):
            with self.subTest(after_stop=mode):
                result = restart(mode)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout.splitlines().count("stop"), 1)
                self.assertEqual(result.stdout.splitlines().count("submit"),
                                 int(mode not in ("still-alive", "uncleared", "late-prior")))
        for mode in ("", "no-marker", "delayed"):
            with self.subTest(approved=mode):
                result = restart(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines().count("stop"), 1)
                self.assertEqual(result.stdout.splitlines().count("submit"), 1)
                self.assertIn("parameter|data|happy_attempt=", result.stdout)

    def test_restart_checks_tls_before_stop_and_again_before_registration(self):
        for layout in (dict(storage="overlay"), dict(storage="mounted"),
                       dict(storage="mounted", files_uuid="cce37de5-d7af-43c4-a847-bd50537e242d")):
            def restart(mode="restart-trace", **options):
                return invoke("1", "17007", action="restart", transport="https",
                              health_mode=mode, **layout, **options)

            for refusal in (dict(tls_preflight="1"), dict(tls_preflight="124"), dict(plan_drift="port")):
                with self.subTest(layout=layout, before_stop=refusal):
                    bad = restart(**refusal)
                    self.assertEqual((bad.returncode, bad.stdout), (1, ""), bad.stderr)
                    self.assertTrue(bad.stderr.startswith("tls\n"), bad.stderr)
            with self.subTest(layout=layout):
                good = restart()
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertEqual(good.stderr.splitlines(), ["tls", "stop", "tls", "tls"])
                self.assertEqual(good.stdout.splitlines().count("open"), 1)
                late = restart("stop-tls")
                self.assertEqual((late.returncode, late.stdout), (1, "stop\n"), late.stderr)
                self.assertIn("failed verification", late.stderr)

            if layout.get("files_uuid"):
                for disk in ("app-remounted", "files-remounted"):
                    refused = restart(plan_drift=disk)
                    self.assertEqual((refused.returncode, refused.stdout), (1, ""), refused.stderr)
                    self.assertIn("HTTPS restart plan changed", refused.stderr)

    def test_restart_split_requires_registration_before_stopping(self):
        # Only the dedicated account, mounted disk identity and procd are stand-ins.
        # Run actual custody checks against disposable files, not production paths.
        source = SCRIPT.read_text().replace("/usr/sbin/happy", "$root/program")
        source = source.replace("/mnt/happy-data", "$root")
        source = source.replace("/mnt/happy-user-files", "$root/files")
        shell = r"""
root=$1
files=$2
id() { [ "$*" = "-gn happy" ] && echo happy; }
happy_ids() { uid=230; gid=231; }
happy_account_ids_are_dedicated() { return 0; }
happy_mode() {
    case "$1" in
        "$root/program"|"$root") echo 0:0:755 ;;
        "$root/state") echo 230:231:700 ;;
        "$root/files"|"$root/files/private-files-v1") command stat -c '230:231:%a' "$1" ;;
        *) return 1 ;;
    esac
}
stat() {
    if [ "$2" = '%u:%g:%a:%h' ]; then
        command stat -c '230:231:%a:%h' "$3"
    else
        command stat "$@"
    fi
}
happy_config_custody() { return 0; }
config_load() { return 0; }
config_get() {
    case "$1" in
        enabled) enabled=1 ;;
        port) port=16666 ;;
        management_transport) management_transport=http ;;
        storage) storage=mounted ;;
        mount_uuid) mount_uuid="$app" ;;
        files_uuid) files_uuid="$files" ;;
        *) return 1 ;;
    esac
}
happy_split_uci() {
    if [ -n "$files" ]; then echo "split $app $files"
    else echo "legacy mounted $app"; fi
}
happy_mounted_custody() {
    if [ "$2" = "$root/files" ]; then echo '32 8:2 /dev/vdb'
    else echo '31 8:1 /dev/vda'; fi
}
happy_mounted_rw_ext4() { happy_mounted_custody "$@"; }
happy_timeout() { return 0; }
stop() { echo stop; }
start() { echo start; }
app=$3
restart
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "program").touch()
            (root / "program").chmod(0o755)
            state = root / "state"
            state.mkdir(mode=0o700)
            for name in ("state.json", "password-policy.json", "state.json.identity-required"):
                path = state / name
                path.write_bytes(b"happy-identity-required-v1\n" if name.endswith("required") else b"{}")
                path.chmod(0o600)

            def check(want, files="cce37de5-d7af-43c4-a847-bd50537e242d"):
                got = subprocess.run(["sh", "-c", source + shell, "fixture", directory, files, UUID],
                                     text=True, capture_output=True, timeout=5)
                self.assertEqual((got.returncode, got.stdout), (0, "stop\nstart\n") if want else (1, ""),
                                 got.stderr)

            mount = root / "files"
            mount.mkdir(mode=0o700)
            library = mount / "private-files-v1"
            index = library / "index.json"
            registration = state / "file-folders-enrolled-v1.json"
            check(True, "")  # Legacy mounted deployment has no split requirement.
            with self.subTest(reason="missing"):
                check(False)
            self.assertFalse(registration.exists())
            registration.symlink_to(state / "state.json")
            with self.subTest(reason="link"):
                check(False)
            registration.unlink()
            registration.write_bytes(b"opaque registration; daemon checks contents")
            registration.chmod(0o644)
            with self.subTest(reason="mode"):
                check(False)
            registration.chmod(0o600)
            with self.subTest(reason="no library"):
                check(False)
            self.assertFalse(library.exists())
            library.mkdir(mode=0o700)
            with self.subTest(reason="missing index"):
                check(False)
            self.assertFalse(index.exists())
            index.touch(mode=0o600)
            with self.subTest(reason="zero bytes"):
                check(False)
            # Empty enrolled schema 3, as in initial_folder_reader_test.go.
            empty = json.dumps({
                "schema": 3,
                "binding": {"ownerId": "a"*64, "ownerEpoch": "b"*64,
                            "storeId": "fs-"+"0"*31+"1", "mediaIncarnation": "mi-"+"c"*32},
                "generation": 1, "catalogVersion": 0,
                "current": {"files": [], "stages": [], "intents": [], "receipts": []},
                "namespace": {"root": {"id": "root", "revision": 1}, "folders": [], "placements": []},
            }, separators=(",", ":")).encode()
            index.write_bytes(empty)
            check(True)
            for path, mode, restored in ((index, 0o644, 0o600), (library, 0o755, 0o700)):
                path.chmod(mode)
                with self.subTest(permissions=path.name):
                    check(False)
                path.chmod(restored)
                saved = path.with_name("saved")
                path.rename(saved)
                path.symlink_to(saved)
                with self.subTest(link=path.name):
                    check(False)
                path.unlink()
                saved.rename(path)
            alias = mount / "alias"
            os.link(index, alias)
            with self.subTest(reason="shared index"):
                check(False)
            alias.unlink()
            self.assertEqual(index.read_bytes(), empty)
            with index.open("r+b") as stream:
                for size in (2097152, 2097153):
                    stream.truncate(size)
                    with self.subTest(index_bytes=size):
                        check(size == 2097152)
                stream.truncate(len(empty))
            check(True)
            # Only the envelope is checked here. Happy decodes the record.
            for size in (0, 1, 4096, 4097):
                with self.subTest(registration_bytes=size):
                    registration.write_bytes(b"x"*size)
                    check(1 <= size <= 4096)
                    check(True, "")  # Single-disk startup does not use this file.

    def test_restart_uuid_shape_stays_strict(self):
        for value, expected in ((UUID, 0), (UUID.upper(), 0), ("0"*8 + "-0000-0000-0000-" + "0"*12, 1),
                                (UUID[1:] + "\n", 1), ("-" + UUID[1:], 1), ("g" + UUID[1:], 1),
                                (UUID.replace("-", "a"), 1), (UUID + "\n", 1)):
            with self.subTest(value=value):
                got = subprocess.run(["sh", "-c", '. "$1"; happy_valid_uuid "$2"',
                                      "fixture", str(SCRIPT), value], capture_output=True)
                self.assertEqual(got.returncode, expected)

    def test_default_status_requires_the_named_instance(self):
        # OpenWrt v24.10.8 and v25.12.6 package/base-files/files/etc/rc.common:168-174.
        # Only the dispatcher is stock; fixture responses replace procd, never ubus.
        shell = r"""
. "$1"
shift
initscript=/etc/init.d/happy
basescript=
status() {
    if eval "type status_service" 2>/dev/null >/dev/null; then
        status_service "$@"
    else
        _procd_status "$(basename ${basescript:-$initscript})" "$1"
    fi
}
_procd_status() {
    [ "$1" = happy ] && [ "$#" -eq 2 ] || return 90
    [ "$TEST_STATE" != inactive ] || { echo inactive; return 3; }
    if [ -z "$2" ] && [ "$TEST_STATE" = empty ]; then
        echo "active with no instances"; return 0
    fi
    if [ "${2:-instance1}" != instance1 ] || [ "$TEST_STATE" = empty ]; then
        echo "unknown instance $2"; return 4
    fi
    [ "$TEST_STATE" != stopped ] || { echo "not running"; return 5; }
    echo running
}
status "$@"
"""
        for state, args, code, message in (
            ("empty", (), 4, "unknown instance instance1"),
            ("inactive", (), 3, "inactive"),
            ("stopped", (), 5, "not running"),
            ("running", (), 0, "running"),
            ("running", ("instance1",), 0, "running"),
            ("running", ("other",), 4, "unknown instance other"),
        ):
            with self.subTest(state=state, args=args):
                result = subprocess.run(["sh", "-c", shell, "fixture", str(SCRIPT), *args],
                                        env={"PATH": "/usr/bin:/bin", "TEST_STATE": state},
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stdout)
                self.assertEqual(result.stdout.strip(), message)

    def test_enabled_start_waits_for_named_instance_and_loopback_without_restarting(self):
        for transport in ("http", "https"):
            for mode, managed, status, count in (
                ("", "0", 0, 1), ("delayed", "0", 0, 2), ("", "1", 1, 2),
                ("empty", "0", 1, 2), ("refused", "0", 1, 2),
                ("vanished", "0", 1, 2), ("timeout", "0", 1, 2),
            ):
                with self.subTest(transport=transport, mode=mode, managed=managed):
                    result = invoke("1", "16666", storage="mounted", transport=transport,
                                    files_uuid="31cc1034-7667-4a23-81e6-cd8fbbd36510",
                                    action="stock_rc_start_shape", managed_instance_status=managed,
                                    health_mode=mode, expected_checks=count)
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(result.stdout.splitlines().count("open"), 1)
                    self.assertEqual(result.stdout.splitlines().count("close"), 1)
                    self.assertNotIn("probe|", result.stdout)
                    if status:
                        self.assertIn("readiness not confirmed", result.stderr)

    def test_start_does_not_confirm_a_different_valid_plan(self):
        for case in ("handoff-port", "handoff-protocol", "handoff-files", "handoff-app-remount",
                     "handoff-files-remount", "retry-port"):
            with self.subTest(case=case):
                result = invoke("1", "17007", storage="mounted", transport="https",
                                files_uuid="31cc1034-7667-4a23-81e6-cd8fbbd36510",
                                action="stock_rc_start_shape", health_mode=case, expected_checks=2)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("readiness not confirmed", result.stderr)
                self.assertEqual(result.stdout.splitlines().count("open"), 1)
                self.assertEqual(result.stdout.splitlines().count("close"), 1)

    def test_health_rechecks_both_disks_and_config_after_a_successful_probe(self):
        # The HTTP listener and instance1 both remain up across the switch.
        for transport in ("http", "https"):
            for mode in ("probe-app-remount", "probe-files-remount", "probe-files-uuid",
                         "probe-app-missing", "probe-files-missing", "probe-disabled", "probe-port"):
                opts = dict(storage="mounted", transport=transport,
                            files_uuid="31cc1034-7667-4a23-81e6-cd8fbbd36510", health_mode=mode)
                with self.subTest(transport=transport, mode=mode, action="health"):
                    got = invoke("1", "17007", action="health", **opts)
                    self.assertEqual(got.stdout.count("probe|"), 1)
                    self.assertEqual(got.returncode, 1, got.stdout)
                with self.subTest(transport=transport, mode=mode, action="start"):
                    got = invoke("1", "17007", action="stock_rc_start_shape", expected_checks=2, **opts)
                    self.assertEqual(got.returncode, 1, got.stdout)
                    self.assertIn("readiness not confirmed", got.stderr)
                    self.assertEqual(got.stdout.splitlines().count("open"), 1)
                    self.assertEqual(got.stdout.splitlines().count("close"), 1)

    def test_existing_endpoint_availability_is_not_a_new_registration_ack(self):
        # The same running status and successful listener can outlive a failed
        # manager request. Accept availability for an unchanged plan, but not
        # after a different, otherwise valid files disk is now selected.
        for case, code, checks in (("prior-running", 0, 1), ("prior-rebound", 1, 2)):
            with self.subTest(case=case):
                got = invoke("1", "17007", storage="mounted", transport="https",
                             files_uuid="31cc1034-7667-4a23-81e6-cd8fbbd36510",
                             action="stock_rc_start_shape", health_mode=case, expected_checks=checks)
                self.assertEqual(got.returncode, code, got.stderr)
                self.assertEqual(got.stdout.splitlines().count("open"), 1)
                self.assertEqual(got.stdout.splitlines().count("close"), 1)
                self.assertIn("--listen|127.0.0.1:17007|", got.stdout)
                if code:
                    self.assertIn("readiness not confirmed", got.stderr)

    def test_start_timeout_executes_health_only_and_rechecks_named_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace"
            child = Path(tmp) / "health.sh"
            child.write_text(r"""
. "$HAPPY_INIT"
[ "$#" = 2 ] && [ "$1" = health ] && [ "$2" = "$PIN" ] || exit 2
happy_service_context() { enabled=1 port=16666 management_transport=http happy_plan="$PIN"; }

_procd_status() { echo "status $*" >> "$TRACE"; echo running; }
# This fixture models only mount/config transitions; test_listener_readiness
# exercises the actual proc/socket attribution on owned HTTP and TLS workers.
happy_managed_listener() {
    [ "$(_procd_status happy instance1)" = running ] && echo "fixture socket"
}
happy_probe() { echo "probe $*" >> "$TRACE"; }
health "$2"
""")
            script = r"""
. "$HAPPY_INIT"
happy_start=p:$PIN
timeout() {
    [ "$#" = 6 ] && [ "$4" = /etc/init.d/happy ] || return 1
    command timeout "$1" "$2" "$3" sh "$CHILD" "$5" "$6"
}
service_started
"""
            result = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                                    env={**os.environ, "HAPPY_INIT": str(SCRIPT), "CHILD": str(child),
                                         "TRACE": str(trace), "PIN": "a" * 64}, timeout=5)
            self.assertEqual((result.returncode, result.stdout), (0, ""), result.stderr)
            self.assertEqual(trace.read_text().splitlines(), [
                "status happy instance1", "probe --healthcheck --listen 127.0.0.1:16666",
                "status happy instance1",
            ])

    def test_unavailable_timeout_refuses_before_registration(self):
        for enabled, status in (("0", 0), ("1", 1)):
            result = invoke(enabled, "16666", action="stock_rc_start_shape",
                            health_mode="no-timeout", expected_checks=0)
            self.assertEqual((result.returncode, result.stdout), (status, ""))
            if enabled == "1":
                self.assertIn("timeout", result.stderr)

    def test_disabled_or_refused_start_never_waits_or_probes(self):
        for enabled, custody, status in (("0", "0", 0), ("1", "1", 1)):
            result = invoke(enabled, "16666", custody=custody, action="stock_rc_start_shape",
                            managed_instance_status="1", expected_checks=0)
            self.assertEqual((result.returncode, result.stdout), (status, ""))

    def test_mounted_http_checks_plan_after_timeout_before_registration(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for action in ("stock_rc_start_shape", "restart"):
            prefix = "stop\n" if action == "restart" else ""
            for disk in ("", files):
                opts = dict(storage="mounted", files_uuid=disk, action=action)
                stable = invoke("1", "17007", expected_checks=1, **opts)
                self.assertEqual(stable.returncode, 0, stable.stderr)
                self.assertTrue(stable.stdout.startswith(prefix + "open\n"))
                self.assertEqual(stable.stdout.count("--require-enrolled-media-root="), int(bool(disk)))
                self.assertNotIn("parameter|respawn", stable.stdout)
                modes = ["timeout-app-remount"]
                if disk:
                    modes.extend(["timeout-files-remount", "timeout-files-missing"])
                for mode in modes:
                    with self.subTest(action=action, files=bool(disk), mode=mode):
                        got = invoke("1", "17007", health_mode=mode, expected_checks=0, **opts)
                        self.assertEqual((got.returncode, got.stdout), (1, prefix), got.stderr)

        overlay = invoke("1", "17007", action="stock_rc_start_shape",
                         health_mode="timeout-app-remount", expected_checks=1)
        self.assertEqual(overlay.returncode, 0, overlay.stderr)
        self.assertIn("parameter|respawn|3600|5|3", overlay.stdout)
        for mode in ("", "timeout-files-remount"):
            tls = invoke("1", "17007", action="stock_rc_start_shape", storage="mounted",
                         transport="https", files_uuid=files, health_mode=mode,
                         expected_checks=int(not mode))
            if mode:
                self.assertEqual((tls.returncode, tls.stdout), (1, ""), tls.stderr)
                self.assertIn("mounted HTTPS start plan changed", tls.stderr)
            else:
                self.assertEqual(tls.returncode, 0, tls.stderr)
                self.assertIn("--management-origin|https://127.0.0.1:17007|", tls.stdout)

    def test_overlay_https_start_rechecks_plan_before_opening_an_instance(self):
        opts = dict(storage="overlay", transport="https", action="stock_rc_start_shape")
        stable = invoke("1", "17007", expected_checks=1, **opts)
        self.assertEqual(stable.returncode, 0, stable.stderr)
        self.assertEqual(stable.stdout.count("open\n"), 1)
        self.assertIn("--data|/etc/happy/state|--listen|127.0.0.1:17007|", stable.stdout)
        self.assertIn("--management-origin|https://127.0.0.1:17007|", stable.stdout)
        for drift in ("port", "disabled", "transport", "storage", "recovery"):
            with self.subTest(drift=drift):
                got = invoke("1", "17007", plan_drift=drift, expected_checks=0, **opts)
                self.assertEqual((got.returncode, got.stdout), (1, ""))
                self.assertIn("overlay HTTPS start plan changed during preflight", got.stderr)

    def test_mounted_https_start_rechecks_plan_after_tls(self):
        opts = dict(storage="mounted", transport="https", action="stock_rc_start_shape",
                    files_uuid="31cc1034-7667-4a23-81e6-cd8fbbd36510")
        stable = invoke("1", "16666", **opts)
        self.assertEqual(stable.returncode, 0, stable.stderr)
        self.assertIn("open\n", stable.stdout)
        for drift in ("port", "app-unavailable", "files-unavailable", "disabled",
                      "transport", "app-remounted", "files-remounted"):
            with self.subTest(drift=drift):
                got = invoke("1", "16666", plan_drift=drift, **opts)
                self.assertEqual(got.returncode, 1, got.stdout)
                self.assertEqual(got.stdout, "")
                self.assertIn("mounted HTTPS start plan changed during preflight", got.stderr)

    def test_rejected_typed_split_projection_never_registers_or_probes(self):
        for action in ("start_service", "health"):
            with self.subTest(action=action):
                got = invoke("1", "16666", storage="mounted", action=action, split_projection="REFUSE")
                self.assertNotEqual(got.returncode, 0, got.stdout)
                self.assertNotRegex(got.stdout, r"open|probe")


    def test_disabled_https_checks_only_the_approved_split_endpoint(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        approved = (UUID, files, "16666")
        def check(args=approved, active="0", **changes):
            opts = dict(typed_activation="0", action="check_https", storage="mounted",
                        transport="https", files_uuid=files, args=args)
            opts.update(changes)
            return invoke(active, "16666", **opts)
        ok = check(health_mode="check-cli")
        self.assertIn("failed verification", check(health_mode="check-cli", tls_preflight="124").stderr)
        self.assertEqual((ok.returncode, ok.stdout), (0, "Happy: HTTPS plan matches; no start requested.\n"), ok.stderr)
        for args in (approved[:2], approved + ("extra",), (files, UUID, "16666"),
                     (UUID, files, "16667"), (UUID, files, "016666")):
            with self.subTest(args=args):
                self.assertNotEqual(check(args).returncode, 0)
        for changes in (dict(active="1"), dict(typed_activation="1"), dict(custody="1"),
                        dict(storage="overlay", files_uuid=""), dict(files_uuid=""),
                        dict(files_disk="1"), dict(mounted="1"), dict(transport="http"), dict(tls="1")):
            with self.subTest(changes=changes):
                got = check(tls_preflight="1", **changes)
                self.assertEqual((got.returncode, got.stdout), (1, ""))
                self.assertNotIn("failed verification", got.stderr)
        self.assertIn("failed verification", check(tls_preflight="1").stderr)
        for drift in ("port", "enabled", "recovery", "transport", "app-remounted", "files-remounted"):
            with self.subTest(drift=drift):
                got = check(plan_drift=drift)
                self.assertEqual((got.returncode, got.stdout), (1, ""))
                self.assertIn("plan changed during preflight", got.stderr)

    def test_disabled_https_legacy_layouts_never_fall_back_from_split(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for storage, role in (("overlay", "overlay"), ("mounted", UUID)):
            def check(active="0", args=(role, "16666"), **changes):
                opts = dict(typed_activation="0", action="check_https", storage=storage,
                            transport="https", args=args)
                opts.update(changes)
                return invoke(active, "16666", **opts)
            with self.subTest(storage=storage):
                ok = check(health_mode="check-cli")
                self.assertEqual((ok.returncode, ok.stdout), (0, "Happy: HTTPS plan matches; no start requested.\n"), ok.stderr)
                self.assertIn("failed verification", check(health_mode="check-cli", tls_preflight="124").stderr)
                for drift in ("port", "enabled", "recovery", "transport",
                              "storage" if storage == "overlay" else "app-remounted"):
                    changed = check(plan_drift=drift)
                    self.assertEqual((changed.returncode, changed.stdout), (1, ""))
                    self.assertIn("plan changed during preflight", changed.stderr)
                for change in (dict(active="1"), dict(typed_activation="1"), dict(transport="http"),
                               dict(storage="mounted", files_uuid=files), dict(args=(role, "16667")),
                               dict(args=(role, "016666")), dict(args=(files, "16666")),
                               dict(args=(UUID if storage == "overlay" else "overlay", "16666")),
                               dict(custody="1"), dict(tls="1"), dict(args=(role,))):
                    refused = check(tls_preflight="1", **change)
                    self.assertEqual((refused.returncode, refused.stdout), (1, ""), change)
                    self.assertNotIn("failed verification", refused.stderr)

    def test_disabled_storage_check_distinguishes_legacy_and_opted_in_layouts(self):
        files = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        split = dict(storage="mounted", files_uuid=files)
        def check(args, **options):
            settings = dict(typed_activation="0", action="check_storage", args=args)
            settings.update(options)
            return invoke(settings.pop("active", "0"), "16666", **settings)

        for args, options in ((("overlay",), {}), ((UUID,), dict(storage="mounted")),
                              ((UUID.upper(), files.upper()), split)):
            with self.subTest(args=args):
                r = check(args, **options)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, "Happy: storage plan matches; no start requested.\n")
        for args, options in (
            ((UUID, files), dict(storage="mounted")), ((UUID,), split),
            (("overlay",), split), ((files, UUID), split), ((UUID, files), {}),
            ((), {}), ((UUID, ""), dict(storage="mounted")), ((UUID, files, "extra"), split),
            ((UUID, files), dict(split, files_disk="1")), ((UUID, files), dict(split, mounted="1")),
            ((UUID, files), dict(split, custody="1")), ((UUID, files), dict(split, identity_clear="1")),
            ((UUID, files), dict(split, split_projection="REFUSE")),
            ((UUID, files), dict(split, active="1")), ((UUID, files), dict(split, typed_activation="1")),
        ):
            with self.subTest(args=args, options=options):
                r = check(args, **options)
                self.assertEqual((r.returncode, r.stdout), (1, ""))
                self.assertNotIn(files, r.stderr)
        self.assertIn("user_files_uuid", check((UUID, files), storage="mounted").stderr)

    def test_legacy_projection_binds_the_already_loaded_shell_snapshot(self):
        another_uuid = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for action in ("start_service", "health"):
            for storage, projection, allowed in (
                ("overlay", "legacy overlay", True),
                ("mounted", "legacy mounted " + UUID, True),
                ("mounted", "legacy", False),
                ("overlay", "legacy mounted " + UUID, False),
                ("mounted", "legacy overlay", False),
                ("mounted", "legacy mounted " + another_uuid, False),
            ):
                with self.subTest(action=action, storage=storage, projection=projection):
                    r = invoke("1", "16666", storage=storage, action=action, split_projection=projection)
                    self.assertEqual(r.returncode == 0, allowed, r.stderr)
                    if not allowed:
                        self.assertNotRegex(r.stdout, r"open|probe")

    def test_restored_numeric_identity_must_remain_dedicated(self):
        passwd = "root:x:0:0:root:/root:/bin/ash\nhappy:x:230:231::/nonexistent:/bin/false\n"
        group = "root:x:0:\nhappy:x:231:\n"
        launch = '. "$1"; happy_account_ids_are_dedicated 230 231 "$2" "$3"'
        with tempfile.TemporaryDirectory() as tmp:
            userdb, groupdb = Path(tmp) / "passwd", Path(tmp) / "group"
            for extra_users, groups, expected in (
                ("", group, 0),
                ("", group.replace("231:", "231:happy"), 0),
                ("operator:x:0230:252::/tmp:/bin/ash\n", group, 1),
                ("operator:x:252:0231::/tmp:/bin/ash\n", group, 1),
                ("", group + "other:x:0231:\n", 1),
                ("", group.replace("231:", "231:operator"), 1),
                ("happy:x:252:253::/tmp:/bin/ash\n", group, 1),
            ):
                with self.subTest(users=extra_users, groups=groups):
                    userdb.write_text(passwd + extra_users)
                    groupdb.write_text(groups)
                    got = subprocess.run(
                        ["sh", "-c", launch, "scope-test", str(SCRIPT), str(userdb), str(groupdb)],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(got.returncode, expected, got.stderr)
                    self.assertEqual(got.stdout, "")

    def test_split_account_keeps_first_install_shell_after_restore(self):
        # Execute the real service account path with only owned fixture files.
        source = SCRIPT.read_text().replace("/usr/sbin/happy", '"$fixture/program"')
        source = source.replace("/etc/passwd /etc/group", '"$fixture/users" "$fixture/groups"')
        self.assertNotIn("/etc/passwd", source)
        self.assertNotIn("/etc/group", source)
        shell = r"""
fixture=$1
files_uuid=$2
id() { [ "$*" = "-gn happy" ] && echo happy; }
happy_ids() { uid=230; gid=231; }
happy_mode() {
    case "$1" in
        "$fixture/program"|"$fixture") echo 0:0:755 ;;
        "$fixture/state") echo 230:231:700 ;;
        *) return 1 ;;
    esac
}
happy_private_regular() { return 0; }
happy_service_custody "$fixture/state"
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"program").touch(mode=0o755)
            (root/"state").mkdir()
            (root/"state/state.json.identity-required").write_text("happy-identity-required-v1\n")
            (root/"groups").write_text("happy:x:231:\n")
            for files, login, status in ((UUID, "/bin/false", 0), (UUID, "/bin/ash", 1),
                                         (UUID, "", 1), ("", "/sbin/nologin", 0)):
                with self.subTest(files=files, login=login):
                    (root/"users").write_text(f"happy:x:230:231::/nonexistent:{login}\n")
                    got = subprocess.run(["sh", "-c", source + shell, "owned-account", directory, files],
                                         capture_output=True, text=True, timeout=5)
                    self.assertEqual(got.returncode, status, got.stderr)
                    self.assertEqual(got.stdout, "")

    def test_sysupgrade_group_restore_cannot_add_supplementary_happy_group(self):
        users = "root:x:0:0:root:/root:/bin/ash\nhappy:x:230:231::/nonexistent:/bin/false\n"
        groups = "root:x:0:\nhappy:x:231:happy\n"
        shadow = "happy:!:1:0:99999:7:::\n"
        first = SCRIPT.parent.parent / "check-first-install.sh"
        first_helper = ("account_custody() {" +
                        first.read_text().split("account_custody() {", 1)[1].split("\n}\n", 1)[0] +
                        "\n}\n")
        for addon, wanted in (
                ("extra:x:240:someone,unhappy,happy-other\n", 0),
                ("extra:x:240:happy\n", 1),
                ("extra:x:240:someone,happy,unhappy\n", 1)):
            for phase in ("preflight", "runtime"):
                with self.subTest(phase=phase, addon=addon), tempfile.TemporaryDirectory() as tmp:
                    dbs = [Path(tmp) / name for name in ("passwd", "group", "shadow")]
                    for path, data in zip(dbs, (users, groups + addon, shadow)):
                        path.write_text(data)
                    shell = (first_helper + 'account_custody 230 231 "$1" "$2" "$3"'
                             if phase == "preflight" else
                             '. "$4"; happy_account_ids_are_dedicated 230 231 "$1" "$2"')
                    got = subprocess.run(["sh", "-c", shell, "scope-test", *map(str, dbs), str(SCRIPT)],
                                         capture_output=True, text=True, check=False)
                    self.assertEqual(got.returncode, wanted, got.stderr)
                    self.assertEqual(got.stdout, "")

    def test_disabled_means_no_service_effect(self):
        result = invoke("0", "16666", "1")
        self.assertEqual((result.returncode, result.stdout), (0, ""))

    def test_public_start_reports_preflight_refusal_without_creating_instance(self):
        for params, diagnostic in [
            ({"config_custody": "1"}, "invalid UCI configuration ownership"),
            ({"custody": "1"}, "safe enrolled data and service account required"),
            ({"transport": "https", "tls": "1"}, "private HTTPS inputs are missing or unsafe"),
        ]:
            with self.subTest(params=params):
                result = invoke("1", "16666", action="stock_rc_start_shape", **params)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn(diagnostic, result.stderr)

    def test_public_start_never_uses_an_uncommitted_uci_enable(self):
        # Typed projections model committed/effective disagreement. The
        # split-reader test checks both exact option values independently.
        pending_enable = invoke("1", "16666", typed_activation="0", action="stock_rc_start_shape")
        self.assertEqual(pending_enable.returncode, 1)
        self.assertEqual(pending_enable.stdout, "")
        pending_disable = invoke("0", "16666", typed_activation="0", action="stock_rc_start_shape")
        self.assertEqual((pending_disable.returncode, pending_disable.stdout), (0, ""))

    def test_public_start_preserves_disabled_noop_and_enrolled_instance(self):
        disabled = invoke("0", "16666", custody="1", action="stock_rc_start_shape")
        self.assertEqual((disabled.returncode, disabled.stdout), (0, ""))
        enabled = invoke("1", "16666", action="stock_rc_start_shape")
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        self.assertEqual(enabled.stdout.splitlines().count("open"), 1)

    def test_opt_in_user_files_disk_refusal_blocks_start_and_probe(self):
        alternate = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        for action in ("stock_rc_start_shape", "health"):
            for storage, files_uuid, files_disk in (
                ("overlay", alternate, "0"), ("mounted", UUID.upper(), "0"),
                ("mounted", "not-a-uuid", "0"), ("mounted", alternate, "1"),
            ):
                with self.subTest(action=action, storage=storage, files_uuid=files_uuid):
                    result = invoke("1", "16666", storage=storage, files_uuid=files_uuid,
                                    files_disk=files_disk, action=action)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("user-files", result.stderr)
            for files_uuid in ("", alternate):
                result = invoke("1", "16666", storage="mounted", files_uuid=files_uuid, action=action)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout)

    def test_files_mount_is_required_by_the_actual_daemon_only_for_split(self):
        alternate = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        required = "--require-enrolled-media-root=/mnt/happy-user-files"
        for transport in ("http", "https"):
            for files_uuid in ("", alternate):
                with self.subTest(transport=transport, uuid=files_uuid):
                    result = invoke("1", "16666", storage="mounted", transport=transport,
                                    files_uuid=files_uuid, action="stock_rc_start_shape")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    command, = [line.split("|") for line in result.stdout.splitlines()
                                if line.startswith("parameter|command|")]
                    self.assertEqual(command.count(required), int(bool(files_uuid)))
        disabled = invoke("0", "16666", storage="mounted", files_uuid=alternate,
                          action="stock_rc_start_shape")
        self.assertEqual((disabled.returncode, disabled.stdout), (0, ""))

    def test_config_custody_precedes_uci_parse(self):
        result = invoke("0", "16666", config_custody="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("invalid UCI configuration ownership", result.stderr)

    def test_enrolled_fixture_starts_as_dedicated_user_with_fixed_loopback(self):
        result = invoke("1", "17007")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [
            "open",
            "parameter|command|/usr/sbin/happy|--data|/etc/happy/state|--listen|127.0.0.1:17007|--password-policy|/etc/happy/state/password-policy.json",
            "parameter|user|happy", "parameter|group|happy",
            "parameter|respawn|3600|5|3",
            "parameter|stdout|0", "parameter|stderr|0",
            "close",
        ])

    def test_https_is_opt_in_loopback_and_carries_only_fixed_private_paths(self):
        result = invoke("1", "17007", transport="https")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("|--management-origin|https://127.0.0.1:17007|--management-tls-input|"
                      "/etc/happy/state/management-tls.json|--management-trust-ca", result.stdout)
        self.assertNotIn("parameter|respawn", result.stdout)
        mounted = invoke("1", "17007", transport="https", storage="mounted")
        self.assertEqual(mounted.returncode, 0, mounted.stderr)
        self.assertIn("|--management-tls-input|/mnt/happy-data/state/management-tls.json", mounted.stdout)
        self.assertNotIn("parameter|respawn", mounted.stdout)

    def test_unavailable_https_never_registers_plaintext(self):
        for mode, material in [("https", "1"), ("", "0"), ("tls://", "0")]:
            with self.subTest(mode=mode, material=material):
                result = invoke("1", "17007", transport=mode, tls=material)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_health_transport_matches_service_and_refuses_missing_tls(self):
        result = invoke("1", "17007", transport="https", action="health")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "probe|--healthcheck|--listen|127.0.0.1:17007|--management-origin|"
                         "https://127.0.0.1:17007|--management-ca|/etc/happy/state/management-ca.pem\n")
        plain = invoke("1", "17007", action="health")
        self.assertEqual(plain.stdout, "probe|--healthcheck|--listen|127.0.0.1:17007\n")
        bad = invoke("1", "17007", transport="https", tls="1", action="health")
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, "")

    def test_https_health_refuses_drift_during_preflight_before_probe(self):
        for storage, files, extra in (
            ("overlay", "", ("storage",)),
            ("mounted", "31cc1034-7667-4a23-81e6-cd8fbbd36510",
             ("app-unavailable", "files-unavailable", "app-remounted", "files-remounted")),
        ):
            opts = dict(storage=storage, files_uuid=files, transport="https")
            for drift in ("port", "disabled", "transport", "recovery", *extra):
                with self.subTest(storage=storage, drift=drift):
                    got = invoke("1", "17007", action="health", plan_drift=drift, **opts)
                    self.assertEqual((got.returncode, got.stdout), (1, ""))
                    self.assertIn("HTTPS health plan changed during preflight", got.stderr)
            with self.subTest(storage=storage, action="start"):
                got = invoke("1", "17007", action="stock_rc_start_shape",
                             health_mode="health-drift", expected_checks=2, **opts)
                self.assertEqual(got.returncode, 1, got.stderr)
                self.assertEqual(got.stdout.splitlines().count("open"), 1)
                self.assertIn("readiness not confirmed", got.stderr)

    def test_unfinished_identity_blocks_start_and_health(self):
        for action in ("stock_rc_start_shape", "health"):
            for transport in ("http", "https"):
                with self.subTest(action=action, transport=transport):
                    result = invoke("1", "17007", action=action, transport=transport, identity_clear="1")
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("unfinished local identity recovery", result.stderr)

    def test_identity_pending_is_never_followed_or_opened(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json.identity-pending"
            def observe():
                return subprocess.run(
                    ["sh", "-c", '. "$1"; happy_identity_transition_clear "$2"',
                     "identity-pending", str(SCRIPT), tmp], check=False, capture_output=True, text=True)
            self.assertEqual(observe().returncode, 0)
            path.write_bytes(b"sanitized private fixture")
            result = observe()
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, "", ""))
            self.assertEqual(path.read_bytes(), b"sanitized private fixture")
            path.unlink()
            path.symlink_to("fixture-target-that-never-existed")
            result = observe()
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, "", ""))
            self.assertEqual(os.readlink(path), "fixture-target-that-never-existed")

    def test_unmanaged_listener_never_passes_health(self):
        result = invoke("1", "17007", action="health", managed_instance_status="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("managed procd instance", result.stderr)

    def test_health_does_not_probe_when_tls_material_on_disk_fails_preflight(self):
        result = invoke("1", "17007", transport="https", action="health", tls_preflight="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("certificate, key or CA failed verification", result.stderr)
        plaintext = invoke("1", "17007", action="health", tls_preflight="1")
        self.assertEqual(plaintext.returncode, 0, plaintext.stderr)
        self.assertTrue(plaintext.stdout.startswith("probe|"))

    def test_preflight_drops_to_exact_service_identity_and_has_a_timeout(self):
        script = r"""
. "$1"
timeout() {
    printf '%s\n' "$@"
    return 5
}
HAPPY_PREFLIGHT_TEST_UNUSED=unchanged
happy_https_preflight /mnt/happy-data/state 127.0.0.1:17007
"""
        got = subprocess.run(["sh", "-c", script, "scope-test", str(SCRIPT)],
                             capture_output=True, text=True, check=False)
        self.assertEqual(got.returncode, 5, got.stderr)
        args = got.stdout.splitlines()
        self.assertEqual(args[:7], ["-k", "1", "8", "start-stop-daemon", "-S", "-c", "happy:happy"])
        self.assertEqual(args[9:], ["-x", "/usr/sbin/happy", "--", "management-tls-check",
                                    "--data=/mnt/happy-data/state", "--listen=127.0.0.1:17007"])

    def test_mounted_state_does_not_fall_back_to_overlay(self):
        healthy = invoke("1", "17007", storage="mounted")
        self.assertEqual(healthy.returncode, 0, healthy.stderr)
        self.assertIn("--data|/mnt/happy-data/state|--listen|127.0.0.1:17007|"
                      "--password-policy|/mnt/happy-data/state/password-policy.json", healthy.stdout)
        self.assertNotIn("/etc/happy/state", healthy.stdout)
        self.assertNotIn("parameter|respawn", healthy.stdout)
        for bad in ("", "not-a-uuid", UUID + "x", "0"*8 + "-" + "0"*4 + "-" + "0"*4 + "-" + "0"*4 + "-" + "0"*12):
            result = invoke("1", "17007", storage="mounted", uuid=bad)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        for storage, mounted, custody in [("mounted", "1", "0"),
                                          ("mounted", "0", "1"),
                                          ("../../tmp", "0", "0"), ("", "0", "0")]:
            with self.subTest(storage=storage, mounted=mounted, custody=custody):
                result = invoke("1", "17007", custody=custody, storage=storage, mounted=mounted)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_mountinfo_requires_one_writable_ext4_root_mounted_at_the_exact_path(self):
        valid = "21 8 8:1 / /mnt/happy-data rw,nosuid,nodev - ext4 /dev/sda1 rw,data=ordered\n"
        optional = valid.replace(" - ", " shared:2 - ")
        for mountinfo, accepted in [(valid, True), (optional, True), ("", False),
                (valid.replace("ext4", "tmpfs"), False),
                (valid.replace("/dev/sda1", "none"), False),
                (valid.replace("8:1", "broken"), False),
                (valid.replace(" / /mnt/", " /elsewhere /mnt/"), False),
                (valid.replace("rw,nosuid", "ro,nosuid"), False),
                (valid.replace("rw,data=ordered", "ro,data=ordered"), False),
                (valid.replace("/mnt/happy-data", "/mnt/happy-data-old"), False),
                (valid + valid, False),
                (valid + valid.replace("/mnt/happy-data", "/mnt/happy-data/state"), False),
                (valid + valid.replace("/mnt/happy-data", "/mnt/happy-data/state/child"), False),
                (valid + valid.replace("/mnt/happy-data", "/mnt/happy-data/other"), True),
                (valid + valid.replace("ext4", "overlay"), False)]:
            with self.subTest(mountinfo=mountinfo), tempfile.TemporaryDirectory() as folder:
                fixture = Path(folder) / "mountinfo"
                fixture.write_text(mountinfo)
                result = subprocess.run(
                    ["sh", "-c", '. "$1"; happy_mounted_rw_ext4 "$2"', "owned-mountinfo",
                     str(SCRIPT), str(fixture)], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual(result.stdout, "21 8:1 /dev/sda1\n" if accepted else "")

    def test_mounted_start_checks_block_node_identity_before_registering(self):
        mount_path = Path("/proc/self/mountinfo")
        source_text = SCRIPT.read_text().replace(str(mount_path), '"$TEST_MOUNTINFO"')
        source_text = source_text.replace(
            '[ -b "$source" ] && [ ! -L "$source" ] && [ -x /sbin/block ]', 'fixture_device "$source"'
        ).replace('[ -b "$source" ] && [ ! -L "$source" ]', 'fixture_device "$source"'
        ).replace('/sbin/block info', 'fixture_block info')
        shell = r"""
happy_config_custody() { return 0; }
happy_split_uci() { printf 'legacy mounted %s\n' "$APPROVED"; }
config_load() { return 0; }
config_get() {
    case "$1" in
        enabled) enabled=1;; port) port=17007;; storage) storage=mounted;;
        mount_uuid) mount_uuid="$APPROVED";; files_uuid) files_uuid='';; management_transport) management_transport=http;;
        *) return 1;;
    esac
}
happy_root_directory() { return 0; }
happy_service_custody() { [ "$1" = /mnt/happy-data/state ]; }
fixture_device() { [ "$1" = "$SOURCE" ]; }
fixture_block() {
    [ "$#" -eq 2 ] && [ "$1" = info ] && [ "$2" = "$SOURCE" ] || return 1
    if [ "$NODE_CHANGE" = replace ]; then : >"$TEST_MOUNTINFO.replaced"; fi
    printf '%s: UUID="%s" TYPE="ext4"\n' "$SOURCE" "$BLOCK_UUID"
}
stat() {
    [ "$1" = -c ] && [ "$3" = "$SOURCE" ] || return 1
    if [ "$2" = '%t:%T' ]; then printf '%s\n' "$DEVICE_RDEV"; return; fi
    [ "$2" = '%t:%T:%d:%i' ] || return 1
    inode=257
    if [ -e "$TEST_MOUNTINFO.replaced" ]; then inode=258; fi
    printf '%s:9:%s\n' "$DEVICE_RDEV" "$inode"
}
procd_open_instance() { echo open; }
procd_set_param() { printf 'param:%s\n' "$1"; }
procd_close_instance() { echo close; }
start_service
"""
        wrong_uuid = "10" + UUID[2:]
        cases = (
            ("/dev/sda1", "8:17", "8:11", UUID, "rw", True),
            ("/dev/dm-0", "253:1", "fd:1", UUID, "rw", True),
            ("/dev/sda1", "8:17", "8:12", UUID, "rw", False),
            ("/dev/sda1", "8:17", "8:11garbage", UUID, "rw", False),
            ("/dev/sda1", "8:17", "08::11", UUID, "rw", False),
            ("/dev/sda1", "8:17", "8:11", wrong_uuid, "rw", False),
            ("/dev/sda1", "8:17", "8:11", UUID, "ro", False),
        )
        cases = tuple((*case, "") for case in cases) + (
            ("/dev/sda1", "8:17", "8:11", UUID, "rw", False, "replace"),
        )
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / "mountinfo"
            for src, mount, dev, uid, flag, registered, node_change in cases:
                with self.subTest(source=src, rdev=dev, uuid=uid, flags=flag, node_change=node_change):
                    Path(f"{fixture}.replaced").unlink(missing_ok=True)
                    fixture.write_text(f"21 8 {mount} / /mnt/happy-data {flag} - ext4 {src} rw\n")
                    result = subprocess.run(
                        ["sh", "-c", source_text + shell],
                        env={**os.environ, "SOURCE": src, "DEVICE_RDEV": dev, "BLOCK_UUID": uid,
                             "APPROVED": UUID, "TEST_MOUNTINFO": str(fixture), "NODE_CHANGE": node_change},
                        capture_output=True, text=True,
                    )
                    if registered:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(result.stdout.startswith("open\n"))
                        self.assertTrue(result.stdout.endswith("close\n"))
                        self.assertNotIn("param:respawn", result.stdout)
                    else:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertEqual(result.stdout, "")

    def test_uuid_checks_the_first_identity_field_from_exact_device(self):
        correct = f'/dev/sda1: UUID="{UUID}" LABEL="work drive" VERSION="1.0" TYPE="ext4"'
        for output, good in [(correct, True), (correct.replace(UUID, UUID.upper()), True),
                             (correct.replace("/dev/sda1", "/dev/sdb1"), False),
                             (correct.replace("ext4", "ext3"), False),
                             (correct.replace(UUID, "8" * 36), False),
                             (correct.replace(' UUID="' + UUID + '"', '') +
                              f' LABEL="spoof UUID="{UUID}"" TYPE="ext4"', False),
                             (correct + "\n" + correct, False),
                             ("", False)]:
            with self.subTest(output=output):
                result = subprocess.run(
                    ["sh", "-c", '. "$1"; happy_block_reports_uuid "$2" "$3" "$4"',
                     "owned-block", str(SCRIPT), "/dev/sda1", UUID, output],
                    capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, good, result.stderr)

    def test_private_state_and_policy_helper_refuses_symlink_hardlink_or_open_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            regular = root / "regular"
            regular.write_text("owned fixture")
            regular.chmod(0o600)
            alias = root / "alias"
            alias.symlink_to(regular)
            def accepted(candidate, uid=os.getuid(), gid=os.getgid()):
                result = subprocess.run(
                    ["sh", "-c", '. "$1"; happy_private_regular "$2" "$3" "$4"',
                     "owned-custody", str(SCRIPT), str(candidate), str(uid), str(gid)],
                    capture_output=True, text=True)
                return result.returncode == 0
            self.assertTrue(accepted(regular))
            self.assertFalse(accepted(regular, uid=os.getuid()+1))
            self.assertFalse(accepted(alias))
            regular.chmod(0o644)
            self.assertFalse(accepted(regular))
            regular.chmod(0o600)
            os.link(regular, root / "another-link")
            self.assertFalse(accepted(regular))

    def test_invalid_input_never_starts_or_registers(self):
        for port in ["", "01234", "1023", "65536", "11111111", "0.0.0.0:16666", "16666\n80", "9;ignored"]:
            with self.subTest(port=port):
                result = invoke("1", port)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
        for enabled, custody in [("yes", "0"), ("1", "1")]:
            result = invoke(enabled, "16666", custody)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
