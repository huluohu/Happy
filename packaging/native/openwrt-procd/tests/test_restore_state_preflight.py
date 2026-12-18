import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_split_recovery import APP, FILES, SCRIPT
from test_stage import executable as fixture_elf

MAIN = 'if [ "${1:-}" = --verify-split-recovery ]; then'


class RestoreStatePreflightTests(unittest.TestCase):
    def invoke(self, fault=None, recover=True, remount=None, late_block=None, elf=None, arch="aarch64", strict=False,
               registration_bytes=None, index_bytes=None, ipk=False, cohort=False, content_fault=None):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "mnt/happy-data/state"
            state.mkdir(parents=True, mode=0o700)
            (root / "mnt/happy-user-files").mkdir(mode=0o700)
            config = root / "etc/config/happy"
            config.parent.mkdir(parents=True)
            config.write_text("synthetic split")
            if strict:
                from test_disabled_restore import run
                prepared = run()
                self.assertEqual(prepared.returncode, 0, prepared.stderr)
                config.write_bytes(prepared.stdout)
                if fault == "other-copy":
                    config.write_bytes(prepared.stdout + b"\n")
            config.chmod(0o600)
            merge_paths = {name: root / ("etc/" + directory + "/happy.apk-new")
                           for name, directory in (("config", "config"), ("init", "init.d"))}
            merge_paths["init"].parent.mkdir()
            for kind, path in merge_paths.items():
                if fault == f"apk-merge-{kind}":
                    path.write_bytes(b"unresolved operator fixture")
                if fault == f"apk-merge-{kind}-link":
                    path.symlink_to(root / "not-present")
                if fault == f"apk-merge-{kind}-unreadable":
                    path.parent.chmod(0o000)
            executable = root / "usr/sbin/happy"
            executable.parent.mkdir(parents=True)
            machine = 62 if arch == "x86_64" else 183
            if fault == "opposite-elf":
                machine = 183 if machine == 62 else 62
            elf_payload = fixture_elf(machine)
            if fault == "short-elf":
                elf_payload = elf_payload[:24]
            if fault in ("elf-class", "elf-endian", "elf-type", "elf-version"):
                pos = {"elf-class": 4, "elf-endian": 5, "elf-type": 16, "elf-version": 20}[fault]
                elf_payload = elf_payload[:pos]+b"\0"+elf_payload[pos+1:]
            executable.write_bytes(elf_payload)
            executable.chmod(0o755)
            block = root / "sbin/block"
            block.parent.mkdir()
            block.write_text("# Never executed by this fixture.\n")
            block.chmod(0o700)
            marker = state / "state.json.identity-required"
            for f, payload in [(marker, b"happy-identity-required-v1\n"),
                               (state / "state.json", b"synthetic not read"),
                               (state / "password-policy.json", b"synthetic not read")]:
                if recover:
                    f.write_bytes(payload)
                    f.chmod(0o600)
            staged_registration = state / ".folders-enrollment-interrupted"
            if fault == "folders-stage":
                staged_registration.write_bytes(b"unfinished registration")
                staged_registration.chmod(0o600)
            if fault == "folders-stage-link":
                staged_registration.symlink_to(root / "absent")
            registration = state / "file-folders-enrolled-v1.json"
            media = root / "mnt/happy-user-files/private-files-v1"
            index = media / "index.json"
            registration_body = (b"opaque fixture registration" if registration_bytes is None
                                 else b"x" * registration_bytes)
            if recover:
                media.mkdir(mode=0o700)
                registration.write_bytes(registration_body)
                index.write_bytes(b"opaque fixture index")
                if index_bytes is not None:
                    with index.open("r+b") as stream:
                        stream.truncate(index_bytes)
                registration.chmod(0o600)
                index.chmod(0o600)
            pinned = {
                "state": ((state/"state.json"), b"synthetic not read"),
                "registration": (registration, registration_body),
                "index": (index, b"opaque fixture index"),
            }
            if content_fault in pinned:
                path, actual = pinned[content_fault]
                path.write_bytes(b"x"*len(actual))
            if fault == "old-registration":
                registration.touch()
            if fault == "old-local-library":
                (state / "private-folders-v1").mkdir()
            if fault == "old-media-library":
                media.mkdir()
            if fault == "registration-link":
                registration.symlink_to(root / "absent")
            if fault == "local-link":
                (state / "private-folders-v1").symlink_to(root / "absent")
            if fault == "media-link":
                media.symlink_to(root / "absent")
            if fault == "unrelated":
                (media.parent / "lost+found").mkdir()
                (media.parent / "notes.txt").write_text("retained")
                (state / "password-policy.json").touch()
            if fault == "folder-registration-missing":
                registration.unlink()
            if fault == "folder-index-missing":
                index.unlink()
            if fault == "folder-index-alias":
                index.unlink()
                index.symlink_to(registration)
            if fault == "marker-content":
                marker.write_bytes(b"not-an-enrollment-marker!!\n")
            if fault == "state-missing":
                (state / "state.json").unlink()
            if fault == "policy-missing":
                (state / "password-policy.json").unlink()
            if fault == "policy-mode":
                (state / "password-policy.json").chmod(0o644)
            if fault == "state-hardlink":
                os.link(state / "state.json", root / "other-link")
            if fault == "policy-alias":
                (state / "password-policy.json").unlink()
                (state / "password-policy.json").symlink_to(state / "state.json")
            if fault == "first-prerequisites":
                for n in ("password-policy.json", "management-tls.json", "management-ca.pem"):
                    prep = state / n
                    prep.write_bytes(b"opaque prepared material")
                    prep.chmod(0o600)
            retained_state = state / "state.json"
            if fault == "old-state":
                retained_state.write_bytes(b"retained application data")
                retained_state.chmod(0o600)
            if fault == "old-state-alias":
                retained_state.symlink_to(root / "absent")
            if fault == "pending":
                (state / "state.json.identity-pending").write_text("synthetic never read")
            if fault == "pending-alias":
                (state / "state.json.identity-pending").symlink_to(root / "absent")
            initial_mounts = root / "mount-before"
            later_mounts = root / "mount-after"
            rows = [f"71 1 9:1 / {root}/mnt/happy-data rw - ext4 /dev/testa rw\n",
                    f"72 1 9:2 / {root}/mnt/happy-user-files rw - ext4 /dev/testb rw\n"]
            initial_mounts.write_text("".join(rows))
            if remount == "app":
                rows[0] = rows[0].replace("71 ", "81 ", 1)
            if remount == "files":
                rows[1] = rows[1].replace("72 ", "82 ", 1)
            later_mounts.write_text("".join(rows))
            after_elf = root / "mount-after-elf"
            if fault == "app-ro-on-hash":
                rows[0] = rows[0].replace(" rw -", " ro -")
            if fault == "files-ro-on-hash":
                rows[1] = rows[1].replace("/dev/testb rw", "/dev/testb ro")
            if fault == "files-remount-on-hash":
                rows[1] = rows[1].replace("72 ", "82 ", 1)
            after_elf.write_text("".join(rows))
            source = SCRIPT.read_text().replace("mount_record() {", "fixture_parse_mount_record() {", 1)
            source = source.replace("start-stop-daemon", "qa_start_stop_daemon")
            # Keep the actual block identity and UUID parser. Only replace OS
            # device access, including both node tests around the block probe.
            source = source.replace('[ -b "$source" ] && [ ! -L "$source" ]', 'fixture_node "$source"')
            source = source.replace('/sbin/block info "$source"', 'fixture_probe "$source"')
            for p in ("/usr/sbin/happy", "/sbin/block", "/etc/config", "/etc/init.d", "/mnt"):
                source = source.replace(p, str(root) + p)
            stubs = r'''
read_stock_release() {
    if [ "$QA_MACHINE" = x86_64 ]; then echo 25.12.6:x86/64:x86_64; else echo 25.12.6:armsr/armv8:aarch64_generic; fi
}
uname() { echo "$QA_MACHINE"; }
apk() { [ "$*" = "--network=no --print-arch" ] && echo "$QA_MACHINE"; }
verify_stock_package_arch() {
    [ "$1" = "$QA_ARCH" ] || return 1
    if [ "$QA_ELF_LATE" = yes ] && [ -e "$QA_MOUNT_CALLS" ]; then
        cp -p "$QA_BINARY" "$QA_BINARY-next" && mv "$QA_BINARY-next" "$QA_BINARY" || return 1
    fi
    if [ "$QA_ACTIVATION" = folders-stage-late ] && [ -e "$QA_MOUNT_CALLS" ]; then
        printf '%s' 'unfinished registration' > "${QA_PENDING_PATH%/*}/.folders-enrollment-interrupted"
    fi
    if [ "${QA_PENDING_LATE:-}" = yes ] && [ -e "$QA_MOUNT_CALLS" ]; then
        printf '%s' 'synthetic never read' > "$QA_PENDING_PATH"
    fi
    if [ "$QA_ACTIVATION" = media-late ] && [ -e "$QA_MOUNT_CALLS" ]; then
        mkdir "${QA_INDEX_PATH%/*}"
    fi
    if [ "${QA_INDEX_REPLACE_LATE:-}" = yes ] && [ -e "$QA_MOUNT_CALLS" ]; then
        cp -p "$QA_INDEX_PATH" "$QA_INDEX_PATH-new"
        mv "$QA_INDEX_PATH-new" "$QA_INDEX_PATH"
    fi
}
id() { case "$*" in -u) echo 0;; "-u happy"|"-g happy") echo 111;; "-gn happy") echo happy;; *) return 1;; esac; }
account_custody() { return 0; }
mount_record() {
    n=0
    [ ! -f "$QA_MOUNT_CALLS" ] || read -r n <"$QA_MOUNT_CALLS"
    printf '%s\n' "$((n + 1))" >"$QA_MOUNT_CALLS"
    if [ "$n" -lt 2 ]; then input=$QA_MOUNT_BEFORE; else input=$QA_MOUNT_AFTER; fi
    if [ -f "$QA_MOUNT_CALLS.hash" ]; then
        input=$QA_MOUNT_FINAL
        if [ "$n" -eq 5 ]; then
            case "$QA_ACTIVATION" in
                apk-merge-config-late) printf %s "unresolved operator fixture" > "$QA_APK_CONFIG_NEW" ;;
                apk-merge-init-late) printf %s "unresolved operator fixture" > "$QA_APK_INIT_NEW" ;;
            esac
        fi
    fi
    fixture_parse_mount_record "$input" "$2"
}
fixture_node() {
    case "$1" in
      /dev/testa) role=app; minor=1; uuid=$QA_APP ;;
      /dev/testb) role=files; minor=2; uuid=$QA_FILES ;;
      *) return 1 ;;
    esac
    stamp=$((100 + minor))
    flag="$QA_BLOCK_CALLS-$role"
    if [ -e "$flag" ] && [ -e "$flag.done" ]; then
        [ "$QA_LATE_BLOCK" != "$role-missing" ] || return 1
        if [ "$QA_LATE_BLOCK" = "$role-replaced" ]; then stamp=$((stamp + 1)); fi
    fi
    if [ -e "$flag" ]; then : >"$flag.done"; fi
    if [ -e "$QA_MOUNT_CALLS.hash" ]; then
        case "$QA_ACTIVATION" in
            "$role-missing-on-hash") return 1 ;;
            "$role-replaced-on-hash") stamp=$((stamp + 1)) ;;
            "$role-uuid-on-hash") uuid=11111111-1111-1111-1111-111111111111 ;;
        esac
    fi
}
fixture_probe() {
    : >"$flag"
    printf '%s: UUID="%s" TYPE="ext4"\n' "$1" "$uuid"
}
happy_split_uci() {
    if [ "${QA_STRICT:-}" = yes ]; then
        [ "$*" = "plan 17007:https" ] || return 1
        case "$QA_ACTIVATION" in
            saved-active|effective-active|wrong-port|plaintext) return 1;;
            late-active) [ ! -f "$QA_MOUNT_CALLS" ] || return 1;;
            enabled-on-hash) [ ! -f "$QA_MOUNT_CALLS.hash" ] || return 1;;
        esac
    fi
    if [ "${1:-}" = disabled ]; then
        [ "$QA_ACTIVATION" != saved-active ] || return 1
        if [ "$QA_ACTIVATION" = late-active ] && [ -f "$QA_MOUNT_CALLS" ]; then return 1; fi
        printf 'disabled\n'
    else printf 'split %s %s\n' "$QA_APP" "$QA_FILES"; fi
}
uci() { [ "$*" = "-q get happy.main.enabled" ] && echo 0; }
timeout() {
    case "$*" in
        "-k 1 1 /bin/sh -c :") shift 3; "$@" ;;
        '-k 1 3 ubus call service list {"name":"happy"}')
            [ "$QA_ACTIVATION" != registered ] && printf '%s\n' '{}' ;;
        "-k 1 8 head -c "*"/proc/self/fd/3")
            [ "$6" -eq "$(($(command stat -Lc %s /proc/self/fd/3)+1))" ] || return 1
            shift 3
            "$@" || return 1
            [ "$QA_ACTIVATION" != cohort-read-error ] ;;
        "-k 1 8 sha256sum /proc/self/fd/3")
            if [ -f "$QA_MOUNT_CALLS" ]; then
                : > "$QA_MOUNT_CALLS.hash"
                if [ "$QA_ACTIVATION" = late-ipk ]; then echo changed >usr/lib/opkg/status; fi
                state_dir=${QA_PENDING_PATH%/*}
                case "$QA_ACTIVATION" in
                    app-open) chmod 0777 "${state_dir%/*}" ;;
                    state-open) chmod 0755 "$state_dir" ;;
                    files-open) chmod 0755 "${QA_INDEX_PATH%/*/*}" ;;
                    state-root-swap)
                        mv "$state_dir" "$state_dir.old" && mkdir -m 0700 "$state_dir" || return 1 ;;
                    files-root-swap)
                        uf=${QA_INDEX_PATH%/*/*}
                        mv "$uf" "$uf.old" && mkdir -m 0700 "$uf" || return 1 ;;
                    state-swap|policy-swap|marker-swap)
                        case "$QA_ACTIVATION" in
                            state-swap) file=$state_dir/state.json ;;
                            policy-swap) file=$state_dir/password-policy.json ;;
                            marker-swap) file=$state_dir/state.json.identity-required ;;
                        esac
                        cp -p "$file" "$file.next" && mv "$file.next" "$file" || return 1 ;;
                esac
                if [ "$QA_ACTIVATION" = pending-on-hash ]; then : > "$QA_PENDING_PATH"; fi
                if [ "$QA_ACTIVATION" = old-state-on-hash ]; then
                    printf '%s' 'retained application data' > "$state_dir/state.json"
                fi
            fi
            shift 3; "$@" ;;
        *) return 91 ;;
    esac
}
qa_start_stop_daemon() { return 92; }
stat() {
 fmt=$2; f=$3
 case "$fmt" in
 '%t:%T:%d:%i') printf '9:%s:8:%s\n' "$minor" "$stamp" ;;
 '%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s'|'%F:%u:%g:%a:%h:%d:%i:%y:%z:%s')
   shape=$(command stat "$1" "%F:${fmt#%F:%u:%g:}" "$f") || return 1
   if [ "$(readlink -f "$f")" = "$QA_UCI" ]; then
       printf '%s:0:0:%s\n' "${shape%%:*}" "${shape#*:}"
       return
   fi
   if [ "$f" = "${QA_PENDING_PATH%/*}/state.json.identity-required" ] && [ ! -f "$QA_MOUNT_CALLS.early" ]; then
       : > "$QA_MOUNT_CALLS.early"
       case "$QA_ACTIVATION" in
           early-app) chmod 0777 "${QA_PENDING_PATH%/*/*}" ;;
           early-state) chmod 0755 "${QA_PENDING_PATH%/*}" ;;
           early-files) chmod 0755 "${QA_INDEX_PATH%/*/*}" ;;
       esac
   fi
   printf '%s:111:111:%s\n' "${shape%%:*}" "${shape#*:}" ;;
 '%u:%g:%a'|'%u:%g:%a:%h'|'%u:%g:%a:%h:%d:%i:%y:%z:%s')
   shape=$(command stat "$1" "${fmt#%u:%g:}" "$f") || return 1
   case "$f" in */happy-data/state|*/happy-data/state/*|*/happy-user-files|*/happy-user-files/*) printf '111:111:%s\n' "$shape";;
   *) printf '0:0:%s\n' "$shape";; esac ;;
 *) command stat "$@" ;;
 esac
}
'''
            self.assertEqual(source.count(MAIN), 1)
            source = source.replace(MAIN, stubs + "\n" + MAIN)
            args = ["--verify-split-recovery"] if recover else []
            args += [APP, FILES]
            if strict:
                args = ["--verify-disabled-restore", APP, FILES, "17007",
                        hashlib.sha256(prepared.stdout).hexdigest()]
            if elf is not None:
                args.append(hashlib.sha256(elf_payload).hexdigest() if elf == "exact" else elf)
            if cohort:
                self.assertTrue(strict and elf == "exact" and not ipk)
                args[0] = "--verify-disabled-restore-cohort"
                args.extend(hashlib.sha256(body).hexdigest() for _, body in pinned.values())
                if content_fault == "missing-pin":
                    args.pop()
            if ipk:
                target, board, abi = (("linux-amd64", "x86/64", "x86_64") if arch == "x86_64"
                                       else ("linux-arm64", "armsr/armv8", "aarch64_generic"))
                version = "1.2.3-r4"

                def put(name, data, mode=0o644):
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    path.chmod(mode)
                    return hashlib.sha256(data).hexdigest()

                checker = SCRIPT.with_name("check-installed-ipk.sh").read_bytes()
                pin = hashlib.sha256(checker).hexdigest()
                # Same stock package checker, with only the device root, OS
                # ownership, kernel, ubus and sleep substituted.
                simulated = checker.replace(b"\nbase=/\n", b"""
base=./
id() { echo 0; }
uname() { echo "$QA_MACHINE"; }
stat() { command stat "$@" | sed 's/^[0-9]*:[0-9]*:/0:0:/'; }
timeout() { [ "$QA_ACTIVATION" != registered ] && echo '{}'; }
sleep() { :; }
""")
                if strict:
                    fixture_reader = root/"ipk-reader-fixture.sh"
                    approved_uci = hashlib.sha256(prepared.stdout).hexdigest()
                    approved_reader = hashlib.sha256((SCRIPT.parent/"files/openwrt-split-uci.uc").read_bytes()).hexdigest()
                    put("ipk-reader-fixture.sh", f"""
[ "$1" = - ] && [ "$HAPPY_OPENWRT_REQUIRE_ENABLED" = plan ] || exit 21
[ "$HAPPY_OPENWRT_ENDPOINT" = 17007:https ] || exit 22
[ "$(sha256sum <&3 | cut -d ' ' -f 1)" = {approved_uci} ] || exit 23
[ "$(sha256sum | cut -d ' ' -f 1)" = {approved_reader} ] || exit 24
printf '%s\\n' 'split {APP} {FILES}'
""".encode())
                    simulated = simulated.replace(b"/usr/bin/ucode -", f"/bin/sh {fixture_reader} -".encode())
                # Authenticate the untouched shipped script before invoking
                # its device simulation. Never repin the gate to fixture bytes.
                source = source.replace(MAIN, r'''
sh() {
    [ "$1" = -c ] && [ "$3" = ipk ] || return 99
    approved=$(printf %s "$2" | sha256sum) || return 99
    [ "$(printf %s "$approved" | cut -d ' ' -f 1)" = __EXPECTED_IPK_CHECKSUM__ ] || return 99
    printf x >> ipk-invocations
    shift 3
    command sh ./ipk-checker-fixture.sh "$@"
}
'''.replace("__EXPECTED_IPK_CHECKSUM__", pin) + MAIN)
                put("ipk-checker-fixture.sh", simulated)
                put("check-installed-ipk.sh", checker + (b"# changed\n" if fault == "bad-checker" else b""))
                if fault == "checker-symlink":
                    helper_path = root / "check-installed-ipk.sh"
                    helper_path.rename(root / "same-checker.sh")
                    helper_path.symlink_to("same-checker.sh")
                put("bin/opkg", b"inert", 0o755)
                put("etc/opkg.conf", b"dest root /\noption check_signature\n")
                release = (f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.8'\nDISTRIB_REVISION='r29233-443ec4032a'\n"
                           f"DISTRIB_TARGET='{board}'\nDISTRIB_ARCH='{abi}'\n"
                           "DISTRIB_DESCRIPTION='OpenWrt 24.10.8 r29233-443ec4032a'\nDISTRIB_TAINTS=''\n")
                if fault == "other-os":
                    release = release.replace("24.10.8", "25.12.6")
                put("etc/openwrt_release", release.encode())
                records = ("opkg",) if fault == "missing-row" else ("opkg", "happy")
                put("usr/lib/opkg/status", "".join(
                    f"Package: {pkg}\nVersion: {'1.2.4-r0' if pkg == 'happy' and fault == 'wrong-version' else version}"
                    f"\nStatus: install ok installed\nArchitecture: {abi}\n\n"
                    for pkg in records).encode())
                (root/"var/lock").mkdir(parents=True)
                init = put("etc/init.d/happy", b"not executable", 0o755)
                reader = put("usr/libexec/happy/openwrt-split-uci.uc", (SCRIPT.parent/"files/openwrt-split-uci.uc").read_bytes())
                manifest = put("usr/share/doc/happy/manifest.json", b"{}")
                if fault == "wrong-target":
                    target = "linux-arm64" if target == "linux-amd64" else "linux-amd64"
                if fault == "missing-pin":
                    manifest = ""
                if fault == "wrong-init":
                    init = "0"*64
                if strict:
                    args = ["--verify-disabled-restore-ipk", target, version, args[-1], init, reader, manifest,
                            APP, FILES, "17007", approved_uci]
                    if fault in ("ipk-config-merge", "ipk-init-merge"):
                        key = "etc/config/happy-opkg" if fault == "ipk-config-merge" else "etc/init.d/happy-opkg"
                        put(key, b"unresolved operator fixture")
                else:
                    args = ["--first-ipk", target, version, args[-1], init, reader, manifest, APP, FILES]
                if fault == "short":
                    args.pop()
                source = source.replace("apk() {", "apk() { return 77;")
            result = subprocess.run(["/bin/sh", "-s", "--", *args], cwd=root,
                                  env={**os.environ, "QA_STRICT": "yes" if strict else "", "QA_APP": APP, "QA_FILES": FILES,
                                       "QA_ARCH": "x86_64" if arch == "x86_64" else "aarch64_generic",
                                       "QA_UCI": str(config), "QA_MACHINE": arch, "QA_BINARY": str(executable),
                                       "QA_APK_CONFIG_NEW": str(merge_paths["config"]),
                                       "QA_APK_INIT_NEW": str(merge_paths["init"]),
                                       "QA_ELF_LATE": "yes" if fault == "elf-late" else "",
                                       "QA_MOUNT_BEFORE": str(initial_mounts),
                                       "QA_MOUNT_AFTER": str(later_mounts),
                                       "QA_MOUNT_FINAL": str(after_elf),
                                       "QA_MOUNT_CALLS": str(root / "mount-calls"),
                                       "QA_PENDING_PATH": str(state / "state.json.identity-pending"),
                                       "QA_INDEX_PATH": str(index),
                                       "QA_INDEX_REPLACE_LATE": "yes" if fault == "folder-index-late" else "",
                                       "QA_PENDING_LATE": "yes" if fault == "pending-late" else "",
                                       "QA_BLOCK_CALLS": str(root / "block-called"),
                                       "QA_LATE_BLOCK": late_block or "",
                                       "QA_ACTIVATION": fault or ""},
                                  input=source, text=True, capture_output=True)

            if ipk and fault in ("bad-checker", "checker-symlink"):
                self.assertFalse((root / "ipk-invocations").exists())
                self.assertIn("IPK check failed", result.stderr)
                self.assertEqual((root / "check-installed-ipk.sh").is_symlink(), fault == "checker-symlink")
            if ipk and result.returncode == 0:
                self.assertEqual((root / "ipk-invocations").read_bytes(), b"xx")
            if fault and fault.startswith("apk-merge-"):
                kind = fault.split("-")[2]
                unresolved = merge_paths[kind]
                if fault.endswith("-link"):
                    self.assertTrue(unresolved.is_symlink())
                    self.assertEqual(unresolved.readlink(), root / "not-present")
                elif fault.endswith("-unreadable"):
                    self.assertEqual(unresolved.parent.stat().st_mode & 0o777, 0)
                    unresolved.parent.chmod(0o700)
                else:
                    self.assertEqual(unresolved.read_bytes(), b"unresolved operator fixture")
            if fault in ("ipk-config-merge", "ipk-init-merge"):
                self.assertEqual((root/key).read_bytes(), b"unresolved operator fixture")
            if strict:
                expected = b"opaque fixture index"
                if index_bytes is not None:
                    expected = expected[:index_bytes].ljust(index_bytes, b"\0")
                self.assertEqual(index.read_bytes(), b"x"*len(expected) if content_fault == "index" else expected)
                self.assertEqual(registration.read_bytes(), b"x"*len(registration_body)
                                 if content_fault == "registration" else registration_body)
                self.assertEqual(config.read_bytes(), prepared.stdout + (b"\n" if fault == "other-copy" else b""))
            if fault in ("folders-stage", "folders-stage-late"):
                self.assertEqual(staged_registration.read_bytes(), b"unfinished registration")
            elif fault == "folders-stage-link":
                self.assertTrue(staged_registration.is_symlink())
                self.assertEqual(staged_registration.readlink(), root / "absent")
            if fault in ("old-state", "old-state-on-hash"):
                self.assertEqual(retained_state.read_bytes(), b"retained application data")
            elif fault == "old-state-alias":
                self.assertEqual(retained_state.readlink(), root / "absent")
            elif fault == "first-prerequisites":
                for n in ("password-policy.json", "management-tls.json", "management-ca.pem"):
                    self.assertEqual((state / n).read_bytes(), b"opaque prepared material")
            return result

    def test_first_install_is_not_authority_to_reuse_existing_application_state(self):
        for arch in ("x86_64", "aarch64"):
            for ipk in (False, True):
                for fault in ("old-state", "old-state-alias", "old-state-on-hash", "first-prerequisites", None):
                    with self.subTest(arch=arch, ipk=ipk, fault=fault):
                        actual = self.invoke(fault, recover=False, arch=arch, ipk=ipk, elf="exact")
                        if fault in ("first-prerequisites", None):
                            self.assertEqual(actual.returncode, 0, actual.stderr)
                            self.assertIn("first-install preflight passed", actual.stdout)
                        else:
                            self.assertEqual((actual.returncode, actual.stdout), (1, ""), actual.stderr)
                            self.assertIn("existing application state", actual.stderr)

    def test_matching_pin_from_another_apk_is_not_target_approval(self):
        # Keep the hash exactly right for the supplied file, including the
        # opposite target. Firmware, kernel and apk architecture stay fixed.
        for arch in ("x86_64", "aarch64"):
            for restore in (False, True):
                for fault in (None, "opposite-elf", "short-elf", "elf-class", "elf-endian", "elf-type", "elf-version"):
                    with self.subTest(arch=arch, restore=restore, fault=fault):
                        got = self.invoke(fault, recover=restore, strict=restore, arch=arch, elf="exact")
                        if fault is None:
                            self.assertEqual(got.returncode, 0, got.stderr)
                            self.assertIn("approved ELF" if not restore else "ELF match", got.stdout)
                        else:
                            self.assertEqual((got.returncode, got.stdout), (1, ""), got.stdout)
                            self.assertIn("installed Happy differs", got.stderr)

    def test_final_elf_read_cannot_mask_changed_device_or_uuid_on_same_mount(self):
        for arch in ("x86_64", "aarch64"):
            for restore in (False, True):
                for role in ("app", "files"):
                    for change in ("missing", "replaced", "uuid"):
                        with self.subTest(arch=arch, restore=restore, role=role, change=change):
                            result = self.invoke(f"{role}-{change}-on-hash", recover=restore,
                                                 strict=restore, elf="exact", arch=arch)
                            self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                            self.assertIn("block-device identity changed", result.stderr)

    def test_final_elf_read_cannot_mask_a_changed_or_read_only_mount(self):
        self.assertLessEqual(SCRIPT.stat().st_size, 22 * 1024)
        for arch in ("x86_64", "aarch64"):
            for restore in (False, True):
                for fault in (None, "app-ro-on-hash", "files-ro-on-hash", "files-remount-on-hash"):
                    with self.subTest(arch=arch, restore=restore, fault=fault):
                        got = self.invoke(fault, recover=restore, strict=restore, elf="exact", arch=arch)
                        if fault is None:
                            self.assertEqual(got.returncode, 0, got.stderr)
                            self.assertIn("split-recovery" if restore else "first-install", got.stdout)
                        else:
                            self.assertEqual((got.returncode, got.stdout), (1, ""), got.stderr)
                            self.assertIn("mount identities changed", got.stderr)

    def test_disabled_restore_rejects_unfit_roots_before_initial_snapshot(self):
        for arch in ("x86_64", "aarch64"):
            for fault in ("early-app", "early-state", "early-files"):
                with self.subTest(arch=arch, fault=fault):
                    result = self.invoke(fault, strict=True, elf="exact", arch=arch)
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("mount parent" if fault == "early-app" else "state and user-files", result.stderr)

    def test_disabled_restore_holds_both_roots_and_identity_across_elf_review(self):
        for arch in ("x86_64", "aarch64"):
            for fault in ("app-open", "state-open", "files-open", "state-swap", "policy-swap", "marker-swap"):
                with self.subTest(arch=arch, fault=fault):
                    result = self.invoke(fault, strict=True, elf="exact", arch=arch)
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("restored", result.stderr)

    def test_disabled_restore_withdraws_receipt_for_unresolved_apk_merge(self):
        for kind in ("config", "init"):
            for suffix in ("", "-link", "-unreadable", "-late"):
                fault = f"apk-merge-{kind}{suffix}"
                with self.subTest(fault=fault):
                    result = self.invoke(fault, strict=True, elf="exact")
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("APK merge", result.stderr)
                    self.assertNotIn("unresolved operator fixture", result.stderr)

    def test_apk_merge_receipt_guard_does_not_change_independent_modes(self):
        for args in ({"recover": False, "elf": "exact", "ipk": True},
                     {"recover": True}):
            with self.subTest(args=args):
                result = self.invoke("apk-merge-init", **args)
                self.assertEqual(result.returncode, 0, result.stderr)
        first_apk = self.invoke("apk-merge-init", recover=False, elf="exact")
        self.assertEqual((first_apk.returncode, first_apk.stdout), (1, ""))
        self.assertIn("unresolved Happy APK merge", first_apk.stderr)

    def test_content_cohort_refuses_replacement_even_when_prior_shape_still_matches(self):
        for arch in ("x86_64", "aarch64"):
            flags = dict(recover=True, strict=True, elf="exact", arch=arch)
            matched = self.invoke(cohort=True, **flags)
            self.assertEqual(matched.returncode, 0, matched.stderr)
            self.assertRegex(matched.stdout, r"^[0-9a-f]{64}\n$")
            for content in ("state", "registration", "index"):
                with self.subTest(arch=arch, content=content):
                    legacy = self.invoke(content_fault=content, **flags)
                    self.assertEqual(legacy.returncode, 0, legacy.stderr)
                    result = self.invoke(content_fault=content, cohort=True, **flags)
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("original cold-backup content", result.stderr)
            missing = self.invoke(cohort=True, content_fault="missing-pin", **flags)
            self.assertEqual((missing.returncode, missing.stdout), (1, ""), missing.stderr)
            for fault in ("registered", "cohort-read-error"):
                refused = self.invoke(fault=fault, cohort=True, **flags)
                self.assertEqual((refused.returncode, refused.stdout), (1, ""), refused.stderr)

    def test_disabled_restore_rechecks_after_last_elf_hash(self):
        for arch in ("x86_64", "aarch64"):
            for fault, message in (("enabled-on-hash", "restored Happy UCI changed"),
                                   ("pending-on-hash", "restored enrollment changed")):
                with self.subTest(arch=arch, fault=fault):
                    got = self.invoke(fault, strict=True, elf="exact", arch=arch)
                    self.assertEqual((got.returncode, got.stdout), (1, ""), got.stderr)
                    self.assertIn(message, got.stderr)

    def test_disabled_restore_keeps_both_roots_and_requires_approved_endpoint_and_program(self):
        for arch in ("x86_64", "aarch64"):
            good = self.invoke(strict=True, elf="exact", arch=arch)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("disabled", good.stdout)
            for kwargs in ({"elf": None}, {"elf": "a" * 64}, {"remount": "files"},
                           {"late_block": "app-replaced"},
                           *({"fault": f} for f in ("other-copy", "saved-active", "effective-active",
                                                    "late-active", "wrong-port", "plaintext",
                                                    "elf-late", "folder-index-late"))):
                with self.subTest(arch=arch, kwargs=kwargs):
                    result = self.invoke(strict=True, arch=arch, **{"elf": "exact", **kwargs})
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)

    def test_complete_synthetic_recovery_and_first_install_remain_distinct(self):
        for mode, message in ((True, "split-recovery"), (False, "first-install")):
            with self.subTest(mode=mode):
                result = self.invoke(recover=mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(message, result.stdout)

    def test_first_install_rechecks_private_roots_after_final_elf_hash(self):
        for arch in ("x86_64", "aarch64"):
            for fault, message in (("app-open", "mount parent"), ("state-open", "state and user-files"),
                                   ("files-open", "state and user-files"), ("state-root-swap", "roots changed"),
                                   ("files-root-swap", "roots changed")):
                with self.subTest(arch=arch, fault=fault):
                    got = self.invoke(fault, recover=False, elf="exact", arch=arch)
                    self.assertEqual((got.returncode, got.stdout), (1, ""), got.stderr)
                    self.assertIn(message, got.stderr)

    def test_first_install_pins_explicit_approved_elf_without_executing_it(self):
        for arch in ("x86_64", "aarch64"):
            for pin, fault, message in (
                    ("exact", None, None), ("a" * 64, None, "differs from approved ELF"),
                    ("exact", "elf-late", "ELF changed during preflight"), ("bad", None, "invalid approved ELF")):
                with self.subTest(arch=arch, pin=pin, fault=fault):
                    got = self.invoke(fault, recover=False, elf=pin, arch=arch)
                    if message is None:
                        self.assertEqual(got.returncode, 0, got.stderr)
                        self.assertIn("matches the independently approved ELF", got.stdout)
                    else:
                        self.assertEqual(got.returncode, 1, got.stdout)
                        self.assertEqual(got.stdout, "")
                        self.assertIn(message, got.stderr)
            legacy = self.invoke(recover=False, arch=arch)
            self.assertEqual(legacy.returncode, 0, legacy.stderr)
            self.assertNotIn("approved ELF", legacy.stdout)

    def test_incomplete_enrollment_never_reports_recovery_success(self):
        for fault in ("marker-content", "state-missing", "policy-missing", "policy-mode",
                      "state-hardlink", "policy-alias", "pending", "pending-alias"):
            with self.subTest(fault=fault):
                result = self.invoke(fault)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("refused", result.stderr)

    def test_recovery_checks_registration_size_like_procd_before_start(self):
        for arch in ("x86_64", "aarch64"):
            for strict in (False, True):
                for size in (4096, 4097):
                    with self.subTest(arch=arch, strict=strict, size=size):
                        result = self.invoke(arch=arch, strict=strict, elf="exact" if strict else None,
                                             registration_bytes=size)
                        if size == 4096:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn("split-recovery", result.stdout)
                        else:
                            self.assertEqual((result.returncode, result.stdout), (1, ""))
                            self.assertIn("restored file library", result.stderr)

    def test_recovery_checks_index_size_like_procd_before_start(self):
        for arch in ("x86_64", "aarch64"):
            for strict in (False, True):
                for size in (0, 2097152, 2097153):
                    with self.subTest(arch=arch, strict=strict, size=size):
                        result = self.invoke(arch=arch, strict=strict, elf="exact" if strict else None,
                                             index_bytes=size)
                        if size == 2097152:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn("split-recovery", result.stdout)
                        else:
                            self.assertEqual((result.returncode, result.stdout), (1, ""))
                            self.assertIn("restored file library", result.stderr)

    def test_split_recovery_refuses_missing_or_rebound_file_library(self):
        for fault in ("folder-registration-missing", "folder-index-missing", "folder-index-alias", "folder-index-late"):
            with self.subTest(fault=fault):
                result = self.invoke(fault)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("restored file library", result.stderr)

    def test_first_install_rejects_preexisting_library_paths_before_enrollment(self):
        for arch in ("x86_64", "aarch64"):
            for pin in (None, "exact"):
                for fault in ("old-registration", "old-local-library", "old-media-library",
                              "registration-link", "local-link", "media-link", "media-late"):
                    with self.subTest(arch=arch, pin=pin, fault=fault):
                        result = self.invoke(fault, recover=False, arch=arch, elf=pin)
                        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                        self.assertIn("file library", result.stderr)
                allowed = self.invoke("unrelated", recover=False, arch=arch, elf=pin)
                self.assertEqual(allowed.returncode, 0, allowed.stderr)
                self.assertIn("first-install preflight passed", allowed.stdout)

    def test_folder_enrollment_stage_is_not_fresh_or_recovered(self):
        for recover, strict in ((False, False), (True, False), (True, True)):
            for fault in ("folders-stage", "folders-stage-link", "folders-stage-late"):
                with self.subTest(recover=recover, strict=strict, fault=fault):
                    result = self.invoke(fault, recover=recover, strict=strict,
                                         elf="exact" if strict else None)
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("restored file library" if recover else "unfinished enrollment", result.stderr)

    def test_first_install_refuses_an_unfinished_enrollment_even_without_a_marker(self):
        for fault in ("pending", "pending-alias", "pending-late"):
            with self.subTest(fault=fault):
                result = self.invoke(fault, recover=False)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("unfinished", result.stderr)

    def test_first_install_requires_durable_disable_before_and_after_mount_check(self):
        for fault in ("saved-active", "late-active"):
            with self.subTest(fault=fault):
                result = self.invoke(fault, recover=False)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("activation" if fault == "late-active" else "committed", result.stderr)

    def test_unchanged_mount_table_cannot_hide_late_block_identity_changes(self):
        for recover in (False, True):
            for late in ("app-missing", "app-replaced", "files-missing", "files-replaced"):
                with self.subTest(recover=recover, late=late):
                    r = self.invoke(recover=recover, late_block=late)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertEqual(r.stdout, "")
                    self.assertIn("block-device identity changed", r.stderr)

    def test_mount_replacement_cannot_reuse_the_prior_inspection_receipt(self):
        for recover in (False, True):
            for remount in ("app", "files"):
                with self.subTest(recover=recover, remount=remount):
                    r = self.invoke(recover=recover, remount=remount)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertEqual(r.stdout, "")
                    self.assertIn("mount identities changed", r.stderr)

    def test_ipk_disabled_restore_binds_installed_package_config_and_both_mounts(self):
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                got = self.invoke(recover=True, strict=True, ipk=True, elf="exact", arch=arch)
                self.assertEqual(got.returncode, 0, got.stderr)
                self.assertIn("Approved disabled HTTPS settings and ELF match.", got.stdout)
                self.assertIn("split-recovery", got.stdout)
            for fault in ("wrong-version", "wrong-target", "other-os", "bad-checker", "checker-symlink", "wrong-init",
                          "ipk-config-merge", "ipk-init-merge", "other-copy", "late-ipk",
                          "files-remount-on-hash", "files-uuid-on-hash"):
                with self.subTest(arch=arch, fault=fault):
                    got = self.invoke(fault, recover=True, strict=True, ipk=True, elf="exact", arch=arch)
                    self.assertEqual((got.returncode, got.stdout), (1, ""), (got.stdout, got.stderr))
            for role in ("app", "files"):
                with self.subTest(arch=arch, remount=role):
                    got = self.invoke(recover=True, strict=True, ipk=True, elf="exact", arch=arch, remount=role)
                    self.assertEqual((got.returncode, got.stdout), (1, ""), (got.stdout, got.stderr))

    def test_explicit_ipk_first_owner_requires_package_and_two_empty_roots(self):
        for arch in ("x86_64", "aarch64"):
            for fault in (None, "missing-row", "wrong-init", "wrong-target", "opposite-elf", "other-os",
                          "bad-checker", "checker-symlink", "missing-pin", "short", "saved-active", "old-registration",
                          "old-media-library", "late-ipk", "registered", "files-uuid-on-hash"):
                with self.subTest(arch=arch, fault=fault):
                    got = self.invoke(fault, recover=False, arch=arch, ipk=True, elf="exact")
                    if fault:
                        self.assertEqual((got.returncode, got.stdout), (1, ""), got.stderr)
                    else:
                        self.assertEqual(got.returncode, 0, got.stderr)
                        self.assertIn("first-install preflight passed", got.stdout)

    def test_apk_release_parser_remains_strict(self):
        head = SCRIPT.read_text().split("same_fd()", 1)[0]
        for board, arch in (("x86/64", "x86_64"), ("armsr/armv8", "aarch64_generic")):
            text = (f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\nDISTRIB_REVISION='r33311-981c978eff'\n"
                    f"DISTRIB_TARGET='{board}'\nDISTRIB_ARCH='{arch}'\n"
                    "DISTRIB_DESCRIPTION='OpenWrt 25.12.6 r33311-981c978eff'\nDISTRIB_TAINTS=''\n")
            for candidate, valid in ((text, True), (text+"\n", True), (text+"\n\n", False),
                                     (text.replace("25.12.6", "24.10.8"), False),
                                     (text.replace("981c978eff", "981c978efa", 1), False),
                                     (text.replace("TAINTS", "ID"), False), (text.replace("ID=", "A="), False),
                                     (text.replace(arch, "aarch64"), False), (text.replace("''", "'x'"), False)):
                got = subprocess.run(["/bin/sh", "-c", head+"parse_openwrt_release"], input=candidate,
                                     text=True, capture_output=True, timeout=3)
                self.assertEqual((got.returncode, got.stdout), (0, f"25.12.6:{board}:{arch}\n") if valid else (1, ""))
