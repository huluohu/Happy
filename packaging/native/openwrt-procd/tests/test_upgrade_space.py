import base64
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "check-upgrade-space.sh"


class UpgradeSpaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "tools"
        self.repo.mkdir()
        self.apk = self.root / "candidate.apk"
        self.apk.write_bytes(b"owned candidate fixture")
        self.digest = hashlib.sha256(self.apk.read_bytes()).hexdigest()
        self.log = self.root / "commands"
        self.world = self.root / "world"
        self.world.write_text("busybox\nhappy><Q167dpK29gm1eWn1TR2/37lRJZRqc=\n")
        self.release_file = self.root / "openwrt_release"
        self.arch_config = self.root / "arch"
        self.arch_config.write_text("x86_64\n")
        self.installed_db = self.root / "installed"
        self.installed_db.write_text("C:Q167dpK29gm1eWn1TR2/37lRJZRqc=\nP:happy\nV:1.0.0-r0\nA:x86_64\n\n")
        self.config = self.root / "installed-happy"
        self.config.write_text("config happy 'main'      \n")
        self.delta = self.root/"saved"/"happy"
        self.override = self.root/"override"/"happy"
        for file in (self.delta, self.override):
            file.parent.mkdir()
        self.sidecars = [self.root / name / "happy.apk-new" for name in ("config", "init.d")]
        for path in self.sidecars:
            path.parent.mkdir()
        self.boot_files = {}
        for role in ("binary", "init", "reader"):
            member = self.root / "installed-runtime" / role / "payload"
            member.parent.mkdir(parents=True)
            member.write_bytes(("expected fixture " + role).encode())
            member.chmod(0o644 if role == "reader" else 0o755)
            self.boot_files[role] = member
        self.mountinfo = self.root / "mountinfo"
        self.mountinfo.write_text("15 0 0:1 / / rw,relatime - overlay overlay rw\n")
        self.late_capacity = self.root / "capacity-after-solver"
        self.after_capacity = self.root / "after-capacity"
        self.after_rehash = self.root / "after-rehash"
        self.env = {**os.environ, "QA_INSTALLED_CONFIG_PATH": str(self.config),
                    "QA_LOG": str(self.log), "QA_SPACE": "40000",
                    "QA_AFTER_CAPACITY": str(self.after_capacity), "QA_AFTER_REHASH": str(self.after_rehash),
                    "QA_CANDIDATE_PATH": str(self.apk),
                    "QA_CANDIDATE_PARENT": str(self.root),
                    "QA_MOUNTINFO": str(self.mountinfo), "QA_LATE_CAPACITY": str(self.late_capacity),
                    "QA_ARCH": "x86_64", "QA_PACKAGE": "happy",
                    "QA_APK_IDENTITY": ("  hashes: " + "a" * 40 + "\n"
                                        "  description: Happy native private network management\n"
                                        "  license: LicenseRef-Happy\n  origin: happy"),
                    "QA_APK_PATHS": self.package_paths(),
                    "QA_APK_DEPS": "  depends: # 6 items\n" + "\n".join(
                        "    - " + name for name in (
                            "coreutils-stat", "coreutils-timeout", "procd", "uci", "ucode", "ucode-mod-uci")),
                    "QA_NEXT_VERSION": "1.0.1-r0", "QA_INSTALLED_ROW": "happy-1.0.0-r0 x86_64 {happy} (LicenseRef-Happy) [installed]",
                    "QA_STOCK_WORLD": str(self.world), "QA_STOCK_ARCH": str(self.arch_config),
                    "QA_STOCK_DB": str(self.installed_db),
                    "QA_RELEASE_FILE": str(self.release_file)}
        self.tool("id", 'printf "%s\\n" 0')
        self.tool("sha256sum", """
if [ "${QA_CHANGE_CANDIDATE_LATE:-}" = after-rehash ] &&
   [ "$1" = /proc/self/fd/3 ] && [ -e "$QA_AFTER_CAPACITY" ]; then
  : > "$QA_AFTER_REHASH"
fi
if [ -n "${QA_LATE_BOOT_FILE:-}" ]; then
  if [ "$1" = /proc/self/fd/4 ] && [ "$(/usr/bin/readlink -f "$1")" = "$QA_LATE_BOOT_FILE" ]; then
    : > "$QA_LATE_BOOT_MARKER"
  fi
  if [ "$1" = /proc/self/fd/3 ] && [ -e "$QA_LATE_BOOT_MARKER" ]; then
    /usr/bin/cp -p "$QA_LATE_BOOT_FILE" "$QA_LATE_BOOT_FILE.replacement"
    /usr/bin/mv "$QA_LATE_BOOT_FILE.replacement" "$QA_LATE_BOOT_FILE"
    /usr/bin/rm "$QA_LATE_BOOT_MARKER"
  fi
fi
exec /usr/bin/sha256sum "$@"
""")
        self.tool("uname", 'printf "%s\\n" "${QA_MACHINE:-${QA_COMPILED_ARCH:-x86_64}}"')
        self.tool("readlink", """
if [ "$2" = "$QA_CANDIDATE_PATH" ] && [ -e "$QA_AFTER_REHASH" ]; then
  printf '%s\n' "$2-other"
  exit 0
fi
if [ "${QA_CHANGE_CANDIDATE_LATE:-}" = alias ] && [ "$2" = "$QA_CANDIDATE_PATH" ] &&
   [ -e "$QA_AFTER_CAPACITY" ]; then
  printf '%s\n' "$2-other"
  exit 0
fi
if [ "$2" = "${QA_ALIAS_FROM:-}" ] && [ -n "${QA_ALIAS_TO:-}" ]; then
  printf "%s\n" "$QA_ALIAS_TO"
  exit 0
fi
case "$2" in
  /|/usr/sbin|/usr/libexec|/usr/libexec/happy|/usr/share/doc/happy|/etc/config|/etc/init.d|/etc/apk|/lib/apk|/lib/apk/db|/lib/apk/packages)
    printf "%s\\n" "$2" ;;
  *) /usr/bin/readlink "$@" ;;
esac
""")
        self.tool("stat", """
case "$1" in
  -c)
    case "$2" in
      '%u:%h:%s') /usr/bin/stat -c '0:%h:%s' "$3" ;;
      '%u:%g:%a') printf '0:0:755\n' ;;
      '%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s') /usr/bin/stat "$1" '%F:0:0:%a:%h:%d:%i:%Y:%Z:%s' "$3" ;;
      '%u:%g:%a:%h:%d:%i:%s:%Y:%Z')
        rest=$(/usr/bin/stat -c '%h:%d:%i:%s:%Y:%Z' "$3") || exit 1
        printf '%s:%s\n' "${QA_INSTALLED_CONFIG_STAT:-0:0:644}" "$rest" ;;
      '%u:%a:%F')
        if [ "$3" = "${QA_UNSAFE_PARENT:-}" ] || {
           [ "${QA_CHANGE_CANDIDATE_LATE:-}" = ancestry ] &&
           [ "$3" = "$QA_CANDIDATE_PARENT" ] && [ -e "$QA_AFTER_CAPACITY" ]; }; then
           echo 0:777:directory
        else echo 0:755:directory; fi ;;
      *) /usr/bin/stat -c "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -Lc)
    case "$2" in
      '%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s') /usr/bin/stat "$1" '%F:0:0:%a:%h:%d:%i:%Y:%Z:%s' "$3" ;;
      '%u:%g:%a:%h:%d:%i:%s:%Y:%Z')
        rest=$(/usr/bin/stat -Lc '%h:%d:%i:%s:%Y:%Z' "$3") || exit 1
        printf '%s:%s\n' "${QA_INSTALLED_CONFIG_STAT:-0:0:644}" "$rest" ;;
      '%F:%d') if [ "$3" = '/etc/config' ] && [ "${QA_SPLIT:-}" ]; then echo directory:2; else echo directory:1; fi ;;
      *) /usr/bin/stat -Lc "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -fLc)
    echo capacity >> "$QA_LOG"
    : > "$QA_AFTER_CAPACITY"
    if [ "${QA_ARCH_CHANGE:-}" = configured ] &&
       { [ "$QA_ARCH_WHEN" = space-only ] || grep -Fxq add "$QA_LOG"; }; then
      echo aarch64_generic > "$QA_STOCK_ARCH"
    fi
    if [ -n "${QA_CONFLICT_AFTER_CAPACITY:-}" ]; then
      printf '%s' retained > "$QA_CONFLICT_AFTER_CAPACITY"
    fi
    if [ -n "${QA_LATE_PRIOR_DB:-}" ] && grep -Fxq add "$QA_LOG"; then
      cp -- "$QA_LATE_PRIOR_DB" "$QA_STOCK_DB.late"
      mv -- "$QA_STOCK_DB.late" "$QA_STOCK_DB"
    fi
    if [ "${QA_CONFIG_AFTER_CAPACITY:-}" = replace ]; then
      cp -- "$QA_INSTALLED_CONFIG_PATH" "$QA_INSTALLED_CONFIG_PATH-new"
      mv -- "$QA_INSTALLED_CONFIG_PATH-new" "$QA_INSTALLED_CONFIG_PATH"
    fi
    if [ -f "$QA_LATE_CAPACITY" ]; then cat "$QA_LATE_CAPACITY"; else echo "$QA_SPACE 1024"; fi ;;
  *) exit 88 ;;
esac
""")
        self.tool("uci", """
case "$*" in
  '-q get happy.main')
    case "${QA_UCI:-}" in
      missing) exit 1 ;;
      wrong) echo other; exit 0 ;;
      partial) echo happy; exit 1 ;;
    esac
    echo happy ;;
  '-q changes happy')
    if [ "${QA_WORLD_DURING_FINAL_UCI:-}" = changed ] && grep -Fxq add "$QA_LOG"; then
      echo busybox > "$QA_STOCK_WORLD"
    fi
    case "${QA_UCI:-}" in
      error) echo private-detail >&2; exit 1 ;;
      dirty) echo happy.main.port=private-detail ;;
      late) if [ -e "$QA_AFTER_CAPACITY" ]; then echo happy.main.storage=private-detail; fi ;;
    esac ;;
  *) exit 95 ;;
esac
""")
        self.tool("apk", """
while [ "${1#--}" != "$1" ]; do
  if [ "$1" = --print-arch ]; then
    if [ -e "$QA_AFTER_CAPACITY" ] &&
       { [ "${QA_ARCH_WHEN:-}" = space-only ] || grep -Fxq add "$QA_LOG"; }; then
      case "${QA_ARCH_CHANGE:-}" in
        compiled) echo aarch64; exit 0 ;;
        unavailable) exit 1 ;;
      esac
    fi
    echo "${QA_COMPILED_ARCH:-x86_64}"; exit
  fi
  if [ "$1" = --version ]; then echo "apk-tools 3.0.5, compiled for x86_64."; exit; fi
  shift
done
echo "$1" >> "$QA_LOG"
case "$1" in
  verify) test -z "${QA_UNTRUSTED:-}" ;;
  adbdump)
    if [ -n "${QA_ADB_FIXTURE:-}" ]; then
      cat "$QA_ADB_FIXTURE"
      exit
    fi
    cat <<EOF
#%SCHEMA: 676B6370
info:
  name: $QA_PACKAGE
  version: $QA_NEXT_VERSION
$QA_APK_IDENTITY
  arch: $QA_ARCH
  installed-size: ${QA_INSTALLED_SIZE:-41803636}
${QA_APK_DEPS}
  ${QA_DUPLICATE:-}
${QA_APK_PATHS}
${QA_APK_EXTRA_ROOT:-}
EOF
    test -z "${QA_TRUNCATED:-}" ;;
  info)
    if [ -e "$QA_AFTER_CAPACITY" ] && [ "$3" = "${QA_LATE_MISSING:-}" ]; then exit 1; fi
    test -z "${QA_MISSING:-}" && test "$3" != "${QA_MISSING_DEP:-}" ;;
  list)
    if [ -n "${QA_CHANGE_DB_ON_READBACK:-}" ]; then
      if [ -e "$QA_CHANGE_DB_ON_READBACK" ]; then
        printf '\nC:changed\n' >> "$QA_STOCK_DB"
      else
        : > "$QA_CHANGE_DB_ON_READBACK"
      fi
    fi
    test "$2:$3" = "--installed:happy" || exit 92
    if [ -e "$QA_AFTER_CAPACITY" ] && [ -n "${QA_LATE_ROW:-}" ]; then
      echo "$QA_LATE_ROW"; test -z "${QA_LATE_LIST_ERROR:-}"; exit
    fi
    printf '%s\\n' "$QA_INSTALLED_ROW"; test -z "${QA_LIST_ERROR:-}" ;;
  version)
    test "$2" = --test || exit 93
    printf '%s\\n' "${QA_COMPARE:-<}"; test -z "${QA_COMPARE_ERROR:-}" ;;
  add)
    test "$#" = 6 && test "$2" = --simulate && test "$3" = --scripts=no &&
      test "$4" = --commit-hooks=no && test "$5" = --progress=no || exit 92
    case "$6" in /*.apk) ;; *) exit 93 ;; esac
    case "${QA_SOLVER:-ok}" in
      failure) echo 'ERROR: unable to select packages'; exit 1 ;;
      two) echo '(1/2) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)'; echo '(2/2) Installing extra (1-r0)' ;;
      changed)
        echo 'extra' >> "$QA_STOCK_WORLD"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_arch)
        printf '%s\n' 'aarch64_generic' > "$QA_STOCK_ARCH"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_mount)
        printf '%s\n' '16 15 0:1 /etc/config /etc/config ro - overlay overlay rw' >> "$QA_MOUNTINFO"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_firmware)
        printf '%s\n' 'modified after approved metadata' > "$QA_RELEASE_FILE"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_config)
        printf "%s" "new fixture same-size UCI!" > "$QA_INSTALLED_CONFIG_PATH"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_sidecar)
        printf '%s' retained > "$QA_LATE_SIDECAR"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      changed_sidecar_mount)
        printf '%s\n' "16 15 0:1 /other $QA_LATE_SIDECAR ro - overlay overlay rw" >> "$QA_MOUNTINFO"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      filled_space)
        printf '%s\n' '34656 1024' > "$QA_LATE_CAPACITY"
        echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
      *) echo '(1/1) Upgrading happy (1.0.0-r0 -> 1.0.1-r0)' ;;
    esac
    echo 'OK: 15.1 MiB in 130 packages' ;;
  *) exit 89 ;;
esac
""")

    def tool(self, name, content):
        p = self.repo / name
        p.write_text("#!/bin/sh\n" + content + "\n")
        p.chmod(0o755)

    def invoke(self, **env):
        arm = env.get("QA_COMPILED_ARCH") == "aarch64"
        target, arch = ("armsr/armv8", "aarch64_generic") if arm else ("x86/64", "x86_64")
        release = env.pop("release_version", "25.12.6")
        self.release_file.write_text(
            f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{release}'\n"
            "DISTRIB_REVISION='r33311-981c978eff'\n"
            f"DISTRIB_TARGET='{target}'\nDISTRIB_ARCH='{arch}'\n"
            f"DISTRIB_DESCRIPTION='OpenWrt {release} r33311-981c978eff'\n"
            "DISTRIB_TAINTS=''\n")
        script = self.root / "script.sh"
        # Redirect only the fixed stock executable search path for unit fixtures.
        source = SCRIPT.read_text()
        source = source.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                                f"PATH={self.repo}:/usr/sbin:/usr/bin:/sbin:/bin")
        # Feed kernel-shaped mount data without requiring a mount or root.
        source = source.replace("/proc/self/mountinfo", str(self.mountinfo))
        source = source.replace("config_path=/etc/config/happy",
                                f"config_path='{self.config}'")
        for path in self.sidecars:
            source = source.replace(f"/etc/{path.parent.name}/happy.apk-new", str(path))
        source = source.replace("/tmp/.uci/happy", str(self.delta))
        source = source.replace("/var/run/uci/happy", str(self.override))
        source = source.replace("/etc/apk/world", str(self.world))
        source = source.replace("/etc/apk/arch", str(self.arch_config))
        source = source.replace("/etc/openwrt_release", str(self.release_file))
        source = source.replace("/lib/apk/db/installed", str(self.installed_db))
        for role, path in self.boot_files.items():
            variable, canonical = {
                "binary": ("runtime_binary", "/usr/sbin/happy"),
                "init": ("runtime_init", "/etc/init.d/happy"),
                "reader": ("runtime_reader", "/usr/libexec/happy/openwrt-split-uci.uc"),
            }[role]
            source = source.replace(f"{variable}={canonical}", f"{variable}='{path}'")
        split = env.pop("split_readback", None)
        if split is not None:
            source = source.replace("./check-first-install.sh", str(self.root/"check-first-install.sh"))
            helper = SCRIPT.with_name("check-first-install.sh").read_bytes()
            (self.root/"check-first-install.sh").write_bytes(helper + (b"# altered\n" if split == "checker" else b""))
            # Pin actual source first, then simulate only the OS-bound sibling
            # invocation (the sibling's content checks have their own fixture).
            source = source.replace("resolve_offline=0", r'''timeout() {
                if [ "$1 $2 $3 $4 $5" = "-k 1 75 /bin/sh -c" ]; then
                    [ "$7 $8" = "cohort --verify-disabled-restore-cohort" ] || return 1
                    [ "$(printf %s "$6" | /usr/bin/sha256sum | cut -d ' ' -f 1)" = "__CODE_SHA__" ] || return 1
                    [ "${10}" = 31cc1034-7667-4a23-81e6-cd8fbbd36510 ] || return 1
                    [ "${13}" = "$QA_SIGNED_BINARY_PIN" ] || return 1
                    if [ -f "$QA_COHORT_CALLS" ]; then
                        [ "$QA_COHORT_MODE" != changed ] || { printf '%064d\n' 2; return; }
                        [ "$QA_COHORT_MODE" != lost ] || return 1
                    fi
                    printf x >>"$QA_COHORT_CALLS"
                    printf '%064d\n' 1
                    return
                fi
                command timeout "$@"
            }
            resolve_offline=0'''.replace("__CODE_SHA__", hashlib.sha256(helper).hexdigest()))
            env.update(QA_COHORT_CALLS=str(self.root/"cohort-calls"), QA_COHORT_MODE=split,
                       QA_SIGNED_BINARY_PIN=hashlib.sha256(self.boot_files["binary"].read_bytes()).hexdigest())
        script.write_text(source)
        flags = ["--resolve-offline"] if env.pop("resolve_offline", False) else []
        prior = env.pop("prior_checksum", None)
        if prior is not None:
            flags = ["--resolve-offline-bound", prior]
        applied = env.pop("applied_checksum", None)
        if applied is not None:
            flags = ["--verify-applied-bound", applied, env.pop("config_digest", hashlib.sha256(self.config.read_bytes()).hexdigest())]
            if split is not None:
                flags[0] = "--verify-applied-split-bound"
                flags.extend(["80dc07a4-b8e9-4d0c-91ef-1cb709a8d956", "31cc1034-7667-4a23-81e6-cd8fbbd36510",
                              "17007", "1"*64, "2"*64, "3"*64])
            rows = {f"{d}/{n}": self.boot_files[k].read_bytes()
                    for d, n, k in (("etc/init.d", "happy", "init"), ("usr/sbin", "happy", "binary"),
                                    ("usr/libexec/happy", "openwrt-split-uci.uc", "reader"))}
            env.setdefault("QA_APK_PATHS", self.package_paths(rows))
            env.setdefault("QA_INSTALLED_SIZE", str(145 + sum(map(len, rows.values()))))
        return subprocess.run(["/bin/sh", str(script), *flags, str(env.pop("candidate", self.apk)), env.pop("digest", self.digest)],
                              env={**self.env, **env}, capture_output=True, text=True)


    def test_readback_binds_current_signed_package_and_original_cold_cohort(self):
        local = "Q1" + base64.b64encode(bytes.fromhex("a"*40)).decode()
        self.world.write_text("busybox\nhappy><"+local+"\n")
        self.installed_db.write_text("C:"+local+"\nP:happy\nV:1.0.1-r0\nA:x86_64\n\n")
        row = self.env["QA_INSTALLED_ROW"].replace("1.0.0-r0", "1.0.1-r0")
        attempts = self.root/"cohort-calls"
        for mode in ("exact", "changed", "lost", "checker"):
            with self.subTest(mode=mode):
                attempts.unlink(missing_ok=True)
                result = self.invoke(applied_checksum=local, split_readback=mode, QA_INSTALLED_ROW=row)
                if mode == "exact":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(attempts.read_bytes(), b"xx")
                    self.assertIn("1.0.1-r0", result.stdout)
                    self.assertIn("three approved cold-backup members", result.stdout)
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                    self.assertIn("cohort", result.stderr)
                self.assertNotIn(" add ", self.log.read_text())

    def test_readback_requires_exact_installed_package_and_preserved_configuration(self):
        import base64
        good = "Q1" + base64.b64encode(bytes.fromhex("a" * 40)).decode()
        other = self.installed_db.read_text().splitlines()[0][2:]
        expected_row = {"QA_INSTALLED_ROW": self.env["QA_INSTALLED_ROW"].replace("1.0.0-r0", "1.0.1-r0")}
        for mode in ("applied", "world", "database", "still-old", "candidate-id", "uci", "signature", "conflict", "late-db"):
            with self.subTest(mode=mode):
                self.log.write_text("")
                self.world.write_text(("happy=1.0.1-r0" if mode == "world" else "happy><" + good) + "\n")
                db_version = "1.0.0-r0" if mode == "still-old" else "1.0.1-r0"
                self.installed_db.write_text(f"C:{other if mode == 'database' else good}\nP:happy\nV:{db_version}\nA:x86_64\n\n")
                env = {} if mode == "still-old" else expected_row.copy()
                if mode == "candidate-id":
                    env["QA_APK_IDENTITY"] = self.env["QA_APK_IDENTITY"].replace("a" * 40, "b" * 40)
                if mode == "uci":
                    env["config_digest"] = "0" * 64
                if mode == "signature":
                    env["QA_UNTRUSTED"] = "1"
                if mode == "conflict":
                    self.sidecars[0].write_text("retain original merge candidate")
                if mode == "late-db":
                    self.sidecars[0].unlink()
                    env["QA_CHANGE_DB_ON_READBACK"] = str(self.root/"late-db")
                result = self.invoke(applied_checksum=good, QA_SPACE="0", **env)
                self.assertEqual(result.returncode, 0 if mode == "applied" else 1, result.stderr)
                self.assertNotIn("add", self.log.read_text().splitlines())
                self.assertNotIn("capacity", self.log.read_text().splitlines())
                if mode == "applied":
                    self.assertIn("readback matched", result.stdout)
                else:
                    self.assertEqual(result.stdout, "")

    def test_applied_readback_detects_old_boot_payload_despite_matching_records(self):
        good = "Q1" + base64.b64encode(bytes.fromhex("a" * 40)).decode()
        self.world.write_text("happy><" + good + "\n")
        self.installed_db.write_text(f"C:{good}\nP:happy\nV:1.0.1-r0\nA:x86_64\n\n")
        env = {"QA_INSTALLED_ROW": self.env["QA_INSTALLED_ROW"].replace("1.0.0-r0", "1.0.1-r0")}
        paths = ("usr/sbin/happy", "etc/init.d/happy", "usr/libexec/happy/openwrt-split-uci.uc")
        rows = dict(zip(paths, (self.boot_files[k].read_bytes() for k in ("binary", "init", "reader"))))
        env.update(QA_APK_PATHS=self.package_paths(rows), QA_INSTALLED_SIZE=str(145 + sum(map(len, rows.values()))))
        for role, member in self.boot_files.items():
            content = member.read_bytes()
            try:
                with self.subTest(role=role):
                    member.write_bytes(bytes([content[0] ^ 1]) + content[1:])
                    result = self.invoke(applied_checksum=good, QA_SPACE="0", **env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(member.read_bytes(), bytes([content[0] ^ 1]) + content[1:])
            finally:
                member.write_bytes(content)
        reader = self.boot_files["reader"]
        content = reader.read_bytes()
        reader.chmod(0o755)
        result = self.invoke(applied_checksum=good, QA_SPACE="0", **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        reader.chmod(0o644)
        copy = reader.with_name("same-bytes")
        reader.rename(copy)
        reader.symlink_to(copy)
        result = self.invoke(applied_checksum=good, QA_SPACE="0", **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertTrue(reader.is_symlink())
        reader.unlink()
        copy.rename(reader)

        result = self.invoke(applied_checksum=good, QA_SPACE="0", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("readback matched", result.stdout)
        observed = reader.stat().st_ino
        result = self.invoke(applied_checksum=good, QA_SPACE="0", QA_LATE_BOOT_FILE=str(reader),
                             QA_LATE_BOOT_MARKER=str(self.root/"boot-observed"), **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("runtime files changed during readback", result.stderr)
        self.assertNotEqual(reader.stat().st_ino, observed)
        self.assertEqual(reader.read_bytes(), content)
        self.assertNotIn("add", self.log.read_text().splitlines())
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_pending_or_unreadable_uci_blocks_before_upgrade_space_or_solver(self):
        for bad in ("missing", "wrong", "partial", "error", "dirty"):
            with self.subTest(bad=bad):
                self.log.write_text("")
                result = self.invoke(resolve_offline=True, QA_SPACE="100000", QA_UCI=bad)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("installed Happy UCI", result.stderr)
                self.assertNotIn("private-detail", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_overlay_and_pending_uci_file_are_not_the_committed_configuration(self):
        for path in (self.delta, self.override):
            with self.subTest(path=path.name, folder=path.parent):
                path.write_text("private-detail")
                result = self.invoke(QA_SPACE="100000")
                path.unlink()
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn("private-detail", result.stderr)
                self.assertEqual(result.stdout, "")
        self.delta.touch(mode=0o600)
        self.assertEqual(self.invoke(QA_SPACE="100000").returncode, 0)
        self.config.write_bytes(b"")
        self.assertEqual(self.invoke(QA_SPACE="100000").returncode, 1)

    def test_late_pending_uci_withdraws_all_receipts(self):
        for flags in ({}, {"resolve_offline":True}, {"prior_checksum":"Q167dpK29gm1eWn1TR2/37lRJZRqc="}):
            with self.subTest(flags=flags):
                self.after_capacity.unlink(missing_ok=True)
                self.log.write_text("")
                result = self.invoke(**flags, QA_SPACE="100000", QA_UCI="late")
                self.assertEqual(self.log.read_text().splitlines().count("add"), int(bool(flags)))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("installed Happy UCI", result.stderr)
                self.assertNotIn("private-detail", result.stderr)

    def test_unsafe_installed_uci_refused_before_capacity(self):
        for shape in ("0:0:666", "42:0:644", "0:42:600"):
            with self.subTest(shape=shape):
                self.log.write_text("")
                result = self.invoke(QA_INSTALLED_CONFIG_STAT=shape, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertIn("installed Happy UCI", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())
        self.config.unlink()
        self.config.symlink_to(self.apk)
        result = self.invoke(QA_SPACE="100000")
        self.assertEqual(result.returncode, 1)
        self.assertIn("installed Happy UCI", result.stderr)

    def test_installed_uci_replacement_after_capacity_withdraws_space_receipt(self):
        result = self.invoke(QA_SPACE="100000", QA_CONFIG_AFTER_CAPACITY="replace")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn("installed Happy UCI changed during inspection", result.stderr)

    def test_installed_uci_edit_during_solver_withdraws_both_receipts(self):
        result = self.invoke(resolve_offline=True, QA_SPACE="100000", QA_SOLVER="changed_config")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn("installed Happy UCI changed during inspection", result.stderr)
        self.assertIn("add", self.log.read_text().splitlines())

    def test_upgrade_never_accepts_an_apk_lifecycle_envelope(self):
        for stanza in ("scripts:\n  pre-upgrade: |\n    exit 0",
                       "triggers: # 1 items\n  - /etc/config",
                       "replaces-priority: 10"):
            for offline in (False, True):
                with self.subTest(stanza=stanza, offline=offline):
                    self.log.write_text("")
                    result = self.invoke(resolve_offline=offline, QA_SPACE="100000",
                                         QA_APK_EXTRA_ROOT=stanza)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("unsupported signed Happy APK metadata", result.stderr)
                    for later in ("capacity", "add"):
                        self.assertNotIn(later, self.log.read_text().splitlines())

    def test_stock_info_required_before_capacity_or_package_selection(self):
        profile = self.env["QA_APK_IDENTITY"]
        for identity in (
                profile + "\n  provides: # 1 items\n    - another",
                profile + "\n  install-if: # 1 items\n    - procd",
                profile + "\n  provider-priority: 10",
                profile + "\n  origin: happy",
                profile.replace("origin: happy", "origin: other"),
                profile.replace("LicenseRef-Happy", "MIT"),
                profile.replace("private network management", "other"),
                profile.replace("a" * 40, "a" * 39),
                profile.replace("a" * 40, "g" * 40),
                "",
        ):
            for flags in ({}, {"resolve_offline": True},
                          {"prior_checksum": "Q167dpK29gm1eWn1TR2/37lRJZRqc="}):
                with self.subTest(identity=identity, flags=flags):
                    self.log.write_text("")
                    result = self.invoke(QA_SPACE="100000", QA_APK_IDENTITY=identity, **flags)
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
                    self.assertIn("unsupported signed Happy APK metadata", result.stderr)
                    self.assertEqual(self.log.read_text().splitlines(), ["verify", "adbdump"])

    def test_upgrade_cannot_accept_a_matching_abi_on_unqualified_firmware(self):
        for fault in ({"release_version": "25.12.5"}, {"QA_MACHINE": "aarch64"}):
            for offline in (False, True):
                with self.subTest(fault=fault, offline=offline):
                    self.log.write_text("")
                    result = self.invoke(resolve_offline=offline, QA_SPACE="100000", **fault)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("firmware target or APK architecture", result.stderr)
                    for later in ("capacity", "add"):
                        self.assertNotIn(later, self.log.read_text().splitlines())

    def test_firmware_record_change_after_solver_withdraws_receipt(self):
        result = self.invoke(resolve_offline=True, QA_SPACE="100000", QA_SOLVER="changed_firmware")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn("firmware classification changed", result.stderr)
        self.assertIn("add", self.log.read_text().splitlines())

    def test_explicit_offline_resolver_plan_only(self):
        baseline = self.invoke(QA_SPACE="100000")
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())
        result = self.invoke(resolve_offline=True, QA_SPACE="100000")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("offline plan verified", result.stdout)
        self.assertEqual(self.log.read_text().splitlines().count("add"), 1)

    def test_offline_resolver_refuses_additional_operations_and_partial_state(self):
        for outcome in ("failure", "two", "changed"):
            self.world.write_text("happy\n")
            with self.subTest(outcome=outcome):
                result = self.invoke(resolve_offline=True, QA_SOLVER=outcome, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("check passed", result.stdout)
        for world in ("busybox\n", "happy\nhappy\n", "happy@unknown\n"):
            self.world.write_text(world)
            self.log.write_text("")
            result = self.invoke(resolve_offline=True, QA_SPACE="100000")
            self.assertEqual(result.returncode, 1)
            self.assertIn("world entry", result.stderr)
            self.assertNotIn("add", self.log.read_text().splitlines())

    def test_offline_resolver_refuses_mismatched_installed_checksum(self):
        before = self.installed_db.read_text()
        self.installed_db.write_text(before.replace("Q167dpK29gm1eWn1TR2/37lRJZRqc=", "Q177dpK29gm1eWn1TR2/37lRJZRqc="))
        result = self.invoke(resolve_offline=True, QA_SPACE="100000")
        self.assertEqual(result.returncode, 1)
        self.assertIn("checksum is inconsistent", result.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())

    def test_bound_offline_resolution_binds_installed_identity_even_with_plain_world(self):
        approved = "Q167dpK29gm1eWn1TR2/37lRJZRqc="
        other = "Q1vJoA64DnO5KdGLlueRQ7YF9X42g="
        db = self.installed_db.read_text()
        for direct in (False, True):
            with self.subTest(direct=direct):
                self.world.write_text("happy><" + approved + "\n" if direct else "happy\n")
                self.installed_db.write_text(db)
                result = self.invoke(prior_checksum=approved, QA_SPACE="100000")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("bound to the independently approved prior package", result.stdout)
                self.assertIn("add", self.log.read_text().splitlines())

                self.log.write_text("")
                self.world.write_text("happy><" + other + "\n" if direct else "happy\n")
                self.installed_db.write_text(db.replace(approved, other))
                result = self.invoke(prior_checksum=approved, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertIn("checksum is inconsistent", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_bound_plan_accepts_only_exact_installed_feed_version_pin(self):
        approved = "Q167dpK29gm1eWn1TR2/37lRJZRqc="
        db = self.installed_db.read_bytes()
        for world, bound, reason in (
                ("happy=1.0.0-r0", True, ""),
                ("happy=1.0.0-r0", False, "world entry"),
                ("happy=1.0.1-r0", True, "world entry"),
                ("happy=1.0.0-r1", True, "world entry"),
                ("happy==1.0.0-r0", True, "world entry"),
                ("happy~1.0.0", True, "world entry"),
                ("happy>=1.0.0-r0", True, "world entry"),
                ("happy@other=1.0.0-r0", True, "world entry"),
                ("happy=1.0.0-r0\nhappy", True, "world entry"),
                ("happy=1.0.0-r0\n!happy", True, "world entry")):
            with self.subTest(world=world, bound=bound):
                saved = f"busybox\n{world}\n".encode()
                self.world.write_bytes(saved)
                self.log.write_text("")
                result = self.invoke(**({"prior_checksum": approved} if bound else {"resolve_offline": True}),
                                     QA_SPACE="100000")
                if reason:
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn("add", self.log.read_text().splitlines())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("bound to the independently approved prior package", result.stdout)
                    self.assertEqual(self.log.read_text().splitlines().count("add"), 1)
                self.assertEqual(self.world.read_bytes(), saved)
                self.assertEqual(self.installed_db.read_bytes(), db)
        self.world.write_text("busybox\nhappy=1.0.0-r0\n")
        self.log.write_text("")
        result = self.invoke(prior_checksum="Q1vJoA64DnO5KdGLlueRQ7YF9X42g=", QA_SPACE="100000")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("checksum is inconsistent", result.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())

    def test_prior_identity_uses_the_original_installation_route(self):
        # Stock apk-tools emits different identities for the same bytes,
        # depending on whether a local file or a signed index selected them.
        # Values from the authenticated OpenWrt 25.12.6 x86 coreutils-stat
        # witness illustrate both encodings without installing any package.
        embedded = bytes.fromhex("882513a9ccfaedaceb5183179ff596142ea7448d")
        repo_digest = bytes.fromhex("5da62fd93bde08de30aeefea31a228455188d0ef28c12589be5d806f6aa7a33d")
        body_digest = bytes.fromhex("8efa0a3c4e54ef0b91dd6176f494567b0732b550672185aaff2f1e9cf3122ba2")

        def q1(identity):
            return "Q1" + base64.b64encode(identity[:20]).decode("ascii")

        direct, repo, raw = map(q1, (embedded, repo_digest, body_digest))
        self.assertEqual(repo, "Q1XaYv2TveCN4wru/qMaIoRVGI0O8=")
        self.assertEqual(len({direct, repo, raw}), 3)
        for where, installed in (("direct", direct), ("repo", repo)):
            self.world.write_text("happy><" + installed + "\n" if where == "direct" else "happy\n")
            self.installed_db.write_text(f"C:{installed}\nP:happy\nV:1.0.0-r0\nA:x86_64\n\n")
            for approved in (direct, repo, raw):
                with self.subTest(where=where, permitted=approved == installed):
                    self.log.write_text("")
                    result = self.invoke(prior_checksum=approved, QA_SPACE="100000")
                    if approved == installed:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("bound to the independently approved prior package", result.stdout)
                        self.assertEqual(self.log.read_text().splitlines().count("add"), 1)
                    else:
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("checksum is inconsistent", result.stderr)
                        self.assertNotIn("add", self.log.read_text().splitlines())

    def test_bound_offline_resolution_refuses_malformed_prior_before_apk(self):
        for prior in ("", "Q1invalid=", "Q167dpK29gm1eWn1TR2/37lRJZRqd=", "Q167dpK29gm1eWn1TR2/37lRJZRqc=\n"):
            with self.subTest(prior=prior):
                result = self.invoke(prior_checksum=prior, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertIn("invalid independently approved prior APK checksum", result.stderr)
                self.assertFalse(self.log.exists())

    def test_stock_arm_compiler_and_package_architecture_are_distinct(self):
        self.arch_config.write_text("aarch64_generic\n")
        self.installed_db.write_text(self.installed_db.read_text().replace("x86_64", "aarch64_generic"))
        arm = {"QA_COMPILED_ARCH": "aarch64", "QA_ARCH": "aarch64_generic",
               "QA_INSTALLED_ROW": self.env["QA_INSTALLED_ROW"].replace("x86_64", "aarch64_generic"),
               "QA_SPACE": "100000"}
        for mode in ({}, {"prior_checksum": "Q167dpK29gm1eWn1TR2/37lRJZRqc="}):
            with self.subTest(mode=mode):
                result = self.invoke(**arm, **mode)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_conflicting_or_noncanonical_configured_arch_refused(self):
        for bad in (b"aarch64_generic\n", b"x86_64\nnoarch\n", b"x86_64", b"x86_64\n\n"):
            with self.subTest(bad=bad):
                self.arch_config.write_bytes(bad)
                self.log.write_text("")
                result = self.invoke(QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertIn("APK architecture", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())
        original = self.arch_config
        other = self.root / "real-arch"
        original.unlink()
        other.write_text("x86_64\n")
        original.symlink_to(other)
        self.assertEqual(self.invoke(QA_SPACE="100000").returncode, 1)
        original.unlink()
        self.assertEqual(self.invoke(QA_SPACE="100000").returncode, 1)

    def test_late_architecture_change_withdraws_every_receipt(self):
        for mode in ({}, {"resolve_offline": True}, {"prior_checksum": "Q167dpK29gm1eWn1TR2/37lRJZRqc="}):
            point = "after-solver" if mode else "space-only"
            for fault in ("configured", "compiled", "unavailable"):
                with self.subTest(mode=mode, fault=fault):
                    self.arch_config.write_text("x86_64\n")
                    self.after_capacity.unlink(missing_ok=True)
                    self.log.write_text("")
                    result = self.invoke(**mode, QA_SPACE="100000", QA_ARCH_WHEN=point, QA_ARCH_CHANGE=fault)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("APK architecture", result.stderr)
                    self.assertEqual(self.log.read_text().splitlines().count("add"), int(bool(mode)))

    def test_bound_offline_plan_refuses_architecture_changed_by_solver(self):
        r = self.invoke(prior_checksum="Q167dpK29gm1eWn1TR2/37lRJZRqc=",
                        QA_SOLVER="changed_arch", QA_SPACE="100000")
        self.assertEqual(r.returncode, 1)
        self.assertIn("changed during offline resolution", r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertEqual(self.log.read_text().splitlines().count("add"), 1)
        self.assertEqual(self.arch_config.read_text(), "aarch64_generic\n")

    def test_bound_offline_plan_rechecks_prior_id_at_receipt_after_capacity(self):
        # The inode and prior Q1 change after the solver already reported
        # the one approved upgrade; name, arch and version do not change.
        for arch, embedded in (
                ("x86_64", "bce622203d7c92b00f5056fb5f82382a8c01d594"),
                ("aarch64_generic", "11dea0a38b6465f0e2a9b3814b33801419d821d1")):
            approved = "Q1" + base64.b64encode(bytes.fromhex(embedded)).decode("ascii")
            replacement = "Q1XaYv2TveCN4wru/qMaIoRVGI0O8="
            late = self.root / "late-installed"
            current = f"C:{approved}\nP:happy\nV:1.0.0-r0\nA:{arch}\n\n"
            late.write_text(current.replace(approved, replacement))
            self.world.write_text("happy\n")
            self.arch_config.write_text(arch + "\n")
            opts = dict(prior_checksum=approved, QA_SPACE="100000", QA_ARCH=arch,
                        QA_COMPILED_ARCH="aarch64" if arch == "aarch64_generic" else "x86_64",
                        QA_INSTALLED_ROW=f"happy-1.0.0-r0 {arch} {{happy}} (LicenseRef-Happy) [installed]")
            for mutate in (False, True):
                with self.subTest(arch=arch, mutate=mutate):
                    self.installed_db.write_text(current)
                    self.log.write_text("")
                    receipt = self.invoke(**opts, QA_LATE_PRIOR_DB=str(late) if mutate else "")
                    self.assertEqual(self.log.read_text().splitlines().count("add"), 1)
                    self.assertEqual(self.log.read_text().splitlines().count("capacity"), 2)
                    self.assertEqual(self.installed_db.read_text(), late.read_text() if mutate else current)
                    if mutate:
                        self.assertEqual(receipt.returncode, 1, receipt.stdout)
                        self.assertEqual(receipt.stdout, "")
                        self.assertIn("installed APK state changed before the offline plan receipt", receipt.stderr)
                    else:
                        self.assertEqual(receipt.returncode, 0, receipt.stderr)
                        self.assertIn("bound to the independently approved prior package", receipt.stdout)

    def test_both_offline_receipts_recheck_installed_state_after_final_reads(self):
        for arch in ("x86_64", "aarch64_generic"):
            approved = "Q167dpK29gm1eWn1TR2/37lRJZRqc="
            self.arch_config.write_text(arch + "\n")
            current = f"C:{approved}\nP:happy\nV:1.0.0-r0\nA:{arch}\n\n"
            next_db = self.root / "already-upgraded"
            next_db.write_text(current.replace("1.0.0-r0", "1.0.1-r0").replace(
                approved, "Q1XaYv2TveCN4wru/qMaIoRVGI0O8="))
            for bound in (True, False):
                for change in ("none", "installed", "world"):
                    with self.subTest(arch=arch, bound=bound, change=change):
                        self.log.write_text("")
                        self.world.write_text("busybox\nhappy\n")
                        self.installed_db.write_text(current)
                        result = self.invoke(
                            prior_checksum=approved if bound else None, resolve_offline=True,
                            QA_ARCH=arch, QA_SPACE="100000",
                            QA_COMPILED_ARCH="aarch64" if arch == "aarch64_generic" else "x86_64",
                            QA_INSTALLED_ROW=f"happy-1.0.0-r0 {arch} {{happy}} (LicenseRef-Happy) [installed]",
                            QA_LATE_PRIOR_DB=str(next_db) if change == "installed" else "",
                            QA_WORLD_DURING_FINAL_UCI="changed" if change == "world" else "")
                        self.assertEqual(self.log.read_text().splitlines().count("add"), 1)
                        self.assertEqual(self.log.read_text().splitlines().count("capacity"), 2)
                        self.assertEqual(self.installed_db.read_text(),
                                         next_db.read_text() if change == "installed" else current)
                        self.assertEqual(self.world.read_text(),
                                         "busybox\n" if change == "world" else "busybox\nhappy\n")
                        if change == "none":
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn("1.0.0-r0 -> 1.0.1-r0", result.stdout)
                            self.assertIn("bound to the independently approved prior package" if bound
                                          else "prior package not independently bound", result.stdout)
                        else:
                            self.assertEqual(result.returncode, 1, result.stdout)
                            self.assertEqual(result.stdout, "")
                            self.assertIn("installed APK state changed before the offline plan receipt", result.stderr)

    def test_bound_offline_plan_does_not_return_a_stale_destination_or_capacity_pass(self):
        baseline = self.mountinfo.read_text()
        for solver, message in (("changed_mount", "read-only mount"), ("filled_space", "insufficient available space")):
            with self.subTest(solver=solver):
                self.mountinfo.write_text(baseline)
                self.late_capacity.unlink(missing_ok=True)
                r = self.invoke(prior_checksum="Q167dpK29gm1eWn1TR2/37lRJZRqc=",
                                QA_SOLVER=solver, QA_SPACE="100000")
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "")
                self.assertIn(message, r.stderr)

    def test_space_only_does_not_accept_a_raced_package_path_or_ancestry(self):
        for fault in ("alias", "ancestry", "after-rehash"):
            with self.subTest(fault=fault):
                self.log.unlink(missing_ok=True)
                self.after_capacity.unlink(missing_ok=True)
                self.after_rehash.unlink(missing_ok=True)
                r = self.invoke(QA_CHANGE_CANDIDATE_LATE=fault, QA_SPACE="100000")
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "")
                self.assertIn("refused", r.stderr)
                self.assertIn("capacity", self.log.read_text().splitlines())
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_enough_space_and_low_space_require_different_results(self):
        enough = self.invoke(QA_SPACE="100000")
        self.assertEqual(enough.returncode, 0, enough.stderr)
        self.assertIn("space-only", enough.stdout)
        low = self.invoke(QA_SPACE="34656")
        self.assertNotEqual(low.returncode, 0)
        self.assertIn("insufficient", low.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())

    def test_installed_size_covers_every_member_before_capacity_and_resolution(self):
        # A package with this understated total used to pass at 49,000 KiB,
        # although even its four required files plus the reserve do not fit.
        low = self.invoke(QA_SPACE="49000")
        self.assertNotEqual(low.returncode, 0)
        self.assertIn("insufficient", low.stderr)
        paths = self.package_paths().replace("paths: # 4 items", "paths: # 5 items") + (
            "\n  - name: usr/share/doc/happy\n    files: # 2 items"
            "\n      - name: manifest.json\n        size: 123"
            "\n      - name: xterm-LICENSE.txt\n        size: 456")
        full = 41803636 + 123 + 456
        ok = self.invoke(QA_SPACE="100000", QA_APK_PATHS=paths, QA_INSTALLED_SIZE=str(full))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(f"required={full + (8 << 20)} bytes", ok.stdout)
        cases = (
            (self.package_paths(), 41171334, "49000"),
            (paths, 41803636, "100000"),
            (paths, full + 1, "100000"),
            (paths.replace("        size: 456", ""), full - 456, "100000"),
            (paths.replace("size: 123", "size: 123\n        size: 1"), full + 1, "100000"),
        )
        for body, reported, space in cases:
            with self.subTest(reported=reported):
                self.log.write_text("")
                result = self.invoke(QA_SPACE=space, QA_INSTALLED_SIZE=str(reported),
                                     QA_APK_PATHS=body, resolve_offline=True)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("unsupported signed Happy APK metadata", result.stderr)
                self.assertEqual(self.log.read_text().splitlines(), ["verify", "adbdump"])

    def test_newer_version_is_required_before_applying_capacity_checks(self):
        for version, order in (("1.0.0-r0", "="), ("0.9.9-r9", ">")):
            with self.subTest(version=version):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_NEXT_VERSION=version, QA_COMPARE=order, QA_SPACE="100000")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("strictly newer", r.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_only_producer_versions_reach_capacity_or_solver(self):
        for arch, machine in (("x86_64", "x86_64"), ("aarch64_generic", "aarch64")):
            self.arch_config.write_text(arch + "\n")
            row = self.env["QA_INSTALLED_ROW"].replace("x86_64", arch)
            for candidate, installed in (("01.0.1-r0", "1.0.0-r0"), ("1.1000000.1-r0", "1.0.0-r0"),
                                         ("1.0.1-r0", "1.0.00-r0"), ("1.0.1-r0", "1.0.0-r1000000"),
                                         ("1.0.1-r00", "1.0.0-r0"), ("999999.999999.999999-r999999", "0.0.0-r0")):
                with self.subTest(arch=arch, candidate=candidate, installed=installed):
                    self.log.write_text("")
                    self.after_capacity.unlink(missing_ok=True)
                    r = self.invoke(QA_SPACE="100000", QA_ARCH=arch, QA_COMPILED_ARCH=machine,
                                    QA_INSTALLED_ROW=row.replace("1.0.0-r0", installed),
                                    QA_NEXT_VERSION=candidate)
                    if installed == "0.0.0-r0":
                        self.assertEqual(r.returncode, 0, r.stderr)
                    else:
                        self.assertEqual((r.returncode, r.stdout), (1, ""))
                        self.assertNotIn("capacity", self.log.read_text().splitlines())
                        self.assertNotIn("version", self.log.read_text().splitlines())

    def test_unusable_installed_version_fails_closed(self):
        good = self.env["QA_INSTALLED_ROW"]
        for row in ("", good + "\n" + good, good.replace("x86_64", "aarch64_generic"),
                    good.replace("happy-1.0.0-r0", "unrelated-1.0.0-r0"),
                    good.replace("[installed]", "[upgradable]")):
            with self.subTest(row=row):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_INSTALLED_ROW=row, QA_SPACE="100000")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("installed Happy APK version", r.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_version_compare_error_or_unexpected_result_is_not_a_pass(self):
        for env in (dict(QA_COMPARE_ERROR="1"), dict(QA_COMPARE="unrecognized")):
            with self.subTest(env=env):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_SPACE="100000", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_same_filesystem_destination_alias_is_refused_before_capacity(self):
        for destination, redirected in (("/etc/config", "/etc/config-restore"),
                                        ("/lib/apk/db", "/lib/apk/db-restore"),
                                        ("/usr/sbin", "/usr/sbin-restore")):
            with self.subTest(destination=destination):
                self.log.write_text("")
                result = self.invoke(QA_ALIAS_FROM=destination, QA_ALIAS_TO=redirected, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("unsupported symlink alias", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_same_device_read_only_bind_is_refused_before_capacity(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 /etc/config /etc/config ro,relatime - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("read-only", result.stderr)
        self.assertEqual(result.stdout, "")
        for forbidden in ("capacity", "add", "stop"):
            self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_same_device_read_only_package_database_is_refused(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 /lib/apk/db /lib/apk/db ro - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("read-only", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_read_only_superblock_is_refused(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc rw - overlay overlay ro\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-only", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_stacked_relevant_mounts_are_refused_without_guessing(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc rw - overlay overlay rw\n"
                                  "17 16 0:1 / /etc rw - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot determine", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_unrelated_read_only_prefix_does_not_block_writable_upgrade(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc/conf ro - overlay overlay ro\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_payload_paths_cannot_hide_secondary_mounts(self):
        base = self.mountinfo.read_text()
        destinations = [
            ("/usr/share/doc/happy/licenses/runtime", "ro"),
            ("/usr/share/doc/happy/licenses/runtime", "rw"),
            ("/usr/sbin/happy", "rw"),
            ("/etc/init.d/happy", "ro"),
            ("/etc/config/happy", "ro"),
            ("/lib/apk/packages/happy.list", "ro"),
            ("/lib/apk/packages/happy.conffiles", "ro"),
            ("/lib/apk/packages/happy.conffiles_static", "ro"),
            ("/lib/apk/db/installed", "ro"),
        ]
        for destination, mode in destinations:
            with self.subTest(destination=destination, mode=mode):
                self.log.unlink(missing_ok=True)
                self.mountinfo.write_text(
                    base + f"16 15 0:1 {destination} {destination} {mode} - overlay overlay rw\n"
                )
                result = self.invoke(QA_SPACE="100000")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                for forbidden in ("capacity", "add", "stop"):
                    self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_unresolved_apk_new_preserved_before_upgrade(self):
        for path in self.sidecars:
            for kind in ("file", "directory", "link", "dangling", "missing parent"):
                with self.subTest(path=path, kind=kind):
                    if kind == "file":
                        path.write_text("retained")
                    elif kind == "directory":
                        path.mkdir()
                    elif kind == "missing parent":
                        path.parent.rmdir()
                    else:
                        path.symlink_to(self.config if kind == "link" else self.root / "missing")
                    self.log.write_text("")
                    result = self.invoke(resolve_offline=True, QA_SPACE="100000")
                    if kind == "directory":
                        path.rmdir()
                    elif kind == "missing parent":
                        path.parent.mkdir()
                    else:
                        if kind == "file":
                            self.assertEqual(path.read_text(), "retained")
                        else:
                            self.assertTrue(path.is_symlink())
                        path.unlink()
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("happy.apk-new", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn("add", self.log.read_text().splitlines())

    def test_late_apk_new_prevents_bound_plan_receipt(self):
        for path in self.sidecars:
            with self.subTest(path=path):
                result = self.invoke(prior_checksum="Q167dpK29gm1eWn1TR2/37lRJZRqc=",
                                     QA_SPACE="100000", QA_SOLVER="changed_sidecar",
                                     QA_LATE_SIDECAR=str(path))
                self.assertEqual(path.read_text(), "retained")
                path.unlink()
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("happy.apk-new", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_late_apk_new_prevents_space_only_receipt(self):
        for path in self.sidecars:
            with self.subTest(path=path):
                result = self.invoke(QA_SPACE="100000", QA_CONFLICT_AFTER_CAPACITY=str(path))
                self.assertEqual(path.read_text(), "retained")
                path.unlink()
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("happy.apk-new", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_protected_apk_conflict_sidecar_cannot_hide_an_explicit_mount(self):
        for path in ("/etc/config/happy.apk-new", "/etc/init.d/happy.apk-new"):
            for options in ("rw", "ro"):
                with self.subTest(path=path, options=options, stage="initial"):
                    self.mountinfo.write_text(
                        "15 0 0:1 / / rw,relatime - overlay overlay rw\n"
                        f"16 15 0:1 /other {path} {options} - overlay overlay rw\n")
                    self.log.write_text("")
                    result = self.invoke(QA_SPACE="100000")
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("package payload crosses an explicit mount", result.stderr)
                    self.assertNotIn("capacity", self.log.read_text().splitlines())
            with self.subTest(path=path, stage="after solver"):
                self.mountinfo.write_text("15 0 0:1 / / rw,relatime - overlay overlay rw\n")
                self.log.write_text("")
                result = self.invoke(resolve_offline=True, QA_SPACE="100000",
                                     QA_SOLVER="changed_sidecar_mount", QA_LATE_SIDECAR=path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("package payload crosses an explicit mount", result.stderr)
                self.assertIn("add", self.log.read_text().splitlines())

    def test_mount_outside_package_payload_paths_does_not_block_upgrade(self):
        base = self.mountinfo.read_text()
        for destination in (
            None, "/usr/share/doc/happy-extra/licenses/runtime", "/etc/config/happy_backup",
            "/usr/sbin/happy-old", "/lib/apk/packages/unrelated.list",
        ):
            with self.subTest(destination=destination):
                added = (
                    f"16 15 0:1 {destination} {destination} ro - overlay overlay rw\n"
                    if destination else ""
                )
                self.mountinfo.write_text(base + added)
                result = self.invoke(QA_SPACE="100000")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("space-only", result.stdout)

    def test_new_uci_reader_destination_requires_same_writable_mount(self):
        base = self.mountinfo.read_text()
        for destination, mode in (
            ("/usr/libexec", "ro"),
            ("/usr/libexec/happy", "ro"), ("/usr/libexec/happy", "rw"),
            ("/usr/libexec/happy/openwrt-split-uci.uc", "ro"),
            ("/usr/libexec/happy/openwrt-split-uci.uc", "rw"),
        ):
            with self.subTest(destination=destination, mode=mode):
                self.mountinfo.write_text(base + f"16 15 0:1 {destination} {destination} {mode} - overlay overlay rw\n")
                self.log.write_text("")
                r = self.invoke(QA_SPACE="100000")
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "")
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_uci_reader_guard_keeps_legacy_and_unrelated_mounts_supported(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 /usr/libexec/happy-old /usr/libexec/happy-old ro - overlay overlay rw\n")
        r = self.invoke(QA_SPACE="100000")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("space-only", r.stdout)

    def test_apk_world_database_has_no_secondary_or_read_only_mount(self):
        base = self.mountinfo.read_text()
        for destination, mode in (("/etc/apk", "ro"), ("/etc/apk/world", "ro"), ("/etc/apk/world", "rw")):
            with self.subTest(destination=destination, mode=mode):
                self.log.unlink(missing_ok=True)
                self.mountinfo.write_text(
                    base + f"16 15 0:1 {destination} {destination} {mode} - overlay overlay rw\n"
                )
                result = self.invoke(QA_SPACE="100000")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                for forbidden in ("capacity", "add", "stop"):
                    self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_apk_world_guard_does_not_reject_unrelated_apk_paths(self):
        base = self.mountinfo.read_text()
        for destination in (None, "/etc/apk/world.backup", "/etc/apk/keys"):
            with self.subTest(destination=destination):
                extra = (f"16 15 0:1 {destination} {destination} ro - overlay overlay rw\n" if destination else "")
                self.mountinfo.write_text(base + extra)
                result = self.invoke(QA_SPACE="100000")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("space-only", result.stdout)

    @staticmethod
    def package_paths(payloads=None):
        rows = (
            ("etc/config", "happy", "0644", 145),
            ("etc/init.d", "happy", "0755", 16195),
            ("usr/sbin", "happy", "0755", 41783456),
            ("usr/libexec/happy", "openwrt-split-uci.uc", "0644", 3840),
        )
        paths = ["paths: # 4 items"]
        for directory, name, mode, size in rows:
            data = (payloads or {}).get(f"{directory}/{name}")
            digest = "a" * 64
            if data is not None:
                size, digest = len(data), hashlib.sha256(data).hexdigest()
            paths.extend((
                f"  - name: {directory}",
                "    files: # 1 items",
                f"      - name: {name}",
                "        acl:",
                f"          mode: {mode}",
                "          user: root",
                "          group: root",
                f"        size: {size}",
                "        mtime: 0",
                "        hash: " + digest,
            ))
        return "\n".join(paths)

    def test_incoming_init_limit(self):
        for size, code in ((20480, 0), (22528, 0), (22529, 1)):
            paths = self.package_paths().replace("size: 16195", f"size: {size}")
            result = self.invoke(QA_SPACE="100000", QA_APK_PATHS=paths, QA_INSTALLED_SIZE=str(41803636 - 16195 + size))
            self.assertEqual(result.returncode, code, result.stderr)

    def test_signed_incoming_runtime_members_match_regular_root_owned_profile(self):
        body = self.package_paths()
        good = self.invoke(QA_SPACE="100000")
        self.assertEqual(good.returncode, 0, good.stderr)
        no_mtime = self.invoke(QA_SPACE="100000", QA_APK_PATHS=body.replace("        mtime: 0\n", ""))
        self.assertEqual(no_mtime.returncode, 0, no_mtime.stderr)
        for edited in (
                body.replace("        mtime: 0", "        mtime: 0\n        mtime: 0", 1),
                body.replace("          user: root", "          user: happy", 1),
                body.replace("          group: root", "          group: happy", 1),
                body.replace("          mode: 0755", "          mode: 0644", 1),
                body.replace("        size: 145", "        target: 2f6574632f6f74686572", 1),
                body.replace("        size: 145", "        size: 0", 1),
                body.replace("        size: 145", "        size: 4097", 1),
                body.replace("      - name: openwrt-split-uci.uc", "      - name: old-reader.uc", 1),
                body.replace("          user: root", "          user: root\n          user: root", 1),
                body + "\n" + body.split("paths: # 4 items\n", 1)[1],
        ):
            with self.subTest(edited=edited):
                self.log.write_text("")
                got = self.invoke(resolve_offline=True, QA_SPACE="100000", QA_APK_PATHS=edited)
                self.assertEqual(got.returncode, 1, got.stdout)
                self.assertEqual(got.stdout, "")
                self.assertIn("unsupported signed Happy APK metadata", got.stderr)
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_space_only_rechecks_installed_version_and_dependencies_before_stop(self):
        for arch, machine in (("x86_64", "x86_64"), ("aarch64_generic", "aarch64")):
            self.arch_config.write_text(arch + "\n")
            row = f"happy-1.0.0-r0 {arch} {{happy}} (LicenseRef-Happy) [installed]"
            missing = [{"QA_LATE_MISSING": name} for name in
                       ("happy", "coreutils-stat", "coreutils-timeout", "procd", "uci", "ucode", "ucode-mod-uci")]
            other = "aarch64_generic" if arch == "x86_64" else "x86_64"
            for late in ({}, *missing,
                         {"QA_LATE_ROW": row.replace(arch, other)},
                         {"QA_LATE_ROW": row + "\n" + row},
                         {"QA_LATE_ROW": row.replace("1.0.0", "1.0.1")},
                         {"QA_LATE_ROW": row.replace("1.0.0", "0.9.0")},
                         {"QA_LATE_ROW": row, "QA_LATE_LIST_ERROR": "1"}):
                with self.subTest(arch=arch, late=late):
                    self.log.write_text("")
                    self.after_capacity.unlink(missing_ok=True)
                    result = self.invoke(QA_SPACE="100000", QA_ARCH=arch, QA_COMPILED_ARCH=machine,
                                         QA_INSTALLED_ROW=row, **late)
                    calls = self.log.read_text().splitlines()
                    self.assertEqual(calls.count("capacity"), 1)
                    self.assertNotIn("add", calls)
                    if late:
                        self.assertEqual((result.returncode, result.stdout), (1, ""))
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("space-only check passed", result.stdout)
                        self.assertEqual(calls[calls.index("capacity") + 1:], ["info"] * 7 + ["list"])

    def test_missing_installed_runtime_dependency_blocks_upgrade_before_stop(self):
        for missing in ("coreutils-timeout", "ucode", "ucode-mod-uci"):
            with self.subTest(missing=missing):
                self.log.write_text("")
                got = self.invoke(QA_SPACE="100000", QA_MISSING_DEP=missing)
                self.assertEqual((got.returncode, got.stdout), (1, ""))
                self.assertIn("expected installed Happy", got.stderr)
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_only_current_candidate_dependencies_are_accepted_before_stop(self):
        baseline = self.env["QA_APK_DEPS"]
        good = self.invoke(QA_SPACE="100000")
        self.assertEqual(good.returncode, 0, good.stderr)
        for dependency_text in (
                "",
                "  depends: # 3 items\n    - coreutils-stat\n    - procd\n    - uci",
                baseline.replace("    - coreutils-timeout", "    - coreutils-stat"),
                baseline.replace("    - coreutils-timeout", "    - coreutils-timeout>=9"),
                baseline.replace("    - coreutils-timeout", "    - extra"),
                baseline + "\n" + baseline):
            with self.subTest(dependency_text=dependency_text):
                self.log.write_text("")
                got = self.invoke(resolve_offline=True, QA_SPACE="100000", QA_APK_DEPS=dependency_text)
                self.assertEqual(got.returncode, 1, got.stdout)
                self.assertEqual(got.stdout, "")
                self.assertIn("unsupported signed Happy APK metadata", got.stderr)
                self.assertNotIn("add", self.log.read_text().splitlines())

    def test_apk_trust_has_to_pass_before_metadata_is_read(self):
        result = self.invoke(QA_UNTRUSTED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ["verify"])

    def test_writable_ancestry_is_refused_before_apk(self):
        writable = self.root / "not-admin-controlled"
        writable.mkdir()
        writable.chmod(0o777)
        unsafe = writable / "candidate.apk"
        unsafe.write_bytes(self.apk.read_bytes())
        result = self.invoke(candidate=unsafe, QA_UNSAFE_PARENT=str(writable), QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trusted directory ancestry", result.stderr)
        self.assertFalse(self.log.exists())

    def test_symlinked_parent_is_refused_before_apk(self):
        real = self.root / "real"
        real.mkdir()
        candidate = real / "candidate.apk"
        candidate.write_bytes(self.apk.read_bytes())
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        result = self.invoke(candidate=alias / candidate.name, QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("canonical APK path", result.stderr)
        self.assertFalse(self.log.exists())

    def test_changed_digest_never_reaches_apk(self):
        result = self.invoke(digest="a" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())

    def test_ambiguous_metadata_different_arch_or_split_destination_fails(self):
        for extra in ({"QA_DUPLICATE": "installed-size: 1"}, {"QA_ARCH": "aarch64_generic"},
                      {"QA_PACKAGE": "not-happy"}, {"QA_SPLIT": "1"},
                      {"QA_TRUNCATED": "1"}, {"QA_MISSING": "1"}):
            with self.subTest(extra=extra):
                self.assertNotEqual(self.invoke(QA_SPACE="100000", **extra).returncode, 0)
