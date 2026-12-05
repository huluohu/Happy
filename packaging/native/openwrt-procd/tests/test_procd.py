#!/usr/bin/env python3
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

UUID = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
SCRIPT = Path(__file__).resolve().parents[1] / "files" / "happy.init"


def invoke(enabled, port, custody="0", config_custody="0", storage="overlay", mounted="0", uuid=UUID):
    shell = r"""
. "$1"
happy_config_custody() { return "$TEST_CONFIG_CUSTODY"; }
config_load() { [ "$1" = happy ] && [ "$TEST_CONFIG_CUSTODY" = 0 ]; }
config_get() {
    case "$1" in
        enabled) enabled="$TEST_ENABLED";;
        port) port="$TEST_PORT";;
        storage) storage="$TEST_STORAGE";;
        mount_uuid) mount_uuid="$TEST_UUID";;
        *) return 21;;
    esac
}
happy_service_custody() {
    [ "$1" = "/etc/happy/state" ] || [ "$1" = "/mnt/happy-data/state" ] || return 23
    return "$TEST_CUSTODY"
}
happy_mounted_custody() { [ "$1" = "$TEST_UUID" ] || return 24; return "$TEST_MOUNTED"; }
procd_open_instance() { printf '%s\n' 'open'; }
procd_close_instance() { printf '%s\n' 'close'; }
procd_set_param() { printf 'parameter'; for v in "$@"; do printf '|%s' "$v"; done; printf '\n'; }
start_service
"""
    return subprocess.run(
        ["sh", "-c", shell, "scope-test", str(SCRIPT)],
        env={**os.environ, "TEST_ENABLED": enabled, "TEST_PORT": port, "TEST_CUSTODY": custody, "TEST_CONFIG_CUSTODY": config_custody,
             "TEST_STORAGE": storage, "TEST_MOUNTED": mounted, "TEST_UUID": uuid},
        capture_output=True, text=True, check=False,
    )


class ProcdContract(unittest.TestCase):
    def test_disabled_means_no_service_effect(self):
        result = invoke("0", "16666", "1")
        self.assertEqual((result.returncode, result.stdout), (0, ""))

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
