"""Offline copy of approved committed settings; no router or UCI writes."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-IB", str(ROOT / "prepare-disabled-restore.py")]
APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
ORIGINAL = (
    "\nconfig happy 'main'\n"
    "\toption enabled '1'\n"
    "\toption port '17007'\n"
    "\toption storage 'mounted'\n"
    f"\toption mount_uuid '{APP}'\n"
    "\toption management_transport 'https'\n"
    f"\toption user_files_uuid '{FILES}'\n\n"
).encode()


def run(data=ORIGINAL, app=APP, files=FILES, port="17007", digest=None, extra=()):
    return subprocess.run(
        [*CLI, "--backup-sha256", digest if digest is not None else hashlib.sha256(data).hexdigest(),
         *(["--approved-app-uuid", app] if app is not None else []),
         *(["--approved-files-uuid", files] if files is not None else []),
         "--approved-port", port, *extra], input=data, capture_output=True, timeout=5,
    )


class DisabledRestore(unittest.TestCase):
    def reject(self, *args, **kwargs):
        result = run(*args, **kwargs)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"error:", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(ORIGINAL, result.stderr)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux anonymous output required")
    def test_short_write_is_not_a_successful_disabled_copy(self):
        # Bound only the disposable child's anonymous output; no router or disk.
        runner = (
            "import resource, runpy, sys; "
            "limit = int(sys.argv.pop(1)); sys.argv.pop(0); "
            "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit)); "
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        disabled = ORIGINAL.replace(b"enabled '1'", b"enabled '0'")
        for limit in (len(disabled), disabled.index(b"\toption user_files_uuid"), 0):
            # At zero capacity use buffered stdout so the failure occurs on flush.
            flags = ["-u"] if limit else []
            with self.subTest(limit=limit), os.fdopen(os.memfd_create("disabled-copy"), "w+b") as out:
                result = subprocess.run(
                    [*CLI[:2], *flags, "-c", runner, str(limit), CLI[2],
                     "--backup-sha256", hashlib.sha256(ORIGINAL).hexdigest(),
                     "--approved-app-uuid", APP, "--approved-files-uuid", FILES, "--approved-port", "17007"],
                    input=ORIGINAL, stdout=out, stderr=subprocess.PIPE, timeout=5,
                )
                out.seek(0)
                saved = out.read()
                self.assertEqual(saved, disabled[:limit])
                if limit == len(disabled):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    again = run(saved)
                    self.assertEqual((again.returncode, again.stdout), (0, disabled), again.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"incomplete", result.stderr)

    def test_exact_copy_and_existing_disabled_guard(self):
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        disabled = ORIGINAL.replace(b"enabled '1'", b"enabled '0'")
        self.assertEqual(result.stdout, disabled)
        self.assertEqual(run(disabled).stdout, disabled)
        self.reject(disabled, digest=hashlib.sha256(ORIGINAL).hexdigest())
        # Translate only the known test data to the existing mock reader's set-lines.
        lines = result.stdout.split(b"\n")[2:-2]
        self.assertEqual(len(lines), 6)
        batch = b"".join(re.sub(rb"^\toption (\w+) '([a-z0-9-]+)'$", rb"set happy.main.\1=\2\n", line)
                         for line in lines)
        guard = subprocess.run(["node", str(ROOT / "tests/test_split_reader_mock.cjs"), "--prepared"],
                               input=batch, capture_output=True, timeout=10)
        self.assertEqual(guard.returncode, 0, guard.stderr)
        self.assertIn(b"Prepared split plan checked", guard.stdout)

    def test_preserve_order_and_uuid_case(self):
        lines = ORIGINAL.replace(APP.encode(), APP.upper().encode()).split(b"\n")
        lines[2], lines[7] = lines[7], lines[2]
        saved = b"\n".join(lines)
        self.assertEqual(run(saved).stdout, saved.replace(b"enabled '1'", b"enabled '0'"))

    def test_legacy_restore_preserves_bytes_and_hands_off_disabled_https(self):
        from test_procd import invoke

        single = ORIGINAL.replace(f"\toption user_files_uuid '{FILES}'\n".encode(), b"")
        internal = single.replace(b"mounted", b"overlay").replace(APP.encode(), b"")
        for data, layout, app in ((single.replace(APP.encode(), APP.upper().encode()), "mounted", APP),
                                  (internal, "overlay", None),
                                  (internal.replace(b"\toption mount_uuid ''\n", b""), "overlay", None)):
            with self.subTest(layout=layout, size=len(data)):
                args = dict(app=app, files=None, extra=("--legacy-layout", layout))
                result = run(data, **args)
                disabled = data.replace(b"enabled '1'", b"enabled '0'")
                self.assertEqual((result.returncode, result.stdout), (0, disabled), result.stderr)
                self.assertEqual(run(disabled, **args).stdout, disabled)
                fields = dict(re.findall(r"\toption ([a-z_]+) '([^']*)'\n", result.stdout.decode()))
                check = invoke(fields["enabled"], fields["port"], storage=fields["storage"],
                               transport=fields["management_transport"], uuid=fields.get("mount_uuid", ""),
                               action="check_https", typed_activation=fields["enabled"],
                               args=(app or "overlay", "17007"))
                self.assertEqual((check.returncode, check.stdout),
                                 (0, "Happy: HTTPS plan matches; no start requested.\n"), check.stderr)

    def test_committed_loopback_http_only_hands_off_disabled_legacy_storage(self):
        from test_procd import invoke

        single = ORIGINAL.replace(f"\toption user_files_uuid '{FILES}'\n".encode(), b"")
        internal = single.replace(b"mounted", b"overlay").replace(APP.encode(), b"")
        flag = "--legacy-http-origin", "http://127.0.0.1:17007"
        for saved, layout, app in ((single, "mounted", APP), (internal, "overlay", None)):
            with self.subTest(layout=layout):
                data = saved.replace(b"https", b"http")
                layout_args = ("--legacy-layout", layout)
                args = dict(app=app, files=None, extra=layout_args + flag)
                result = run(data, **args)
                disabled = data.replace(b"enabled '1'", b"enabled '0'")
                self.assertEqual((result.returncode, result.stdout), (0, disabled), result.stderr)
                self.assertEqual(run(disabled, **args).stdout, disabled)
                fields = dict(re.findall(r"\toption ([a-z_]+) '([^']*)'\n", result.stdout.decode()))
                check = invoke(fields["enabled"], fields["port"], storage=fields["storage"],
                               transport=fields["management_transport"], uuid=fields["mount_uuid"],
                               action="check_storage", typed_activation=fields["enabled"], args=(app or "overlay",))
                self.assertEqual((check.returncode, check.stdout),
                                 (0, "Happy: storage plan matches; no start requested.\n"), check.stderr)
                self.reject(saved, **args)
                self.reject(data, app=app, files=None, extra=layout_args)
                self.reject(data.replace(b"\toption management_transport 'http'\n", b""), **args)
                self.reject(data[:-1]+b"\toption listen 'any'\n\n", **args)
                self.reject(data, app=app, files=None, extra=layout_args+flag+flag)
                self.reject(data, app=app, files=None, extra=layout_args+flag, digest="0"*64)

    def test_http_origin_cannot_change_binding_or_admit_a_user_disk(self):
        dual = ORIGINAL.replace(b"https", b"http")
        single = dual.replace(f"\toption user_files_uuid '{FILES}'\n".encode(), b"")
        flag = "--legacy-http-origin", "http://127.0.0.1:17007"
        args = ("--legacy-layout", "mounted")
        self.reject(dual, extra=flag)
        self.reject(dual, files=None, extra=args+flag)
        self.reject(dual.replace(FILES.encode(), b""), files=None, extra=args+flag)
        self.reject(single, app=None, files=None, extra=args+flag)
        self.reject(single, app=FILES, files=None, extra=args+flag)
        for origin in ("", "http://0.0.0.0:17007", "http://[::]:17007", "http://[2001:db8::1]:17007",
                       "http://localhost:17007", "http://127.0.0.1:17008", "https://127.0.0.1:17007"):
            self.reject(single, files=None, extra=args+(flag[0], origin))

    def test_legacy_mode_never_infers_or_drops_a_disk(self):
        single = ORIGINAL.replace(f"\toption user_files_uuid '{FILES}'\n".encode(), b"")
        internal = single.replace(b"mounted", b"overlay").replace(APP.encode(), b"")
        mounted = ("--legacy-layout", "mounted")
        overlay = ("--legacy-layout", "overlay")
        for data, app, files, flags in (
                (ORIGINAL, APP, None, mounted), (ORIGINAL, APP, FILES, mounted),
                (ORIGINAL.replace(FILES.encode(), b""), APP, None, mounted),
                (single, APP, None, ()), (single, None, None, mounted), (single, FILES, None, mounted),
                (single, APP, None, mounted+mounted), (single, None, None, overlay),
                (internal, APP, None, overlay), (internal, None, FILES, overlay),
                (internal.replace(b"''", ("'"+APP+"'").encode()), None, None, overlay),
                (internal.replace(b"https", b"http"), None, None, overlay),
                (internal.replace(b"17007", b"17008"), None, None, overlay),
                (internal.replace(b"mount_uuid", b"user_files_uuid"), None, None, overlay)):
            with self.subTest(flags=flags, app=app, files=files):
                self.reject(data, app=app, files=files, extra=flags)

    def test_external_bindings(self):
        self.reject(digest="0"*64)
        self.reject(digest="")
        self.reject(app=FILES, files=APP)
        self.reject(port="17008")
        self.reject(ORIGINAL.replace(FILES.encode(), APP.encode()), files=APP)
        zero = "00000000-0000-0000-0000-000000000000"
        self.reject(ORIGINAL.replace(APP.encode(), zero.encode()), app=zero)
        for port in ("017007", "1023", "65536", "1\n2"):
            self.reject(ORIGINAL.replace(b"17007", port.encode()), port=port)
        self.reject(extra=("--approved-port", "17007"))
        self.reject(extra=("--enable",))

    def test_refuse_other_layouts_and_unrecognized_text_even_when_hash_matches(self):
        for data in (b"", ORIGINAL[:50], ORIGINAL + ORIGINAL, b"package happy\n"+ORIGINAL,
                     ORIGINAL.replace(b"happy 'main'", b"happy 'other'"),
                     ORIGINAL.replace(b"enabled '1'", b"enabled '2'"),
                     ORIGINAL.replace(b"https", b"http"), ORIGINAL.replace(b"mounted", b"overlay"),
                     ORIGINAL.replace(b"user_files_uuid", b"mount_uuid"),
                     ORIGINAL.replace(b"user_files_uuid", b"other"),
                     ORIGINAL.replace(b"\toption enabled '1'\n", b""),
                     ORIGINAL.replace(b"option port", b"list port"),
                     ORIGINAL.replace(b"17007", b"17007\x00"),
                     ORIGINAL[:-1]+b"\toption other 'unknown'\n\n", ORIGINAL+b"x"*4096):
            self.reject(data)


if __name__ == "__main__":
    unittest.main()
