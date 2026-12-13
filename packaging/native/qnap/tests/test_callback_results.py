"""Happy-owned callback fixtures, no vendor installer or registry execution."""
import importlib.util
from pathlib import Path
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("guard_callbacks", HERE/"prepare-fresh-qinstall.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def run(source):
    return subprocess.run(["/bin/sh"], input=source, capture_output=True,
                          env={"PATH": "/bin:/usr/bin", "LC_ALL": "C"}, timeout=3)


class Callbacks(unittest.TestCase):
    def test_missing_or_failed_review_does_not_settle_via_cd(self):
        for hook in (b"", b"pkg_pre_install(){ return 37; }\n",
                     b"pkg_pre_install(){ return 0; }\n"):
            for name in (b"pkg_pre_install", b"pkg_post_install"):
                result = run(guard.CHECK_ROUTINE + b"\nSYS_EXTRACT_DIR=/\n"
                             + hook.replace(b"pkg_pre_install", name)
                             + b"call_defined_routine " + name + b"\necho installed\n")
                self.assertEqual(result.stdout, b"installed\n" if b"return 0" in hook else b"")
                self.assertEqual(result.returncode, 0 if b"return 0" in hook else 37 if hook else 1)

    def test_failed_start_is_not_success_after_sleep_or_disable(self):
        for rc in (0, 19):
            # Only the service implementation and registry are stubs.
            code = (b"enable_qpkg(){ echo enable; }\n"
                    b"disable_qpkg(){ echo disable; }\n"
                    b"happy_qdk_start_hook(){ echo start; return %d; }\n" % rc
                    + b"CMD_SLEEP=:\nCMD_SYNC=:\nSYS_QPKG_SERVICE_ENABLED=TRUE\n"
                    + guard.CHECK_START + guard.CHECK_STATUS
                    + b"set_qpkg_status || exit 1\necho installed\n")
            result = run(code)
            self.assertEqual(result.stdout, b"enable\nstart\ndisable\n" if rc
                             else b"enable\nstart\ninstalled\n")
            self.assertEqual(result.returncode, int(bool(rc)))

    def test_refuse_unknown_enable_and_missing_start_hook(self):
        stubs = (b"enable_qpkg(){ :; }\ndisable_qpkg(){ :; }\n"
                 b"SYS_INIT_DIR=/nonexistent\nSYS_QPKG_DIR=/nonexistent\n"
                 b"QPKG_SERVICE_PROGRAM=Happy.sh\n")
        for enabled in (b"TRUE", b"unknown", b""):
            result = run(stubs + guard.START_HOOK + guard.CHECK_START + guard.CHECK_STATUS
                         + b"SYS_QPKG_SERVICE_ENABLED=" + enabled
                         + b"\nset_qpkg_status || exit 1\necho installed\n")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")

    def test_success_message_only_after_status_in_generated_main(self):
        routine = b"\ncall_defined_routine(){\n\t:\n}\n"
        source = (routine + b"\nstart_service(){\n\t:\n}\n\nset_qpkg_status(){\n\t:\n}\n"
                  + guard.INSTALL_LOG + b"\techo installed\n" + guard.STATUS_CALL)
        checked = guard.guard_callback_results(source)
        self.assertLess(checked.index(b"\n\tset_qpkg_status || exit 1\n"),
                        checked.index(b"\techo installed\n"))
        for changed in (source + routine, source.replace(guard.STATUS_CALL, b"")):
            with self.assertRaises(ValueError):
                guard.guard_callback_results(changed)

    def test_retained_target_stops_before_configuration_or_service(self):
        # Simulate an existing service link even when the target is absent.
        source = (b"\npre_install(){\n\tstore_config\n\tstop_service\n}\n"
                  + guard.SERVICE_LINKS + b"\nmain(){\n\tset_progress_begin\n}\n")
        checked = guard.guard_registration(source)
        self.assertNotIn(b"\n\tstop_service\n", checked)
        body = checked[checked.index(b"\npre_install(){"):].split(b"\n}", 1)[0] + b"\n}\n"
        result = run(body + b"happy_qdk_require_unused_links(){ return 1; }\n"
                     b"store_config(){ echo mutated; }\nstop_service(){ echo stopped; }\n"
                     b"pre_install\necho installed\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_missing_fresh_custody_before_config_even_if_links_are_unused(self):
        template = (b"\ninit(){\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
                    b"\t\t:\n\tfi\n}\npre_install(){\n\tstore_config\n\tstop_service\n}\n"
                    + guard.SERVICE_LINKS + b"\nmain(){\n\tset_progress_begin\n}\n"
                    + b"cat <<-EOF\n" + guard.REMOVE_CALLBACKS + b"$PKG_PRE_REMOVE\nEOF\n")
        protected = guard.guard_registration(guard.insert_guard(template,
                                                 (HERE/"fresh-install-guard.sh").read_bytes()))
        body = protected[protected.index(b"\npre_install(){"):].split(b"\n}", 1)[0] + b"\n}\n"
        result = run(body + b"happy_qdk_require_unused_links(){ :; }\n"
                     b"happy_qdk_require_fresh_target(){ exit 17; }\n"
                     b"store_config(){ echo mutated; }\nstop_service(){ echo stopped; }\n"
                     b"pre_install\necho installed\n")
        self.assertEqual(result.returncode, 17)
        self.assertEqual(result.stdout, b"")
