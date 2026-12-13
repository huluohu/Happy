"""Run Happy's local hook with a deterministic actor-helper double, never qinstall."""
from pathlib import Path
import os
import socket
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1]
HELPER = '"$package/bin/happy-qnap-owned-start"'
DOUBLE = r"""
fixture() {
    [ "$#" = 7 ] && [ "$1" = --qdk-action-as ] && [ "$2" = "$FIXTURE_PACKAGE" ] &&
        [ "$3" = actor.review ] && [ "$4" = "$HAPPY_QDK_ACTOR_SHA256" ] &&
        [ "$5" = owner.review ] && [ "$6" = "$HAPPY_QDK_OWNER_REVIEW_SHA256" ] &&
        [ -S /proc/self/fd/3 ] || exit 74
    printf '%s\n' "$7" >&2
    case "$7" in
        status)
            if [ "$seen" = 0 ]; then seen=1; return "$FIRST"; fi
            return "$LAST" ;;
        stop) return "$STOP" ;;
        *) exit 75 ;;
    esac
}
seen=0
"""


class Quiesce(unittest.TestCase):
    def run_hook(self, first=0, stop=0, last=3, *, name="Happy-local-actor.sh",
                 channel=True, owner=True):
        hook = (HERE/"Happy.sh").read_text()
        self.assertIn(HELPER, hook)
        env = {"PATH":"/usr/bin:/bin", "LANG":"C", "FIXTURE_PACKAGE":str(HERE),
               "FIRST":str(first), "STOP":str(stop), "LAST":str(last),
               "HAPPY_QDK_ACTOR_FILE":"actor.review", "HAPPY_QDK_ACTOR_SHA256":"a"*64,
               "HAPPY_QDK_OWNER_REVIEW":"owner.review",
               "HAPPY_QDK_OWNER_REVIEW_SHA256":"b"*64 if owner else ""}
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b:
            # Give /bin/sh exactly the callback channel, not a vendor script or network.
            fd = a.fileno()
            script = (f"exec 3<&{fd}\n" if channel else "exec 3<&-\n") + DOUBLE
            script += hook.replace(HELPER, "fixture")
            return subprocess.run(["/bin/sh", "-c", script, str(HERE/name), "quiesce"],
                                  pass_fds=(fd,) if channel else (), env=env, timeout=3,
                                  capture_output=True, text=True)

    @unittest.skipIf(os.geteuid() == 0, "local actor requires non-root")
    def test_two_stopped_reads_or_one_stop_and_recheck(self):
        for first, expected in ((0, ["status", "stop", "status"]), (3, ["status", "status"])):
            with self.subTest(first=first):
                result = self.run_hook(first)
                self.assertEqual((result.returncode, result.stdout), (0, "stopped\n"))
                self.assertEqual(result.stderr.splitlines(), expected)

    @unittest.skipIf(os.geteuid() == 0, "local actor requires non-root")
    def test_refuse_unknown_without_retry_or_release(self):
        for args, expected in (
            ((1,), ["status"]), ((127,), ["status"]),
            ((0, 1), ["status", "stop"]), ((0, 3), ["status", "stop"]),
            ((0, 0, 0), ["status", "stop", "status"]),
            ((0, 0, 1), ["status", "stop", "status"]),
            ((3, 0, 0), ["status", "status"]),
        ):
            with self.subTest(args=args):
                result = self.run_hook(*args)
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(result.stderr.splitlines(), expected)

    def test_no_vendor_entry_missing_review_or_missing_channel(self):
        for settings in (dict(name="Happy.sh"), dict(owner=False), dict(channel=False)):
            with self.subTest(settings=settings):
                result = self.run_hook(**settings)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, "", ""))
