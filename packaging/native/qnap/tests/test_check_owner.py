"""Invoke the approved-package shell with an isolated FD3 and a local helper double."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
HOOK = HERE / "Happy.sh"
HELPER = r"""#!/bin/sh
case "$1" in
--qdk-action-as)
    [ "$#" = 7 ] && [ "$2" = "$PKG" ] && [ "$7" = status ] &&
    [ -S /proc/self/fd/3 ] || exit 1
    shift 2
    operation=status
    ;;
--check-start-as)
    [ "$#" = 5 ] && [ ! -e /proc/self/fd/3 ] || exit 1
    shift
    operation=inspect
    ;;
*) exit 1 ;;
esac
[ "$1" = 'actor file' ] && [ "$2" = actorPIN ] &&
[ "$3" = 'review file' ] && [ "$4" = reviewPIN ] || exit 1
if [ "$operation" = status ]; then
    printf 'status\n' >&3 || exit 1
    if [ -f "$PKG/trace" ]; then code=$AFTER; else code=$BEFORE; fi
    echo status >> "$PKG/trace"
    exit "$code"
fi
echo inspect >> "$PKG/trace"
receipt=reviewed_owner_start_precondition_verified_no_service_started
case "$MODE" in
    none) exit 0 ;;
    short) printf '%s' "$receipt" ;;
    extra) printf '%s\n\n' "$receipt" ;;
    zero) printf '%s\000\n' "$receipt" ;;
    bad) printf '%s\n' "$receipt"; exit 1 ;;
    ok) printf '%s\n' "$receipt" ;;
    *) exit 1 ;;
esac
"""


@unittest.skipIf(os.geteuid() == 0, "non-root package identity required")
class CheckOwner(unittest.TestCase):
    def invoke(self, *, before=3, after=3, mode="ok", channel=True,
               name="Happy-local-actor.sh", actor="actorPIN"):
        with tempfile.TemporaryDirectory(prefix="local actor ") as work:
            package = Path(work)
            hook = package/name
            hook.write_bytes(HOOK.read_bytes())
            hook.chmod(0o755)
            helper = package/"bin"/"happy-qnap-owned-start"
            helper.parent.mkdir()
            helper.write_text(HELPER)
            helper.chmod(0o755)
            env = dict(PATH="/bin:/usr/bin", PKG=work, MODE=mode, BEFORE=str(before),
                       AFTER=str(after), HAPPY_QDK_ACTOR_FILE="actor file",
                       HAPPY_QDK_ACTOR_SHA256=actor, HAPPY_QDK_OWNER_REVIEW="review file",
                       HAPPY_QDK_OWNER_REVIEW_SHA256="reviewPIN")
            manager, actor_fd = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with manager, actor_fd:
                # Redirect the child's stdin to FD 3; never use a host service.
                cmd = 'exec "$1" check-owner 3<&0 </dev/null' if channel else 'exec "$1" check-owner 3<&-'
                result = subprocess.run(["/bin/sh", "-c", cmd, "fixture", str(hook)],
                                        stdin=actor_fd, env=env, capture_output=True, timeout=5)
                actor_fd.close()
                manager.settimeout(1)
                log = package/"trace"
                calls = log.read_text().splitlines() if log.exists() else []
                for _ in range(calls.count("status")):
                    self.assertEqual(manager.recv(32), b"status\n")
                self.assertEqual(manager.recv(32), b"")
                return result.returncode, result.stdout, calls

    def test_exact_offline_receipt_between_stopped_samples(self):
        self.assertEqual(self.invoke(), (0, b"owner-checked\n", ["status", "inspect", "status"]))

    def test_no_start_stop_or_inspection_without_custody(self):
        for options in (dict(channel=False), dict(actor=""), dict(name="Happy.sh")):
            with self.subTest(options=options):
                self.assertEqual(self.invoke(**options), (1, b"", []))
        for state in (0, 1, 2, 127):
            with self.subTest(state=state):
                self.assertEqual(self.invoke(before=state), (1, b"", ["status"]))
                self.assertEqual(self.invoke(after=state), (1, b"", ["status", "inspect", "status"]))

    def test_invalid_offline_receipt_does_not_pass(self):
        for mode in ("none", "short", "extra", "zero", "bad"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode=mode), (1, b"", ["status", "inspect"]))
