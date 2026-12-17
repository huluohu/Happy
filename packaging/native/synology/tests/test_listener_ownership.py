"""Owned Linux proc/socket checks for the exact DSM monitor primitive."""
import contextlib
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import unittest

MONITOR = runpy.run_path(str(Path(__file__).resolve().parents[1]/"lifecycle.py"))
PROBE = MONITOR["worker_owns_management_listener"]
WORKER = """
import socket, sys, time
with socket.socket() as bound:
    bound.bind((sys.argv[1],0))
    bound.listen()
    print(bound.getsockname()[1], flush=True)
    time.sleep(10)
"""


@contextlib.contextmanager
def child(program, *args):
    with subprocess.Popen([sys.executable, "-c", program, *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as worker:
        try:
            yield worker
        finally:
            if worker.poll() is None:
                worker.terminate()
            worker.wait(timeout=3)


class DSMWorkerListener(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Linux /proc only")
    def test_only_live_worker_with_pinned_executable_and_literal_listener(self):
        with (open(sys.executable, "rb") as executable, open("/bin/true", "rb") as other,
              child(WORKER, "127.0.0.1") as owned, child(WORKER, "0.0.0.0") as wildcard,
              child("import time; time.sleep(10)") as unbound):
            owned_port = int(owned.stdout.readline())
            wildcard_port = int(wildcard.stdout.readline())
            self.assertTrue(PROBE(owned, executable, owned_port))
            self.assertFalse(PROBE(owned, other, owned_port))
            self.assertFalse(PROBE(unbound, executable, owned_port))
            self.assertFalse(PROBE(wildcard, executable, wildcard_port))
            owned.terminate()
            owned.wait(timeout=3)
            self.assertFalse(PROBE(owned, executable, owned_port))
