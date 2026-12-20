import subprocess
import sys
import time
import unittest

from baidu_host_sync import run_baidu_sync_exchange


class HostSyncExchangeTests(unittest.TestCase):
    def start(self, program):
        return subprocess.Popen([sys.executable, "-B", "-c", program], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def test_only_after_both_headers_are_verified_do_duplex_messages_flow(self):
        host = r"""
import sys
r, w = sys.stdin.buffer, sys.stdout.buffer
assert r.read(8) == b'\x00\x00\x00\x04host'
w.write(b'journal-bound\n')
w.flush()
assert r.read(4) == b'ping'
w.write(b'pong')
w.flush()
assert r.read() == b''
"""
        bridge = r"""
import sys, time
r, w = sys.stdin.buffer, sys.stdout.buffer
assert r.read(11) == b'\x00\x00\x00\x07profile'
w.write(b'journal-ready\n')
w.write(b'ping')
w.flush()
assert r.read(4) == b'pong'
time.sleep(0.15)
"""
        p, d = self.start(host), self.start(bridge)
        admitted = []
        with run_baidu_sync_exchange(p, d, b"host", b"profile") as alive:
            admitted.append(alive())
            deadline = time.monotonic() + 3
            while alive() and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertEqual(d.poll(), 0)
        self.assertEqual(admitted, [True])
        self.assertIsNotNone(p.poll())

    def test_wrong_original_journal_header_never_starts_the_container_frame(self):
        p = self.start("import sys;sys.stdout.buffer.write(b'unauthorized!\\n');sys.stdout.flush()")
        d = self.start("import sys;sys.exit(1 if sys.stdin.buffer.read() else 0)")
        with self.assertRaises(ValueError):
            with run_baidu_sync_exchange(p, d, b"host", b"profile"):
                self.fail("unapproved host journal got a duplex channel")
        self.assertIsNotNone(p.poll())
        self.assertIsNotNone(d.poll())


if __name__ == "__main__":
    unittest.main()
