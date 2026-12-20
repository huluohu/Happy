import subprocess
import sys
import unittest
from baidu_host_relay_engine import transfer_callback


class CallbackSessionTest(unittest.TestCase):
    def setUp(self):
        self.selected = {"id":"0"*64, "image":"sha256:"+"1"*64,
                         "project":"owned-happy", "started":"2026-12-20T01:00:42.1Z"}
        self.engine = dict(self.selected, service="happy", user="10001:10001",
                           running=True, readOnly=True, privileged=False, health="healthy")
        self.calls = []
        self.query = b"state=owned&code=synthetic"
        self.cb = "http://127.0.0.1:8902/baidu/oauth"

    def invoke(self, argv, raw):
        self.calls.append((argv, raw))
        return b"received\n"

    def run_transfer(self, *, invoke=None):
        return transfer_callback(lambda: self.engine, invoke or self.invoke, self.selected, self.cb, self.query)

    def test_exact_identity_query_only_on_stdin(self):
        self.assertEqual(self.run_transfer(), "received")
        self.assertEqual(len(self.calls), 1)
        argv, body = self.calls[0]
        self.assertEqual(body, self.query)
        self.assertEqual(argv[4], self.selected["id"])
        self.assertNotIn(self.query.decode(), repr(argv))

    def test_wrong_identity_or_noncanonical_input_never_invokes(self):
        for key, value in [("id","9"*64),("project","not-happy"),("service","other"),
                           ("user","0:0"),("readOnly",False),("privileged",True),("running",1)]:
            with self.subTest(key=key):
                old = self.engine[key]
                self.engine[key] = value
                self.assertEqual(self.run_transfer(), "inactive")
                self.engine[key] = old
        for bad in [b"", b"state=owned#comment", b"x"*12001, b"query\nother"]:
            self.query = bad
            self.assertEqual(self.run_transfer(), "invalid")
        self.query=b"x"
        for bad in ["http://127.0.0.2:8902/baidu", "http://127.0.0.1:8902/../baidu",
                    "http://127.0.0.1:8902/baidu?anything"]:
            self.cb=bad
            self.assertEqual(self.run_transfer(), "invalid")
        self.assertEqual(self.calls, [])

    def test_restart_during_command_discards_receipt(self):
        def invoke(argv, raw):
            self.engine["started"] = "2026-12-20T01:00:43Z"
            return self.invoke(argv, raw)
        self.assertEqual(self.run_transfer(invoke=invoke), "inactive")
        self.assertEqual(len(self.calls), 1)

    def test_owned_real_process_receives_exact_stdin_without_argument(self):
        child = """import sys
raw = sys.stdin.buffer.read(12001)
assert raw == b"state=owned&code=synthetic"
assert all(b"state=" not in arg.encode() for arg in sys.argv)
assert sys.argv[-1] == "http://127.0.0.1:8902/baidu/oauth"
sys.stdout.write("received\\n")
"""
        def invoke(argv, raw):
            self.assertEqual(argv[:4], ["exec", "--interactive", "--user", "10001:10001"])
            self.assertEqual(argv[4], self.selected["id"])
            return subprocess.run([sys.executable, "-IBS", "-c", child, *argv],
                                  input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  check=True, timeout=2).stdout
        self.assertEqual(self.run_transfer(invoke=invoke), "received")

    def test_subprocess_output_and_errors_not_forwarded(self):
        for raw, result in [(b"declined\n","declined"), (b"received\nextra","inactive"),
                            (b"token or query","inactive")]:
            self.assertEqual(self.run_transfer(invoke=lambda *args: raw), result)
        def timeout(*args):
            raise subprocess.TimeoutExpired("owned", 1)
        self.assertEqual(self.run_transfer(invoke=timeout), "inactive")

if __name__ == "__main__":
    unittest.main()
