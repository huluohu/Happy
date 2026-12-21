"""Exercise ABI2 operator input assembly without running either reviewed product."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

MODULE = Path(__file__).with_name("build-native-forward-v2.py")
sha = lambda raw: hashlib.sha256(raw).hexdigest()


class TestForwardAssembly(unittest.TestCase):
    def setUp(self):
        self.ns = runpy.run_path(str(MODULE))
        self.main = self.ns["candidate"]
        self.dest = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.old = "a" * 64
        self.new = "b" * 64
        self.base = dict(format="happy-native-inventory-v1", predecessors=[], compatibilityFiles=[],
                         product=dict(sha256=self.new), helper=dict(sha256="e" * 64))
        self.manifest = dict(format="happy-native-linux-v2", adapterABI=2, cliProfile="happy-native-restart-v2",
                             releaseSequence=1, releaseId="old", arch="amd64", os="linux",
                             files=[dict(path="happy", sha256=self.old)])
        self.evidence = self.dest / "review.json"
        self.traces = self.dest / "traces"
        self.traces.mkdir()
        self.roster = ("old-state-reopen", "candidate-state-reopen",
                       "operator-config-and-user-files-preserved", "unresolved-jobs-refuse",
                       "mount-identity-refuse", "pre-start-recover-old", "after-run-deny-old-selection")
        self.proof = [dict(name=name, result="pass", traceSHA256=sha(name.encode())) for name in self.roster]
        for name in self.roster:
            (self.traces / (sha(name.encode()) + ".log")).write_bytes(name.encode())

    def call(self, *, document=None, pin=None, old_pin=None):
        self.manifest_pin = sha(json.dumps(self.manifest).encode())
        proof = dict(cases=self.proof, oldManifestSHA256=self.manifest_pin)
        if document is not None:
            proof.update(document)
        raw = json.dumps(proof).encode()
        self.evidence.write_bytes(raw)
        with tempfile.TemporaryDirectory(dir=self.dest) as stage:
            return self.main(self.base, self.manifest, self.evidence, sha(raw) if pin is None else pin,
                             self.traces, Path(stage), 2,
                             manifest_pin=self.manifest_pin if old_pin is None else old_pin)

    def test_preserves_unrelated_fresh_inventory_and_stages_exact_review_members(self):
        got = self.call()
        self.assertEqual(got["format"], "happy-native-forward-inventory-v2")
        self.assertEqual(got["predecessors"], [self.manifest])
        self.assertEqual(self.base["compatibilityFiles"], [])
        self.assertEqual(self.base["predecessors"], [])
        self.assertEqual(len(got["compatibilityFiles"]), 8)
        doc, *traces = got["compatibilityFiles"]
        self.assertEqual(doc["path"], "compatibility/" + self.old + "/" + self.new + ".json")
        self.assertEqual(doc["sha256"], sha(self.evidence.read_bytes()))
        self.assertEqual({row["sha256"] for row in traces}, {case["traceSHA256"] for case in self.proof})

    def test_refuses_relabelled_or_incomplete_trace_and_bad_pin(self):
        with self.assertRaises(ValueError):
            self.call(pin="0" * 64)
        with self.assertRaisesRegex(ValueError, "Reviewed evidence refers to a different predecessor"):
            self.call(old_pin="0" * 64)
        with self.assertRaises(ValueError):
            self.call(document=dict(cases=self.proof[:-1]))
        duplicate = dict(self.proof[0], traceSHA256=self.proof[1]["traceSHA256"])
        with self.assertRaises(ValueError):
            self.call(document=dict(cases=[duplicate, *self.proof[1:]]))
        (self.traces / (self.proof[0]["traceSHA256"] + ".log")).write_bytes(b"not the reviewed bytes")
        with self.assertRaises(ValueError):
            self.call()

    def test_does_not_treat_https_or_sequence_gap_as_plain_forward(self):
        self.manifest["format"] = "happy-native-linux-https-v2"
        with self.assertRaises(ValueError):
            self.call()
        self.manifest["format"] = "happy-native-linux-v2"
        self.manifest["releaseSequence"] = 2
        with self.assertRaises(ValueError):
            self.call()


if __name__ == "__main__":
    unittest.main()
