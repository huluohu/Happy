"""Isolated review and workflow contracts, no network, Go build or system service."""
from hashlib import sha256
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ci = runpy.run_path(str(HERE/"release-linux-https.py"))
release = ci["pair"]["downloads"]
fixture_source = runpy.run_path(str(HERE/"test-review-linux-https-pair.py"))
identity = fixture_source["IDENTITY"]


class Routing(unittest.TestCase):
    def test_plan(self):
        plan = release["https_plan"]
        selected = identity["version"] + "@" + identity["sourceCommit"]
        self.assertEqual(plan(identity, ""), "off")
        self.assertEqual(plan(identity, selected.replace("v1.", "v2.")), "off")
        self.assertEqual(plan(identity, selected), "on")
        for bad in ("on", selected[:-1], selected[:-1]+"f", selected+" "):
            with self.assertRaises(ValueError):
                plan(identity, bad)

    def test_secret_scope_and_downloads(self):
        workflows = HERE.parent/".github/workflows"
        main = (workflows/"release.yml").read_text()
        plan, jobs = main.split("\n  native:\n")
        review, tail = jobs.split("\n  https-review:\n")[1].split("\n  collect:\n")
        collect, writers = tail.split("\n  draft:\n")
        secret = "secrets.HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE"
        for job in (plan, collect):
            self.assertNotIn("environment:", job)
            self.assertIn("FALLBACK: ${{ " + secret + " != '' }}", job)
            self.assertEqual(job.count(secret), 1)
            self.assertIn("github.event_name == 'push' && ", job)
        self.assertNotIn(secret, writers)
        self.assertEqual(main.count(secret), 3)
        self.assertIn("environment: linux-https-review", review)
        self.assertIn("REVIEW_SIGNATURE: ${{ " + secret + " }}", review)
        self.assertNotIn("write", review)
        self.assertIn("needs.https-review.result == 'skipped'", collect)
        self.assertIn("needs.https-review.result == 'success'", collect)
        for job in (review, collect):
            for output in ("desktop_id", "https_id"):
                self.assertIn("artifact-ids: ${{ needs.native.outputs."+output+" }}", job)
        self.assertEqual(writers.count("HTTPS_CONTEXT: ${{ needs.collect.outputs.https_context }}"), 2)
        producer = (workflows/"release-candidate.yml").read_text()
        self.assertLess(producer.index("bin/packages/*.tar.gz"), producer.index("release-linux-https.py propose"))
        self.assertEqual(producer.count("if: inputs.https_pair && inputs.version != ''"), 3)
        self.assertNotIn(secret, producer)

    def test_reject_any_fallback(self):
        e = dict(REVIEW_KEY="ab"*32, REVIEW_FINGERPRINT=sha256(bytes.fromhex("ab"*32)).hexdigest())
        for fallback in ("true", "", "unexpected"):
            with self.assertRaises(ValueError):
                ci["authority"](dict(e, FALLBACK=fallback))
        self.assertEqual(ci["authority"](dict(e, FALLBACK="false"))[0], e["REVIEW_KEY"])
        with self.assertRaises(ValueError):
            ci["authority"](dict(e, FALLBACK="false", REVIEW_FINGERPRINT="e"*64))

    def test_proposal_observations_not_approval(self):
        fixtures = runpy.run_path(str(HERE/"test-linux-https-pair.py"))
        owned = fixtures["PairTest"]()
        owned.setUp()
        self.addCleanup(owned.doCleanups)
        pair = fixtures["pair"]
        expected = pair["identity"](fixtures["SELECT"])
        self.assertIsNone(pair["propose"](expected, owned.out))
        self.assertEqual(owned.calls, ["amd64", "arm64"]*2)
        self.assertFalse(pair["record"](owned.receipt)["release"])
        with self.assertRaises(ValueError):
            pair["propose"](expected, owned.out)

    def test_signed_same_run_with_independent_key(self):
        fixture = fixture_source["Review"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        raw = fixture.observe()
        # Disposable in-memory fixture. CI needs only Ubuntu OpenSSL 3.
        openssl = "/usr/bin/openssl"
        signer = subprocess.check_output([openssl, "genpkey", "-algorithm", "ED25519"])
        public = subprocess.check_output([openssl, "pkey", "-pubout", "-outform", "DER"], input=signer)[-32:]
        message = fixture.desktop.parent/"test-message"
        message.write_bytes(b"Happy/Linux/https-restart-pair-review/v1\x00"+sha256(raw).digest())
        sig = subprocess.check_output([openssl, "pkeyutl", "-sign", "-rawin", "-in", str(message),
                                       "-inkey", "/dev/stdin"], input=signer).hex()
        try:
            import cryptography  # noqa: F401
        except ImportError:
            pass
        else:
            ci["review"]["verify_review"](raw, public.hex(), sha256(public).hexdigest(), sig)
        with patch("subprocess.check_output", return_value=b"OpenSSL 1.1.1"), self.assertRaises(ValueError):
            ci["verify_signature"](raw, public.hex(), sha256(public).hexdigest(), sig)
        e = dict(DESKTOP="202", HTTPS_ID="303", REVIEW_KEY=public.hex(),
                 REVIEW_FINGERPRINT=sha256(public).hexdigest(), REVIEW_SIGNATURE=sig)
        directory = fixture.desktop.parent
        folder = directory/"https"
        fixture.folder.rename(folder)
        args = identity, fixture.desktop, folder, ("202", "303")
        # Supply the fixture's own clean identity and two unit templates.
        with patch.dict(release["https_observe"].__globals__, https_tools=lambda:fixture_source["review"]), \
             patch.dict(os.environ, GITHUB_RUN_ID="101", GITHUB_REPOSITORY="huluohu/Happy"):
            self.assertIsNone(release["https_collect"](*args, "", False))
            for bad in ("", "f"*64):
                with self.assertRaises(ValueError):
                    release["https_collect"](*args, bad, True)
            for change in (dict(REVIEW_SIGNATURE=""), dict(REVIEW_SIGNATURE="d"*128), dict(HTTPS_ID="888"),
                           dict(DESKTOP="777"), dict(REVIEW_FINGERPRINT="e"*64)):
                with self.assertRaises(ValueError):
                    ci["approve"](identity, directory, e | change)
            for repo, env in ((True, True), (True, False), (False, True), (False, False)):
                def attempt():
                    ci["authority"](dict(e, FALLBACK="true" if repo else "false"))
                    return ci["approve"](identity, directory,
                                         dict(e, REVIEW_SIGNATURE=sig if repo or env else ""))
                if repo or not env:
                    with self.assertRaises(ValueError):
                        attempt()
                else:
                    self.assertEqual(attempt(), sha256(raw).hexdigest())
            approved = ci["approve"](identity, directory, e)
            with self.assertRaises(ValueError):
                release["https_collect"](*args, approved, False)
            for attempt_number in ("1", "2"):
                with patch.dict(os.environ, GITHUB_RUN_ATTEMPT=attempt_number):
                    self.assertEqual(release["https_collect"](*args, approved, True), "202:303:"+approved)
            for change in (dict(GITHUB_RUN_ID="102"), dict(GITHUB_REPOSITORY="another/fork")):
                with patch.dict(os.environ, **change), self.assertRaises(ValueError):
                    release["https_collect"](*args, approved, True)
            with self.assertRaises(ValueError):
                release["https_collect"](identity, fixture.desktop, folder, ("202","304"), approved, True)


if __name__ == "__main__":
    unittest.main()
