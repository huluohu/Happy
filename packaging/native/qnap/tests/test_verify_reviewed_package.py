"""Read back real QDK output with inert reviewed inputs; never run an installer."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from test_build_qpkg import builder
from test_prepare_qdk_project import ProjectFixture, digest

HERE = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.environ.get("HAPPY_QDK_TEST_DEB"), "use the pinned official QDK 2.5.4")
class ReviewedTransport(unittest.TestCase):
    def test_real_single_qpkg_each_reviewed_profile_before_any_release(self):
        for target, machine, profile in (("x86_64", 62, "ordinary"), ("arm_64", 183, "local-actor")):
            with self.subTest(target=target, profile=profile):
                f = ProjectFixture()
                f.setUp()
                self.addCleanup(f.doCleanups)
                f.elf(machine)
                if profile == "local-actor":
                    f.put(builder.qdk.ACTOR_HOOK, (HERE/"Happy.sh").read_bytes())
                    f.put(builder.qdk.ACTOR_HELPER, (f.stage/"happy").read_bytes()+b"actor")
                    files = {p.name:digest(p.read_bytes()) for p in f.stage.iterdir()}
                    review_pin = f.pin(target, format=builder.qdk.ACTOR_FORMAT, files=files)
                else:
                    review_pin = f.pin(target)
                received = f.root/"received"
                received.mkdir(mode=0o700)
                package = received/"Happy.qpkg"
                package_pin = builder.build(argparse.Namespace(input=f.stage, review=f.review,
                    review_sha256=review_pin, qdk_deb=Path(os.environ["HAPPY_QDK_TEST_DEB"]),
                    qdk_arch=target, output=package))
                original = f.review.read_bytes()
                review = received/"review.json"
                review.write_bytes(original)
                data = package.read_bytes()

                def call(overrides=None, *, allowed=False, extras=()):
                    options = {"--directory":str(received), "--package-name":package.name,
                               "--sha256":package_pin, "--review-sha256":review_pin,
                               "--arch":target, "--expected-profile":profile}
                    options.update(overrides or {})
                    command = [sys.executable, "-IBS", str(HERE/"verify-reviewed-package.py")]
                    command += [part for item in options.items() for part in item]
                    before = {p.name:digest(p.read_bytes()) for p in received.iterdir() if not p.is_symlink()}
                    got = subprocess.run(command+list(extras), capture_output=True, timeout=20)
                    self.assertEqual({p.name:digest(p.read_bytes()) for p in received.iterdir() if not p.is_symlink()},
                                     before, "the receiver must not modify inputs")
                    if not allowed:
                        self.assertNotEqual(got.returncode, 0, got.stdout)
                        self.assertEqual(got.stdout, b"")
                        return
                    self.assertEqual(got.returncode, 0, got.stderr)
                    value = json.loads(got.stdout)
                    self.assertEqual(value["status"], "unsigned_reviewed_qpkg_content_only")
                    self.assertEqual((value["profile"], value["qdkArch"], value["sha256"],
                                      value["reviewSHA256"]), (profile, target, package_pin, review_pin))
                    self.assertTrue(value["freshOnly"])
                    self.assertFalse(any(value[key] for key in (
                        "signatureVerified", "installed", "runtimeVerified", "releaseApproved")))
                    approved = json.loads(original)
                    self.assertEqual((value["source"], value["tree"], value["reviewedFiles"]),
                                     (approved["revision"], approved["tree"], approved["files"]))
                    self.assertEqual(value["happySHA256"], digest((f.stage/"happy").read_bytes()))

                call(allowed=True)
                call({"--expected-profile":"ordinary" if profile == "local-actor" else "local-actor"})
                call({"--arch":"x86_64" if target == "arm_64" else "arm_64"})
                call({"--sha256":"1"*64})
                call({"--review-sha256":"2"*64})
                call(extras=("--expected-profile", profile))
                for mismatch in ("notice", "launcher", "routines", "product", "source", "minimum"):
                    changed = json.loads(original)
                    key = {"notice":"THIRD_PARTY_NOTICES.md", "launcher":"Happy.sh",
                           "routines":"package_routines", "product":"happy"}.get(mismatch)
                    if key:
                        changed["files"][key] = "3"*64
                    elif mismatch == "source":
                        changed["revision"] = "4"*40
                    else:
                        changed["minimumQTS"] = "6.0.0"
                    raw = json.dumps(changed).encode()
                    review.write_bytes(raw)
                    call({"--review-sha256":digest(raw)})
                review.write_bytes(original)
                package.write_bytes(data[:-1]+bytes([data[-1] ^ 1]))
                call({"--sha256":digest(package.read_bytes())})
                package.write_bytes(data)
                review.rename(f.root/"held.json")
                review.symlink_to(f.root/"held.json")
                call()
