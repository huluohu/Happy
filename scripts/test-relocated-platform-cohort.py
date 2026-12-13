"""Read-only integration of independently approved, relocated candidate artifacts."""

import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

# The established fixture generates unsigned synthetic SPKs and Docker layers.
# It models unavailable vendor tool and package checks; this is candidate
# assembly and independent readback, not signed platform release verification.
fixtures = runpy.run_path(str(Path(__file__).with_name("test-join-platform-cohort.py")))


class RelocatedPlatforms(unittest.TestCase):
    def setUp(self):
        fixture = fixtures["ReceivedDSM"]()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture, self.a = fixture.fixture, fixture.a
        self.join, self.check = fixture.join, fixture.check

    def test_separate_private_handoffs_form_one_six_platform_cohort(self):
        # Each archive must have its own private approved trio. No producer
        # pathname is usable on this verification host.
        docker_root = self.fixture.docker_delivery()
        received_docker = docker_root.with_name("received-docker")
        docker_root.rename(received_docker)
        self.a.docker = received_docker / "docker-pair.json"
        self.fixture.received_pair()
        _, apk = self.fixture.received_apks()

        verify = self.check["verify_candidate"]
        pins = dict(
            dsm_pin=self.a.dsm_pair_sha256,
            qnap_pin=self.a.qnap_pair_sha256,
            openwrt=apk,
            docker=(self.a.docker_pair_sha256, self.a.docker_repository[0]),
        )
        resolve = Path.resolve

        def local_only(path, *args, **kwargs):
            self.assertNotIn("absent-producer", path.parts)
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", local_only):
            self.join(self.a)
            raw = self.a.output.read_bytes()
            self.assertNotIn(b"absent-producer", raw)
            candidate = json.loads(raw)
            rows = verify(candidate, None, **pins)
            self.assertEqual(len(rows), 11)
            self.assertEqual(
                {row["platform"] for row in rows},
                {"linux", "docker", "openwrt", "dsm", "qnap", "fnos"},
            )
            # Independent approvals are not interchangeable or optional.
            for absent in pins:
                with self.subTest(absent=absent), self.assertRaises(ValueError):
                    verify(candidate, None, **{k: v for k, v in pins.items() if k != absent})


if __name__ == "__main__":
    unittest.main()
