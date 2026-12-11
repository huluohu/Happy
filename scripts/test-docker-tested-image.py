"""Isolated Docker acceptance receipt test with a fake inspect operation."""
import json
from pathlib import Path
import stat
import tempfile
import unittest

from docker_tested_image import bind, capture, write_receipt

IMAGE = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
FIRST = "c" * 64
SECOND = "d" * 64
TAG = "happy-docker-check:amd64"


class TestedImage(unittest.TestCase):
    def observe(self):
        def inspect(command):
            self.assertEqual(command, ["docker", "image", "inspect", TAG])
            return json.dumps([{"Id": IMAGE, "Os": "linux", "Architecture": "amd64"}])
        return capture(inspect, TAG)

    def test_binds_first_and_recreated_identity(self):
        image, arch = self.observe()
        self.assertEqual(arch, "amd64")
        bind({"Id": FIRST, "Image": image}, FIRST, image)
        bind({"Id": SECOND, "Image": image}, SECOND, image, previous=FIRST)
        for row, current in (({"Id": SECOND, "Image": OTHER}, SECOND),
                             ({"Id": FIRST, "Image": image}, FIRST),
                             ({"Id": FIRST, "Image": image}, SECOND)):
            with self.subTest(row=row, current=current), self.assertRaises(ValueError):
                bind(row, current, image, previous=FIRST)

    def test_refuses_ambiguous_or_invalid_inspect(self):
        for rows in ([], [{}, {}], [{"Id": "sha256:a", "Os": "linux", "Architecture": "amd64"}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                capture(lambda _: json.dumps(rows), TAG)

    def test_receipt_is_private_and_never_replaces_existing(self):
        with tempfile.TemporaryDirectory() as top:
            receipt = Path(top) / "id"
            write_receipt(receipt, IMAGE)
            self.assertEqual(receipt.read_text(), IMAGE + "\n")
            self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                write_receipt(receipt, OTHER)
            self.assertEqual(receipt.read_text(), IMAGE + "\n")
            link = receipt.with_name("link")
            link.symlink_to(receipt)
            with self.assertRaises(FileExistsError):
                write_receipt(link, OTHER)
            self.assertEqual(receipt.read_text(), IMAGE + "\n")


if __name__ == "__main__":
    unittest.main()
