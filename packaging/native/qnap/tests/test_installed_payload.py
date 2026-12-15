"""Exercise Happy's real USTAR packer in memory, without vendor software."""
from contextlib import nullcontext
import gzip
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("builder", HERE/"build-qpkg.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def fixture(arch="x86_64", actor=False, mode=0o755):
    files = {"qpkg.cfg": b"control", "package_routines": b"routine",
             arch+"/bin/happy": b"owned happy executable",
             arch+"/share/source.json": b'{"fixture":true}\n',
             "shared/Happy.sh": b"owned hook",
             "shared/share/happy/THIRD_PARTY_NOTICES.md": b"owned notices"}
    if actor:
        files["shared/Happy-local-actor.sh"] = b"actor hook"
        files[arch+"/bin/happy-qnap-owned-start"] = b"owned actor helper"
    roster = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    dest = io.BytesIO()
    target = Path("owned.data.tar.gz")

    def output(path, mode, *, opener):
        if path != target or mode != "xb" or not callable(opener):
            raise AssertionError("expected an exclusive output file")
        return nullcontext(dest)

    def stat(path):
        if path.name == "happy":
            return SimpleNamespace(st_mode=mode)
        return SimpleNamespace(st_mode=0o644 if path.suffix in (".json", ".md") else 0o755)

    with patch.object(builder.qdk, "read_regular", side_effect=lambda p, *_: files[str(p)]), \
            patch.object(Path, "stat", stat), \
            patch.object(builder, "open", output, create=True):
        builder.pack_data(Path("."), roster, arch, target)
    return dest.getvalue(), roster


def inspect(data, roster):
    # Isolate only the independently tested wrapper and control checks.
    # The payload and the data reference intentionally agree in each case.
    header = (b"#!/bin/sh\nscript_len=00000\noffset=$(/usr/bin/expr $script_len + 1)\n"
              b"offset=$(/usr/bin/expr $offset + %d)\n/bin/sh qinstall.sh \nexit 1\n" % len(data))
    header = header.replace(b"00000", b"%05d" % len(header))
    trailer = b" "*40 + b"1234567890" + b" "*10 + b"Happy".ljust(20) + b"1.0".ljust(10) + b"QNAPQPKG  "
    controls = {"qpkg.cfg": b"control", "package_routines": b"routine", "qinstall.sh": b"guard"}
    with patch.object(builder, "verify_header"), patch.object(builder, "read_controls", return_value=controls):
        builder.verify(header+b"X"+data+trailer, data, b"guard", roster, "1.0")


class InstalledPayload(unittest.TestCase):
    def test_actual_packer_shapes(self):
        for arch in ("x86_64", "arm_64"):
            for actor in (False, True):
                with self.subTest(arch=arch, actor=actor):
                    inspect(*fixture(arch, actor))

    def test_matching_data_reference_cannot_authorize_wrong_mode(self):
        for mode in (0o644, 0o777):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "payload"):
                inspect(*fixture(mode=mode))

    def test_mismatched_bytes_or_extra_data_are_not_accepted(self):
        data, roster = fixture("arm_64", True)
        raw = gzip.decompress(data)
        for name in (b"owned happy executable", b"owned actor helper", b"owned notices",
                     b"owned hook", b"actor hook", b'{"fixture":true}'):
            self.assertEqual(raw.count(name), 1)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "payload"):
                inspect(gzip.compress(raw.replace(name, b"X"*len(name))), roster)
        for changed in (raw[:-512], raw+b"\0"*512, raw[:-1]+b"x", raw+raw):
            with self.assertRaisesRegex(ValueError, "payload"):
                inspect(gzip.compress(changed), roster)

    def test_noncanonical_install_layout(self):
        data, roster = fixture()
        raw = gzip.decompress(data)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member, target in (("./bin/happy", "./happy"), ("./bin", "./programs"),
                                   ("./share/source.json", "./source.json")):
                entry = archive.getmember(member)
                entry.name = target
                offset = entry.offset
                changed = raw[:offset]+entry.tobuf(tarfile.USTAR_FORMAT)+raw[offset+512:]
                with self.subTest(member=member), self.assertRaisesRegex(ValueError, "payload"):
                    inspect(gzip.compress(changed), roster)

    def test_partial_actor_or_mixed_target_roster(self):
        data, roster = fixture("arm_64", True)
        for key in ("shared/Happy-local-actor.sh", "arm_64/bin/happy-qnap-owned-start"):
            partial = dict(roster)
            partial.pop(key)
            with self.assertRaisesRegex(ValueError, "payload"):
                inspect(data, partial)
        roster["x86_64/bin/happy"] = roster["arm_64/bin/happy"]
        with self.assertRaisesRegex(ValueError, "payload"):
            inspect(data, roster)
