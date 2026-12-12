#!/usr/bin/env python3
"""Verify the native FRP supplement against retained official archives."""

import argparse
import hashlib
import importlib.util
import io
import pathlib
import sys
import tarfile
from unittest.mock import patch

RECIPE = pathlib.Path(__file__).with_name("frp-native-supplement.py")
PINS = {
    "amd64": (
        "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
        "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89",
    ),
    "arm64": (
        "b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644",
        "07d0a010dc60ba759d857365307a89dce1df215c5cdddee92ce355140461bf18",
    ),
}
LICENSE = "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"
BASE = "usr/local/libexec/happy"
NOTICE = "usr/local/share/licenses/happy-frp"


class Output:
    def __init__(self):
        self.buffer = io.BytesIO()

    def isatty(self):
        return False


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def run(recipe, archive, arch, *flags):
    output, stderr = Output(), io.StringIO()
    with patch.object(sys, "stdout", output), patch.object(sys, "stderr", stderr):
        status = recipe.main(["--arch", arch, "--archive", str(archive), *flags])
    return status, output.buffer.getvalue(), stderr.getvalue()


def exercise(recipe, archive, arch):
    status, bundle, errors = run(recipe, archive, arch)
    assert status == 0 and not errors, errors
    with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:") as stream:
        entries = stream.getmembers()
        expected = [
            BASE, NOTICE, BASE + "/frpc", BASE + "/frpc.sha256",
            BASE + "/frps", BASE + "/frps.sha256", NOTICE + "/LICENSE",
        ]
        assert [e.name for e in entries] == expected
        for entry, mode in zip(entries, [0o755, 0o755, 0o755, 0o644, 0o755, 0o644, 0o644]):
            assert (entry.uid, entry.gid, entry.uname, entry.gname) == (0, 0, "root", "root")
            assert entry.mode == mode and entry.mtime == 0 and not entry.pax_headers
            if entry.name in {BASE, NOTICE}:
                assert entry.isdir()
            else:
                assert entry.isfile() and not entry.linkname
        for name, pin in zip(("frpc", "frps"), PINS[arch]):
            assert sha(stream.extractfile(BASE + "/" + name).read()) == pin
            assert stream.extractfile(BASE + "/" + name + ".sha256").read() == (pin + "\n").encode()
        assert sha(stream.extractfile(NOTICE + "/LICENSE").read()) == LICENSE
    print(f"{arch}: staged in memory, verified {len(entries)} root-owned entries, payload {sha(bundle)}")

    del stream, bundle
    status, payload, errors = run(recipe, archive, arch, "--client-only")
    assert status == 0 and not errors, errors
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as stream:
        expected = [BASE, NOTICE, BASE+"/frpc", BASE+"/frpc.sha256", NOTICE+"/LICENSE"]
        assert stream.getnames() == expected
        for entry, mode in zip(stream, [0o755,0o755,0o755,0o644,0o644]):
            assert (entry.uid,entry.gid,entry.mode) == (0,0,mode)
            assert entry.isdir() if entry.name in (BASE, NOTICE) else entry.isfile()
        assert sha(stream.extractfile(BASE+"/frpc").read()) == PINS[arch][0]
        assert stream.extractfile(BASE+"/frpc.sha256").read() == (PINS[arch][0]+"\n").encode()
        assert sha(stream.extractfile(NOTICE+"/LICENSE").read()) == LICENSE
    print(f"{arch}: verified client-only root-owned entries, payload {sha(payload)}")

    del stream, payload

    # Omitting the server from the payload must not omit its upstream pin.
    archive_sha, machine, client_sha, _ = recipe.PINS[arch]
    with patch.dict(recipe.PINS, {arch: (archive_sha, machine, client_sha, "0" * 64)}):
        rejected, empty, errors = run(recipe, archive, arch, "--client-only")
        assert rejected == 1 and not empty and errors

    other = "arm64" if arch == "amd64" else "amd64"
    for flags in [(), ("--client-only",)]:
        rejected, empty, errors = run(recipe, archive, other, *flags)
        assert rejected == 1 and not empty and errors
    # Mutated archive contents return nonzero without emitting any payload.
    raw = bytearray(archive.read_bytes())
    raw[len(raw) // 2] ^= 1
    with patch.object(recipe, "read_archive", return_value=bytes(raw)):
        for flags in [(), ("--client-only",)]:
            rejected, empty, errors = run(recipe, archive, arch, *flags)
            assert rejected == 1 and not empty and errors


def load_recipe():
    spec = importlib.util.spec_from_file_location("frp_native_supplement", RECIPE)
    assert spec is not None and spec.loader is not None
    recipe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(recipe)
    return recipe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arch in PINS:
        parser.add_argument("--" + arch, type=pathlib.Path, required=True)
    args = parser.parse_args()
    recipe = load_recipe()
    for arch in PINS:
        exercise(recipe, getattr(args, arch), arch)


if __name__ == "__main__":
    main()
