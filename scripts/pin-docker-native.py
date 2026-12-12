#!/usr/bin/env python3
"""Verify a reviewed native Docker pair and write a service-only override. No Docker calls."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
check = runpy.run_path(str(ROOT / "scripts/verify-platform-cohort.py"))
pin = runpy.run_path(str(ROOT / "docker/local-image-pin.py"))
need = check["need"]
ARCHES = ("amd64", "arm64")


def render(args):
    receipt = args.pair
    need(receipt.name == "docker-pair.json" and receipt.is_absolute()
         and receipt.resolve(strict=True) == receipt and receipt.is_file(), "invalid receipt")
    with receipt.open("rb") as stream:
        raw = stream.read((64 << 10) + 1)
    need(0 < len(raw) <= 64 << 10 and sha256(raw).hexdigest() == args.pair_sha256, "pair pin differs")
    doc = check["obj"](raw)
    need(set(doc) == {"source", "tree", "artifacts", "binaries"} and check["REV"].fullmatch(args.revision)
         and args.revision == doc["source"] and check["REV"].fullmatch(doc["tree"])
         and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", args.repository),
         "unexpected release")
    rows, binaries = doc["artifacts"], doc["binaries"]
    need(type(binaries) is dict and set(binaries) == set(ARCHES)
         and all(check["H"].fullmatch(value) for value in binaries.values())
         and len(set(binaries.values())) == 2 and type(rows) is list and len(rows) == 2
         and {r["architecture"] for r in rows} == set(ARCHES), "invalid architecture pair")
    ids = {}
    for row in rows:
        arch = row["architecture"]
        name = "happy-linux-" + arch + ".tar"
        # The receipt may have been transported. Never open a producer-supplied
        # absolute path on this host. Read only fixed siblings of the pinned JSON.
        need(row["platform"] == "docker" and Path(row["path"]).name == name, "unexpected archive")
        local = dict(row, path=str(receipt.with_name(name)))
        proof = check["artifact"](local, args.revision, doc["tree"], binaries[arch], None,
                                  docker_source="https://github.com/" + args.repository)
        ids[arch] = proof["imageID"]
    need(args.image == ids[args.arch], "image ID differs from selected archive configuration")
    return pin["service"](ids[args.arch], args.arch)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pair", type=Path, required=True, help="absolute path to docker-pair.json")
    parser.add_argument("--pair-sha256", required=True, help="independently reviewed receipt SHA-256")
    parser.add_argument("--revision", required=True, help="full release Git SHA")
    parser.add_argument("--repository", required=True, help="GitHub owner/repository")
    parser.add_argument("--arch", choices=ARCHES, required=True)
    parser.add_argument("--image", required=True, help="full sha256:… config ID from local image inspect")
    parser.add_argument("--output", type=Path, required=True, help="new absolute override YAML path")
    args = parser.parse_args()
    try:
        target = args.output
        need(target.is_absolute() and target.parent.resolve(strict=True) == target.parent
             and not target.parent.stat().st_mode & 0o022 and not os.path.lexists(target), "unsafe output")
        content = render(args)
        with tempfile.TemporaryDirectory(dir=target.parent) as work:
            stage = Path(work) / "pin"
            with stage.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(content)
            need(stage.read_bytes() == content, "override changed")
            os.link(stage, target, follow_symlinks=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, EOFError, RecursionError,
            tarfile.TarError, zlib.error):
        parser.exit(1, "Refused: verify the approved pair, repository, revision, local image ID and new output.\n")


if __name__ == "__main__":
    main()
