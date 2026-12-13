#!/usr/bin/env python3
"""Verify a reviewed native Docker pair before loading or write a service-only override. No Docker calls."""
import argparse
import json
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
check = runpy.run_path(str(ROOT / "scripts/verify-platform-cohort.py"))
pin = runpy.run_path(str(ROOT / "docker/local-image-pin.py"))
need = check["need"]
ARCHES = ("amd64", "arm64")


def inspect_file(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "not a single regular file")
    return pin["_identity"](info)


def require_untagged(path):
    # A Docker load must not replace a named local image. The cohort reader
    # checks OCI aliases against RepoTags; also reject legacy repositories.
    member_path = runpy.run_path(str(ROOT / "scripts/verify-nas-image.py"))["member_path"]
    with tarfile.open(path, mode="r:") as archive:
        names = set()
        for item in archive:
            need(len(names) < 10000, "too many Docker archive members")
            name = member_path(item.name)
            need(name not in names and (item.isdir() or (item.isreg() and not item.issparse())),
                 "unexpected Docker save member")
            names.add(name)
        manifest, = check["metadata"](archive, "manifest.json")
        need(manifest.get("RepoTags") in (None, []), "Docker save carries a tag")
        if "repositories" in names:
            need(check["metadata"](archive, "repositories") == {}, "legacy Docker tags")


def verified_pair(args, *, before_load=False):
    receipt = args.pair
    need(receipt.name == "docker-pair.json" and receipt.is_absolute()
         and receipt.resolve(strict=True) == receipt and receipt.is_file(), "invalid receipt")
    held = {}
    if before_load:
        for path in (receipt, *(receipt.with_name("happy-linux-" + arch + ".tar") for arch in ARCHES)):
            held[path] = inspect_file(path)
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
    images = {}
    for row in rows:
        arch = row["architecture"]
        name = "happy-linux-" + arch + ".tar"
        # The receipt may have been transported. Never open a producer-supplied
        # absolute path on this host. Read only fixed siblings of the pinned JSON.
        need(row["platform"] == "docker" and Path(row["path"]).name == name, "unexpected archive")
        local = dict(row, path=str(receipt.with_name(name)))
        proof = check["artifact"](local, args.revision, doc["tree"], binaries[arch], None,
                                  docker_source="https://github.com/" + args.repository)
        if before_load:
            require_untagged(receipt.with_name(name))
        images[arch] = dict(archive=name, archiveSHA256=row["sha256"], imageID=proof["imageID"])
    need(all(inspect_file(path) == stamp for path, stamp in held.items()), "pair changed during inspection")
    return images[args.arch]


def render(args):
    image = verified_pair(args)["imageID"]
    need(args.image == image, "image ID differs from selected archive configuration")
    return pin["service"](image, args.arch)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(option_string + " supplied twice")
        setattr(namespace, self.dest, value)


def check_service_pin(args):
    # Default to the service-only override. Only an explicitly selected
    # local install/upgrade project can identify its external volume.
    # Pin the original file on both sides of the potentially slow archive checks.
    path = args.check_output
    def snapshot():
        need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
             and not path.parent.stat().st_mode & 0o022, "unsafe pin directory")
        return pin["snapshot"](path)

    saved = snapshot()
    need(saved is not None and check["H"].fullmatch(args.archive_sha256), "missing pin or digest")
    selected = verified_pair(args, before_load=True)
    expected = pin["service"](selected["imageID"], args.arch)
    if args.installed_project is not None:
        project = args.installed_project
        mount = runpy.run_path(str(ROOT / "docker/verify-restore-mount.py"))
        volume = project + "_happy_data"
        need(re.fullmatch(mount["PROJECT"], project) and re.fullmatch(mount["VOLUME"], volume)
             and path.name == f"docker-compose.local-{project}.yml", "unexpected local project")
        expected = pin["content"](selected["imageID"], args.arch, volume)
    need(selected["archiveSHA256"] == args.archive_sha256 and selected["imageID"] == args.image
         and saved[1] == expected and snapshot() == saved, "service override differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pair", action=Once, type=Path, required=True, help="absolute path to docker-pair.json")
    parser.add_argument("--pair-sha256", action=Once, required=True, help="independently reviewed receipt SHA-256")
    parser.add_argument("--revision", action=Once, required=True, help="full release Git SHA")
    parser.add_argument("--repository", action=Once, required=True, help="GitHub owner/repository")
    parser.add_argument("--arch", action=Once, choices=ARCHES, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect-before-load", action="store_true",
                      help="verify both untagged archives and print the selected archive and expected ID only")
    mode.add_argument("--image", action=Once, help="full sha256:… config ID from local image inspect")
    dest = parser.add_mutually_exclusive_group()
    dest.add_argument("--output", action=Once, type=Path, help="new absolute override YAML path")
    dest.add_argument("--check-output", action=Once, type=Path,
                      help="only verify an existing private service override against both untagged archives "
                           "and --image; no Docker call, no writes, exit 0 on exact match")
    parser.add_argument("--archive-sha256", action=Once,
                        help="independently approved SHA-256 of the selected tar; required only with --check-output")
    parser.add_argument("--installed-project", action=Once, metavar="PROJECT",
                        help="only with --check-output: verify docker-compose.local-PROJECT.yml "
                             "from install-local or upgrade-local, including PROJECT_happy_data; "
                             "checks the file, not the running installation or volume")
    args = parser.parse_args()
    if args.installed_project is not None and args.check_output is None:
        parser.error("--installed-project requires --check-output")
    if (args.check_output is not None) != (args.archive_sha256 is not None):
        parser.error("supply --check-output and --archive-sha256 together")
    if args.inspect_before_load == (args.output is not None or args.check_output is not None):
        parser.error("choose --output or --check-output only with --image")
    try:
        if args.inspect_before_load:
            selected = verified_pair(args, before_load=True)
            print(json.dumps(dict(status="archive-verified-not-loaded", architecture=args.arch,
                                  revision=args.revision, **selected), sort_keys=True))
            return
        if args.check_output is not None:
            check_service_pin(args)
            return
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
        if args.inspect_before_load:
            parser.exit(1, "Refused: verify the approved pair, untagged archives, repository and revision.\n")
        if args.check_output is not None:
            parser.exit(1, "Refused: verify the approved pair, archive digest, image ID and private service override.\n")
        parser.exit(1, "Refused: verify the approved pair, repository, revision, local image ID and new output.\n")


if __name__ == "__main__":
    main()
