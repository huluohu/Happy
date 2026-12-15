#!/usr/bin/env python3
"""Offline cross-check for ONE reviewed Buildx/BuildKit pair, not a publish action.

--verified-digest comes from the successful docker-hub.py verify step, never
from --metadata. --trusted-buildkit-image must come from independent review of
the official multi-platform image, not the observed builder or its version.
Keep only the following projection of the one Buildx ls --format=json record:
{Name,Driver,Nodes:[.Nodes[]|{Name,Status,Version,DriverOpts:{image:.DriverOpts.image}}]}.
Supply original buildx version stdout, --metadata-file and raw builder index.
No signature, tool attestation, reproducibility or release permission is issued.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile

hub = runpy.run_path(str(Path(__file__).with_name("docker-hub.py")))
need, sha = hub["need"], hub["sha"]
LIMIT = 4 << 20
BUILDX_REV = "334b63fe2bb0f0e89a8fd067704a0d113f57ec25"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        need(len(pairs) == len(obj), "duplicate key")
        return obj

    def invalid(_):
        raise ValueError("invalid number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "invalid record")
        raw = f.read(LIMIT + 1)
        need(0 < len(raw) <= LIMIT, "record size")
        return raw


def platform_pair(index, *, builder=False):
    kind = index["mediaType"]
    media = {hub["INDEX"]: hub["MANIFEST"]}
    if builder:
        media[DOCKER_LIST] = DOCKER_MANIFEST
    rows = index["manifests"]
    need(type(index["schemaVersion"]) is int and index["schemaVersion"] == 2 and kind in media
         and isinstance(rows, list) and (builder or len(rows) == 2), "index shape")
    platforms = {}
    for row in rows:
        p = row["platform"]
        arch = p["architecture"]
        if builder and (p["os"] != "linux" or arch not in ("amd64", "arm64")):
            continue  # official builder indexes can also list other systems and attestations
        need(p["os"] == "linux" and arch in ("amd64", "arm64") and arch not in platforms
             and ("variant" not in p or (arch == "arm64" and p["variant"] == "v8"))
             and row["mediaType"] == media[kind] and hub["DIGEST"].fullmatch(row["digest"])
             and type(row["size"]) is int and 0 < row["size"] <= LIMIT, "platform descriptor")
        platforms[arch] = row["digest"]
    need(len(set(platforms.values())) == 2, "platform pair")


def tools(args):
    version = read(args.buildx_version).decode("ascii")
    match = re.fullmatch(r"github\.com/docker/buildx v0\.39\.1 ([a-f0-9]{7,40})\n?", version)
    need(match and BUILDX_REV.startswith(match[1]), "Buildx version")
    raw = read(args.buildkit_index)
    pin = args.trusted_buildkit_image
    need(pin == "docker.io/moby/buildkit@" + sha(raw) and sha(raw) != args.verified_digest,
         "unconfirmed builder image")
    platform_pair(decode(raw), builder=True)
    need(decode(read(args.builder)) == {
        "Name": "happy-oci", "Driver": "docker-container",
        "Nodes": [{"Name": "happy-oci0", "Status": "running", "Version": "v0.35.1", "DriverOpts": {"image": pin}}],
    }, "unexpected builder")


def archive_index(path, digest):
    # Do not derive a second witness from Buildx metadata. Re-bind the
    # verifier's digest to the actual inner index and its referenced bytes.
    need(path.is_file() and not path.is_symlink(), "archive required")
    with tarfile.open(path, "r:") as archive:
        members = {}
        for member in archive:
            need(member.name not in members and len(members) < 4096, "ambiguous archive")
            members[member.name] = member

        def small(name):
            item = members[name]
            need(item.isreg() and 0 < item.size <= LIMIT, "invalid record")
            return archive.extractfile(item).read()

        def blob(row):
            need(hub["DIGEST"].fullmatch(row["digest"]), "bad digest")
            name = "blobs/sha256/" + row["digest"][7:]
            entry = members[name]
            need(entry.isreg() and type(row["size"]) is int and entry.size == row["size"]
                 and 0 < entry.size <= 768 << 20, "invalid blob")
            return name

        outer = decode(small("index.json"))
        need(type(outer["schemaVersion"]) is int and outer["schemaVersion"] == 2
             and isinstance(outer["manifests"], list), "invalid archive layout")
        [desc] = outer["manifests"]
        need(desc["mediaType"] == hub["INDEX"] and desc["digest"] == digest, "selected index")
        raw = small(blob(desc))
        need(sha(raw) == digest, "changed index")
        index = decode(raw)
        platform_pair(index)
        seen = set()
        for row in index["manifests"]:
            data = small(blob(row))
            need(sha(data) == row["digest"], "changed platform")
            manifest = decode(data)
            for ref in [manifest["config"], *manifest["layers"]]:
                name = blob(ref)
                if name not in seen:
                    with archive.extractfile(name) as stream:
                        need("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == ref["digest"],
                             "changed content")
                    seen.add(name)
        return len(raw)


def check(args):
    tools(args)
    verified = args.verified_digest
    need(hub["DIGEST"].fullmatch(verified), "verified digest missing")
    metadata = decode(read(args.metadata))
    # BuildKit v0.35.1 exporter/oci/export.go emits both keys unconditionally;
    # Buildx v0.39.1 decodeExporterResponse emits the descriptor as an object.
    desc = metadata["containerimage.descriptor"]
    need(re.fullmatch(r"happy-oci/happy-oci0/[a-z0-9]{1,128}", metadata["buildx.build.ref"])
         and "image.name" not in metadata and isinstance(desc, dict)
         and desc.keys() <= {"mediaType", "size", "digest", "annotations"}
         and isinstance(desc.get("annotations", {}), dict)
         and all(isinstance(value, str) for value in desc.get("annotations", {}).values())
         and desc["mediaType"] == hub["INDEX"] and type(desc["size"]) is int
         and metadata["containerimage.digest"] == desc["digest"] == verified
         and desc["size"] == archive_index(args.archive, verified), "metadata mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("archive", "metadata", "buildx-version", "builder", "buildkit-index"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--trusted-buildkit-image", required=True)
    parser.add_argument("--verified-digest", required=True)
    try:
        check(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, EOFError, tarfile.TarError):
        sys.exit("Handoff evidence not confirmed.")
    print("Handoff evidence matches; no publication authorized.")


if __name__ == "__main__":
    main()
