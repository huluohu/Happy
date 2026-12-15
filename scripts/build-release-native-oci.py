#!/usr/bin/env python3
"""Validate an exact same-run pair of native products before assembling Docker."""
import contextlib
import argparse
import subprocess
import sys
import tempfile
import os
from pathlib import Path
import runpy
import stat

ROOT = Path(__file__).resolve().parents[1]
PRODUCER = runpy.run_path(str(ROOT / "scripts/prepare-docker-native-evidence.py"))
NATIVE = runpy.run_path(str(ROOT / "scripts/native-packages.py"))
LOCAL = runpy.run_path(str(ROOT / "scripts/build-docker-native.py"))
DESKTOP = runpy.run_path(str(ROOT / "scripts/release-downloads.py"))
ARCHES = PRODUCER["ARCHES"]
need = PRODUCER["need"]


def closed_directory(directory, names=None):
    info = directory.lstat()
    need(directory.is_absolute() and directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
         "Expected a separately owned native release transfer directory")
    if names is not None:
        need(set(os.listdir(directory)) == names, "Unexpected native release transfer roster")
    return PRODUCER["stat_key"](info)


@contextlib.contextmanager
def verified_inputs(tag, desktop_dir, evidence_dir, scratch, seal):
    # The seal must be the same-run producer output, not a value in either artifact.
    need(PRODUCER["pin"](seal), "Expected independent native input seal")
    DESKTOP["numeric"](tag)
    source = NATIVE["source_identity"](ROOT)
    identity = dict(version=tag, sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"])
    roles = {"docker-native-inputs.json", *(arch + "-product.json" for arch in ARCHES)}
    archives = DESKTOP["linux_names"](tag) | {"SHA256SUMS"}
    previous = {path: closed_directory(path, names) for path, names in
                ((desktop_dir, archives | {"desktop.json"}), (evidence_dir, roles))}
    metadata = {}

    def read(path):
        raw, metadata[path] = PRODUCER["read"](path, 64 << 10)
        return raw

    raw = read(evidence_dir/"docker-native-inputs.json")
    need(PRODUCER["sha"](raw) == seal, "Detached native input seal differs")
    doc = NATIVE["parse_closed_json"](raw)
    desktop_raw = read(desktop_dir/"desktop.json")
    desktop = NATIVE["parse_closed_json"](desktop_raw)
    expected = PRODUCER["descriptor"](identity, source["sourceDateEpoch"], desktop_raw, desktop,
                                       archives, doc["products"])
    need(raw == PRODUCER["encode"](expected), "Detached source, desktop or epoch differs")
    DESKTOP["check_desktop_checksums"](tag, desktop["files"])
    digest_text = read(desktop_dir/"SHA256SUMS")
    need(PRODUCER["sha"](digest_text) == desktop["files"]["SHA256SUMS"], "Desktop checksums changed")
    products = doc["products"]
    web = doc["webDistSHA256"]
    pins = ",".join(products[arch]["recordSHA256"] for arch in ARCHES)
    package_pins = ",".join(products[arch]["archiveSHA256"] for arch in ARCHES)
    with contextlib.ExitStack() as scope:
        transfer, source_paths = LOCAL["portable_transfer"](scope, tag, source, pins, package_pins,
                                                            detached_inputs=(desktop_dir,evidence_dir,scratch))
        result = {}
        for arch in ARCHES:
            product = transfer.product(arch, offline_metadata=True)
            need(product["sha256"] == products[arch]["elfSHA256"]
                 and Path(product["path"]).stat().st_size == products[arch]["elfBytes"],
                 "Native product differs from detached proof")
            result[arch] = product
        need(transfer.web_pins == {web}, "Native builds differ from the approved frontend")

        def check():
            source_paths()
            transfer.check()
            need(NATIVE["source_identity"](ROOT) == source
                 and all(closed_directory(directory) == state for directory, state in previous.items())
                 and all(PRODUCER["observed"](path) == state for path, state in metadata.items()),
                 "Release transfer changed or source moved")

        check()
        yield source, result, check
        check()


HUB = runpy.run_path(str(ROOT / "scripts/docker-hub.py"))


def prepare(tag, desktop_dir, evidence_dir, seal, runner_temp):
    env = dict(os.environ)
    env.update(VERSION=tag)
    need(env.get("PUBLISH") == "false", "Preparation cannot publish an image")
    HUB["validate"](env)
    closed_directory(runner_temp)
    output = runner_temp/"happy.oci.tar"
    need(not os.path.lexists(output), "A prepared OCI archive already exists")
    with tempfile.TemporaryDirectory(prefix="happy-native-oci-", dir=runner_temp) as tmp:
        work = Path(tmp)
        scratch = work/"scratch"
        scratch.mkdir(mode=0o700)
        archive = work/"happy.oci.tar"
        with verified_inputs(tag, desktop_dir, evidence_dir, scratch, seal) as (source, products, check):
            need(source["sourceCommit"] == env.get("GITHUB_SHA"), "Not this run's source")
            expected = {arch: products[arch]["sha256"] for arch in ARCHES}
            with tempfile.TemporaryFile(dir=scratch) as context:
                LOCAL["write_cohort_context"](ROOT, source["sourceCommit"], products, context,
                                              source_epoch=source["sourceDateEpoch"])
                check()
                command = ["docker", "buildx", "build", "--builder", "happy-oci", "--file", "Dockerfile",
                           "--platform", "linux/amd64,linux/arm64", "--provenance=false", "--sbom=false",
                           "--label", "org.opencontainers.image.source=https://github.com/"+env["GITHUB_REPOSITORY"],
                           "--label", "org.opencontainers.image.revision="+source["sourceCommit"],
                           "--label", "org.opencontainers.image.version="+tag,
                           "--build-arg", "SOURCE_DATE_EPOCH="+str(source["sourceDateEpoch"]),
                           "--build-arg", "HAPPY_PRODUCT_STAGE=native-product",
                           "--build-arg", "HAPPY_NATIVE_AMD64_SHA256="+expected["amd64"],
                           "--build-arg", "HAPPY_NATIVE_ARM64_SHA256="+expected["arm64"],
                           # SOURCE_DATE_EPOCH alone does not normalize files written by RUN.
                           "--output", "type=oci,rewrite-timestamp=true,dest="+str(archive), "-"]
                subprocess.run(command, stdin=context, cwd=ROOT, check=True)
            checked = PRODUCER["observed"](archive)
            digest, _ = HUB["verify"](archive, env, expected_products=expected)
            need(PRODUCER["observed"](archive) == checked, "Prepared OCI archive changed")
        os.link(archive, output, follow_symlinks=False)
        need(os.path.samestat(archive.lstat(), output.lstat()), "Unexpected prepared OCI destination")
    # The temporary link is gone; re-confirm a single-link output while allowing the link ctime change.
    need(PRODUCER["observed"](output)[:5] == checked[:5], "Prepared OCI output changed after staging")
    return digest, ":".join(expected[arch] for arch in ARCHES)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True)
    parser.add_argument("--desktop", required=True, type=Path)
    parser.add_argument("--detached", required=True, type=Path)
    parser.add_argument("--seal", required=True)
    args = parser.parse_args()
    try:
        digest, products = prepare(args.version, args.desktop, args.detached, args.seal, Path(os.environ["RUNNER_TEMP"]))
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("digest="+digest, "products_sha256="+products, sep="\n", file=output)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        sys.exit("The exact native OCI pair could not be prepared")


if __name__ == "__main__":
    main()
