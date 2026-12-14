#!/usr/bin/env python3
"""Reproduce an independently reviewed Happy DSM 7 SPK, unsigned."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load("native_packages", ROOT/"scripts"/"native-packages.py")
stage = load("synology_stage", HERE/"prepare-stage.py")
spk = stage.SPK


class PairInput(argparse.Action):
    """Each reviewed architecture, pin and destination has one source."""
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise argparse.ArgumentError(self, "provide this input only once")
        setattr(namespace, self.dest, values)


def build_web(*, paired=False):
    install = ["npm", "ci", "--ignore-scripts"]
    if paired:
        # Vite and the platform-specific Rollup binary are build inputs
        # even when the surrounding environment omits runtime extras.
        install.extend(["--include=dev", "--include=optional"])
    subprocess.run(install, cwd=ROOT/"web", stdout=sys.stderr, check=True)
    subprocess.run(["npm", "run", "build"], cwd=ROOT/"web", stdout=sys.stderr, check=True)


def build(args, *, paired_web_pin=None):
    spk.need(paired_web_pin is None or (args.binary is None and spk.valid(spk.DIGEST, paired_web_pin)),
             "expected an approved web input for paired source compilation")
    reviewed = spk.review_input(args.review, args.review_sha256)
    spk.need(reviewed["dsmArch"] == args.dsm_arch, "reviewed DSM target differs")
    out = args.output
    spk.need(out.is_absolute() and out.suffix == ".spk" and not os.path.lexists(out)
             and out.parent.resolve(strict=True) == out.parent and not out.parent.stat().st_mode & 0o022
             and not out.is_relative_to(ROOT), "new private absolute SPK path outside the checkout required")
    source = native.source_identity()
    spk.need((source["sourceCommit"], source["sourceTree"]) == (reviewed["revision"], reviewed["tree"]),
             "review does not cover this clean source tree")
    arch = reviewed["elfArch"]
    with tempfile.TemporaryDirectory(prefix=".happy-dsm-", dir=out.parent) as tmp:
        binary = Path(tmp)/"happy"
        if args.binary is None:
            if paired_web_pin is None:
                build_web()
            environment = {**os.environ, **native.target_environment("linux", arch)}
            if paired_web_pin is not None:
                # Same input observations as native builds, not extraction
                # from ELF. Keep this checkout exclusive until publication.
                spk.need(native.web_entry_snapshot(ROOT) == paired_web_pin, "unapproved paired web input")
                environment.update(GOCACHE=str(Path(tmp)/"go-cache"), GOENV="off", GOWORK="off", GOFLAGS="")
                environment.pop("GOCACHEPROG", None)
            subprocess.run(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                            "-ldflags", "-s -w", "-o", str(binary), "./cmd/happy"],
                           cwd=ROOT, env=environment, stdout=sys.stderr, check=True)
            if paired_web_pin is not None:
                spk.need(native.web_entry_snapshot(ROOT) == paired_web_pin, "web input changed during compilation")
        else:
            binary.write_bytes(spk.regular_at(args.binary, None, 64 << 20, 0o755))
        binary.chmod(0o755)
        spk.need(native.digest(binary) == reviewed["binarySHA256"], "product differs from approved bytes")
        native.build_metadata(binary, "linux", arch, source, "product")
        prepared = Path(tmp)/"prepared"
        stage.prepare(argparse.Namespace(
            binary=binary, binary_sha256=reviewed["binarySHA256"], icons=args.icons,
            version=reviewed["version"], minimum_dsm=reviewed["minimumDSM"], dsm_arch=args.dsm_arch,
            revision=reviewed["revision"], tree=reviewed["tree"], output=prepared,
            stage_readback=getattr(args, "stage_readback", False)))
        # Only the independently pinned input, never the locally generated
        # review.json, authorizes these exact hooks, metadata, icons and ELF.
        content = spk.read_stage(prepared/"stage", reviewed)
        spk.validate_stage(content, reviewed)
        spk.validate_payload(content["package.tgz"][1], reviewed)
        spk.need(native.source_identity() == source, "source changed during build")
        return spk.assemble(out, content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--stage-readback", action="store_true",
                        help="reproduce an independently reviewed seven-source DSM readback stage")
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--dsm-arch", required=True)
    parser.add_argument("--icons", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--binary", type=Path, help="reuse approved native ELF instead of rebuilding web and Go")
    try:
        digest = build(parser.parse_args())
    except (OSError, ValueError, EOFError, tarfile.TarError, RecursionError, zlib.error,
            subprocess.CalledProcessError) as error:
        parser.exit(1, f"reviewed DSM build refused: {error}\n")
    print(json.dumps({"status": "unsigned-spk-assembled-and-read-back", "sha256": digest, "signed": False,
                      "installationVerified": False, "runtimeVerified": False, "dsmCompatibilityVerified": False}))
