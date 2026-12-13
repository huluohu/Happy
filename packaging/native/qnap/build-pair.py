#!/usr/bin/env python3
"""Build two independently reviewed unsigned fresh-only native QPKGs on Linux amd64."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
prepare = runpy.run_path(str(HERE/"prepare-native-pair.py"))
native = prepare["native"]
builder = prepare["load"]("builder", HERE/"build-qpkg.py")
qdk, need = builder.qdk, builder.need
check = runpy.run_path(str(prepare["ROOT"]/"scripts/verify-platform-cohort.py"))


def build(args):
    output, reviews = args.output, args.review_dir
    qdk.output_path(output)
    need(reviews.is_absolute() and reviews.resolve(strict=True) == reviews and
         not output.is_relative_to(reviews) and not output.is_relative_to(prepare["ROOT"]),
         "separate absolute review and output directories required")
    projects = getattr(args, "prepared_projects", None)
    if projects is not None:
        need(projects.is_absolute() and projects.resolve(strict=True) == projects
             and not output.is_relative_to(projects),
             "separate absolute QDK projects and output directories required")
    native.package_request([args.native_version])
    source = native.source_identity()
    revision, tree = source["sourceCommit"], source["sourceTree"]
    common, inputs, hashes = None, {}, {}
    for target, arch in prepare["TARGETS"].items():
        base = reviews/target
        request = argparse.Namespace(input=base/"input" if projects is None else None,
                                     prepared_project=None if projects is None else projects/target,
                                     project_pin=getattr(args, target+"_project_sha256", None),
                                     review=base/"review.json",
                                     review_sha256=getattr(args, target), qdk_arch=target, qdk_deb=args.qdk_deb)
        review = qdk.review(request.review, request.review_sha256)
        need((review["revision"],review["tree"],review["qdkArch"]) == (revision,tree,target),
             "review source or architecture differs")
        shared = {k:v for k,v in review["files"].items() if k not in ("happy",qdk.ACTOR_HELPER)}
        profile = (review["version"],review["minimumQTS"],review["format"],shared)
        need(common is None or common == profile, "package versions, profiles or shared files differ")
        common = profile
        product = native.verified_program(prepare["ROOT"], args.native_version, arch, "product", source)
        need(product["sha256"] == review["files"]["happy"], "review differs from native product")
        # Check both complete rosters before qbuild. The single-package builder
        # repeats each approved snapshot check immediately before use.
        actor = review["format"] == qdk.ACTOR_FORMAT
        if projects is None and not actor:
            qdk.approved_inputs(request.input, review)
        else:
            with tempfile.TemporaryDirectory(prefix=".qnap-project-", dir=output.parent) as tmp:
                project, _, _ = builder.stage_project(request.input, request.prepared_project, review, Path(tmp),
                                                      project_pin=request.project_pin)
                if actor:
                    # A reviewed ELF can still be a stale or fixture launcher.
                    # Inspect the private reviewed copy, never invoke it.
                    prepare["verify_helper"](project/target/"bin"/qdk.ACTOR_HELPER, arch, source,
                                             native.read_go_metadata, review["files"][qdk.ACTOR_HELPER])
        inputs[arch] = request
        hashes[arch] = product["sha256"]
    need(native.source_identity() == source, "source changed before QDK build")
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    with tempfile.TemporaryDirectory(prefix=".qnap-pair-", dir=output.parent) as tmp:
        stage = Path(tmp)/"pair"
        stage.mkdir(mode=0o700)
        rows, proof = [], []
        for arch, request in inputs.items():
            name = f"Happy_{common[0]}_{request.qdk_arch}.qpkg"
            request.output = stage/name
            pin = builder.build(request)
            row = dict(platform="qnap", architecture=arch, qdkFormat="native-fresh-pair-v1",
                       path=str(request.output), sha256=pin)
            proof.append(check["artifact"](row, revision, tree, hashes[arch], None))
            row["path"] = str(output/name)
            rows.append(row)
        check["qdk_pair"](proof)
        need(native.source_identity() == source, "source changed during QDK build")
        receipt = stage/"qnap-pair.json"
        receipt.write_bytes(native.json_bytes(dict(source=revision, tree=tree, binaries=hashes, artifacts=rows)))
        receipt.chmod(0o600)
        for row in rows:
            need(check["sha"](stage/Path(row["path"]).name) == row["sha256"], "package changed before publication")
        # One publication; never replace a competing output, even an empty directory.
        if rename(-100, os.fsencode(stage), -100, os.fsencode(output), 1) != 0:
            raise OSError(ctypes.get_errno(), "QNAP pair requires renameat2(RENAME_NOREPLACE)")


class StoreOnce(argparse.Action):
    """A second option must not replace a reviewed input or destination."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(option_string+" supplied more than once")
        setattr(namespace, self.dest, values)


def verify_received(args):
    binaries = {"amd64":args.amd64_sha256, "arm64":args.arm64_sha256}
    need(all(check["REV"].fullmatch(v) for v in (args.revision, args.tree))
         and all(check["H"].fullmatch(v) for v in binaries.values())
         and binaries["amd64"] != binaries["arm64"], "invalid independent source or native pins")
    source = dict(source=args.revision, tree=args.tree, binaries=binaries)
    rows, proof, _ = check["received_qnap"](args.pair, args.receipt_sha256, source, verify=True)
    check["qdk_pair"](proof)
    need(len(proof) == 2 and all(r["qpkgVersion"] == args.version and r["minimumQTS"] == args.minimum_qts
                                 for r in proof), "unexpected version or minimum firmware")
    return dict(status="unsigned-pair-content-only", **source, receiptSHA256=args.receipt_sha256,
                qpkgVersion=args.version, minimumQTS=args.minimum_qts,
                packagesSHA256={r["architecture"]:r["sha256"] for r in rows},
                signatureVerified=False, installed=False, runtimeVerified=False, releaseApproved=False)


def parse(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--verify":
        parser = argparse.ArgumentParser(prog=sys.argv[0]+" --verify", allow_abbrev=False,
                                         description="Read back a transferred unsigned pair. No build or signing.")
        parser.add_argument("--pair", type=Path, required=True, action=StoreOnce)
        for name in ("receipt-sha256", "revision", "tree", "amd64-sha256", "arm64-sha256", "version", "minimum-qts"):
            parser.add_argument("--"+name, required=True, action=StoreOnce)
        return parser.parse_args(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="For offline receipt verification use --verify --help.")
    parser.add_argument("--native-version", required=True, action=StoreOnce)
    for target in prepare["TARGETS"]:
        parser.add_argument("--"+target+"-review-sha256", dest=target, required=True, action=StoreOnce)
    for name in ("review-dir","qdk-deb","output"):
        parser.add_argument("--"+name, type=Path, required=True, action=StoreOnce)
    parser.add_argument("--prepared-projects", type=Path, action=StoreOnce,
                        help="read archived x86_64/ and arm_64/ projects instead of flat review inputs")
    for target in prepare["TARGETS"]:
        parser.add_argument("--"+target+"-project-sha256", action=StoreOnce,
                            help="both original preparation report projectSHA256 pins, only with --prepared-projects")
    args = parser.parse_args(argv)
    pins = [getattr(args, target+"_project_sha256", None) for target in prepare["TARGETS"]]
    if any(pin is not None for pin in pins) and (
            args.prepared_projects is None or not all(qdk.match(qdk.HASH, pin) for pin in pins)):
        parser.error("supply both archived project digests with --prepared-projects")
    return args


if __name__ == "__main__":
    args = parse()
    if hasattr(args, "pair"):
        try:
            report = verify_received(args)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, EOFError, RecursionError,
                tarfile.TarError) as error:
            raise SystemExit(f"QNAP pair verification refused ({type(error).__name__}).") from None
        print(json.dumps(report, sort_keys=True))
        raise SystemExit(0)
    try:
        build(args)
        print("qnap_pair_sha256", check["sha"](args.output/"qnap-pair.json"))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, EOFError, RecursionError,
            tarfile.TarError, subprocess.SubprocessError) as error:
        raise SystemExit(f"QNAP pair refused: {error}") from None
