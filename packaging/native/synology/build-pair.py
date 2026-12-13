#!/usr/bin/env python3
"""Package both verified native Linux products as independently reviewed unsigned DSM SPKs."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("reviewed", Path(__file__).with_name("build-reviewed.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
check = runpy.run_path(str(builder.ROOT/"scripts/verify-platform-cohort.py"))
need = builder.spk.need
publish = builder.stage.publish


def assemble_stage(path, review, output):
    # No hook input is executed. Compare the entire generated package, not
    # only the ELF and source marker accepted by the generic SPK reader.
    spk = builder.spk
    content = spk.read_stage(path, review)
    spk.validate_stage(content, review)
    spk.validate_payload(content["package.tgz"][1], review)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".replay-") as tmp:
        root = Path(tmp)
        binary = root/"happy"
        with tarfile.open(fileobj=io.BytesIO(content["package.tgz"][1]), mode="r|gz") as payload:
            member = payload.next()
            need(member and member.name == "bin/happy" and member.isreg()
                 and 0 < member.size <= 64 << 20, "expected the generated product first")
            with payload.extractfile(member) as stream:
                binary.write_bytes(stream.read(member.size))
        binary.chmod(0o755)
        for name in spk.ICONS:
            # Replay only our own private copies, regardless of host umask.
            fd = os.open(root/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content[name][1])
        generated = builder.stage.prepare(argparse.Namespace(
            binary=binary, binary_sha256=review["binarySHA256"], icons=root,
            version=review["version"], minimum_dsm=review["minimumDSM"], dsm_arch=review["dsmArch"],
            revision=review["revision"], tree=review["tree"], output=root/"check"))
        need(generated == review, "approved stage differs from the current Happy DSM profile")
    return spk.assemble(output, content)


def build(args):
    native = builder.native
    output = args.output
    need(output.is_absolute() and not os.path.lexists(output)
         and output.parent.resolve(strict=True) == output.parent and not output.parent.stat().st_mode & 0o022
         and not output.is_relative_to(builder.ROOT), "new private output outside checkout required")
    stages = getattr(args, "reviewed_stages", None)
    if stages is not None:
        need(args.native_version is None and args.icons is None and stages.is_absolute()
             and stages.resolve(strict=True) == stages and not output.is_relative_to(stages),
             "expected only the reviewed input directory and a separate output")
    source = native.source_identity()
    revision, tree = source["sourceCommit"], source["sourceTree"]
    inputs, hashes = {}, {}
    version = None
    for arch in ("amd64", "arm64"):
        path, pin = getattr(args, arch)
        if stages is not None:
            need(Path(path) == stages/arch/"review.json" and Path(path).resolve(strict=True) == Path(path),
                 "expected review from its original architecture directory")
        review = builder.spk.review_input(path, pin)
        need(review["elfArch"] == arch and (review["revision"],review["tree"]) == (revision,tree),
             "review source or architecture differs")
        need(version is None or version == review["version"], "DSM package versions differ")
        version = review["version"]
        if stages is not None:
            if inputs:
                need(all(review["files"][name] == inputs["amd64"].record["files"][name]
                         for name in builder.spk.ICONS), "DSM pair icons differ")
            hashes[arch] = review["binarySHA256"]
            inputs[arch] = argparse.Namespace(dsm_arch=review["dsmArch"], record=review)
            continue
        product = native.verified_program(builder.ROOT, args.native_version, arch, "product", source)
        need(product["sha256"] == review["binarySHA256"], "native product differs from approved review")
        hashes[arch] = product["sha256"]
        inputs[arch] = argparse.Namespace(review=Path(path), review_sha256=pin, dsm_arch=review["dsmArch"],
                                          icons=args.icons, binary=Path(product["path"]))
    rows = []
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".dsm-pair-") as tmp:
        stage = Path(tmp)/"pair"
        stage.mkdir(mode=0o700)
        for arch, request in inputs.items():
            name = f"Happy-{version}-{request.dsm_arch}.spk"
            request.output = stage/name
            if stages is None:
                digest = builder.build(request)
            else:
                digest = assemble_stage(stages/arch/"stage", request.record, request.output)
            row = dict(platform="dsm", architecture=arch, path=str(request.output), sha256=digest)
            check["artifact"](row, revision, tree, hashes[arch], None)
            row["path"] = str(output/name)
            rows.append(row)
        need(native.source_identity() == source, "source changed during DSM build")
        receipt = stage/"dsm-pair.json"
        receipt.write_bytes(native.json_bytes(dict(source=revision, tree=tree, binaries=hashes, artifacts=rows)))
        receipt.chmod(0o600)
        for row in rows:
            need(check["sha"](stage/Path(row["path"]).name) == row["sha256"],
                 "DSM package changed before publication")
        publish(stage, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--native-version", action=builder.PairInput)
    mode.add_argument("--reviewed-stages", type=Path, action=builder.PairInput,
                      help="assemble from both reviewed prepare-pair directories without rechecking Go provenance")
    for arch in ("amd64","arm64"):
        parser.add_argument("--"+arch, nargs=2, action=builder.PairInput, required=True, metavar=("REVIEW_JSON","APPROVED_SHA256"))
    parser.add_argument("--icons", type=Path, action=builder.PairInput)
    parser.add_argument("--output", type=Path, action=builder.PairInput, required=True)
    args = parser.parse_args(argv)
    if (args.icons is None) != (args.native_version is None):
        parser.error("--icons is required only with --native-version")
    try:
        build(args)
        print("dsm_pair_sha256", check["sha"](args.output/"dsm-pair.json"))
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, RecursionError,
            zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"DSM pair refused: {error}\n")


if __name__ == "__main__":
    main()
