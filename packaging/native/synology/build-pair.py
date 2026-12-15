#!/usr/bin/env python3
"""Package both verified native Linux products as independently reviewed unsigned DSM SPKs."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import stat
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


def assemble_stage(path, review, output, *, retained_pin=None, stage_readback=False):
    # No hook input is executed. Compare the entire generated package, not
    # only the ELF and source marker accepted by the generic SPK reader.
    spk = builder.spk
    if retained_pin is None:
        content = spk.read_stage(path, review)
    else:
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_nlink == 1, "private retained package required")
        content = spk.read_retained(path, retained_pin, review["dsmArch"], review)
        need(spk.META.stamp(path.lstat()) == spk.META.stamp(info), "retained input changed")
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
            revision=review["revision"], tree=review["tree"], output=root/"check", stage_readback=stage_readback))
        need(generated == review, "approved stage differs from the current Happy DSM profile")
    if retained_pin is not None:
        return spk.assemble(output, content, expected=retained_pin)
    return spk.assemble(output, content)


def publish_pair(stage, output, rows, raw, packages):
    # The paired receipt is the next build's input. Never report a digest
    # computed from whatever happens to occupy its pathname after the move.
    meta = builder.spk.META
    name = "dsm-pair.json"
    directory = meta.open_directory(stage)
    try:
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as receipt:
            need(receipt.write(raw) == len(raw), "incomplete DSM receipt")
            receipt.flush()
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            original = meta.stamp(os.fstat(fd))
            for row in rows:
                path = stage/Path(row["path"]).name
                need(meta.stamp(path.lstat()) == packages[path.name] and check["sha"](path) == row["sha256"],
                     "DSM package changed before publication")

            def verify(parent):
                need(os.path.samestat(parent.lstat(), os.fstat(directory))
                     and set(os.listdir(directory)) == set(packages) | {name}
                     and meta.read_bounded(directory, name, mode=0o600) == (raw, original)
                     and all(meta.stamp((parent/p).lstat()) == state for p, state in packages.items()),
                     "DSM pair changed during publication")

            verify(stage)
            publish(stage, output)
            verify(output)
            return builder.spk.pinned(raw)
    finally:
        os.close(directory)


def build(args):
    native = builder.native
    readback = bool(getattr(args, "stage_readback", False))
    output = args.output
    need(output.is_absolute() and not os.path.lexists(output)
         and output.parent.resolve(strict=True) == output.parent and not output.parent.stat().st_mode & 0o022
         and not output.is_relative_to(builder.ROOT), "new private output outside checkout required")
    web_pin = getattr(args, "from_source", None)
    compile_pair = web_pin is not None
    stages = getattr(args, "reviewed_stages", None)
    retained = getattr(args, "retained_pair", None)
    if compile_pair:
        need(builder.spk.valid(builder.spk.DIGEST, web_pin) and web_pin != "0"*64
             and args.native_version is None and stages is None and retained is None
             and args.icons is not None, "source build requires an independent web digest, reviews and icons")
    if retained is not None:
        need(stages is None and args.native_version is None and args.icons is None
             and len(retained) == 4, "expected only two retained SPK paths and pins")
        retained = {"amd64": retained[:2], "arm64": retained[2:]}
    if stages is not None:
        need(args.native_version is None and args.icons is None and stages.is_absolute()
             and stages.resolve(strict=True) == stages and not output.is_relative_to(stages),
             "expected only the reviewed input directory and a separate output")
    source = native.source_identity()
    revision, tree = source["sourceCommit"], source["sourceTree"]
    inputs, hashes = {}, {}
    version = icons = None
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
        artwork = {name: review["files"][name] for name in builder.spk.ICONS}
        need(icons is None or icons == artwork, "DSM pair icons differ")
        icons = artwork
        if stages is not None or retained is not None:
            hashes[arch] = review["binarySHA256"]
            inputs[arch] = argparse.Namespace(dsm_arch=review["dsmArch"], record=review)
            continue
        if compile_pair:
            # No compiler is invoked until both independent review pins,
            # targets, source identities and common version/artwork agree.
            # binary=None selects the original reviewed clean-source build.
            hashes[arch] = review["binarySHA256"]
            inputs[arch] = argparse.Namespace(review=Path(path), review_sha256=pin, dsm_arch=review["dsmArch"],
                                              icons=args.icons, binary=None)
            continue
        product = native.verified_program(builder.ROOT, args.native_version, arch, "product", source)
        need(product["sha256"] == review["binarySHA256"], "native product differs from approved review")
        hashes[arch] = product["sha256"]
        inputs[arch] = argparse.Namespace(review=Path(path), review_sha256=pin, dsm_arch=review["dsmArch"],
                                          icons=args.icons, binary=Path(product["path"]))
    if compile_pair:
        builder.build_web(paired=True)
        need(native.source_identity() == source, "source changed during frontend build")
    rows, packages = [], {}
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".dsm-pair-") as tmp:
        stage = Path(tmp)/"pair"
        stage.mkdir(mode=0o700)
        for arch, request in inputs.items():
            name = f"Happy-{version}-{request.dsm_arch}.spk"
            request.output = stage/name
            request.stage_readback = readback
            if retained is not None:
                path, pin = retained[arch]
                digest = assemble_stage(Path(path), request.record, request.output, retained_pin=pin, stage_readback=readback)
                need(digest == pin, "retained DSM package not reproduced")
            elif compile_pair:
                digest = builder.build(request, paired_web_pin=web_pin)
            elif stages is None:
                digest = builder.build(request)
            else:
                digest = assemble_stage(stages/arch/"stage", request.record, request.output, stage_readback=readback)
            # Keep the original private SPK through assembly of its sibling.
            # A byte-identical hard link would not be a usable predecessor.
            original = request.output.lstat()
            need(stat.S_ISREG(original.st_mode) and stat.S_IMODE(original.st_mode) == 0o600
                 and original.st_nlink == 1, "DSM package changed before publication")
            packages[name] = builder.spk.META.stamp(original)
            row = dict(platform="dsm", architecture=arch, path=str(request.output), sha256=digest)
            check["artifact"](row, revision, tree, hashes[arch], None)
            row["path"] = str(output/name)
            rows.append(row)
        need(native.source_identity() == source, "source changed during DSM build")
        raw = native.json_bytes(dict(source=revision, tree=tree, binaries=hashes, artifacts=rows))
        return publish_pair(stage, output, rows, raw, packages)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--native-version", action=builder.PairInput)
    mode.add_argument("--from-source", action=builder.PairInput, metavar="APPROVED_WEB_DIST_SHA256",
                      help="use a dedicated clean checkout; rebuild web once and both products serially, "
                           "checking the independently approved native webDistSHA256 around each Go build")
    mode.add_argument("--retained-pair", nargs=4, action=builder.PairInput,
                      metavar=("AMD64_SPK", "AMD64_SHA256", "ARM64_SPK", "ARM64_SHA256"),
                      help="reproduce both approved packages and publish a new local receipt without stages")
    mode.add_argument("--reviewed-stages", type=Path, action=builder.PairInput,
                      help="assemble from both reviewed prepare-pair directories without rechecking Go provenance")
    for arch in ("amd64","arm64"):
        parser.add_argument("--"+arch, nargs=2, action=builder.PairInput, required=True, metavar=("REVIEW_JSON","APPROVED_SHA256"))
    parser.add_argument("--icons", type=Path, action=builder.PairInput)
    parser.add_argument("--output", type=Path, action=builder.PairInput, required=True)
    parser.add_argument("--stage-readback", action="count", default=0,
                        help="include the seven read-only DSM verification sources in both reviewed payloads")
    args = parser.parse_args(argv)
    if args.stage_readback > 1:
        parser.error("provide --stage-readback only once")
    if (args.icons is not None) != (args.native_version is not None or args.from_source is not None):
        parser.error("--icons is required only with --native-version or --from-source")
    try:
        print("dsm_pair_sha256", build(args))
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, RecursionError,
            zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"DSM pair refused: {error}\n")


if __name__ == "__main__":
    main()
