#!/usr/bin/env python3
"""Build two independently reviewed unsigned fresh-only native QPKGs on Linux amd64."""
import argparse
from contextlib import ExitStack
from functools import partial
import stat
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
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


class Received(builder.ProductTransfer):
    """Keep the transferred evidence and both projects fixed through publication."""

    def __init__(self, args, stack):
        super().__init__(native, stack)
        root = args.received_evidence
        need(args.prepared_projects is not None and all(
             qdk.match(qdk.HASH, getattr(args, t+suffix, None))
             for t in prepare["TARGETS"] for suffix in ("_project_sha256", "_product_record_sha256")),
             "both reviewed projects and product records required")
        need(not any(key in os.environ for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")),
             "expected ordinary source checkout")
        for directory in (args.review_dir, args.prepared_projects, root):
            need(directory.is_absolute() and directory.resolve(strict=True) == directory
                 and not args.output.is_relative_to(directory), "separate canonical transfer inputs required")
            self.hold(directory, True)
        need(set(os.listdir(root)) == {"amd64-product.json", "arm64-product.json"},
             "supply only the two original product records")
        for target, arch in prepare["TARGETS"].items():
            self.hold(args.review_dir/target, True)
            self.hold(args.review_dir/target/"review.json")
            self.hold(args.prepared_projects/target, True)
            path = root/(arch+"-product.json")
            self.read_record(path, arch, getattr(args, target+"_product_record_sha256"))
        pins = {native.build_web_pin(r, "product") for r in self.records.values()}
        need(len(pins) == 1, "transferred product web input evidence differs")
        self.web_pin = pins.pop()
        self.check()


def build(args):
    if getattr(args, "received_evidence", None) is None:
        with ExitStack() as stack:
            local = prepare["LocalProducts"](native, prepare["ROOT"], stack)
            return build_pair(args, None, local)
    with ExitStack() as stack:
        received = Received(args, stack)
        offline = dict(GOPROXY="off", GONOPROXY="none", GOENV="off", GOFLAGS="", GOWORK="off", GOTELEMETRY="off")
        for key, value in offline.items():
            if key in os.environ:
                stack.callback(os.environ.__setitem__, key, os.environ[key])
            else:
                stack.callback(os.environ.pop, key, None)
            os.environ[key] = value
        return build_pair(args, received)


class PairPublication:
    """Keep the two verified QPKGs and their original receipt through rename."""

    def __init__(self, output, stack):
        self.output, self.stack = output, stack
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
        self.parent = self.open(output.parent, flags)
        self.work_name = ".qnap-pair-" + secrets.token_hex(4)
        self.stage = output.parent/self.work_name/"pair"
        self.check_parent()
        os.mkdir(self.work_name, 0o700, dir_fd=self.parent)
        self.work = self.open(self.work_name, flags, self.parent)
        self.check_work()
        os.mkdir(self.stage.name, 0o700, dir_fd=self.work)
        self.directory = self.open(self.stage.name, flags, self.work)
        self.files = {}

    def check_parent(self):
        info = os.fstat(self.parent)
        path = self.output.parent
        need(not info.st_mode & 0o022 and path.resolve(strict=True) == path
             and os.path.samestat(info, path.lstat()), "QNAP pair parent changed")

    def check_work(self):
        self.check_parent()
        info = os.fstat(self.work)
        need(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid()
             and os.path.samestat(info, os.stat(self.work_name, dir_fd=self.parent, follow_symlinks=False)),
             "QNAP pair work directory changed")

    def finish(self):
        # Never recursively clean a private staging path, even on failure.
        # Only discard the original, now-empty shell after positive readback.
        need(not os.listdir(self.work), "unexpected QNAP pair work files")
        self.check_work()
        os.rmdir(self.work_name, dir_fd=self.parent)

    def open(self, path, flags, parent=None):
        fd = os.open(path, flags | os.O_CLOEXEC, dir_fd=parent)
        self.stack.callback(os.close, fd)
        return fd

    def retain(self, name, pin, limit):
        fd = self.open(name, os.O_PATH | os.O_NOFOLLOW, self.directory)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= limit,
             "unexpected QNAP pair member")
        self.files[name] = fd, qdk.stamp(info), pin

    def current(self, path):
        for name, (fd, before, _) in self.files.items():
            need(qdk.stamp(os.fstat(fd)) == before ==
                 qdk.stamp(os.stat(name, dir_fd=self.directory, follow_symlinks=False)),
                 "QNAP pair member changed")
        info = os.fstat(self.directory)
        need(set(os.listdir(self.directory)) == set(self.files) and len(self.files) == 3
             and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid()
             and path.resolve(strict=True) == path and os.path.samestat(info, path.lstat()),
             "QNAP pair directory changed")
        self.check_work()

    def verify(self, path):
        self.current(path)
        for fd, before, pin in self.files.values():
            # Read only the held inode. Never derive a fresh approval from
            # a replacement under the public output path.
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                info = os.fstat(stream.fileno())
                need(qdk.stamp(info) == before, "QNAP pair member changed")
                remaining = info.st_size
                digest = hashlib.sha256()
                while remaining:
                    chunk = stream.read(min(remaining, 1 << 20))
                    need(chunk, "incomplete QNAP pair member")
                    digest.update(chunk)
                    remaining -= len(chunk)
                need(not stream.read(1) and digest.hexdigest() == pin, "QNAP pair content differs")
        self.current(path)


def reviewed_data(args):
    pins = {target:getattr(args, target+"_data_sha256", None) for target in prepare["TARGETS"]}
    if any(pin is not None for pin in pins.values()):
        need(all(qdk.match(qdk.HASH, pin) for pin in pins.values()) and len(set(pins.values())) == 2,
             "supply both distinct approved data archive digests")
    return pins


def build_pair(args, received, local=None):
    data_pins = reviewed_data(args)
    custody = received if received is not None else local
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
                                     data_sha256=data_pins[target],
                                     review=base/"review.json",
                                     review_sha256=getattr(args, target), qdk_arch=target, qdk_deb=args.qdk_deb)
        if local is not None:
            local.hold(request.review)
        review = qdk.review(request.review, request.review_sha256)
        need((review["revision"],review["tree"],review["qdkArch"]) == (revision,tree,target),
             "review source or architecture differs")
        shared = {k:v for k,v in review["files"].items() if k not in ("happy",qdk.ACTOR_HELPER)}
        profile = (review["version"],review["minimumQTS"],review["format"],shared)
        need(common is None or common == profile, "package versions, profiles or shared files differ")
        common = profile
        if received is None:
            product = local.product(args.native_version, arch, source)
            if projects is None:
                local.hold(request.input, True)
                for name in review["files"]:
                    local.hold(request.input/name)
            need(product["sha256"] == review["files"]["happy"], "review differs from native product")
        # Check both complete rosters before qbuild. The single-package builder
        # repeats each approved snapshot check immediately before use.
        actor = review["format"] == qdk.ACTOR_FORMAT
        if projects is None and not actor and request.data_sha256 is None:
            qdk.approved_inputs(request.input, review)
        else:
            with tempfile.TemporaryDirectory(prefix=".qnap-project-", dir=output.parent) as tmp:
                project, _, roster = builder.stage_project(request.input, request.prepared_project, review, Path(tmp),
                                                      project_pin=request.project_pin)
                if received is not None:
                    received.verify(request, project, roster, source, arch, args.native_version, review)
                elif projects is not None:
                    local.hold(request.prepared_project, True)
                    for name in roster:
                        local.hold(request.prepared_project/name)
                if actor:
                    # A reviewed ELF can still be a stale or fixture launcher.
                    # Inspect the private reviewed copy, never invoke it.
                    prepare["verify_helper"](project/target/"bin"/qdk.ACTOR_HELPER, arch, source,
                                             partial(native.read_go_metadata, offline_metadata=received is not None),
                                             review["files"][qdk.ACTOR_HELPER])
                if request.data_sha256 is not None:
                    builder.checked_data(project, roster, target, Path(tmp)/"data.tar.gz", request.data_sha256)
        inputs[arch] = request
        hashes[arch] = review["files"]["happy"]
    need(native.source_identity() == source, "source changed before QDK build")
    custody.check()
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    with ExitStack() as held:
        pair = PairPublication(output, held)
        stage = pair.stage
        rows, proof = [], []
        for arch, request in inputs.items():
            name = f"Happy_{common[0]}_{request.qdk_arch}.qpkg"
            request.output = stage/name
            custody.check()
            pin = builder.build(request)
            custody.check()
            pair.retain(name, pin, 142 << 20)
            row = dict(platform="qnap", architecture=arch, qdkFormat="native-fresh-pair-v1",
                       path=str(request.output), sha256=pin)
            proof.append(check["artifact"](row, revision, tree, hashes[arch], None))
            row["path"] = str(output/name)
            rows.append(row)
        check["qdk_pair"](proof)
        need(native.source_identity() == source, "source changed during QDK build")
        receipt = "qnap-pair.json"
        raw = native.json_bytes(dict(source=revision, tree=tree, binaries=hashes, artifacts=rows))
        pin = qdk.digest(raw)
        fd = os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=pair.directory)
        with os.fdopen(fd, "wb") as stream:
            need(stream.write(raw) == len(raw), "incomplete QNAP receipt")
            stream.flush()
            os.fchmod(fd, 0o600)
            pair.retain(receipt, pin, 65536)
            need(os.path.samestat(os.fstat(fd), os.fstat(pair.files[receipt][0])), "receipt replaced")
            os.fsync(fd)
        os.fsync(pair.directory)
        pair.verify(stage)
        custody.check()
        pair.current(stage)
        # One publication; never replace a competing output, even an empty directory.
        if rename(pair.work, os.fsencode(stage.name), pair.parent, os.fsencode(output.name), 1) != 0:
            raise OSError(ctypes.get_errno(), "QNAP pair requires renameat2(RENAME_NOREPLACE)")
        os.fsync(pair.parent)
        pair.verify(output)
        custody.check()
        pair.current(output)
        pair.finish()
        return pin


class StoreOnce(argparse.Action):
    """A second option must not replace a reviewed input or destination."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(option_string+" supplied more than once")
        setattr(namespace, self.dest, values)


def reviewed_inputs(args):
    # Only the independently supplied local review paths, never names
    # selected by a received document or the producer's absolute paths.
    records = {}
    for target, arch in prepare["TARGETS"].items():
        path = args.review_dir/target/"review.json"
        need(path.is_absolute() and path.resolve(strict=True) == path, "invalid QNAP review path")
        record = qdk.review(path, getattr(args, target))
        need((record["revision"], record["tree"], record["qdkArch"]) ==
             (args.revision, args.tree, target), "review source or architecture differs")
        records[arch] = record
    return records


def reviewed_profile(records, proof):
    need(set(records) == {r["architecture"] for r in proof}, "missing reviewed architecture")
    for item in proof:
        record = records[item["architecture"]]
        files = {"happy":item["happySHA256"], "Happy.sh":item["serviceSHA256"],
                 "package_routines":item["routinesSHA256"], "THIRD_PARTY_NOTICES.md":item["noticesSHA256"]}
        if "actorHelperSHA256" in item:
            files[qdk.ACTOR_HELPER] = item["actorHelperSHA256"]
            files[qdk.ACTOR_HOOK] = item["actorHookSHA256"]
        # qdk.review requires a closed file set for the selected profile.
        need(record["files"] == files and record["version"] == item["qpkgVersion"]
             and record["minimumQTS"] == item["minimumQTS"], "QNAP pair differs from approved project inputs")
    return all(record["format"] == qdk.ACTOR_FORMAT for record in records.values())


def current_guard(installer, rows, snapshot, records):
    """Reproduce the current guard from the pinned upstream source, never a package script."""
    need(installer.is_absolute() and installer.resolve(strict=True) == installer,
         "use the canonical QDK installer path")
    upstream = qdk.read_regular(installer, None, 128 << 10)
    guard = qdk.read_regular(HERE/"fresh-install-guard.sh", None, 16 << 10)
    guarded = builder.guard.patch_approved(upstream, guard)
    pin = qdk.digest(guarded)
    verify_guard_pin(pin, rows, snapshot, records, guarded=guarded)
    return pin


def verify_guard_pin(pin, rows, snapshot, records, *, guarded=None):
    """Compare with an independently derived installer pin, never a value from these packages."""
    need(qdk.match(qdk.HASH, pin), "expected QNAP installer SHA-256")
    directory, members = snapshot
    root = Path(rows[0]["path"]).parent
    # Only local paths rebased by received_qnap. Recheck the same receipt
    # digests and directory generation, one bounded package at a time.
    fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(qdk.stamp(os.fstat(fd)) == directory, "QNAP handoff replaced")
        for row in rows:
            record = records[row["architecture"]]
            raw = qdk.read_regular(Path(row["path"]).name, fd, 142 << 20)
            need(qdk.digest(raw) == row["sha256"], "QNAP package changed")
            # The standard reader already checks the full span and payload.
            # Bind the exact target-specific script, controls and fresh
            # configuration here, including the installed-payload pins.
            prefix = raw[:65536]
            start = re.search(rb"\nscript_len=([0-9]{1,5})\n", prefix)
            count = re.search(rb"\noffset=\$\(/usr/bin/expr \$script_len \+ ([0-9]{1,7})\)\n", prefix)
            need(start and count, "invalid QDK header offsets")
            size, length = int(start[1]), int(count[1])
            builder.verify_header(raw[:size], {record["qdkArch"]+"/bin/happy"}, record["version"],
                                  length, len(raw)-100-size-length)
            controls = builder.read_controls(raw[size:size+length])
            need(qdk.digest(controls["qinstall.sh"]) == pin
                 and (guarded is None or controls["qinstall.sh"] == guarded)
                 and controls["qpkg.cfg"] == qdk.config_bytes(record)
                 and qdk.digest(controls["package_routines"]) == record["files"]["package_routines"],
                 "QNAP current installer or configuration differs")
            del raw
        need({n:qdk.stamp(os.stat(n, dir_fd=fd, follow_symlinks=False)) for n in os.listdir(fd)} == members
             and qdk.stamp(os.fstat(fd)) == directory == qdk.stamp(root.lstat())
             and root.resolve(strict=True) == root, "QNAP handoff changed")
    finally:
        os.close(fd)


def verify_received(args):
    binaries = {"amd64":args.amd64_sha256, "arm64":args.arm64_sha256}
    need(all(check["REV"].fullmatch(v) for v in (args.revision, args.tree))
         and all(check["H"].fullmatch(v) for v in binaries.values())
         and binaries["amd64"] != binaries["arm64"], "invalid independent source or native pins")
    source = dict(source=args.revision, tree=args.tree, binaries=binaries)
    records = reviewed_inputs(args) if getattr(args, "review_dir", None) is not None else None
    installer = getattr(args, "qdk_installer", None)
    need(installer is None or records is not None, "current guard verification needs both project reviews")
    rows, proof, snapshot = check["received_qnap"](args.pair, args.receipt_sha256, source, verify=True)
    check["qdk_pair"](proof)
    need(len(proof) == 2 and all(r["qpkgVersion"] == args.version and r["minimumQTS"] == args.minimum_qts
                                 for r in proof), "unexpected version or minimum firmware")
    report = dict(status="unsigned-pair-content-only", **source, receiptSHA256=args.receipt_sha256,
                  qpkgVersion=args.version, minimumQTS=args.minimum_qts,
                  packagesSHA256={r["architecture"]:r["sha256"] for r in rows},
                  signatureVerified=False, installed=False, runtimeVerified=False, releaseApproved=False)
    if records is not None:
        actor = reviewed_profile(records, proof)
        report.update(status="unsigned-pair-reviewed-inputs-only", localActorIncluded=actor)
        if installer is not None:
            report.update(status="unsigned-pair-current-guard-only",
                          guardedInstallerSHA256=current_guard(installer, rows, snapshot, records))
        need(reviewed_inputs(args) == records, "QNAP project reviews changed during verification")
    return report


def parse(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--verify":
        parser = argparse.ArgumentParser(prog=sys.argv[0]+" --verify", allow_abbrev=False,
                                         description="Read back a transferred unsigned pair. No build or signing.")
        parser.add_argument("--pair", type=Path, required=True, action=StoreOnce)
        for name in ("receipt-sha256", "revision", "tree", "amd64-sha256", "arm64-sha256", "version", "minimum-qts"):
            parser.add_argument("--"+name, required=True, action=StoreOnce)
        parser.add_argument("--qdk-installer", type=Path, action=StoreOnce,
                            help="with both reviews, also check current header and guarded installer using "
                                 "the original QDK 2.5.4 scripts/qinstall.sh (absolute path; never executed)")
        parser.add_argument("--review-dir", type=Path, action=StoreOnce,
                            help="optionally match both original TARGET/review.json files and independent pins")
        for target in prepare["TARGETS"]:
            parser.add_argument("--"+target+"-review-sha256", dest=target, action=StoreOnce)
        args = parser.parse_args(argv[1:])
        selected = [args.review_dir is not None, *(getattr(args, t) is not None for t in prepare["TARGETS"])]
        if any(selected) and not all(selected):
            parser.error("supply --review-dir and both independently approved review digests together")
        return args
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="For offline receipt verification use --verify --help.")
    parser.add_argument("--native-version", required=True, action=StoreOnce)
    for target in prepare["TARGETS"]:
        parser.add_argument("--"+target+"-review-sha256", dest=target, required=True, action=StoreOnce)
        parser.add_argument("--"+target+"-data-sha256", action=StoreOnce,
                            help="independently approved inner archive digest; both architectures required")
    for name in ("review-dir","qdk-deb","output"):
        parser.add_argument("--"+name, type=Path, required=True, action=StoreOnce)
    parser.add_argument("--prepared-projects", type=Path, action=StoreOnce,
                        help="read archived x86_64/ and arm_64/ projects instead of flat review inputs")
    for target in prepare["TARGETS"]:
        parser.add_argument("--"+target+"-project-sha256", action=StoreOnce,
                            help="both original preparation report projectSHA256 pins, only with --prepared-projects")
    parser.add_argument("--received-evidence", type=Path, action=StoreOnce, default=argparse.SUPPRESS,
                        help="separate directory of two independently approved native product records")
    for target in prepare["TARGETS"]:
        parser.add_argument("--"+target+"-product-record-sha256", action=StoreOnce, default=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        reviewed_data(args)
    except ValueError as error:
        parser.error(str(error))
    pins = [getattr(args, target+"_project_sha256", None) for target in prepare["TARGETS"]]
    if any(pin is not None for pin in pins) and (
            args.prepared_projects is None or not all(qdk.match(qdk.HASH, pin) for pin in pins)):
        parser.error("supply both archived project digests with --prepared-projects")
    records = [getattr(args, t+"_product_record_sha256", None) for t in prepare["TARGETS"]]
    if hasattr(args, "received_evidence") or any(value is not None for value in records):
        if not hasattr(args, "received_evidence") or not all(qdk.match(qdk.HASH, v) for v in pins + records):
            parser.error("supply the transferred evidence directory and both project and product record digests")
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
        print("qnap_pair_sha256", build(args))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, EOFError, RecursionError,
            tarfile.TarError, subprocess.SubprocessError) as error:
        raise SystemExit(f"QNAP pair refused or output unconfirmed ({type(error).__name__}); preserve any output for review.") from None
