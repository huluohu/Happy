#!/usr/bin/env python3
"""Prepare unapproved QDK inputs for both targets or one explicit --target. Requires Linux renameat2(RENAME_NOREPLACE).

No qbuild, installation, secrets or actor invocation."""
import argparse
import ctypes
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE = "packaging/native/qnap/owned-start"
TARGETS = {"x86_64":"amd64", "arm_64":"arm64"}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load("native", ROOT/"scripts/native-packages.py")
native.PRIVATE_METADATA = True
qdk = load("qdk", HERE/"prepare-qdk-project.py")
need = qdk.need


def helper(path, arch, source):
    env = {**os.environ, **native.target_environment("linux", arch), "GOENV":"off",
           "GOFLAGS":"", "GOWORK":"off", "GOPROXY":"off", "GOTELEMETRY":"off"}
    subprocess.check_call(["sh", "scripts/go.sh", "-C", MODULE, "build", "-mod=readonly",
                           "-trimpath", "-buildvcs=true", "-ldflags", "-s -w", "-o", str(path), "."],
                          cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    verify_helper(path, arch, source, native.read_go_metadata)


def verify_helper(path, arch, source, metadata, approved=None):
    before = qdk.stamp(path.lstat())
    if approved is not None:
        raw = qdk.read_regular(path, None, qdk.member_limits(qdk.ACTOR_FORMAT)[qdk.ACTOR_HELPER])
        need(qdk.digest(raw) == approved, "staged helper differs from independent review")
        del raw
    _, settings, paths = metadata(path, "linux", arch)
    need(paths == ["happy.local/happy/"+MODULE] and settings.get("vcs") == "git"
         and settings.get("vcs.revision") == source["sourceCommit"]
         and settings.get("vcs.modified") == "false" and "-tags" not in settings
         and qdk.stamp(path.lstat()) == before,
         "helper must be the clean production package actor from this exact source")


def publish_pair(staged, output):
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise OSError("QDK review pair requires Linux renameat2(RENAME_NOREPLACE)") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(staged), -100, os.fsencode(output), 1) != 0:
        raise OSError(ctypes.get_errno(), "QDK review pair requires a new destination and renameat2(RENAME_NOREPLACE)")


def prepare(args):
    selected = getattr(args, "target", None)
    need(selected is None or selected in TARGETS, "unknown QDK target")
    targets = TARGETS if selected is None else {selected: TARGETS[selected]}
    need({key for key in TARGETS if getattr(args, key, None) is not None} == set(targets)
         and all(qdk.match(qdk.HASH, getattr(args, key)) for key in targets),
         "supply the exact approved ELF pins for the selected QDK targets")
    native.package_request([args.native_version])
    qdk.output_path(args.output)
    vendor = args.vendor_dir
    need(os.geteuid() != 0 and not args.output.is_relative_to(ROOT) and not args.output.is_relative_to(vendor),
         "non-root build with separate private input and output required")
    need(qdk.match(qdk.VERSION, args.version) and len(args.version) <= 10
         and qdk.match(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", args.minimum_qts),
         "invalid QDK version or minimum QTS")
    shared = qdk.directory_inputs(vendor, {k:v for k,v in qdk.LIMITS.items() if k != "happy"})
    actor = qdk.read_regular(HERE/"Happy.sh", None, qdk.LIMITS["Happy.sh"])
    need(shared["Happy.sh"] != actor, "local actor cannot replace the vendor service")
    qdk.validate_hooks(shared["Happy.sh"], shared["package_routines"])
    profile = qdk.ACTOR_FORMAT if args.with_local_actor else qdk.FORMAT
    if args.with_local_actor:
        shared[qdk.ACTOR_HOOK] = actor
    source = native.source_identity()
    products = {}
    for target, arch in targets.items():
        product = native.verified_program(ROOT, args.native_version, arch, "product", source)
        need(product["sha256"] == getattr(args, target), "native product differs from approved pin")
        products[target] = Path(product["path"])
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".happy-qdk-input-") as tmp:
        ready = Path(tmp)/"pair"
        ready.mkdir(mode=0o700)
        proposals = {}
        for target, arch in targets.items():
            directory = ready/target
            stage = directory/"input"
            stage.mkdir(parents=True, mode=0o700)
            for name, raw in shared.items():
                (stage/name).write_bytes(raw)
            product = qdk.read_regular(products[target], None, qdk.LIMITS["happy"])
            need(qdk.digest(product) == getattr(args, target), "product changed after review")
            (stage/"happy").write_bytes(product)
            del product
            if args.with_local_actor:
                helper(stage/qdk.ACTOR_HELPER, arch, source)
            for name in qdk.member_limits(profile):
                (stage/name).chmod(0o755 if name in ("happy", qdk.ACTOR_HELPER, "Happy.sh", qdk.ACTOR_HOOK) else 0o644)
            review = dict(format=profile, revision=source["sourceCommit"], tree=source["sourceTree"],
                          qdkArch=target, version=args.version, minimumQTS=args.minimum_qts,
                          storage=qdk.STORAGE, files={name:native.digest(stage/name)
                                                     for name in qdk.member_limits(profile)})
            # Validate the roster, but never turn a locally computed digest
            # into approval or submit either package for building.
            need(review["files"]["happy"] == getattr(args, target)
                 and all(review["files"][name] == qdk.digest(raw) for name, raw in shared.items()),
                 "staged product or shared input differs")
            proposals[target] = review
            proposal = directory/"review.json"
            proposal.write_bytes(native.json_bytes(review))
            proposal.chmod(0o600)
        # Check all complete proposals after the last write, before any
        # is visible. Never merge into or replace a competing directory.
        for target, review in proposals.items():
            directory = ready/target
            need(qdk.read_regular(directory/"review.json", None, 65536) == native.json_bytes(review),
                 "staged review differs")
            qdk.approved_inputs(directory/"input", review)
        need(native.source_identity() == source, "source changed during staging")
        publish_pair(ready, args.output)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(option_string + " supplied more than once")
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("version","native-version","minimum-qts"):
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--target", choices=sorted(TARGETS), action=Once,
                        help="stage only this selector and its --SELECTOR-sha256 under OUTPUT/SELECTOR "
                             "for separate review and build-qpkg.py; omit to require both")
    for target in TARGETS:
        parser.add_argument("--"+target+"-sha256", dest=target, action=Once, help="approved native Happy ELF SHA-256")
    for name in ("vendor-dir","output"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--with-local-actor", action="store_true", help="also build the separate local actor; not a QTS bridge")
    try:
        args = parser.parse_args(argv)
        prepare(args)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        parser.exit(1, "QDK input preparation refused: check source, tools, approved products, "
                       "vendor files and new output on Linux with renameat2(RENAME_NOREPLACE)\n")
    if args.target:
        print(f"Unapproved QDK input: {args.target} only. Independently review {args.target}/review.json before build-qpkg.py.")
    else:
        print("Unapproved QDK inputs: x86_64 and arm_64. Independently review both rosters before qbuild.")


if __name__ == "__main__":
    main()
