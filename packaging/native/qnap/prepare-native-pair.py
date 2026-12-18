#!/usr/bin/env python3
"""Prepare unapproved QDK inputs for both targets or one explicit --target. Requires Linux renameat2(RENAME_NOREPLACE).

No qbuild, installation, secrets or actor invocation."""
import argparse
from contextlib import ExitStack
import ctypes
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tarfile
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


NOTICE = "THIRD_PARTY_NOTICES.md"
START_TOOLS = ("packaging/native/qnap/prepare-start-review.py",
               "packaging/native/qnap/prepare-qdk-project.py",
               "packaging/native/qnap/README.md",
               "docs/local-identity.md", "docs/password-policy.md", "docs/native-management-https.md")


MEDIA_TOOLS = ("scripts/stage-native-folder-copy.py", "scripts/verify-native-folder-copy.py",
               "docker/cold-storage-pair.py", "docker/restore-cold-volume.py",
               "docker/stage-cold-restore.py", "docker/verify-cold-backup.py")


def tracked_blob(source, name, limit, label):
    ref = source["sourceCommit"] + ":" + name
    git = ["git", "--no-optional-locks", "--no-replace-objects", "cat-file"]
    env = {**os.environ, "GIT_NO_LAZY_FETCH":"1"}
    size = int(native.metadata_output(git+["-s",ref], cwd=ROOT, env=env))
    need(0 < size <= limit, "invalid "+label+" size")
    raw = native.metadata_output(git+["blob",ref], cwd=ROOT, env=env)
    need(len(raw) == size, label+" changed")
    return raw


def stage_start_tools(directory, source, *, media=False):
    # Separate from QDK inputs and approval records. Never include a
    # checkout, external links, generated credentials or a vendor hook.
    limit = 128 << 10
    directory.mkdir(mode=0o700)
    files, parents = {}, {directory}
    for name in START_TOOLS + (MEDIA_TOOLS if media else ()):
        dest = directory/name
        for parent in reversed(Path(name).parents):
            sub = directory/parent
            if sub not in parents:
                sub.mkdir(mode=0o700)
                parents.add(sub)
        files[dest] = tracked_blob(source, name, limit, "workstation input")
        with dest.open("xb") as stream:
            need(stream.write(files[dest]) == len(files[dest]), "short workstation write")
            os.fchmod(stream.fileno(), 0o644)
    # The foreground producer also verifies after moving the complete
    # directory. Keep the expected bytes from the original Git read.
    def verify(root):
        dirs = {root / path.relative_to(directory) for path in parents}
        expected = {root / path.relative_to(directory):data for path, data in files.items()}
        for path in sorted(dirs, key=lambda p:len(p.parts)):
            mode = path.lstat().st_mode
            need(stat.S_ISDIR(mode) and stat.S_IMODE(mode) == 0o700, "private tool directory required")
        need(set(root.rglob("*")) == (dirs-{root}) | set(expected)
             and all((path.lstat().st_mode & 0o7777) == 0o644
                     and qdk.read_regular(path, None, limit) == data for path, data in expected.items()),
             "workstation toolset differs")

    verify(directory)
    return verify


def reviewed_notices(source, original, product, actor):
    """Append the same retained text for both targets; never grant approval."""
    limit = qdk.LIMITS[NOTICE]
    out = bytearray(original)

    def append(name, raw):
        need(raw and b"\0" not in raw, "invalid notice text")
        raw.decode("utf-8")
        out.extend(b"\n\n## " + name.encode("ascii") + b"\n\n" + raw)
        need(len(out) <= limit, "combined notices exceed QDK limit")

    for name in ("web/public/licenses/Vue-MIT.txt", "web/public/licenses/ip2region-MIT.md"):
        append(name, tracked_blob(source, name, limit, "frontend notice"))
    need(native.linked_modules(product), "missing product module evidence")
    if actor:
        need("golang.org/x/sys" in native.linked_modules(actor), "missing actor module evidence")
    records = native.native_runtime_notices(ROOT, source, product, actor or product)
    for item in sorted(records, key=lambda r:r["path"]):
        name = item["path"].removeprefix(native.RUNTIME_NOTICE_PREFIX)
        if name == "inventory.json":
            continue
        raw = native.runtime_notice_bytes(ROOT, name)
        need(len(raw) == item["size"] and qdk.digest(raw) == item["sha256"], "runtime notice changed")
        append(name, raw)
    return bytes(out)


class LocalProducts:
    """Keep the original local products and their evidence through one publication."""

    def __init__(self, build, root, stack):
        self.build, self.root, self.stack = build, root, stack
        self.inputs, self.web = {}, set()

    def hold(self, path, directory=False):
        if path in self.inputs:
            return
        need(path.resolve(strict=True) == path, "noncanonical local QNAP input")
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.stack.callback(os.close, fd)
        info = os.fstat(fd)
        need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "invalid local QNAP input")
        self.inputs[path] = fd, qdk.stamp(info)

    def check(self):
        for path, (fd, original) in self.inputs.items():
            need(path.resolve(strict=True) == path and
                 qdk.stamp(os.fstat(fd)) == original == qdk.stamp(path.lstat()), "local QNAP input changed")

    def product(self, version, arch, source):
        path = self.root/"bin/packages"/f"happy-{version}-linux-{arch}"/"happy"
        self.hold(path)
        self.hold(self.build.record_path(self.root, version, arch, "product"))
        product = self.build.verified_program(self.root, version, arch, "product", source)
        need(Path(product["path"]) == path, "local QNAP product path differs")
        self.web.add(self.build.product_web_pin(self.root, version, arch, product))
        # Two historical v1 records are still supported without a Web claim.
        need(len(self.web) == 1, "local QNAP product web input evidence differs")
        self.check()
        return product


def prepare(args):
    root = getattr(args, "native_archives", None)
    pins = [getattr(args, arch+"_native_pins", None) for arch in TARGETS.values()]
    need((root is not None) == any(pin is not None for pin in pins)
         and (root is None or all(pin is not None for pin in pins)),
         "both independent archive/inventory pin pairs are required with --native-archives")
    if root is None:
        with ExitStack() as stack:
            prepare_local(args, LocalProducts(native, ROOT, stack))
        return
    need(not getattr(args, "target", None) and not args.with_local_actor,
         "transferred native archives support only the vendor pair, not local actor or single-target builds")
    native.package_request([args.native_version])
    qdk.output_path(args.output)
    need(os.geteuid() != 0 and root.resolve(strict=True) == root and root.is_dir()
         and not root.is_relative_to(ROOT) and not args.output.is_relative_to(root)
         and not root.is_relative_to(args.vendor_dir) and not args.vendor_dir.is_relative_to(root),
         "separate private native archives, vendor inputs and output required")
    source = native.source_identity()
    inputs = {arch: argparse.Namespace(binary_sha256=getattr(args, target))
              for target, arch in TARGETS.items()}
    need(all(qdk.match(qdk.HASH, row.binary_sha256) for row in inputs.values()), "invalid ELF approval")
    archive = load("native_archive_intake", HERE.parent/"synology/prepare-pair.py")
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".happy-qdk-archive-") as work:
        stable = archive.archived_inputs(args, source, inputs, Path(work))

        class ArchivedProducts:
            def product(self, version, arch, observed):
                need(version == args.native_version and observed == source, "native source or label changed")
                stable()
                return inputs[arch].archive_product

            def check(self):
                stable()

        prepare_local(args, ArchivedProducts())


def prepare_local(args, local):
    with_tools = getattr(args, "with_start_tools", False)
    media = getattr(args, "with_media_tools", False)
    need(not media or with_tools, "media tools require start tools")
    need(not with_tools or args.with_local_actor, "start tools require a local actor package")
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
    profile = qdk.ACTOR_FORMAT if args.with_local_actor else qdk.FORMAT
    shared, actor = qdk.vendor_inputs(vendor, profile)
    if args.with_local_actor:
        shared[qdk.ACTOR_HOOK] = actor
    source = native.source_identity()
    products = {}
    for target, arch in targets.items():
        product = local.product(args.native_version, arch, source)
        need(product["sha256"] == getattr(args, target), "native product differs from approved pin")
        products[target] = product
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".happy-qdk-input-") as tmp:
        ready = Path(tmp)/"pair"
        ready.mkdir(mode=0o700)
        proposals = {}
        combined = None
        for target, arch in targets.items():
            directory = ready/target
            # mkdir(parents=True) would create the review directory with
            # inherited group write access, invalid for a transferred pair.
            directory.mkdir(mode=0o700)
            stage = directory/"input"
            stage.mkdir(mode=0o700)
            product = qdk.read_regular(Path(products[target]["path"]), None, qdk.LIMITS["happy"])
            need(qdk.digest(product) == getattr(args, target), "product changed after review")
            (stage/"happy").write_bytes(product)
            del product
            if args.with_local_actor:
                helper(stage/qdk.ACTOR_HELPER, arch, source)
            inputs = shared.copy()
            actor_record = None
            if getattr(args, "include_runtime_notices", False):
                staged = dict(products[target], path=str(stage/"happy"))
                if args.with_local_actor:
                    path = stage/qdk.ACTOR_HELPER
                    path.chmod(0o755)
                    pin = qdk.digest(qdk.read_regular(path, None, qdk.member_limits(profile)[qdk.ACTOR_HELPER]))
                    actor_record = dict(path=str(path), sha256=pin, goVersion=staged["goVersion"])
                data = reviewed_notices(source, shared[NOTICE], staged, actor_record)
                need(combined is None or combined == data, "notices differ between targets")
                combined = inputs[NOTICE] = data
            for name, raw in inputs.items():
                (stage/name).write_bytes(raw)
            for name in qdk.member_limits(profile):
                (stage/name).chmod(0o755 if name in ("happy", qdk.ACTOR_HELPER, "Happy.sh", qdk.ACTOR_HOOK) else 0o644)
            review = dict(format=profile, revision=source["sourceCommit"], tree=source["sourceTree"],
                          qdkArch=target, version=args.version, minimumQTS=args.minimum_qts,
                          storage=qdk.STORAGE, files={name:native.digest(stage/name)
                                                     for name in qdk.member_limits(profile)})
            # Validate the roster, but never turn a locally computed digest
            # into approval or submit either package for building.
            need(review["files"]["happy"] == getattr(args, target)
                 and (not actor_record or review["files"][qdk.ACTOR_HELPER] == actor_record["sha256"])
                 and all(review["files"][name] == qdk.digest(raw) for name, raw in inputs.items()),
                 "staged product or shared input differs")
            proposals[target] = review
            proposal = directory/"review.json"
            proposal.write_bytes(native.json_bytes(review))
            proposal.chmod(0o600)
        if with_tools:
            stage_start_tools(ready/"workstation", source, media=media)
        # Check all complete proposals after the last write, before any
        # is visible. Never merge into or replace a competing directory.
        for target, review in proposals.items():
            directory = ready/target
            need(qdk.read_regular(directory/"review.json", None, 65536) == native.json_bytes(review),
                 "staged review differs")
            qdk.approved_inputs(directory/"input", review)
        need(native.source_identity() == source, "source changed during staging")
        local.check()
        publish_pair(ready, args.output)
        local.check()


Once = qdk.Once


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("version","native-version","minimum-qts"):
        parser.add_argument("--"+name, required=True, action=Once)
    parser.add_argument("--target", choices=sorted(TARGETS), action=Once,
                        help="stage only this selector and its --SELECTOR-sha256 under OUTPUT/SELECTOR "
                             "for separate review and build-qpkg.py; omit to require both")
    for target in TARGETS:
        parser.add_argument("--"+target+"-sha256", dest=target, action=Once, help="approved native Happy ELF SHA-256")
    parser.add_argument("--native-archives", type=Path, action=Once,
                        help="original two Linux systemd archives with native-evidence, instead of local ELF records")
    for arch in TARGETS.values():
        parser.add_argument("--"+arch+"-native-pins", nargs=2, action=Once,
                            metavar=("ARCHIVE_SHA256", "INVENTORY_SHA256"))
    for name in ("vendor-dir","output"):
        parser.add_argument("--"+name, type=Path, required=True, action=Once)
    parser.add_argument("--with-start-tools", action=Once, nargs=0, default=False,
                        help="include offline first-start review tools separately; requires --with-local-actor")
    parser.add_argument("--with-media-tools", action=Once, nargs=0, default=False,
                        help="include stage-media dependencies in the offline workstation; requires --with-start-tools")
    parser.add_argument("--include-runtime-notices", action=Once, nargs=0, default=False,
                        help="append tracked frontend and linked-runtime notice evidence for separate review")
    parser.add_argument("--with-local-actor", action=Once, nargs=0, default=False, help="also build the separate local actor; not a QTS bridge")
    try:
        args = parser.parse_args(argv)
        prepare(args)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        parser.exit(1, "QDK input preparation refused: check source, tools, approved products, "
                       "vendor files and new output on Linux with renameat2(RENAME_NOREPLACE)\n")
    if args.target:
        print(f"Unapproved QDK input: {args.target} only. Independently review {args.target}/review.json before build-qpkg.py.")
    else:
        print("Unapproved QDK inputs: x86_64 and arm_64. Independently review both rosters before qbuild.")


if __name__ == "__main__":
    main()
