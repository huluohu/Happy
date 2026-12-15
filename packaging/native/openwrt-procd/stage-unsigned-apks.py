#!/usr/bin/env python3
"""Prepare one or two unsigned OpenWrt 25.12.6 APKs, optionally with both 24.10 IPKs, for private inspection only. Never sign or install."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("happy_apk_pair", Path(__file__).with_name("build-native-apks.py"))
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
ROOT, native, apk = pair.ROOT, pair.native, pair.apk
stage = apk.STAGE
MAX_TAR = 512 << 20


def scratch_argument(raw):
    path = Path(raw)
    if not path.is_absolute() or str(path) != raw or not apk.TOOL_PATH.fullmatch(raw):
        raise argparse.ArgumentTypeError("Use a canonical absolute private scratch directory")
    return path


def private_chain(path):
    chain = []
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        mode = stat.S_IMODE(info.st_mode)
        native.require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.geteuid())
                       and (not mode & 0o022 or (info.st_uid == 0 and mode & stat.S_ISVTX)),
                       "Unexpected scratch ancestor")
        chain.append((info.st_dev, info.st_ino, info.st_uid, mode))
    native.require(chain[-1][2:] == (os.geteuid(), 0o700) and path.resolve(strict=True) == path,
                   "Expected a private canonical 0700 directory")
    return chain


def check_backing(rows, locations):
    # Resolve the live mount ID of each open directory, not the first textual
    # prefix. A writable subtree can be stacked over a read-only parent view.
    def coordinates(row):
        native.require(len(row) >= 6 and all(p.startswith("/") and "\\" not in p and
                       ".." not in Path(p).parts for p in row[3:5]), "Ambiguous mount paths")
        return Path(row[3]), Path(row[4])

    def overlaps(a, b):
        return a.is_relative_to(b) or b.is_relative_to(a)

    mount, scratch, device = locations[0]
    for index, (mid, path, dev) in enumerate(locations):
        selected = [r for r in rows if r and r[0] == mid]
        native.require(len(selected) == 1 and len(selected[0]) >= 6 and selected[0][2] == dev,
                       "Unknown backing device")
        base, point = coordinates(selected[0])
        backing = base / path.relative_to(point)
        if index == 0:
            native.require("rw" in selected[0][5].split(","), "Read-only scratch")
            location = backing
        elif dev == device:
            native.require(not overlaps(location, backing), "Scratch overlaps a protected path")

    for row in rows:
        if row[2] != device or row[0] == mount:
            continue
        base, point = coordinates(row)
        if not overlaps(base, location):
            continue
        native.require("ro" in row[5].split(",") and not point.is_relative_to(scratch)
                       and not any(point.is_relative_to(path) for _, path, _ in locations[1:]),
                       "Unexpected scratch alias")


def isolated_mount(root, fd, inputs):
    def describe(path, held):
        info = os.fstat(held)
        ids = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{held}").read_text().splitlines()
               if line.startswith("mnt_id:")]
        native.require(len(ids) == 1 and os.path.samestat(info, path.lstat()), "Directory changed")
        return ids[0], path, f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"

    locations = [describe(root, fd)]
    with ExitStack() as scope:
        for folder in inputs:
            held = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            scope.callback(os.close, held)
            locations.append(describe(folder, held))
        rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
        check_backing(rows, locations)


class ScratchChanged(ValueError):
    """Leave an ambiguous workspace for the operator, including any enclosing child."""


@contextmanager
def private_child(parent):
    chain = private_chain(parent)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    with ExitStack() as scope:
        fd = os.open(parent, flags)
        scope.callback(os.close, fd)
        native.require(shutil.rmtree.avoids_symlink_attacks and os.path.samestat(os.fstat(fd), parent.lstat())
                       and private_chain(parent) == chain, "Scratch directory changed")
        name = "happy-apk-" + secrets.token_hex(16)
        os.mkdir(name, mode=0o700, dir_fd=fd)
        child = parent/name
        held = os.open(name, flags, dir_fd=fd)
        scope.callback(os.close, held)
        pin = os.fstat(held)

        def check():
            try:
                native.require(private_chain(child)[:-1] == chain and os.path.samestat(child.lstat(), pin)
                               and os.path.samestat(os.stat(name, dir_fd=fd, follow_symlinks=False), pin),
                               "Scratch changed")
            except (ValueError, OSError) as error:
                raise ScratchChanged("Inspect changed private workspace") from error

        check()
        ambiguous = False
        try:
            yield child
        except ScratchChanged:
            ambiguous = True
            raise
        finally:
            # Do not recursively remove a nested replacement on outer unwind.
            if not ambiguous:
                check()
                shutil.rmtree(name, dir_fd=fd)


def scratch_workspace(args, scope, observed):
    root = args.scratch_root
    if root is None:
        return None
    chain = private_chain(root)
    inputs = [ROOT, args.fresh_root, args.output.parent]
    for folder in inputs:
        native.require(folder.resolve(strict=True) == folder and root != folder
                       and folder not in root.parents and root not in folder.parents,
                       "Keep scratch separate from source, stage and output")
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    scope.callback(os.close, fd)
    isolated_mount(root, fd, inputs)
    native.require(private_chain(root) == chain and os.path.samestat(os.fstat(fd), root.lstat())
                   and not os.listdir(fd), "Use an empty private scratch directory")
    work = scope.enter_context(private_child(root))
    native.require(private_chain(root) == chain and os.path.samestat(os.fstat(fd), root.lstat())
                   and os.listdir(fd) == [work.name],
                   "Scratch root changed")
    observed.append((root, stage.input_stamp(os.fstat(fd))))
    return work


def subdir(args, work):
    return private_child(work) if args.scratch_root else tempfile.TemporaryDirectory(dir=work)


def project(args, work, observed, *, only=None):
    """Verify every selected compressed input first. Never write a complete decompressed tar."""
    native.require(os.uname().machine == "x86_64", "Expected Linux x86-64")
    inputs = {}
    approved = pair.OFFICIAL if only is None else {only: pair.OFFICIAL[only]}
    for arch, (name, digest) in approved.items():
        path = getattr(args, arch+"_imagebuilder") if only is None else args.imagebuilder
        native.require(path.is_absolute() and path.name == name and path.resolve(strict=True) == path
                       and path.lstat().st_nlink == 1, "Expected canonical ImageBuilder")
        data = stage.read_input(path, 48 << 20, observed=observed)
        native.require(hashlib.sha256(data).hexdigest() == digest, "ImageBuilder digest differs")
        inputs[arch] = data
    for arch in approved:
        # ZstdFile over immutable bytes can rewind. Count through EOF before
        # the unchanged tar projector validates every member and selects tools.
        with pair._zstd_reader(inputs.pop(arch)) as stream:
            total = 0
            while block := stream.read(1 << 20):
                total += len(block)
                native.require(total <= MAX_TAR, "Oversized ImageBuilder")
            native.require(stream.seekable() and stream.seek(0) == 0, "Rewindable decoder required")
            pair._project_tools(stream, arch, work/arch)
        for path in (work/arch).rglob("*"):
            observed.append((path, stage.input_stamp(path.lstat())))


def unchanged(observed):
    native.require(all(p.resolve(strict=True) == p and stage.input_stamp(p.lstat()) == pin
                       for p, pin in observed), "Preview input or tool changed")


def preview(host, work, archive, approved, target, version, observed):
    tool, fakeroot, faked, library = apk.packaging_tools(host)
    work.mkdir(mode=0o700)
    keys = work/"empty"
    keys.mkdir(mode=0o700)
    root, output = work/"root", work/"package.apk"
    sizes, docs = apk.stage_payload(archive, approved, root, target)
    expected = apk.current_profile(root, approved)
    expected.update(docs)
    env = dict(PATH=str(host/"bin")+":/usr/bin:/bin", STAGING_DIR_HOST=str(host),
               HOME=str(work), LANG="C", TZ="UTC", SOURCE_DATE_EPOCH="0")
    offline = [str(tool), "--no-network", "--no-cache", "--no-logfile",
               "--repositories-file", "/dev/null", "--keys-dir", str(keys)]
    command = [str(fakeroot), "-l", str(library), "-f", str(faked), "--", *offline, "mkpkg",
               "--info", "name:happy", "--info", "version:"+version, "--info", "arch:"+apk.APK_ARCH[target],
               "--info", "description:"+apk.DESCRIPTION, "--info", "license:LicenseRef-Happy",
               "--info", "origin:happy", "--info", "depends:"+" ".join(apk.APK_RUNTIME_DEPENDS),
               "--files", str(root), "--output", str(output)]
    unchanged(observed)
    subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=120)
    unchanged(observed)
    # adbdump is a metadata reader, not authentication. Never invoke the
    # trusted repository, certificate or installation paths for a preview.
    fd = os.open(output, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        native.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid(),
                       "Unexpected APK output")
        pin = stage.input_stamp(info)
        digest = apk.bounded_fd_sha256(f, info.st_size)
        metadata = apk.bounded_adbdump([*offline, "adbdump", "--format", "json", f"/proc/self/fd/{fd}"], env, fd)
        apk.verify_current_metadata(metadata, version, target, expected, sizes)
        f.seek(0)
        data = f.read(info.st_size+1)
        native.require(len(data) == info.st_size and hashlib.sha256(data).hexdigest() == digest
                       and stage.input_stamp(os.fstat(fd)) == stage.input_stamp(output.lstat()) == pin,
                       "Preview changed during readback")
    unchanged(observed)
    return data, digest


def build(args):
    output, version = args.output, args.version
    native.require(ROOT not in output.parents and apk.VERSION.fullmatch(version), "Invalid preview request")
    native.require(Path("/tmp").resolve(strict=True) == Path("/tmp"), "Canonical /tmp required")
    ipks = None
    if getattr(args, "include_ipks", None):
        ipks = pair.load("preview_ipks", pair.HERE / "build-native-ipks.py")
        ipks.ipk.publication_target(output)
    with stage.private_output(output) as dest, ExitStack() as scope:
        pair.outside_release(output, dest[1])
        observed = []
        work = scratch_workspace(args, scope, observed)
        verification = private_child(work) if work else None
        inputs = pair.staged.FreshProducts(native, ROOT, vars(args), scope, args.fresh_root,
                                           args.fresh_pins, verification=verification)
        native.require(inputs.source["sourceTree"] == args.tree, "Unexpected tree")
        programs = {}
        for arch in pair.OFFICIAL:
            product = inputs.products.product(arch, offline_metadata=True)
            native.require(product["sha256"] == getattr(args, arch+"_sha256"), "Wrong program")
            programs[arch] = product
        inputs.check()
        observed.extend((p, stage.input_stamp(p.lstat())) for p in inputs.originals)
        observed.extend(inputs.dirs.items())
        if work is None:
            work = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix="happy-apk-preview-", dir="/tmp")))
        unchanged(observed)
        project(args, work, observed)
        artifacts, copies = {}, {}
        with apk.source_notices(args.revision):
            for arch, archive_pin in zip(programs, args.fresh_pins.split(",")):
                target = "linux-"+arch
                label = apk.APK_ARCH[target]
                name = f"happy-{version}-{label}.apk"
                approved = programs[arch]["sha256"]
                source = apk.FreshArchive(args.fresh_root/target/"happy.tar.gz", archive_pin)
                inputs.check()
                with subdir(args, work) as tmp:
                    data, digest = preview(work/arch, Path(tmp)/arch, source, approved, target, version, observed)
                copies[label] = (name, data)
                artifacts[arch] = dict(filename=name, sha256=digest, size=len(data), binarySha256=approved,
                                       recordSha256=programs[arch]["verificationSHA256"], archiveSha256=archive_pin,
                                       imageBuilderSha256=pair.OFFICIAL[arch][1])
        schema = "happy-openwrt-25.12-unsigned-apks-v1"
        if ipks:
            inputs.check()
            ipk_rows, ipk_copies = ipks.unsigned_packages(args, programs)
            labels = {"x86_64", "aarch64_generic"}
            native.require(set(ipk_copies) == set(copies) == labels and
                           set(ipk_rows) == set(artifacts) == {"amd64", "arm64"},
                           "Expected exactly two APKs and two IPKs")
            for arch in programs:
                label = apk.APK_ARCH["linux-" + arch]
                native.require(ipk_rows[arch]["architecture"] == label and
                               all(artifacts[arch][key] == ipk_rows[arch][key] for key in
                                   ("binarySha256", "archiveSha256", "recordSha256")),
                               "IPK and APK inputs differ")
                artifacts[arch]["architecture"] = label
            # One no-replace publication only, after both formats pass readback.
            copies = {"apk-"+key: item for key, item in copies.items()}
            copies.update({"ipk-"+key: item for key, item in ipk_copies.items()})
            artifacts = dict(apk=artifacts, ipk=ipk_rows)
            schema = "happy-openwrt-25.12-24.10-unsigned-v1"
        receipt = native.json_bytes(dict(format=schema,
            source=args.revision, tree=args.tree, version=version, nativeVersion=args.native_version,
            webDistSHA256=next(iter(inputs.products.web_pins)), artifacts=artifacts,
            signed=False, deviceQualification="not-run"))
        copies["review"] = ("UNSIGNED.json", receipt)
        inputs.check(final=True)
        native.require(native.source_identity(ROOT) == inputs.source, "Source changed")
        pair.outside_release(output, dest[1])
        if ipks:
            ipks.ipk.publication_target(output)
        if args.scratch_root:
            observed.append((work, stage.input_stamp(work.lstat())))
        stage.publish_copies(output, dest, copies, observed, recheck=True)
        inputs.check()
        native.require(native.source_identity(ROOT) == inputs.source, "Source changed")
    return hashlib.sha256(receipt).hexdigest()


def single(args):
    """Preview one approved leg. Never infer a matching peer or issue a pair receipt."""
    output, target = args.output, args.single
    arch = target.removeprefix("linux-")
    native.package_request([args.native_version])
    pins = (args.record_sha256, args.archive_sha256, args.sha256)
    native.require(len(set(pins)) == 3 and all(stage.SHA256.fullmatch(p) and p != "0"*64 for p in pins)
                   and apk.VERSION.fullmatch(args.version), "Invalid approvals or version")
    native.require(ROOT not in output.parents and args.fresh_root not in output.parents
                   and Path("/tmp").resolve(strict=True) == Path("/tmp"), "Separate private paths required")
    source = native.source_identity(ROOT)
    native.require(source["sourceCommit"] == args.revision and source["sourceTree"] == args.tree,
                   "Different approved source")
    record = native.record_path(ROOT, args.native_version, arch, "product")
    rel = Path("bin/packages")/f"happy-{args.native_version}-{target}"/"happy"
    folder = args.fresh_root/target
    archive = folder/"happy.tar.gz"
    observed = []
    for directory in (args.fresh_root, folder):
        info = directory.lstat()
        native.require(directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
                       and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                       "Private stage directory required")
        observed.append((directory, stage.input_stamp(info)))
    native.require(set(folder.iterdir()) == {archive} and archive.lstat().st_uid == os.geteuid()
                   and stat.S_IMODE(archive.lstat().st_mode) == 0o600, "Invalid stage layout")

    def check():
        unchanged(observed)
        native.require(not os.path.lexists(ROOT/rel) and native.source_identity(ROOT) == source,
                       "Source changed or loose program present")

    with stage.private_output(output) as dest, ExitStack() as scope:
        pair.outside_release(output, dest[1])
        work = scratch_workspace(args, scope, observed)
        if work is None:
            work = Path(scope.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
        check()
        # Only the selected leg is materialized. Release its verification
        # copy before projecting host tools or creating the packaging tree.
        with subdir(args, work) as verify:
            root = Path(verify)
            for path, pin, dst, limit in ((record, args.record_sha256, root/record.relative_to(ROOT), 16 << 20),
                                         (archive, args.archive_sha256, root/rel, stage.MAX_ARCHIVE)):
                native.OpenWrtProducts.stamp(path)
                raw = stage.read_input(path, limit, observed=observed)
                native.require(hashlib.sha256(raw).hexdigest() == pin, "Unapproved input")
                if path == archive:
                    raw = pair.staged.binary_from_stage(raw, target, args.sha256)
                dst.parent.mkdir(mode=0o700, parents=True)
                with dst.open("xb") as f:
                    os.fchmod(f.fileno(), 0o600)
                    f.write(raw)
                del raw
            product = native._verified_program(root, args.native_version, arch, "product", source,
                                               args.record_sha256, offline_metadata=True)
            web = native.product_web_pin(root, args.native_version, arch, product)
            native.require(web and product["sha256"] == args.sha256, "Expected exact v2 native evidence")
        check()
        project(args, work, observed, only=arch)
        with apk.source_notices(args.revision), subdir(args, work) as scratch:
            data, digest = preview(work/arch, Path(scratch)/arch, apk.FreshArchive(archive, args.archive_sha256),
                                   args.sha256, target, args.version, observed)
        label = apk.APK_ARCH[target]
        name = f"happy-{args.version}-{label}.apk"
        receipt = native.json_bytes(dict(format="happy-openwrt-25.12-unsigned-single-apk-v1",
            source=args.revision, tree=args.tree, target=target, architecture=label, version=args.version,
            nativeVersion=args.native_version, filename=name, size=len(data), sha256=digest,
            binarySha256=args.sha256, recordSha256=args.record_sha256, archiveSha256=args.archive_sha256,
            webDistSHA256=web, imageBuilderSha256=pair.OFFICIAL[arch][1], signed=False, deviceQualification="not-run"))
        check()
        pair.outside_release(output, dest[1])
        copies = {label: (name, data), "review": ("UNSIGNED.json", receipt)}
        if args.scratch_root:
            observed.append((work, stage.input_stamp(work.lstat())))
        stage.publish_copies(output, dest, copies, observed.copy(), recheck=True)
        check()
    return hashlib.sha256(receipt).hexdigest()


def main():
    one = sys.argv[1:2] == ["--single"]
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="For an independent single-architecture preview use --single linux-amd64 or linux-arm64 first.")
    parser.add_argument("--imagebuilder-release", required=True, choices=("25.12.6",), action=stage.SingleInput)
    if one:
        parser.add_argument("--single", required=True, choices=tuple(apk.APK_ARCH), action=stage.SingleInput)
    else:
        parser.add_argument("--include-ipks", choices=("24.10",), action=stage.SingleInput,
                            help="Also stage both unsigned opkg packages in the same new directory")
    approvals = ("sha256", "archive-sha256", "record-sha256") if one else (
        "amd64-sha256", "arm64-sha256", "fresh-pins", "relocated-product-pins")
    hosts = ("imagebuilder",) if one else ("amd64-imagebuilder", "arm64-imagebuilder")
    for name in ("native-version", "version", "revision", "tree", *approvals):
        parser.add_argument("--"+name, required=True, action=stage.SingleInput)
    for name in (*hosts, "fresh-root", "output"):
        parser.add_argument("--"+name, required=True, action=stage.SingleInput, type=Path)
    parser.add_argument("--scratch-root", action=stage.SingleInput, type=scratch_argument,
                        help="Existing empty 0700 directory outside source, fresh and output trees")
    args = parser.parse_args()
    try:
        if one:
            print("unsigned_openwrt_apk_sha256", single(args))
        else:
            label = "unsigned_openwrt_apks_ipks_sha256" if args.include_ipks else "unsigned_openwrt_apks_sha256"
            print(label, build(args))
    except (ValueError, OSError, EOFError, KeyError, TypeError, AttributeError,
            tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Unsigned APK preview unconfirmed ({type(exc).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
