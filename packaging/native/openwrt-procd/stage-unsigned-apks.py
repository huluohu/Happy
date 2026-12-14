#!/usr/bin/env python3
"""Prepare two unsigned OpenWrt 25.12.6 APKs for private inspection only. Never sign or install."""
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import os
from pathlib import Path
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


def project(args, work, observed):
    """Verify both compressed inputs first. Never write a complete decompressed tar."""
    native.require(os.uname().machine == "x86_64", "Expected Linux x86-64")
    inputs = {}
    for arch, (name, digest) in pair.OFFICIAL.items():
        path = getattr(args, arch+"_imagebuilder")
        native.require(path.is_absolute() and path.name == name and path.resolve(strict=True) == path
                       and path.lstat().st_nlink == 1, "Expected canonical ImageBuilder")
        data = stage.read_input(path, 48 << 20, observed=observed)
        native.require(hashlib.sha256(data).hexdigest() == digest, "ImageBuilder digest differs")
        inputs[arch] = data
    for arch in pair.OFFICIAL:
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
    with stage.private_output(output) as dest, ExitStack() as scope:
        pair.outside_release(output, dest[1])
        inputs = pair.staged.FreshProducts(native, ROOT, vars(args), scope, args.fresh_root, args.fresh_pins)
        native.require(inputs.source["sourceTree"] == args.tree, "Unexpected tree")
        programs = {}
        for arch in pair.OFFICIAL:
            product = inputs.products.product(arch, offline_metadata=True)
            native.require(product["sha256"] == getattr(args, arch+"_sha256"), "Wrong program")
            programs[arch] = product
        inputs.check()
        observed = [(p, stage.input_stamp(p.lstat())) for p in inputs.originals]
        observed.extend(inputs.dirs.items())
        work = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix="happy-apk-preview-", dir="/tmp")))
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
                with tempfile.TemporaryDirectory(dir=work) as tmp:
                    data, digest = preview(work/arch, Path(tmp)/arch, source, approved, target, version, observed)
                copies[label] = (name, data)
                artifacts[arch] = dict(filename=name, sha256=digest, size=len(data), binarySha256=approved,
                                       recordSha256=programs[arch]["verificationSHA256"], archiveSha256=archive_pin,
                                       imageBuilderSha256=pair.OFFICIAL[arch][1])
        receipt = native.json_bytes(dict(format="happy-openwrt-25.12-unsigned-apks-v1",
            source=args.revision, tree=args.tree, version=version, nativeVersion=args.native_version,
            webDistSHA256=next(iter(inputs.products.web_pins)), artifacts=artifacts,
            signed=False, deviceQualification="not-run"))
        copies["review"] = ("UNSIGNED.json", receipt)
        inputs.check(final=True)
        native.require(native.source_identity(ROOT) == inputs.source, "Source changed")
        pair.outside_release(output, dest[1])
        stage.publish_copies(output, dest, copies, observed, recheck=True)
        inputs.check()
        native.require(native.source_identity(ROOT) == inputs.source, "Source changed")
    return hashlib.sha256(receipt).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--imagebuilder-release", required=True, choices=("25.12.6",), action=stage.SingleInput)
    for name in ("native-version", "version", "revision", "tree", "amd64-sha256", "arm64-sha256",
                 "fresh-pins", "relocated-product-pins"):
        parser.add_argument("--"+name, required=True, action=stage.SingleInput)
    for name in ("amd64-imagebuilder", "arm64-imagebuilder", "fresh-root", "output"):
        parser.add_argument("--"+name, required=True, action=stage.SingleInput, type=Path)
    args = parser.parse_args()
    try:
        print("unsigned_openwrt_apks_sha256", build(args))
    except (ValueError, OSError, EOFError, KeyError, TypeError, AttributeError,
            tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Unsigned APK preview unconfirmed ({type(exc).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
