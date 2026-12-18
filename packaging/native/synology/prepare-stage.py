#!/usr/bin/env python3
"""Generate private, deterministic DSM 7 inputs and an UNAPPROVED review."""
import argparse
import ctypes
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

SPEC = importlib.util.spec_from_file_location("spk", Path(__file__).with_name("build-spk.py"))
SPK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPK)
need = SPK.need


def publish(stage, output):
    # On the Linux build host publish the complete directory and receipt
    # together. Never replace a concurrent publisher, even an empty directory.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "DSM output requires renameat2(RENAME_NOREPLACE)")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd, no_replace = -100, 1
    if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(output), no_replace):
        raise OSError(ctypes.get_errno(), "could not publish DSM output without replacement")


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode()


# Keep in native plan order. Only the separately reviewed package.tgz digest
# approves these bytes; neither the checkout nor this stage supplies authority.
READBACK_PROFILE = "staged-media-v2-read-only"
READBACK = ("scripts/export-dsm-folder-copy.py", "scripts/verify-native-folder-copy.py",
            "packaging/native/synology/backup-pair.py", "docker/cold-storage-pair.py",
            "docker/restore-cold-volume.py", "docker/stage-cold-restore.py", "docker/verify-cold-backup.py")


SETUP_TOOLS = ("import-password-policy.py", "import-management-tls.py", "configure-launch.py")


def current_maintenance_pins():
    return {"share/happy/maintenance/"+name: SPK.pinned(SPK.regular_at(
        Path(__file__).with_name(name), None, SPK.META.MAX_INPUT))
        for name in ("lifecycle.py", "backup-pair.py", *SETUP_TOOLS)}


def readback_members(backup=None):
    root = Path(__file__).resolve().parents[3]
    extra = tuple((SPK.READBACK_ROOT+"/"+path, 0o644,
                   backup if backup is not None and path == "packaging/native/synology/backup-pair.py"
                   else SPK.regular_at(root/path, None, SPK.META.MAX_INPUT)) for path in READBACK)
    # The installed reader and offline plan issuer use this same ceiling.
    need(all(0 < len(data) <= SPK.META.MAX_INPUT for _, _, data in extra), "oversized DSM readback source")
    return extra


def payload(product, review, code, backup, *, stage_readback=False):
    source = encode(dict(revision=review["revision"], tree=review["tree"], sha256=review["binarySHA256"]))
    # These manual commands use the same sibling lifecycle.py as the backup
    # tool. They are ordinary payload files, never DSM lifecycle callbacks.
    setup = tuple(("share/happy/maintenance/"+name, 0o644,
                   SPK.regular_at(Path(__file__).with_name(name), None, SPK.META.MAX_INPUT))
                  for name in SETUP_TOOLS)
    extra = readback_members(backup) if stage_readback else ()
    output = io.BytesIO()
    # Reviewed payloads must replay across the Python 3.15 default change (9 to 6).
    with gzip.GzipFile(fileobj=output, mode="wb", compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, mode, data in (("bin/happy", 0o755, product),
                                     ("share/source.json", 0o644, source),
                                     ("share/happy/maintenance/lifecycle.py", 0o644, code),
                                     ("share/happy/maintenance/backup-pair.py", 0o644, backup), *setup, *extra):
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size = mode, len(data)
                archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def generated_content(binary, review, icons, *, stage_readback=False):
    """Reproduce stock SPK members without writing a stage or executing the product."""
    version = review["version"]
    info = (f'package="Happy"\nversion="{version}"\narch="{review["dsmArch"]}"\n'
            f'os_min_ver="{review["minimumDSM"]}"\nmaintainer="Happy Team"\ndescription="Happy native service"\n')
    code = SPK.regular_at(Path(__file__).with_name("lifecycle.py"), None, SPK.META.MAX_INPUT)
    need(b"\nHAPPY_PY\n" not in code and code.endswith(b"\n"), "invalid embedded callback")
    backup = SPK.regular_at(Path(__file__).with_name("backup-pair.py"), None, SPK.META.MAX_INPUT)
    content = {"INFO": (0o644, info.encode()),
               "conf/privilege": (0o644, encode({"defaults": {"run-as": "package"}})),
               "package.tgz": (0o644, payload(
                   binary, review, code, backup, stage_readback=stage_readback))}
    for name in SPK.ICONS:
        content[name] = (0o644, SPK.regular_at(icons/name, None, SPK.CHUNK))
    for hook in SPK.HOOKS:
        prefix = ('#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\n'
                  f'exec /usr/bin/python3 -IBS - {hook} {review["binarySHA256"]} {version} "$@" <<\'HAPPY_PY\'\n')
        content["scripts/"+hook] = (0o755, prefix.encode()+code+b"HAPPY_PY\n")
    return content


def prepare(args):
    need(SPK.META.identifiers("Happy", args.version, args.dsm_arch, args.minimum_dsm)
         and args.dsm_arch in SPK.META.PAYLOAD_MACHINE
         and all(SPK.valid(SPK.GIT, oid) for oid in (args.revision, args.tree)), "invalid source or DSM target")
    # Every generated hook uses DSM's permanent var directory (SYNOPKG_PKGVAR).
    # The generic SPK metadata parser also accepts stages with different hooks.
    SPK.require_generated_minimum(args.minimum_dsm)
    need(args.output.is_absolute() and args.output.parent.resolve(strict=True) == args.output.parent
         and not args.output.parent.stat().st_mode & 0o022, "private absolute destination required")
    arch = next(k for k, v in SPK.MACHINES.items() if v == SPK.META.PAYLOAD_MACHINE[args.dsm_arch])
    binary = SPK.regular_at(args.binary, None, 64 << 20, 0o755)
    need(SPK.pinned(binary) == args.binary_sha256, "binary differs from approved digest")
    review = dict(format=SPK.FORMAT, package="Happy", version=args.version,
                  dsmArch=args.dsm_arch, minimumDSM=args.minimum_dsm, elfArch=arch,
                  revision=args.revision, tree=args.tree, binarySHA256=args.binary_sha256)
    content = generated_content(binary, review, args.icons, stage_readback=getattr(args, "stage_readback", False))
    SPK.validate_stage(content, review)
    SPK.validate_payload(content["package.tgz"][1], review)
    review["files"] = {name: SPK.pinned(raw) for name, (_, raw) in content.items()}
    args.output.mkdir(mode=0o700)
    stage = args.output/"stage"
    stage.mkdir(mode=0o700)
    for folder in ("scripts", "conf"):
        (stage/folder).mkdir(mode=0o700)
    for name, (mode, raw) in content.items():
        with (stage/name).open("xb") as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), mode)
    need(SPK.read_stage(stage, review) == content, "stage readback differs")
    with (args.output/"review.json").open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(encode(review))
    return review


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--stage-readback", action="store_true",
                        help="include seven offline DSM readback sources for review; no hook or grant")
    for key in ("binary", "icons", "output"):
        parser.add_argument("--"+key, type=Path, required=True)
    for key in ("binary-sha256", "revision", "tree", "minimum-dsm", "version", "dsm-arch"):
        parser.add_argument("--"+key, required=True)
    try:
        args = parser.parse_args(argv)
        output = args.output
        need(output.is_absolute() and not os.path.lexists(output)
             and output.parent.resolve(strict=True) == output.parent
             and not output.parent.stat().st_mode & 0o022, "new private absolute destination required")
        with tempfile.TemporaryDirectory(prefix=".happy-dsm-stage-", dir=output.parent) as tmp:
            args.output = Path(tmp)/"proposal"
            review = prepare(args)
            # Read back the unapproved roster alongside its complete stage.
            # This does not grant approval or compute a substitute review pin.
            need(SPK.regular_at(args.output/"review.json", None, SPK.META.MAX_INPUT)
                 == encode(review), "review readback differs")
            publish(args.output, output)
    except (ValueError, OSError, tarfile.TarError) as error:
        parser.exit(1, f"stage refused: {error}\n")


if __name__ == "__main__":
    main()
