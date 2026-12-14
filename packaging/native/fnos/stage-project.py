#!/usr/bin/env python3
"""Make a fresh fnpack project + detached file lock from approved native inputs."""

import argparse
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import struct
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
custody = runpy.run_path(str(HERE / "installer-input-preflight.py"))
metadata = runpy.run_path(str(HERE / "render-project-metadata.py"))["metadata"]
need, unique = custody["need"], custody["unique"]
NOTICES = "licenses/runtime/"
ICONS = {"ICON.PNG": 80, "ICON_256.PNG": 256}
ICON_LIMIT = 2 << 20
# These files accompany the native Happy program. Never copy arbitrary
# license-directory entries, host tools, user documents or package scripts.
DISTRIBUTION = {"THIRD_PARTY_NOTICES.md": 1 << 20, "core.cdx.json": 16 << 20,
                "web.cdx.json": 16 << 20, "licenses/Vue-MIT.txt": 1 << 20,
                "licenses/ip2region-MIT.md": 1 << 20}
HOOKS = ("install_init", "install_callback", "upgrade_init", "upgrade_callback",
         "uninstall_init", "uninstall_callback", "config_init", "config_callback")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reviewed(path, expected, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input file")
        data = f.read(info.st_size + 1)
        need(len(data) == info.st_size and digest(data) == expected, "input differs from release pin")
        return data


def check_tar_end(archive, limit):
    # TarFile can stop at a single zero block, before gzip validates its
    # trailer. Require both USTAR blocks, allow whole-block zero padding,
    # and consume through EOF within the caller's expanded size limit.
    end = archive.offset
    need(0 < end <= limit - 1024, "missing space for archive terminator")
    archive.fileobj.seek(end)
    size = end
    while True:
        block = archive.fileobj.read(min(64 << 10, limit - size + 1))
        if not block:
            break
        size += len(block)
        need(size <= limit and not block.strip(b"\0"), "invalid trailing data")
    need(size - end >= 1024 and size % 512 == 0, "incomplete archive terminator")


def check_product(elf):
    need(len(elf) >= 64 and elf[:7] == b"\x7fELF\x02\x01\x01"
         and struct.unpack_from("<HHI", elf, 16) in {(2, 62, 1), (3, 62, 1)}
         and struct.unpack_from("<H", elf, 52)[0] == 64, "expected Linux amd64 executable")
    custody["check_loadable_entry"](elf, elf[:64], len(elf))


def runtime_notices(inventory):
    modules = json.loads(inventory, object_pairs_hook=unique)["modules"]
    licenses = unique([(k, v) for mod in modules.values() for k, v in mod["files"].items()])
    need(licenses and "inventory.json" not in licenses, "empty or ambiguous notice roster")
    licenses["inventory.json"] = digest(inventory)
    for name in licenses:
        custody["components"]("/" + name)
        need("\\" not in name, "invalid notice name")
    return licenses


def project_native(archive, commit):
    # Never extract the archive. Project the native ELF, its distribution
    # records and the reviewed runtime notices from this one pinned archive.
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        members = {}
        epoch = None
        for member in tar:
            # The pinned native builder writes one USTAR source epoch for
            # every entry, including members not shipped in the FPK.
            if epoch is None:
                epoch = member.mtime
            need(type(member.mtime) is int and 0 <= member.mtime < (1 << 33)
                 and member.mtime == epoch, "invalid or mixed native source epoch")
            need(len(members) < 1024 and member.name not in members and member.isreg()
                 and not member.issparse() and member.offset_data + member.size <= 256 << 20,
                 "unexpected native archive layout")
            members[member.name] = member
        check_tar_end(tar, 256 << 20)

        def read(name, cap):
            item = members.get(name)
            need(item is not None and 0 < item.size <= cap, "missing or invalid native member")
            with tar.extractfile(item) as f:
                data = f.read(cap + 1)
            need(len(data) == item.size, "truncated native member")
            return data

        manifest = json.loads(read("manifest.json", 256 << 10), object_pairs_hook=unique)
        need(manifest["format"] == "happy-native-linux-v1" and manifest["os"] == "linux"
             and manifest["arch"] == "amd64" and manifest["cgoEnabled"] is False
             and re.fullmatch("[a-f0-9]{40}", commit) and manifest["sourceCommit"] == commit
             and re.fullmatch("[a-f0-9]{40}", manifest["sourceTree"]), "wrong native source or platform")
        # The Linux ABI1 contract in manifest.go and build-native-forward-v1.py
        # is stricter than a format label or an amd64 ELF header alone.
        need(type(manifest.get("adapterABI")) is int and manifest["adapterABI"] == 1
             and manifest.get("cliProfile") == "happy-060bf561-v1" and manifest.get("isa") == "v1",
             "expected the Linux amd64 v1 ABI1 launch profile")
        pins = unique([(row["path"], row) for row in manifest["files"]])
        need(set(pins) == members.keys() - {"manifest.json"}, "native file roster differs")

        def verified(name, limit, mode):
            data = read(name, limit)
            pin = pins[name]
            need(type(pin["mode"]) is int and type(pin["size"]) is int
                 and pin["mode"] == members[name].mode == mode and pin["size"] == len(data)
                 and pin["sha256"] == digest(data), "native member differs from manifest")
            return data

        elf = verified("happy", custody["ELF_MAX_BYTES"], 0o755)
        check_product(elf)
        inventory = verified(NOTICES + "inventory.json", 1 << 20, 0o644)
        licenses = runtime_notices(inventory)
        need({name for name in members if name.startswith(NOTICES)} == {NOTICES + n for n in licenses},
             "notice roster differs")
        result = {"app/bin/happy": (elf, 0o755)}
        for name, cap in DISTRIBUTION.items():
            result["app/share/happy/" + name] = verified(name, cap, 0o644), 0o644
        for name, expected in licenses.items():
            data = verified(NOTICES + name, 1 << 20, 0o644)
            need(digest(data) == expected, "runtime notice differs from inventory")
            result["app/share/happy/notices/" + name] = data, 0o644
        return manifest["sourceTree"], result, epoch


def set_epoch(fd, epoch):
    timestamp = epoch * 1_000_000_000
    os.utime(fd, ns=(timestamp, timestamp))
    need(os.fstat(fd).st_mtime_ns == timestamp, "cannot represent native source epoch")


def package_owned(version):
    """Commands, helpers and controls from this trusted source revision."""
    members = {name: (value.encode(), 0o644) for name, value in metadata(version).items()}
    for name in ("happy-fnos-lifecycle.py", "owned-worker.py", "installer-input-preflight.py",
                 "configure-launch.py"):
        members["app/libexec/" + name] = (HERE / name).read_bytes(), 0o644
    members["cmd/main"] = (HERE / "cmd/main").read_bytes(), 0o755
    for name in HOOKS:
        members["cmd/" + name] = (HERE / "cmd/hook").read_bytes(), 0o755
    return members


def check_icon(name, data):
    size = ICONS[name]
    need(data[:16] == b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" and data[16:24] == struct.pack(">II", size, size),
         "unexpected icon format or size")


def stage(bundle, sha256, source, version, icons, icon_sha256, large_icon_sha256, output, *, expected_epoch=None):
    owned = package_owned(version)
    tree, members, epoch = project_native(reviewed(bundle, sha256, 128 << 20), source)
    if expected_epoch is not None:
        need(type(expected_epoch) is int and epoch == expected_epoch, "native source epoch differs from checkout")
    members.update(owned)
    for name, pin in (("ICON.PNG", icon_sha256), ("ICON_256.PNG", large_icon_sha256)):
        data = reviewed(icons / name, pin, ICON_LIMIT)
        check_icon(name, data)
        members[name] = data, 0o644
    # Only publish a lock after re-reading the complete closed project. No
    # scaffold, approvals, target state, launch credentials or signing files.
    output.mkdir(mode=0o700)
    project = output / "Happy"
    project.mkdir(mode=0o755)
    (project / "wizard").mkdir(mode=0o755)
    lock = {"format": "happy-fnos-project-v1", "sourceCommit": source, "sourceTree": tree,
            "archiveSHA256": sha256, "version": version, "members": {}}
    for name, (data, mode) in sorted(members.items()):
        dest = project / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            set_epoch(f.fileno(), epoch)
    # Stamp directories only after creating their last child, including
    # the empty wizard directory. Never follow a substituted symlink.
    for dest in (project, *project.rglob("*")):
        name = str(dest.relative_to(project))
        info = dest.lstat()
        if stat.S_ISDIR(info.st_mode):
            need(name in (".", "wizard") or any(k.startswith(name + "/") for k in members), "extra directory")
            fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                need(os.path.samestat(os.fstat(fd), info), "project directory changed")
                os.fchmod(fd, 0o755)
                set_epoch(fd, epoch)
            finally:
                os.close(fd)
            continue
        need(name in members and stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "extra project member")
        data, mode = members[name]
        need(info.st_mtime_ns == epoch * 1_000_000_000, "project member epoch mismatch")
        need(stat.S_IMODE(info.st_mode) == mode, "project mode mismatch")
        pin = digest(data)
        reviewed(dest, pin, len(data))
        lock["members"][name] = {"sha256": pin, "bytes": len(data), "mode": mode}
    need(lock["members"].keys() == members.keys(), "missing project member")
    with (output / "Happy.lock.json").open("x", encoding="utf-8") as f:
        json.dump(lock, f, sort_keys=True, indent=2)
        f.write("\n")
    expected = (json.dumps(lock, sort_keys=True, indent=2) + "\n").encode()
    reviewed(output / "Happy.lock.json", digest(expected), len(expected))


def publish(stage, output):
    # Never replace a racing publisher, even if it created an empty directory.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd, no_replace = -100, 1
    if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(output), no_replace):
        raise OSError(ctypes.get_errno(), "fnOS output requires renameat2(RENAME_NOREPLACE)")


def stage_review(output, **inputs):
    # Only the standalone review command publishes a project. The FPK
    # builder already regenerates its stage inside a private workspace.
    if os.path.lexists(output):
        raise FileExistsError("fnOS review output already exists")
    with tempfile.TemporaryDirectory(prefix=".fnos-review-", dir=output.parent) as temp:
        pending = Path(temp) / "review"
        stage(output=pending, **inputs)
        publish(pending, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("bundle", "sha256", "source", "version", "icons", "icon-sha256", "large-icon-sha256", "output"):
        parser.add_argument("--" + option, required=True,
                            type=Path if option in ("bundle", "icons", "output") else str)
    try:
        stage_review(**vars(parser.parse_args()))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError, EOFError) as error:
        parser.error(str(error))
