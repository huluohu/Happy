#!/usr/bin/env python3
"""Restore a checked Happy snapshot into a distinct, verified Docker volume."""
import hashlib
import importlib.util
import json
import os
import posixpath
from pathlib import Path
import re
import secrets
import selectors
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

sys.dont_write_bytecode = True
module = importlib.util.spec_from_file_location(
    "happy_stage_restore", Path(__file__).with_name("stage-cold-restore.py")
)
stage_tool = importlib.util.module_from_spec(module)
module.loader.exec_module(stage_tool)
verifier = stage_tool.verifier
UID = "10001:10001"
MOUNT = "/var/lib/happy"
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
DIGEST = re.compile(r"[0-9a-fA-F]{64}")


class OutcomeUnknown(Exception):
    def __init__(self, volume, stage):
        self.volume = volume
        self.stage = stage


def stage_archive(archive, expected, parent):
    return stage_tool.stage(archive, expected, str(parent), with_inventory=True)


def inventory_consumer(items):
    def consume(reader, member, components):
        name = "/".join(components)
        if member.type == tarfile.DIRTYPE:
            if stat.S_IMODE(member.mode) != 0o700:
                raise ValueError
            items[name] = ("dir", 0, "")
            return
        if stat.S_IMODE(member.mode) != 0o600:
            raise ValueError
        digest = hashlib.sha256()
        remaining = member.size
        while remaining:
            n = min(remaining, verifier.CHUNK_BYTES)
            block = reader.read(n)
            if len(block) != n:
                raise ValueError
            digest.update(block)
            remaining -= n
        items[name] = ("file", member.size, digest.hexdigest())
    return consume


def archive_inventory(stream):
    items = {}
    stream.seek(0)
    summary = verifier.cold_volume_layout(stream, inventory_consumer(items))
    if " state_entry=present " not in summary:
        raise ValueError
    return items


def checked_archive_inventory(archive, checksum):
    if not DIGEST.fullmatch(checksum):
        raise ValueError
    items = {}
    actual, summary = verifier.archive_checksum(archive, checksum.lower(), inventory_consumer(items))
    if actual != checksum.lower() or not summary or " state_entry=present " not in summary:
        raise ValueError
    return items


def copy_bounded_readback(command, env, destination, limit, start, timeout=180):
    deadline = time.monotonic() + timeout
    with start(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
               stderr=subprocess.DEVNULL) as process:
        try:
            with selectors.DefaultSelector() as output:
                output.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not output.select(remaining):
                        raise ValueError
                    data = os.read(process.stdout.fileno(), min(verifier.CHUNK_BYTES, limit + 1))
                    if not data:
                        break
                    if len(data) > limit:
                        raise ValueError
                    destination.write(data)
                    limit -= len(data)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining):
                raise ValueError
        finally:
            if process.poll() is None:
                process.kill()


def readback_limit(expected):
    # Both initial and pre-start readbacks must bound temporary bytes before
    # parsing. Allow normal tar headers, padding and gzip overhead.
    tar_bytes = sum(size + 1024 for _, size, _ in expected.values())
    return min(tar_bytes + tar_bytes // 100 + verifier.CHUNK_BYTES,
               verifier.MAX_LAYOUT_BYTES + (16 << 20))


def recheck_restored_volume(archive, checksum, image, volume, *, env, start=subprocess.Popen):
    """Verify a cold volume without invoking Happy, networking, or copy-up."""
    if not IMAGE.fullmatch(image) or not re.fullmatch(r"happy-restore-[a-f0-9]{32}", volume):
        raise ValueError
    expected = checked_archive_inventory(archive, checksum)
    command = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
               "--user", UID, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
               "--pids-limit", "128", "--memory", "512m", "--mount",
               f"type=volume,source={volume},target={MOUNT},readonly,volume-nocopy",
               "--entrypoint", "/bin/tar", image, "--format=ustar", "-C", MOUNT, "-czf", "-", "."]
    with tempfile.TemporaryFile() as snapshot:
        copy_bounded_readback(command, env, snapshot, readback_limit(expected), start)
        try:
            if archive_inventory(snapshot) != expected:
                raise ValueError
        except (tarfile.TarError, UnicodeError, zlib.error) as error:
            raise ValueError from error


def staged_tar(stage, stream):
    # Re-validate the exact byte stream which will be handed to Docker,
    # rather than trusting archive/extraction-dependent path semantics.
    result = subprocess.run(["tar", "--format=ustar", "-C", str(stage), "-czf", "-", "."],
                            stdout=stream, stderr=subprocess.DEVNULL, timeout=180)
    if result.returncode:
        raise ValueError


def send_archive(stage, command, expected):
    with tempfile.TemporaryFile(dir=stage.parent) as snapshot:
        staged_tar(stage, snapshot)
        if archive_inventory(snapshot) != expected:
            raise ValueError
        snapshot.seek(0)
        result = subprocess.run(command, stdin=snapshot, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=180)
        if result.returncode:
            raise ValueError


def verify_volume(stage, command, expected):
    with tempfile.TemporaryFile(dir=stage.parent) as snapshot:
        copy_bounded_readback(command, os.environ, snapshot, readback_limit(expected), subprocess.Popen)
        if archive_inventory(snapshot) != expected:
            raise ValueError


def restore(archive, checksum, parent, image, run=subprocess.run):
    if not IMAGE.fullmatch(image) or not DIGEST.fullmatch(checksum):
        raise ValueError

    def query(args):
        return run(args, capture_output=True, text=True, timeout=15)

    inspect = query(["docker", "image", "inspect", "--format", "{{.Id}}|{{.Config.User}}", image])
    if inspect.returncode or inspect.stdout.strip() != image + "|" + UID:
        raise ValueError
    suffix = secrets.token_hex(16)
    name = "happy-restore-" + suffix
    if query(["docker", "volume", "inspect", name]).returncode == 0:
        raise ValueError

    stage, expected = stage_archive(archive, checksum.lower(), parent)
    inspect_volume = ["docker", "volume", "inspect", "--format",
                      '[{{json .Name}},{{json .Driver}},{{json .Scope}},'
                      '{{json (index .Labels "org.happy.restore-run")}},'
                      '{{json .Mountpoint}},{{json .Options}},{{json .CreatedAt}}]', name]

    def plain_local_identity():
        result = query(inspect_volume)
        if result.returncode or len(result.stdout) > 8192:
            raise ValueError
        fields = json.loads(result.stdout)
        if not isinstance(fields, list) or len(fields) != 7:
            raise ValueError
        actual, driver, scope, label, mountpoint, options, created = fields
        if (actual != name or driver != "local" or scope != "local" or label != suffix
                or options not in (None, {}) or not isinstance(mountpoint, str)
                or not mountpoint.startswith("/") or mountpoint.startswith("//") or mountpoint == "/"
                or posixpath.normpath(mountpoint) != mountpoint or not mountpoint.isprintable()
                or not isinstance(created, str) or not created.strip() or not created.isprintable()):
            raise ValueError
        return mountpoint, created

    try:
        create = query(["docker", "volume", "create", "--driver", "local",
                        "--label", "org.happy.restore-run=" + suffix, name])
        if create.returncode or create.stdout.strip() != name:
            raise ValueError
        volume_identity = plain_local_identity()
        base = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                "--read-only", "--user", UID, "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true", "--pids-limit", "128", "--memory", "512m"]
        mount = "type=volume,source=" + name + ",target=" + MOUNT
        # A new named volume gets image-directory ownership from Docker's
        # normal copy-up. Refuse to extract over even one existing entry.
        extraction = (
            'set -eu; cd /var/lib/happy; present=$(find . -mindepth 1 -maxdepth 1 -print -quit); test -z "$present"; '
            'umask 077; exec tar --no-same-owner --no-same-permissions --delay-directory-restore -xzf -'
        )
        send_archive(
            stage, base + ["-i", "--mount", mount, "--entrypoint", "/bin/sh", image, "-c", extraction], expected
        )
        verify_volume(
            stage, base + ["--mount", mount + ",readonly", "--entrypoint", "/bin/tar", image,
                           "--format=ustar", "-C", MOUNT, "-czf", "-", "."],
            expected,
        )
        if plain_local_identity() != volume_identity:
            raise ValueError
    except (OSError, ValueError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as error:
        # A partial result is kept separate. Do not auto-delete or re-run
        # after an uncertain daemon response, and never touch a live volume.
        raise OutcomeUnknown(name, stage) from error
    return name


def main(args):
    if len(args) != 7 or args[1] != "--sha256" or args[3] != "--private-parent" or args[5] != "--image":
        print("usage: restore-cold-volume.py ARCHIVE --sha256 EXPECTED --private-parent /private/recovery --image sha256:ID", file=sys.stderr)
        return 2
    try:
        result = restore(args[0], args[2], Path(args[4]), args[6])
    except OutcomeUnknown as error:
        print("restore_volume_unverified", error.volume, error.stage, file=sys.stderr)
        return 1
    except stage_tool.FolderPairRequired:
        print("restore_volume_pair_required", file=sys.stderr)
        return 1
    except (OSError, ValueError, tarfile.TarError, zlib.error, subprocess.SubprocessError):
        print("restore_volume_refused", file=sys.stderr)
        return 1
    print("restore_volume_bytes_verified", result)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
