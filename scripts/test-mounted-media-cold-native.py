#!/usr/bin/env python3
"""Owned native two-disk fixture for the real cold pair pipeline, no Docker IO."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile

sys.dont_write_bytecode = True


def run():
    args = json.loads(sys.stdin.buffer.read(8192))
    root = Path(args["root"]).resolve(strict=True)
    state, media = (Path(args[k]).resolve(strict=True) for k in ("state", "media"))
    verifier = Path(args["verifier"]).resolve(strict=True)
    if (state == media or root not in state.parents or root not in media.parents
            or state.stat().st_dev == media.stat().st_dev
            or type(args["pid"]) is not int or args["pid"] <= 0):
        raise ValueError("owned_native_fixture_requires_two_mounts")

    def stopped():
        try:
            os.kill(args["pid"], 0)
        except ProcessLookupError:
            return
        raise ValueError("fixture_process_must_be_stopped")

    stopped()
    spec = importlib.util.spec_from_file_location(
        "happy_local_pair", Path(__file__).resolve().parents[1] / "docker/cold-storage-pair.py")
    pair_tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pair_tool)
    # Only the native test adapter substitutes these exact private fixture
    # locations. The product Docker path and owner policy remain fixed.
    pair_tool.STATE = str(state)
    pair_tool.MEDIA = str(media)
    pair_tool.UID = f"{os.geteuid()}:{os.getegid()}"
    inspect_catalog = pair_tool.trusted_catalog_inspector(str(verifier), args["verifierSHA256"])
    inspections = []

    def catalog(binding, index):
        inspected = inspect_catalog(binding, index)
        inspections.append(len(inspected))
        return inspected

    snapshots = root / "cold-snapshots"
    destination = root / "cold-restore"
    snapshots.mkdir(mode=0o700)
    destination.mkdir(mode=0o700)
    fixture_id = "a" * 64
    fixture_image = "sha256:" + "b" * 64
    mounts = [
        {"Destination": str(state), "Type": "volume", "Name": "owned-fixture", "Driver": "local", "RW": True, "Source": str(state)},
        {"Destination": str(media), "Type": "bind", "Propagation": "private", "RW": True, "Source": str(media)},
    ]
    fixture_state = {"Status": "exited", "Running": False, "Pid": 0, "ExitCode": 0, "StartedAt": "owned-start", "FinishedAt": "owned-stop"}

    def execute(command):
        stopped()
        if command == ["container", "ls", "-aq", "--no-trunc"]:
            return fixture_id.encode()
        if command == ["container", "inspect", fixture_id]:
            return json.dumps([{"Id": fixture_id, "Image": fixture_image, "State": fixture_state,
                                "HostConfig": {"Privileged": False}, "Mounts": mounts,
                                "Config": {"User": pair_tool.UID, "Labels": {
                                    "com.docker.compose.service": "happy", "com.docker.compose.project": "owned-native-fixture"}}}]).encode()
        raise ValueError("unexpected_compatibility_adapter_call")

    def source_evidence():
        media_dir = media / "private-files-v1"
        roots = [state / "state.json", state / pair_tool.APP_REGISTRATION, *sorted(media_dir.iterdir())]
        evidence = []
        for file in roots:
            info = file.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("source_evidence_unavailable")
            h = hashlib.sha256()
            with file.open("rb") as content:
                for chunk in iter(lambda: content.read(1 << 20), b""):
                    h.update(chunk)
            evidence.append((file.name, info.st_dev, info.st_ino, info.st_size, h.hexdigest()))
        return evidence

    original = source_evidence()
    captured = []
    def capture(command, archive, limit):
        stopped()
        location = command[-4]
        if (location not in (str(state), str(media))
                or command[-5] != "-C" or command[-3:] != ["-czf", "-", "."]
                or not {"--read-only", "--one-file-system", "none"}.issubset(command)
                or command[command.index("--volumes-from")+1] != fixture_id + ":ro"):
            raise ValueError("capture_adapter_refused")
        pair_tool.restore.staged_tar(location, archive)
        if not 0 < os.fstat(archive.fileno()).st_size <= limit:
            raise ValueError("capture_size")
        captured.append(location)

    pair, digest = pair_tool.backup(fixture_id, str(snapshots), execute=execute,
                                   capture=capture, mounted_catalog=catalog)
    if captured != [str(state), str(media)] or inspections != [1]:
        raise ValueError("actual_two_archive_capture_missing")

    # Swap only the small app archive; move, do not duplicate, the real media
    # archive. This verifies mismatched owner binding leaves no staged result.
    wrong = snapshots / "wrong-generation"
    wrong.mkdir(mode=0o700)
    reg = json.loads((state / pair_tool.APP_REGISTRATION).read_bytes())
    reg["owner"] = ("e" if reg["owner"][0] != "e" else "d") + reg["owner"][1:]
    wrong_reg = json.dumps(reg, separators=(",", ":")).encode()
    wrong_state = (state / "state.json").read_bytes()
    with tarfile.open(wrong / "app.tgz", "w:gz", format=tarfile.USTAR_FORMAT) as out:
        base = tarfile.TarInfo(".")
        base.type, base.mode = tarfile.DIRTYPE, 0o700
        out.addfile(base)
        for name, content in (("state.json", wrong_state), (pair_tool.APP_REGISTRATION, wrong_reg)):
            item = tarfile.TarInfo("./" + name)
            item.mode, item.size = 0o600, len(content)
            out.addfile(item, io.BytesIO(content))
    (wrong / "app.tgz").chmod(0o600)
    wrong_manifest = json.loads((pair / "manifest.json").read_bytes())
    wrong_manifest["app"] = pair_tool.digest_file(wrong / "app.tgz")
    raw = (json.dumps(wrong_manifest, separators=(",", ":")) + "\n").encode()
    (wrong / "manifest.json").write_bytes(raw)
    (wrong / "manifest.json").chmod(0o600)
    (pair / "media.tgz").rename(wrong / "media.tgz")
    try:
        try:
            pair_tool.stage(str(wrong), hashlib.sha256(raw).hexdigest(), str(destination), mounted_catalog=catalog)
        except ValueError:
            if list(destination.iterdir()) or inspections != [1] or source_evidence() != original:
                raise ValueError("mismatched_archive_left_staged_state")
        else:
            raise ValueError("mismatched_archive_accepted")
    finally:
        (wrong / "media.tgz").rename(pair / "media.tgz")
    shutil.rmtree(wrong)

    staged = pair_tool.stage(str(pair), digest, str(destination), mounted_catalog=catalog)
    if (inspections != [1, 1] or not (staged / "app" / "state.json").is_file()
            or source_evidence() != original):
        raise ValueError("native_catalog_stage_incomplete")
    shutil.rmtree(pair)
    stopped()
    print(json.dumps({"staged": str(staged), "mispairedRejected": True}))


if __name__ == "__main__":
    os.umask(0o077)
    run()
