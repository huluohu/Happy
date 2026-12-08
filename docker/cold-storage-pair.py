#!/usr/bin/env python3
"""Back up a stopped Happy instance's two mounts, or stage a matching pair."""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
MODULE = importlib.util.spec_from_file_location("happy_restore_volume", Path(__file__).with_name("restore-cold-volume.py"))
restore = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(restore)
verify = restore.verifier
STATE = "/var/lib/happy"
MEDIA = "/var/lib/happy-storage"
APP_REGISTRATION = "file-folders-enrolled-v1.json"
MEDIA_LIMIT = 8 << 30
MEDIA_ENTRIES = 65536
IDS = re.compile(r"[a-f0-9]{64}")
VOLUME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}")
IMAGES = re.compile(r"sha256:[a-f0-9]{64}")
UID = "10001:10001"


def need(ok):
    if not ok:
        raise ValueError("storage_pair_refused")


def read_json(raw):
    def unique(items):
        obj = dict(items)
        need(len(obj) == len(items))
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def private_parent(parent):
    p = Path(parent)
    need(p.is_absolute() and p != Path("/") and p == p.resolve(strict=True) and str(p) == parent)
    metadata = p.stat()
    need(stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o700
         and metadata.st_uid == os.geteuid())
    return p


def make_private(parent, prefix):
    return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def small_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
             and 0 < before.st_size <= limit)
        raw = file.read(limit + 1)
        need(len(raw) == before.st_size and verify.fingerprint(before) == verify.fingerprint(os.fstat(file.fileno())))
    return raw


def fs_record(record):
    m = record["Mounts"]
    need(isinstance(m, list) and len(m) in (2, 3))
    if len(m) == 3:
        temp = [x for x in m if x.get("Destination") == "/tmp" and x.get("Type") == "tmpfs"
                and not x.get("Name") and not x.get("Source")]
        need(len(temp) == 1)
        m = [x for x in m if x is not temp[0]]
    by_target = {x["Destination"]: x for x in m}
    need(set(by_target) == {STATE, MEDIA})
    app, media = by_target[STATE], by_target[MEDIA]
    need(app["Type"] == "volume" and app.get("Driver") == "local"
         and VOLUME.fullmatch(app["Name"]) and app["RW"] is True)
    need(media["Type"] == "bind" and not media.get("Name") and media["RW"] is True
         and media.get("Propagation") in ("rprivate", "private"))
    s, t = app["Source"], media["Source"]
    need(all(isinstance(p, str) and os.path.isabs(p) and os.path.normpath(p) == p and p != "/"
             for p in (s, t)) and os.path.commonpath((s, t)) not in (s, t))
    return app, media


def digest_file(path):
    return verify.archive_checksum(str(path))[0]


def limits(role):
    if role == "media":
        return dict(max_layout_bytes=MEDIA_LIMIT, max_layout_entries=MEDIA_ENTRIES)
    return {}


def validate_archive(path, sha, role, *, frame=None):
    registration = bytearray()
    media_index = bytearray()

    def collect(reader, item, parts):
        if role == "media":
            need(parts[0] == "private-files-v1")
            if len(parts) == 1:
                need(item.type == b"5" and stat.S_IMODE(item.mode) == 0o700)
            else:
                need(len(parts) == 2 and item.type == b"0" and stat.S_IMODE(item.mode) == 0o600
                     and (parts[1] == "index.json" or re.fullmatch(r"b-[a-f0-9]{32}", parts[1])))
        if frame is not None and role == "media" and parts == ["private-files-v1", "index.json"]:
            need(0 < item.size <= 2 << 20)
            media_index.extend(reader.read(item.size))
            return
        if role == "app" and parts == [APP_REGISTRATION] and item.type == b"0" and 0 < item.size <= 4096:
            registration.extend(reader.read(item.size))
            return
        reader.discard(item.size)

    actual, layout = verify.archive_checksum(str(path), sha, collect, **limits(role),
                                             require_folder_index=role == "media")
    need(hmac.compare_digest(actual, sha) and layout)
    if role == "app":
        need(" state_entry=present " in layout and " pending_journal_entry=absent" in layout)
        binding = read_json(registration)
        need(isinstance(binding, dict) and set(binding) == {"store", "owner", "epoch", "mediaRoot"}
             and binding["mediaRoot"] == MEDIA
             and all(isinstance(binding[k], str) and 0 < len(binding[k]) <= 128 for k in ("store", "owner", "epoch")))
        if frame is not None:
            frame.update({k: binding[k] for k in ("store", "owner", "epoch")})
    if role == "media" and frame is not None:
        binding = read_json(media_index)["namespace"]["binding"]
        need(isinstance(binding, dict) and set(binding) == {"store", "owner", "epoch"}
             and all(isinstance(v, str) and 0 < len(v) <= 128 for v in binding.values()))
        frame.update(binding)
    return layout


def backup(container, parent, *, execute=None, capture=None):
    need(IDS.fullmatch(container))
    if execute is None:
        need(not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT"))
        endpoint = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"],
            timeout=10, stderr=subprocess.DEVNULL)
        endpoint = read_json(endpoint)
        need(endpoint in ("unix:///var/run/docker.sock", f"unix:///run/user/{os.getuid()}/docker.sock"))
        docker = ["docker", "--host", endpoint]

        def execute(args):
            return subprocess.check_output(docker + args, timeout=30, stderr=subprocess.DEVNULL)

        def capture(args, out, limit):
            return restore.copy_bounded_readback(docker + args, os.environ, out, limit,
                                                 subprocess.Popen, timeout=900)
    need(capture is not None)

    def freeze():
        records = read_json(execute(["container", "inspect", container]))
        need(isinstance(records, list) and len(records) == 1)
        record = records[0]
        need(record["Id"] == container and IMAGES.fullmatch(record["Image"]))
        state, cfg = record["State"], record["Config"]
        need(state["Status"] == "exited" and state["Running"] is False and state["Pid"] == 0
             and not state.get("Restarting") and state["ExitCode"] == 0)
        need(cfg["User"] == UID and record["HostConfig"]["Privileged"] is False and cfg["Labels"]["com.docker.compose.service"] == "happy"
             and cfg["Labels"].get("com.docker.compose.project"))
        app, media = fs_record(record)
        host_path = media["Source"]
        media_fs = os.stat(host_path, follow_symlinks=False)
        need(host_path == os.path.realpath(host_path) and stat.S_ISDIR(media_fs.st_mode)
             and media_fs.st_uid == 10001 and stat.S_IMODE(media_fs.st_mode) == 0o700)
        other = execute(["container", "ls", "-aq", "--no-trunc"]).decode().splitlines()
        need(len(other) <= 256 and len(set(other)) == len(other) and container in other
             and all(IDS.fullmatch(x) for x in other))
        others = [x for x in other if x != container]
        if others:
            for x in read_json(execute(["container", "inspect", *others])):
                for m in x["Mounts"]:
                    source = m.get("Source")
                    need(not (m.get("Type") == "volume" and m.get("Name") == app["Name"]))
                    if source and os.path.isabs(source):
                        source = os.path.realpath(source)
                        need(os.path.commonpath((host_path, source)) not in (host_path, source))
        stamp = (record["Image"], cfg["Labels"], state["StartedAt"], state["FinishedAt"], app, media,
                 media_fs.st_dev, media_fs.st_ino)
        return stamp

    parent = private_parent(parent)
    baseline = freeze()
    for source in (baseline[4]["Source"], baseline[5]["Source"]):
        resolved = os.path.realpath(source)
        need(os.path.commonpath((parent, resolved)) not in (str(parent), resolved))
    pair = make_private(parent, "happy-pair.")
    try:
        def snapshot(role, location):
            need(freeze() == baseline)
            archive = pair / (role + ".tgz")
            cmd = ["run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--user", UID,
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                   "--volumes-from", container + ":ro", "--entrypoint", "/bin/tar", baseline[0],
                   "--format=ustar", "--one-file-system", "-C", location, "-czf", "-", "."]
            with archive.open("xb") as out:
                capture(cmd, out, limits(role).get("max_layout_bytes", verify.MAX_LAYOUT_BYTES) + (16 << 20))
                out.flush()
                os.fsync(out.fileno())
            need(freeze() == baseline)
            digest = digest_file(archive)
            validate_archive(archive, digest, role)
            return digest
        outputs = {"version": 1, "generation": uuid.uuid4().hex,
                   "app": snapshot("app", STATE), "media": snapshot("media", MEDIA)}
        need(freeze() == baseline)
        raw = (json.dumps(outputs, sort_keys=True, separators=(",", ":")) + "\n").encode()
        with (pair / "manifest.json").open("xb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        sync_dir(pair)
        sync_dir(parent)
        return pair, hashlib.sha256(raw).hexdigest()
    except BaseException:
        shutil.rmtree(pair)
        raise


def validate_pair(pair, manifest_sha):
    need(IDS.fullmatch(manifest_sha))
    pair = private_parent(pair)
    raw = small_file(pair / "manifest.json", 4096)
    need(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), manifest_sha))
    manifest = read_json(raw)
    need(isinstance(manifest, dict) and set(manifest) == {"version", "generation", "app", "media"}
         and type(manifest["version"]) is int and manifest["version"] == 1
         and re.fullmatch(r"[a-f0-9]{32}", manifest["generation"])
         and all(IDS.fullmatch(manifest[k]) for k in ("app", "media")))
    frames = {"app": {}, "media": {}}
    for role, frame in frames.items():
        validate_archive(pair / (role + ".tgz"), manifest[role], role, frame=frame)
    need(frames["app"] == frames["media"] and small_file(pair / "manifest.json", 4096) == raw)
    return raw, manifest


def stage(pair, manifest_sha, destination):
    pair = private_parent(pair)
    parent = private_parent(destination)
    need(os.path.commonpath((pair, parent)) not in (str(pair), str(parent)))
    for possible in (parent, *parent.parents):
        for mark in ("state.json", APP_REGISTRATION, "private-files-v1"):
            need(not os.path.lexists(possible / mark))
    raw, manifest = validate_pair(str(pair), manifest_sha)
    fresh = make_private(parent, "happy-pair-restore.")
    try:
        for role in ("app", "media"):
            out = restore.stage_tool.stage(str(pair / (role + ".tgz")), manifest[role], str(fresh),
                                           role=role, **limits(role))
            out.rename(fresh / role)
        # Confirm the registered mount and restored folder frame agree before
        # making the pair available. No derivation of grants from media.
        reg = read_json(small_file(fresh / "app" / APP_REGISTRATION, 4096))
        index = read_json(small_file(fresh / "media" / "private-files-v1" / "index.json", 2 << 20))
        need(isinstance(index, dict) and
             index.get("namespace", {}).get("binding") == {k: reg[k] for k in ("store", "owner", "epoch")})
        need(small_file(pair / "manifest.json", 4096) == raw)
        for directory, _, _ in os.walk(fresh, topdown=False):
            sync_dir(directory)
        sync_dir(parent)
        return fresh
    except BaseException:
        shutil.rmtree(fresh)
        raise


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = p.add_subparsers(dest="action", required=True)
    b = actions.add_parser("backup", allow_abbrev=False)
    b.add_argument("--container", required=True)
    b.add_argument("--private-parent", required=True)
    s = actions.add_parser("stage", allow_abbrev=False)
    s.add_argument("--pair", required=True)
    s.add_argument("--manifest-sha256", required=True)
    s.add_argument("--private-parent", required=True)
    args = p.parse_args()
    try:
        if args.action == "backup":
            path, digest = backup(args.container, args.private_parent)
            print(json.dumps({"status": "backup_pair_ready", "path": str(path), "manifestSHA256": digest}))
        else:
            path = stage(args.pair, args.manifest_sha256, args.private_parent)
            print(json.dumps({"status": "restore_pair_staged", "path": str(path)}))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("storage_pair_refused", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
