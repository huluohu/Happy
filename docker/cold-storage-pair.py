#!/usr/bin/env python3
"""Back up a stopped Happy instance's two mounts, or stage a matching pair."""
import argparse
import fcntl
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
NATIVE_SMB_CUSTODY = frozenset({
    "smb-owner-roster.key", "smb-owner-roster.manifest.json",
    "smb-owner-revocations.lock", "smb-owner-revocations.json",
    "smb-owner-revocations.pending.json",
})
MEDIA_LIMIT = 8 << 30
MEDIA_ENTRIES = 65536
IDS = re.compile(r"[a-f0-9]{64}")
VOLUME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}")
IMAGES = re.compile(r"sha256:[a-f0-9]{64}")
UID = "10001:10001"
MOUNTED_MEDIA = "mounted-media-v1"
MOUNTED_BLOB = re.compile(r"b-[a-f0-9]{32}")
MOUNTED_BLOB_LIMIT = 32 << 20
MOUNTED_FILES = 64
MOUNTED_TOTAL = (128 << 20) - (4 << 20)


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


def app_registration(raw, allow_mounted, *, verify_legacy_v8=False):
    reg = read_json(raw)
    standard = {"store", "owner", "epoch", "mediaRoot"}
    need(isinstance(reg, dict) and reg.get("mediaRoot") == MEDIA)
    keys = set(reg)
    if keys == standard | {"largeMediaProfile"}:
        need(not verify_legacy_v8 and allow_mounted and reg["largeMediaProfile"] == MOUNTED_MEDIA)
        need(all(isinstance(reg[k], str) for k in ("store", "owner", "epoch"))
             and re.fullmatch(r"fs-[a-f0-9]{32}", reg["store"]) is not None
             and all(IDS.fullmatch(reg[k]) for k in ("owner", "epoch")))
        binding = {k: reg[k] for k in ("store", "owner", "epoch", "largeMediaProfile")}
        # Native enrollment accepts only the exact marshaled app marker.
        # Index canonicality is independently checked by the native catalog.
        canonical = json.dumps({**binding, "mediaRoot": MEDIA}, separators=(",", ":")).encode("ascii")
        need(bytes(raw) == canonical)
        return binding
    need(keys == standard
         and all(isinstance(reg[k], str) and 0 < len(reg[k]) <= 128 for k in ("store", "owner", "epoch")))
    binding = {k: reg[k] for k in ("store", "owner", "epoch")}
    if verify_legacy_v8:
        # decodeOwnedFolderRegistration compares json.Marshal bytes. In the
        # bounded legacy v8 profile the IDs are lowercase ASCII hex and the
        # mount path is fixed; none of these fields require Go JSON escapes.
        require_legacy_binding(binding)
        canonical = json.dumps({**binding, "mediaRoot": MEDIA}, separators=(",", ":")).encode("ascii")
        need(bytes(raw) == canonical)
    return binding


def require_legacy_binding(binding):
    need(set(binding) == {"store", "owner", "epoch"} and re.fullmatch(r"fs-[a-f0-9]{32}", binding["store"])
         and all(IDS.fullmatch(binding[k]) for k in ("owner", "epoch")))


def legacy_v8_media_inventory(index, binding):
    # This opt-in checks the bounded v8 diskRecord content projection only.
    # It does not infer authority, accept an unfinished transaction, or replace
    # the native owner/catalog validation on startup.
    require_legacy_binding(binding)
    need(isinstance(index, dict) and set(index) == {"format", "index", "namespace"}
         and index["format"] == "happy-owned-folders-v8")
    disk, namespace = index["index"], index["namespace"]
    need(isinstance(disk, dict) and set(disk) == {"schema", "storeId", "generation", "catalogVersion",
              "records", "stages", "intents", "receipts"}
         and type(disk["schema"]) is int and disk["schema"] == 1 and disk["storeId"] == binding["store"]
         and type(disk["generation"]) is int and 0 < disk["generation"] <= (1 << 53)-1
         and type(disk["catalogVersion"]) is int and disk["catalogVersion"] == 0
         and all(disk[key] == [] for key in ("stages", "intents", "receipts"))
         and isinstance(disk["records"], list) and len(disk["records"]) <= MOUNTED_FILES
         and isinstance(namespace, dict) and namespace["binding"] == binding)
    files = namespace.get("files", {})
    need(isinstance(files, dict) and len(files) == len(disk["records"]))
    roster, ids, total = {}, set(), 0
    for row in disk["records"]:
        need(isinstance(row, dict) and set(row) == {"ownerId", "ownerEpoch", "blobId", "item"}
             and row["ownerId"] == binding["owner"] and row["ownerEpoch"] == binding["epoch"])
        blob, item = row["blobId"], row["item"]
        need(isinstance(blob, str) and MOUNTED_BLOB.fullmatch(blob) and blob not in roster
             and isinstance(item, dict) and set(item) == {"id", "name", "bytes", "sha256", "revision", "trashed"}
             and isinstance(item["id"], str) and re.fullmatch(r"f-[a-f0-9]{32}", item["id"])
             and item["id"] in files and item["id"] not in ids
             and type(item["bytes"]) is int and 0 <= item["bytes"] <= 16 << 20
             and isinstance(item["sha256"], str) and IDS.fullmatch(item["sha256"]))
        ids.add(item["id"])
        total += item["bytes"]
        need(total <= MOUNTED_TOTAL)
        roster[blob] = (item["bytes"], item["sha256"])
    return roster


def validate_archive(path, sha, role, *, frame=None, mounted_catalog=None, mounted=None, inventory=None,
                     verify_legacy_v8=False, expected_app_registration_sha256=None, registration_digest=None):
    registration = bytearray()
    media_index = bytearray()
    content = {}
    content_bytes = 0

    def collect(reader, item, parts):
        nonlocal content_bytes
        # Native SMB enrollments are not portable Docker restore state.
        # Never stamp a backup pair as usable if it carries any part of
        # native account/deny custody (including an incomplete journal).
        if role == "app":
            need(parts[0] not in NATIVE_SMB_CUSTODY)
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
        if ((mounted is not None or verify_legacy_v8) and role == "media" and len(parts) == 2
                and MOUNTED_BLOB.fullmatch(parts[1])):
            content_bytes += item.size
            blob_limit = 16 << 20 if verify_legacy_v8 else MOUNTED_BLOB_LIMIT
            need(len(content) < MOUNTED_FILES and parts[1] not in content
                 and 0 <= item.size <= blob_limit and content_bytes <= MOUNTED_TOTAL)
            remaining = item.size
            digest = hashlib.sha256()
            while remaining:
                size = min(remaining, verify.CHUNK_BYTES)
                block = reader.read(size)
                need(len(block) == size)
                digest.update(block)
                remaining -= size
            content[parts[1]] = (item.size, digest.hexdigest())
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
        binding = app_registration(registration, mounted_catalog is not None, verify_legacy_v8=verify_legacy_v8)
        actual_registration = hashlib.sha256(registration).digest()
        if (expected_app_registration_sha256 is not None and not hmac.compare_digest(
                actual_registration, expected_app_registration_sha256)):
            raise ValueError("cold_storage_registration_changed")
        if frame is not None:
            frame.update(binding)
        if registration_digest is not None:
            registration_digest.append(actual_registration)
    if role == "media" and frame is not None:
        index = read_json(media_index)
        # Match filebrowser.encodeFolderFrame: a v9 catalog is never a
        # standard library, even if both binding records omit the profile.
        need(isinstance(index, dict) and
             (index.get("format") == "happy-owned-folders-v9") == (mounted is not None))
        binding = index["namespace"]["binding"]
        if mounted is not None:
            need(binding == mounted and mounted_catalog is not None)
            expected = mounted_catalog(mounted, bytes(media_index))
            need(isinstance(expected, dict) and expected == content)
            if inventory is not None:
                inventory.update(expected)
        else:
            need(isinstance(binding, dict) and set(binding) == {"store", "owner", "epoch"}
                 and all(isinstance(v, str) and 0 < len(v) <= 128 for v in binding.values()))
            if verify_legacy_v8:
                expected = legacy_v8_media_inventory(index, binding)
                need(expected == content and inventory is not None)
                inventory.update(expected)
        frame.update(binding)
    return layout


def backup_mount_specs(record, app, media):
    # Engine .Mounts can hide a volume subdirectory. Inspect the raw
    # specification too, on every freeze. Legacy Binds do not have one.
    specs = record["HostConfig"].get("Mounts")
    if specs is None:
        return None
    need(isinstance(specs, list))
    expected = {STATE: ("volume", app["Name"]), MEDIA: ("bind", media["Source"])}
    if any(m["Destination"] == "/tmp" for m in record["Mounts"]):
        expected["/tmp"] = ("tmpfs", "")
    for spec in specs:
        need(isinstance(spec, dict) and isinstance(spec.get("Target"), str))
        target = spec["Target"]
        need(expected.pop(target, None) == (spec.get("Type"), spec.get("Source", ""))
             and spec.get("ReadOnly", False) is False)
        if target != STATE:
            need("VolumeOptions" not in spec)
            continue
        need(set(spec) <= {"Type", "Source", "Target", "ReadOnly", "Consistency", "VolumeOptions"})
        options = spec.get("VolumeOptions", {})
        need(isinstance(options, dict) and set(options) <= {"NoCopy", "Labels", "Subpath", "DriverConfig"}
             and options.get("Subpath", "") == "" and type(options.get("NoCopy", False)) is bool)
        labels = options.get("Labels", {})
        driver = options.get("DriverConfig", {})
        need(isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values())
             and isinstance(driver, dict) and set(driver) <= {"Name", "Options"}
             and driver.get("Name", "local") == "local" and driver.get("Options", {}) == {})
    return specs


def backup(container, parent, *, execute=None, capture=None, mounted_catalog=None):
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
        specs = backup_mount_specs(record, app, media)
        host_path = media["Source"]
        media_fs = os.stat(host_path, follow_symlinks=False)
        need(host_path == os.path.realpath(host_path) and stat.S_ISDIR(media_fs.st_mode)
             and media_fs.st_uid == int(UID.split(":", 1)[0]) and stat.S_IMODE(media_fs.st_mode) == 0o700)
        other = execute(["container", "ls", "-aq", "--no-trunc"]).decode().splitlines()
        need(len(other) <= 256 and len(set(other)) == len(other) and container in other
             and all(IDS.fullmatch(x) for x in other))
        app_path = os.path.realpath(app["Source"])
        need(os.path.commonpath((app_path, host_path)) not in (app_path, host_path))
        others = [x for x in other if x != container]
        if others:
            peers = read_json(execute(["container", "inspect", *others]))
            need(isinstance(peers, list) and len(peers) == len(others)
                 and all(isinstance(peer, dict) and isinstance(peer.get("Id"), str) for peer in peers)
                 and {peer["Id"] for peer in peers} == set(others))
            for peer in peers:
                mounts = peer.get("Mounts")
                need(isinstance(mounts, list) and all(isinstance(m, dict) for m in mounts))
                for mount in mounts:
                    source = mount.get("Source")
                    need(not (mount.get("Type") == "volume" and mount.get("Name") == app["Name"]))
                    if source and os.path.isabs(source):
                        source = os.path.realpath(source)
                        for owned_path in (app_path, host_path):
                            need(os.path.commonpath((owned_path, source)) not in (owned_path, source))
        stamp = (record["Image"], cfg["Labels"], state["StartedAt"], state["FinishedAt"], app, media,
                 media_fs.st_dev, media_fs.st_ino, specs)
        return stamp

    parent = private_parent(parent)
    baseline = freeze()
    for source in (baseline[4]["Source"], baseline[5]["Source"]):
        resolved = os.path.realpath(source)
        need(os.path.commonpath((parent, resolved)) not in (str(parent), resolved))
    pair = make_private(parent, "happy-pair.")
    try:
        frames = {"app": {}, "media": {}}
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
            app_binding = frames["app"]
            mounted = app_binding if app_binding.get("largeMediaProfile") == MOUNTED_MEDIA else None
            validate_archive(archive, digest, role, frame=frames[role], mounted_catalog=mounted_catalog,
                             mounted=mounted if role == "media" else None)
            return digest
        outputs = {"version": 1, "generation": uuid.uuid4().hex,
                   "app": snapshot("app", STATE), "media": snapshot("media", MEDIA)}
        need(freeze() == baseline and frames["app"] == frames["media"])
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


def validate_pair(pair, manifest_sha, *, mounted_catalog=None, inventory=None, verify_legacy_v8=False,
                  expected_app_registration_sha256=None, include_registration=False):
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
    binding = frames["app"]
    registration = [] if include_registration else None
    validate_archive(pair / "app.tgz", manifest["app"], "app", frame=binding, mounted_catalog=mounted_catalog,
                     verify_legacy_v8=verify_legacy_v8,
                     expected_app_registration_sha256=expected_app_registration_sha256,
                     registration_digest=registration)
    mounted = binding if binding.get("largeMediaProfile") == MOUNTED_MEDIA else None
    need(not verify_legacy_v8 or mounted is None)
    validate_archive(pair / "media.tgz", manifest["media"], "media", frame=frames["media"],
                     mounted_catalog=mounted_catalog, mounted=mounted, inventory=inventory,
                     verify_legacy_v8=verify_legacy_v8)
    need(frames["app"] == frames["media"] and small_file(pair / "manifest.json", 4096) == raw)
    if include_registration:
        # Never hand out partial archive evidence: both roles and manifest
        # must have validated before the digest can establish provenance.
        digest, = registration
        return raw, manifest, (mounted is not None, digest)
    return raw, manifest


def stage(pair, manifest_sha, destination, *, mounted_catalog=None, verify_legacy_v8=False):
    pair = private_parent(pair)
    parent = private_parent(destination)
    need(os.path.commonpath((pair, parent)) not in (str(pair), str(parent)))
    for possible in (parent, *parent.parents):
        for mark in ("state.json", APP_REGISTRATION, "private-files-v1"):
            need(not os.path.lexists(possible / mark))
    expected = {}
    raw, manifest = validate_pair(str(pair), manifest_sha, mounted_catalog=mounted_catalog, inventory=expected,
                                  verify_legacy_v8=verify_legacy_v8)
    fresh = make_private(parent, "happy-pair-restore.")
    try:
        for role in ("app", "media"):
            staged = restore.stage_tool.stage(str(pair / (role + ".tgz")), manifest[role], str(fresh),
                                              with_inventory=role == "media" and (mounted_catalog is not None or verify_legacy_v8),
                                              role="paired-app" if role == "app" else role, **limits(role))
            if isinstance(staged, tuple):
                out, media_inventory = staged
            else:
                out, media_inventory = staged, {}
            out.rename(fresh / role)
        # Confirm the registered mount and restored folder frame agree before
        # making the pair available. No derivation of grants from media.
        reg = app_registration(small_file(fresh / "app" / APP_REGISTRATION, 4096), mounted_catalog is not None,
                               verify_legacy_v8=verify_legacy_v8)
        index = read_json(small_file(fresh / "media" / "private-files-v1" / "index.json", 2 << 20))
        need(isinstance(index, dict) and index.get("namespace", {}).get("binding") == reg)
        if reg.get("largeMediaProfile") == MOUNTED_MEDIA or verify_legacy_v8:
            observed = {Path(entry).name: (metadata[1], metadata[2])
                        for entry, metadata in media_inventory.items() if MOUNTED_BLOB.fullmatch(Path(entry).name)}
            need(observed == expected)
        need(small_file(pair / "manifest.json", 4096) == raw)
        for directory, _, _ in os.walk(fresh, topdown=False):
            sync_dir(directory)
        sync_dir(parent)
        return fresh
    except BaseException:
        shutil.rmtree(fresh)
        raise


def verify_staged(pair, manifest_sha, app_dir, media_dir, *, mounted_catalog=None, verify_legacy_v8=False):
    """Read back both private staged directories against their exact backup roles.

    This does not import an application volume, inspect a live Docker mount, or
    authorize starting an instance. Reverify on actual imported mounts.
    """
    pair = private_parent(pair)
    roots = {"app": private_parent(app_dir), "media": private_parent(media_dir)}
    parent = private_parent(str(roots["app"].parent))
    need(re.fullmatch(r"happy-pair-restore\.[A-Za-z0-9_-]{8}", parent.name)
         and all(path == parent / role for role, path in roots.items())
         and os.path.commonpath((pair, parent)) not in (str(pair), str(parent)))
    raw, manifest = validate_pair(str(pair), manifest_sha, mounted_catalog=mounted_catalog,
                                  inventory={} if verify_legacy_v8 else None, verify_legacy_v8=verify_legacy_v8)
    identities = set()
    role_stamps = {}
    member_stamps = {}
    for role, path in roots.items():
        expected = {}
        member_stamps[role] = {}

        def collect(reader, member, parts):
            name = "/".join(parts)
            if member.type == b"5":
                expected[name] = ("dir", 0, "")
                return
            md = hashlib.sha256()
            remaining = member.size
            while remaining:
                size = min(remaining, verify.CHUNK_BYTES)
                chunk = reader.read(size)
                need(len(chunk) == size)
                md.update(chunk)
                remaining -= size
            expected[name] = ("file", member.size, md.hexdigest())

        digest = manifest[role]
        actual, layout = verify.archive_checksum(str(pair / (role + ".tgz")), digest, collect,
                                                 require_folder_index=role == "media", **limits(role))
        need(hmac.compare_digest(actual, digest) and layout)
        # Index immediate children so a large unexpected directory cannot
        # expand our traversal or allocate an unbounded file list.
        children = {}
        for item in expected:
            children.setdefault(item.rpartition("/")[0], set()).add(item.rpartition("/")[2])

        def inspect(fd, relative, device):
            before = os.fstat(fd)
            stamp = verify.fingerprint(before)
            identity = stamp[:2]
            need(identity not in identities and before.st_dev == device
                 and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o700)
            identities.add(identity)
            remaining = set(children.get(relative, ()))
            with os.scandir(fd) as entries:
                for entry in entries:
                    need(entry.name in remaining)
                    remaining.remove(entry.name)
                    rel = relative + "/" + entry.name if relative else entry.name
                    kind, size, checksum = expected[rel]
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
                    metadata = entry.stat(follow_symlinks=False)
                    if kind == "dir":
                        need(stat.S_ISDIR(metadata.st_mode))
                        flags |= os.O_DIRECTORY
                    else:
                        need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                             and stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_size == size
                             and metadata.st_uid == os.geteuid() and metadata.st_dev == device)
                    child = os.open(entry.name, flags, dir_fd=fd)
                    try:
                        initial = verify.fingerprint(metadata)
                        need(verify.fingerprint(os.fstat(child)) == initial)
                        if kind == "dir":
                            inspect(child, rel, device)
                        else:
                            md = hashlib.sha256()
                            left = size
                            while left:
                                chunk = os.read(child, min(left, verify.CHUNK_BYTES))
                                need(chunk)
                                md.update(chunk)
                                left -= len(chunk)
                            need(not os.read(child, 1) and hmac.compare_digest(md.hexdigest(), checksum))
                        need(verify.fingerprint(os.fstat(child)) == initial
                             and verify.fingerprint(os.stat(entry.name, dir_fd=fd, follow_symlinks=False)) == initial)
                        member_stamps[role][rel] = initial
                    finally:
                        os.close(child)
            need(not remaining and verify.fingerprint(os.fstat(fd)) == stamp)
            return stamp

        with verify.open_parent("/", path.parts[1:]) as anchor:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOATIME, dir_fd=anchor)
            try:
                role_stamps[role] = inspect(fd, "", os.fstat(fd).st_dev)
            finally:
                os.close(fd)
    # In-place writes do not change a containing directory's timestamps.
    # Recheck the staged descendants after both payload scans, without
    # retaining one descriptor per file or following replaced ancestors.
    for role in ("media", "app"):
        path = roots[role]
        with verify.open_parent("/", path.parts[1:]) as current:
            need(verify.fingerprint(os.fstat(current)) == role_stamps[role])
            for relative, stamp in member_stamps[role].items():
                *parents, name = relative.split("/")
                with verify.open_parent(current, parents) as folder:
                    need(verify.fingerprint(os.stat(name, dir_fd=folder, follow_symlinks=False)) == stamp)
    for role, path in roots.items():
        with verify.open_parent("/", path.parts[1:]) as current:
            need(verify.fingerprint(os.fstat(current)) == role_stamps[role])
    need(small_file(pair / "manifest.json", 4096) == raw)


def trusted_catalog_inspector(executable, expected_sha, *, preflight=False, expected_arch=None):
    if executable is None and expected_sha is None:
        need(expected_arch is None)
        return None
    need(expected_arch in (None, "amd64", "arm64")
         and sys.platform == "linux" and isinstance(executable, str)
         and isinstance(expected_sha, str) and IDS.fullmatch(expected_sha))
    path = Path(executable)
    need(path.is_absolute() and path == path.resolve(strict=True) and str(path) == executable)
    # Copy the operator-selected native helper into a sealed descriptor. An
    # archive never names the executable, provides command-line args, or
    # changes its reviewed bytes between digest verification and exec.
    def inspect(binding, index, *, check_only=False):
        binary = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(binary)
            need(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.geteuid())
                 and not before.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                 and before.st_mode & 0o100 and 0 < before.st_size <= (128 << 20))
            immutable = os.memfd_create("happy-mounted-catalog", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
            execution_fd = None
            try:
                digest = hashlib.sha256()
                remaining = before.st_size
                while remaining:
                    block = os.read(binary, min(remaining, verify.CHUNK_BYTES))
                    need(bool(block))
                    digest.update(block)
                    view = memoryview(block)
                    while view:
                        wrote = os.write(immutable, view)
                        need(wrote > 0)
                        view = view[wrote:]
                    remaining -= len(block)
                need(not os.read(binary, 1) and verify.fingerprint(before) == verify.fingerprint(os.fstat(binary))
                     and hmac.compare_digest(digest.hexdigest(), expected_sha))
                os.fchmod(immutable, 0o500)
                # Linux UAPI linux/fcntl.h; some Python builds omit names
                # despite providing Linux fcntl and memfd system calls.
                fcntl.fcntl(immutable, getattr(fcntl, "F_ADD_SEALS", 1033), 0x000F)
                execution_fd = os.open(f"/proc/self/fd/{immutable}", os.O_RDONLY)
                need(fcntl.fcntl(execution_fd, getattr(fcntl, "F_GET_SEALS", 1034)) & 0x000F == 0x000F)
                os.close(immutable)
                immutable = None
                if preflight:
                    need(before.st_nlink == 1 and path == path.resolve(strict=True)
                         and verify.fingerprint(before) == verify.fingerprint(path.lstat()))
                if expected_arch is not None:
                    # Match the reviewed original manifest architecture before
                    # accepting any input. Check the same sealed binary, not PATH.
                    elf = os.pread(execution_fd, 20, 0)
                    need(len(elf) == 20 and elf[:7] == b"\x7fELF\x02\x01\x01"
                         and int.from_bytes(elf[18:20], "little") == {"amd64": 62, "arm64": 183}[expected_arch])
                if check_only:
                    return  # Pin and seal without running anything before the stop.
                if expected_arch is not None:
                    version = subprocess.run([f"/proc/self/fd/{execution_fd}", "version", "--json"], cwd="/",
                                             env={"LC_ALL": "C"}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                             pass_fds=(execution_fd,), check=True, timeout=10)
                    need(0 < len(version.stdout) <= 4096)
                    report = read_json(version.stdout)
                    need(type(report) is dict and (report.get("goos"), report.get("goarch"), report.get("source"))
                         == ("linux", expected_arch, "clean"))
                canonical = json.dumps(binding, separators=(",", ":"), ensure_ascii=True).encode("ascii")
                need(0 < len(canonical) <= 4096 and 0 < len(index) <= (2 << 20))
                payload = len(canonical).to_bytes(4, "big") + canonical + index
                result = subprocess.run([f"/proc/self/fd/{execution_fd}", "folders-cold-catalog-check"], input=payload, cwd="/",
                                        env={"LC_ALL": "C"}, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, pass_fds=(execution_fd,), check=True, timeout=10)
            finally:
                if execution_fd is not None:
                    os.close(execution_fd)
                if immutable is not None:
                    os.close(immutable)
        finally:
            os.close(binary)
        need(0 < len(result.stdout) <= (16 << 10))
        report = read_json(result.stdout)
        need(isinstance(report, dict) and set(report) == {"version", "blobs"}
             and type(report["version"]) is int and report["version"] == 1
             and isinstance(report["blobs"], list) and len(report["blobs"]) <= MOUNTED_FILES)
        roster = {}
        for record in report["blobs"]:
            need(isinstance(record, dict) and set(record) == {"id", "bytes", "sha256"}
                 and isinstance(record["id"], str) and MOUNTED_BLOB.fullmatch(record["id"])
                 and type(record["bytes"]) is int and 0 <= record["bytes"] <= MOUNTED_BLOB_LIMIT
                 and isinstance(record["sha256"], str) and IDS.fullmatch(record["sha256"])
                 and record["id"] not in roster)
            roster[record["id"]] = (record["bytes"], record["sha256"])
        return roster
    if preflight:
        inspect(None, None, check_only=True)
    return lambda binding, index: inspect(binding, index)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = p.add_subparsers(dest="action", required=True)
    b = actions.add_parser("backup", allow_abbrev=False)
    b.add_argument("--container", required=True)
    b.add_argument("--private-parent", required=True)
    s = actions.add_parser("stage", allow_abbrev=False)
    s.add_argument("--verify-legacy-v8-media-content", action="store_true",
                   help="require v8 catalog content hashes and a settled owner roster; staging only")
    s.add_argument("--pair", required=True)
    s.add_argument("--manifest-sha256", required=True)
    s.add_argument("--private-parent", required=True)
    v = actions.add_parser("verify-staged", allow_abbrev=False,
                           help="Read back both exact staged roles; does not import or start Docker")
    v.add_argument("--verify-legacy-v8-media-content", action="store_true",
                   help="also require canonical v8 registration and settled catalog content hashes")
    v.add_argument("--pair", required=True)
    v.add_argument("--manifest-sha256", required=True)
    v.add_argument("--app-dir", required=True)
    v.add_argument("--media-dir", required=True)
    for action in (b, s, v):
        action.add_argument("--mounted-catalog-verifier", metavar="/absolute/happy")
        action.add_argument("--mounted-catalog-verifier-sha256", metavar="SHA256")
    args = p.parse_args()
    try:
        mounted_catalog = trusted_catalog_inspector(args.mounted_catalog_verifier, args.mounted_catalog_verifier_sha256)
        if args.action == "backup":
            path, digest = backup(args.container, args.private_parent, mounted_catalog=mounted_catalog)
            print(json.dumps({"status": "backup_pair_ready", "path": str(path), "manifestSHA256": digest}))
        elif args.action == "stage":
            path = stage(args.pair, args.manifest_sha256, args.private_parent, mounted_catalog=mounted_catalog,
                         verify_legacy_v8=args.verify_legacy_v8_media_content)
            disposition = ("restore_pair_staged_v8_media_content_verified" if args.verify_legacy_v8_media_content
                           else "restore_pair_staged")
            print(json.dumps({"status": disposition, "path": str(path)}))
        else:
            verify_staged(args.pair, args.manifest_sha256, args.app_dir, args.media_dir,
                          mounted_catalog=mounted_catalog, verify_legacy_v8=args.verify_legacy_v8_media_content)
            disposition = ("restore_pair_readback_v8_media_content_verified" if args.verify_legacy_v8_media_content
                           else "restore_pair_readback_verified")
            print(json.dumps({"status": disposition, "manifestSHA256": args.manifest_sha256,
                              "appDir": args.app_dir, "mediaDir": args.media_dir}))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("storage_pair_refused", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
