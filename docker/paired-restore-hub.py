"""Use reviewed Docker Hub cold pairs to prepare and verify a new installation.

Import, readiness, and activation preparation never start Happy. A restore
starts Happy only when the operator explicitly selects the V8 apply action or
the V9 start action with the required pinned evidence."""
import argparse
import base64
from contextlib import ExitStack, contextmanager
import fcntl
from getpass import GetPassWarning, getpass
import io
import json
import hashlib
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
import unicodedata
import warnings
import runpy
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HUB = runpy.run_path(str(ROOT / "docker" / "install-hub.py"))
READY = runpy.run_path(str(ROOT / "docker" / "mounted-restore-ready-ipc.py"))
ST = HUB["storage"]
PAIR = ST["PAIR"]
need = ST["need"]
sha = lambda raw: hashlib.sha256(raw).hexdigest()
STATE = "state.json"
MARKER = "state.json.identity-required"
REGISTRATION = PAIR.APP_REGISTRATION
TLS = "management-tls.json"
CA = "management-ca.pem"
POLICY = "password-policy.json"
LOCK = "state.json.lock"
EXPECTED = {STATE, MARKER, REGISTRATION, TLS, CA, POLICY}
LIMITS = {STATE: 8 << 20, MARKER: 128, REGISTRATION: 4096, TLS: 98304, CA: 1 << 20, POLICY: 4 << 20}


def mount_source(path, *, durable_media=False):
    """Authenticate the observed physical subtree in this Linux mount view."""
    need(os.path.isabs(path) and os.path.realpath(path) == path, "unverified_restore_mount_path")
    def unmangle(value):
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        first = os.fstat(fd)
        text = Path("/proc/self/mountinfo").read_text().splitlines()
        mount = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                 if line.startswith("mnt_id:")]
        need(len(mount) == 1 and mount[0].isdecimal(), "unverified_restore_mount_path")
        candidates = [line.split() for line in text if line.split(maxsplit=1)[0] == mount[0]]
        need(len(candidates) == 1, "unverified_restore_mount_path")
        row = candidates[0]
        separator = row.index("-")
        base, view = unmangle(row[3]), unmangle(row[4])
        device = f"{os.major(first.st_dev)}:{os.minor(first.st_dev)}"
        filesystem = row[separator + 1]
        need(row[2] == device and filesystem in {"ext4", "xfs", "tmpfs"}
             and os.path.commonpath((view, path)) == view
             and all(os.path.normpath(value) == value and os.path.isabs(value) for value in (base, view)),
             "unverified_restore_mount_path")
        # Reject mounts nested anywhere below either data root; their separate
        # backing coordinates cannot be inferred from this parent observation.
        for line in text:
            other = unmangle(line.split()[4])
            need(other == path or os.path.commonpath((path, other)) != path,
                 "unverified_nested_restore_mount")
        coordinates = os.path.normpath(os.path.join(base, os.path.relpath(path, view)))
        info = os.stat(path, follow_symlinks=False)
        need(os.path.samestat(first, info) and Path("/proc/self/mountinfo").read_text().splitlines() == text,
             "restore_mount_view_changed")
        need(not durable_media or filesystem in {"ext4", "xfs"}, "restore_media_requires_durable_filesystem")
        return device, coordinates
    finally:
        os.close(fd)


def require_disjoint_mounts(target, originals, *, durable_media=False):
    dev, root = mount_source(target, durable_media=True) if durable_media else mount_source(target)
    for source in originals:
        other, location = mount_source(source)
        need(other != dev or not ST["overlap"](root, location), "restore_overlaps_original_root")
    return dev, root


def reviewed_pair(location, expected_sha, *, mounted_catalog_sha=None):
    location = PAIR.private_parent(os.fspath(location))
    need(ST["RECEIPT_NAMES"].fullmatch(location.name) and PAIR.IDS.fullmatch(expected_sha),
         "pair_source_approval_required")
    name = location / "intent.json"
    raw = PAIR.small_file(name, ST["RECEIPT_LIMIT"])
    need(sha(raw) == expected_sha, "pair_source_approval_changed")
    plan = PAIR.read_json(raw)
    mounted_pin_matches = ("mountedCatalogSHA256" not in plan if mounted_catalog_sha is None else
                           bool(PAIR.IDS.fullmatch(mounted_catalog_sha))
                           and plan.get("mountedCatalogSHA256") == mounted_catalog_sha)
    need(type(plan["version"]) is int and plan["version"] == 2 and mounted_pin_matches
         and PAIR.IDS.fullmatch(plan["source"]) and ST["PROJECT"].fullmatch(plan["project"])
         and ST["PAIR_NAMES"].fullmatch(plan["pair"]) and PAIR.IDS.fullmatch(plan["manifestSHA256"])
         and type(plan["hub"]) is dict and PAIR.IMAGES.fullmatch(plan["originalImage"])
         and PAIR.IMAGES.fullmatch(plan["image"]) and plan["image"] != plan["originalImage"],
         "unsupported_pair_source")
    ST["check_stop_epoch"](plan["sourceStartedAt"], plan["sourceFinishedAt"])
    return name, raw, plan, location.parent / plan["pair"]


def selected_pair(location, expected_sha, *, project, media, reference, arch, mounted_catalog_sha=None):
    if mounted_catalog_sha is None:
        name, raw, plan, pair = reviewed_pair(location, expected_sha)
    else:
        name, raw, plan, pair = reviewed_pair(location, expected_sha, mounted_catalog_sha=mounted_catalog_sha)
        need(arch == mounted_source_arch(plan), "pair_target_platform_changed")
    need(plan["project"] != project and plan["hub"]["target"] == reference, "unsupported_pair_source")
    descriptor = plan["hub"]["targetDescriptor"]
    if descriptor is not None:
        platform = descriptor["platform"]
        need((platform["os"], platform["architecture"]) == ("linux", arch), "pair_target_platform_changed")
    old_roots = [plan["app"]["Source"], plan["media"]["Source"]]
    for path in old_roots:
        need(path == os.path.normpath(path) and os.path.isabs(path)
             and not ST["overlap"](media, path), "restore_overlaps_original_root")
    require_disjoint_mounts(media, old_roots, durable_media=True)
    host = ST["host_identity"](media)
    for key in ("applicationIdentity", "storageIdentity"):
        wanted = plan[key]
        need(type(wanted) is list and len(wanted) == 2 and all(type(n) is int and n > 0 for n in wanted)
             and list(host) != wanted, "restore_overlaps_original_root")
    return name, raw, plan, pair, host


def read_private_files(root):
    root = PAIR.private_parent(os.fspath(root))
    children = {child.name for child in root.iterdir()}
    need(EXPECTED <= children <= EXPECTED | {LOCK}, "unsupported_application_archive")
    if LOCK in children:
        # The new service creates or acquires its own lock. No prior
        # custody record, journal, or feature file is installed.
        need(not (root / LOCK).is_symlink() and (root / LOCK).is_file(), "unsupported_application_archive")
    return {key: PAIR.small_file(root / key, max_bytes) for key, max_bytes in LIMITS.items()}


def projection_request(values, tls, ca, policy, owner=None, password=None):
    old = PAIR.read_json(values[TLS])
    need(type(old) is dict and set(old) == {"certificatePEM", "privateKeyPEM"}
         and isinstance(old["certificatePEM"], str)
         and 0 < len(tls) <= LIMITS[TLS] and 0 < len(ca) <= LIMITS[CA]
         and sha(tls) != sha(values[TLS]) and sha(ca) != sha(values[CA]),
         "fresh_restore_tls_required")
    record = {
        "state": base64.b64encode(values[STATE]).decode("ascii"),
        "marker": base64.b64encode(values[MARKER]).decode("ascii"),
        "registration": base64.b64encode(values[REGISTRATION]).decode("ascii"),
        "oldCert": base64.b64encode(old["certificatePEM"].encode("ascii")).decode("ascii"),
        "oldCA": base64.b64encode(values[CA]).decode("ascii"),
        "tls": base64.b64encode(tls).decode("ascii"),
        "ca": base64.b64encode(ca).decode("ascii"),
        "policy": base64.b64encode(policy).decode("ascii"),
    }
    if owner is not None or password is not None:
        record.update(username=owner, password=password)
    return ST["record_bytes"](record)


def request_projection(staged, owner, password, tls, ca, policy, project_state):
    values = read_private_files(staged)
    raw = project_state(projection_request(values, tls, ca, policy, owner, password))
    need(isinstance(raw, bytes) and 0 < len(raw) <= LIMITS[STATE] and raw != values[STATE]
         and isinstance(PAIR.read_json(raw), dict), "pair_identity_projection_failed")
    return raw, {MARKER: values[MARKER], REGISTRATION: values[REGISTRATION]}, {
        TLS: sha(values[TLS]), CA: sha(values[CA]), POLICY: sha(values[POLICY]),
    }


def application_transfer(out, projected, retained, fresh):
    """Emit exactly the projected app data, with no source TLS or lock."""
    need(set(retained) == {MARKER, REGISTRATION} and set(fresh) == {TLS, CA, POLICY},
         "invalid_pair_application_transfer")
    entries = {STATE: projected, **retained, **fresh}
    for name, data in entries.items():
        need(type(data) is bytes and 0 < len(data) <= LIMITS[name], "invalid_pair_application_transfer")
    expected = {name: ("file", len(data), sha(data)) for name, data in entries.items()}
    with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        root.mode = 0o700
        archive.addfile(root)
        for name, data in sorted(entries.items()):
            member = tarfile.TarInfo("./" + name)
            member.mode = 0o600
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    need(PAIR.restore.archive_inventory(out) == expected, "pair_application_transfer_changed")
    out.seek(0)
    return expected


def approved_media_transfer(pair, manifest_sha, output):
    """Freeze verified media bytes into a private stream, not either mount."""
    approved, manifest = PAIR.validate_pair(str(pair), manifest_sha, verify_legacy_v8=True, inventory={})
    return freeze_approved_media(pair, approved, manifest["media"], output)


def freeze_approved_media(pair, manifest, expected_sha, output):
    source = pair / "media.tgz"
    ino = source.lstat()
    digest = hashlib.sha256()
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as raw:
        initial = os.fstat(raw.fileno())
        need(PAIR.verify.fingerprint(initial) == PAIR.verify.fingerprint(ino)
             and initial.st_size <= 136 << 20, "pair_media_source_changed")
        remaining = initial.st_size
        while remaining:
            part = raw.read(min(remaining, 1 << 20))
            need(bool(part), "pair_media_source_changed")
            output.write(part)
            digest.update(part)
            remaining -= len(part)
        need(raw.read(1) == b""
             and PAIR.verify.fingerprint(os.fstat(raw.fileno())) == PAIR.verify.fingerprint(initial)
             and PAIR.verify.fingerprint(source.lstat()) == PAIR.verify.fingerprint(initial)
             and digest.hexdigest() == expected_sha
             and PAIR.small_file(pair / "manifest.json", 4096) == manifest, "pair_media_source_changed")
    output.seek(0)
    return expected_sha


class RestoreImport:
    """Run only the bounded importer against exact, pre-created backing dirs."""

    def __init__(self, docker, env, image, arch, mounts, verify, spawn=subprocess.run, *, preserve_destination=False):
        self.docker, self.env, self.image, self.arch = docker, env, image, arch
        self.mounts, self.verify, self.spawn = mounts, verify, spawn
        self.preserve_destination = preserve_destination

    def command(self, role, read_only, *tail):
        need(role in {"application", "storage"} and set(self.mounts) == {"application", "storage"},
             "unexpected_restore_mounts")
        app, media = self.mounts["application"], self.mounts["storage"]
        need(not ST["overlap"](app, media)
             and all(os.path.isabs(path) and os.path.normpath(path) == path
                     and not any(c in path for c in ',":\n\r\0') for path in (app, media)),
             "unexpected_restore_mounts")
        source = self.mounts[role]
        target = PAIR.STATE if role == "application" else PAIR.MEDIA
        return [*self.docker, "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
                "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--no-healthcheck", "--platform", "linux/" + self.arch, "--pids-limit", "64", "--memory", "256m",
                "--mount", "type=bind,src=" + source + ",dst=" + target + (",readonly" if read_only else ""),
                *tail[:2], self.image, *tail[2:]]

    def unpack(self, role, data, identity):
        target = PAIR.STATE if role == "application" else PAIR.MEDIA
        self.verify()
        need(re.fullmatch(r"[0-9]+:[1-9][0-9]*", identity), "unexpected_restore_identity")
        check = ('set -eu; cd "$1"; test "$(stat -c %d:%i .)" = "$2"; '
                 'test "$(stat -c %u:%g:%a .)" = 10001:10001:700; ')
        if self.preserve_destination:
            command = self.command(role, False, "--entrypoint", "/usr/local/bin/happy",
                                   "docker-mounted-import-receive", "--role", role, "--root-identity", identity)
        else:
            script = (check + 'test -z "$(find . -mindepth 1 -maxdepth 1 -print -quit)"; '
                      'umask 077; exec tar --no-same-owner --no-same-permissions --delay-directory-restore -xzf -')
            command = self.command(role, False, "--entrypoint", "/bin/sh", "-c", script, "--", target, identity)
        data.seek(0)
        self.spawn(command, env=self.env, stdin=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=180, check=True)
        self.verify()

    def readback(self, role, scratch, identity, expected, capture=PAIR.restore.copy_bounded_readback,
                 popen=subprocess.Popen):
        target = PAIR.STATE if role == "application" else PAIR.MEDIA
        self.verify()
        need(re.fullmatch(r"[0-9]+:[1-9][0-9]*", identity), "unexpected_restore_identity")
        script = ('set -eu; cd "$1"; test "$(stat -c %d:%i .)" = "$2"; '
                  'test "$(stat -c %u:%g:%a .)" = 10001:10001:700; '
                  'exec tar --format=ustar -czf - .')
        with tempfile.TemporaryFile(dir=scratch) as observed:
            capture(self.command(role, True, "--entrypoint", "/bin/sh", "-c", script, "--", target, identity),
                    self.env, observed, PAIR.restore.readback_limit(expected), popen, timeout=180)
            need(transfer_inventory(observed, role) == expected, "restore_mount_bytes_changed")
        self.verify()


def transfer_inventory(stream, role):
    need(role in {"application", "storage"}, "unexpected_restore_role")
    if role == "application":
        return PAIR.restore.archive_inventory(stream)
    read = {}
    stream.seek(0)
    summary = PAIR.verify.cold_volume_layout(
        stream, PAIR.restore.inventory_consumer(read), max_bytes=136 << 20,
        max_entries=140, require_folder_index=True)
    need(bool(summary), "restore_media_inventory_unverified")
    return read


def mounted_import_stream(approved, expected, role, output):
    """Derive a leaf-only native stream after checking the original tar."""
    observed = transfer_inventory(approved, role)
    need(observed == expected, "mounted_import_wire_inventory_changed")
    headers = []
    for name, (kind, size, digest) in observed.items():
        if role == "storage" and name == "private-files-v1":
            need(kind == "dir" and size == 0 and digest == "", "mounted_import_wire_layout_invalid")
            continue
        leaf = name
        if role == "storage":
            need(name.startswith("private-files-v1/"), "mounted_import_wire_layout_invalid")
            leaf = name.removeprefix("private-files-v1/")
            allowed = leaf == "index.json" or PAIR.MOUNTED_BLOB.fullmatch(leaf)
        else:
            allowed = leaf in EXPECTED
        need(kind == "file" and allowed and PAIR.IDS.fullmatch(digest), "mounted_import_wire_layout_invalid")
        headers.append([leaf, size, digest])
    header = json.dumps(headers, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    need(0 < len(header) <= 16384 and 0 < len(headers) <= 65, "mounted_import_wire_layout_invalid")
    output.write(struct.pack(">I", len(header)))
    output.write(header)
    remaining_headers = iter(headers)

    def consume(reader, member, components):
        if role == "storage" and components == ["private-files-v1"]:
            need(member.type == tarfile.DIRTYPE and member.size == 0, "mounted_import_wire_layout_invalid")
            return
        need((len(components) == 1 if role == "application" else
              len(components) == 2 and components[0] == "private-files-v1")
             and member.type == tarfile.REGTYPE, "mounted_import_wire_layout_invalid")
        row = next(remaining_headers, None)
        need(row is not None and row[:2] == [components[-1], member.size], "mounted_import_wire_layout_invalid")
        digest = hashlib.sha256()
        left = member.size
        while left:
            size = min(left, PAIR.verify.CHUNK_BYTES)
            data = reader.read(size)
            need(len(data) == size, "mounted_import_wire_payload_changed")
            output.write(data)
            digest.update(data)
            left -= size
        need(digest.hexdigest() == row[2], "mounted_import_wire_payload_changed")

    approved.seek(0)
    PAIR.verify.cold_volume_layout(approved, consume, max_bytes=136 << 20, max_entries=140,
                                   require_folder_index=role == "storage")
    need(next(remaining_headers, None) is None, "mounted_import_wire_layout_invalid")
    output.seek(0)


class RestoreTarget:
    """Bind the target to canonical Compose and one observed no-start creation."""

    def __init__(self, project, media, port, subnet, reference, arch, version, revision, before, execute=ST["run"]):
        self.project, self.media, self.port, self.subnet = project, media, str(port), subnet
        self.reference, self.arch, self.version, self.revision = reference, arch, version, revision
        self.before, self.execute = before, execute
        _, env = HUB["selection"](reference, arch, project, media)
        need(ST["management_subnet_allowed"](subnet) and 1024 <= port <= 65535,
             "invalid_restore_management_selection")
        self.docker, self.env = ST["docker_connection"](execute)
        self.env.update(env, HAPPY_PORT=str(port), HAPPY_STORAGE_SUBNET=subnet)
        self.compose = ["compose", "--project-directory", str(ROOT), "-p", project, "-f", "-"]
        self.canonical = (ROOT / "docker-compose.yml").read_bytes()
        need(0 < len(self.canonical) <= 65536, "unverified_restore_compose")
        self.engine = ST["engine_identity"](self.call)
        self.image = self.verify_image()
        self.raw_model = self.project_call("config", "--format", "json")
        HUB["render"](self.raw_model, project, media, reference, arch)
        self.model = PAIR.read_json(self.raw_model)
        fields = self.project_call("config", "--hash", "happy").decode("ascii").split()
        need(len(fields) == 2 and fields[0] == "happy" and PAIR.IDS.fullmatch(fields[1]),
             "unverified_restore_compose_hash")
        self.service_hash = fields[1]
        self.volume = project + "_happy_data"
        self.network = project + "_happy_storage_management"

    def call(self, *op, timeout=15, **limits):
        return self.execute([*self.docker, *op], self.env, timeout, **limits)

    def project_call(self, *args, timeout=15):
        return subprocess.run([*self.docker, *self.compose, *args], env=self.env, input=self.canonical,
                              capture_output=True, check=True, timeout=timeout).stdout

    def verify_image(self):
        raw = self.call("image", "inspect", "--format", HUB["FIELDS"], self.reference)
        need(0 < len(raw) <= 4096, "unverified_restore_image")
        fields = PAIR.read_json(raw)
        image = HUB["loaded"](raw, self.reference, self.arch, self.version)
        need(image == self.before["image"] and fields[-1] == self.revision,
             "unverified_restore_image")
        return image

    def verify_target_base(self):
        need(ST["engine_identity"](self.call) == self.engine and self.verify_image() == self.image
             and self.project_call("config", "--format", "json") == self.raw_model,
             "restore_target_changed")

    def project_ids(self):
        label = "label=com.docker.compose.project=" + self.project
        return self.call("ps", "--all", "--quiet", "--no-trunc", "--filter", label).decode("ascii").splitlines()

    def no_target_project(self):
        label = "label=com.docker.compose.project=" + self.project
        need(not self.project_ids()
             and not self.call("volume", "ls", "--quiet", "--filter", label)
             and not self.call("volume", "ls", "--quiet", "--filter", "name=^" + self.volume + "$")
             and not self.call("network", "ls", "--quiet", "--filter", label)
             and not self.call("network", "ls", "--quiet", "--filter", "name=^" + self.network + "$"),
             "restore_project_is_not_fresh")
        HUB["empty_media"](self.media)

    def candidate_peers(self):
        # The new container does not exist during preflight. Read both
        # running and stopped inventory without an app root or project create.
        raw = self.call("container", "ls", "-aq", "--no-trunc", output_limit=256 * 65)
        ids = raw.decode("ascii").splitlines()
        need(len(raw) <= 256 * 65 and len(ids) <= 256 and len(set(ids)) == len(ids)
             and all(PAIR.IDS.fullmatch(cid) for cid in ids), "restore_peer_inventory_unverified")
        if not ids:
            return []
        fields = ('[{{json .Id}},{{json (index .Config.Labels "com.docker.compose.project")}},'
                  '{{json (index .Config.Labels "com.docker.compose.service")}},{{json .Mounts}}]')
        raw = self.call("container", "inspect", "--format", fields, *ids, output_limit=1 << 20)
        need(len(raw) <= (1 << 20), "restore_peer_inventory_unverified")
        records = [PAIR.read_json(line) for line in raw.splitlines()]
        need(len(records) == len(ids) and all(type(row) is list and len(row) == 4 and row[0] == cid
                                             for row, cid in zip(records, ids)),
             "restore_peer_inventory_unverified")
        return records

    def created_selection(self):
        ids = self.project_ids()
        listed = self.project_call("ps", "--all", "--no-trunc", "--quiet", "happy").decode("ascii").splitlines()
        need(ids == listed and len(ids) == 1 and PAIR.IDS.fullmatch(ids[0]), "restore_creation_unconfirmed")
        return ids[0]

    def inspect(self, cid, status, *, healthy=False):
        obj = ST["singular"](self.call("container", "inspect", cid))
        name, port, subnet, app, media = ST["topology"](obj, cid, status, require_healthy=healthy)
        host, cfg = obj["HostConfig"], obj["Config"]
        svc = self.model["services"]["happy"]
        need((name, port, subnet, obj["Image"], app["Name"], media["Source"])
             == (self.project, self.port, self.subnet, self.image, self.volume, self.media)
             and cfg["Image"] in (self.reference, self.reference.removeprefix("docker.io/"))
             and cfg["Cmd"] == svc["command"]
             and cfg["Labels"]["com.docker.compose.config-hash"] == self.service_hash
             and ST["hub_matches"]({"hub": self.before["hub"]}, "target", obj)
             and host["NetworkMode"] == self.network and host["CapDrop"] == ["ALL"]
             and not host.get("CapAdd") and host["Init"] is True
             and host["Memory"] == int(svc["mem_limit"]) and host["PidsLimit"] == svc["pids_limit"]
             and host["SecurityOpt"] in (["no-new-privileges:true"], ["no-new-privileges=true"]),
             "restore_container_unverified")
        ST["engine_timestamp"](obj["Created"])
        if status == "created":
            need(ST["recovery_pristine"](obj), "restore_already_started")
        return obj, app, media

    def backing(self, app, media):
        path = Path(app["Source"])
        want = "/volumes/" + self.volume + "/_data"
        need(str(path).endswith(want) and media["Source"] == self.media
             and all(not ST["overlap"](directory, original["Source"])
                     for directory in (str(path), self.media)
                     for original in (self.before["app"], self.before["media"])),
             "restore_overlaps_original_root")
        app_volume = ST["singular"](self.call("volume", "inspect", self.volume))
        need((app_volume["Name"], app_volume["Driver"], app_volume["Scope"], app_volume["Mountpoint"])
             == (self.volume, "local", "local", str(path)) and app_volume["Options"] in ({}, None)
             and app_volume["Labels"]["com.docker.compose.project"] == self.project
             and app_volume["Labels"]["com.docker.compose.volume"] == "happy_data",
             "unverified_restore_backing_volume")
        network = ST["singular"](self.call("network", "inspect", self.network))
        need(network["Name"] == self.network and network["Driver"] == "bridge" and network["Scope"] == "local"
             and network["Labels"]["com.docker.compose.project"] == self.project
             and network["Labels"]["com.docker.compose.network"] == "happy_storage_management"
             and [row["Subnet"] for row in network["IPAM"]["Config"]] == [self.subnet]
             and PAIR.IDS.fullmatch(network["Id"]),
             "unverified_restore_network")
        require_disjoint_mounts(str(path), [self.media, self.before["app"]["Source"],
                                           self.before["media"]["Source"]])
        require_disjoint_mounts(self.media, [self.before["app"]["Source"], self.before["media"]["Source"]],
                                durable_media=True)
        identities = ST["host_identity"](str(path)), ST["host_identity"](self.media)
        need(identities[0] != identities[1]
             and all(list(value) not in (self.before["applicationIdentity"], self.before["storageIdentity"])
                     for value in identities), "restore_overlaps_original_root")
        return app_volume["CreatedAt"], network["Id"], identities


@contextmanager
def local_projector(path, digest, arch, revision):
    """Seal the independently approved executable; the pair supplies no path or args."""
    need(PAIR.IDS.fullmatch(digest) and path.is_absolute() and path == path.resolve(strict=True),
         "unverified_restore_native_verifier")
    source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        initial = os.fstat(source)
        need(stat.S_ISREG(initial.st_mode) and initial.st_uid in (0, os.geteuid())
             and initial.st_nlink == 1 and initial.st_mode & 0o100
             and not initial.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
             and 0 < initial.st_size <= (128 << 20), "unverified_restore_native_verifier")
        fd = os.memfd_create("happy-paired-restore", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        executable = None
        try:
            hashed = hashlib.sha256()
            remaining = initial.st_size
            while remaining:
                data = os.read(source, min(remaining, 1 << 20))
                need(bool(data), "restore_native_verifier_changed")
                hashed.update(data)
                view = memoryview(data)
                while view:
                    wrote = os.write(fd, view)
                    need(wrote > 0, "restore_native_verifier_changed")
                    view = view[wrote:]
                remaining -= len(data)
            need(os.pread(fd, 4, 0) == b"\x7fELF" and not os.read(source, 1)
                 and hashed.hexdigest() == digest and PAIR.verify.fingerprint(initial)
                 == PAIR.verify.fingerprint(os.fstat(source)) == PAIR.verify.fingerprint(path.lstat()),
                 "restore_native_verifier_changed")
            os.fchmod(fd, 0o500)
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 0x000F)
            executable = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
            need(fcntl.fcntl(executable, getattr(fcntl, "F_GET_SEALS", 1034)) & 0x000F == 0x000F,
                 "unsealed_restore_native_verifier")
            os.close(fd)
            fd = None

            def run(operation, request, limit):
                # No tokens in argv, env, or surfaced errors; read only the
                # held executable's bounded result, never inherit Docker env.
                output_fd = os.memfd_create("happy-paired-restore-result", os.MFD_CLOEXEC)
                with os.fdopen(output_fd, "rb") as output:
                    subprocess.run([f"/proc/self/fd/{executable}", *operation], input=request, env={"LC_ALL": "C"},
                                   cwd="/", pass_fds=(executable,), stdout=output, stderr=subprocess.DEVNULL,
                                   timeout=20, check=True)
                    output.seek(0)
                    raw = output.read(limit + 1)
                    need(0 < len(raw) <= limit, "unverified_restore_native_result")
                    return raw

            details = PAIR.read_json(run(("version", "--json"), b"", 4096))
            need((details["goos"], details["goarch"], details["revision"], details["source"])
                 == ("linux", arch, revision, "clean"), "restore_native_verifier_revision_changed")
            def project(request, *, preflight=False, mounted_import=False):
                need(not (preflight and mounted_import), "unsupported_restore_native_mode")
                operation = ("docker-pair-recovery-project-state",)
                if preflight:
                    operation += ("--preflight",)
                if mounted_import:
                    operation += ("--mounted-import-only",)
                return run(operation, request, 128 if preflight else LIMITS[STATE])
            yield project
        finally:
            if executable is not None:
                os.close(executable)
            if fd is not None:
                os.close(fd)
    finally:
        os.close(source)


def read_owner_password():
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass("Original administrator password: ")


def restore_target_scope(args, *, mounted_sha=None, mounted_ready=False, mounted_activation=None):
    private = PAIR.private_parent(str(args.private_dir))
    need(HUB["selection"](args.image, args.arch, args.project, args.storage_dir) and
         re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", args.version)
         and re.fullmatch("[a-f0-9]{40}", args.commit)
         and PAIR.IDS.fullmatch(args.file_sha256) and re.fullmatch("f-[a-f0-9]{32}", args.file_id),
         "invalid_restore_selection")
    selection = dict(project=args.project, media=args.storage_dir, reference=args.image, arch=args.arch)
    if mounted_sha is not None:
        selection["mounted_catalog_sha"] = mounted_sha
    intent, source, before, pair, host = selected_pair(args.upgrade_receipt, args.intent_sha256, **selection)
    need(before["origin"] != "https://localhost:" + str(args.port)
         and all(not ST["overlap"](private, path) for path in
                 (ROOT, args.storage_dir, pair, intent.parent, before["app"]["Source"], before["media"]["Source"])),
         "restore_private_or_management_scope_conflicts")
    fixed = private.lstat()
    names = {role: ".happy-pair-restore-" + args.project + "-" + role + ".json"
             for role in ("prepare", "created", "starting", "observation")}
    if mounted_sha is not None:
        need(not any(os.path.lexists(private / name) for name in names.values()), "restore_already_attempted")
        names = {role: ".happy-pair-v9-import-" + args.project + "-" + role + ".json"
                 for role in ("prepare", "created", "imported", "completed")}
    if mounted_ready:
        need(mounted_sha is not None, "mounted_ready_import_required")
        names.update({role: ".happy-pair-v9-import-" + args.project + "-" + role + ".json"
                      for role in ("ready-intent", "ready-helper", "ready-observation", "ready-final",
                                   "activation-retire", "activation-prepared", "activation-starting", "activation-observation")})
        if mounted_activation == "verify":
            selected = ()
        elif mounted_activation == "start":
            selected = ("activation-starting", "activation-observation")
        elif mounted_activation == "prepare":
            selected = ("activation-retire", "activation-prepared", "activation-starting", "activation-observation")
        else:
            selected = ("ready-intent", "ready-helper", "ready-observation", "ready-final",
                        "activation-retire", "activation-prepared", "activation-starting", "activation-observation")
    else:
        selected = names
    # No adoption, cleanup or retry after an uncertain attempt.
    for role in selected:
        need(not os.path.lexists(private / names[role]), "restore_already_attempted")
    fresh = {key: PAIR.small_file(private / key, LIMITS[key]) for key in (TLS, CA, POLICY)}
    target = RestoreTarget(args.project, args.storage_dir, args.port, args.subnet, args.image,
                           args.arch, args.version, args.commit, before)
    need(target.engine == before["engine"], "unreviewed_restore_engine")
    need(not os.statvfs(args.storage_dir).f_flag & os.ST_RDONLY, "restore_storage_is_readonly")
    return private, intent, source, before, pair, host, fixed, names, fresh, target


def read_pinned_catalog(pair, manifest_bytes, manifest):
    media_index = bytearray()

    def media_member(reader, member, parts):
        if parts == ["private-files-v1", "index.json"]:
            need(0 < member.size <= 2 << 20, "restore_file_catalog_invalid")
            media_index.extend(reader.read(member.size))
        else:
            reader.discard(member.size)

    verified, layout = PAIR.verify.archive_checksum(str(pair / "media.tgz"), manifest["media"], media_member,
                                                    require_folder_index=True, **PAIR.limits("media"))
    need(verified == manifest["media"] and bool(layout)
         and PAIR.small_file(pair / "manifest.json", 4096) == manifest_bytes, "restore_pair_changed")
    return PAIR.read_json(media_index)


def read_preflight_pair(pair, manifest_sha, file_id, file_sha):
    # Read the selected private backup as data. Do not materialize a stage
    # directory, extract archives, or emit their sensitive config.
    manifest_bytes, manifest = PAIR.validate_pair(str(pair), manifest_sha, verify_legacy_v8=True, inventory={})
    selected = {}

    def app_member(reader, member, parts):
        need(len(parts) == 1 and parts[0] in EXPECTED | {LOCK} and member.type == b"0",
             "unsupported_application_archive")
        name = parts[0]
        if name == LOCK:
            reader.discard(member.size)
        else:
            need(0 < member.size <= LIMITS[name], "unsupported_application_archive")
            selected[name] = reader.read(member.size)

    verified, layout = PAIR.verify.archive_checksum(str(pair / "app.tgz"), manifest["app"], app_member,
                                                    **PAIR.limits("app"))
    need(verified == manifest["app"] and bool(layout) and set(selected) == EXPECTED,
         "unsupported_application_archive")
    catalog = read_pinned_catalog(pair, manifest_bytes, manifest)
    item, = [r["item"] for r in catalog["index"]["records"] if r["item"]["id"] == file_id]
    need(item["sha256"] == file_sha and item["trashed"] is False, "approved_restore_file_missing")
    return selected


def safe_catalog_name(name):
    # Names are display metadata, never host paths. Fail closed instead of
    # truncating, escaping to a different basename or selecting an alias.
    return (type(name) is str and 0 < len(name) <= 120 and len(name.encode("utf-8")) <= 240
            and name == name.strip() and not name.endswith(".") and unicodedata.normalize("NFC", name) == name
            and not any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} or c in '/\\:<>"|?*\u2028\u2029'
                        or 0xFDD0 <= ord(c) <= 0xFDEF or (ord(c) & 0xFFFF) >= 0xFFFE for c in name)
            and not re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])",
                                 name.split(".", 1)[0], flags=re.IGNORECASE | re.ASCII))


def mounted_source_arch(plan):
    arches = set()
    for role in ("source", "target"):
        descriptor = plan["hub"][role + "Descriptor"]
        need(type(descriptor) is dict and descriptor.get("mediaType") == "application/vnd.oci.image.manifest.v1+json"
             and PAIR.IMAGES.fullmatch(descriptor["digest"]) and type(descriptor.get("size")) is int
             and 0 < descriptor["size"] <= 4 << 20, "restore_mounted_source_platform_unavailable")
        platform = descriptor["platform"]
        need(platform["os"] == "linux" and platform["architecture"] in ("amd64", "arm64"),
             "restore_mounted_source_platform_unavailable")
        arches.add(platform["architecture"])
    need(len(arches) == 1, "restore_mounted_source_platform_changed")
    return arches.pop()


def approved_mounted_catalog_verifier(receipt, plan, executable, digest, arch):
    need(Path(executable).is_absolute()
         and all(not ST["overlap"](executable, source) for source in
                 (receipt.parent.parent, plan["app"]["Source"], plan["media"]["Source"])),
         "restore_mounted_verifier_overlaps_source")
    return PAIR.trusted_catalog_inspector(executable, digest, preflight=True, expected_arch=arch)


def read_mounted_source(pair, receipt, plan, executable, digest, arch):
    # Keep all evidence in the one native-authorized archive pass. Never
    # reparse a directory or an unrelated current file catalog as authority.
    native = approved_mounted_catalog_verifier(receipt, plan, executable, digest, arch)
    observations = []

    def check(binding, raw):
        roster = native(binding, raw)
        observations.append((raw, roster))
        return roster

    manifest_bytes, manifest, registration = PAIR.validate_pair(str(pair), plan["manifestSHA256"], mounted_catalog=check,
                                                                 include_registration=True)
    need(registration[0] is True and len(observations) == 1, "restore_mounted_source_invalid")
    raw, roster = observations[0]
    index = PAIR.read_json(raw)
    rows = index["index"]["records"]
    need(len(rows) == len(roster) and {row["blobId"] for row in rows} == set(roster) and all(
        row["blobId"] in roster and (row["item"]["bytes"], row["item"]["sha256"]) == roster[row["blobId"]]
        for row in rows), "restore_mounted_source_roster_changed")
    return {"registrationSHA256": registration[1].hex(), "catalogSHA256": sha(raw), "records": rows,
            "fileParents": index.get("namespace", {}).get("files", {}),
            "manifestBytes": manifest_bytes, "mediaArchiveSHA256": manifest["media"]}


def list_known_files(location, intent_sha, literal_name=None, *, mounted_verifier=None, mounted_sha=None):
    if literal_name is not None:
        need(safe_catalog_name(literal_name), "invalid_restore_file_name")
    need((mounted_verifier is None) == (mounted_sha is None), "restore_mounted_verifier_pin_required")
    intent, source, plan, pair = reviewed_pair(location, intent_sha, mounted_catalog_sha=mounted_sha)
    if mounted_sha is not None:
        pair = PAIR.private_parent(str(pair))
    arch = mounted_source_arch(plan) if mounted_sha is not None else "amd64"
    for role in ("source", "target"):
        # Syntax only; the original directories and Engine need not be online.
        HUB["selection"](plan["hub"][role], arch, plan["project"], plan["media"]["Source"])
    def snapshot():
        return tuple(PAIR.verify.fingerprint(path.lstat()) for path in
                     (intent.parent, intent, pair, pair / "manifest.json", pair / "app.tgz", pair / "media.tgz"))
    custody = snapshot()
    if mounted_sha is None:
        raw, manifest = PAIR.validate_pair(str(pair), plan["manifestSHA256"], verify_legacy_v8=True, inventory={})
        rows = read_pinned_catalog(pair, raw, manifest)["index"]["records"]
    else:
        evidence = read_mounted_source(pair, intent, plan, mounted_verifier, mounted_sha, arch)
        rows = evidence["records"]
    need(len(rows) <= PAIR.MOUNTED_FILES, "restore_file_catalog_limit")
    result, seen = [], set()
    for row in rows:
        item = row["item"]
        name = item["name"]
        need(safe_catalog_name(name) and name.casefold() not in seen
             and type(item["trashed"]) is bool and type(item["revision"]) is int
             and 0 < item["revision"] <= (1 << 53) - 1, "restore_file_catalog_invalid")
        seen.add(name.casefold())
        if not item["trashed"] and (literal_name is None or name == literal_name):
            result.append({"fileId": item["id"], "name": name, "sha256": item["sha256"]})
    need(snapshot() == custody and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
         and (literal_name is None or len(result) == 1), "restore_file_list_changed_or_missing")
    result.sort(key=lambda row: (row["name"], row["fileId"]))
    return {"status": "restore_known_file_candidates", "files": result}


def list_known_files_main(argv):
    parser = argparse.ArgumentParser(
        description="List active known-file candidates in an approved private V8 or V9 cold pair.", allow_abbrev=False)
    parser.add_argument("--upgrade-receipt", required=True, type=Path)
    parser.add_argument("--intent-sha256", required=True)
    parser.add_argument("--name", help="exact original filename, not a path or pattern")
    parser.add_argument("--mounted-catalog-verifier", help="the original independently approved v9 native checker")
    parser.add_argument("--mounted-catalog-verifier-sha256", help="the original v9 checker digest pinned by the upgrade")
    args = parser.parse_args(argv)
    try:
        result = list_known_files(args.upgrade_receipt, args.intent_sha256, args.name,
                                  mounted_verifier=args.mounted_catalog_verifier,
                                  mounted_sha=args.mounted_catalog_verifier_sha256)
        print(ST["record_bytes"](result).decode("ascii"), end="")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError):
        sys.exit("Backup file list not confirmed. Verify the approved upgrade receipt, original cold pair, and exact filename.")


def check_restore_peers(peers, before):
    original = (before["app"], before["media"])
    known_sources = 0
    for _, project, service, mounts in peers:
        need(mounts is None or (isinstance(mounts, list) and all(isinstance(m, dict) and
             isinstance(m.get("Type"), str) and (m["Type"] != "tmpfs" or
                 (m.get("Source") in (None, "") and not m.get("Name"))) for m in mounts)),
             "restore_peer_inventory_unverified")
        persistent = [mount for mount in mounts or [] if mount["Type"] != "tmpfs"]
        if not persistent:
            continue
        known_sources += 1
        need(known_sources == 1 and (project, service) == (before["project"], "happy")
             and len(persistent) == 2, "restore_foreign_persistent_mount")
        for idx, key in enumerate(("applicationIdentity", "storageIdentity")):
            known = original[idx]
            need(known in persistent and list(ST["host_identity"](known["Source"])) == before[key],
                 "restore_foreign_persistent_mount")


def check_new_restore(args):
    private, intent, source, before, pair, host, fixed, names, fresh, target = restore_target_scope(args)
    def pair_custody():
        return tuple(PAIR.verify.fingerprint(path.lstat()) for path in
                     (pair, pair / "manifest.json", pair / "app.tgz", pair / "media.tgz"))

    target.no_target_project()
    check_restore_peers(target.candidate_peers(), before)
    HUB["check_management_port"](args.port)
    custody = pair_custody()
    values = read_preflight_pair(pair, before["manifestSHA256"], args.file_id, args.file_sha256)
    with local_projector(args.native_verifier, args.native_verifier_sha256, args.arch, args.commit) as project:
        reply = project(projection_request(values, fresh[TLS], fresh[CA], fresh[POLICY]), preflight=True)
        need(reply == b"docker_pair_restore_profile_confirmed\n", "restore_native_preflight_unconfirmed")
    need(os.path.samestat(fixed, PAIR.private_parent(str(private)).lstat())
         and ST["host_identity"](args.storage_dir) == host
         and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
         and pair_custody() == custody
         and not os.statvfs(args.storage_dir).f_flag & os.ST_RDONLY
         and all(PAIR.small_file(private / name, LIMITS[name]) == raw for name, raw in fresh.items())
         and not any(os.path.lexists(private / name) for name in names.values()),
         "restore_preflight_evidence_changed")
    require_disjoint_mounts(args.storage_dir, [before["app"]["Source"], before["media"]["Source"]],
                            durable_media=True)
    target.verify_target_base()
    target.no_target_project()
    check_restore_peers(target.candidate_peers(), before)
    HUB["check_management_port"](args.port)
    return {"status": "isolated_restore_preflight_checked", "ownerPasswordChecked": False,
            "applicationVolumeCreated": False, "serviceStarted": False, "applyAuthorized": False}


def apply_restore(args, username, password):
    private, intent, source, before, pair, host, fixed, names, fresh, target = restore_target_scope(args)

    def fence():
        need(os.path.samestat(fixed, PAIR.private_parent(str(private)).lstat())
             and ST["host_identity"](args.storage_dir) == host
             and not os.statvfs(args.storage_dir).f_flag & os.ST_RDONLY
             and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
             and all(PAIR.small_file(private / name, LIMITS[name]) == payload
                     for name, payload in fresh.items()), "restore_custody_changed")
        require_disjoint_mounts(args.storage_dir, [before["app"]["Source"], before["media"]["Source"]],
                                durable_media=True)
        target.verify_target_base()

    def save(phase, data, *, before_write=None):
        fence()
        if before_write is not None:
            before_write()
        ST["save_record"](private, names[phase], data)
        need(PAIR.small_file(private / names[phase], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](data),
             "restore_journal_unconfirmed")
        return sha(ST["record_bytes"](data))

    target.no_target_project()
    check_restore_peers(target.candidate_peers(), before)
    with tempfile.TemporaryDirectory(dir=private, prefix=".restore-work-") as scratch:
        work = PAIR.stage(str(pair), before["manifestSHA256"], scratch, verify_legacy_v8=True)
        PAIR.verify_staged(str(pair), before["manifestSHA256"], str(work/"app"), str(work/"media"),
                           verify_legacy_v8=True)
        catalog = PAIR.read_json(PAIR.small_file(work/"media/private-files-v1/index.json", 2 << 20))
        item, = [r for r in catalog["index"]["records"] if r["item"]["id"] == args.file_id]
        need(item["item"]["sha256"] == args.file_sha256 and item["item"]["trashed"] is False,
             "approved_restore_file_missing")

        with local_projector(args.native_verifier, args.native_verifier_sha256, args.arch, args.commit) as project:
            projected, retained, _ = request_projection(work/"app", username, password,
                                                         fresh[TLS], fresh[CA], fresh[POLICY], project)
        with tempfile.TemporaryFile(dir=scratch) as a, tempfile.TemporaryFile(dir=scratch) as m:
            app_expected = application_transfer(a, projected, retained, fresh)
            approved_media_transfer(pair, before["manifestSHA256"], m)
            media_expected = transfer_inventory(m, "storage")
            need(media_expected["private-files-v1/" + item["blobId"]][2] == args.file_sha256,
                 "approved_restore_file_bytes_changed")
            fence()
            target.no_target_project()
            HUB["check_management_port"](args.port)
            prepared = {"version": 1, "phase": "restore_create_may_have_dispatched", "sourceIntent": sha(source),
                        "pairManifest": before["manifestSHA256"], "engine": target.engine, "image": target.image,
                        "compose": sha(target.raw_model), "appPayload": sha(ST["record_bytes"](app_expected)),
                        "mediaPayload": sha(ST["record_bytes"](media_expected)), "fileSHA256": args.file_sha256}
            p = save("prepare", prepared)
            target.no_target_project()
            target.project_call("create", "--no-build", "--pull", "never", "--no-recreate", "happy", timeout=90)
            cid = target.created_selection()
            created, app, media = target.inspect(cid, "created")
            backing = target.backing(app, media)
            created_proof = {"version": 1, "phase": "exact_new_restore_container_created", "prepare": p,
                             "container": cid, "createdAt": created["Created"], "backing": backing}
            c = save("created", created_proof)

            def verify_peers():
                # Include stopped peers; no container other than the exact
                # selected deployment may already consume either fresh root.
                peers = ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)
                check_restore_peers(peers, before)

            def checkpoint():
                fence()
                need(target.created_selection() == cid and target.inspect(cid, "created")[0] == created
                     and target.backing(app, media) == backing
                     and PAIR.small_file(private / names["prepare"], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](prepared)
                     and PAIR.small_file(private / names["created"], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](created_proof),
                     "restore_target_or_journal_changed")
                verify_peers()

            import_pair = RestoreImport(target.docker, target.env, target.image, args.arch,
                                        {"application": app["Source"], "storage": media["Source"]}, checkpoint)
            for role, stream, inventory, inode in zip(("application", "storage"), (a, m),
                    (app_expected, media_expected), backing[2]):
                identity = ":".join(map(str, inode))
                import_pair.unpack(role, stream, identity)
                import_pair.readback(role, scratch, identity, inventory)
            checkpoint()
            HUB["check_management_port"](args.port)
            start_record = {"version": 1, "phase": "restore_start_may_have_dispatched", "created": c, "container": cid}
            start = save("starting", start_record)
            checkpoint()
            need(PAIR.small_file(private / names["starting"], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](start_record),
                 "restore_start_journal_unconfirmed")
            target.call("container", "start", cid, timeout=60)
            deadline = time.monotonic() + 75
            while True:
                fence()
                running, _, _ = target.inspect(cid, "running")
                need(running["Created"] == created["Created"] and target.created_selection() == cid
                     and target.backing(app, media) == backing, "restore_running_target_changed")
                status = running["State"]["Health"]["Status"]
                if status == "healthy":
                    break
                need(status == "starting" and time.monotonic() < deadline, "restore_running_unhealthy")
                time.sleep(1)

            def same_restored_install(observed):
                fence()
                need(target.created_selection() == cid and
                     all(PAIR.small_file(private / names[key], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](data)
                         for key, data in (("prepare", prepared), ("created", created_proof), ("starting", start_record))),
                     "restore_final_journal_changed")
                live, _, _ = target.inspect(cid, "running", healthy=True)
                need(observed == backing[2] and target.backing(app, media) == backing
                     and live["NetworkSettings"]["Networks"][target.network]["NetworkID"] == backing[1]
                     and live["State"]["StartedAt"] == running["State"]["StartedAt"],
                     "restore_running_target_changed")
                verify_peers()
                script = ('set -eu; cd /var/lib/happy; test "$(sha256sum management-tls.json | cut -d " " -f1)" = "$1"; '
                          'test "$(sha256sum management-ca.pem | cut -d " " -f1)" = "$2"; '
                          'test "$(sha256sum "$3" | cut -d " " -f1)" = "$4"')
                need(target.call("container", "exec", cid, "/bin/sh", "-c", script, "--",
                     sha(fresh[TLS]), sha(fresh[CA]), PAIR.MEDIA + "/private-files-v1/" + item["blobId"],
                     args.file_sha256) == b"", "restored_tls_or_known_file_changed")
                registration = ST["running_storage_registration"](target.call, cid)
                need(registration == (False, hashlib.sha256(retained[REGISTRATION]).digest()),
                     "restored_registration_changed")
                verify_peers()

            facts = ST["check_owner_status"](cid, target.image, execute=ST["run"], installation={
                "service": (target.engine, args.project, args.storage_dir, str(args.port), args.subnet),
                "verify_roots_and_tls": same_restored_install,
            })
            need(facts["status"] == "owner_enrolled_login_not_checked", "restored_owner_not_enrolled")
            same_restored_install(backing[2])
            # This persists before the final live fence; it only prevents
            # replay and records an observation, never a successful restore.
            observation = {"version": 1, "phase": "restore_observation_before_final_fence",
                           "starting": start, "container": cid}
            save("observation", observation, before_write=verify_peers)
            same_restored_install(backing[2])
            need(PAIR.small_file(private / names["observation"], ST["RECEIPT_LIMIT"])
                 == ST["record_bytes"](observation), "restore_final_observation_changed")
            return {"status": "isolated_restore_healthy", "ownerPasswordVerifiedOffline": True,
                    "knownBackingFileVerified": True, "loginAndDownloadChecked": False,
                    "origin": "https://localhost:" + str(args.port)}


@contextmanager
def witnessed_mounted_volume_parent(target, before, *, admit_existing=None):
    """Bind new local volume custody to a directly observed Linux daemon."""
    refused = "mounted_restore_engine_host_custody_unverified"
    need(target.docker == ["docker", "--host", "unix:///var/run/docker.sock"], refused)
    endpoint = "/var/run/docker.sock"

    def peer():
        path = os.path.realpath(endpoint)
        first = os.stat(path, follow_symlinks=False)
        need(stat.S_ISSOCK(first.st_mode) and first.st_uid == 0, refused)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            connection.connect(path)
            size = struct.calcsize("3i")
            pid, uid, gid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
        need(path == os.path.realpath(endpoint) and os.path.samestat(first, os.stat(path, follow_symlinks=False))
             and pid > 1 and uid == gid == 0, refused)
        return (first.st_dev, first.st_ino), pid

    endpoint_identity, pid = peer()
    with ExitStack() as custody:
        pfd = os.pidfd_open(pid)
        custody.callback(os.close, pfd)
        exited = select.poll()
        exited.register(pfd, select.POLLIN)

        def engine_process():
            proc = f"/proc/{pid}"
            executable = os.readlink(proc + "/exe")
            binary = os.stat(proc + "/exe")
            need(not exited.poll(0) and peer() == (endpoint_identity, pid)
                 and os.path.basename(executable) == "dockerd" and stat.S_ISREG(binary.st_mode)
                 and binary.st_uid == 0 and binary.st_mode & 0o022 == 0
                 and os.path.samefile(proc + "/ns/mnt", "/proc/self/ns/mnt")
                 and os.path.samefile(proc + "/root", "/proc/self/root")
                 and ST["engine_identity"](target.call) == target.engine, refused)

        def daemon_root():
            return PAIR.read_json(target.call("info", "--format", "{{json .DockerRootDir}}"))

        engine_process()
        data = daemon_root()
        need(type(data) is str and os.path.isabs(data) and os.path.realpath(data) == data and data != "/", refused)
        volumes = os.path.join(data, "volumes")
        old_name = before["app"]["Name"]
        need(PAIR.VOLUME.fullmatch(old_name) and PAIR.VOLUME.fullmatch(target.volume) and old_name != target.volume,
             refused)
        old_app = os.path.join(volumes, old_name, "_data")
        new_app = os.path.join(volumes, target.volume, "_data")
        need(old_app == before["app"]["Source"], refused)
        parent = os.open(volumes, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        custody.callback(os.close, parent)
        initial = os.fstat(parent)
        device, physical_root = mount_source(volumes, durable_media=True)
        proposed = os.path.join(physical_root, target.volume)

        def checked():
            engine_process()
            original = ST["singular"](target.call("volume", "inspect", old_name))
            need(daemon_root() == data and (original["Name"], original["Driver"], original["Scope"], original["Mountpoint"])
                 == (old_name, "local", "local", old_app) and original["Options"] in ({}, None)
                 and tuple(before["applicationIdentity"]) == ST["host_identity"](old_app)
                 and os.path.samestat(initial, os.stat(volumes, follow_symlinks=False))
                 and os.path.samestat(initial, os.fstat(parent))
                 and not os.fstatvfs(parent).f_flag & os.ST_RDONLY
                 and mount_source(volumes, durable_media=True) == (device, physical_root), refused)
            for old in (old_app, before["media"]["Source"], target.media):
                other, location = mount_source(old)
                need(device != other or not ST["overlap"](proposed, location), "mounted_restore_volume_alias")
            engine_process()

        def absent():
            checked()
            try:
                os.stat(target.volume, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise ValueError("mounted_restore_physical_volume_already_exists")

        def created(actual):
            checked()
            need(actual == new_app and os.path.realpath(new_app) == new_app,
                 "mounted_restore_created_outside_approved_volume")
            need(mount_source(new_app, durable_media=True) == (device, os.path.join(proposed, "_data")),
                 "mounted_restore_created_volume_backing_changed")

        if admit_existing is None:
            absent()
        else:
            created(admit_existing)
        yield new_app, parent, absent, created


def mounted_import_sync(root_fd, path, expected, *, media=False):
    """Sync exactly the already approved bulk transfer, not the whole disk."""
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def open_private(dir_fd, name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)

    root_info = os.fstat(root_fd)
    need(root_info.st_mode == (stat.S_IFDIR | 0o700) and (root_info.st_uid, root_info.st_gid) == (10001, 10001)
         and os.path.samefile(path, f"/proc/self/fd/{root_fd}"), "mounted_restore_sync_root_unverified")
    with ExitStack() as held:
        if media:
            prefix = "private-files-v1/"
            need(set(os.listdir(root_fd)) == {"private-files-v1"} and
                 expected.get("private-files-v1", (None,))[0] == "dir", "mounted_restore_sync_layout_changed")
            files = open_private(root_fd, "private-files-v1", os.O_RDONLY | os.O_DIRECTORY)
            held.callback(os.close, files)
            names = {key.removeprefix(prefix): value for key, value in expected.items() if key != "private-files-v1"}
            need(all(key.startswith(prefix) for key in expected if key != "private-files-v1"),
                 "mounted_restore_sync_layout_changed")
        else:
            files, names = root_fd, expected
        directory = os.fstat(files)
        need(directory.st_mode == (stat.S_IFDIR | 0o700) and (directory.st_uid, directory.st_gid) == (10001, 10001)
             and directory.st_dev == root_info.st_dev and set(os.listdir(files)) == set(names)
             and all(name not in ("", ".", "..") and "/" not in name for name in names),
             "mounted_restore_sync_layout_changed")
        fsynced = []
        for name, (kind, size, digest) in names.items():
            fd = open_private(files, name, os.O_RDONLY)
            held.callback(os.close, fd)
            data = os.fstat(fd)
            need(kind == "file" and data.st_mode == (stat.S_IFREG | 0o600) and data.st_nlink == 1
                 and data.st_dev == directory.st_dev and (data.st_uid, data.st_gid) == (10001, 10001)
                 and data.st_size == size, "mounted_restore_sync_payload_unverified")
            checksum = hashlib.sha256()
            remaining = size
            while remaining:
                part = os.read(fd, min(remaining, 1 << 20))
                need(bool(part), "mounted_restore_sync_payload_unverified")
                remaining -= len(part)
                checksum.update(part)
            need(not os.read(fd, 1) and checksum.hexdigest() == digest, "mounted_restore_sync_payload_unverified")
            os.fsync(fd)
            fsynced.append((name, fd, stamp(data)))
        if media:
            os.fsync(files)
        os.fsync(root_fd)
        need(set(os.listdir(files)) == set(names)
             and all(stamp(os.fstat(fd)) == previous == stamp(os.stat(name, dir_fd=files, follow_symlinks=False))
                     for name, fd, previous in fsynced)
             and (not media or (set(os.listdir(root_fd)) == {"private-files-v1"} and os.path.samestat(
                 directory, os.stat("private-files-v1", dir_fd=root_fd, follow_symlinks=False))))
             and os.path.samefile(path, f"/proc/self/fd/{root_fd}"), "mounted_restore_sync_custody_changed")


@contextmanager
def hold_mounted_import_roots(app, media, backing):
    """The app directory flock also gates Linux firstStatePublication."""
    need(len(backing) == 2 and all(len(pair) == 2 for pair in backing)
         and backing[0][0] != backing[1][0], "mounted_restore_filesystem_not_independent")
    names = (app, media)
    descriptors = []
    try:
        def unchanged():
            for name, expected, fd in zip(names, backing, descriptors):
                info = os.fstat(fd)
                need((info.st_dev, info.st_ino) == tuple(expected) == ST["host_identity"](name)
                     and not os.fstatvfs(fd).f_flag & os.ST_RDONLY,
                     "mounted_restore_root_custody_changed")
            if descriptors:
                try:
                    os.stat(LOCK, dir_fd=descriptors[0], follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ValueError("mounted_restore_state_lock_already_present")

        for path in names:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            descriptors.append(fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            unchanged()
        def sync(expected_app, expected_media, engine_parent):
            unchanged()
            with ExitStack() as parents:
                for index, path in enumerate(map(os.path.dirname, names)):
                    need(os.path.realpath(path) == path, "mounted_restore_sync_parent_changed")
                    parent = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    parents.callback(os.close, parent)
                    root = descriptors[index]
                    name = os.path.basename(names[index])
                    need(os.path.samestat(os.fstat(root), os.stat(name, dir_fd=parent, follow_symlinks=False)),
                         "mounted_restore_sync_parent_changed")
                    mounted_import_sync(root, names[index], (expected_app, expected_media)[index], media=index == 1)
                    os.fsync(parent)
                    need(os.path.samestat(os.fstat(root), os.stat(name, dir_fd=parent, follow_symlinks=False))
                         and os.path.samestat(os.fstat(parent), os.stat(path, follow_symlinks=False)),
                         "mounted_restore_sync_parent_changed")
                os.fsync(engine_parent)
            unchanged()

        yield unchanged, sync
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def read_mounted_import_completion(private, names, expected_sha, prepared, created, imported, checkpoint):
    """Consume a post-readback receipt only under the caller's live custody fence."""
    need(type(expected_sha) is str and PAIR.IDS.fullmatch(expected_sha),
         "mounted_import_completion_pin_required")
    staged = {"prepare": prepared, "created": created, "imported": imported}
    pins = {role: sha(ST["record_bytes"](value)) for role, value in staged.items()}
    need(created["prepare"] == imported["prepare"] == pins["prepare"]
         and imported["created"] == pins["created"] and imported["container"] == created["container"]
         and imported["backing"] == created["backing"] and imported["archive"] == prepared["mediaArchiveSHA256"]
         and imported["serviceStartAuthorized"] is False, "mounted_import_approval_chain_changed")
    completion = {"version": 1, "phase": "mounted_import_readback_complete_no_start",
                  "prepare": pins["prepare"], "created": pins["created"], "imported": pins["imported"],
                  "container": created["container"], "serviceStartAuthorized": False}
    staged["completed"] = completion
    need(sha(ST["record_bytes"](completion)) == expected_sha, "mounted_import_completion_pin_changed")
    checkpoint()
    for _ in range(2):
        need(all(PAIR.small_file(private / names[role], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](value)
                 for role, value in staged.items()), "mounted_import_completion_journal_changed")
        checkpoint()
    return completion


def apply_mounted_import(args, username, password):
    """Only import into a fresh, proven unstarted project; never launch."""
    need(isinstance(args.mounted_catalog_verifier, str) and isinstance(args.mounted_catalog_verifier_sha256, str)
         and PAIR.IDS.fullmatch(args.mounted_catalog_verifier_sha256), "restore_mounted_verifier_pin_required")
    native, native_sha = args.mounted_catalog_verifier, args.mounted_catalog_verifier_sha256
    private, intent, source, before, pair, host, fixed, names, fresh, target = restore_target_scope(
        args, mounted_sha=native_sha)
    pair = PAIR.private_parent(str(pair))
    need(all(not ST["overlap"](os.fspath(args.native_verifier), path) for path in
             (private, args.storage_dir, pair, intent.parent, before["app"]["Source"], before["media"]["Source"])),
         "restore_projection_verifier_overlaps_storage")
    evidence = read_mounted_source(pair, intent, before, native, native_sha, args.arch)
    known, = [row for row in evidence["records"] if row["item"]["id"] == args.file_id]
    need(known["item"]["sha256"] == args.file_sha256 and known["item"]["trashed"] is False,
         "approved_restore_file_missing")
    catalogue = approved_mounted_catalog_verifier(intent, before, native, native_sha, args.arch)
    recorded = {}

    def fence():
        need(os.path.samestat(fixed, PAIR.private_parent(str(private)).lstat())
             and ST["host_identity"](args.storage_dir) == host
             and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
             and PAIR.small_file(pair / "manifest.json", 4096) == evidence["manifestBytes"]
             and all(PAIR.small_file(private / key, LIMITS[key]) == raw for key, raw in fresh.items())
             and all(PAIR.small_file(private / names[key], ST["RECEIPT_LIMIT"]) == raw
                     for key, raw in recorded.items()), "mounted_restore_custody_changed")
        require_disjoint_mounts(args.storage_dir, [before["app"]["Source"], before["media"]["Source"]],
                                durable_media=True)
        target.verify_target_base()

    def save(role, value):
        fence()
        raw = ST["record_bytes"](value)
        ST["save_record"](private, names[role], value)
        recorded[role] = raw
        fence()
        return sha(raw)

    target.no_target_project()
    check_restore_peers(target.candidate_peers(), before)
    with tempfile.TemporaryDirectory(dir=private, prefix=".mounted-import-work-") as scratch:
        work = PAIR.stage(str(pair), before["manifestSHA256"], scratch, mounted_catalog=catalogue)
        PAIR.verify_staged(str(pair), before["manifestSHA256"], str(work/"app"), str(work/"media"),
                           mounted_catalog=catalogue)
        values = read_private_files(work/"app")
        need(sha(values[REGISTRATION]) == evidence["registrationSHA256"], "mounted_restore_registration_changed")
        with local_projector(args.native_verifier, args.native_verifier_sha256, args.arch, args.commit) as project:
            projection = lambda request: project(request, mounted_import=True)
            projected, retained, _ = request_projection(work/"app", username, password,
                                                         fresh[TLS], fresh[CA], fresh[POLICY], projection)
        need(retained[REGISTRATION] == values[REGISTRATION], "mounted_restore_registration_changed")
        with ExitStack() as streams:
            a, m = (streams.enter_context(tempfile.TemporaryFile(dir=scratch)) for _ in range(2))
            app_wire, media_wire = (streams.enter_context(tempfile.TemporaryFile(dir=scratch)) for _ in range(2))
            expected_app = application_transfer(a, projected, retained, fresh)
            freeze_approved_media(pair, evidence["manifestBytes"], evidence["mediaArchiveSHA256"], m)
            expected_media = transfer_inventory(m, "storage")
            need(expected_media["private-files-v1/index.json"][2] == evidence["catalogSHA256"]
                 and expected_media["private-files-v1/" + known["blobId"]][2] == args.file_sha256,
                 "mounted_restore_file_bytes_changed")
            mounted_import_stream(a, expected_app, "application", app_wire)
            mounted_import_stream(m, expected_media, "storage", media_wire)
            target.no_target_project()
            check_restore_peers(target.candidate_peers(), before)
            HUB["check_management_port"](args.port)
            prepared = {"version": 1, "phase": "mounted_import_create_may_have_dispatched",
                        "sourceIntent": sha(source), "pairManifest": before["manifestSHA256"],
                        "engine": target.engine, "image": target.image, "compose": sha(target.raw_model),
                        "v9Checker": native_sha, "registrationSHA256": evidence["registrationSHA256"],
                        "catalogSHA256": evidence["catalogSHA256"], "mediaArchiveSHA256": evidence["mediaArchiveSHA256"],
                        "targetReference": args.image, "targetArchitecture": args.arch, "targetVersion": args.version,
                        "targetRevision": args.commit, "targetNativeSHA256": args.native_verifier_sha256,
                        "tlsSHA256": sha(fresh[TLS]), "caSHA256": sha(fresh[CA]), "policySHA256": sha(fresh[POLICY]),
                        "stateSHA256": sha(projected), "appPayload": sha(ST["record_bytes"](expected_app)),
                        "mediaPayload": sha(ST["record_bytes"](expected_media)), "fileSHA256": args.file_sha256}
            with witnessed_mounted_volume_parent(target, before) as (expected_app_root, engine_parent, absent, confirm_created):
                absent()
                p = save("prepare", prepared)
                target.no_target_project()
                absent()
                target.project_call("create", "--no-build", "--pull", "never", "--no-recreate", "happy", timeout=90)
                cid = target.created_selection()
                created, app, media = target.inspect(cid, "created")
                need(app["Source"] == expected_app_root, "mounted_restore_created_outside_approved_volume")
                confirm_created(app["Source"])
                mount_source(media["Source"], durable_media=True)
                backing = target.backing(app, media)
                created_proof = {"version": 1, "phase": "exact_new_mounted_import_container_created",
                                 "prepare": p, "container": cid, "createdAt": created["Created"], "backing": backing}
                c = save("created", created_proof)
                roots = {"application": app["Source"], "storage": media["Source"]}
                with hold_mounted_import_roots(roots["application"], roots["storage"], backing[2]) as (root_fence, sync_roots):
                    def checkpoint():
                        root_fence()
                        fence()
                        confirm_created(app["Source"])
                        need(target.created_selection() == cid and target.inspect(cid, "created")[0] == created
                             and target.backing(app, media) == backing, "mounted_restore_never_started_proof_changed")
                        check_restore_peers(ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media), before)

                    importer = RestoreImport(target.docker, target.env, target.image, args.arch, roots, checkpoint,
                                             preserve_destination=True)
                    transfers = tuple(zip(("application", "storage"), (app_wire, media_wire),
                                          (expected_app, expected_media), backing[2]))
                    for role, stream, inventory, inode in transfers:
                        identity = ":".join(map(str, inode))
                        importer.unpack(role, stream, identity)
                        importer.readback(role, scratch, identity, inventory)
                    checkpoint()
                    sync_roots(expected_app, expected_media, engine_parent)
                    checkpoint()
                    imported_proof = {"version": 1, "phase": "mounted_import_observation_before_final_fence",
                                      "prepare": p, "created": c, "container": cid, "backing": backing,
                                      "archive": evidence["mediaArchiveSHA256"], "serviceStartAuthorized": False}
                    i = save("imported", imported_proof)
                    # The record alone is provisional. Re-read both imported roots
                    # without releasing custody; nothing here can start or retry.
                    for role, _, inventory, inode in transfers:
                        importer.readback(role, scratch, ":".join(map(str, inode)), inventory)
                    checkpoint()
                    completion = {"version": 1, "phase": "mounted_import_readback_complete_no_start",
                                  "prepare": p, "created": c, "imported": i,
                                  "container": cid, "serviceStartAuthorized": False}
                    completed = save("completed", completion)
                    read_mounted_import_completion(private, names, completed, prepared, created_proof,
                                                   imported_proof, checkpoint)
    return {"status": "mounted_pair_import_observed_without_start", "serviceStarted": False,
            "nativeReopenChecked": False, "startupAuthorized": False, "importCompletionSHA256": completed}


def require_running_mounted_registration(call, cid, approved_sha256):
    """Both V9 live paths must preserve the approved mounted enrollment."""
    need(type(approved_sha256) is str and PAIR.IDS.fullmatch(approved_sha256),
         "mounted_activation_enrollment_unverified")
    mounted, observed = ST["running_storage_registration"](call, cid)
    need(mounted is True and observed == bytes.fromhex(approved_sha256),
         "mounted_activation_enrollment_changed")


def run_mounted_readiness(args, *, recover_import_receipt=False, activation=None):
    """Explicit post-import readiness; never start the restored Happy container."""
    selected = args.import_completion_sha256 if not recover_import_receipt and not activation else None
    native_pin = args.mounted_catalog_verifier_sha256
    need((recover_import_receipt or activation in ("prepare", "start", "verify") or PAIR.IDS.fullmatch(selected))
         and PAIR.IDS.fullmatch(native_pin), "mounted_ready_pin_required")
    scoped = {"mounted_sha": native_pin, "mounted_ready": True}
    if activation:
        scoped["mounted_activation"] = activation
    private, intent, source, before, pair, host, fixed, names, fresh, target = restore_target_scope(args, **scoped)
    pair = PAIR.private_parent(str(pair))
    evidence = read_mounted_source(pair, intent, before, args.mounted_catalog_verifier, native_pin, args.arch)
    known, = [row for row in evidence["records"] if row["item"]["id"] == args.file_id]
    need(known["item"]["sha256"] == args.file_sha256 and known["item"]["trashed"] is False,
         "approved_restore_file_missing")
    journals = {role: PAIR.small_file(private/names[role], ST["RECEIPT_LIMIT"])
                for role in ("prepare", "created", "imported", "completed")}
    if recover_import_receipt or activation:
        selected = sha(journals["completed"])
    prepared, created, imported = [PAIR.read_json(journals[k]) for k in ("prepare", "created", "imported")]
    expected = {"version": 1, "phase": "mounted_import_create_may_have_dispatched",
                "sourceIntent": sha(source), "pairManifest": before["manifestSHA256"],
                "engine": target.engine, "image": target.image, "compose": sha(target.raw_model),
                "v9Checker": native_pin, "registrationSHA256": evidence["registrationSHA256"],
                "catalogSHA256": evidence["catalogSHA256"], "mediaArchiveSHA256": evidence["mediaArchiveSHA256"],
                "targetReference": args.image, "targetArchitecture": args.arch, "targetVersion": args.version,
                "targetRevision": args.commit, "targetNativeSHA256": args.native_verifier_sha256,
                "tlsSHA256": sha(fresh[TLS]), "caSHA256": sha(fresh[CA]), "policySHA256": sha(fresh[POLICY]),
                "fileSHA256": args.file_sha256}
    digest_names = ("stateSHA256", "appPayload", "mediaPayload")
    need(set(prepared) == set(expected) | set(digest_names) and all(prepared[k] == v for k, v in expected.items())
         and all(PAIR.IDS.fullmatch(prepared[k]) for k in digest_names), "mounted_ready_selection_changed")
    cid = created["container"]
    name = None if recover_import_receipt or activation else "happy-v9-check-" + os.urandom(16).hex()
    label = "io.happy.restore.readiness"
    records = {}
    helpers = []
    observation = []
    lock_custody = []
    started = []

    if activation:
        keys = ("ready-intent", "ready-helper", "ready-observation", "ready-final")
        if activation in ("start", "verify"):
            keys += ("activation-retire", "activation-prepared")
        if activation == "verify":
            keys += ("activation-starting", "activation-observation")
        records.update({role: PAIR.small_file(private/names[role], ST["RECEIPT_LIMIT"]) for role in keys})
        ready = PAIR.read_json(records["ready-final"])
        own = PAIR.read_json(records["ready-intent"])
        assigned = PAIR.read_json(records["ready-helper"])
        observed = PAIR.read_json(records["ready-observation"])
        need(set(ready) == {"version", "phase", "completed", "container", "observation", "newLock", "helper",
                            "helperCreatedAt", "helperStartedAt"} and ready["version"] == 1
             and sha(records["ready-final"]) == args.ready_completion_sha256 and ready["completed"] == selected
             and ready["container"] == cid and PAIR.IDS.fullmatch(ready["helper"]) and ready["helper"] != cid
             and ready["observation"] == sha(records["ready-observation"])
             and ready["phase"] == "mounted_readiness_completed_target_still_stopped"
             and re.fullmatch(r"happy-v9-check-[a-f0-9]{32}", own["helperName"])
             and own == {"version": 1, "phase": "mounted_ready_helper_create_may_have_dispatched",
                         "completed": selected, "container": cid, "helperName": own["helperName"]}
             and assigned == {"version": 1, "phase": "mounted_ready_helper_attach_may_have_dispatched",
                              "intent": sha(records["ready-intent"]), "helper": ready["helper"],
                              "createdAt": ready["helperCreatedAt"]}
             and observed == {"version": 1, "phase": "mounted_ready_observation_before_final_fence",
                              "helperAttach": sha(records["ready-helper"]), "catalogueAndLockWitness": observed["catalogueAndLockWitness"],
                              "newLock": ready["newLock"], "container": cid, "serviceStartAuthorized": False}
             and PAIR.IDS.fullmatch(observed["catalogueAndLockWitness"]), "mounted_activation_readiness_changed")
        ST["engine_timestamp"](ready["helperCreatedAt"])
        ST["engine_timestamp"](ready["helperStartedAt"])
        name = own["helperName"]
        observation.append(True)
        lock_custody.append(tuple(ready["newLock"]))
        if activation == "prepare":
            helpers.append((ready["helper"], ready["helperCreatedAt"]))
            started.append(ready["helperStartedAt"])
        else:
            retired = PAIR.read_json(records["activation-retire"])
            completion = PAIR.read_json(records["activation-prepared"])
            need(sha(records["activation-prepared"]) == args.activation_completion_sha256
                 and retired == {"version": 1, "phase": "exact_ready_helper_removal_may_have_dispatched",
                            "ready": args.ready_completion_sha256, "helper": ready["helper"], "container": cid}
                 and completion == {"version": 1, "phase": "mounted_activation_helper_removed_target_still_stopped",
                            "retire": sha(records["activation-retire"]), "ready": args.ready_completion_sha256,
                            "helper": ready["helper"], "container": cid}, "mounted_activation_completion_changed")
            if activation == "verify":
                started_data = PAIR.read_json(records["activation-starting"])
                operation = PAIR.read_json(records["activation-observation"])
                need(started_data == {"version": 1, "phase": "mounted_activation_start_may_have_dispatched",
                                      "activation": args.activation_completion_sha256, "container": cid}
                     and operation == {"version": 1, "phase": "mounted_activation_observation_before_final_fence",
                                       "starting": sha(records["activation-starting"]), "container": cid,
                                       "startedAt": operation["startedAt"]}, "mounted_activation_running_receipt_unverified")
                ST["engine_timestamp"](operation["startedAt"])

    def save(role, payload):
        need(role not in records and not os.path.lexists(private/names[role]), "mounted_ready_already_attempted")
        data = ST["record_bytes"](payload)
        ST["save_record"](private, names[role], payload)
        need(PAIR.small_file(private/names[role], ST["RECEIPT_LIMIT"]) == data, "mounted_ready_record_unconfirmed")
        records[role] = data
        return sha(data)

    def stored():
        need(os.path.samestat(fixed, PAIR.private_parent(str(private)).lstat())
             and ST["host_identity"](args.storage_dir) == host
             and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
             and PAIR.small_file(pair/"manifest.json", 4096) == evidence["manifestBytes"]
             and all(PAIR.small_file(private/key, LIMITS[key]) == raw for key, raw in fresh.items()),
             "mounted_ready_source_or_private_inputs_changed")
        for role in ("ready-intent", "ready-helper", "ready-observation", "ready-final", "activation-retire",
                     "activation-prepared", "activation-starting", "activation-observation"):
            path = private/names[role]
            need((PAIR.small_file(path, ST["RECEIPT_LIMIT"]) == records[role]) if role in records else
                 not os.path.lexists(path), "mounted_ready_journal_changed")

    stored()
    need(PAIR.IDS.fullmatch(cid) and target.created_selection() == cid, "mounted_ready_target_changed")
    target_phase = "running" if activation == "verify" else "created"
    original, app, media = target.inspect(cid, target_phase, healthy=activation == "verify")
    if activation == "verify":
        need(original["State"]["StartedAt"] == operation["startedAt"], "mounted_activation_generation_changed")
    backing = target.backing(app, media)
    canon_backing = PAIR.read_json(ST["record_bytes"](backing))
    need(created == {"version": 1, "phase": "exact_new_mounted_import_container_created",
                     "prepare": sha(journals["prepare"]), "container": cid, "createdAt": original["Created"],
                     "backing": canon_backing}
         and imported == {"version": 1, "phase": "mounted_import_observation_before_final_fence",
                          "prepare": sha(journals["prepare"]), "created": sha(journals["created"]),
                          "container": cid, "backing": canon_backing, "archive": evidence["mediaArchiveSHA256"],
                          "serviceStartAuthorized": False}, "mounted_ready_cid_or_backing_changed")

    def inspected_helper(hid, phase):
        obj = ST["singular"](target.call("container", "inspect", hid))
        host_config, config, state = obj["HostConfig"], obj["Config"], obj["State"]
        mounts = obj["Mounts"]
        expected_mounts = {(app["Source"], PAIR.STATE), (media["Source"], PAIR.MEDIA)}
        need(obj["Id"] == hid and obj["Name"] == "/"+name and obj["Image"] == target.image
             and config["Labels"][label] == selected and "com.docker.compose.project" not in config["Labels"]
             and (config["User"], config["Tty"], config["OpenStdin"], obj["Path"], obj["Args"]) ==
                 ("10001:10001", False, True, "/usr/local/bin/happy", ["docker-mounted-restore-ready"])
             and config["Healthcheck"]["Test"] == ["NONE"] and host_config["NetworkMode"] == "none"
             and host_config["ReadonlyRootfs"] is True and host_config["Privileged"] is False
             and host_config["AutoRemove"] is False and host_config["CapDrop"] == ["ALL"]
             and not host_config.get("CapAdd") and not host_config.get("Devices") and not host_config.get("PortBindings")
             and host_config["RestartPolicy"]["Name"] == "no" and host_config["Memory"] == 256 << 20
             and host_config["PidsLimit"] == 64
             and host_config["SecurityOpt"] in (["no-new-privileges:true"], ["no-new-privileges=true"])
             and len(mounts) == 2 and all(m["Type"] == "bind" and m["RW"] is True
                 and m.get("Propagation") in ("rprivate", "private") for m in mounts)
             and {(m["Source"], m["Destination"]) for m in mounts} == expected_mounts,
             "mounted_ready_helper_unverified")
        ST["engine_timestamp"](obj["Created"])
        if phase == "created":
            need(ST["recovery_pristine"](obj), "mounted_ready_helper_not_fresh")
        elif phase == "running":
            need(state["Status"] == "running" and state["Running"] is True and state["Pid"] > 1
                 and obj["RestartCount"] == 0 and state["StartedAt"] != ST["ZERO_STARTED"],
                 "mounted_ready_helper_not_running")
            if not started:
                started.append(state["StartedAt"])
            need(state["StartedAt"] == started[0], "mounted_ready_helper_generation_changed")
        else:
            need(phase == "after_exit" and started and state["Status"] == "exited" and state["Running"] is False
                 and state["ExitCode"] == 0 and obj["RestartCount"] == 0 and state["StartedAt"] == started[0],
                 "mounted_ready_helper_exit_unknown")
        return obj["Created"], mounts

    with witnessed_mounted_volume_parent(target, before, admit_existing=app["Source"]) as (
            _, _parent, _absent, confirm_created):
        with ExitStack() as custody:
            roots = [os.open(app["Source"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)]
            custody.callback(os.close, roots[0])
            roots.append(os.open(media["Source"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
            custody.callback(os.close, roots[1])

            def same_roots():
                for idx, (path, fd) in enumerate(zip((app["Source"], media["Source"]), roots)):
                    stat_fd = os.fstat(fd)
                    need((stat_fd.st_dev, stat_fd.st_ino) == backing[2][idx] == ST["host_identity"](path)
                         and not os.fstatvfs(fd).f_flag & os.ST_RDONLY, "mounted_ready_root_moved")
                    mount_source(path, durable_media=True)
                lock_now = check_mounted_ready_app_inputs(roots[0], fresh, allow_lock=bool(observation))
                if observation:
                    if not lock_custody:
                        lock_custody.append(lock_now)
                    need(lock_now == lock_custody[0], "mounted_ready_new_lock_substituted")

            def checkpoint(stage="created"):
                stored()
                target.verify_target_base()
                confirm_created(app["Source"])
                actual = target.inspect(cid, target_phase, healthy=activation == "verify")[0]
                need(target.created_selection() == cid
                     and (actual == original if activation != "verify" else
                          actual["Created"] == original["Created"] and
                          actual["State"]["StartedAt"] == original["State"]["StartedAt"] and
                          actual["NetworkSettings"]["Networks"][target.network]["NetworkID"] == backing[1])
                     and target.backing(app, media) == backing, "mounted_ready_target_changed")
                same_roots()
                allowed = {cid: original["Mounts"]}
                if helpers:
                    hid, born = helpers[0]
                    born_now, approved_mounts = inspected_helper(hid, stage)
                    need(born_now == born, "mounted_ready_helper_generation_changed")
                    allowed[hid] = approved_mounts
                seen = set()
                peers = []
                for row in target.candidate_peers():
                    member, _, _, mounts = row
                    if member in allowed:
                        need(mounts == allowed[member], "mounted_ready_member_mount_changed")
                        seen.add(member)
                    else:
                        peers.append(row)
                need(seen == set(allowed), "mounted_ready_engine_inventory_changed")
                check_restore_peers(peers, before)

            initial_fence = (lambda: checkpoint("after_exit")) if activation == "prepare" else checkpoint
            read_mounted_import_completion(private, names, selected, prepared, created, imported, initial_fence)
            if activation == "verify":
                def verify_running_proof(observed):
                    checkpoint()
                    need(observed == backing[2], "mounted_activation_running_target_changed")
                    require_running_mounted_registration(target.call, cid, evidence["registrationSHA256"])
                    ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)

                def verify_owner_mode():
                    facts = ST["check_owner_status"](cid, target.image, execute=ST["run"], installation={
                        "service": (target.engine, args.project, args.storage_dir, str(args.port), args.subnet),
                        "verify_roots_and_tls": verify_running_proof,
                    })
                    need(facts["status"] == "owner_enrolled_login_not_checked", "mounted_activation_owner_unconfirmed")

                item = known["item"]
                parent = evidence["fileParents"][args.file_id]
                need(re.fullmatch(r"(root|d-[a-f0-9]{32})", parent)
                     and type(item["revision"]) is int and 0 < item["revision"] < 1 << 64
                     and type(item["bytes"]) is int and 0 <= item["bytes"] <= 32 << 20,
                     "mounted_activation_original_file_scope_unverified")
                verify_owner_mode()
                # Explicit operator authentication only, not a read-only
                # command: the server creates and retires this one session.
                need(sys.stdin.isatty() and sys.stdout.isatty(), "mounted_activation_private_terminal_required")
                username = input("Original administrator: ")
                password = read_owner_password()
                payload = ST["record_bytes"]({"username": username, "password": password,
                    "folder": {"parent": parent, "fileId": args.file_id, "revision": item["revision"],
                               "bytes": item["bytes"], "sha256": args.file_sha256}})
                try:
                    need(0 < len(payload) <= 4096, "mounted_activation_invalid_login_input")
                    verify_owner_mode()
                    reply = subprocess.run([*target.docker, "container", "exec", "-i", cid,
                        "/usr/local/bin/happy", "owner-login-check", "--listen", "127.0.0.1:"+str(args.port),
                        "--management-origin", "https://localhost:"+str(args.port),
                        "--management-ca", PAIR.STATE+"/management-ca.pem"], env=target.env, input=payload,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=100, check=True).stdout
                    need(reply == b"owner_login_and_original_file_verified_and_signed_out\n",
                         "mounted_activation_access_unconfirmed")
                finally:
                    del password, payload
                verify_owner_mode()
                return {"status": "mounted_activation_original_owner_and_file_verified",
                        "originalOwnerLoginChecked": True, "originalFileDownloadChecked": True,
                        "verificationSessionSignedOut": True}
            if activation:
                checkpoint("created" if not helpers else "after_exit")
                def check_existing_bytes():
                    lockfd = os.open(LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=roots[0])
                    try:
                        need(PAIR.verify.fingerprint(os.fstat(lockfd)) == lock_custody[0], "mounted_activation_state_lock_changed")
                        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        for fd in roots:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        for _ in range(2):
                            checkpoint("created" if not helpers else "after_exit")
                            application = read_mounted_import_inventory(roots[0], app["Source"], "application",
                                                                        ready_lock_fd=lockfd)
                            storage = read_mounted_import_inventory(roots[1], media["Source"], "storage")
                            need(sha(ST["record_bytes"](application)) == prepared["appPayload"]
                                 and sha(ST["record_bytes"](storage)) == prepared["mediaPayload"]
                                 and storage["private-files-v1/" + known["blobId"]][2] == args.file_sha256,
                                 "mounted_activation_imported_bytes_changed")
                            checkpoint("created" if not helpers else "after_exit")
                    finally:
                        for fd in reversed(roots):
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        os.close(lockfd)
                check_existing_bytes()
                if activation == "prepare":
                    retire = save("activation-retire", {"version": 1, "phase": "exact_ready_helper_removal_may_have_dispatched",
                                  "ready": args.ready_completion_sha256, "helper": ready["helper"], "container": cid})
                    checkpoint("after_exit")
                    try:
                        removed = target.call("container", "rm", ready["helper"], timeout=30, output_limit=65)
                        need(removed == (ready["helper"]+"\n").encode("ascii"), "mounted_activation_removal_unconfirmed")
                    except (OSError, ValueError, subprocess.SubprocessError):
                        # No retry, cleanup of another object or progress to start.
                        # Read current target/Engine inventory only, never turn
                        # an ambiguous removal into a successful phase record.
                        target.verify_target_base()
                        need(target.created_selection() == cid and target.inspect(cid, "created")[0] == original,
                             "mounted_activation_target_changed")
                        still_listed = {row[0] for row in target.candidate_peers()}
                        if ready["helper"] not in still_listed:
                            helpers.clear()
                            checkpoint()
                            ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)
                        else:
                            checkpoint("after_exit")
                        raise ValueError("mounted_activation_removal_unconfirmed")
                    helpers.clear()
                    checkpoint()
                    ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)
                    check_existing_bytes()
                    ready_to_start = {"version": 1, "phase": "mounted_activation_helper_removed_target_still_stopped",
                                      "retire": retire, "ready": args.ready_completion_sha256,
                                      "helper": ready["helper"], "container": cid}
                    selected_start = save("activation-prepared", ready_to_start)
                    checkpoint()
                    ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)
                    return {"status": "mounted_activation_confirmed_while_stopped",
                            "activationCompletionSHA256": selected_start, "serviceStarted": False,
                            "startupAuthorized": False}

                # Only the separately selected operator action can dispatch
                # prior completed exact activation. No re-create/up or retry.
                HUB["check_management_port"](args.port)
                start = save("activation-starting", {"version": 1, "phase": "mounted_activation_start_may_have_dispatched",
                             "activation": args.activation_completion_sha256, "container": cid})
                checkpoint()
                ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media)
                target.call("container", "start", cid, timeout=60)
                deadline = time.monotonic() + 75
                while True:
                    stored()
                    live, _, _ = target.inspect(cid, "running")
                    need(target.created_selection() == cid and live["Created"] == original["Created"]
                         and target.backing(app, media) == backing, "mounted_activation_running_target_changed")
                    if live["State"]["Health"]["Status"] == "healthy":
                        break
                    need(live["State"]["Health"]["Status"] == "starting" and time.monotonic() < deadline,
                         "mounted_activation_runtime_unhealthy")
                    time.sleep(1)
                live_generation = live["State"]["StartedAt"]

                def verify_running(observed):
                    stored()
                    target.verify_target_base()
                    confirm_created(app["Source"])
                    current, _, _ = target.inspect(cid, "running", healthy=True)
                    need(target.created_selection() == cid and current["Created"] == original["Created"]
                         and current["State"]["StartedAt"] == live_generation and observed == backing[2]
                         and current["NetworkSettings"]["Networks"][target.network]["NetworkID"] == backing[1]
                         and target.backing(app, media) == backing, "mounted_activation_running_target_changed")
                    same_roots()
                    check_restore_peers(ST["recovery_peer_snapshot"](target.call, cid, args.project, app, media), before)
                    script = ('set -eu; test "$(sha256sum "$1" | cut -d " " -f1)" = "$2"')
                    need(target.call("container", "exec", cid, "/bin/sh", "-c", script, "--",
                         args.file_sha256) == b"", "mounted_activation_original_file_changed")
                    require_running_mounted_registration(target.call, cid, evidence["registrationSHA256"])

                facts = ST["check_owner_status"](cid, target.image, execute=ST["run"], installation={
                    "service": (target.engine, args.project, args.storage_dir, str(args.port), args.subnet),
                    "verify_roots_and_tls": verify_running,
                })
                need(facts["status"] == "owner_enrolled_login_not_checked", "mounted_activation_owner_unconfirmed")
                verify_running(backing[2])
                save("activation-observation", {"version": 1, "phase": "mounted_activation_observation_before_final_fence",
                     "starting": start, "container": cid, "startedAt": live_generation})
                verify_running(backing[2])
                return {"status": "mounted_activation_healthy", "ownerEnrolled": True,
                        "knownBackingFileVerified": True, "loginAndDownloadChecked": False,
                        "serviceStarted": True, "origin": "https://localhost:"+str(args.port)}
            if recover_import_receipt:
                # No effect against a completed target: hold both directory
                # gates, reopen every original imported leaf and repeat the
                # stopped/CID/Engine/read-back fence without writing new state.
                for fd in roots:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                checkpoint()
                for _ in range(2):
                    application = read_mounted_import_inventory(roots[0], app["Source"], "application")
                    storage = read_mounted_import_inventory(roots[1], media["Source"], "storage")
                    need(sha(ST["record_bytes"](application)) == prepared["appPayload"]
                         and sha(ST["record_bytes"](storage)) == prepared["mediaPayload"]
                         and application[STATE][2] == prepared["stateSHA256"]
                         and application[REGISTRATION][2] == evidence["registrationSHA256"]
                         and storage["private-files-v1/index.json"][2] == evidence["catalogSHA256"]
                         and storage["private-files-v1/" + known["blobId"]][2] == args.file_sha256,
                         "mounted_import_recovery_payload_changed")
                    checkpoint()
                read_mounted_import_completion(private, names, selected, prepared, created, imported, checkpoint)
                return {"status": "mounted_import_completion_read_back", "importCompletionSHA256": selected,
                        "serviceStarted": False, "nativeReopenChecked": False, "startupAuthorized": False}
            pins = [expected["sourceIntent"], sha(journals["created"]), sha(journals["imported"]), selected,
                    cid, expected["mediaArchiveSHA256"], prepared["stateSHA256"],
                    expected["registrationSHA256"], expected["catalogSHA256"]]
            wire = READY["build_scope"]([bytes.fromhex(pin) for pin in pins], backing[2],
                                         (before["applicationIdentity"], before["storageIdentity"]))
            argv = ["container", "create", "--name", name, "--label", label+"="+selected, "--interactive",
                    "--pull", "never", "--network", "none", "--read-only", "--user", "10001:10001",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--no-healthcheck",
                    "--restart", "no", "--platform", "linux/"+args.arch, "--pids-limit", "64", "--memory", "256m"]
            for path, destination in ((app["Source"], PAIR.STATE), (media["Source"], PAIR.MEDIA)):
                need(not any(c in path for c in ',":\n\r\0'), "mounted_ready_mount_unverified")
                argv.extend(("--mount", f"type=bind,src={path},dst={destination}"))
            argv.extend(("--entrypoint", "/usr/local/bin/happy", target.image, "docker-mounted-restore-ready"))
            need(not target.call("container", "ls", "-aq", "--no-trunc", "--filter", "name=^/"+name+"$"),
                 "mounted_ready_helper_name_collision")
            start = save("ready-intent", {"version": 1, "phase": "mounted_ready_helper_create_may_have_dispatched",
                                         "completed": selected, "container": cid, "helperName": name})
            checkpoint()
            helper = target.call(*argv, timeout=40, output_limit=65).decode("ascii").removesuffix("\n")
            need(PAIR.IDS.fullmatch(helper) and helper != cid, "mounted_ready_helper_creation_unconfirmed")
            born, _ = inspected_helper(helper, "created")
            helpers.append((helper, born))
            checkpoint()
            attach = save("ready-helper", {"version": 1, "phase": "mounted_ready_helper_attach_may_have_dispatched",
                                          "intent": start, "helper": helper, "createdAt": born})
            checkpoint()

            def runtime_fence(stage):
                # Appearance before host observation means the helper has
                # linked the lock; it may never be adopted on another attempt.
                if stage == "before_observation_write":
                    need(not observation, "mounted_ready_duplicate_observation")
                    observation.append(True)
                checkpoint("created" if stage == "before_attach" else "after_exit" if stage == "after_exit" else "running")

            def record(witness):
                proof = {"version": 1, "phase": "mounted_ready_observation_before_final_fence",
                         "helperAttach": attach, "catalogueAndLockWitness": witness.hex(), "newLock": lock_custody[0],
                         "container": cid, "serviceStartAuthorized": False}
                save("ready-observation", proof)
                return lambda: PAIR.small_file(private/names["ready-observation"], ST["RECEIPT_LIMIT"]) == ST["record_bytes"](proof)

            READY["bounded_helper_handshake"](
                [*target.docker, "container", "start", "--attach", "--interactive", helper],
                target.env, wire, runtime_fence, record)
            checkpoint("after_exit")
            completed_ready = save("ready-final", {"version": 1, "phase": "mounted_readiness_completed_target_still_stopped",
                                  "completed": selected, "container": cid, "observation": sha(records["ready-observation"]),
                                  "newLock": lock_custody[0], "helper": helper, "helperCreatedAt": born,
                                  "helperStartedAt": started[0]})
            checkpoint("after_exit")
    return {"status": "mounted_restore_ready_verified_while_stopped", "nativeReopenChecked": True,
            "readyCompletionSHA256": completed_ready, "serviceStarted": False, "startupAuthorized": False}


def read_mounted_import_inventory(root_fd, path, role, *, owner=(10001, 10001), ready_lock_fd=None):
    """Read the exact admitted bulk inventory without creating, syncing or extracting."""
    need(role in ("application", "storage"), "mounted_import_recovery_role_unverified")

    def metadata(fd):
        return os.fstat(fd)

    def stamp(st):
        return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def names(fd, cap):
        observed = set()
        with os.scandir(fd) as entries:
            for item in entries:
                observed.add(item.name)
                need(len(observed) <= cap, "mounted_import_recovery_layout_unverified")
        return observed

    def private_dir(st):
        return st.st_mode == (stat.S_IFDIR | 0o700) and (st.st_uid, st.st_gid) == owner

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    first = metadata(root_fd)
    need(private_dir(first) and os.path.samestat(first, os.stat(path, follow_symlinks=False)),
         "mounted_import_recovery_root_changed")
    out = {}
    with ExitStack() as files:
        if role == "storage":
            child = "private-files-v1"
            need(names(root_fd, 1) == {child}, "mounted_import_recovery_layout_unverified")
            fd = os.open(child, flags | os.O_DIRECTORY, dir_fd=root_fd)
            files.callback(os.close, fd)
            out[child] = ("dir", 0, "")
            prefix = child + "/"
        else:
            fd, prefix = root_fd, ""
        opened = metadata(fd)
        need(private_dir(opened) and opened.st_dev == first.st_dev, "mounted_import_recovery_root_changed")
        locked = ready_lock_fd is not None
        limit = 65 if prefix else len(EXPECTED) + int(locked)
        roster = names(fd, limit)
        lock_pin = None
        if locked:
            need(role == "application" and LOCK in roster, "mounted_activation_new_lock_missing")
            opened_lock = metadata(ready_lock_fd)
            lock_pin = stamp(opened_lock)
            need(opened_lock.st_uid == owner[0] and opened_lock.st_gid == owner[1]
                 and opened_lock.st_mode == (stat.S_IFREG | 0o600) and opened_lock.st_nlink == 1
                 and opened_lock.st_size == 0 and opened_lock.st_dev == opened.st_dev
                 and lock_pin == stamp(os.stat(LOCK, dir_fd=fd, follow_symlinks=False)),
                 "mounted_activation_lock_path_mismatch")
            roster.remove(LOCK)
        need(("index.json" in roster) if prefix else (roster == EXPECTED),
             "mounted_import_recovery_layout_unverified")
        observations = []
        total_blobs = 0
        for leaf in sorted(roster):
            if prefix:
                need(leaf == "index.json" or PAIR.MOUNTED_BLOB.fullmatch(leaf),
                     "mounted_import_recovery_layout_unverified")
                cap = 2 << 20 if leaf == "index.json" else 32 << 20
            else:
                cap = LIMITS[leaf]
            data_fd = os.open(leaf, flags, dir_fd=fd)
            files.callback(os.close, data_fd)
            item = metadata(data_fd)
            need(item.st_mode == (stat.S_IFREG | 0o600) and (item.st_uid, item.st_gid) == owner
                 and item.st_dev == opened.st_dev and item.st_nlink == 1 and 0 <= item.st_size <= cap
                 and (item.st_size > 0 or (prefix and leaf != "index.json")),
                 "mounted_import_recovery_file_unverified")
            if prefix and leaf != "index.json":
                total_blobs += item.st_size
                need(total_blobs <= 124 << 20, "mounted_import_recovery_payload_limit")
            digest, remaining = hashlib.sha256(), item.st_size
            while remaining:
                data = os.read(data_fd, min(remaining, 1 << 20))
                need(bool(data), "mounted_import_recovery_bytes_changed")
                digest.update(data)
                remaining -= len(data)
            need(not os.read(data_fd, 1), "mounted_import_recovery_bytes_changed")
            observations.append((leaf, data_fd, stamp(item)))
            out[prefix+leaf] = ("file", item.st_size, digest.hexdigest())
        need(names(fd, limit) == (roster | {LOCK} if locked else roster)
             and (not locked or lock_pin == stamp(metadata(ready_lock_fd)) ==
                  stamp(os.stat(LOCK, dir_fd=fd, follow_symlinks=False)))
             and stamp(metadata(fd)) == stamp(opened)
             and all(stamp(metadata(item)) == pin == stamp(os.stat(leaf, dir_fd=fd, follow_symlinks=False))
                     for leaf, item, pin in observations)
             and stamp(metadata(root_fd)) == stamp(first) == stamp(os.stat(path, follow_symlinks=False))
             and (not prefix or (names(root_fd, 1) == {child}
                  and stamp(opened) == stamp(os.stat(child, dir_fd=root_fd, follow_symlinks=False)))),
             "mounted_import_recovery_bytes_changed")
    return out


def check_mounted_ready_app_inputs(root_fd, fresh, *, allow_lock):
    for name, approved in fresh.items():
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root_fd)
        with os.fdopen(fd, "rb") as file:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (10001, 10001, 0o600)
                 and st.st_nlink == 1 and st.st_size == len(approved) and file.read(len(approved)+1) == approved
                 and PAIR.verify.fingerprint(st) == PAIR.verify.fingerprint(os.fstat(fd)) ==
                     PAIR.verify.fingerprint(os.stat(name, follow_symlinks=False, dir_fd=root_fd)),
                 "mounted_ready_private_app_inputs_changed")
    try:
        lock = os.stat(LOCK, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        need(not allow_lock, "mounted_ready_new_lock_disappeared")
    else:
        need(allow_lock and stat.S_ISREG(lock.st_mode)
             and (lock.st_uid, lock.st_gid, stat.S_IMODE(lock.st_mode), lock.st_nlink, lock.st_size) == (10001, 10001, 0o600, 1, 0),
             "mounted_ready_unapproved_lock")
        return PAIR.verify.fingerprint(lock)


def main():
    os.umask(0o077)
    if sys.argv[1:2] == ["list-known-files"]:
        return list_known_files_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description="Restore a reviewed Docker Hub cold pair into a new installation: V8 apply or staged V9.",
                                     epilog="Use list-known-files --help for offline file selection. V9 starts Happy only with --start-mounted-activation.",
                                     allow_abbrev=False)
    for key in ("intent-sha256", "project", "storage-dir", "image", "version", "commit", "subnet",
                "file-id", "file-sha256"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--native-verifier", required=True, type=Path)
    parser.add_argument("--native-verifier-sha256", required=True)
    parser.add_argument("--upgrade-receipt", required=True, type=Path)
    parser.add_argument("--private-dir", required=True, type=Path)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--apply-new-restore", action="store_true",
                         help="explicitly authorize importing and starting in the selected NEW project")
    actions.add_argument("--check-new-restore", action="store_true",
                         help="read-only backup profile and target preflight; no credentials or apply approval")
    actions.add_argument("--apply-mounted-import-only", action="store_true",
                         help="import one exact v9 pair into a new stopped project; no startup permission")
    actions.add_argument("--prepare-mounted-readiness", action="store_true",
                         help="publish and verify a fresh native state lock on the exact imported stopped V9 pair; never start Happy")
    actions.add_argument("--check-mounted-import-completion", action="store_true",
                         help="recover the SHA256 of an already completed stopped import without writing")
    actions.add_argument("--prepare-mounted-activation", action="store_true",
                         help="retire only the exact exited V9 readiness helper; do not start Happy")
    actions.add_argument("--start-mounted-activation", action="store_true",
                         help="explicitly start only the prepared original restored container")
    actions.add_argument("--verify-mounted-activation-login", action="store_true",
                         help="explicitly authenticate the original owner, hash the original API download and sign out")
    parser.add_argument("--ready-completion-sha256")
    parser.add_argument("--activation-completion-sha256")
    parser.add_argument("--import-completion-sha256")
    parser.add_argument("--mounted-catalog-verifier")
    parser.add_argument("--mounted-catalog-verifier-sha256")
    args = parser.parse_args()
    pins = (args.mounted_catalog_verifier, args.mounted_catalog_verifier_sha256)
    activation = ("prepare" if args.prepare_mounted_activation else "start" if args.start_mounted_activation else
                  "verify" if args.verify_mounted_activation_login else None)
    mounted_action = args.apply_mounted_import_only or args.prepare_mounted_readiness or args.check_mounted_import_completion or activation
    if (bool(activation) != bool(args.ready_completion_sha256)
            or (activation in ("start", "verify")) != bool(args.activation_completion_sha256)):
        parser.error("mounted activation requires exact readiness; start or login also require the activation completion SHA256")
    if bool(mounted_action) != all(pins) or (not mounted_action and any(pins)):
        parser.error("the mounted V9 actions require both original catalogue checker options")
    if args.prepare_mounted_readiness != bool(args.import_completion_sha256):
        parser.error("mounted readiness requires exactly one approved import completion SHA256")
    if (args.apply_new_restore or args.apply_mounted_import_only) and (not sys.stdin.isatty() or not sys.stdout.isatty()):
        sys.exit("Run in a private terminal to verify the original administrator. No restore attempted.")
    try:
        if args.check_new_restore:
            print(ST["record_bytes"](check_new_restore(args)).decode("ascii"), end="")
            return
        if activation:
            print(ST["record_bytes"](run_mounted_readiness(args, activation=activation)).decode("ascii"), end="")
            return
        if args.check_mounted_import_completion:
            print(ST["record_bytes"](run_mounted_readiness(args, recover_import_receipt=True)).decode("ascii"), end="")
            return
        if args.prepare_mounted_readiness:
            print(ST["record_bytes"](run_mounted_readiness(args)).decode("ascii"), end="")
            return
        username = input("Original administrator: ")
        password = read_owner_password()
        operation = apply_mounted_import if args.apply_mounted_import_only else apply_restore
        print(ST["record_bytes"](operation(args, username, password)).decode("ascii"), end="")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            EOFError, GetPassWarning, subprocess.SubprocessError, tarfile.TarError):
        if args.verify_mounted_activation_login:
            sys.exit("Original administrator and file API access not confirmed. No container lifecycle action was attempted.")
        if args.check_mounted_import_completion:
            sys.exit("Mounted import completion not confirmed. No import or service start was attempted. "
                     "Retain both data roots and all original receipts.")
        if args.check_new_restore:
            sys.exit("Restore preflight not confirmed. No restore was attempted. "
                     "Check the approved backup, target image and native verifier, private TLS and policy, "
                     "empty storage directory, and management port.")
        sys.exit("Isolated restore not confirmed. Retain both original and target roots and all receipts. "
                 "Do not retry, start by hand, or delete volumes.")


if __name__ == "__main__":
    main()
