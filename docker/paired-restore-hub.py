"""Private installation preparation for a reviewed Docker Hub cold pair.

This module does not authorize Docker import or a service launch.
"""
import argparse
import base64
from contextlib import contextmanager
import fcntl
from getpass import GetPassWarning, getpass
import io
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import stat
import time
import warnings
import runpy
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HUB = runpy.run_path(str(ROOT / "docker" / "install-hub.py"))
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


def mount_source(path):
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
        return device, coordinates
    finally:
        os.close(fd)


def require_disjoint_mounts(target, originals):
    dev, root = mount_source(target)
    for source in originals:
        other, location = mount_source(source)
        need(other != dev or not ST["overlap"](root, location), "restore_overlaps_original_root")
    return dev, root


def selected_pair(location, expected_sha, *, project, media, reference, arch):
    location = PAIR.private_parent(os.fspath(location))
    need(ST["RECEIPT_NAMES"].fullmatch(location.name) and PAIR.IDS.fullmatch(expected_sha),
         "pair_source_approval_required")
    name = location / "intent.json"
    raw = PAIR.small_file(name, ST["RECEIPT_LIMIT"])
    need(sha(raw) == expected_sha, "pair_source_approval_changed")
    plan = PAIR.read_json(raw)
    need(type(plan["version"]) is int and plan["version"] == 2 and "mountedCatalogSHA256" not in plan
         and PAIR.IDS.fullmatch(plan["source"]) and ST["PROJECT"].fullmatch(plan["project"])
         and ST["PAIR_NAMES"].fullmatch(plan["pair"]) and PAIR.IDS.fullmatch(plan["manifestSHA256"])
         and plan["project"] != project and plan["hub"]["target"] == reference
         and PAIR.IMAGES.fullmatch(plan["image"]), "unsupported_pair_source")
    descriptor = plan["hub"]["targetDescriptor"]
    if descriptor is not None:
        platform = descriptor["platform"]
        need((platform["os"], platform["architecture"]) == ("linux", arch), "pair_target_platform_changed")
    old_roots = [plan["app"]["Source"], plan["media"]["Source"]]
    for path in old_roots:
        need(path == os.path.normpath(path) and os.path.isabs(path)
             and not ST["overlap"](media, path), "restore_overlaps_original_root")
    require_disjoint_mounts(media, old_roots)
    host = ST["host_identity"](media)
    for key in ("applicationIdentity", "storageIdentity"):
        wanted = plan[key]
        need(type(wanted) is list and len(wanted) == 2 and all(type(n) is int and n > 0 for n in wanted)
             and list(host) != wanted, "restore_overlaps_original_root")
    ST["check_stop_epoch"](plan["sourceStartedAt"], plan["sourceFinishedAt"])
    pair = location.parent / plan["pair"]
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


def request_projection(staged, owner, password, tls, ca, policy, project_state):
    values = read_private_files(staged)
    old = PAIR.read_json(values[TLS])
    need(type(old) is dict and set(old) == {"certificatePEM", "privateKeyPEM"}
         and isinstance(old["certificatePEM"], str)
         and 0 < len(tls) <= LIMITS[TLS] and 0 < len(ca) <= LIMITS[CA]
         and sha(tls) != sha(values[TLS]) and sha(ca) != sha(values[CA]),
         "fresh_restore_tls_required")
    request = ST["record_bytes"]({
        "state": base64.b64encode(values[STATE]).decode("ascii"),
        "marker": base64.b64encode(values[MARKER]).decode("ascii"),
        "registration": base64.b64encode(values[REGISTRATION]).decode("ascii"),
        "username": owner, "password": password,
        "oldCert": base64.b64encode(old["certificatePEM"].encode("ascii")).decode("ascii"),
        "oldCA": base64.b64encode(values[CA]).decode("ascii"),
        "tls": base64.b64encode(tls).decode("ascii"),
        "ca": base64.b64encode(ca).decode("ascii"),
        "policy": base64.b64encode(policy).decode("ascii"),
    })
    raw = project_state(request)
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
             and digest.hexdigest() == manifest["media"]
             and PAIR.small_file(pair / "manifest.json", 4096) == approved, "pair_media_source_changed")
    output.seek(0)
    return manifest["media"]


class RestoreImport:
    """Run only the bounded importer against exact, pre-created backing dirs."""

    def __init__(self, docker, env, image, arch, mounts, verify, spawn=subprocess.run):
        self.docker, self.env, self.image, self.arch = docker, env, image, arch
        self.mounts, self.verify, self.spawn = mounts, verify, spawn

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
        script = ('set -eu; cd "$1"; test "$(stat -c %d:%i .)" = "$2"; '
                  'test "$(stat -c %u:%g:%a .)" = 10001:10001:700; '
                  'test -z "$(find . -mindepth 1 -maxdepth 1 -print -quit)"; '
                  'umask 077; exec tar --no-same-owner --no-same-permissions --delay-directory-restore -xzf -')
        data.seek(0)
        self.spawn(self.command(role, False, "--entrypoint", "/bin/sh", "-c", script, "--", target, identity),
                   env=self.env, stdin=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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
        require_disjoint_mounts(self.media, [self.before["app"]["Source"], self.before["media"]["Source"]])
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
            yield lambda request: run(("docker-pair-recovery-project-state",), request, LIMITS[STATE])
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


def apply_restore(args, username, password):
    private = PAIR.private_parent(str(args.private_dir))
    need(HUB["selection"](args.image, args.arch, args.project, args.storage_dir) and
         re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", args.version)
         and re.fullmatch("[a-f0-9]{40}", args.commit)
         and PAIR.IDS.fullmatch(args.file_sha256) and re.fullmatch("f-[a-f0-9]{32}", args.file_id),
         "invalid_restore_selection")
    intent, source, before, pair, host = selected_pair(args.upgrade_receipt, args.intent_sha256,
        project=args.project, media=args.storage_dir, reference=args.image, arch=args.arch)
    need(before["origin"] != "https://localhost:" + str(args.port)
         and all(not ST["overlap"](private, path) for path in
                 (ROOT, args.storage_dir, pair, intent.parent, before["app"]["Source"], before["media"]["Source"])),
         "restore_private_or_management_scope_conflicts")
    fixed = private.lstat()
    names = {role: ".happy-pair-restore-" + args.project + "-" + role + ".json"
             for role in ("prepare", "created", "starting", "observation")}
    # Every new attempt must see every phase absent. No resume, adoption or cleanup.
    for record in names.values():
        need(not os.path.lexists(private / record), "restore_already_attempted")
    fresh = {key: PAIR.small_file(private / key, LIMITS[key]) for key in (TLS, CA, POLICY)}
    target = RestoreTarget(args.project, args.storage_dir, args.port, args.subnet, args.image,
                           args.arch, args.version, args.commit, before)
    need(target.engine == before["engine"], "unreviewed_restore_engine")

    def fence():
        need(os.path.samestat(fixed, PAIR.private_parent(str(private)).lstat())
             and ST["host_identity"](args.storage_dir) == host
             and PAIR.small_file(intent, ST["RECEIPT_LIMIT"]) == source
             and all(PAIR.small_file(private / name, LIMITS[name]) == payload
                     for name, payload in fresh.items()), "restore_custody_changed")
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
                original = (before["app"], before["media"])
                known_sources = 0
                for _, project, service, mounts in peers:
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


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Restore a reviewed V8 Docker Hub cold pair into a NEW deployment.",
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
    parser.add_argument("--apply-new-restore", required=True, action="store_true",
                        help="explicitly authorize importing and starting in the selected NEW project")
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Run in a private terminal to verify the original administrator. No restore attempted.")
    try:
        username = input("Original administrator: ")
        password = read_owner_password()
        print(ST["record_bytes"](apply_restore(args, username, password)).decode("ascii"), end="")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            EOFError, GetPassWarning, subprocess.SubprocessError, tarfile.TarError):
        sys.exit("Isolated restore not confirmed. Retain both original and target roots and all receipts. "
                 "Do not retry, start by hand, or delete volumes.")


if __name__ == "__main__":
    main()
