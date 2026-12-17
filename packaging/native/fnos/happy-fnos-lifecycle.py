"""fnOS cmd/main backend. Existing explicitly approved package state only."""

from contextlib import ExitStack
import fcntl
import grp
import pwd
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

LISTEN = "127.0.0.1:16666"
ORIGIN = "https://" + LISTEN


def load(name):
    spec = importlib.util.spec_from_file_location(
        "happy_fnos_" + name.replace("-", "_"), Path(__file__).with_name(name + ".py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def approval(directory, preflight, uid, gid, *, with_digest=False):
    # Absence, wrong owner, or an explicit disabled choice never permit launch.
    with os.fdopen(os.open("launch-approval.json", os.O_RDONLY | os.O_NOFOLLOW |
                          os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory), "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or
            (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o600)):
            raise ValueError("private launch approval required")
        raw = f.read(4097)
        if len(raw) > 4096 or preflight.stamp(st) != preflight.stamp(os.fstat(f.fileno())):
            raise ValueError("launch approval changed")
    v = json.loads(raw, object_pairs_hook=preflight.unique)
    required = {"enabled", "reviewSHA256", "payloadSHA256", "payloadBytes"}
    if (not isinstance(v, dict) or set(v) not in (required, required | {"mediaRegistrationSHA256"})
        or v["enabled"] is not True or type(v["payloadBytes"]) is not int or
        not 64 <= v["payloadBytes"] <= preflight.ELF_MAX_BYTES
        or any(not isinstance(v[k], str) or not re.fullmatch("[a-f0-9]{64}", v[k])
               for k in set(v) - {"enabled", "payloadBytes"})):
        raise ValueError("launch not explicitly approved")
    if with_digest:
        return v, hashlib.sha256(raw).hexdigest()
    return v


def private_mount(preflight, edge, inputs=None):
    # A bind of the same inode has the same device and stat identity. A
    # private child must remain on its own approved role's mount instead.
    parent, name, child, _ = edge
    preflight.need(preflight.fd_mount_id(parent) == preflight.fd_mount_id(child),
                   "private input mount changed")
    if inputs is not None:
        inputs.append((parent, name, child))


def recheck_mounts(preflight, inputs):
    for parent, name, child in inputs:
        current = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            preflight.need(os.path.samestat(os.fstat(current), os.fstat(child)) and
                           preflight.fd_mount_id(parent) == preflight.fd_mount_id(current),
                           "private input mount changed")
        finally:
            os.close(current)


def lifecycle_mount(preflight, app, state, *, stopped=False):
    # The supervisor owns a lock on this exact child of the private app
    # directory. A different mount can hide a live lock or substitute a
    # stopped marker or IPC endpoint, even on the same underlying device.
    try:
        with ExitStack() as held:
            checks = []
            private_mount(preflight, (app, "happy-lifecycle", state, None), checks)
            for name in ("worker.stopped", "launch.pending", "worker.sock"):
                try:
                    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=state)
                except FileNotFoundError:
                    if stopped and name == "worker.stopped":
                        return False
                    continue
                held.callback(os.close, fd)
                private_mount(preflight, (state, name, fd, None), checks)
            recheck_mounts(preflight, checks)
        return True
    except (OSError, ValueError):
        return False


def check_library_mounts(preflight, state_path, state_fd, files_path, files_fd):
    # As in observeOwnedFolderMount, even a child mount outside the
    # catalog can alias the two roles without changing either root's stat.
    # Go's managed media startup requires the selected directory itself to
    # be the writable, non-ephemeral mount, not just part of another mount.
    roots = (os.fsencode(state_path), os.fsencode(files_path))
    error = "ambiguous registered file store mounts"
    with open("/proc/self/mountinfo", "rb") as info:
        raw = info.read((2 << 20) + 1)
    preflight.need(0 < len(raw) <= 2 << 20 and raw.endswith(b"\n")
                   and raw.count(b"\n") <= 8192, error)
    seen = {}
    escapes = {b"040": b" ", b"011": b"\t", b"012": b"\n", b"134": b"\\"}
    for row in raw[:-1].split(b"\n"):
        fields = row.split(b" ")
        preflight.need(len(fields) >= 10 and all(fields), error)
        # Unrelated mountpoints may contain bytes excluded from role names.
        # Decode only once, preserving literal backslashes and non-ASCII spaces.
        encoded = fields[4]
        preflight.need(not re.search(rb"\\(?!(?:040|011|012|134))", encoded), error)
        at = re.sub(rb"\\(040|011|012|134)", lambda m: escapes[m[1]], encoded)
        preflight.need(at.startswith(b"/") and not at.startswith(b"//")
                       and os.path.normpath(at) == at, error)
        preflight.need(not any(at.startswith(root + b"/") for root in roots), error)
        if any(at == b"/" or at == root or root.startswith(at + b"/") for root in roots):
            preflight.need(re.fullmatch(rb"[1-9][0-9]{0,19}", fields[0])
                           and re.fullmatch(rb"[0-9]+:[0-9]+", fields[2])
                           and fields[-4] == b"-" and b"-" not in fields[6:-4], error)
            if at == roots[1]:
                preflight.need(fields[-3] not in (b"tmpfs", b"ramfs", b"devtmpfs", b"proc", b"sysfs")
                               and all(b"rw" in opts.split(b",") and b"ro" not in opts.split(b",")
                                       for opts in (fields[5], fields[-1])), error)
            seen.setdefault(at, []).append(fields[0])
    preflight.need(roots[1] in seen, error)
    for root, fd in zip(roots, (state_fd, files_fd)):
        nearest = max((at for at in seen if at == b"/" or at == root or root.startswith(at + b"/")),
                      key=len, default=None)
        preflight.need(nearest is not None and seen[nearest] == [preflight.fd_mount_id(fd)], error)


def media_registration(held, edges, preflight, review, uid, gid, *, inputs=None, mounts=None):
    """Bind external folders to the precise reviewed grant, not an observed mount."""
    app, files = (review["roots"][role] for role in ("app", "files"))
    selected = read_media_selection(held, edges, preflight, app, uid, gid, inputs)
    if selected is None:
        return None
    path, state, digest = selected
    preflight.need(path == files["path"], "registered folder differs from selected grant")
    media = registered_media(held, edges, preflight, files, state, uid, gid)
    if mounts is not None:
        mounts.append((media, preflight.fd_mount_id(media), state))
    return digest


def read_media_selection(held, edges, preflight, app, uid, gid, inputs, *, require_settled_owner=False):
    data = preflight.components(app["path"]) + ("state",)
    name = "file-folders-enrolled-v1.json"
    try:
        state = preflight.held_path(held, data, uid, edges)
    except FileNotFoundError:
        return None
    private_dir(state, uid, gid)
    private_mount(preflight, edges[-1], inputs)
    parent = os.fstat(edges[-1][0])
    preflight.need((parent.st_dev, parent.st_ino) == (app["dev"], app["ino"]), "application root changed")
    # A staged folder enrollment is unresolved even alongside a final
    # registration. Do not follow, promote or remove any staging entry.
    names = os.listdir(state)
    if require_settled_owner:
        preflight.need("state.json.identity-pending" not in names, "unfinished owner enrollment")
    preflight.need(not any(entry.startswith(".folders-enrollment-") for entry in names),
                   "unfinished folder enrollment")
    if name not in names:
        return None
    fd = preflight.held_path(held, data + (name,), uid, edges, regular=True)
    private_mount(preflight, edges[-2], inputs)
    private_mount(preflight, edges[-1], inputs)
    preflight.need(os.path.samestat(os.fstat(state), os.fstat(edges[-1][0])), "state directory changed")
    st = os.fstat(fd)
    preflight.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= 4096
                   and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600),
                   "invalid private folder registration")
    with open(f"/proc/self/fd/{fd}", "rb") as f:
        raw = f.read(4097)
    entry = json.loads(raw, object_pairs_hook=preflight.unique)
    preflight.need(isinstance(entry, dict) and len(raw) == st.st_size
                   and all(isinstance(v, str) for v in entry.values())
                   and re.fullmatch("fs-[a-f0-9]{32}", entry.get("store", ""))
                   and all(re.fullmatch("[a-f0-9]{64}", entry.get(k, "")) for k in ("owner", "epoch")),
                   "invalid folder registration")
    keys = ["store", "owner", "epoch"]
    if "largeMediaProfile" in entry:
        preflight.need(entry["largeMediaProfile"] == "mounted-media-v1" and "mediaRoot" in entry,
                       "unknown folder media profile")
        keys.append("largeMediaProfile")
    if "mediaRoot" in entry:
        keys.append("mediaRoot")
    canonical = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
    for char in "<>&\u2028\u2029":
        canonical = canonical.replace(char, "\\u%04x" % ord(char))
    preflight.need(list(entry) == keys and canonical.encode() == raw, "noncanonical folder registration")
    if "mediaRoot" not in entry:
        return None
    return entry["mediaRoot"], state, hashlib.sha256(raw).hexdigest()


def upgrade_media(held, edges, preflight, roles, app, uid, gid, inputs):
    # Only the existing private registration selects a folder. Never use
    # another TRIM grant as a fallback or infer a new grant from an archive.
    info = os.fstat(roles[0][1])
    root = {"path": app, "dev": info.st_dev, "ino": info.st_ino}
    selected = read_media_selection(held, edges, preflight, root, uid, gid, inputs, require_settled_owner=True)
    if selected is None:
        return ()
    path, state, _ = selected
    parts = preflight.components(path)
    grant = os.environ.get("TRIM_DATA_ACCESSIBLE_PATHS", "")
    preflight.need(len(grant) <= 4096 and grant.split(":").count(path) == 1
                   and not any(parts[:len(r)] == r or r[:len(parts)] == parts for r, _ in roles),
                   "registered folder requires a separate unique manager grant")
    media = preflight.held_path(held, parts, uid, edges)
    private_dir(media, uid, gid)
    writable_media(preflight, media, state)
    check_library_mounts(preflight, app + "/state", state, path, media)
    writable_application_state(preflight, state)
    return ((parts, media),)


def uninstall_media_selection(held, edges, preflight, roles, app, uid, gid, inputs):
    # Unlike upgrade, uninstall must also work when the external disk is
    # detached or the manager has withdrawn its access grant. Treat the
    # persisted selection as text; never open the selected path.
    st = os.fstat(roles[0][1])
    selected = read_media_selection(held, edges, preflight,
                                    {"path": app, "dev": st.st_dev, "ino": st.st_ino},
                                    uid, gid, inputs)
    if selected is None:
        return None
    path, _, digest = selected
    parts = preflight.components(path)
    preflight.need(not any(parts[:len(role)] == role or role[:len(parts)] == parts for role, _ in roles),
                   "registered media overlaps package removal or private state")
    return path, digest


def registered_media(held, edges, preflight, files, state, uid, gid):
    media = preflight.held_path(held, preflight.components(files["path"]), uid, edges)
    private_dir(media, uid, gid)
    location = os.fstat(media)
    preflight.need((location.st_dev, location.st_ino) == (files["dev"], files["ino"]),
                   "expected reviewed registered file store")
    writable_media(preflight, media, state)
    return media


def writable_application_state(preflight, state):
    # Check the held data directory as the actual package actor. The
    # writable manager root, stopped marker and other mounted role do
    # not authorize writes to this directory.
    try:
        writable = (not os.fstatvfs(state).f_flag & os.ST_RDONLY
                    and os.access(".", os.W_OK | os.X_OK, dir_fd=state, effective_ids=True))
    except (OSError, NotImplementedError):
        writable = False
    preflight.need(writable, "writable application state required for the package actor")


def writable_media(preflight, media, state):
    preflight.need(os.fstat(media).st_dev != os.fstat(state).st_dev
                   and not os.fstatvfs(media).f_flag & os.ST_RDONLY
                   and os.access(".", os.W_OK | os.X_OK, dir_fd=media, effective_ids=True),
                   "expected an independent writable registered file store")


def verify_package_labels(env, uid, gid):
    expected = {"TRIM_APPNAME": "Happy", "TRIM_UID": str(uid),
                "TRIM_RUN_UID": str(uid), "TRIM_GID": str(gid), "TRIM_RUN_GID": str(gid)}
    for name in ("USERNAME", "GROUPNAME", "RUN_USERNAME", "RUN_GROUPNAME"):
        expected["TRIM_" + name] = "happy_fnos"
    user = pwd.getpwuid(uid)
    if (user.pw_name != "happy_fnos" or user.pw_gid != gid or grp.getgrgid(gid).gr_name != "happy_fnos"
            or any(env.get(key) != value for key, value in expected.items())):
        raise ValueError("unexpected package identity labels")


def private_dir(fd, uid, gid):
    st = os.fstat(fd)
    if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o700):
        raise ValueError("unsafe private package directory")


def lock_transition(state_dir):
    # Starts, setup writes and manager hooks share one lock. The forked
    # supervisor retains the start descriptor. Live IPC must not lock it.
    fcntl.flock(state_dir, fcntl.LOCK_EX | fcntl.LOCK_NB)


def enrolled(raw, preflight):
    if not raw or len(raw) > 8192:
        return False
    value = json.loads(raw, object_pairs_hook=preflight.unique)
    if not isinstance(value, dict) or set(value) != {
        "mode", "source", "candidate", "enrolledFence", "pendingJournal", "disposition",
        "blockers", "grantIssued", "applyAvailable"
    }:
        return False
    if (value["mode"] != "read-only" or value["enrolledFence"] is not True or
            value["pendingJournal"] is not False or value["grantIssued"] is not False or
            value["applyAvailable"] is not False or value["disposition"] != "enrolled_backup_untrusted"):
        return False
    for row in (value["source"], value["candidate"]):
        counts = {"schema", "services", "enabledServices", "unresolvedJobs"}
        if (not isinstance(row, dict) or set(row) != counts | {"format"} or row["format"] != "enrolled"
                or any(type(row[k]) is not int for k in counts)
                or row["schema"] not in (*range(3, 13), *range(16, 29), *range(31, 37))
                or not 0 <= row["enabledServices"] <= row["services"]
                or not 0 <= row["unresolvedJobs"] <= 10000):
            return False
    expected = ["independent_authorization_required", "qualified_apply_unavailable",
                "candidate_identity_not_authority"]
    if value["source"]["unresolvedJobs"]:
        expected.append("unresolved_jobs")
    blockers = value["blockers"]
    return (value["source"] == value["candidate"] and isinstance(blockers, list)
            and all(isinstance(x, str) for x in blockers) and sorted(blockers) == sorted(expected))


def roles_unchanged(held, preflight, edges, roles, uid):
    # A same-inode rebind need not change a path's stat fields.
    for parts, pinned in roles:
        current = preflight.held_path(held, parts, uid, edges)
        if (not os.path.samestat(os.fstat(current), os.fstat(pinned))
                or preflight.fd_mount_id(current) != preflight.fd_mount_id(pinned)):
            return False
    return True


def install_stopped(held, preflight, lifetime, edges, app_fd, app, cfg, destination, uid, gid, flags):
    # Match setup prepare-directories. This is not an upgrade or a way to
    # take over an earlier installation. No grant or file-store access here.
    app_parts, cfg_parts = preflight.components(app), preflight.components(cfg)
    if app_parts[:len(cfg_parts)] == cfg_parts or cfg_parts[:len(app_parts)] == app_parts:
        return 1
    lock_transition(app_fd)
    app_edge = len(edges) - 1
    conf = preflight.held_path(held, cfg_parts, uid, edges)
    private_dir(conf, uid, gid)
    # Never create private state in the replaceable payload tree, even
    # through a different mount name. Retain all three roles across sync.
    parts = preflight.components(destination)
    if any(parts[:len(root)] == root or root[:len(parts)] == parts for root in (app_parts, cfg_parts)):
        return 1
    target = preflight.held_path(held, parts, uid, edges)
    roles = ((app_parts, app_fd), (cfg_parts, conf), (parts, target))
    backing = preflight.held_backing(roles)
    entries = os.listdir(app_fd)
    leaf = "happy-lifecycle"
    if os.listdir(conf) or entries not in ([], [leaf]):
        return 1
    preflight.unchanged(edges)
    fresh = not entries
    if fresh:
        os.mkdir(leaf, 0o700, dir_fd=app_fd)
    original = os.stat(leaf, dir_fd=app_fd, follow_symlinks=False)
    created = None
    accepted = locked = False
    marker = "worker.stopped"
    try:
        state = os.open(leaf, flags, dir_fd=app_fd)
        held.callback(os.close, state)
        if not os.path.samestat(original, os.fstat(state)):
            return 1
        private_dir(state, uid, gid)
        if not lifecycle_mount(preflight, app_fd, state, stopped=not fresh):
            return 1
        lock_transition(state)
        locked = True
        if fresh:
            # Only the app directory itself changed on mkdir. Keep its
            # descriptor and verify its original name still resolves to it.
            edges[app_edge] = (*edges[app_edge][:3], preflight.stamp(os.fstat(app_fd)))
            private_dir(app_fd, uid, gid)
            preflight.unchanged(edges)
            created = held.enter_context(lifetime.create_stopped(state))
            lifetime.write_stopped(created)
            marker_fd = created.fileno()
        else:
            # Bytes visible after an interrupted install are not evidence
            # that the file or its directory entries reached stable storage.
            if os.listdir(state) != [marker]:
                return 1
            seen = os.stat(marker, dir_fd=state, follow_symlinks=False)
            if not stat.S_ISREG(seen.st_mode):
                return 1
            marker_fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                                os.O_CLOEXEC, dir_fd=state)
            held.callback(os.close, marker_fd)
            info = os.fstat(marker_fd)
            if (preflight.stamp(seen) != preflight.stamp(info) or info.st_nlink != 1 or
                    (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o600) or
                    os.pread(marker_fd, 64, 0) != lifetime.STOPPED):
                return 1
        edges.append((app_fd, leaf, state, preflight.stamp(os.fstat(state))))
        edges.append((state, marker, marker_fd, preflight.stamp(os.fstat(marker_fd))))
        preflight.unchanged(edges)
        if not fresh:
            os.fsync(marker_fd)
        os.fsync(state)
        os.fsync(app_fd)
        if (os.listdir(conf) or os.listdir(app_fd) != [leaf]
                or not roles_unchanged(held, preflight, edges, roles, uid)
                or preflight.held_backing(roles) != backing or not lifetime.confirmed_stopped(state)
                or not lifecycle_mount(preflight, app_fd, state, stopped=True)):
            return 1
        preflight.unchanged(edges)
        accepted = True
        return 0
    finally:
        # Never clean up a pre-existing marker, a replacement or a foreign
        # entry. An interrupted callback cannot authorize a launch.
        if fresh and locked and not accepted and lifecycle_mount(preflight, app_fd, state):
            if (created is not None and marker in os.listdir(state)
                    and os.path.samestat(os.fstat(created.fileno()),
                                         os.stat(marker, dir_fd=state, follow_symlinks=False))):
                os.unlink(marker, dir_fd=state)
            if (not os.listdir(state) and os.path.samestat(
                    os.fstat(state), os.stat(leaf, dir_fd=app_fd, follow_symlinks=False))):
                os.rmdir(leaf, dir_fd=app_fd)


def terminal_result(action, code, held, lifetime, preflight, edges, app_fd, state_dir, uid, gid):
    if (action, code) not in (("stop", 0), ("status", 3)):
        return code
    # A pidfd exit or IPC reply alone does not release the start lock.
    # Acquire it only after IPC, so the live supervisor can finish first.
    deadline = time.monotonic() + 2
    try:
        while True:
            try:
                lock_transition(state_dir)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return 1
                time.sleep(0.02)
        private_dir(state_dir, uid, gid)
        edges.append((app_fd, "happy-lifecycle", state_dir, preflight.stamp(os.fstat(state_dir))))
        marker = os.open("worker.stopped", os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=state_dir)
        held.callback(os.close, marker)
        edges.append((state_dir, "worker.stopped", marker, preflight.stamp(os.fstat(marker))))
        preflight.unchanged(edges)
        if not lifetime.confirmed_stopped(state_dir):
            return 1
        if action == "stop":
            # The supervisor could have exited between unlinking the pending
            # journal and syncing the directory. Do not report that as durable.
            os.fsync(state_dir)
        if not lifetime.confirmed_stopped(state_dir):
            return 1
        preflight.unchanged(edges)
        return code if lifecycle_mount(preflight, app_fd, state_dir, stopped=True) else 1
    except (OSError, ValueError):
        return 1


def main(action):
    hooks = ("install_callback", "upgrade_init", "upgrade_callback",
             "config_init", "config_callback", "uninstall_init")
    if action == "--help":
        print('Usage: /usr/bin/python3 -IB "$TRIM_APPDEST/libexec/happy-fnos-lifecycle.py" check-config')
        print("Run as the approved package actor while stopped, after setup verify.")
        print("Checks private management TLS, password policy and enrolled owner state.")
        print("Exit 0: these checks passed; 1: unconfirmed. No start, IPC or login.")
        return 0
    if action not in ("start", "status", "stop", "check-config", *hooks):
        return 1
    preflight, lifetime = load("installer-input-preflight"), load("owned-worker")
    uid, gid = preflight.actor()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as held:
        env = os.environ
        verify_package_labels(env, uid, gid)
        app, cfg, destination = (env[k] for k in ("TRIM_PKGVAR", "TRIM_PKGETC", "TRIM_APPDEST"))
        edges = []
        app_fd = preflight.held_path(held, preflight.components(app), uid, edges)
        private_dir(app_fd, uid, gid)
        if action == "install_callback":
            return install_stopped(held, preflight, lifetime, edges, app_fd, app, cfg, destination, uid, gid, flags)
        state_dir = os.open("happy-lifecycle", flags, dir_fd=app_fd)
        held.callback(os.close, state_dir)
        private_dir(state_dir, uid, gid)
        if not lifecycle_mount(preflight, app_fd, state_dir):
            return 1
        # A concurrent start may hold the lock before writing its journal.
        # Do not acknowledge an idle stop/status during that interval.
        if action in hooks or action in ("start", "check-config") or lifetime.confirmed_stopped(state_dir):
            try:
                lock_transition(state_dir)
            except BlockingIOError:
                return 1
        if action in hooks:
            if not lifetime.confirmed_stopped(state_dir):
                return 1
            app_parts, cfg_parts = preflight.components(app), preflight.components(cfg)
            if app_parts[:len(cfg_parts)] == cfg_parts or cfg_parts[:len(app_parts)] == app_parts:
                return 1
            edges.append((app_fd, "happy-lifecycle", state_dir, preflight.stamp(os.fstat(state_dir))))
            conf = preflight.held_path(held, cfg_parts, uid, edges)
            private_dir(conf, uid, gid)
            roles = ((app_parts, app_fd), (cfg_parts, conf))
            replacing = action in ("upgrade_init", "upgrade_callback", "uninstall_init")
            if replacing:
                # The payload can change between upgrade hooks, never during
                # one. Keep both retained roots out of the replacement tree
                # even after revocation. Uninstall needs no user file grant.
                target_parts = preflight.components(destination)
                if any(target_parts[:len(parts)] == parts or parts[:len(target_parts)] == target_parts
                       for parts, _ in roles):
                    return 1
                target = preflight.held_path(held, target_parts, uid, edges)
                roles += ((target_parts, target),)
            # No external directory observation while an active grant or
            # unfinished review still exists. Configuration needs neither.
            if replacing and {"launch-approval.json", "launch-review.json"}.intersection(os.listdir(conf)):
                return 1
            upgrading = action in ("upgrade_init", "upgrade_callback")
            uninstalling = action == "uninstall_init"
            inputs = []
            private_roles = roles
            if uninstalling:
                media_selection = uninstall_media_selection(held, edges, preflight, roles, app, uid, gid, inputs)
            if upgrading:
                roles += upgrade_media(held, edges, preflight, private_roles, app, uid, gid, inputs)
            backing = preflight.held_backing(roles)
            if replacing:
                # A failed start can leave a visible stop after unlinking
                # launch.pending but before syncing that removal. As for stop,
                # require the barrier under the transition lock. Never clear a
                # journal or synthesize a replacement stopped record here.
                marker = os.open("worker.stopped", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=state_dir)
                held.callback(os.close, marker)
                edges.append((state_dir, "worker.stopped", marker, preflight.stamp(os.fstat(marker))))
                if not lifetime.confirmed_stopped(state_dir):
                    return 1
                preflight.unchanged(edges)
                os.fsync(state_dir)
                if not roles_unchanged(held, preflight, edges, roles, uid):
                    return 1
            if uninstalling:
                preflight.unchanged(edges)
                recheck_mounts(preflight, inputs)
                current_selection = uninstall_media_selection(held, edges, preflight, roles, app, uid, gid, inputs)
                recheck_mounts(preflight, inputs)
                if current_selection != media_selection:
                    return 1
            if upgrading:
                # Never follow a newly substituted registration during readback.
                preflight.unchanged(edges)
                recheck_mounts(preflight, inputs)
                current = private_roles + upgrade_media(held, edges, preflight, private_roles, app, uid, gid, inputs)
                recheck_mounts(preflight, inputs)
                if preflight.held_backing(current) != backing:
                    return 1
            if not lifetime.confirmed_stopped(state_dir) or preflight.held_backing(roles) != backing:
                return 1
            preflight.unchanged(edges)
            return 0 if lifecycle_mount(preflight, app_fd, state_dir, stopped=True) else 1
        if action in ("stop", "status"):
            original = preflight.stamp(os.fstat(state_dir)) if action == "status" else None
            if not lifecycle_mount(preflight, app_fd, state_dir):
                return 1
            code = lifetime.lifetime_request(state_dir, action)
            if action == "status" and code == 0:
                if not lifecycle_mount(preflight, app_fd, state_dir):
                    return 1
                edges.append((app_fd, "happy-lifecycle", state_dir, original))
                try:
                    preflight.unchanged(edges)
                except (OSError, ValueError):
                    return 1
            return terminal_result(action, code, held, lifetime, preflight, edges, app_fd, state_dir, uid, gid)
        if action == "check-config":
            edges.append((app_fd, "happy-lifecycle", state_dir, preflight.stamp(os.fstat(state_dir))))
        conf = preflight.held_path(held, preflight.components(cfg), uid, edges)
        private_dir(conf, uid, gid)
        if not lifetime.confirmed_stopped(state_dir):
            return 1
        inputs = []

        def require_files(directory, members):
            for member in members:
                f = os.open(member, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                held.callback(os.close, f)
                st = os.fstat(f)
                if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not st.st_size
                        or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o600)):
                    raise ValueError("unsafe private input")
                edges.append((directory, member, f, preflight.stamp(st)))
                private_mount(preflight, edges[-1], inputs)

        try:
            # Keep the exact private authorization records through all three
            # probes. Re-parsing equivalent JSON cannot detect an intervening
            # withdrawal or a same-inode bind on a different mount.
            require_files(conf, ("launch-approval.json", "launch-review.json"))
            pin = approval(conf, preflight, uid, gid)
        except FileNotFoundError:
            return 1
        payload = pin["payloadSHA256"], pin["payloadBytes"], "x86_64"
        checked = preflight.run(cfg + "/launch-review.json", pin["reviewSHA256"], env, payload)
        if checked["payload"]["sha256"] != payload[0]:
            return 1
        dest_fd = preflight.held_path(held, preflight.components(destination), uid, edges)
        binary_dir = os.open("bin", flags, dir_fd=dest_fd)
        held.callback(os.close, binary_dir)
        exe = os.open("happy", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                      os.O_CLOEXEC, dir_fd=binary_dir)
        held.callback(os.close, exe)
        initial = os.fstat(exe)
        if (not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size != payload[1]
            or (initial.st_uid, initial.st_gid) not in ((0, 0), (uid, gid))
            or stat.S_IMODE(initial.st_mode) not in (0o500, 0o555, 0o700, 0o755)):
            return 1
        with os.fdopen(os.dup(exe), "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != payload[0]:
                return 1
        if preflight.stamp(os.fstat(exe)) != preflight.stamp(initial):
            return 1
        preflight.unchanged(edges)
        binary = destination + "/bin/happy"
        state = app + "/state"

        # The manager may display stderr. Never relay paths, raw probe output
        # or exceptions from an installed configuration to that surface.
        def refused(step):
            print(f"Happy {action} refused: {step}.", file=sys.stderr)
            return 1

        def private_inputs(parent, name, members):
            directory = os.open(name, flags, dir_fd=parent)
            held.callback(os.close, directory)
            private_dir(directory, uid, gid)
            edges.append((parent, name, directory, preflight.stamp(os.fstat(directory))))
            private_mount(preflight, edges[-1], inputs)
            require_files(directory, members)
            return directory

        try:
            data_fd = private_inputs(app_fd, "state", ("state.json.identity-required", "state.json"))
            if {"access-token", "state.json.identity-pending"}.intersection(os.listdir(data_fd)):
                return refused("owner-state")
        except (OSError, ValueError):
            return refused("owner-state")
        try:
            require_files(data_fd, ("management-tls.json", "management-ca.pem"))
        except (OSError, ValueError):
            return refused("management-tls")
        try:
            private_inputs(conf, "happy", ("password-policy.json",))
        except (OSError, ValueError):
            return refused("password-policy")
        start = [binary, "--data=" + state, "--listen=" + LISTEN,
                 "--password-policy=" + cfg + "/happy/password-policy.json",
                 "--management-origin=" + ORIGIN,
                 "--management-tls-input=" + state + "/management-tls.json", "--management-trust-ca"]
        raw = preflight.read_review(cfg + "/launch-review.json", pin["reviewSHA256"], uid, gid,
                                    held, edges)
        review = json.loads(raw, object_pairs_hook=preflight.unique)
        mounts = []
        registration = media_registration(held, edges, preflight, review, uid, gid, inputs=inputs, mounts=mounts)
        preflight.need(registration == pin.get("mediaRegistrationSHA256"),
                       "folder registration changed; review the original grant")
        if registration:
            check_library_mounts(preflight, state, data_fd, review["roots"]["files"]["path"], mounts[0][0])
            start.append("--require-enrolled-media-root=" + review["roots"]["files"]["path"])
        tls = [binary, "management-tls-check", "--data=" + state, "--listen=" + LISTEN]
        health = [binary, "--healthcheck", "--listen=" + LISTEN,
                  "--management-origin=" + ORIGIN, "--management-ca=" + state + "/management-ca.pem"]

        def probe(args, capture=False):
            result = subprocess.run(
                args, executable=f"/proc/self/fd/{exe}", pass_fds=(exe,),
                cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env={"PATH":"/usr/bin:/bin", "LANG":"C"},
                timeout=3,
            )
            return result.returncode == 0 and (not capture or enrolled(result.stdout, preflight))

        def writable_storage():
            # Both the supervisor's journal and the owner's state need writes.
            # Reopen the reviewed root as a same-inode bind can leave all
            # previously held child descriptors pointing at the old mount.
            current = preflight.held_path(held, preflight.components(app), uid, edges)
            return (os.path.samestat(os.fstat(current), os.fstat(app_fd))
                    and preflight.fd_mount_id(current) == preflight.fd_mount_id(app_fd)
                    and all(not os.fstatvfs(fd).f_flag & os.ST_RDONLY
                            and os.access(".", os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True)
                            for fd in (state_dir, data_fd)))

        if not writable_storage():
            return refused("application-storage")
        # Never use the serve command to discover whether a fresh account or
        # recovery is needed: those states are not approved for package start.
        inspect = [binary, "--data=" + state, "--recovery-inspect=" + state + "/state.json",
                   "--listen=deliberately-not-a-listener"]
        policy = [binary, "password-policy-check", "--file", cfg + "/happy/password-policy.json"]
        for step, args, capture in (("management-tls", tls, False),
                                    ("password-policy", policy, False),
                                    ("owner-state", inspect, True)):
            try:
                if not probe(args, capture):
                    return refused(step)
            except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
                return refused(step)
        if approval(conf, preflight, uid, gid) != pin or preflight.stamp(os.fstat(exe)) != preflight.stamp(initial):
            return 1
        preflight.unchanged(edges)
        recheck_mounts(preflight, inputs)
        if not lifecycle_mount(preflight, app_fd, state_dir, stopped=True):
            return 1
        if action == "check-config" and not lifetime.confirmed_stopped(state_dir):
            return 1
        if registration:
            # Reopen only the approved role while its original handle is
            # still held. A remount need not alter any file stat fields.
            (original, mount_id, original_state), = mounts
            current = registered_media(held, edges, preflight, review["roots"]["files"], original_state, uid, gid)
            preflight.need(os.path.samestat(os.fstat(original), os.fstat(current))
                           and preflight.fd_mount_id(current) == mount_id,
                           "registered file store mount changed")
            check_library_mounts(preflight, state, data_fd, review["roots"]["files"]["path"], current)
        if not writable_storage():
            return refused("application-storage")
        preflight.unchanged(edges)
        if action == "check-config":
            return 0
        return lifetime.launch_and_wait(state_dir, exe, start, lambda: probe(health))


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else 1)
    except (OSError, ValueError, RecursionError, KeyError, subprocess.SubprocessError) as error:
        if getattr(error, "strerror", None) == "happy_fnos_private_ipc_unavailable":
            print("Happy lifecycle unavailable: supported private Unix IPC required.", file=sys.stderr)
        sys.exit(1)
