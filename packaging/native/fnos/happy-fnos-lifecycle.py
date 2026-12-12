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

LISTEN = "127.0.0.1:16666"
ORIGIN = "https://" + LISTEN


def load(name):
    spec = importlib.util.spec_from_file_location(
        "happy_fnos_" + name.replace("-", "_"), Path(__file__).with_name(name + ".py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def approval(directory, preflight, uid, gid):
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
    return v


def media_registration(held, edges, preflight, review, uid, gid):
    """Bind external folders to the precise reviewed grant, not an observed mount."""
    app, files = (review["roots"][role] for role in ("app", "files"))
    data = preflight.components(app["path"]) + ("state",)
    name = "file-folders-enrolled-v1.json"
    try:
        state = preflight.held_path(held, data, uid, edges)
    except FileNotFoundError:
        return None
    private_dir(state, uid, gid)
    if name not in os.listdir(state):
        return None
    fd = preflight.held_path(held, data + (name,), uid, edges, regular=True)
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
    preflight.need(entry["mediaRoot"] == files["path"], "registered folder differs from selected grant")
    media = preflight.held_path(held, preflight.components(files["path"]), uid, edges)
    location = os.fstat(media)
    preflight.need((location.st_dev, location.st_ino) == (files["dev"], files["ino"])
                   and location.st_dev != os.fstat(state).st_dev
                   and not os.fstatvfs(media).f_flag & os.ST_RDONLY
                   and os.access(".", os.W_OK | os.X_OK, dir_fd=media, effective_ids=True),
                   "expected an independent writable registered file store")
    return hashlib.sha256(raw).hexdigest()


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


def main(action):
    hooks = ("install_callback", "upgrade_init", "upgrade_callback",
             "config_init", "config_callback", "uninstall_init")
    if action not in ("start", "status", "stop", *hooks):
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
        fresh = action == "install_callback" and not os.listdir(app_fd)
        if fresh:
            os.mkdir("happy-lifecycle", 0o700, dir_fd=app_fd)
            os.fsync(app_fd)
        state_dir = os.open("happy-lifecycle", flags, dir_fd=app_fd)
        held.callback(os.close, state_dir)
        private_dir(state_dir, uid, gid)
        # A concurrent start may hold the lock before writing its journal.
        # Do not acknowledge an idle stop/status during that interval.
        if action in hooks or action == "start" or lifetime.confirmed_stopped(state_dir):
            try:
                lock_transition(state_dir)
            except BlockingIOError:
                return 1
        if fresh:
            lifetime.record_stopped(state_dir)
        if action in hooks:
            if not lifetime.confirmed_stopped(state_dir):
                return 1
            if action in ("upgrade_init", "upgrade_callback"):
                # An upgrade must never inherit permission to start the old
                # executable. Even a half-written review needs reconciliation.
                conf = preflight.held_path(held, preflight.components(cfg), uid, edges)
                private_dir(conf, uid, gid)
                if {"launch-approval.json", "launch-review.json"}.intersection(os.listdir(conf)):
                    return 1
                preflight.unchanged(edges)
            return 0
        if action != "start":
            return lifetime.lifetime_request(state_dir, action)
        conf = preflight.held_path(held, preflight.components(cfg), uid, edges)
        private_dir(conf, uid, gid)
        if not lifetime.confirmed_stopped(state_dir):
            return 1
        try:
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
            print(f"Happy start refused: {step}.", file=sys.stderr)
            return 1

        def private_inputs(parent, name, members):
            directory = os.open(name, flags, dir_fd=parent)
            held.callback(os.close, directory)
            private_dir(directory, uid, gid)
            edges.append((parent, name, directory, preflight.stamp(os.fstat(directory))))
            require_files(directory, members)
            return directory

        def require_files(directory, members):
            for member in members:
                f = os.open(member, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                held.callback(os.close, f)
                st = os.fstat(f)
                if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not st.st_size
                        or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o600)):
                    raise ValueError("unsafe private input")
                edges.append((directory, member, f, preflight.stamp(st)))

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
        registration = media_registration(held, edges, preflight, review, uid, gid)
        preflight.need(registration == pin.get("mediaRegistrationSHA256"),
                       "folder registration changed; review the original grant")
        if registration:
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
        return lifetime.launch_and_wait(state_dir, exe, start, lambda: probe(health))


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else 1)
    except (OSError, ValueError, RecursionError, KeyError, subprocess.SubprocessError) as error:
        if getattr(error, "strerror", None) == "happy_fnos_private_ipc_unavailable":
            print("Happy lifecycle unavailable: supported private Unix IPC required.", file=sys.stderr)
        sys.exit(1)
