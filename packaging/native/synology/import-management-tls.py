#!/usr/bin/env python3
"""Install DSM management TLS once, directly after first owner enrollment.

Run with -IBS under the stopped Happy package account before enabling or
configuring any service. Use separately approved SHA-256 pins. The private
input directory must contain only management-ca.pem and management-tls.json.
Use complete-initial-tls only after interruption between the two publications,
with the original approved inputs. Before either publication, finish-staged-tls
requires the same approved inputs and --staged-tls-id DEV:INO for the reviewed
.initial-management-tls.pending file. If .initial-management-ca.pending also
exists, supply its reviewed --staged-ca-id DEV:INO too. Never approve by name
alone. Incomplete files are not repaired. No issuance or service start.
"""
import argparse
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import subprocess

hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
require = hooks["require"]
CA, TLS = "management-ca.pem", "management-tls.json"
CA_PENDING, TLS_PENDING = ".initial-management-ca.pending", ".initial-management-tls.pending"
BASE = {"state.json", "state.json.lock", "state.json.identity-required", "password-policy.json"}


def stamp(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size


def checked(exe, *args):
    fd = exe.fileno()
    result = subprocess.run([f"/proc/self/fd/{fd}", *args], pass_fds=(fd,), check=True,
                            stdin=subprocess.DEVNULL, cwd="/", capture_output=True, timeout=5,
                            env={"PATH":"/usr/bin:/bin", "LANG":"C", "HOME":"/nonexistent"})
    require(not result.stderr and len(result.stdout) <= 4096)
    return result.stdout


def enrolled(exe, app):
    # The current state is both observations. No external recovery candidate
    # or backup is accepted. This read-only projection is not authorization.
    raw = checked(exe, "-data", str(app), "-recovery-inspect", str(app/"state.json"))
    state = dict(format="enrolled", schema=3, services=0, enabledServices=0, unresolvedJobs=0)
    report = dict(mode="read-only", source=state, candidate=state, enrolledFence=True, pendingJournal=False,
                  disposition="enrolled_backup_untrusted",
                  blockers=["independent_authorization_required", "qualified_apply_unavailable",
                            "candidate_identity_not_authority"], grantIssued=False, applyAvailable=False)
    require(raw == (json.dumps(report, separators=(",", ":"))+"\n").encode("ascii"))


def install(binary_pin, source, ca_pin, tls_pin, resume, staged=None):
    require(all(re.fullmatch("[0-9a-f]{64}", p) for p in (binary_pin, ca_pin, tls_pin)))
    actor = pwd.getpwnam("Happy")
    require(os.getuid() == os.geteuid() == actor.pw_uid > 0
            and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
            and os.environ["SYNOPKG_PKGNAME"] == "Happy" and not os.environ.get("SYNOPKG_PKG_STATUS"))
    target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve(strict=True)
    var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve(strict=True)
    require(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
            and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    app = var/"happy"
    owners = {actor.pw_uid}
    require(source.is_absolute() and source.resolve(strict=True) == source
            and var not in source.parents and target not in source.parents)
    with ExitStack() as stack:
        def hold(name, parent=None, directory=True):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         (os.O_DIRECTORY if directory else 0), dir_fd=parent)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd

        lock = hold(var)
        directory = hold("happy", lock)
        state_lock = hold("state.json.lock", directory, False)
        info = os.fstat(state_lock)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in owners and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_nlink == 1 and info.st_size == 0)
        exe = stack.enter_context(hooks["product"](target, binary_pin))

        def custody(names):
            hooks["folder"](var, owners)
            hooks["folder"](app, owners, 0o700)
            require(os.path.samestat(os.fstat(lock), var.lstat())
                    and os.path.samestat(os.fstat(directory), app.lstat())
                    and stamp(info) == stamp((app/"state.json.lock").lstat())
                    and set(os.listdir(directory)) == BASE | names)
            return tuple(stamp((app/n).lstat()) for n in sorted(BASE))

        def material(path, pin, limit):
            with hooks["regular"](path, owners, 0o600, limit) as f:
                before = stamp(os.fstat(f.fileno()))
                data = f.read(limit+1)
                require(len(data) <= limit and hashlib.sha256(data).hexdigest() == pin
                        and stamp(path.lstat()) == before)
                return data, before

        initial = {CA, TLS_PENDING} if resume else set()
        if staged is not None:
            require(not resume and set(staged) in ({TLS_PENDING}, {TLS_PENDING, CA_PENDING}))
            initial = set(staged)
        baseline = custody(initial)
        with hooks["regular"](app/"password-policy.json", owners, 0o600, 2 << 20):
            pass
        with hooks["regular"](app/"state.json.identity-required", owners, 0o600, 128) as marker:
            require(marker.read(129) == b"happy-identity-required-v1\n")
        enrolled(exe, app)
        hooks["folder"](source, owners, 0o700)
        require(set(os.listdir(source)) == {CA, TLS})
        pins = {CA:(ca_pin, 64 << 10), TLS:(tls_pin, 96 << 10)}
        inputs = {name:material(source/name, *pins[name]) for name in pins}
        held = {}
        if staged is not None:
            # Refuse an unreviewed slot, even when its bytes happen to match.
            # Keep the old descriptors until publication to pin both inodes.
            for name, expected in staged.items():
                dest = TLS if name == TLS_PENDING else CA
                stream = stack.enter_context(hooks["regular"](app/name, owners, 0o600, pins[dest][1]))
                before = stamp(os.fstat(stream.fileno()))
                require(expected == f"{before[0]}:{before[1]}"
                        and stream.read(pins[dest][1]+1) == inputs[dest][0])
                os.fsync(stream.fileno())
                require(before == stamp(os.fstat(stream.fileno())) == stamp((app/name).lstat()))
                held[name] = before

        def review_stage():
            if staged is None:
                return
            require(custody(set(held)) == baseline)
            hooks["folder"](source, owners, 0o700)
            require(set(os.listdir(source)) == {CA, TLS})
            require(all(material(source/name, *pins[name]) == inputs[name] for name in pins))
            for name, expected in held.items():
                dest = TLS if name == TLS_PENDING else CA
                require(material(app/name, *pins[dest]) == (inputs[dest][0], expected))
            with hooks["product"](target, binary_pin) as current:
                require(os.path.samestat(os.fstat(current.fileno()), os.fstat(exe.fileno())))

        require(not checked(exe, "management-tls-check", "--data="+str(source), "--listen=127.0.0.1:16666"))
        require(all(material(source/name, *pins[name]) == inputs[name] for name in pins))
        require(custody(initial) == baseline)
        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        require(rename is not None)
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int

        def publish(name, dest):
            data, identity = material(app/name, *pins[dest])
            require(data == inputs[dest][0])
            if staged is not None:
                require(identity == held[name])
            require(rename(directory, os.fsencode(name), directory, os.fsencode(dest), 1) == 0)
            os.fsync(directory)

        if not resume:
            review_stage()
            for name, dest in ((TLS_PENDING, TLS), (CA_PENDING, CA)):
                if name in held:
                    continue
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                with os.fdopen(fd, "wb") as out:
                    out.write(inputs[dest][0])
                    out.flush()
                    os.fsync(fd)
                    if staged is not None:
                        held[name] = stamp(os.fstat(fd))
            require(custody({CA_PENDING, TLS_PENDING}) == baseline)
            material(app/TLS_PENDING, *pins[TLS])
            review_stage()
            publish(CA_PENDING, CA)
        # A partial install is not an active TLS profile. Only this exact
        # intermediate shape can be completed with independent approval.
        require(custody({CA, TLS_PENDING}) == baseline)
        _, ca_identity = material(app/CA, *pins[CA])
        if staged is not None:
            require(ca_identity[:2] == held[CA_PENDING][:2])
        with hooks["product"](target, binary_pin) as current:
            require(os.path.samestat(os.fstat(current.fileno()), os.fstat(exe.fileno())))
            if staged is not None:
                require(custody({CA, TLS_PENDING}) == baseline
                        and stamp((app/CA).lstat()) == ca_identity
                        and all(material(source/name, *pins[name]) == inputs[name] for name in pins))
            publish(TLS_PENDING, TLS)
        require(custody({CA, TLS}) == baseline)
        for name, pending in ((CA, CA_PENDING), (TLS, TLS_PENDING)):
            _, identity = material(app/name, *pins[name])
            if staged is not None:
                require(identity[:2] == held[pending][:2])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("binary-sha256", "input", "ca-sha256", "tls-sha256"):
        parser.add_argument("--"+name, action="append", required=True)
    parser.add_argument("--confirm", action="append", required=True,
                        choices=["import-initial-tls", "complete-initial-tls", "finish-staged-tls"])
    for name in ("staged-tls-id", "staged-ca-id"):
        parser.add_argument("--"+name, action="append", default=argparse.SUPPRESS, metavar="DEV:INO")
    args = parser.parse_args()
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("supply each argument exactly once")
    staged = {name:values[0] for name, values in ((TLS_PENDING, getattr(args, "staged_tls_id", None)),
                                                (CA_PENDING, getattr(args, "staged_ca_id", None))) if values}
    if (args.confirm[0] == "finish-staged-tls" and TLS_PENDING not in staged
            or args.confirm[0] != "finish-staged-tls" and staged):
        parser.error("provide the reviewed pending file IDs only for finish-staged-tls")
    try:
        install(args.binary_sha256[0], Path(args.input[0]), args.ca_sha256[0],
                args.tls_sha256[0], args.confirm[0] == "complete-initial-tls", staged or None)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        parser.exit(1, "TLS installation not confirmed. Keep Happy stopped and review any partial files.\n")
    print("Initial local management TLS files installed. Launch remains unauthorized.")


if __name__ == "__main__":
    os.umask(0o077)
    main()
