"""Prepare, explicitly approve, revoke, or verify an installed fnOS launch configuration."""

import argparse
import errno
import fcntl
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess

lifecycle = runpy.run_path(str(Path(__file__).with_name("happy-fnos-lifecycle.py")))
p = lifecycle["load"]("installer-input-preflight")
worker = lifecycle["load"]("owned-worker")
REVIEW = "launch-review.json"
WITHDRAWN = "withdrawn-review.json"
APPROVAL = "launch-approval.json"
DIRECTORY_ACTIONS = ("prepare-directories", "inspect-directories", "complete-directories")
TLS_SETUP = ("install-management-tls", "complete-management-tls", "resync-management-tls")
POLICY_SETUP = ("install-policy", "finish-staged-policy")
FIRST_SETUP = ("enroll-owner", "check-enrollment", "check-first-library", *POLICY_SETUP, *TLS_SETUP)
ACTIONS = (*FIRST_SETUP, "preview", "approve", "verify", "check-ready", "check-owner-status", "revoke", "finish-revoke", "check-upgrade",
           "approve-upgrade", "check-recorded-upgrade", "withdraw-review", "withdraw-upgrade-review", *DIRECTORY_ACTIONS)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def platform_lock(data):
    # Check the roles promised by happy-fnos-project-v1 before a new grant.
    # Manager-side files are not necessarily present under TRIM_APPDEST.
    # Their installed contents and publisher trust are not asserted here.
    message = "incomplete platform lock"
    for field, length in (("sourceTree", 40), ("archiveSHA256", 64)):
        value = data.get(field)
        p.need(isinstance(value, str) and re.fullmatch(f"[a-f0-9]{{{length}}}", value), message)
    controls = {"manifest": 0o644, "config/privilege": 0o644, "config/resource": 0o644,
                "cmd/main": 0o755}
    for phase in ("install", "upgrade", "uninstall", "config"):
        for hook in ("init", "callback"):
            controls[f"cmd/{phase}_{hook}"] = 0o755
    members = data.get("members")
    p.need(isinstance(members, dict) and
           {name for name in members if name == "manifest" or name.startswith(("cmd/", "config/"))}
           == set(controls), message)
    for name, mode in controls.items():
        row = members[name]
        p.need(isinstance(row, dict) and set(row) == {"mode", "bytes", "sha256"}
               and type(row["mode"]) is int and row["mode"] == mode
               and type(row["bytes"]) is int and 0 < row["bytes"] <= 1 << 20
               and isinstance(row["sha256"], str) and re.fullmatch("[a-f0-9]{64}", row["sha256"]), message)


def release(lock, pin, uid, *, new_approval=False):
    # The digest must come from a separate review, never from the installed ELF.
    p.need(re.fullmatch("[a-f0-9]{64}", pin), "invalid independent release lock digest")
    with ExitStack() as stack:
        edges = []
        fd = p.held_path(stack, p.components(lock), uid, edges, regular=True)
        st = os.fstat(fd)
        p.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= 1 << 20,
               "invalid detached release lock")
        with open(f"/proc/self/fd/{fd}", "rb") as f:
            raw = f.read(st.st_size + 1)
        p.unchanged(edges)
    p.need(hashlib.sha256(raw).hexdigest() == pin, "release lock changed")
    data = json.loads(raw, object_pairs_hook=p.unique)
    p.need(data["format"] == "happy-fnos-project-v1"
           and re.fullmatch("[0-9]{1,4}(?:[.][0-9]{1,4}){2}", data["version"])
           and re.fullmatch("[0-9a-f]{40}", data["sourceCommit"]), "invalid fnOS release lock")
    if new_approval:
        platform_lock(data)
    product = data["members"]["app/bin/happy"]
    p.need(product["mode"] == 0o755 and type(product["bytes"]) is int
           and 64 <= product["bytes"] <= p.ELF_MAX_BYTES
           and re.fullmatch("[0-9a-f]{64}", product["sha256"]), "invalid Happy executable pin")
    return data["version"], data["sourceCommit"], product["sha256"], product["bytes"], data["members"]


def installed_helpers(stack, edges, target, members, uid, gid):
    # Detect mixed installations even when the native ELF did not change.
    # This is a consistency check against a separately reviewed lock, not a
    # trust assertion about the running Python interpreter or package manager.
    message = "installed launch helpers differ from release"
    try:
        names = {"happy-fnos-lifecycle.py", "owned-worker.py", "installer-input-preflight.py",
                 "configure-launch.py"}
        p.need({k for k in members if k.startswith("app/libexec/")} ==
               {"app/libexec/" + name for name in names}, message)
        flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
        directory = os.open("libexec", flags | os.O_DIRECTORY, dir_fd=target)
        stack.callback(os.close, directory)
        st = os.fstat(directory)
        p.need((st.st_uid, st.st_gid) in {(uid, gid), (0, 0)}
               and stat.S_IMODE(st.st_mode) in {0o700, 0o755}, message)
        edges.append((target, "libexec", directory, p.stamp(st)))
        for name in sorted(names):
            row = members["app/libexec/" + name]
            fd = os.open(name, flags, dir_fd=directory)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            p.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                   and (st.st_uid, st.st_gid) in {(uid, gid), (0, 0)}
                   and type(row["mode"]) is int and stat.S_IMODE(st.st_mode) == row["mode"] == 0o644
                   and type(row["bytes"]) is int and 0 < st.st_size == row["bytes"] <= 1 << 20, message)
            original = p.stamp(st)
            edges.append((directory, name, fd, original))
            with open(f"/proc/self/fd/{fd}", "rb") as source:
                p.need(p.stamp(os.fstat(source.fileno())) == original, message)
                data = source.read(st.st_size + 1)
            p.need(len(data) == st.st_size and hashlib.sha256(data).hexdigest() == row["sha256"], message)
        p.unchanged(edges)
    except (OSError, ValueError, TypeError, KeyError):
        raise ValueError(message) from None


def proposal(files, lock, pin, *, revoking=False, preparing=False, verification=None, new_approval=False,
             require_exec=False):
    env = os.environ
    uid, gid = p.actor()
    lifecycle["verify_package_labels"](env, uid, gid)
    version, commit, digest, size, members = release(lock, pin, uid, new_approval=new_approval)
    # Manual setup checks the installed release, not the previous upgrade
    # version. Manager labels can contradict a lock, never authorize one.
    if not revoking and "TRIM_APPVER" in env:
        p.need(env["TRIM_APPVER"] == version, "manager version differs from reviewed release")
    review = {"format": p.FORMAT, "appname": "Happy", "uid": uid, "gid": gid, "roots": {}}
    # No mount discovery, no default file store. Require the operator's explicit
    # choice and a matching manager grant even if only one entry is available.
    p.need(env.get("TRIM_DATA_ACCESSIBLE_PATHS", "").split(":").count(files) == 1,
           "select one explicitly authorized user-files path")
    with ExitStack() as stack:
        edges = []
        for role, label in p.ROLES.items():
            path = env[label] if label else files
            fd = p.held_path(stack, p.components(path), uid, edges)
            st = os.fstat(fd)
            review["roots"][role] = {"path": path, "dev": st.st_dev, "ino": st.st_ino}
            if role == "target":
                target = fd
        raw = encode(review)
        review_pin = hashlib.sha256(raw).hexdigest()
        if verification is not None:
            # Keep the installed release under observation until the launch
            # records are read. Do not extend custody of live app/file trees.
            held, observed, launch = verification
            parts = p.components(review["roots"]["target"]["path"])
            installed = p.held_path(held, parts, uid, observed)
            p.need(os.path.samestat(os.fstat(target), os.fstat(installed)), "target changed")
            launch["binary"] = p.held_path(held, parts + ("bin", "happy"), uid, observed, regular=True)
        p.check_preview(raw, env, (digest, size, "x86_64"), require_exec=require_exec)
        if verification is not None:
            installed_helpers(held, observed, installed, members, uid, gid)
        elif not revoking:
            installed_helpers(stack, edges, target, members, uid, gid)
        registration = None if revoking or preparing else lifecycle["media_registration"](stack, edges, p, review, uid, gid)
        p.unchanged(edges)
    result = {"enabled": False, "version": version, "sourceCommit": commit,
              "lockSHA256": pin, "review": review, "reviewSHA256": review_pin,
              "payloadSHA256": digest, "payloadBytes": size}
    if registration:
        result["mediaRegistrationSHA256"] = registration
    return result


def confirm(draft):
    # Never accept a piped yes, an environment variable or a silent default.
    revoke = draft.get("action") == "revoke"
    verb = "REVOKE" if revoke else "APPROVE"
    code = verb + " Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
    question = ("Disable future starts and archive this approval and review?" if revoke else
                "Enable this exact configuration for future starts? Happy will not start now.")
    if draft.get("action") == "approve-upgrade":
        code = "APPROVE UPGRADE Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Enable this reviewed release with the retained storage? Happy will not start now."
    if draft.get("action") == "install-management-tls":
        code = "INSTALL TLS Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Install these two private loopback TLS files? No launch approval will be created."
    if draft.get("action") == "complete-management-tls":
        code = "COMPLETE TLS Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Keep the verified CA and add only the missing TLS bundle? Launch will stay disabled."
    if draft.get("action") == "resync-management-tls":
        code = "RESYNC TLS Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Recheck the existing pair and sync only its directory? No replacement or launch."
    if draft.get("action") == "retry-owner":
        code = "RETRY OWNER Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Repeat first-owner input once? A fresh native plan still requires confirmation."
    if draft.get("action") == "install-policy":
        code = "INSTALL POLICY Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Install only the reviewed password policy? No owner or launch approval will be created."
    if draft.get("action") == "finish-staged-policy":
        code = "FINISH POLICY Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Publish only that already staged policy? No owner or launch approval will be created."
    if draft.get("action") == "prepare-directories":
        code = "PREPARE Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Create only these two empty private directories? No launch approval will be written."
    if draft.get("action") == "withdraw-review":
        code = "WITHDRAW REVIEW Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Retain this incomplete initial review under a disabled name? No approval will be created."
    if draft.get("action") == "withdraw-upgrade-review":
        code = "WITHDRAW UPGRADE REVIEW Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Set aside only the unfinished upgrade review? Launch will remain disabled."
    if draft.get("action") == "complete-directories":
        code = "COMPLETE Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Create only the missing private configuration directory? No approval will be written."
    if draft.get("action") == "finish-revoke":
        code = "FINISH REVOKE Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
        question = "Move only the remaining review into this archive? Launch will stay disabled."
    with open("/dev/tty", "r+b", buffering=0) as tty:
        p.need(tty.isatty(), "interactive review required")
        prompt = (json.dumps(draft, sort_keys=True, indent=2) +
                  "\nVerify the installed release, actor and storage grant independently.\n"
                  + question + "\nType " + code + " to confirm, or press Enter to cancel: ").encode("ascii")
        p.need(tty.write(prompt) == len(prompt), "incomplete review display")
        return tty.readline(128) == (code + "\n").encode("ascii")


def write_new(directory, name, data, *, before_publish=None):
    # Keep each published record single-linked even if the actor is
    # interrupted immediately after publication. The pair is not atomic.
    tmp = ".happy-setup-" + secrets.token_hex(16)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as f:
        def named(member):
            return os.stat(member, dir_fd=directory, follow_symlinks=False)

        try:
            os.fchmod(fd, 0o600)
            f.write(data)
            f.flush()
            os.fsync(fd)
            original = os.fstat(fd)
            p.need(original.st_nlink == 1 and p.stamp(original) == p.stamp(named(tmp)),
                   "private record changed before publication")
            if before_publish is not None:
                before_publish(tmp, fd)
                p.need(p.stamp(os.fstat(fd)) == p.stamp(original) == p.stamp(named(tmp)),
                       "private record changed during validation")
            rename_new(directory, tmp, directory, name)
        except BaseException:
            # Never remove a replacement or the visible record on failure.
            try:
                current = os.fstat(fd)
                if current.st_nlink == 1 and os.path.samestat(named(tmp), current):
                    os.unlink(tmp, dir_fd=directory)
            except FileNotFoundError:
                pass
            raise
        os.fsync(directory)
        after = p.stamp(os.fstat(fd))
        p.need(after[:-1] == p.stamp(original)[:-1] and after == p.stamp(named(name)),
               "configuration record changed during publication")
        return after


def archive_pair(directory, uid, gid, pins):
    # No replacement, deletion of data, or fallback to an older approval.
    # Move the approval first. Each move preserves a single link so an
    # interruption between the two can still qualify for finish-revoke.
    name = "revoked-" + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=directory)
    archive = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=directory)
    try:
        lifecycle["private_dir"](archive, uid, gid)
        os.fsync(directory)

        def same_archive():
            named = os.stat(name, dir_fd=directory, follow_symlinks=False)
            p.need(os.path.samestat(named, os.fstat(archive))
                   and p.fd_mount_id(directory) == p.fd_mount_id(archive), "archive directory changed")

        moved = {}
        for member in (APPROVAL, REVIEW):
            same_archive()
            fd = os.open(member, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                before = os.fstat(fd)
                p.need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                       and p.stamp(before) == pins[member] ==
                       p.stamp(os.stat(member, dir_fd=directory, follow_symlinks=False)),
                       "configuration record changed")
                move_record(directory, archive, member)
                os.fsync(archive)
                os.fsync(directory)
                after = p.stamp(os.fstat(fd))
                p.need(after[:-1] == pins[member][:-1] and
                       after == p.stamp(os.stat(member, dir_fd=archive, follow_symlinks=False)),
                       "configuration record changed during archival")
                moved[member] = after
            finally:
                os.close(fd)
        same_archive()
        p.need(not {APPROVAL, REVIEW}.intersection(os.listdir(directory)), "approval still present")
        p.need(set(os.listdir(archive)) == set(moved) and
               all(p.stamp(os.stat(item, dir_fd=archive, follow_symlinks=False)) == stamp
                   for item, stamp in moved.items()), "archive records changed")
    finally:
        os.close(archive)
    return name


def retained_storage(stack, edges, review, archive, prior_pin, uid, gid, registration, approval_pin,
                     *, distinct_from=None, seen_approvals=None, archive_inputs=None, for_upgrade=False):
    # Only a reviewed release target may have changed. The application,
    # configuration and user-files directories must still be the same objects.
    roots = review["roots"]
    path = roots["etc"]["path"] + "/" + archive
    folder = p.held_path(stack, p.components(path), uid, edges)
    lifecycle["private_dir"](folder, uid, gid)
    p.need(set(os.listdir(folder)) == {APPROVAL, REVIEW}, "incomplete revocation archive")
    # The review pins directories, not the former executable or registration.
    # Retain the approval inode through the final mount and release checks.
    held = os.open(APPROVAL, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    stack.callback(os.close, held)
    info = os.fstat(held)
    p.need(stat.S_ISREG(info.st_mode), "expected archived approval")
    edges.append((folder, APPROVAL, held, p.stamp(info)))
    previous, digest = lifecycle["approval"](folder, p, uid, gid, with_digest=True)
    if registration is not None or "mediaRegistrationSHA256" in previous:
        p.need(approval_pin is not None, "registered media requires original --prior-approval-sha256")
    if approval_pin is not None:
        p.need(approval_pin == digest, "different archived approval")
    # The pinned approval may have been encoded by a different JSON writer.
    p.need(previous != distinct_from, "ambiguous prior approval")
    if seen_approvals is not None:
        p.need(previous not in seen_approvals, "ambiguous retained approval")
        seen_approvals.append(previous)
    p.need(previous["reviewSHA256"] == prior_pin, "different archived review")
    p.need(previous.get("mediaRegistrationSHA256") == registration, "retained folder registration changed")
    raw = p.read_review(path + "/" + REVIEW, prior_pin, uid, gid, stack, edges)
    if archive_inputs is not None:
        # An archived handoff can only use these three objects on the
        # original configuration mount. Hold their exact names.
        cfg, checks = archive_inputs
        for parent, name, child in ((cfg, archive, folder), (folder, APPROVAL, held),
                                    (folder, REVIEW, edges[-1][2])):
            lifecycle["private_mount"](p, (parent, name, child, None), checks)
    prior = json.loads(raw, object_pairs_hook=p.unique)
    p.need(isinstance(prior, dict) and isinstance(prior.get("roots"), dict),
           "invalid archived review")
    old_target = prior["roots"].get("target")
    p.need(isinstance(old_target, dict) and set(old_target) == {"path", "dev", "ino"}
           and old_target["path"] == roots["target"]["path"]
           and all(type(old_target[k]) is int for k in ("dev", "ino")),
           "different installation target")
    p.need(raw == encode(dict(review, roots=dict(roots, target=old_target))),
           "retained storage or package identity changed")

    if for_upgrade:
        return approval_mounts(stack, edges, roots, uid, registration is not None)
    return retained_mounts(stack, edges, roots, uid)


def approval_mounts(stack, edges, roots, uid, registered):
    # Verification and withdrawal observe topology without imposing this
    # additional active-grant requirement on the reviewed state directory.
    return retained_mounts(stack, edges, roots, uid, registered, registered)


def retained_mounts(stack, edges, roots, uid, registered=False, check_state_write=False):
    mounts = []
    handles = {}
    for role in ("app", "files"):
        location = roots[role]
        fd = p.held_path(stack, p.components(location["path"]), uid, edges)
        handles[role] = fd
        st = os.fstat(fd)
        p.need((st.st_dev, st.st_ino) == (location["dev"], location["ino"]),
               "retained directory changed")
        p.need(not os.fstatvfs(fd).f_flag & os.ST_RDONLY and
               os.access(".", os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True),
               "application and user files require writable mounts")
        mounts.append(p.fd_mount_id(fd))
    p.need(len(set(mounts)) == 2, "application and user files require distinct writable mounts")
    if registered:
        # A mounted child can leave both role identities unchanged yet make
        # this exact library ineligible for start. Use the launcher's parser
        # while the stopped upgrade still holds both directory handles.
        app = handles["app"]
        state = os.open("state", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=app)
        stack.callback(os.close, state)
        edges.append((app, "state", state, p.stamp(os.fstat(state))))
        lifecycle["private_mount"](p, edges[-1])
        lifecycle["check_library_mounts"](p, roots["app"]["path"] + "/state", state,
                                          roots["files"]["path"], handles["files"])
        if check_state_write:
            lifecycle["writable_application_state"](p, state)
    return tuple(mounts)


def stopped_in_app(edges, state):
    for app, name, child, _ in edges:
        if child == state and name == "happy-lifecycle":
            return (worker.confirmed_stopped(state)
                    and lifecycle["lifecycle_mount"](p, app, state, stopped=True))
    return False


def check_first_library(stack, edges, state, conf, draft, inputs, uid, gid):
    roots = draft["review"]["roots"]
    app_parts = p.components(roots["app"]["path"])
    files_parts = p.components(roots["files"]["path"])
    p.need(chr(92) not in roots["files"]["path"], "unsupported enrollment path")
    data = p.held_path(stack, app_parts + ("state",), uid, edges)
    lifecycle["private_dir"](data, uid, gid)
    mounts = []
    lifecycle["private_mount"](p, edges[-1], mounts)
    files = p.held_path(stack, files_parts, uid, edges)
    lifecycle["private_dir"](files, uid, gid)
    info = os.fstat(files)
    p.need((info.st_dev, info.st_ino) == (roots["files"]["dev"], roots["files"]["ino"]), "files root changed")
    for name in ("state.json", "state.json.identity-required"):
        fd = p.held_path(stack, app_parts + ("state", name), uid, edges, regular=True)
        lifecycle["private_mount"](p, edges[-1], mounts)
        info = os.fstat(fd)
        p.need((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink)
               == (uid, gid, 0o600, 1), "unsafe owner input")
        if name == "state.json.identity-required":
            with open(f"/proc/self/fd/{fd}", "rb") as marker:
                p.need(marker.read(64) == b"happy-identity-required-v1\n", "existing owner fence required")

    def observe():
        names = set(os.listdir(data))
        p.need(not names.intersection({"state.json.identity-pending", "access-token",
                                      "file-folders-enrolled-v1.json", "private-files-v1", "private-folders-v1"})
               and not any(name.startswith(".folders-enrollment-") for name in names)
               and not {APPROVAL, REVIEW}.intersection(os.listdir(conf)),
               "existing or unfinished enrollment or launch approval")
        try:
            os.stat("private-files-v1", dir_fd=files, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            p.need(False, "existing or unfinished enrollment in the destination")
        lifecycle["writable_media"](p, files, data)
        lifecycle["check_library_mounts"](p, roots["app"]["path"]+"/state", data,
                                          roots["files"]["path"], files)
        lifecycle["writable_application_state"](p, data)
        lifecycle["recheck_mounts"](p, mounts)
        p.need(stopped_in_app(edges, state), "a confirmed stopped package is required")
        p.unchanged(edges)

    observe()
    p.need(proposal(*inputs, preparing=True, require_exec=True, new_approval=True) == draft,
           "selected destination or release changed")
    observe()
    return dict(draft, status="first-library-path-checked", authorized=False)


def directory_status(stack, edges, parent, name, uid, gid):
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return "missing"
    if not stat.S_ISDIR(st.st_mode) or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o700):
        return "conflict"
    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    stack.callback(os.close, child)
    edges.append((parent, name, child, p.stamp(st)))
    p.unchanged(edges)
    if p.fd_mount_id(child) != p.fd_mount_id(parent) or os.listdir(child):
        return "conflict"
    return "empty-private"


def prepare_directories(stack, edges, state, cfg, draft, files, lock, pin, action, prior_pin, state_id, proof):
    review = draft["review"]
    uid, gid = review["uid"], review["gid"]
    roots = review["roots"]
    app = p.held_path(stack, p.components(roots["app"]["path"]), uid, edges)
    parents = ((app, "state", "app"), (cfg, "happy", "etc"))
    paths = {"state": roots["app"]["path"] + "/state", "config": roots["etc"]["path"] + "/happy"}
    for path in paths.values():
        p.components(path)

    def check_roots():
        p.need(stopped_in_app(edges, state), "a confirmed stopped package is required")
        for fd, _, role in parents:
            lifecycle["private_dir"](fd, uid, gid)
            st = os.fstat(fd)
            p.need((st.st_dev, st.st_ino) == (roots[role]["dev"], roots[role]["ino"]),
                   "private root changed")
        p.unchanged(edges)

    def final_pair(children):
        # The release reread can be slow. Reopen both names while keeping
        # the original directory descriptors and stopped lease; a different
        # empty private directory is not the one we just prepared.
        seen = []
        for parent, name, child, _ in children:
            path = paths["state" if name == "state" else "config"]
            current = p.held_path(stack, p.components(path), uid, seen)
            current_parent = seen[-1][0]
            for original, reopened in ((parent, current_parent), (child, current)):
                lifecycle["private_dir"](reopened, uid, gid)
                p.need(os.path.samestat(os.fstat(original), os.fstat(reopened)) and
                       p.fd_mount_id(original) == p.fd_mount_id(reopened), "private path changed")
            p.need(p.fd_mount_id(current) == p.fd_mount_id(current_parent) and not os.listdir(current),
                   "private directory changed")
        p.need(set(os.listdir(app)) == {"happy-lifecycle", "state"} and os.listdir(cfg) == ["happy"]
               and stopped_in_app(edges, state), "installation changed during preparation")
        p.unchanged(children + seen + [edge for edge in edges if edge[2] == state])

    if action == "inspect-directories":
        check_roots()
        p.need(set(os.listdir(app)) <= {"happy-lifecycle", "state"} and set(os.listdir(cfg)) <= {"happy"},
               "not an isolated first installation")
        result = {"state": directory_status(stack, edges, app, "state", uid, gid),
                  "config": directory_status(stack, edges, cfg, "happy", uid, gid)}
        check_roots()
        return dict(action=action, stopped=True, enabled=False, directories=result)

    def snapshot(child, *, completed=False):
        # A receipt binds the exact post-mkdir state, not just an empty
        # directory currently bearing the same name. Never reconstruct one
        # during inspection or completion.
        p.need(stopped_in_app(edges, state) and os.listdir(cfg) == (["happy"] if completed else [])
               and set(os.listdir(app)) == {"happy-lifecycle", "state"}
               and not os.listdir(child), "not an isolated partial setup")
        observed = {}
        seen = []
        for role, path, fd in (("app", roots["app"]["path"], app), ("etc", roots["etc"]["path"], cfg),
                               ("state", paths["state"], child),
                               ("lifecycle", roots["app"]["path"] + "/happy-lifecycle", state)):
            current = p.held_path(stack, p.components(path), uid, seen)
            lifecycle["private_dir"](current, uid, gid)
            p.need(os.path.samestat(os.fstat(current), os.fstat(fd)) and
                   p.fd_mount_id(current) == p.fd_mount_id(fd), "private root changed")
            observed[role] = (p.stamp(os.fstat(current)), p.fd_mount_id(current).decode("ascii"))
        p.need(observed["app"][1] == observed["state"][1], "state mount changed")
        if completed:
            p.need(directory_status(stack, seen, cfg, "happy", uid, gid) == "empty-private",
                   "configuration directory changed")
        p.unchanged(seen)
        identity = "%d:%d" % observed["state"][0][:2]
        digest = hashlib.sha256(encode({"firstState": observed, "proposal": draft})).hexdigest()
        return identity, digest

    if action == "complete-directories":
        check_roots()
        p.need(prior_pin == draft["reviewSHA256"] and
               directory_status(stack, edges, app, "state", uid, gid) == "empty-private",
               "original review or state differs")
        original_state = edges[-1]
        child = original_state[2]
        p.need(snapshot(child) == (state_id, proof), "original preparation receipt required")
        request = dict(draft, action=action, directories=paths, stateId=state_id, preparationSHA256=proof)
        p.need(confirm(request), "completion cancelled")
        p.need(proposal(files, lock, pin, preparing=True, require_exec=True) == draft, "reviewed inputs changed")
        check_roots()
        p.need(snapshot(child) == (state_id, proof), "partial installation changed")
        try:
            created = create_empty_pair(stack, edges, parents[1:], [], uid, gid, app, cfg, state)
            p.need(proposal(files, lock, pin, preparing=True, require_exec=True) == draft, "reviewed inputs changed")
            snapshot(child, completed=True)
            p.unchanged([edge for edge in edges if edge[2] != cfg])
            final_pair([original_state, *created])
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise ValueError("completion unconfirmed; keep stopped and preserve both paths") from None
        return dict(request, stopped=True)

    def fresh():
        check_roots()
        p.need(set(os.listdir(app)) == {"happy-lifecycle"} and not os.listdir(cfg),
               "first setup requires fresh private roots; use setup inspect-directories")

    fresh()
    request = dict(draft, action="prepare-directories", directories=paths)
    p.need(confirm(request), "directory preparation cancelled")
    p.need(proposal(files, lock, pin, preparing=True, require_exec=True) == draft, "reviewed inputs changed")
    fresh()
    created = []
    receipt = []

    def observe(child, failed):
        try:
            stamp = snapshot(child)
            if failed:
                if receipt == [stamp]:
                    receipt.append(stamp)
            else:
                receipt.append(stamp)
        except (OSError, ValueError):
            receipt.clear()

    try:
        children = create_empty_pair(stack, edges, parents, created, uid, gid, app, cfg, state, observe)
        p.need(proposal(files, lock, pin, preparing=True, require_exec=True) == draft, "reviewed inputs changed")
        final_pair(children)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        step = ("no directory confirmed", "state created; directory pair incomplete",
                "state and config created; final checks incomplete")[len(created)]
        if len(receipt) == 2:
            step += "; original receipt: --state-id %s --preparation-sha256 %s" % receipt[0]
        raise ValueError(step + "; keep stopped and preserve both paths; use setup inspect-directories") from None
    return dict(request, stopped=True)


def create_empty_pair(stack, edges, parents, created, uid, gid, app, cfg, state, observe=None):
    # Exclusive mkdir under held parents. Do not adopt, repair or remove
    # anything if interrupted between filesystems. No grants are created.
    children = []
    for fd, name, _ in parents:
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
        except OSError as exc:
            if (observe and name == "happy" and children
                    and exc.errno in (errno.EACCES, errno.ENOSPC, errno.EDQUOT)):
                observe(children[0][2], True)
            raise
        created.append(name)
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        stack.callback(os.close, child)
        lifecycle["private_dir"](child, uid, gid)
        p.need(p.fd_mount_id(child) == p.fd_mount_id(fd) and not os.listdir(child),
               "unexpected private directory or contents")
        children.append((fd, name, child, p.stamp(os.fstat(child))))
        os.fsync(child)
        os.fsync(fd)
        if observe and name == "state":
            observe(child, False)
    # mkdir changes the parent stamps. Rewalk the same approved identities
    # and check each new leaf and the original locked lifecycle descriptor.
    p.need(set(os.listdir(app)) == {"happy-lifecycle", "state"} and os.listdir(cfg) == ["happy"]
           and stopped_in_app(edges, state), "installation changed during preparation")
    p.unchanged(children + [edge for edge in edges if edge[2] == state])
    return children


def rename_new(directory, member, archive, destination):
    import ctypes
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    p.need(rename is not None, "atomic no-replace rename unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(directory, member.encode(), archive, destination.encode(), 1) != 0:
        raise OSError(ctypes.get_errno(), "configuration record not moved")


def move_record(directory, archive, member, *, withdraw=False):
    if withdraw:
        p.need(member == REVIEW and directory == archive, "invalid withdrawal")
    rename_new(directory, member, archive, WITHDRAWN if withdraw else member)


def retained_history(retained_pairs, archive, approval_pin):
    # An earlier completed revocation is never a source of authority.
    # Require a closed inventory, with each pair independently pinned.
    history = {}
    for item in retained_pairs:
        p.need(isinstance(item, str) and re.fullmatch(r"revoked-[a-f0-9]{32}:[a-f0-9]{64}:[a-f0-9]{64}", item),
               "expected retained archive:reviewSHA256:approvalSHA256")
        name, old_review, old_approval = item.split(":")
        p.need(name != archive and name not in history and old_approval != approval_pin and
               (old_review, old_approval) not in history.values(), "ambiguous retained archive")
        history[name] = old_review, old_approval
    return history


def withdraw_review(stack, edges, state, cfg, draft, prior_pin, inputs, *, upgrade=None, retained_pairs=()):
    # Never move an approval or adopt a partially revoked archive.
    review = draft["review"]
    uid, gid = review["uid"], review["gid"]
    base = review["roots"]["etc"]["path"]
    p.need(prior_pin == draft["reviewSHA256"], "original preview changed")

    request = dict(draft, action="withdraw-review", withdrawnReview=WITHDRAWN)
    allowed = set()
    if upgrade:
        archive, previous_review, previous_approval, current = upgrade
        earlier = retained_history(retained_pairs, archive, previous_approval)
        allowed.add(archive)
        allowed.update(earlier)
        if earlier:
            request["retainedPairs"] = list(retained_pairs)
        request.update(action="withdraw-upgrade-review", archive=archive,
                       priorReviewSHA256=previous_review, priorApprovalSHA256=previous_approval)

    def check(name):
        expected = allowed | {name}
        p.need(set(os.listdir(cfg)) in (expected, expected | {"happy"}), "ambiguous launch records")
        p.need(stopped_in_app(edges, state), "package status changed")
        return p.stamp(os.stat(name, dir_fd=cfg, follow_symlinks=False))

    original = check(REVIEW)
    if upgrade:
        def history():
            observed_mounts = None
            seen = []
            for name, (prior, approved) in {archive: (previous_review, previous_approval), **earlier}.items():
                first = len(edges)
                mounts = retained_storage(stack, edges, review, name, prior, uid, gid,
                                          draft.get("mediaRegistrationSHA256"), approved,
                                          distinct_from=current, seen_approvals=seen)
                if observed_mounts is None:
                    observed_mounts = mounts
                p.need(observed_mounts == mounts, "retained storage mounts changed")
                for _, role, held, _ in edges[first:]:
                    if role in (name, APPROVAL, REVIEW):
                        p.need(p.fd_mount_id(held) == p.fd_mount_id(cfg), "unexpected archive mount")
            return observed_mounts

        observed = history()
    p.need(p.read_review(base + "/" + REVIEW, prior_pin, uid, gid, stack, edges) == encode(review),
           "review differs from original preview")
    p.components(base + "/" + WITHDRAWN)
    p.unchanged(edges)
    p.need(confirm(request),
           "withdrawal cancelled")
    p.need(proposal(*inputs) == draft, "installed inputs changed")
    if upgrade:
        p.need(history() == observed, "retained storage mounts changed")
    p.need(check(REVIEW) == original, "review changed")
    p.unchanged(edges)
    move_record(cfg, cfg, REVIEW, withdraw=True)
    try:
        os.fsync(cfg)
        moved = check(WITHDRAWN)
        seen = []
        p.need(p.read_review(base + "/" + WITHDRAWN, prior_pin, uid, gid, stack, seen) == encode(review)
               and moved[:-1] == original[:-1], "withdrawn review changed")
        current = p.stamp(os.fstat(cfg))
        for parent, name, fd, before in edges:
            if before[:2] == current[:2]:
                p.need(before[:6] == current[:6], "configuration directory changed")
                before = current
            elif before == original:
                name, before = WITHDRAWN, moved
            seen.append((parent, name, fd, before))
        p.unchanged(seen)
    except (OSError, ValueError) as exc:
        raise ValueError("withdrawal unconfirmed; keep stopped and inspect both names") from exc
    return dict(draft, withdrawnReview=WITHDRAWN)


def move_review(directory, archive):
    move_record(directory, archive, REVIEW)


def finish_revoke(stack, edges, state, cfg, draft, approved, archive, prior_pin, approval_pin, inputs, retained_pairs):
    # Only the stable gap after archiving the approval and before linking
    # the review is eligible. Never discover a grant or move one back.
    review = draft["review"]
    uid, gid = review["uid"], review["gid"]
    base = review["roots"]["etc"]["path"]
    folder = p.held_path(stack, p.components(base + "/" + archive), uid, edges)
    lifecycle["private_dir"](folder, uid, gid)
    p.need(p.fd_mount_id(cfg) == p.fd_mount_id(folder), "unexpected archive mount")
    p.need(draft["reviewSHA256"] == prior_pin and
           hashlib.sha256(encode(approved)).hexdigest() == approval_pin,
           "original approval or review does not match current inputs")

    history = retained_history(retained_pairs, archive, approval_pin)

    def retained():
        snapshots = {}
        for name, (old_review, old_approval) in history.items():
            first = len(edges)
            mounts = retained_storage(stack, edges, review, name, old_review, uid, gid,
                                      draft.get("mediaRegistrationSHA256"), old_approval)
            records = []
            for _, role, held, stamp in edges[first:]:
                if role in (name, APPROVAL, REVIEW):
                    p.need(p.fd_mount_id(held) == p.fd_mount_id(cfg), "unexpected retained mount")
                    records.append((role, stamp))
            snapshots[name] = mounts, records
        return snapshots

    def check(directory, moved):
        names = set(os.listdir(cfg))
        expected = {archive} if moved else {archive, REVIEW}
        expected.update(history)
        retained = {APPROVAL, REVIEW} if moved else {APPROVAL}
        p.need(names in (expected, expected | {"happy"}) and set(os.listdir(folder)) == retained,
               "ambiguous revocation records")
        p.need(stopped_in_app(edges, state), "package status changed")
        return os.stat(REVIEW, dir_fd=directory, follow_symlinks=False)

    original = check(cfg, False)
    p.need(p.read_review(base + "/" + archive + "/" + APPROVAL, approval_pin, uid, gid,
                         stack, edges) == encode(approved), "archived approval changed")
    p.need(p.read_review(base + "/" + REVIEW, prior_pin, uid, gid, stack, edges) == encode(review),
           "review changed")
    previous = retained()
    p.unchanged(edges)
    request = dict(draft, action="finish-revoke", archive=archive, priorApprovalSHA256=approval_pin)
    if history:
        request["retainedPairs"] = list(retained_pairs)
    p.need(confirm(request), "revocation completion cancelled")
    p.need(proposal(*inputs) == draft, "installed inputs changed")
    p.need(retained() == previous, "retained history changed")
    check(cfg, False)
    p.unchanged(edges)
    move_review(cfg, folder)
    try:
        os.fsync(folder)
        os.fsync(cfg)
        # Only these directory stamps and the moved review's ctime may
        # have changed. Check the original names and descriptors again.
        moved = check(folder, True)
        seen = []
        for name, pin, value in ((APPROVAL, approval_pin, approved), (REVIEW, prior_pin, review)):
            p.need(p.read_review(base + "/" + archive + "/" + name, pin, uid, gid,
                                 stack, seen) == encode(value), "archived input changed")
        p.unchanged(seen)
        p.need(p.stamp(original)[:-1] == p.stamp(moved)[:-1], "review identity changed")
        changed = {(s.st_dev, s.st_ino) for s in (os.fstat(cfg), os.fstat(folder))}
        for parent, name, held, before in edges:
            after = p.stamp(os.fstat(held))
            if before[:2] in changed:
                p.need(before[:6] == after[:6], "directory identity changed")
            elif before[:2] == (original.st_dev, original.st_ino):
                p.need(after == p.stamp(moved), "review identity changed")
                parent = folder
            else:
                p.need(before == after, "input changed")
            p.need(p.stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == after,
                   "path changed")
    except (OSError, ValueError) as exc:
        raise ValueError("archive completion unconfirmed; keep stopped and inspect both locations") from exc
    return dict(draft, archive=archive, priorApprovalSHA256=approval_pin)


def install_policy(stack, edges, state, cfg, draft, source, digest, binary, inputs, staged_id=None):
    """Publish one reviewed policy, never an owner or a launch record."""
    uid, gid = p.actor()
    roots = draft["review"]["roots"]
    parts = p.components(source)
    held = [(p.components(root["path"]), p.held_path(stack, p.components(root["path"]), uid, edges))
            for root in roots.values()]
    roles = {role: item[1] for role, item in zip(roots, held)}
    for role, fd in roles.items():
        st = os.fstat(fd)
        p.need((st.st_dev, st.st_ino) == (roots[role]["dev"], roots[role]["ino"]), "root changed")
    app = roles["app"]
    message = "expected a stopped, fresh installation and private policy"
    p.need(p.fd_mount_id(cfg) == p.fd_mount_id(roles["etc"]), message)
    original = p.held_path(stack, parts, uid, edges, regular=True)
    lifecycle["private_dir"](edges[-1][0], uid, gid)
    lifecycle["private_mount"](p, edges[-1])
    info = os.fstat(original)
    p.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 4 << 20 and
           (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, 0o600), message)
    held.append((parts, original))
    backing = p.held_backing(held)
    with open(f"/proc/self/fd/{original}", "rb") as stream:
        data = stream.read(info.st_size + 1)
        p.need(os.path.samestat(os.fstat(stream.fileno()), info) and len(data) == info.st_size and
               hashlib.sha256(data).hexdigest() == digest, "policy differs from approval")
    p.need(directory_status(stack, edges, app, "state", uid, gid) == "empty-private", message)
    data_dir = edges[-1][2]
    location = roots["etc"]["path"] + "/happy/"
    destination = p.held_path(stack, p.components(location[:-1]), uid, edges)
    lifecycle["private_dir"](destination, uid, gid)
    p.need(p.fd_mount_id(destination) == p.fd_mount_id(cfg), message)
    # Only the configuration leaf changes its timestamps during publication.
    config = edges.pop()
    name = "password-policy.json"
    roster = os.listdir(destination)
    action = "install-policy" if staged_id is None else "finish-staged-policy"
    staged_edge = None
    if staged_id is None:
        p.need(not roster, message)
    else:
        p.need(len(roster) == 1 and re.fullmatch(r"\.happy-setup-[a-f0-9]{32}", roster[0]),
               "expected exactly one private staged policy")
        checked = []
        staged = p.held_path(stack, p.components(location + roster[0]), uid, checked, regular=True)
        st = os.fstat(staged)
        p.need(f"{st.st_dev}:{st.st_ino}" == staged_id and stat.S_ISREG(st.st_mode) and st.st_nlink == 1
               and st.st_size == len(data) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600),
               "staged policy identity or metadata differ")
        lifecycle["private_mount"](p, checked[-1])
        with open(f"/proc/self/fd/{staged}", "rb") as copy:
            p.need(copy.read(len(data) + 1) == data, "staged policy differs from approval")
        p.unchanged(checked)
        staged_edge = checked[-1]

    def unchanged(expected):
        p.need(stopped_in_app(edges, state) and not os.listdir(data_dir)
               and set(os.listdir(app)) == {"happy-lifecycle", "state"} and os.listdir(cfg) == ["happy"]
               and os.listdir(destination) == expected, message)
        lifecycle["private_dir"](destination, uid, gid)
        lifecycle["recheck_mounts"](p, [config[:3], edges[-1][:3]])
        seen = []
        current = [(path, p.held_path(stack, path, uid, seen, regular=path == parts)) for path, _ in held]
        p.need(p.held_backing(current) == backing, "policy or installation mount changed")
        p.unchanged(edges + seen)

    unchanged(roster)
    prompt = dict(draft, action=action, policySHA256=digest, destination=location + name)
    if staged_edge is not None:
        prompt.update(stagedPolicy=location + roster[0], stagedPolicyID=staged_id)
    p.need(confirm(prompt), "policy installation cancelled")
    p.need(proposal(*inputs, preparing=True, new_approval=True, require_exec=True) == draft,
           "reviewed release or installation changed")
    unchanged(roster)
    p.unchanged([config])

    def validate(member, written):
        path = location + member
        checked = []
        staged = p.held_path(stack, p.components(path), uid, checked, regular=True)
        lifecycle["private_mount"](p, checked[-1])
        st = os.fstat(staged)
        p.need(os.path.samestat(st, os.fstat(written)) and st.st_nlink == 1 and st.st_size == len(data)
               and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600), message)
        with open(f"/proc/self/fd/{staged}", "rb") as copy:
            p.need(copy.read(len(data) + 1) == data, "staged policy differs")
        with open(f"/proc/self/fd/{binary}", "rb") as product:
            fd = product.fileno()
            p.need(os.fstat(fd).st_size == draft["payloadBytes"]
                   and hashlib.file_digest(product, "sha256").hexdigest() == draft["payloadSHA256"]
                   and not os.fstatvfs(fd).f_flag & os.ST_NOEXEC, "installed program changed")
            unchanged([member])
            p.unchanged(checked)
            argv = [roots["target"]["path"] + "/bin/happy", "password-policy-check", "--file", path]
            try:
                result = subprocess.run(argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd, state),
                                        cwd="/", timeout=5, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
                report = json.loads(result.stdout, object_pairs_hook=p.unique)
                p.need(result.returncode == 0 and isinstance(report, dict)
                       and set(report) == {"status", "entryCount"} and report["status"] == "valid"
                       and type(report["entryCount"]) is int and 1 <= report["entryCount"] <= 50000,
                       "invalid policy")
            except (subprocess.SubprocessError, ValueError, RecursionError):
                raise ValueError("native policy check failed") from None
        p.need(proposal(*inputs, preparing=True, new_approval=True, require_exec=True) == draft,
               "reviewed release or installation changed")
        unchanged([member])
        p.unchanged(checked)

    if staged_edge is None:
        published = write_new(destination, name, data, before_publish=validate)
    else:
        staged = staged_edge[2]
        p.unchanged([config, staged_edge])
        validate(roster[0], staged)
        with open(f"/proc/self/fd/{staged}", "rb") as copy:
            p.need(p.stamp(os.fstat(copy.fileno())) == staged_edge[3], "staged policy changed")
            os.fsync(copy.fileno())
        p.unchanged([config, staged_edge])
        rename_new(destination, roster[0], destination, name)
        published = p.stamp(os.fstat(staged))
        p.need(published[:-1] == staged_edge[3][:-1], "staged policy changed during publication")
        os.fsync(destination)
    # The staged check is not a receipt for a later occupant of the same
    # name. Hold the published policy through the final stopped-state read.
    try:
        checked = []
        installed = p.held_path(stack, p.components(location + name), uid, checked, regular=True)
        mounts = []
        lifecycle["private_mount"](p, checked[-1], mounts)
        p.need(p.stamp(os.fstat(installed)) == published, message)
        with open(f"/proc/self/fd/{installed}", "rb") as copy:
            p.need(copy.read(len(data) + 1) == data, message)
        unchanged([name])
        lifecycle["recheck_mounts"](p, mounts)
        p.unchanged(checked)
    except (OSError, ValueError):
        raise ValueError("policy installation unconfirmed; keep stopped and inspect the installed policy") from None
    return dict(action=action, stopped=True, enabled=False, policySHA256=digest)


def install_management_tls(stack, edges, state, cfg, draft, binary, inputs, directory, ca_pin, tls_pin, action,
                           *, revoked=None):
    """First import only, after enrollment and before granting launch or enrolling files."""
    uid, gid = p.actor()
    roots = draft["review"]["roots"]
    message = "expected an enrolled, stopped first install and a separate approved private TLS directory"
    ca, tls = "management-ca.pem", "management-tls.json"
    expected = {"state.json", "state.json.identity-required", "state.json.lock"}
    completing = action == "complete-management-tls"
    resync = action == "resync-management-tls"
    if completing or resync:
        expected.add(ca)
    if resync:
        expected.add(tls)
    destination = roots["app"]["path"] + "/state"
    roles = [(p.components(r["path"]), p.held_path(stack, p.components(r["path"]), uid, edges))
             for r in roots.values()]
    for root, (_, fd) in zip(roots.values(), roles):
        st = os.fstat(fd)
        p.need((st.st_dev, st.st_ino) == (root["dev"], root["ino"]), message)
    app = dict(roles)[p.components(roots["app"]["path"])]
    parts = p.components(directory)
    source = p.held_path(stack, parts, uid, edges)
    lifecycle["private_dir"](source, uid, gid)
    roles.append((parts, source))
    backing = p.held_backing(roles)
    p.need(set(os.listdir(source)) == {ca, tls}, message)
    p.held_path(stack, p.components(inputs[1]), uid, edges, regular=True)
    mounts = []

    def hold(parent, name, *, folder=False):
        flags = os.O_RDONLY | os.O_DIRECTORY if folder else os.O_PATH
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        if folder:
            lifecycle["private_dir"](fd, uid, gid)
        else:
            p.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                   (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600), message)
        edges.append((parent, name, fd, p.stamp(st)))
        lifecycle["private_mount"](p, edges[-1], mounts)
        return fd

    archive = None
    original_mounts = None
    cfg_names = {"happy"}
    if revoked is not None:
        archive, prior_pin, approval_pin = revoked
        cfg_names.add(archive)
        # The only exception to the original fresh, closed config layout
        # is this independently pinned complete revocation. Keep both
        # archive records and the private config mount under observation.
        p.need(set(os.listdir(cfg)) == cfg_names, message)
        original_mounts = retained_storage(stack, edges, draft["review"], archive, prior_pin, uid, gid,
                                            None, approval_pin, archive_inputs=(cfg, mounts))

    config = hold(cfg, "happy", folder=True)
    hold(config, "password-policy.json")
    data = hold(app, "state", folder=True)
    initial = edges.pop()  # Only this directory's timestamps change during publication.
    p.need(set(os.listdir(data)) == expected, message)
    for name in sorted(expected - {ca, tls}):
        leaf = hold(data, name)
        if name == "state.json.lock":
            p.need(os.fstat(leaf).st_size == 0, message)
            guard = stack.enter_context(open(f"/proc/self/fd/{leaf}", "rb"))
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def unchanged(temp=None):
        p.need(stopped_in_app(edges, state) and set(os.listdir(cfg)) == cfg_names
               and os.listdir(config) == ["password-policy.json"]
               and set(os.listdir(app)) == {"happy-lifecycle", "state"}
               and set(os.listdir(data)) == (expected if temp is None else expected | {temp}), message)
        lifecycle["private_dir"](data, uid, gid)
        lifecycle["recheck_mounts"](p, mounts)
        with ExitStack() as now:
            seen = []
            current = [(path, p.held_path(now, path, uid, seen)) for path, _ in roles]
            p.need(p.held_backing(current) == backing, message)
            if original_mounts is not None:
                p.need(retained_mounts(now, seen, roots, uid) == original_mounts,
                       "original revoked storage mounts changed")
            p.unchanged(seen)
        p.need(proposal(*inputs, preparing=True, new_approval=True, require_exec=True) == draft, message)
        p.unchanged(edges)

    def read(parent, name, digest, published=None):
        fd = hold(parent, name)
        p.need(published is None or p.stamp(os.fstat(fd)) == published, message)
        size = os.fstat(fd).st_size
        p.need(0 < size <= (64 << 10 if name == ca else 96 << 10), message)
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            raw = stream.read(size + 1)
        p.need(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, message)
        return raw

    def check(path):
        unchanged()
        with open(f"/proc/self/fd/{binary}", "rb") as product:
            fd = product.fileno()
            p.need(os.fstat(fd).st_size == draft["payloadBytes"] and not os.fstatvfs(fd).f_flag & os.ST_NOEXEC
                   and hashlib.file_digest(product, "sha256").hexdigest() == draft["payloadSHA256"], message)
            argv = [roots["target"]["path"] + "/bin/happy", "management-tls-check",
                    "--data=" + path, "--listen=" + lifecycle["LISTEN"]]
            try:
                result = subprocess.run(argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd, state, guard.fileno()),
                                        cwd="/", timeout=5, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
                p.need(result.returncode == 0, "native management TLS check refused")
            except subprocess.SubprocessError:
                raise ValueError("native management TLS check failed") from None
        unchanged()

    if completing or resync:
        # Hold the exact existing anchor through confirmation and publication.
        # Its independent pin is not inferred from either copy on this host.
        read(data, ca, ca_pin)
    if resync:
        read(data, tls, tls_pin)
        edges.append(initial)  # No directory changes permitted, including across fsync.
    unchanged()
    with ExitStack() as enrollment:
        check_enrollment(enrollment, edges.copy(), state, cfg, draft, binary, inputs, revoked_archive=archive)
    request = dict(draft, action=action, source=directory, destination=destination, caSHA256=ca_pin, tlsSHA256=tls_pin)
    if revoked is not None:
        request.update(archive=archive, priorReviewSHA256=prior_pin, priorApprovalSHA256=approval_pin)
    p.need(confirm(request), "TLS installation cancelled")
    unchanged()
    pair = [(name, pin, read(source, name, pin)) for name, pin in ((ca, ca_pin), (tls, tls_pin))]
    check(directory)
    p.unchanged([initial])
    if resync:
        # write_new synced each file before its rename. Only the directory
        # barrier may still be missing. This is not the original receipt.
        check(destination)
        os.fsync(data)
        unchanged()
        return dict(action=action, stopped=True, enabled=False)
    try:
        for name, pin, raw in pair:
            if completing and name == ca:
                continue
            unchanged()
            published = write_new(data, name, raw, before_publish=lambda member, _: unchanged(member))
            expected.add(name)
            read(data, name, pin, published)
        check(destination)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("TLS import unconfirmed; keep stopped and reconcile both files; do not repeat") from None
    return dict(action=action, stopped=True, enabled=False)


def enroll_owner(stack, edges, state, cfg, draft, binary, inputs, digest, offer_retry):
    """Run the native first-owner ceremony only on an untouched, stopped installation."""
    roots = draft["review"]["roots"]
    uid, gid = p.actor()
    app = next(parent for parent, name, child, _ in edges if child == state and name == "happy-lifecycle")
    lifecycle["private_dir"](app, uid, gid)
    message = "expected a fresh empty state and independently reviewed installed policy"
    uncertain = "owner enrollment unconfirmed; keep stopped and check-enrollment before any further action"
    program = roots["target"]["path"] + "/bin/happy"
    directory = roots["app"]["path"] + "/state"
    policy = roots["etc"]["path"] + "/happy/password-policy.json"
    p.held_path(stack, p.components(inputs[1]), uid, edges, regular=True)
    mounts = []
    config = p.held_path(stack, p.components(policy)[:-1], uid, edges)
    lifecycle["private_dir"](config, uid, gid)
    lifecycle["private_mount"](p, edges[-1], mounts)
    leaf = p.held_path(stack, p.components(policy), uid, edges, regular=True)
    lifecycle["private_mount"](p, edges[-1], mounts)
    info = os.fstat(leaf)
    p.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 4 << 20
           and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, 0o600), message)
    p.need(directory_status(stack, edges, app, "state", uid, gid) == "empty-private", message)
    # Only this leaf's contents and timestamps may change during enrollment.
    initial = edges.pop()
    data = initial[2]
    lifecycle["private_mount"](p, initial, mounts)

    def unchanged(fresh=True):
        p.need(stopped_in_app(edges, state) and set(os.listdir(app)) == {"state", "happy-lifecycle"}
               and os.listdir(cfg) == ["happy"] and os.listdir(config) == ["password-policy.json"], message)
        p.need(proposal(*inputs, preparing=True, new_approval=True, require_exec=True) == draft, message)
        lifecycle["private_dir"](data, uid, gid)
        lifecycle["recheck_mounts"](p, mounts)
        if fresh:
            p.need(not os.listdir(data), message)
            p.unchanged([initial])
        p.unchanged(edges)

    # A policy may be visible after rename but before its directory was
    # synced. Finish that barrier on the approved file and directory only,
    # before any native prompt, and never replace an installed policy.
    with open(f"/proc/self/fd/{leaf}", "rb") as source:
        p.need(os.path.samestat(info, os.fstat(source.fileno()))
               and hashlib.file_digest(source, "sha256").hexdigest() == digest, message)
        unchanged()
        os.fsync(source.fileno())
        unchanged()
        os.fsync(config)
        unchanged()

    with open("/dev/tty", "r+b", buffering=0) as tty, open(f"/proc/self/fd/{binary}", "rb") as product:
        fd = product.fileno()
        p.need(tty.isatty() and os.fstat(fd).st_size == draft["payloadBytes"]
               and not os.fstatvfs(fd).f_flag & os.ST_NOEXEC
               and hashlib.file_digest(product, "sha256").hexdigest() == draft["payloadSHA256"], message)
        options = dict(executable=f"/proc/self/fd/{fd}", pass_fds=(fd, state), cwd="/",
                       env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        def check_policy():
            try:
                result = subprocess.run([program, "password-policy-check", "--file", policy], **options,
                                        timeout=5, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
                report = json.loads(result.stdout, object_pairs_hook=p.unique)
                p.need(result.returncode == 0 and isinstance(report, dict) and set(report) == {"status", "entryCount"}
                       and report["status"] == "valid" and type(report["entryCount"]) is int
                       and 1 <= report["entryCount"] <= 50000, message)
            except (subprocess.SubprocessError, ValueError, RecursionError):
                raise ValueError("native policy check failed") from None

        unchanged()
        check_policy()
        unchanged()
        # The native process owns confirmation, terminal echo and its deadlines.
        # Never capture or relay the prompts, plan ID or entered values.
        try:
            argv = [program, "-data", directory, "-identity-action", "initialize-interactive",
                    "-password-policy", policy]
            result = subprocess.run(argv, **options, stdin=tty, stdout=tty, stderr=tty)
            if offer_retry and result.returncode == 1:
                # Only this live invocation observed an empty directory before
                # opening the wizard. Never infer that from a pre-existing lock.
                unchanged(False)
                name = "state.json.lock"
                p.need(os.listdir(data) == [name], uncertain)
                guard = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=data)
                stack.callback(os.close, guard)
                st = os.fstat(guard)
                p.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_size
                       and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600), uncertain)
                edges.append((data, name, guard, p.stamp(st)))
                lifecycle["private_mount"](p, edges[-1], mounts)
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
                snapshot = (*initial[:3], p.stamp(os.fstat(data)))
                unchanged(False)
                p.need(os.listdir(data) == [name] and confirm(dict(draft, action="retry-owner",
                       policySHA256=digest, lockID=f"{st.st_dev}:{st.st_ino}")), uncertain)
                unchanged(False)
                p.unchanged([snapshot])
                check_policy()
                unchanged(False)
                p.unchanged([snapshot])
                # Go acquires this same lock itself. Retain its descriptor and
                # the manager lease throughout, but not a conflicting flock.
                fcntl.flock(guard, fcntl.LOCK_UN)
                result = subprocess.run(argv, **options, stdin=tty, stdout=tty, stderr=tty)
            p.need(result.returncode == 0, uncertain)
            unchanged(False)
            observed = check_enrollment(stack, edges, state, cfg, draft, binary, inputs)
            unchanged(False)
            return dict(observed, action="enroll-owner")
        except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
            raise ValueError(uncertain) from None


def check_enrollment(stack, edges, state, cfg, draft, binary, inputs, *, approving=False, revoked_archive=None):
    """Observe an enrolled state before launch approval, never authorize it."""
    roots = draft["review"]["roots"]
    uid, gid = p.actor()
    message = "owner enrollment unconfirmed"
    app = next(parent for parent, name, child, _ in edges if child == state and name == "happy-lifecycle")
    app_path = roots["app"]["path"]
    lifecycle["private_dir"](app, uid, gid)
    mounts = []
    for parent, member in ((cfg, "happy"), (app, "state")):
        child = os.open(member, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, child)
        lifecycle["private_dir"](child, uid, gid)
        edges.append((parent, member, child, p.stamp(os.fstat(child))))
        lifecycle["private_mount"](p, edges[-1], mounts)
    data = child
    for name in ("state.json", "state.json.identity-required"):
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=data)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        p.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0
               and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, 0o600), message)
        edges.append((data, name, fd, p.stamp(info)))
        lifecycle["private_mount"](p, edges[-1], mounts)
    lock = p.held_path(stack, p.components(inputs[1]), uid, edges, regular=True)
    program = roots["target"]["path"] + "/bin/happy"

    def unchanged():
        config_names = set(os.listdir(cfg))
        # During approval the original lock can contain a matching review or a
        # private staged grant. Neither supplies authority to initialize an owner.
        expected_config = {"happy"} if revoked_archive is None else {"happy", revoked_archive}
        untouched = APPROVAL not in config_names if approving else config_names == expected_config
        p.need(stopped_in_app(edges, state) and untouched
               and not {"access-token", "state.json.identity-pending"}.intersection(os.listdir(data)), message)
        for path, original in ((app_path, app), (roots["etc"]["path"], cfg),
                               (program, binary), (inputs[1], lock)):
            current = p.held_path(stack, p.components(path), uid, edges, regular=original in (binary, lock))
            p.need(os.path.samestat(os.fstat(original), os.fstat(current))
                   and p.fd_mount_id(original) == p.fd_mount_id(current), message)
        p.need(proposal(*inputs, preparing=not approving, new_approval=True, require_exec=True) == draft, message)
        lifecycle["recheck_mounts"](p, mounts)
        p.unchanged(edges)

    # --recovery-inspect selects the native offline reader. The non-address
    # is an extra guard, not what makes this a read-only operation.
    argv = [program, "--data=" + app_path + "/state", "--recovery-inspect=" + app_path + "/state/state.json",
            "--listen=deliberately-not-a-listener"]
    with open(f"/proc/self/fd/{binary}", "rb") as product:
        fd = product.fileno()
        p.need(os.fstat(fd).st_size == draft["payloadBytes"] and not os.fstatvfs(fd).f_flag & os.ST_NOEXEC
               and hashlib.file_digest(product, "sha256").hexdigest() == draft["payloadSHA256"], message)
        unchanged()
        try:
            result = subprocess.run(argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd, state), cwd="/",
                                    timeout=3, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
            p.need(result.returncode == 0 and lifecycle["enrolled"](result.stdout, p), message)
        except (subprocess.SubprocessError, ValueError, RecursionError):
            raise ValueError(message) from None
    unchanged()
    return dict(action="check-enrollment", stopped=True, enabled=False, ownerState="enrolled_login_not_checked")


def startup_inputs_before_approval(held, edges, state, cfg, draft, binary):
    """Only the already reviewed native startup probes; never launch a worker."""
    roots = draft["review"]["roots"]
    uid, gid = p.actor()
    data = roots["app"]["path"] + "/state"
    private = roots["etc"]["path"] + "/happy"
    policy = private + "/password-policy.json"
    program = roots["target"]["path"] + "/bin/happy"
    mounts = []
    message = "missing or unsafe launch prerequisites"
    for directory in (data, private):
        fd = p.held_path(held, p.components(directory), uid, edges)
        lifecycle["private_dir"](fd, uid, gid)
        lifecycle["private_mount"](p, edges[-1], mounts)
        if directory == private:
            parent = edges[-1][0]
            p.need(os.path.samestat(os.fstat(parent), os.fstat(cfg))
                   and p.fd_mount_id(parent) == p.fd_mount_id(cfg), message)
    for path, limit in ((data + "/management-ca.pem", 64 << 10),
                        (data + "/management-tls.json", 96 << 10), (policy, 4 << 20)):
        fd = p.held_path(held, p.components(path), uid, edges, regular=True)
        info = os.fstat(fd)
        p.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit
               and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, 0o600), message)
        lifecycle["private_mount"](p, edges[-1], mounts)

    def unchanged():
        p.need(stopped_in_app(edges, state), message)
        lifecycle["recheck_mounts"](p, mounts)
        p.unchanged(edges)

    with open(f"/proc/self/fd/{binary}", "rb") as product:
        fd = product.fileno()
        p.need(os.path.samestat(os.fstat(fd), os.fstat(binary))
               and not os.fstatvfs(fd).f_flag & os.ST_NOEXEC
               and os.fstat(fd).st_size == draft["payloadBytes"]
               and hashlib.file_digest(product, "sha256").hexdigest() == draft["payloadSHA256"], message)
        unchanged()
        for command in ([program, "management-tls-check", "--data=" + data, "--listen=" + lifecycle["LISTEN"]],
                        [program, "password-policy-check", "--file", policy]):
            result = subprocess.run(command, executable=f"/proc/self/fd/{fd}", pass_fds=(fd, state), cwd="/",
                                    timeout=3, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
            p.need(result.returncode == 0, message)
            unchanged()


def owner_before_approval(edges, state, cfg, draft, binary, inputs):
    # write_new stages a file in cfg before the last check. Keep the held
    # identity and mount, but allow its directory timestamp to be reobserved.
    current = os.fstat(cfg)
    with ExitStack() as held:
        observed = [edge for edge in edges if not os.path.samestat(current, os.fstat(edge[2]))]
        try:
            check_enrollment(held, observed, state, cfg, draft, binary, inputs, approving=True)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            raise ValueError("owner enrollment unconfirmed; complete or verify enrollment before approval") from None
        try:
            startup_inputs_before_approval(held, observed, state, cfg, draft, binary)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            raise ValueError("launch prerequisites unconfirmed; check the private loopback TLS and password policy before approval") from None


def owner_status(stack, edges, app_fd, state, binary, app_path, target_path, uid, gid):
    # Observe the same private worker and fixed public CA across one bounded
    # request. No health request, private TLS input, password or state read.
    inputs = []
    data = os.open("state", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=app_fd)
    stack.callback(os.close, data)
    lifecycle["private_dir"](data, uid, gid)
    edges.append((app_fd, "state", data, p.stamp(os.fstat(data))))
    lifecycle["private_mount"](p, edges[-1], inputs)

    def hold(parent, name):
        child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, child)
        info = os.fstat(child)
        edges.append((parent, name, child, p.stamp(info)))
        lifecycle["private_mount"](p, edges[-1], inputs)
        return info

    hold(state, "worker.sock")
    info = hold(data, "management-ca.pem")
    p.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 1 << 20
           and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, 0o600),
           "expected private management CA")
    message = "owner status unconfirmed"
    # lifetime_request also checks the socket type, peer and active lease.
    p.need(worker.lifetime_request(state, "bound") == 0, message)
    p.unchanged(edges)
    lifecycle["recheck_mounts"](p, inputs)
    argv = [target_path + "/bin/happy", "owner-enrollment-status", "--listen", lifecycle["LISTEN"],
            "--management-origin", lifecycle["ORIGIN"], "--management-ca", app_path + "/state/management-ca.pem"]
    try:
        result = subprocess.run(argv, executable=f"/proc/self/fd/{binary}", pass_fds=(binary,),
                                cwd="/", timeout=3, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    except subprocess.SubprocessError:
        raise ValueError(message) from None
    p.need(result.returncode == 0 and result.stdout in (b"owner_enrolled_login_not_checked\n",
           b"owner_enrollment_required\n", b"owner_recovery_required\n"), message)
    p.unchanged(edges)
    p.need(worker.lifetime_request(state, "bound") == 0, message)
    lifecycle["recheck_mounts"](p, inputs)
    return result.stdout[:-1].decode("ascii")


def setup(action, files, lock, pin, archive=None, prior_pin=None, approval_pin=None, state_id=None, proof=None,
          retained_pairs=(), new_review=None, policy=None, policy_pin=None, tls_directory=None, ca_pin=None, tls_pin=None,
          offer_retry=False, staged_policy_id=None, upgrade_observation=None):
    p.need(not offer_retry or action == "enroll-owner", "retry option requires enroll-owner")
    p.need(action in ACTIONS, "unknown setup command")
    if action in TLS_SETUP:
        p.need(tls_directory and all(isinstance(pin_value, str) and re.fullmatch("[a-f0-9]{64}", pin_value)
                                     for pin_value in (ca_pin, tls_pin)), "supply a TLS directory and both approved digests")
    else:
        p.need(tls_directory is None and ca_pin is None and tls_pin is None, "unexpected TLS options")
    if action in POLICY_SETUP:
        p.need(policy and policy_pin and re.fullmatch("[a-f0-9]{64}", policy_pin),
               "supply --policy and its independently approved --policy-sha256")
        if action == "finish-staged-policy":
            p.need(isinstance(staged_policy_id, str) and re.fullmatch("[0-9]{1,20}:[1-9][0-9]{0,19}", staged_policy_id),
                   "supply the independently reviewed staged policy DEV:INO")
    elif action == "enroll-owner":
        p.need(policy is None and policy_pin and re.fullmatch("[a-f0-9]{64}", policy_pin),
               "supply only --policy-sha256 for the installed password policy")
    else:
        p.need(policy is None and policy_pin is None, "unexpected policy inputs")
    p.need(action == "finish-staged-policy" or staged_policy_id is None,
           "staged policy identity only for finish-staged-policy")
    p.need(not retained_pairs or (action in ("finish-revoke", "withdraw-upgrade-review") and len(retained_pairs) <= 8),
           "up to eight --retained-pair records only for finish-revoke or withdraw-upgrade-review")
    recorded = action == "check-recorded-upgrade"
    p.need((recorded and isinstance(upgrade_observation, str) and re.fullmatch("[a-f0-9]{64}", upgrade_observation))
           or (not recorded and upgrade_observation is None), "original upgrade observation required only for recorded readback")
    withdrawing_upgrade = action == "withdraw-upgrade-review"
    if withdrawing_upgrade:
        p.need(isinstance(new_review, str) and re.fullmatch("[a-f0-9]{64}", new_review),
               "original --new-review-sha256 from check-upgrade required")
    else:
        p.need(new_review is None, "--new-review-sha256 is only for withdraw-upgrade-review")
    revoked_tls = action in TLS_SETUP and any(value is not None for value in (archive, prior_pin, approval_pin))
    if recorded or withdrawing_upgrade or revoked_tls or action in ("finish-revoke", "approve-upgrade") or (action == "check-upgrade" and approval_pin is not None):
        p.need(isinstance(approval_pin, str) and re.fullmatch("[a-f0-9]{64}", approval_pin),
               "original --prior-approval-sha256 required")
    else:
        p.need(approval_pin is None, "approval digest is only for finish-revoke, check-upgrade, approve-upgrade or withdraw-upgrade-review")
    if action == "complete-directories":
        p.need(isinstance(state_id, str) and re.fullmatch("[0-9]{1,20}:[1-9][0-9]{0,19}", state_id)
               and isinstance(proof, str) and re.fullmatch("[a-f0-9]{64}", proof),
               "original --state-id and --preparation-sha256 required")
    else:
        p.need(state_id is None and proof is None, "preparation receipt is only for complete-directories")
    if action in ("withdraw-review", "complete-directories"):
        p.need(archive is None and isinstance(prior_pin, str) and re.fullmatch("[a-f0-9]{64}", prior_pin),
               "supply --prior-review-sha256 from the original preview without --archive")
    elif recorded or withdrawing_upgrade or revoked_tls or action in ("check-upgrade", "finish-revoke", "approve-upgrade"):
        p.need(isinstance(archive, str) and re.fullmatch("revoked-[a-f0-9]{32}", archive)
               and isinstance(prior_pin, str) and re.fullmatch("[a-f0-9]{64}", prior_pin),
               "use --archive and --prior-review-sha256 from the independent review")
    else:
        p.need(archive is None and prior_pin is None, "archive options require explicit TLS recovery, upgrade review or finish-revoke")
    with ExitStack() as stack:
        edges = []
        launch = {}
        final_approval_check = None
        draft = proposal(files, lock, pin, revoking=action == "revoke", preparing=action in (*DIRECTORY_ACTIONS, *FIRST_SETUP),
                         require_exec=action in (*FIRST_SETUP, "preview", "prepare-directories", "complete-directories",
                                                 "approve", "verify", "approve-upgrade", "check-upgrade", "check-recorded-upgrade"),
                         new_approval=action in (*FIRST_SETUP, "preview", "approve", "approve-upgrade", "check-upgrade", "check-recorded-upgrade"),
                         verification=(stack, edges, launch) if action in
                         (*FIRST_SETUP, "verify", "check-ready", "check-owner-status", "finish-revoke", "withdraw-review", "withdraw-upgrade-review", "check-recorded-upgrade") else None)
        if action == "preview":
            return draft
        first_library = action == "approve" and "mediaRegistrationSHA256" in draft
        if first_library:
            # Hold the reviewed mounts across operator confirmation. A bind
            # can leave both paths, device IDs and inode numbers unchanged.
            original = approval_mounts(stack, edges, draft["review"]["roots"], p.actor()[0], True)
        if action == "approve":
            p.need(confirm(draft), "approval cancelled")
            # Hold the inspected executable only after the operator has confirmed,
            # rather than freezing its directory edges across a terminal prompt.
            p.need(proposal(files, lock, pin, require_exec=True, verification=(stack, edges, launch)) == draft,
                   "reviewed inputs changed; review again")
        review = draft["review"]
        uid, gid = p.actor()
        p.need((uid, gid) == (review["uid"], review["gid"]), "actor changed")
        cfg = review["roots"]["etc"]
        approved = {k: draft[k] for k in ("reviewSHA256", "payloadSHA256", "payloadBytes")}
        approved["enabled"] = True
        if "mediaRegistrationSHA256" in draft:
            approved["mediaRegistrationSHA256"] = draft["mediaRegistrationSHA256"]
        payload = (approved["payloadSHA256"], approved["payloadBytes"], "x86_64")
        fd = p.held_path(stack, p.components(cfg["path"]), uid, edges)
        lifecycle["private_dir"](fd, uid, gid)
        st = os.fstat(fd)
        p.need((st.st_dev, st.st_ino) == (cfg["dev"], cfg["ino"]), "configuration root changed")
        if action in (*FIRST_SETUP, "approve", "approve-upgrade", "revoke", "finish-revoke", "check-upgrade", "check-recorded-upgrade", "withdraw-review", "withdraw-upgrade-review", *DIRECTORY_ACTIONS):
            app = review["roots"]["app"]
            state = p.held_path(stack, p.components(app["path"]) + ("happy-lifecycle",), uid, edges)
            lifecycle["private_dir"](state, uid, gid)
            lifecycle["private_mount"](p, edges[-1])
            lifecycle["lock_transition"](state)
            p.need(stopped_in_app(edges, state), "a confirmed stopped package is required")
            p.unchanged(edges)
            if action in TLS_SETUP:
                revoked = (archive, prior_pin, approval_pin) if revoked_tls else None
                return install_management_tls(stack, edges, state, fd, draft, launch["binary"], (files, lock, pin),
                                              tls_directory, ca_pin, tls_pin, action, revoked=revoked)
            if action == "check-first-library":
                return check_first_library(stack, edges, state, fd, draft, (files, lock, pin), uid, gid)
            if action == "enroll-owner":
                return enroll_owner(stack, edges, state, fd, draft, launch["binary"], (files, lock, pin), policy_pin, offer_retry)
            if action == "check-enrollment":
                return check_enrollment(stack, edges, state, fd, draft, launch["binary"], (files, lock, pin))
            if action in POLICY_SETUP:
                return install_policy(stack, edges, state, fd, draft, policy, policy_pin,
                                      launch["binary"], (files, lock, pin), staged_policy_id)
            if action in DIRECTORY_ACTIONS:
                return prepare_directories(stack, edges, state, fd, draft, files, lock, pin, action,
                                           prior_pin, state_id, proof)
            if withdrawing_upgrade:
                p.need(hashlib.sha256(encode(approved)).hexdigest() != approval_pin,
                       "previous approval matches current release; ambiguous upgrade")
                return withdraw_review(stack, edges, state, fd, draft, new_review, (files, lock, pin),
                                       upgrade=(archive, prior_pin, approval_pin, approved), retained_pairs=retained_pairs)
            if action == "withdraw-review":
                return withdraw_review(stack, edges, state, fd, draft, prior_pin, (files, lock, pin))
            if action == "finish-revoke":
                return finish_revoke(stack, edges, state, fd, draft, approved, archive, prior_pin,
                                     approval_pin, (files, lock, pin), retained_pairs)
            upgrade = action == "approve-upgrade"
            if upgrade or recorded or action == "check-upgrade":
                archive_checks = []

                def check_archive_mount():
                    current = p.held_path(stack, p.components(cfg["path"]), uid, [])
                    p.need(os.path.samestat(os.fstat(fd), os.fstat(current))
                           and p.fd_mount_id(fd) == p.fd_mount_id(current), "configuration mount changed")
                    lifecycle["recheck_mounts"](p, archive_checks)

                if upgrade:
                    p.need(APPROVAL not in os.listdir(fd), "existing approval will not be replaced")
                elif not recorded:
                    p.need(not {APPROVAL, REVIEW}.intersection(os.listdir(fd)),
                           "current launch approval or review present")
                registered = "mediaRegistrationSHA256" in draft
                prior = []
                original = retained_storage(stack, edges, review, archive, prior_pin, uid, gid,
                                            draft.get("mediaRegistrationSHA256"), approval_pin, seen_approvals=prior,
                                            archive_inputs=(fd, archive_checks), for_upgrade=True)
                check_archive_mount()
                # A failed handoff may leave the previously revoked grant
                # unchanged. JSON whitespace is not a new authorization.
                # Compare only after the selected archive and mounts qualify.
                distinct = prior[0] != approved
                def observe_upgrade():
                    observed = [(name, p.stamp(os.fstat(child)), p.fd_mount_id(child).hex())
                                for _, name, child in archive_checks]
                    marker = p.stamp(os.stat("worker.stopped", dir_fd=state, follow_symlinks=False))
                    return hashlib.sha256(encode(dict(format="happy-fnos-upgrade-observation-v1",
                        releaseLockSHA256=pin, archive=archive, priorReviewSHA256=prior_pin,
                        priorApprovalSHA256=approval_pin, current=approved, stoppedMarker=marker,
                        mounts=[item.hex() if isinstance(item, bytes) else item for item in original], archiveObjects=observed))).hexdigest()

            if recorded:
                p.need(distinct and observe_upgrade() == upgrade_observation, "different original upgrade observation")
                for name in (APPROVAL, REVIEW):
                    held = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    stack.callback(os.close, held)
                    info = os.fstat(held)
                    p.need(stat.S_ISREG(info.st_mode), "expected private launch records")
                    edges.append((fd, name, held, p.stamp(info)))
                    lifecycle["private_mount"](p, edges[-1], archive_checks)
                current, digest = lifecycle["approval"](fd, p, uid, gid, with_digest=True)
                p.need(current == approved and hashlib.sha256(encode(approved)).hexdigest() == digest,
                       "current approval differs from expected upgrade state")
                p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
                p.need(proposal(files, lock, pin, require_exec=True, new_approval=True) == draft,
                       "installed inputs changed")
                p.need(stopped_in_app(edges, state), "package status changed")
                p.need(approval_mounts(stack, edges, review["roots"], uid, registered) == original,
                       "retained storage mounts changed")
                check_archive_mount()
                p.unchanged(edges)
                # The active pair was added to the mount checks above, but is
                # not part of the originally observed (revoked) generation.
                del archive_checks[-2:]
                p.need(observe_upgrade() == upgrade_observation, "original upgrade observation changed")
                return dict(status="recorded-upgrade-state-verified", stopped=True, approvalPresent=True,
                            approvalSHA256=digest, separateWritableMounts=True,
                            originalInvocationVerified=False, replayAuthorized=False)

            if upgrade:
                p.unchanged(edges)
                p.need(distinct, "unchanged launch approval; keep stopped and reconcile the upgrade")
                if REVIEW in os.listdir(fd):
                    p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
                p.unchanged(edges)
                request = dict(draft, action=action, archive=archive, priorReviewSHA256=prior_pin,
                               priorApprovalSHA256=approval_pin, separateWritableMounts=True)
                p.need(confirm(request), "upgrade approval cancelled")
                # Keep the approved executable and installed helpers held
                # until the stopped approval is published and read back.
                p.need(proposal(files, lock, pin, require_exec=True, verification=(stack, edges, launch)) == draft,
                       "installed inputs changed")
                p.need(stopped_in_app(edges, state), "package status changed")
                p.need(approval_mounts(stack, edges, review["roots"], uid, registered) == original,
                       "retained storage mounts changed")
                check_archive_mount()
                p.unchanged(edges)
            if action == "check-upgrade":
                p.need(proposal(files, lock, pin, require_exec=True) == draft, "installed inputs changed")
                p.need(stopped_in_app(edges, state), "package status changed")
                # The release readback above can be slow. A same-inode bind
                # or read-only remount need not change stat. Retain the first
                # handles while reopening both names in their original roles.
                p.need(approval_mounts(stack, edges, review["roots"], uid, registered) == original,
                       "retained storage mounts changed")
                check_archive_mount()
                p.unchanged(edges)
                result = dict(draft, stopped=True, separateWritableMounts=True, archive=archive,
                              priorReviewSHA256=prior_pin)
                if approval_pin is not None:
                    result["priorApprovalSHA256"] = approval_pin
                    result["approvalDistinct"] = distinct
                    if distinct:
                        result["upgradeObservationSHA256"] = observe_upgrade()
                return result
            if action == "revoke":
                pins = {member: p.stamp(os.stat(member, dir_fd=fd, follow_symlinks=False))
                        for member in (APPROVAL, REVIEW)}
                old = lifecycle["approval"](fd, p, uid, gid)
                media_pin = old.pop("mediaRegistrationSHA256", None)
                p.need(old == approved, "approval differs from review")
                p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
                p.need(confirm(dict(draft, action="revoke", enabled=True, mediaRegistrationSHA256=media_pin)),
                       "revocation cancelled")
                p.need(proposal(files, lock, pin, revoking=True) == draft, "reviewed inputs changed; review again")
                p.unchanged(edges)
                p.need(stopped_in_app(edges, state), "package status changed")
                return dict(draft, archive=archive_pair(fd, uid, gid, pins))
            if first_library:
                p.need(approval_mounts(stack, edges, review["roots"], uid, True) == original,
                       "registered storage mounts changed during approval")
                p.unchanged(edges)
            existing = os.listdir(fd)
            creating_review = REVIEW not in existing
            p.need(APPROVAL not in existing, "existing approval will not be replaced")

            def check_owner():
                if action == "approve":
                    owner_before_approval(edges, state, fd, draft, launch["binary"], (files, lock, pin))

            check_owner()
            if creating_review:
                write_new(fd, REVIEW, encode(review))
            # An interrupted first write is resumable only if the private
            # review still matches every approved byte and live directory.
            p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
            p.need(stopped_in_app(edges, state), "package status changed")
            p.need(proposal(files, lock, pin, require_exec=True) == draft, "folder registration or release changed")
            # Creating REVIEW changes only the configuration directory's
            # own timestamps/size. Reopen that directory through its path
            # with the new review held; keep every other original edge.
            seen = []
            current_cfg = p.held_path(stack, p.components(cfg["path"]), uid, seen)
            lifecycle["private_dir"](current_cfg, uid, gid)
            p.need(os.path.samestat(os.fstat(fd), os.fstat(current_cfg)), "configuration root changed")
            p.read_review(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], uid, gid, stack, seen)
            if upgrade:
                p.need(approval_mounts(stack, seen, review["roots"], uid, registered) == original,
                       "retained storage mounts changed")
                check_archive_mount()
            p.need(stopped_in_app(edges, state), "package status changed")
            if creating_review:
                edges = [edge for edge in edges if not os.path.samestat(st, os.fstat(edge[2]))]
            p.unchanged(edges)
            p.unchanged(seen)
            if first_library or upgrade:
                def check_approval_storage():
                    # The staged grant changes only the config directory's
                    # timestamps. Keep the review, lease and data roots held
                    # while checking both mounts at rename and readback.
                    current = p.held_path(stack, p.components(cfg["path"]), uid, [])
                    lifecycle["private_dir"](current, uid, gid)
                    p.need(os.path.samestat(os.fstat(fd), os.fstat(current))
                           and p.fd_mount_id(fd) == p.fd_mount_id(current), "configuration mount changed")
                    registered = "mediaRegistrationSHA256" in approved
                    if registered:
                        p.need(lifecycle["media_registration"](stack, edges, p, review, uid, gid)
                               == approved["mediaRegistrationSHA256"], "registration changed during approval")
                    p.need(approval_mounts(stack, edges, review["roots"], uid, registered) == original,
                           "storage mounts changed during approval")
                    if upgrade:
                        check_archive_mount()
                    p.need(stopped_in_app(edges, state), "package status changed")
                    p.unchanged([edge for edge in edges + seen if not os.path.samestat(st, os.fstat(edge[2]))])

                def before_approval(*_):
                    check_owner()
                    check_approval_storage()

                write_new(fd, APPROVAL, encode(approved), before_publish=before_approval)
                final_approval_check = check_approval_storage
            else:
                p.need(action == "approve", "unexpected approval action")
                write_new(fd, APPROVAL, encode(approved), before_publish=lambda *_: check_owner())
        if action in ("verify", "check-ready", "check-owner-status"):
            # Verification may run while the supervisor owns the lifecycle
            # lease. Observe both names without blocking a concurrent revoke.
            for name in (APPROVAL, REVIEW):
                held = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                stack.callback(os.close, held)
                info = os.fstat(held)
                p.need(stat.S_ISREG(info.st_mode), "expected private launch records")
                edges.append((fd, name, held, p.stamp(info)))
        # Use the same readers as cmd/main, not a separate looser parser.
        current, digest = lifecycle["approval"](fd, p, uid, gid, with_digest=True)
        p.need(current == approved, "approval readback mismatch")
        p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
        # Payload and approval readback can be slow. A lost permission here
        # makes the result unconfirmed, not grounds to erase a visible grant.
        if final_approval_check is not None:
            final_approval_check()
        if action == "verify":
            # The proposal's short-lived media handles were closed before
            # reading the approval pair. Check the registration again while
            # holding the exact package and approval records. A missing pin
            # may only match a configuration with no external registration.
            p.need(p.actor() == (uid, gid), "actor changed")
            current_media = lifecycle["media_registration"](stack, edges, p, review, uid, gid)
            p.need(current_media == approved.get("mediaRegistrationSHA256"),
                   "registration changed during verification")
            if current_media:
                retained_mounts(stack, edges, review["roots"], uid, True)
        if action in ("verify", "check-ready", "check-owner-status"):
            p.unchanged(edges)
        if action in ("check-ready", "check-owner-status"):
            # Never take the supervisor's lock. Keep both the original
            # private transition and the approved inputs under observation.
            app = review["roots"]["app"]
            root = app["path"] + "/happy-lifecycle"
            app_fd = p.held_path(stack, p.components(app["path"]), uid, edges)
            lifecycle["private_dir"](app_fd, uid, gid)
            current = os.fstat(app_fd)
            p.need((current.st_dev, current.st_ino) == (app["dev"], app["ino"]), "application root changed")
            state = os.open("happy-lifecycle", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=app_fd)
            stack.callback(os.close, state)
            lifecycle["private_dir"](state, uid, gid)
            edges.append((app_fd, "happy-lifecycle", state, p.stamp(os.fstat(state))))
            p.need(lifecycle["lifecycle_mount"](p, app_fd, state), "unconfirmed lifecycle mount")
            marker = b"happy-fnos-owned-worker-v1\n"
            p.need(set(os.listdir(state)) == {"launch.pending", "worker.sock"},
                   "no active launch to check")
            p.need(p.read_review(root + "/launch.pending", hashlib.sha256(marker).hexdigest(),
                                 uid, gid, stack, edges) == marker, "invalid launch record")
            p.unchanged(edges)
            # A bind can retain a root's path, device and inode. Hold both
            # registered roles across this observation, not across restarts.
            mounts = (retained_mounts(stack, edges, review["roots"], uid)
                      if "mediaRegistrationSHA256" in draft else None)
            if action == "check-owner-status":
                mode = owner_status(stack, edges, app_fd, state, launch["binary"], app["path"],
                                    review["roots"]["target"]["path"], uid, gid)
                result = {"ownerStatus": mode}
            else:
                # A positive reply is a point-in-time report, not a login.
                p.need(worker.lifetime_request(state, "ready") == 0, "worker readiness unconfirmed")
                result = dict(draft, enabled=True, workerReportedReady=True)
            p.need(proposal(files, lock, pin) == draft, "approved inputs changed")
            if mounts is not None:
                p.need(retained_mounts(stack, edges, review["roots"], uid) == mounts,
                       "registered storage mounts changed during observation")
            p.unchanged(edges)
            p.need(lifecycle["lifecycle_mount"](p, app_fd, state), "unconfirmed lifecycle mount")
            return result
    return dict(draft, enabled=True, approvalSHA256=digest)


def cli(argv):
    parser = argparse.ArgumentParser(prog="installer-input-preflight.py setup",
                                     description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=ACTIONS)
    for option, help_text in (("files", "explicit manager-authorized absolute user-files directory"),
                              ("lock", "absolute path to reviewed Happy.lock.json"),
                              ("lock-sha256", "independently approved release lock SHA-256")):
        parser.add_argument("--" + option, required=True, action=p.StoreOnce, help=help_text)
    parser.add_argument("--offer-owner-retry", action="store_true",
                        help="enroll-owner only: offer one explicitly confirmed in-process retry")
    parser.add_argument("--tls-directory", action=p.StoreOnce, help="separate private first-install TLS pair")
    parser.add_argument("--ca-sha256", action=p.StoreOnce, help="reviewed management-ca.pem SHA-256")
    parser.add_argument("--tls-sha256", action=p.StoreOnce, help="reviewed management-tls.json SHA-256")
    parser.add_argument("--policy", action=p.StoreOnce, help="private external password policy for a fresh install")
    parser.add_argument("--policy-sha256", action=p.StoreOnce, help="independently reviewed policy SHA-256")
    parser.add_argument("--staged-policy-id", action=p.StoreOnce,
                        help="finish-staged-policy only: independently reviewed staged DEV:INO")
    parser.add_argument("--archive", action=p.StoreOnce, help="retained revocation directory name")
    parser.add_argument("--prior-review-sha256", action=p.StoreOnce,
                        help="independently retained reviewSHA256 from the original preview or revocation")
    parser.add_argument("--prior-approval-sha256", action=p.StoreOnce,
                        help="independently retained approval SHA-256 for explicit TLS recovery, finish-revoke or upgrade review")
    parser.add_argument("--new-review-sha256", dest="new_review", action=p.StoreOnce,
                        help="withdraw-upgrade-review only: retained check-upgrade reviewSHA256")
    parser.add_argument("--retained-pair", action="append", default=[],
                        help="finish-revoke or withdraw-upgrade-review: earlier complete "
                             "archive:reviewSHA256:approvalSHA256 (repeat per archive)")
    parser.add_argument("--state-id", action=p.StoreOnce, help="original interrupted setup DEV:INO")
    parser.add_argument("--preparation-sha256", action=p.StoreOnce, help="original interrupted setup digest")
    parser.add_argument("--upgrade-observation-sha256", action=p.StoreOnce,
                        help="original check-upgrade observation; stopped recorded readback only")
    args = parser.parse_args(argv)
    try:
        result = setup(args.action, args.files, args.lock, args.lock_sha256,
                       args.archive, args.prior_review_sha256, args.prior_approval_sha256,
                       args.state_id, args.preparation_sha256, args.retained_pair, args.new_review, args.policy, args.policy_sha256,
                       args.tls_directory, args.ca_sha256, args.tls_sha256, args.offer_owner_retry,
                       args.staged_policy_id, args.upgrade_observation_sha256)
    except OSError:
        parser.exit(1, "fnOS setup refused: check installed files and private record access.\n")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        if args.action in DIRECTORY_ACTIONS:
            parser.exit(1, f"fnOS setup refused: {exc}. Keep stopped; preserve existing directories.\n")
        parser.exit(1, f"fnOS setup refused: {exc}. Verify private records before retrying.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
