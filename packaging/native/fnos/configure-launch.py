"""Prepare, explicitly approve, or verify an installed fnOS launch configuration."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat

lifecycle = runpy.run_path(str(Path(__file__).with_name("happy-fnos-lifecycle.py")))
p = lifecycle["load"]("installer-input-preflight")
worker = lifecycle["load"]("owned-worker")
REVIEW = "launch-review.json"
APPROVAL = "launch-approval.json"


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def release(lock, pin, uid):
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
    product = data["members"]["app/bin/happy"]
    p.need(product["mode"] == 0o755 and type(product["bytes"]) is int
           and 64 <= product["bytes"] <= p.ELF_MAX_BYTES
           and re.fullmatch("[0-9a-f]{64}", product["sha256"]), "invalid Happy executable pin")
    return data["version"], data["sourceCommit"], product["sha256"], product["bytes"]


def proposal(files, lock, pin):
    env = os.environ
    uid, gid = p.actor()
    lifecycle["verify_package_labels"](env, uid, gid)
    version, commit, digest, size = release(lock, pin, uid)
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
        raw = encode(review)
        review_pin = hashlib.sha256(raw).hexdigest()
        p.check_preview(raw, env, (digest, size, "x86_64"))
        p.unchanged(edges)
    return {"enabled": False, "version": version, "sourceCommit": commit,
            "lockSHA256": pin, "review": review, "reviewSHA256": review_pin,
            "payloadSHA256": digest, "payloadBytes": size}


def confirm(draft):
    # Never accept a piped yes, an environment variable or a silent default.
    code = "APPROVE Happy " + hashlib.sha256(encode(draft)).hexdigest()[:10]
    with open("/dev/tty", "r+b", buffering=0) as tty:
        p.need(tty.isatty(), "interactive review required")
        prompt = (json.dumps(draft, sort_keys=True, indent=2) +
                  "\nVerify the installed release, actor and storage grant independently.\n"
                  "Enable this exact configuration for future starts? Happy will not start now.\n"
                  "Type " + code + " to approve, or press Enter to cancel: ").encode("ascii")
        p.need(tty.write(prompt) == len(prompt), "incomplete review display")
        return tty.readline(128) == (code + "\n").encode("ascii")


def write_new(directory, name, data):
    # No replacement of an existing record, including a dangling symlink.
    # A new record is not admissible while it has two links.
    tmp = ".happy-setup-" + secrets.token_hex(16)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(fd, 0o600)
            f.write(data)
            f.flush()
            os.fsync(fd)
        os.link(tmp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    finally:
        os.unlink(tmp, dir_fd=directory)
    os.fsync(directory)


def setup(action, files, lock, pin):
    p.need(action in ("preview", "approve", "verify"), "unknown setup command")
    draft = proposal(files, lock, pin)
    if action == "preview":
        return draft
    if action == "approve":
        p.need(confirm(draft), "approval cancelled")
        p.need(proposal(files, lock, pin) == draft, "reviewed inputs changed; review again")
    review = draft["review"]
    uid, gid = p.actor()
    p.need((uid, gid) == (review["uid"], review["gid"]), "actor changed")
    cfg = review["roots"]["etc"]
    approved = {k: draft[k] for k in ("reviewSHA256", "payloadSHA256", "payloadBytes")}
    approved["enabled"] = True
    payload = (approved["payloadSHA256"], approved["payloadBytes"], "x86_64")
    with ExitStack() as stack:
        edges = []
        fd = p.held_path(stack, p.components(cfg["path"]), uid, edges)
        lifecycle["private_dir"](fd, uid, gid)
        st = os.fstat(fd)
        p.need((st.st_dev, st.st_ino) == (cfg["dev"], cfg["ino"]), "configuration root changed")
        if action == "approve":
            app = review["roots"]["app"]
            state = p.held_path(stack, p.components(app["path"]) + ("happy-lifecycle",), uid, edges)
            lifecycle["private_dir"](state, uid, gid)
            p.need(worker.confirmed_stopped(state), "a confirmed stopped package is required")
            p.unchanged(edges)
            existing = os.listdir(fd)
            p.need(APPROVAL not in existing, "existing approval will not be replaced")
            if REVIEW not in existing:
                write_new(fd, REVIEW, encode(review))
            # An interrupted first write is resumable only if the private
            # review still matches every approved byte and live directory.
            p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
            p.need(worker.confirmed_stopped(state), "package status changed")
            write_new(fd, APPROVAL, encode(approved))
        # Use the same readers as cmd/main, not a separate looser parser.
        p.need(lifecycle["approval"](fd, p, uid, gid) == approved, "approval readback mismatch")
        p.run(cfg["path"] + "/" + REVIEW, approved["reviewSHA256"], os.environ, payload)
    return dict(draft, enabled=True)


def cli(argv):
    parser = argparse.ArgumentParser(prog="installer-input-preflight.py setup",
                                     description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("preview", "approve", "verify"))
    for option, help_text in (("files", "explicit manager-authorized absolute user-files directory"),
                              ("lock", "absolute path to reviewed Happy.lock.json"),
                              ("lock-sha256", "independently approved release lock SHA-256")):
        parser.add_argument("--" + option, required=True, action=p.StoreOnce, help=help_text)
    args = parser.parse_args(argv)
    try:
        result = setup(args.action, args.files, args.lock, args.lock_sha256)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        parser.exit(1, f"fnOS setup refused: {exc}. Verify private records before retrying.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
