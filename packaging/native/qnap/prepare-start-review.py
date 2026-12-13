#!/usr/bin/env python3
"""Render unapproved QNAP start records or stage an independently approved pair offline."""
import argparse
from contextlib import ExitStack
import ctypes
import os
import secrets
import stat
import subprocess
import json
from pathlib import Path, PurePosixPath
import runpy
import sys

qdk = runpy.run_path(str(Path(__file__).with_name("prepare-qdk-project.py")))
need, match = qdk["need"], qdk["match"]


def wire(value):
    # Go encoding/json compact UTF-8 with HTML escaping and one LF.
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for char in "<>&\u2028\u2029":
        text = text.replace(char, "\\u%04x" % ord(char))
    return (text+"\n").encode()


def pinned(path, sha):
    need(path.is_absolute() and path.resolve(strict=True) == path and match(qdk["HASH"], sha),
         "canonical input and independent SHA-256 required")
    raw = qdk["read_regular"](path, None, 16384)
    need(qdk["digest"](raw) == sha, "input differs from reviewed digest")
    return raw


def canonical(value):
    return (type(value) is str and value.startswith("/") and not value.startswith("//")
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts
            and all(ord(c) >= 32 and ord(c) != 127 for c in value))


def overlap(a, b):
    x, y = PurePosixPath(a), PurePosixPath(b)
    return x.is_relative_to(y) or y.is_relative_to(x)


def observation(args, raw):
    obs = json.loads(raw, object_pairs_hook=qdk["unique"])
    need(type(obs) is dict and list(obs) == ["format", "uid", "gid", "boot", "roots"]
         and obs["format"] == "happy-qnap-start-roots-v2"
         and match(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", obs["boot"])
         and type(obs["roots"]) is list and len(obs["roots"]) == 3 and wire(obs) == raw,
         "expected exact production --observe output")
    for name in ("uid", "gid"):
        need(type(obs[name]) is int and 0 < obs[name] < 2**32-1 and str(obs[name]) == getattr(args, name),
             "non-root package identity differs")
    fields = ["Path", "ID", "FS", "Basis", "FSType", "Dev", "Ino", "Writable", "Exact"]
    for i, path in enumerate((args.package, args.app, args.user_files)):
        root = obs["roots"][i]
        need(type(root) is dict and list(root) == fields and root["Path"] == path
             and canonical(path) and path != "/" and canonical(root["Basis"])
             and all(type(root[k]) is int and 0 < root[k] < 2**64 for k in ("ID", "Dev", "Ino"))
             and match(r"[0-9]+:[0-9]+", root["FS"]) and root["FSType"] in ("ext4", "xfs", "btrfs", "zfs")
             and all(type(root[k]) is bool and (not i or root[k]) for k in ("Writable", "Exact")),
             "expected exact package role and two writable durable mounts")
        for other in obs["roots"][:i]:
            need(root["ID"] != other["ID"] and not overlap(path, other["Path"])
                 and (root["FS"] != other["FS"] or not overlap(root["Basis"], other["Basis"]))
                 and (root["Dev"], root["Ino"]) != (other["Dev"], other["Ino"]),
                 "overlapping role identities")
    return obs


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("supply each input exactly once")
        setattr(namespace, self.dest, value)


def actor_record(obs, owner_pin):
    return wire(dict(format="happy-qnap-package-actor-v1", uid=obs["uid"], gid=obs["gid"],
                     reviewSHA256=owner_pin))


def check_reboot(args, obs, candidate):
    raw = pinned(args.prior_owner, args.prior_owner_sha256)
    old = json.loads(raw, object_pairs_hook=qdk["unique"])
    need(type(old) is dict and "identity" in old and wire(old) == raw,
         "expected exact prior owner review")
    before = observation(args, wire(old["identity"]))
    need(before["boot"] != obs["boot"], "expected a different boot")
    need(pinned(args.prior_actor, args.prior_actor_sha256) == actor_record(before, args.prior_owner_sha256),
         "prior actor does not identify this prior owner review")
    # Recreate the only allowed change from the two reviewed inputs.
    # Do not replace whole roots: even device and inode changes need a full review.
    before["boot"] = obs["boot"]
    for prior, current in zip(before["roots"], obs["roots"]):
        prior["ID"] = current["ID"]
    old["identity"] = before
    need(wire(old) == candidate, "deployment changed; perform a new full review")


def handoff(args, owner, actor):
    """Copy just the two preapproved records. Never replace a previous generation."""
    output = args.output
    need(sys.platform == "linux" and canonical(str(output)) and output != Path("/")
         and all(not overlap(str(output), path) for path in (args.package, args.app, args.user_files)),
         "separate canonical Linux workstation destination required")
    need(pinned(args.actor_review, args.actor_review_sha256) == actor,
         "approved actor does not identify this exact owner review")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "atomic no-replace handoff required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int

    def private(st, mode):
        need((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (os.geteuid(), os.getegid(), mode),
             "private workstation ownership required")

    files = {"owner.json": (args.owner_review, owner), "actor.json": (args.actor_review, actor)}
    sources = {}
    for source, data in files.values():
        info = source.lstat()
        private(info, 0o600)
        sources[source] = qdk["stamp"](info)
        need(qdk["read_regular"](source, None, 16384) == data, "review changed")
    base = output.parent
    need(base.resolve(strict=True) == base and not os.path.lexists(output), "new destination required")
    with ExitStack() as stack:
        def directory(name, parent=None):
            fd = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            private(os.fstat(fd), 0o700)
            return fd

        parent = directory(base)
        pending = ".pending-" + secrets.token_hex(16)
        os.mkdir(pending, 0o700, dir_fd=parent)
        stage = directory(pending, parent)
        stamps = {}
        for name, (_, data) in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage)
            with os.fdopen(fd, "wb") as f:
                need(f.write(data) == len(data), "incomplete handoff")
                f.flush()
                os.fsync(fd)
                private(os.fstat(fd), 0o600)
                stamps[name] = qdk["stamp"](os.fstat(fd))
        os.fsync(stage)

        def check(label):
            for name, (source, data) in files.items():
                need(qdk["read_regular"](name, stage, 16384) == data and
                     qdk["stamp"](os.stat(name, dir_fd=stage, follow_symlinks=False)) == stamps[name]
                     and source.resolve(strict=True) == source and qdk["stamp"](source.lstat()) == sources[source],
                     "review or private copy changed")
            private(os.fstat(parent), 0o700)
            private(os.fstat(stage), 0o700)
            need(set(os.listdir(stage)) == set(files) and base.resolve(strict=True) == base
                 and os.path.samestat(base.lstat(), os.fstat(parent))
                 and os.path.samestat(os.stat(label, dir_fd=parent, follow_symlinks=False), os.fstat(stage)),
                 "handoff directory changed")

        check(pending)
        if rename(parent, os.fsencode(pending), parent, os.fsencode(output.name), 1):
            raise OSError(ctypes.get_errno(), "handoff refused")
        os.fsync(parent)
        check(output.name)


def offline_inputs(args, tool):
    """Take names and stamps, never dereference the observed installation paths."""
    roles = (args.package, args.app, args.user_files)
    pair = args.owner_review.parent
    copy, destination = Path(args.copy), Path(args.private_parent)
    reviews = (args.owner_review, args.actor_review, args.observation, args.project_review, args.source_marker)
    need(sys.platform == "linux" and os.geteuid() != 0 and args.owner_review == pair/"owner.json"
         and args.actor_review == pair/"actor.json", "expected private approved pair")
    for name in (*map(str, reviews), args.copy, args.reader, args.private_parent):
        need(canonical(name) and name != "/" and all(not overlap(name, role) for role in roles),
             "use independent offline locations")
    for directory in (pair, copy, destination):
        need(all(not overlap(str(directory), str(path))
                 for path in (*reviews[2:], Path(args.reader), pair, copy, destination) if path != directory),
             "separate offline locations required")
    need(len({pair, copy, destination}) == 3, "distinct directories required")

    def snapshot(*, media=False):
        result = {}
        def observe(path, directory=False):
            with tool["verify"].open_parent("/", path.parts[1:-1]) as fd:
                info = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
                need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
                     and info.st_nlink == 1, "not an independent offline input")
                result[path] = qdk["stamp"](info)
                return info

        for item in (pair, *reviews):
            info = observe(item, item == pair)
            if item in (pair, *reviews[:2]):
                need((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
                     (os.geteuid(), os.getegid(), 0o700 if item == pair else 0o600),
                     "private approved records required")
        need(set(pair.iterdir()) == set(reviews[:2]), "unexpected approval directory")
        if media:
            observe(copy, True)
            members = {copy/"file-folders-enrolled-v1.json", copy/"media.tgz"}
            need(set(copy.iterdir()) == members, "expected isolated media files")
            for item in (*members, Path(args.reader)):
                observe(item)
        return result

    return snapshot


def stage_media(args, actor, product, tool, snapshot, before):
    need(pinned(args.actor_review, args.actor_review_sha256) == actor and product == args.reader_sha256,
         "expected approved actor and matching approved product reader")
    need(snapshot() == before, "review inputs changed")
    inputs = snapshot(media=True)
    need(all(inputs[k] == v for k,v in before.items()), "review inputs changed")

    def current():
        need(snapshot(media=True) == inputs, "offline inputs changed")

    current()
    args.original_media_root = args.user_files
    if args.approved_manifest_sha256 is None:
        result = tool["stage"](args, before_publish=current)
    else:
        approved = tool["copy"].read_manifest(args)
        current()
        result = tool["stage"](args, before_publish=current, manifest=approved)
    current()
    # Read the published directory through the existing catalog verifier too.
    args.staged_media = str(Path(args.private_parent)/tool["FINAL"])
    need(tool["copy"].check(args) == dict(status="staged_media_matches_copy", files=result["files"],
                                          bytes=result["bytes"]), "published media differs")
    current()
    return wire(result)


def render(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="kind", required=True)
    for command, extra in (("owner", ()), ("actor", ("owner-review",)),
                           ("after-reboot", ("prior-owner", "prior-actor")),
                           ("handoff", ("owner-review", "actor-review")),
                           ("stage-media", ("owner-review", "actor-review"))):
        sub = commands.add_parser(command, allow_abbrev=False)
        if command == "stage-media":
            for name in ("registration-sha256", "media-sha256", "approved-manifest-sha256"):
                sub.add_argument("--"+name, action=Once)
            for name in ("copy", "reader", "reader-sha256", "private-parent", "private-parent-id"):
                sub.add_argument("--"+name, required=True, action=Once)
        if command == "handoff":
            sub.add_argument("--output", required=True, type=Path, action=Once)
        for name in ("observation", "project-review", "source-marker") + extra:
            sub.add_argument("--"+name, required=True, type=Path, action=Once)
            sub.add_argument("--"+name+"-sha256", required=True, action=Once)
        for name in ("uid", "gid", "package", "app", "user-files", "revision", "tree", "qdk-arch",
                     "policy-sha256", "state-sha256", "marker-sha256"):
            sub.add_argument("--"+name, required=True, action=Once)
    args = parser.parse_args(argv)
    if args.kind == "stage-media":
        need((args.registration_sha256 is None) == (args.media_sha256 is None)
             == (args.approved_manifest_sha256 is not None),
             "supply both copy digests or a separately approved manifest, never a mixture")
        tool = runpy.run_path(str(Path(__file__).resolve().parents[3]/"scripts/stage-native-folder-copy.py"))
        snapshot = offline_inputs(args, tool)
        before = snapshot()
    path = args.project_review
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical project review required")
    project = qdk["review"](path, args.project_review_sha256)
    need(project["format"] == qdk["ACTOR_FORMAT"] and project["revision"] == args.revision
         and project["tree"] == args.tree and project["qdkArch"] == args.qdk_arch,
         "expected the approved local-actor project, source and architecture")
    source = dict(revision=args.revision, tree=args.tree, sha256=project["files"]["happy"])
    need(pinned(args.source_marker, args.source_marker_sha256) == (json.dumps(source, sort_keys=True)+"\n").encode(),
         "package source marker differs from the reviewed project")
    obs = observation(args, pinned(args.observation, args.observation_sha256))
    need(all(match(qdk["HASH"], pin) for pin in (args.policy_sha256, args.state_sha256, args.marker_sha256)),
         "expected three independently reviewed SHA-256 values")
    # Match owned-start's v2 withOwnerFiles check. Still require the supplied
    # independent pin; this compares the format, not a live installation.
    need(args.marker_sha256 == qdk["digest"](b"happy-identity-required-v1\n"),
         "expected the exact v1 identity-required marker digest")
    owner = wire(dict(format="happy-qnap-reviewed-start-v2", identity=obs, productSHA256=project["files"]["happy"],
                      policySHA256=args.policy_sha256, stateSHA256=args.state_sha256, markerSHA256=args.marker_sha256))
    need(len(owner) <= 16384, "review would exceed the owned-start limit")
    if args.kind == "after-reboot":
        check_reboot(args, obs, owner)
        return owner
    if args.kind == "owner":
        return owner
    need(pinned(args.owner_review, args.owner_review_sha256) == owner,
         "approved owner review differs from these exact inputs")
    actor = actor_record(obs, args.owner_review_sha256)
    if args.kind == "stage-media":
        # This copy route accepts only mounted-media-v1. Ordinary legacy
        # reviews can still describe disjoint mounts of the same filesystem.
        need(obs["roots"][1]["Dev"] != obs["roots"][2]["Dev"],
             "mounted-media-v1 requires app and user files on different devices")
        return stage_media(args, actor, project["files"]["happy"], tool, snapshot, before)
    if args.kind == "handoff":
        return handoff(args, owner, actor)
    return actor


if __name__ == "__main__":
    try:
        record = render(sys.argv[1:])
        if record is None:  # Handoff never prints credentials or inferred approval pins.
            raise SystemExit(0)
        if sys.stdout.buffer.write(record) != len(record):
            raise OSError("short output")
        sys.stdout.buffer.flush()
    except (OSError, ValueError, RecursionError, RuntimeError, IndexError, KeyError, TypeError,
            AttributeError, subprocess.SubprocessError):
        raise SystemExit("QNAP candidate refused or output incomplete; do not use the result.") from None
