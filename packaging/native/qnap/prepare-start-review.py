#!/usr/bin/env python3
"""Render unapproved QNAP start records or stage an independently approved pair offline."""
import argparse
from contextlib import ExitStack
import ctypes
from datetime import datetime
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


def detached_candidates(args):
    # On the workstation the three target roles are labels, not places
    # to fetch observations, markers, or earlier approvals from.
    roles = (args.package, args.app, args.user_files)
    paths = [args.project_review, args.source_marker, args.observation]
    if args.kind == "actor":
        paths.append(args.owner_review)
    elif args.kind == "after-reboot":
        paths.extend((args.prior_owner, args.prior_actor))
    need(all(canonical(r) and r != "/" for r in roles)
         and all(canonical(str(p)) and p != Path("/") and all(not overlap(str(p), r) for r in roles)
                 for p in paths), "separate canonical review inputs required")

    # Do not resolve an alias into a target before rejecting it. Check all
    # names before reading any input bytes. As with the later pin checks,
    # keep the offline review directory quiescent throughout the command.
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    for path in paths:
        with ExitStack() as stack:
            parent = os.open("/", flags)
            stack.callback(os.close, parent)
            for name in path.parts[1:-1]:
                try:
                    parent = os.open(name, flags, dir_fd=parent)
                except NotADirectoryError:
                    raise ValueError("expected detached review directory") from None
                stack.callback(os.close, parent)
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "expected detached review file")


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


FOREGROUND = "happy-qnap-manual-foreground-v1"
NOTICE = "THIRD_PARTY_NOTICES.md"


def foreground_review(raw, pin):
    need(match(qdk["HASH"], pin) and 0 < len(raw) <= 16384 and qdk["digest"](raw) == pin,
         "foreground review digest differs")
    r = json.loads(raw, object_pairs_hook=qdk["unique"])
    need(type(r) is dict and set(r) == {"format", "revision", "tree", "qdkArch", "storage",
                                        "productRecordSHA256", "files"}
         and r["format"] == FOREGROUND and r["storage"] == qdk["STORAGE"]
         and all(match(qdk["GIT"], r[k]) for k in ("revision", "tree"))
         and type(r["qdkArch"]) is str and r["qdkArch"] in qdk["MACHINES"]
         and match(qdk["HASH"], r["productRecordSHA256"]) and type(r["files"]) is dict
         and set(r["files"]) == {"happy", qdk["ACTOR_HELPER"], NOTICE, "source.json"}
         and all(match(qdk["HASH"], item) for item in r["files"].values())
         and r["files"]["happy"] != r["files"][qdk["ACTOR_HELPER"]]
         and r["files"]["source.json"] == qdk["digest"](qdk["source_marker"](r)),
         "expected manual foreground review")
    return r


def check_foreground(package, project, pin, target, *, participants=frozenset()):
    # Offline content check, not actor admission, installation or a stop receipt.
    need(os.geteuid() != 0 and canonical(str(package)) and package != Path("/")
         and not overlap(str(project), str(package)), "separate manual review required")
    r = foreground_review(pinned(project, pin), pin)
    need(r["qdkArch"] == target, "different foreground target")
    limits = qdk["member_limits"](qdk["ACTOR_FORMAT"])
    binaries = {name:limits[name] for name in ("happy", qdk["ACTOR_HELPER"])}
    shared = {NOTICE:qdk["LIMITS"][NOTICE], "source.json":16384}

    def snapshot():
        rows = {}
        for directory, names, mode in ((package, ("bin", "share"), None),
                                        (package/"bin", binaries, 0o755), (package/"share", shared, 0o644)):
            st = directory.lstat()
            need(directory.resolve(strict=True) == directory and stat.S_ISDIR(st.st_mode)
                 and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid()
                 and {p.name for p in directory.iterdir()} == set(names), "unexpected foreground layout")
            rows[directory] = qdk["stamp"](st)
            if mode is not None:
                for name in names:
                    path = directory/name
                    st = path.lstat()
                    need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == mode
                         and st.st_nlink == 1 and st.st_uid == os.geteuid(), "unsafe foreground member")
                    rows[path] = qdk["stamp"](st)
        return rows

    before = snapshot()
    need(participants.isdisjoint(stamp[:2] for stamp in before.values()),
         "foreground kit aliases a review participant")
    files = qdk["directory_inputs"](package/"bin", binaries) | qdk["directory_inputs"](package/"share", shared)
    need({k:qdk["digest"](v) for k,v in files.items()} == r["files"], "foreground content differs")
    for name in binaries:
        qdk["validate_elf"](files[name], target)
    need(snapshot() == before and foreground_review(pinned(project, pin), pin) == r,
         "foreground changed during verification")


def project_review(args, raw):
    if args.project_kind == "foreground":
        return foreground_review(raw, args.project_review_sha256)
    return qdk["review_bytes"](raw, args.project_review_sha256)


def owner_candidate(args, project, marker, observed):
    expected = FOREGROUND if args.project_kind == "foreground" else qdk["ACTOR_FORMAT"]
    need(project["format"] == expected and project["revision"] == args.revision
         and project["tree"] == args.tree and project["qdkArch"] == args.qdk_arch,
         "expected the approved local-actor project, source and architecture")
    source = dict(revision=args.revision, tree=args.tree, sha256=project["files"]["happy"])
    need(marker == (json.dumps(source, sort_keys=True)+"\n").encode(),
         "package source marker differs from the reviewed project")
    obs = observation(args, observed)
    need(all(match(qdk["HASH"], pin) for pin in (args.policy_sha256, args.state_sha256, args.marker_sha256)),
         "expected three independently reviewed SHA-256 values")
    # Match owned-start's v2 withOwnerFiles check. Still require the supplied
    # independent pin; this compares the format, not a live installation.
    need(args.marker_sha256 == qdk["digest"](b"happy-identity-required-v1\n"),
         "expected the exact v1 identity-required marker digest")
    owner = wire(dict(format="happy-qnap-reviewed-start-v2", identity=obs, productSHA256=project["files"]["happy"],
                      policySHA256=args.policy_sha256, stateSHA256=args.state_sha256, markerSHA256=args.marker_sha256))
    need(len(owner) <= 16384, "review would exceed the owned-start limit")
    return obs, owner


def check_mounted_media_roots(obs):
    # Keep first enrollment and offline staging on the same evidence: a
    # different st_dev alone is not proof of a different mounted filesystem.
    app, files = obs["roots"][1:]
    need(app["Dev"] != files["Dev"] and app["FS"] != files["FS"],
         "mounted-media-v1 requires different devices and filesystem identifiers")


def check_first_enrollment(raw, obs, registration):
    # The operator pins the target application's registration independently.
    # Neither this transcript nor its plan ID grants a retry or a start.
    check_mounted_media_roots(obs)
    files = obs["roots"][2]
    lines = raw.split(b"\n")
    need(len(lines) == 3 and not lines[2], "expected the original two enrollment lines")
    first = json.loads(lines[0], object_pairs_hook=qdk["unique"])
    need(type(first) is dict and type(first.get("plan")) is dict, "expected an enrollment plan")
    plan = first["plan"]
    ident, expiry = plan.get("id"), plan.get("expires")
    need(match(r"[a-f0-9]{48}", ident) and
         match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,8}[1-9])?"
               r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", expiry), "incorrect plan identity")
    datetime.fromisoformat(expiry)  # completed plan, not an outstanding request
    expected = dict(id=ident, operation="files.folders.enroll", expires=expiry,
                    mediaRoot=files["Path"], mediaProfile="mounted-media-v1")
    notice = "Create a new empty, separate folder library. Existing files will not be migrated or changed."
    need(raw == wire(dict(plan=expected, notice=notice)) +
         wire(dict(status="enrolled", registrationSHA256=registration)),
         "missing or different mounted-media enrollment result")


def handoff(args):
    """Copy just the two preapproved records. Never replace a previous generation."""
    checking = args.kind == "check-handoff"
    if checking:
        output = args.pair
        args.owner_review = output/"owner.json"
        args.actor_review = output/"actor.json"
    else:
        output = args.output
    roles = (args.package, args.app, args.user_files)
    keys = ("project_review", "source_marker", "observation", "owner_review", "actor_review")
    if any(v is not None for v in (args.first_enrollment, args.first_enrollment_sha256, args.registration_sha256)):
        need(args.first_enrollment is not None and match(qdk["HASH"], args.first_enrollment_sha256)
             and match(qdk["HASH"], args.registration_sha256), "supply both enrollment approvals and transcript")
        keys += ("first_enrollment",)
    paths = [getattr(args, k) for k in keys] + [output]
    kit = args.foreground_directory if checking else None
    if kit is not None:
        need(args.project_kind == "foreground" and canonical(kit) and kit != "/"
             and all(not overlap(str(p), kit) for p in paths),
             "use a separate foreground directory and detached review inputs")
        paths.append(Path(kit))
    # Reject role overlap before opening or resolving even the first path.
    need(sys.platform == "linux" and all(canonical(r) and r != "/" for r in roles)
         and all(canonical(str(p)) and p != Path("/") and all(not overlap(str(p), r) for r in roles)
                 for p in paths), "separate canonical Linux workstation locations required")
    def private(st, mode):
        need((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (os.geteuid(), os.getegid(), mode),
             "private workstation ownership required")

    with ExitStack() as stack:
        def hold(name, flags, parent=None):
            fd = os.open(name, flags | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        # No path-based reopening through a changed ancestor. Pin each
        # directory and check its name against that descriptor on both sides.
        dirs = {Path("/"):hold("/", os.O_PATH | os.O_DIRECTORY)}
        def directory(path):
            current = Path("/")
            for part in path.parts[1:]:
                parent = dirs[current]
                current /= part
                if current not in dirs:
                    try:
                        dirs[current] = hold(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, parent)
                    except NotADirectoryError:
                        raise ValueError("expected canonical workstation directory") from None
            return dirs[current]

        raw, sources = {}, {}
        for key in keys:
            path, pin = getattr(args, key), getattr(args, key+"_sha256")
            parent = directory(path.parent)
            handle = hold(path.name, os.O_PATH | os.O_NOFOLLOW, parent)
            info = os.fstat(handle)
            limit = 65536 if key == "project_review" else 16384
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o022
                 and 0 < info.st_size <= limit and match(qdk["HASH"], pin), "invalid workstation source")
            if key in ("owner_review", "actor_review", "first_enrollment"):
                private(info, 0o600)
            fd = hold(f"/proc/self/fd/{handle}", os.O_RDONLY | os.O_NONBLOCK)
            data = os.pread(fd, info.st_size+1, 0)
            need(len(data) == info.st_size and qdk["digest"](data) == pin, "approval input differs")
            sources[key] = path, fd, qdk["stamp"](info)
            raw[key] = data

        def current_sources():
            for key, (path, fd, stamp) in sources.items():
                need(qdk["stamp"](os.fstat(fd)) == stamp
                     and os.pread(fd, len(raw[key])+1, 0) == raw[key]
                     and qdk["stamp"](os.stat(path.name, dir_fd=dirs[path.parent], follow_symlinks=False))
                     == stamp == qdk["stamp"](os.fstat(fd)), "review source changed")
            for path, fd in dirs.items():
                if path != Path("/"):
                    need(os.path.samestat(os.stat(path.name, dir_fd=dirs[path.parent], follow_symlinks=False),
                                          os.fstat(fd)), "workstation directory changed")

        project = project_review(args, raw["project_review"])
        obs, owner = owner_candidate(args, project, raw["source_marker"], raw["observation"])
        if "first_enrollment" in raw:
            check_first_enrollment(raw["first_enrollment"], obs, args.registration_sha256)
        actor = actor_record(obs, args.owner_review_sha256)
        need(raw["owner_review"] == owner and raw["actor_review"] == actor, "approved records differ")
        files = {"owner.json":owner, "actor.json":actor}
        parent = hold(".", os.O_RDONLY | os.O_DIRECTORY, directory(output.parent))
        private(os.fstat(parent), 0o700)
        if checking:
            stage = hold(".", os.O_RDONLY | os.O_DIRECTORY, directory(output))
            original = qdk["stamp"](os.fstat(stage))
            private(os.fstat(stage), 0o700)
            need(set(os.listdir(stage)) == set(files), "expected only the two received records")
            if kit is not None:
                # The same independently approved project binds both the
                # detached evidence above and the directory we actually got.
                # Do not follow or inspect any of the observation's live roots.
                occupied = {stamp[:2] for _, _, stamp in sources.values()}
                occupied.update(qdk["stamp"](os.fstat(fd))[:2] for fd in dirs.values())
                held = directory(Path(kit))
                prior = qdk["stamp"](os.fstat(held))
                check_foreground(Path(kit), args.project_review, args.project_review_sha256,
                                 args.qdk_arch, participants=occupied)
                need(qdk["stamp"](os.fstat(held)) == prior, "received foreground directory changed")
            current_sources()
            private(os.fstat(parent), 0o700)
            need(qdk["stamp"](os.fstat(stage)) == original ==
                 qdk["stamp"](os.stat(output.name, dir_fd=parent, follow_symlinks=False)),
                 "received directory changed")
            return

        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        need(rename is not None, "atomic no-replace handoff required")
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int

        current_sources()
        try:
            os.stat(output.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("new destination required")
        pending = ".pending-" + secrets.token_hex(16)
        need(all(not overlap(str(output.parent/pending), r) for r in roles), "pending directory overlaps role")
        os.mkdir(pending, 0o700, dir_fd=parent)
        stage = hold(pending, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, parent)
        private(os.fstat(stage), 0o700)
        stamps = {}
        for name, data in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage)
            with os.fdopen(fd, "wb") as f:
                need(f.write(data) == len(data), "incomplete handoff")
                f.flush()
                os.fsync(fd)
                private(os.fstat(fd), 0o600)
                stamps[name] = qdk["stamp"](os.fstat(fd))
        os.fsync(stage)

        def check(label):
            for name, data in files.items():
                need(qdk["read_regular"](name, stage, 16384) == data and
                     qdk["stamp"](os.stat(name, dir_fd=stage, follow_symlinks=False)) == stamps[name],
                     "review or private copy changed")
            private(os.fstat(parent), 0o700)
            private(os.fstat(stage), 0o700)
            need(set(os.listdir(stage)) == set(files)
                 and os.path.samestat(os.stat(label, dir_fd=parent, follow_symlinks=False), os.fstat(stage)),
                 "handoff directory changed")
            current_sources()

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
    check = commands.add_parser("check-foreground", allow_abbrev=False)
    for name in ("package", "project-review"):
        check.add_argument("--"+name, required=True, type=Path, action=Once)
    for name in ("project-review-sha256", "qdk-arch"):
        check.add_argument("--"+name, required=True, action=Once)
    for command, extra in (("owner", ()), ("actor", ("owner-review",)),
                           ("after-reboot", ("prior-owner", "prior-actor")),
                           ("check-handoff", ()),
                           ("handoff", ("owner-review", "actor-review")),
                           ("stage-media", ("owner-review", "actor-review"))):
        sub = commands.add_parser(command, allow_abbrev=False)
        if command == "stage-media":
            sub.set_defaults(project_kind=None)
        else:
            sub.add_argument("--project-kind", choices=("qdk", "foreground"), action=Once)
        if command == "stage-media":
            for name in ("registration-sha256", "media-sha256", "approved-manifest-sha256"):
                sub.add_argument("--"+name, action=Once)
            for name in ("copy", "reader", "reader-sha256", "private-parent", "private-parent-id"):
                sub.add_argument("--"+name, required=True, action=Once)
        if command == "check-handoff":
            sub.add_argument("--pair", required=True, type=Path, action=Once)
            sub.add_argument("--foreground-directory", action=Once,
                             help="also check the separate received manual Happy directory against the same review")
            for pin in ("--owner-review-sha256", "--actor-review-sha256"):
                sub.add_argument(pin, required=True, action=Once)
        if command == "handoff":
            sub.add_argument("--output", required=True, type=Path, action=Once)
        if command in ("handoff", "check-handoff"):
            sub.add_argument("--first-enrollment", type=Path, action=Once,
                             help="require a new mounted library; supply both SHA-256 approvals")
            sub.add_argument("--first-enrollment-sha256", action=Once)
            sub.add_argument("--registration-sha256", action=Once)
        for name in ("observation", "project-review", "source-marker") + extra:
            sub.add_argument("--"+name, required=True, type=Path, action=Once)
            sub.add_argument("--"+name+"-sha256", required=True, action=Once)
        for name in ("uid", "gid", "package", "app", "user-files", "revision", "tree", "qdk-arch",
                     "policy-sha256", "state-sha256", "marker-sha256"):
            sub.add_argument("--"+name, required=True, action=Once)
    args = parser.parse_args(argv)
    if args.kind == "check-foreground":
        return check_foreground(args.package, args.project_review, args.project_review_sha256, args.qdk_arch)
    if args.kind in ("handoff", "check-handoff"):
        return handoff(args)
    if args.kind in ("owner", "actor", "after-reboot"):
        detached_candidates(args)
    if args.kind == "stage-media":
        need((args.registration_sha256 is None) == (args.media_sha256 is None)
             == (args.approved_manifest_sha256 is not None),
             "supply both copy digests or a separately approved manifest, never a mixture")
        tool = runpy.run_path(str(Path(__file__).resolve().parents[3]/"scripts/stage-native-folder-copy.py"))
        snapshot = offline_inputs(args, tool)
        before = snapshot()
    path = args.project_review
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical project review required")
    if args.project_kind == "foreground":
        project = foreground_review(pinned(path, args.project_review_sha256), args.project_review_sha256)
    else:
        project = qdk["review"](path, args.project_review_sha256)
    obs, owner = owner_candidate(args, project, pinned(args.source_marker, args.source_marker_sha256),
                                 pinned(args.observation, args.observation_sha256))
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
        check_mounted_media_roots(obs)
        return stage_media(args, actor, project["files"]["happy"], tool, snapshot, before)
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
