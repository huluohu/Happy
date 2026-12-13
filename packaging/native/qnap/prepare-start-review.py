#!/usr/bin/env python3
"""Render one unapproved QNAP owner or actor candidate to stdout, offline."""
import argparse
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


def render(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="kind", required=True)
    for command, extra in (("owner", ()), ("actor", ("owner-review",)),
                           ("after-reboot", ("prior-owner", "prior-actor"))):
        sub = commands.add_parser(command, allow_abbrev=False)
        for name in ("observation", "project-review", "source-marker") + extra:
            sub.add_argument("--"+name, required=True, type=Path, action=Once)
            sub.add_argument("--"+name+"-sha256", required=True, action=Once)
        for name in ("uid", "gid", "package", "app", "user-files", "revision", "tree", "qdk-arch",
                     "policy-sha256", "state-sha256", "marker-sha256"):
            sub.add_argument("--"+name, required=True, action=Once)
    args = parser.parse_args(argv)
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
    return actor_record(obs, args.owner_review_sha256)


if __name__ == "__main__":
    try:
        record = render(sys.argv[1:])
        if sys.stdout.buffer.write(record) != len(record):
            raise OSError("short output")
        sys.stdout.buffer.flush()
    except (OSError, ValueError, RecursionError, RuntimeError):
        raise SystemExit("QNAP candidate refused or output incomplete; do not use the result.") from None
