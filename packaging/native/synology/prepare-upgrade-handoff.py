#!/usr/bin/env python3
"""Offline review station: copy one exact unsigned SPK to a new private handoff.

Supply separately approved old and new Happy review and archive hashes, the
private V2 receipt copy with its independent digest and original registration
digest, and the private one-line stdout of compare-v2. Get the installed
version, exact DSM architecture label and DSM version from the operator.
Use the numeric DSM version, e.g. 7.2-72806, 7.2.2-72806 or
"7.2.2-72806 Update 3". The update suffix never increases the build.
Optional --retain-prior DIR: save prior.spk and review.json in a new directory
under a separate private 0700 parent before releasing the new SPK. The new
SPK destination also needs an owned private 0700 parent. Keep both original
review and SPK approvals separately. A later failure can leave the
retained directory, a .happy-prior-* directory or private .happy-spk-* files.
Preserve these and check both original hashes;
never treat it as a data backup, downgrade approval or completed install.
With --retain-prior, add --retain-backup-tool-sha256 PIN to keep the exact
old backup-pair.py (0644) for offline checkpoint inspection or return only.
Approve its SHA-256 independently before handoff. It is never run here.
Keep the original checkpoint approvals. No live restore or owner change.
These statements are not device attestations. Never provide application or
media archives. Does not install, sign, contact DSM or establish compatibility.
"""
import argparse
from contextlib import contextmanager, ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import tarfile
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("stage", HERE/"prepare-stage.py")
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
spk = stage.SPK
need = spk.need
backup = runpy.run_path(str(HERE/"backup-pair.py"))
parts = runpy.run_path(str(HERE/"lifecycle.py"))["version_parts"]


def private(path, limit):
    need(path.is_absolute() and path.resolve(strict=True) == path
         and path.lstat().st_uid == os.geteuid(), "private copy required")
    return spk.regular_at(path, None, limit, 0o600)


def compare(args, binary):
    pin = args.receipt_sha256
    need(spk.valid(spk.DIGEST, pin) and spk.valid(spk.DIGEST, args.registration_sha256)
         and private(args.comparison, 128) == ("matched-v2 "+pin+"\n").encode(), "expected compare-v2 record")
    raw = private(args.receipt, 24 << 10)
    need(spk.pinned(raw) == pin, "receipt differs")
    r = json.loads(raw, object_pairs_hook=spk.object_pairs)
    roles = {"app", "media"}
    need(type(r) is dict and set(r) == {"format","binary","registration","observation","archives","members"}
         and backup["canonical"](r) == raw and r["format"] == backup["V2"]
         and r["binary"] == binary and r["registration"] == args.registration_sha256
         and spk.valid(spk.DIGEST, r["observation"])
         and all(type(r[k]) is dict and set(r[k]) == roles for k in ("archives","members"))
         and all(spk.valid(spk.DIGEST, x) for x in r["archives"].values()), "wrong receipt scope")
    # Only the bounded inventory is present; no attempt to open either archive.
    app, media = r["members"]["app"], r["members"]["media"]
    index = backup["INDEX"]
    need(type(app) is dict and set(app) == set(backup["APP"])
         and type(media) is dict and index in media and 1 <= len(media) <= 65
         and all(n == index or re.fullmatch("b-[a-f0-9]{32}", n) for n in media), "wrong roles")
    for entries in (app, media):
        for name, item in entries.items():
            limit = backup["APP"][name] if entries is app else (2 << 20 if name == index else 32 << 20)
            need(type(item) is dict and set(item) == {"mode","size","sha256"}
                 and type(item["mode"]) is int and item["mode"] == 0o600
                 and type(item["size"]) is int and 0 <= item["size"] <= limit
                 and (item["size"] or (entries is media and name != index))
                 and spk.valid(spk.DIGEST, item["sha256"]), "invalid inventory")
    marker = b"happy-identity-required-v1\n"
    need(app[backup["REG"]]["sha256"] == args.registration_sha256
         and app[backup["MARKER"]] == dict(mode=0o600, size=len(marker), sha256=spk.pinned(marker)),
         "unexpected registration or marker")


def reported_dsm(value):
    # Release labels may include a micro version and update suffix. DSM
    # INFO os_min_ver deliberately only uses major.minor-build.
    match = re.fullmatch(r"(7\.[0-9]{1,2})(\.[0-9]{1,10})?-([0-9]{5,10})(?: Update ([1-9][0-9]{0,9}))?", value)
    need(match and int(match[4] or "0") <= 2**31-1, "unsupported DSM version label")
    major_minor, micro, build, _ = match.groups()
    feature, serial = parts(major_minor+(micro or "")+"-"+build)
    return major_minor+"-"+build, feature, serial


def package(specification, args, *, backup_pin=None):
    review, pin, archive, expected = specification
    for path in (Path(review), Path(archive)):
        need(path.is_absolute() and path.resolve(strict=True) == path, "canonical paths required")
    r = spk.review_input(review, pin)
    label, feature, serial = reported_dsm(args.dsm_version)
    need(r["dsmArch"] == args.dsm_arch
         and spk.META.identifiers("Happy", r["version"], r["dsmArch"], label),
         "unmatched DSM target")
    required, floor = parts(r["minimumDSM"])
    need(feature >= required and serial >= floor >= 40314, "unsupported target floor")
    content = spk.read_retained(Path(archive), expected, args.dsm_arch, r)
    spk.validate_stage(content, r)
    # A complete manual roster is still an independent review. If even one
    # hook uses Happy's generated wrapper, check all seven against this
    # package's own INFO and product, including the older versionless form.
    generated = b'#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\nexec /usr/bin/python3 -IBS - '
    lifecycle = None
    if any(content["scripts/"+hook][1].startswith(generated)
           and b'"$@" <<\'HAPPY_PY\'\n' in content["scripts/"+hook][1] for hook in spk.HOOKS):
        _, lifecycle = runpy.run_path(str(HERE/"prepare-pair.py"))["predecessor_lifecycle"](content, r)
    tool = spk.validate_payload(content["package.tgz"][1], r, generated_lifecycle=lifecycle,
                                backup_pin=backup_pin)
    return r, content, tool


def vault_parent(args, retained):
    parent = retained.parent
    need(retained.is_absolute() and retained.name not in ("", ".", "..")
         and parent.resolve(strict=True) == parent and not os.path.lexists(retained)
         and parent.stat().st_uid == os.geteuid() and stat.S_IMODE(parent.stat().st_mode) == 0o700,
         "new private retention directory required")
    destination = args.output.parent.stat()
    need(destination.st_uid == os.geteuid() and stat.S_IMODE(destination.st_mode) == 0o700,
         "private forward-package directory required for prior retention")
    for path in (args.output, args.receipt, args.comparison, *(Path(item)
                 for spec in (args.prior, args.next) for item in spec[::2])):
        area = path.parent.resolve(strict=True)
        need(not os.path.samefile(parent, area), "separate retention parent required")
    return parent


def check_slot(parent, directory, path, names):
    for fd in (parent, directory):
        info = os.fstat(fd)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
             "private owned directory required")
    need(os.path.samestat(os.fstat(parent), path.parent.lstat())
         and path.parent.resolve(strict=True) == path.parent
         and os.path.samestat(os.fstat(directory), path.lstat())
         and set(os.listdir(directory)) == set(names), "retention directory changed")


@contextmanager
def retain(args, staged, parent, directory, prior_stamp, tool):
    retained = args.retain_prior
    review, review_pin, _, archive_pin = args.prior
    raw = spk.regular_at(Path(review), None, spk.META.MAX_INPUT)
    need(spk.pinned(raw) == review_pin, "old review changed")
    check_slot(parent, directory, staged, {"prior.spk"})
    need(spk.META.stamp(os.stat("prior.spk", dir_fd=directory, follow_symlinks=False))
         == prior_stamp, "retained archive changed")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    files = {"prior.spk": (spk.MAX_TGZ + (4 << 20), archive_pin, prior_stamp, 0o600)}

    def write(name, data, mode, pin):
        check_slot(parent, directory, staged, files)
        with os.fdopen(os.open(name, flags, 0o600, dir_fd=directory), "wb") as record:
            os.fchmod(record.fileno(), mode)
            need(record.write(data) == len(data), "incomplete retained input")
            record.flush()
            os.fsync(record.fileno())
            files[name] = (spk.META.MAX_INPUT, pin, spk.META.stamp(os.fstat(record.fileno())), mode)

    write("review.json", raw, 0o600, review_pin)
    if tool is not None:
        write("backup-pair.py", tool, 0o644, args.retain_backup_tool_sha256)
    os.fsync(directory)

    def check(path):
        check_slot(parent, directory, path, files)
        for name, (limit, digest, expected, mode) in files.items():
            data, stamp = spk.META.read_bounded(directory, name, maximum=limit, mode=mode)
            need(stamp == expected and spk.pinned(data) == digest, "retained file changed")
            del data
        check_slot(parent, directory, path, files)

    check(staged)
    stage.publish(staged, retained)
    os.fsync(parent)
    check(retained)
    yield
    check(retained)


def handoff(args):
    out = args.output
    need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent
         and not os.path.lexists(out) and out.parent.stat().st_uid == os.geteuid()
         and stat.S_IMODE(out.parent.stat().st_mode) == 0o700, "new private output required")
    backup_pin = getattr(args, "retain_backup_tool_sha256", None)
    need(backup_pin is None or getattr(args, "retain_prior", None) is not None,
         "backup tool retention requires prior package retention")
    old, content, tool = package(args.prior, args, backup_pin=backup_pin)
    need(old["version"] == args.installed_version, "installed release differs")
    compare(args, old["binarySHA256"])
    # Reject noncanonical headers, padding or a signed envelope. Never run
    # any code from the retained archive, including installation hooks.
    retained = getattr(args, "retain_prior", None)
    parent = vault_parent(args, retained) if retained is not None else out.parent
    with ExitStack() as stack:
        if retained is not None:
            fd = spk.META.open_directory(parent)
            stack.callback(os.close, fd)
            # Never register recursive cleanup by name for the prior release:
            # an interrupted or exchanged slot must survive for inspection.
            staged = parent/(".happy-prior-"+secrets.token_hex(16))
            os.mkdir(staged.name, 0o700, dir_fd=fd)
            directory = spk.META.open_directory(staged.name, fd)
            stack.callback(os.close, directory)
            check_slot(fd, directory, staged, set())
            os.fsync(fd)
        else:
            staged = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=parent)))
        spk.assemble(staged/"prior.spk", content, expected=args.prior[3], preserve_failed=retained is not None)
        del content
        if retained is None:
            stack.close()
        else:
            check_slot(fd, directory, staged, {"prior.spk"})
            prior_stamp = spk.META.stamp(os.stat("prior.spk", dir_fd=directory, follow_symlinks=False))
        new, content, _ = package(args.next, args)
        old_features, old_number = parts(old["version"])
        new_features, new_number = parts(new["version"])
        need(new_features >= old_features and new_number > old_number
             and new["elfArch"] == old["elfArch"]
             and out.name == f'Happy-{new["version"]}-{new["dsmArch"]}.spk', "expected forward package")
        if retained is not None:
            # Confirm the next envelope before committing the old pair.
            need(spk.envelope_digest(content) == args.next[3], "reconstructed next SPK differs")
            stack.enter_context(retain(args, staged, fd, directory, prior_stamp, tool))
        digest = spk.assemble(out, content, expected=args.next[3], preserve_failed=retained is not None)
    return dict(status="unsigned-handoff-copied", archiveSHA256=digest,
                comparisonSource="operator-supplied", liveStateVerified=False,
                installationAuthorized=False, compatibilityVerified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("prior", "next"):
        parser.add_argument("--"+flag, action=spk.META.StoreOnce, required=True, nargs=4,
                            metavar=("REVIEW","REVIEW_SHA256","SPK","SPK_SHA256"))
    for flag in ("receipt", "comparison", "output", "registration-sha256", "receipt-sha256",
                 "installed-version", "dsm-version", "dsm-arch"):
        parser.add_argument("--"+flag, action=spk.META.StoreOnce, required=True,
                            type=Path if flag in ("receipt","comparison","output") else str)
    parser.add_argument("--retain-prior", action=spk.META.StoreOnce, type=Path)
    parser.add_argument("--retain-backup-tool-sha256", action=spk.META.StoreOnce)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(handoff(args), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, EOFError, RuntimeError, tarfile.TarError, zlib.error):
        parser.exit(1, "Unsigned handoff unconfirmed. Check original pins, operator inputs and private output.\n")


if __name__ == "__main__":
    main()
