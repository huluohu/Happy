"""Receive only the externally pinned ABI1 Linux helper. Never run it or install a release."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile
from types import SimpleNamespace
import zlib

check = runpy.run_path(str(Path(__file__).with_name("verify-platform-cohort.py")))
need = check["need"]
NAME = "happy-native"
CHECKER = "scripts/check-native-storage-layout.py"
RELEASE_ATTEMPT_XATTR = "user.happy.native-release-attempt-v1"


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        value, = (x.split()[1] for x in info if x.startswith(b"mnt_id:"))
    need(value.isdigit(), "unknown mount")
    return value


def held(stack, path, directory):
    need(path.is_absolute() and path.anchor == "/" and ".." not in path.parts, "absolute path required")
    parent = None
    for part in path.parts:
        fd = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        need(not stat.S_ISLNK(os.fstat(fd).st_mode), "alias")
        parent = fd
    info = os.fstat(parent)
    if directory:
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700, "private destination required")
    else:
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 1 << 30,
             "single bounded archive required")
    fd = os.open(f"/proc/self/fd/{parent}", os.O_RDONLY | (os.O_DIRECTORY if directory else 0))
    stack.callback(os.close, fd)
    need(os.path.samestat(os.fstat(fd), info), "path changed")
    return fd


def identity(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_nlink,
            st.st_mtime_ns, st.st_ctime_ns, mount_id(fd))


class Regular(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        info = super().frombuf(buf, encoding, errors)
        need(buf[257:265] == tarfile.POSIX_MAGIC and info.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
             and not info.linkname and 0 <= info.size <= 2 << 30, "expected ordinary USTAR member")
        return info


def read_helper(stream, arch, archive_pin, helper_pin, checker_pin=None, *,
                source=None, product_pin=None, release_restart=False, forward_v2=False):
    need(arch in ("amd64", "arm64") and check["H"].fullmatch(archive_pin)
         and check["H"].fullmatch(helper_pin) and archive_pin != helper_pin, "two separate pins required")
    need(hashlib.file_digest(stream, "sha256").hexdigest() == archive_pin, "different archive")
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="r:gz", tarinfo=Regular) as outer:
        for n, member in enumerate(outer, 1):
            need(n <= 4096 and member.offset_data + member.size <= 2 << 30, "archive exceeds budget")
        # TarFile normally stops at the first zero block and can quietly
        # ignore a second (possibly conflicting) archive after that point.
        outer.fileobj.seek(outer.offset)
        end = outer.fileobj.read(10241)
        need(1024 <= len(end) <= 10240 and not end.strip(b"\0"), "invalid USTAR end")
        with check["select"](outer, "manifest.json", 256 << 10) as f:
            doc = check["obj"](f.read())
        need(outer.getmember("manifest.json").mode == 0o644
             and doc["os"] == "linux" and doc["arch"] == arch
             and check["REV"].fullmatch(doc["sourceCommit"]) and check["REV"].fullmatch(doc["sourceTree"]),
             "expected matching native Linux manifest")
        need(not (release_restart and forward_v2), "conflicting native helper profiles")
        if forward_v2:
            need(doc["format"] == "happy-native-linux-forward-v2"
                 and type(doc["adapterABI"]) is int and doc["adapterABI"] == 2
                 and doc["cliProfile"] == "happy-native-restart-v2",
                 "expected matching native Linux ABI2 forward manifest")
        elif release_restart:
            need(source is not None and product_pin is not None, "expected sealed Release inputs")
            go_version = "go" + (Path(__file__).resolve().parents[1] / ".go-version").read_text().strip()
            expected = check["plain_restart_manifest"](doc, source, arch, go_version)
            need(json.dumps(doc, sort_keys=True, allow_nan=False) ==
                 json.dumps(expected, sort_keys=True, allow_nan=False), "different fresh-only restart profile")
        else:
            need(doc["format"] == "happy-native-linux-v1"
                 and type(doc["adapterABI"]) is int and doc["adapterABI"] == 1,
                 "expected matching native Linux ABI1 manifest")
        if source is not None:
            need((doc["sourceCommit"], doc["sourceTree"]) == source, "release source differs")
        product, = (item["sha256"] for item in doc["files"] if item["path"] == "happy")
        if product_pin is not None:
            need(product == product_pin, "release product differs")
        row = check["linux_programs"](outer, doc, {"architecture": arch}, product)
        need(row["helperSHA256"] == helper_pin, "different helper")
        if checker_pin is not None:
            with check["select"](outer, CHECKER, 64 << 10) as checker:
                need(outer.getmember(CHECKER).mode == 0o644 and
                     hashlib.file_digest(checker, "sha256").hexdigest() == checker_pin,
                     "storage checker differs from approval")
        with check["select"](outer, NAME, 64 << 20) as f:
            raw = f.read()
    need(hashlib.sha256(raw).hexdigest() == helper_pin, "helper readback changed")
    return raw


def hold_pair(stack, args, *, existing=False):
    """Retain the original eight inputs through the last publication check."""
    pair = runpy.run_path(str(Path(__file__).with_name("verify-native-linux-pair.py")))
    _, pins, root, evidence, archives = pair["inputs"](args)
    dest = args.helper_directory
    need(root != dest and root not in dest.parents and dest not in root.parents, "overlap")
    target = held(stack, dest, True)
    base = held(stack, root, True)
    expected = [NAME] if existing else []
    need(os.listdir(target) == expected and (os.fstat(target).st_dev != os.fstat(base).st_dev
         or mount_id(target) == mount_id(base)), "occupied or ambiguous destination")
    originals = {root:base}
    for path in (evidence.parent, evidence):
        fd = os.open(path.name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=originals[path.parent])
        stack.callback(os.close, fd)
        originals[path] = fd
    for arch in pair["ARCHES"]:
        for role in pair["ROLES"]:
            path = archives[arch] if role == "archive" else evidence/f"{arch}-{role}.json"
            originals[path] = held(stack, path, False)
    tokens = {path:identity(fd) for path,fd in originals.items()}
    need(all(token[-1] == tokens[root][-1] for token in tokens.values()), "mixed transfer mounts")
    destination = identity(target)

    def unchanged():
        with ExitStack() as again:
            directories = {root:held(again, root, True)}
            for path, fd in originals.items():
                if path in (evidence.parent, evidence):
                    current = os.open(path.name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW,
                                      dir_fd=directories[path.parent])
                    again.callback(os.close, current)
                    directories[path] = current
                else:
                    current = directories[root] if path == root else held(again, path, False)
                need(identity(fd) == tokens[path] == identity(current), "changed transfer")

    pair["verify"](args)
    # The general pair reader need not support extraction. Both archives
    # must also pass the receiver's stricter USTAR rules for this mode.
    for arch in pair["ARCHES"]:
        if arch != args.arch:
            with os.fdopen(os.dup(originals[archives[arch]]), "rb") as stream:
                read_helper(stream, arch, pins[arch]["archive"], pins[arch]["helper"],
                            args.storage_checker_sha256 if existing else None)
    unchanged()
    need(identity(target) == destination, "destination changed")
    selection = argparse.Namespace(bundle=archives[args.arch], directory=dest, arch=args.arch,
                                   bundle_sha256=pins[args.arch]["archive"],
                                   helper_sha256=pins[args.arch]["helper"])
    return selection, originals[selection.bundle], target, unchanged


def media_setup(args):
    """Describe later owner actions, without touching either future path."""
    fields = (args.media_root, args.owner_input, args.storage_checker_sha256)
    if all(value is None for value in fields):
        return {}
    need(all(fields) and check["H"].fullmatch(args.storage_checker_sha256),
         "require both future paths and the independently approved checker SHA-256")
    data = "/var/lib/happy"
    managed = (Path(data), Path("/var/lib/happy-native"), Path("/opt/happy"),
               Path("/etc/systemd/system"))
    roles = [*managed, args.directory, args.helper_directory]
    for raw in (args.media_root, args.owner_input):
        path = Path(raw)
        need(path.anchor == "/" and path != Path("/") and str(path) == raw and ".." not in path.parts
             and raw.isprintable() and "\\" not in raw and len(os.fsencode(raw)) < 4096,
             "expected a canonical absolute future path")
        need(all(used != path and used not in path.parents and path not in used.parents for used in roles),
             "overlapping proposed paths")
        roles.append(path)
    # ABI1 custody requires root ownership of managed ancestors, while
    # folders-enroll needs the immediate input parent owned by the service UID.
    need(all(roles[-1].parent not in target.parents for target in managed),
         "owner input needs a separate service-owned private parent")
    # ABI1 Stage selects releaseId + the first 16 hex digits of the
    # independently approved PRODUCT digest, not the helper or bundle.
    product = getattr(args, args.arch+"_product_sha256")
    release = "/opt/happy/releases/candidate-"+args.revision+"-"+product[:16]
    layout = ["--data", data, "--media-root", args.media_root, "--media-profile", "mounted-media-v1"]
    return dict(mountedMediaSetup=dict(
        serviceUser=args.service_user, productSHA256=product, checkerSHA256=args.storage_checker_sha256,
        layoutCheckArgv=["/usr/bin/python3", "-IBS", release+"/"+CHECKER, *layout],
        ownerEnrollmentArgv=[release+"/happy", "folders-enroll", *layout, "--owner-input", args.owner_input,
                             "--registration-receipt", "sha256"],
        mountChecked=False, enrollmentApproved=False, enrollmentExecuted=False,
        notice="Only after fresh install and owner initialization. Keep Happy stopped and boot disabled. "
               "As the service user, verify installed hashes and the trusted Python interpreter, then "
               "check the private 0700 writable mount on a separate filesystem. Paths are proposals only. "
               "Use a private 0600 owner input in a 0700 directory and confirm the exact plan on the "
               "controlling terminal only for a new empty library. Keep the receipt private; do not replay."))


def review_install(args):
    """Produce argv for human review only. Never call the helper or inspect a live account."""
    need(sys.platform == "linux" and args.service_user != "root" and
         re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", args.service_user), "invalid service account name")
    setup = media_setup(args)
    binary = args.helper_directory/NAME
    need(str(binary).isprintable() and str(args.directory).isprintable(), "ambiguous display path")
    with ExitStack() as stack:
        target = held(stack, args.helper_directory, True)
        destination = identity(target)
        need(os.listdir(target) == [NAME], "expected exactly the staged helper")
        helper = held(stack, binary, False)
        token = identity(helper)
        info = os.fstat(helper)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o500
             and info.st_size <= 64 << 20 and token[-1] == destination[-1]
             and os.path.samestat(info, os.stat(NAME, dir_fd=target, follow_symlinks=False)),
             "unexpected staged helper")
        selected, source, current, unchanged = hold_pair(stack, args, existing=True)
        with os.fdopen(os.dup(source), "rb") as stream:
            raw = read_helper(stream, selected.arch, selected.bundle_sha256, selected.helper_sha256,
                              args.storage_checker_sha256)
        with os.fdopen(os.dup(helper), "rb") as stream:
            need(info.st_size == len(raw) and hashlib.file_digest(stream, "sha256").hexdigest()
                 == selected.helper_sha256, "staged helper differs")
        tail = ["--bundle", str(selected.bundle), "--bundle-sha256", selected.bundle_sha256,
                "--service-user", args.service_user]
        unchanged()
        need(destination == identity(target) == identity(current) == identity(held(stack, args.helper_directory, True))
             and os.listdir(target) == [NAME] and identity(helper) == token == identity(held(stack, binary, False)),
             "staged helper changed")
        return dict(status="fresh_install_review_only", architecture=args.arch, sourceCommit=args.revision,
                    sourceTree=args.tree, helperSHA256=selected.helper_sha256,
                    preflightArgv=[str(binary), "preflight", "--operation", "install", *tail],
                    installArgv=[str(binary), "install", *tail], signatureVerified=False,
                    installationApproved=False, accountVerified=False, hostChecked=False,
                    preflightExecuted=False, installExecuted=False, **setup,
                    notice="Not shell commands or approval. Independently recheck paths, ownership and "
                           "both hashes under administrator control before each use; require successful "
                           "host preflight and separate approval before installation.")



def receive_release(args, *, existing=False):
    """Check one downloaded Release; neither its metadata nor this action approves installation."""
    need(sys.platform == "linux" and re.fullmatch(
        r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", args.version)
        and args.version != "v0.0.0" and len(args.version) <= 11, "unsupported Release tag")
    pin = check["H"]
    need(all(pin.fullmatch(p) and p != "0"*64 for p in
             (args.release_checksums_sha256, args.helper_sha256)), "separate trusted pins required")
    attempt_id = getattr(args, "attempt_id", None)
    need((attempt_id is None and not existing) or
         (isinstance(attempt_id, str) and pin.fullmatch(attempt_id) and attempt_id != "0"*64),
         "the original random attempt ID is required for readback")
    root = args.release_directory
    name = f"happy-native-{args.version}-linux-{args.arch}.tar.gz"

    with ExitStack() as stack:
        observed = {}

        def pinned_file(name, limit, sha):
            path = root/name
            fd = held(stack, path, False)
            token = identity(fd)
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(limit+1)
            need(0 < len(raw) <= limit and hashlib.sha256(raw).hexdigest() == sha
                 and identity(fd) == token, "Release metadata changed")
            observed[path] = (fd, token)
            return raw

        checksums = pinned_file("SHA256SUMS.release", 64 << 10, args.release_checksums_sha256)
        need(checksums.endswith(b"\n"), "incomplete Release checksums")
        entries = {}
        for line in checksums[:-1].split(b"\n"):
            match = re.fullmatch(rb"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})", line)
            need(match is not None, "invalid Release checksum row")
            digest, asset = (x.decode("ascii") for x in match.groups())
            need(asset not in entries, "duplicate Release checksum row")
            entries[asset] = digest
        doc = check["obj"](pinned_file("release.json", 4 << 20, entries["release.json"]))
        source = (doc["sourceCommit"], doc["sourceTree"])
        need(doc["version"] == args.version and doc["mode"] == "release"
             and all(check["REV"].fullmatch(x) for x in source), "not the selected formal Release")
        release_restart = "linuxSystemd" in doc
        if release_restart:
            need(doc.get("releaseScope") == "linux-openwrt-docker"
                 and doc["linuxSystemd"] == "fresh-install-and-same-release-restart",
                 "unknown Linux systemd Release profile")
        products = doc["products"]
        need(type(products) is dict and set(products) == {"amd64", "arm64"}
             and all(isinstance(p, str) and pin.fullmatch(p) and p != "0"*64 for p in products.values())
             and len(set(products.values())) == 2, "invalid Release product pins")
        review = doc["linuxInstallerHelpers"]
        need(set(review) == {"format", "approved", "sourceCommit", "sourceTree", "artifacts"}
             and review["format"] == "happy-native-review-v1" and review["approved"] is False
             and (review["sourceCommit"], review["sourceTree"]) == source
             and isinstance(review["artifacts"], list) and len(review["artifacts"]) == 2,
             "invalid unapproved helper evidence")
        helpers = {}
        for arch, row in zip(("amd64", "arm64"), review["artifacts"]):
            bundle = f"happy-native-{args.version}-linux-{arch}.tar.gz"
            helper_pin = row["helperSHA256"]
            archive_pin = row["bundleSHA256"]
            need(set(row) == {"arch", "bundle", "bundleSHA256", "helperSHA256"}
                 and (row["arch"], row["bundle"]) == (arch, bundle)
                 and archive_pin == entries[bundle] == doc["files"][bundle]
                 and pin.fullmatch(helper_pin) and helper_pin not in ("0"*64, archive_pin, *helpers.values()),
                 "Linux helper evidence differs")
            helpers[arch] = helper_pin
        need(helpers[args.arch] == args.helper_sha256, "helper differs from independent approval")

        def unchanged():
            with ExitStack() as again:
                for path, (fd, token) in observed.items():
                    need(identity(fd) == token == identity(held(again, path, False)),
                         "Release metadata changed")

        approved = SimpleNamespace(arch=args.arch, bundle=root/name, directory=args.directory,
                                  bundle_sha256=entries[name], helper_sha256=args.helper_sha256,
                                  source=source, product_pin=products[args.arch],
                                  release_restart=release_restart)
        attempt = None if attempt_id is None else (
            attempt_id, args.version, args.arch, args.release_checksums_sha256,
            entries[name], args.helper_sha256, *source)
        return receive(approved, review_guard=unchanged, attempt=attempt, existing=existing)


def attempt_marker(attempt, directory, helper):
    # The caller retains a high-entropy ID before the original handoff. Bind
    # it to this exact Release and original inode, not just identical bytes.
    # This is evidence on a trusted local filesystem, not a signature.
    def inode(fd):
        info = os.fstat(fd)
        return info.st_dev, info.st_ino, mount_id(fd).decode("ascii")

    return json.dumps((attempt, inode(directory), inode(helper)), separators=(",", ":")).encode("ascii")


def receive(args, *, review_guard=None, attempt=None, existing=False, forward_v2=False):
    need(sys.platform == "linux" and (existing or hasattr(os, "O_TMPFILE")), "unsupported host")
    need(not existing or (attempt is not None and review_guard is not None
                          and not hasattr(args, "helper_directory")), "exact Release attempt required")
    need(not forward_v2 or (review_guard is not None and attempt is None and not existing
                            and not hasattr(args, "helper_directory")), "explicit forward review required")
    with ExitStack() as stack:
        if hasattr(args, "helper_directory"):
            args, source, dest, unchanged = hold_pair(stack, args)
        else:
            source = held(stack, args.bundle, False)
            dest = held(stack, args.directory, True)
            unchanged = None
        before, target = identity(source), identity(dest)
        expected = [NAME] if existing else []
        need(os.listdir(dest) == expected, "unexpected helper directory")
        if existing:
            path = args.directory/NAME
            staged = held(stack, path, False)
            stamp = identity(staged)
            info = os.fstat(staged)
            mark = attempt_marker(attempt, dest, staged)
            need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o500
                 and info.st_size <= 64 << 20 and stamp[-1] == target[-1]
                 and os.path.samestat(info, os.stat(NAME, dir_fd=dest, follow_symlinks=False))
                 and os.getxattr(staged, RELEASE_ATTEMPT_XATTR) == mark, "not the original staged helper")
        with os.fdopen(os.dup(source), "rb") as stream:
            extra = {k: getattr(args, k) for k in ("source", "product_pin", "release_restart") if hasattr(args, k)}
            if forward_v2:
                extra["forward_v2"] = True
            raw = read_helper(stream, args.arch, args.bundle_sha256, args.helper_sha256, **extra)

        def recheck():
            if review_guard is not None:
                review_guard()
            if unchanged is not None:
                unchanged()
            with ExitStack() as again:
                need(identity(source) == before == identity(held(again, args.bundle, False))
                     and identity(dest) == target == identity(held(again, args.directory, True))
                     and os.listdir(dest) == expected, "input or output changed")

        recheck()
        if existing:
            with os.fdopen(os.dup(staged), "rb") as f:
                need(info.st_size == len(raw) and hashlib.file_digest(f, "sha256").hexdigest() == args.helper_sha256,
                     "staged helper differs")
            recheck()
            with ExitStack() as again:
                live = held(again, path, False)
                need(identity(staged) == stamp == identity(live)
                     and os.getxattr(staged, RELEASE_ATTEMPT_XATTR) == mark,
                     "staged helper changed")
        else:
            publish_helper(args, dest, target, raw, before_link=recheck,
                           after_link=unchanged, review_guard=review_guard, attempt=attempt)
    return dict(architecture=args.arch, helperSHA256=args.helper_sha256, bundleSHA256=args.bundle_sha256,
                status="staged_helper_verified_not_executed" if existing else "helper_staged_not_executed")


def publish_helper(args, dest, target, raw, *, before_link, after_link, review_guard, attempt):
    # No staging name and no extraction of other files. Linking the
    # reviewed inode cannot replace an intervening file or symlink.
    tmp = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=dest)
    with os.fdopen(tmp, "w+b") as f:
        need(f.write(raw) == len(raw), "short write")
        f.flush()
        f.seek(0)
        need(hashlib.file_digest(f, "sha256").hexdigest() == args.helper_sha256, "readback differs")
        if attempt is not None:
            os.setxattr(tmp, RELEASE_ATTEMPT_XATTR, attempt_marker(attempt, dest, tmp), flags=os.XATTR_CREATE)
        os.fchmod(tmp, 0o500)
        os.fsync(tmp)
        before_link()
        if attempt is not None:
            need(os.getxattr(tmp, RELEASE_ATTEMPT_XATTR) == attempt_marker(attempt, dest, tmp),
                 "attempt changed before publication")
        os.link(f"/proc/self/fd/{tmp}", NAME, dst_dir_fd=dest, follow_symlinks=True)
        os.fsync(dest)
        with ExitStack() as again:
            current = held(again, args.directory, True)
            final = os.fstat(tmp)
            need(os.path.samestat(os.fstat(current), os.fstat(dest)) and mount_id(current) == target[-1]
                 and os.listdir(current) == [NAME] and final.st_nlink == 1
                 and stat.S_IMODE(final.st_mode) == 0o500
                 and os.path.samestat(final, os.stat(NAME, dir_fd=current, follow_symlinks=False)),
                 "publication uncertain")
        if attempt is not None:
            need(os.getxattr(tmp, RELEASE_ATTEMPT_XATTR) == attempt_marker(attempt, dest, tmp),
                 "attempt publication uncertain")
        if after_link is not None:
            after_link()
        if review_guard is not None:
            review_guard()


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate option")
        setattr(namespace, self.dest, values)


def parse(argv):
    if argv and argv[0] in ("from-release", "check-staged-release"):
        existing = argv[0] == "check-staged-release"
        parser = argparse.ArgumentParser(prog="receive-native-helper.py "+argv[0], allow_abbrev=False,
            description=("Read back only the original staged ABI1 helper from a known independent Release attempt."
                         if existing else "Stage one ABI1 helper from independently approved local GitHub Release downloads."),
            epilog="No network, signature, service, installation or upgrade authority. No downloaded code runs.")
        parser.add_argument("--version", required=True, action=Once, help="exact formal Release tag")
        parser.add_argument("--arch", required=True, choices=("amd64", "arm64"), action=Once)
        parser.add_argument("--release-directory", required=True, type=Path, action=Once,
                            help="absolute directory with selected archive, release.json and SHA256SUMS.release")
        parser.add_argument("--release-checksums-sha256", required=True, action=Once,
                            help="trusted SHA-256 of the whole SHA256SUMS.release from another channel")
        parser.add_argument("--helper-sha256", required=True, action=Once,
                            help="helper SHA-256 independently approved for this Release and architecture")
        parser.add_argument("--directory", required=True, type=Path, action=Once,
                            help=("absolute owned 0700 directory containing just the original 0500 helper"
                                  if existing else "absolute existing empty owned 0700 destination"))
        parser.add_argument("--attempt-id", required=existing, action=Once,
                            help="fresh random 64 lowercase hex ID retained privately before staging")
        return parser.parse_args(argv[1:])
    if argv and argv[0] in ("from-pair", "review-install"):
        review = argv[0] == "review-install"
        pair = runpy.run_path(str(Path(__file__).with_name("verify-native-linux-pair.py")))
        parser = argparse.ArgumentParser(prog="receive-native-helper.py "+argv[0], allow_abbrev=False,
            description=("Read back a staged helper and both transfers; print fresh install argv only. "
                         "Private output includes local paths and the service name. No commands are run."
                         if review else "Verify both transferred fresh ABI1 bundles and stage one helper without executing it."),
            epilog="Use the eight independently approved SHA-256 values, revision and tree from "
                   "verify-native-linux-pair.py. Never trust pins supplied with the transfer. "
                   "No signature, installation, service or upgrade authorization.")
        pair["add_inputs"](parser)
        parser.add_argument("--arch", required=True, choices=pair["ARCHES"], action=Once)
        parser.add_argument("--helper-directory", required=True, type=Path, action=Once,
                            help=("existing owned 0700 directory containing only the staged 0500 happy-native"
                                  if review else "existing empty owned 0700 directory outside --directory on Linux with "
                                  "procfs and O_TMPFILE; keep both directories exclusive through publication"))
        if review:
            parser.add_argument("--service-user", required=True, action=Once,
                                help="proposed dedicated nonroot name; account properties are not verified")
            parser.add_argument("--media-root", action=Once,
                                help="future separate mounted-media-v1 filesystem; requires both options below")
            parser.add_argument("--owner-input", action=Once,
                                help="future JSON file in a separate service-owned 0700 directory, "
                                     "not directly in a root-owned system directory; printed, not opened; never the password")
            parser.add_argument("--storage-checker-sha256", action=Once,
                                help="independent SHA-256 of the approved scripts/check-native-storage-layout.py")
        return parser.parse_args(argv[1:])

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="Use an exclusive private Linux directory supporting O_TMPFILE and procfs. "
               "Both SHA-256 values must come from independently trusted records, not the received archive. "
               "This does not replace the controller's full bundle verification or authorize install.")
    parser.epilog += " See from-release --help, from-pair --help, or review-install --help."
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"), action=Once)
    parser.add_argument("--bundle", required=True, type=Path, action=Once)
    parser.add_argument("--bundle-sha256", required=True, action=Once)
    parser.add_argument("--helper-sha256", required=True, action=Once)
    parser.add_argument("--directory", required=True, type=Path, action=Once,
                        help="absolute existing empty owned 0700 directory for happy-native (0500)")
    return parser.parse_args(argv)


def main(argv=None):
    options = sys.argv[1:] if argv is None else argv
    review = bool(options) and options[0] == "review-install"
    readback = bool(options) and options[0] == "check-staged-release"
    try:
        args = parse(options)
        if review:
            result = review_install(args)
        elif options and options[0] in ("from-release", "check-staged-release"):
            result = receive_release(args, existing=options[0] == "check-staged-release")
        else:
            result = receive(args)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, IndexError,
            OverflowError, tarfile.TarError, EOFError, zlib.error):
        if review:
            print("Read-only fresh installation review refused.", file=sys.stderr)
        elif readback:
            print("Read-only Release helper attempt could not be confirmed.", file=sys.stderr)
        else:
            print("Helper handoff refused or unconfirmed; inspect the destination before retrying.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
