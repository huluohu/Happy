"""Prepare an approved native ELF or an unsigned program-only upgrade from a fresh OpenWrt stage."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("stage", Path(__file__).with_name("stage-openwrt.py"))
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)


def binary_from_stage(packed, target, approved, *, return_rows=False):
    # One bounded gzip stream. Compare canonical USTAR headers instead of
    # extracting any member by name, following links or accepting extensions.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = memoryview(decoder.decompress(packed, STAGE.MAX_ARCHIVE + 1))
    if not decoder.eof or decoder.unused_data or len(raw) > STAGE.MAX_ARCHIVE:
        raise ValueError("expected one bounded stage")
    block = tarfile.BLOCKSIZE
    cursor = 0

    def member(name, mode, limit):
        nonlocal cursor
        header = bytes(raw[cursor:cursor + block])
        size = tarfile.TarInfo.frombuf(header, "utf-8", "strict").size
        if (not 0 < size <= limit or
                header != STAGE.archive_member(name, mode, size).tobuf(format=tarfile.USTAR_FORMAT)):
            raise ValueError("unexpected staging member")
        start = cursor + block
        stop = start + size
        cursor = stop + (-size) % block
        if cursor > len(raw) or any(raw[stop:cursor]):
            raise ValueError("invalid staging bounds")
        return raw[start:stop]

    rows = []
    payload = None
    for name, mode, expected in STAGE.fresh_install_rows(None):
        if name == "usr/sbin/happy":
            payload = member(name, mode, STAGE.MAX_BINARY)
            if hashlib.sha256(payload).hexdigest() != approved:
                raise ValueError("unapproved ELF")
            STAGE.check_elf(payload, target)
            rows.append((name, mode, payload))
        else:
            if member(name, mode, len(expected)) != expected:
                raise ValueError("stage differs from the current package sources")
            rows.append((name, mode, expected))
    manifest = member("manifest.json", 0o644, STAGE.MAX_MANIFEST)
    kind = {"format": "happy-openwrt-procd-staging-v1"}
    if payload is None or manifest != STAGE.manifest_bytes(kind, target, rows):
        raise ValueError("invalid first-install manifest")
    tail = 2 * block + (-(cursor + 2 * block)) % tarfile.RECORDSIZE
    if len(raw) != cursor + tail or any(raw[cursor:]):
        raise ValueError("invalid terminator or extra content")
    return rows if return_rows else payload


class FreshProducts:
    """Consume exactly the two archived programs; keep native evidence checks unchanged."""
    def __init__(self, native, root, args, scope, folder, pins, *, verification=None):
        self.native = native
        self.originals = {}
        self.dirs = {}
        self.raw = []
        arches = ("amd64", "arm64")
        version = args["native_version"]
        native.package_request([version])
        record_pins = args["relocated_product_pins"]
        archives = pins.split(",")
        records = record_pins.split(",")
        values = archives + records + [args[a+"_sha256"] for a in arches]
        native.require(len(archives) == len(records) == 2 and len(set(values)) == 6
                       and all(STAGE.SHA256.fullmatch(v) and v != "0"*64 for v in values),
                       "Expected distinct amd64,arm64 archive, v2 record and program approvals")
        self.source = native.source_identity(root)
        native.require(self.source["sourceCommit"] == args["revision"], "Unexpected native revision")
        native.require(folder not in args["output"].parents and folder != args["output"],
                       "Keep the input pair separate from the output")
        self.directory(folder, {"linux-"+arch for arch in arches})
        # Do not create anything in bin/packages or extract arbitrary members.
        # Only the unsigned preview supplies its own checked private child.
        if verification is None:
            verification = tempfile.TemporaryDirectory(prefix=".happy-fresh-")
        work = Path(scope.enter_context(verification)).resolve()
        for arch, archive_pin, record_pin in zip(arches, archives, records):
            target = "linux-"+arch
            self.directory(folder/target, {"happy.tar.gz"})
            relative = Path("bin/packages")/("happy-"+version+"-"+target)/"happy"
            self.raw.append(root/relative)
            native.require(not os.path.lexists(root/relative), "Do not mix loose programs with staged archives")
            archive = folder/target/"happy.tar.gz"
            info = archive.lstat()
            native.require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                           "Use private unmodified 0600 staging archives")
            record = native.record_path(root, version, arch, "product")
            raw = self.read(record, record_pin, 16 << 20)
            native.require(native.build_web_pin(native.parse_closed_json(raw), "product") is not None,
                           "A v2 product record with web input evidence is required")
            packed = self.read(archive, archive_pin, STAGE.MAX_ARCHIVE)
            try:
                program = binary_from_stage(packed, target, args[arch+"_sha256"])
            except (tarfile.TarError, zlib.error) as exc:
                raise ValueError("Invalid fresh archive") from exc
            for path, content in ((work/relative, program), (work/record.relative_to(root), raw)):
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(content)
            del packed, program
        self.products = native.OpenWrtProducts(work, version, self.source, record_pins)
        self.check()

    def directory(self, path, names):
        info = path.lstat()
        self.native.require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
                            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
                            and {item.name for item in path.iterdir()} == names, "Unexpected archive directory")
        self.dirs[path] = STAGE.input_stamp(info)

    def read(self, path, pin, limit):
        observed = []
        before = self.native.OpenWrtProducts.stamp(path)
        data = STAGE.read_input(path, limit, observed=observed)
        self.native.require(hashlib.sha256(data).hexdigest() == pin and
                            self.native.OpenWrtProducts.stamp(path) == before and
                            STAGE.input_stamp(path.lstat()) == observed[0][1], "Archive or record changed")
        self.originals[path] = (before, pin, limit)
        return data

    def product(self, arch):
        self.check()
        result = self.products.product(arch)
        self.check()
        return result

    def check(self, *, final=False):
        self.products.check()
        if final:
            for path, (_, pin, limit) in self.originals.items():
                self.native.require(hashlib.sha256(STAGE.read_input(path, limit)).hexdigest() == pin,
                                    "Original archive or record digest differs")
        self.native.require(all(not os.path.lexists(path) for path in self.raw)
                            and all(path.resolve(strict=True) == path and STAGE.input_stamp(path.lstat()) == stamp
                                    for path, stamp in self.dirs.items())
                            and all(self.native.OpenWrtProducts.stamp(path) == stamp
                                    for path, (stamp, _, _) in self.originals.items()),
                            "Fresh pair or original product records changed")


def select_fresh(native, root, args, scope):
    folder = args.pop("fresh_root", None)
    pins = args.pop("fresh_pins", None)
    if folder is not None or pins is not None:
        native.require(folder and pins and args.get("relocated_product_pins"),
                       "Provide --fresh-root, --fresh-pins and --relocated-product-pins together")
        args["fresh"] = FreshProducts(native, root, args, scope, folder, pins)


def prepare(args):
    src, dst = args.archive, args.output
    if (not STAGE.SHA256.fullmatch(args.archive_sha256) or not STAGE.SHA256.fullmatch(args.sha256)
            or src.resolve(strict=True) != src or dst.parent.resolve(strict=True) != dst.parent):
        raise ValueError("canonical absolute paths and approved hashes required")
    observed = []
    packed = STAGE.read_input(src, STAGE.MAX_ARCHIVE, observed=observed)
    if hashlib.sha256(packed).hexdigest() != args.archive_sha256:
        raise ValueError("archive not approved")
    payload = binary_from_stage(packed, args.target, args.sha256)
    directory = os.open(dst.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError("private 0700 output directory required")
        tmp = ".happy-input-" + os.urandom(16).hex()
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            try:
                if stream.write(payload) != len(payload):
                    raise OSError("short write")
                stream.flush()
                os.fchmod(fd, 0o400)
                os.fsync(fd)
                current = os.stat(tmp, dir_fd=directory, follow_symlinks=False)
                owner = os.fstat(directory)
                if (not os.path.samestat(current, os.fstat(fd)) or current.st_nlink != 1
                        or current.st_size != len(payload) or stat.S_IMODE(current.st_mode) != 0o400
                        or owner.st_uid != os.geteuid() or stat.S_IMODE(owner.st_mode) != 0o700
                        or not os.path.samestat(parent, dst.parent.lstat())
                        or dst.parent.resolve(strict=True) != dst.parent
                        or src.resolve(strict=True) != src
                        or STAGE.input_stamp(src.lstat()) != observed[0][1]):
                    raise ValueError("staging material changed")
                os.link(tmp, dst.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                if os.path.samestat(os.stat(tmp, dir_fd=directory, follow_symlinks=False), os.fstat(fd)):
                    os.unlink(tmp, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)


def prepare_upgrade(args):
    import tempfile

    def require(value):
        if not value:
            raise ValueError("invalid upgrade handoff")

    output = args.output
    copies = args.installed_binary, args.installed_init, args.installed_split_reader
    inputs = (args.archive, *copies)
    require(os.getuid() == os.geteuid() > 0 and output.is_absolute()
            and not os.path.lexists(output) and output.parent.resolve(strict=True) == output.parent)
    require(all(STAGE.SHA256.fullmatch(p) for p in (args.archive_sha256, args.sha256, args.upgrade_from))
            and args.upgrade_from != args.sha256)
    parent = output.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)
    observed = []
    for path in inputs:
        require(path.resolve(strict=True) == path)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o022)
        observed.append((path, STAGE.input_stamp(info)))
    require(len(set(inputs)) == len(inputs))
    packed = STAGE.read_input(args.archive, STAGE.MAX_ARCHIVE)
    require(hashlib.sha256(packed).hexdigest() == args.archive_sha256)
    # Never extract archive paths. The normal reader matches the exact
    # staging profile, including the disabled factory config and both scripts.
    rows = binary_from_stage(packed, args.target, args.sha256, return_rows=True)
    payload = {name: raw for name, _, raw in rows}
    del packed
    with tempfile.TemporaryDirectory(prefix=".happy-upgrade-", dir=output.parent) as tmp:
        binary, candidate = Path(tmp)/"happy", Path(tmp)/"upgrade.tar.gz"
        with binary.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o400)
            require(stream.write(payload["usr/sbin/happy"]) == len(payload["usr/sbin/happy"]))
        expected = STAGE.build(binary, args.sha256, args.target, candidate, upgrade_from=args.upgrade_from)
        ready = candidate.lstat()
        require(os.path.samestat(expected, ready) and ready.st_nlink == 1
                and stat.S_IMODE(ready.st_mode) == 0o600 and ready.st_size == expected.st_size)
        # This digest is for readback only. The resulting archive still
        # needs separate approval before use, just as for the direct builder.
        digest = hashlib.sha256(STAGE.read_input(candidate, STAGE.MAX_ARCHIVE)).hexdigest()
        receipt = STAGE.verify_upgrade(candidate, digest, args.target, *copies)
        require(receipt["installedBinarySha256"] == args.upgrade_from
                and receipt["replacementBinarySha256"] == args.sha256
                and receipt["installedInitSha256"] == hashlib.sha256(payload["etc/init.d/happy"]).hexdigest()
                and receipt["installedSplitReaderSha256"] == hashlib.sha256(payload[STAGE.UCI_HELPER]).hexdigest())
        require(all(path.resolve(strict=True) == path and STAGE.input_stamp(path.lstat()) == stamp
                    for path, stamp in observed))
        current = output.parent.lstat()
        require(output.parent.resolve(strict=True) == output.parent and os.path.samestat(parent, current)
                and current.st_uid == os.getuid() and stat.S_IMODE(current.st_mode) == 0o700
                and STAGE.input_stamp(candidate.lstat()) == STAGE.input_stamp(ready))
        os.link(candidate, output, follow_symlinks=False)
    directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(os.path.samestat(parent, os.fstat(directory)))
        os.fsync(directory)
    finally:
        os.close(directory)
    final = output.lstat()
    require(os.path.samestat(ready, final) and final.st_nlink == 1 and stat.S_IMODE(final.st_mode) == 0o600
            and hashlib.sha256(STAGE.read_input(output, STAGE.MAX_ARCHIVE)).hexdigest() == digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, epilog=(
        "Linux workstation only. Use the same approved source as stage-openwrt.py. "
        "Provide independently approved SHA-256 values for the fresh archive and ELF. "
        "Choose a new absolute output in a private 0700 directory. On success, use it as "
        "--binary with the same approved --sha256 and target in build-signed-apk.py "
        "(25.12), or build-signed-ipk-feed.py (24.10 x86-64 or ARM64 generic). "
        "With --upgrade-from and the three installed copies, output is instead an unsigned upgrade "
        "archive for stage-openwrt.py --verify-upgrade, not an ELF or APK/IPK. "
        "This neither signs a package nor authorizes installation."))
    parser.add_argument("--archive", type=Path, action="append", required=True)
    parser.add_argument("--archive-sha256", action="append", required=True)
    parser.add_argument("--sha256", action="append", required=True, help="approved native ELF SHA-256")
    parser.add_argument("--target", choices=sorted(STAGE.MACHINES), action="append", required=True)
    parser.add_argument("--output", type=Path, action="append", required=True)
    parser.add_argument("--upgrade-from", action="append", help="approved installed ELF SHA-256; "
                        "with all three --installed-* copies, produce a program-only upgrade archive instead")
    for item in ("binary", "init", "split-reader"):
        parser.add_argument("--installed-"+item, type=Path, action="append")
    args = parser.parse_args()
    upgrade = [args.upgrade_from, args.installed_binary, args.installed_init, args.installed_split_reader]
    if any(upgrade) and not all(upgrade):
        parser.error("supply the installed digest and all three installed copies together")
    for name, values in vars(args).items():
        if values is None:
            continue
        if len(values) != 1:
            parser.error("each approved input must appear exactly once")
        setattr(args, name, values[0])
    try:
        if all(upgrade):
            prepare_upgrade(args)
        else:
            prepare(args)
    except (ValueError, OSError, zlib.error, tarfile.TarError) as exc:
        parser.exit(1, f"OpenWrt package input refused ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
