#!/usr/bin/env python3
"""Build a manual OpenWrt adapter payload. Never installs or starts anything."""
import argparse
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import struct
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent
matches_factory = runpy.run_path(str(ROOT / "prepare-split-uci.py"))["matches_factory"]
MAX_BINARY = 64 * 1024 * 1024
MAX_ARCHIVE = MAX_BINARY + 256 * 1024
MAX_INIT = 20480
# Source-only pin check below; the checker is not an installed APK/IPK payload.
MAX_FIRST_INSTALL = 18 * 1024
MAX_UCI_HELPER = 8192
UCI_HELPER = "usr/libexec/happy/openwrt-split-uci.uc"
UCI_HELPER_SOURCE = ROOT / "files" / "openwrt-split-uci.uc"
# HTTP and HTTPS both require bounded post-registration readiness.
RUNTIME_DEPENDS = ("procd", "uci", "coreutils-stat", "ucode", "ucode-mod-uci", "coreutils-timeout")
MAX_MANIFEST = 4096
UPGRADE_FORMAT = "happy-openwrt-procd-binary-upgrade-v2"
ELF = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM = struct.Struct("<IIQQQQQQ")
MACHINES = {"linux-amd64": 62, "linux-arm64": 183}
SHA256 = re.compile(r"[a-f0-9]{64}")


def input_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_input(path, limit, *, observed=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("input is not a bounded regular file")
        # Bound allocation to actual file size while detecting an extra byte.
        content = stream.read(info.st_size + 1)
        after = os.fstat(stream.fileno())
        if (len(content) != info.st_size or after.st_size != info.st_size
                or after.st_mtime_ns != info.st_mtime_ns or after.st_ctime_ns != info.st_ctime_ns):
            raise ValueError("input changed during read")
        if observed is not None:
            pin = input_stamp(info)
            if input_stamp(after) != pin:
                raise ValueError("input changed during read")
            observed.append((path, pin))
        return content


def require_split_reader_pin(caller, digest):
    pin = b'[ "${digest%% *}" = ' + digest.encode() + b' ]'
    if caller.count(pin) != 1:
        raise ValueError("split UCI reader does not match the trusted caller pin")


def split_reader(init=None):
    helper = read_input(UCI_HELPER_SOURCE, MAX_UCI_HELPER)
    digest = hashlib.sha256(helper).hexdigest()
    if init is None:
        init = read_input(ROOT / "files" / "happy.init", MAX_INIT)
    # Validate the init bytes already selected for this archive rather than
    # sampling the pathname again after the copy has been captured.
    require_split_reader_pin(init, digest)
    require_split_reader_pin(read_input(ROOT / "check-first-install.sh", MAX_FIRST_INSTALL), digest)
    return helper


def disabled_factory_uci(config):
    # Validate the project-owned, intentionally small factory schema, not
    # an administrator's existing UCI. Comments cannot prove disabled.
    if re.search(rb"[^\x09\x0a\x20-\x7e]", config):
        raise ValueError("unsupported factory UCI bytes")
    main = False
    values = {}
    for original in config.split(b"\n"):
        line = original.strip()
        if not line or line.startswith(b"#"):
            continue
        if re.fullmatch(rb"config[ \t]+happy[ \t]+'main'", line):
            if main:
                raise ValueError("duplicate factory UCI section")
            main = True
            continue
        option = re.fullmatch(rb"option[ \t]+([a-z][a-z0-9_]*)[ \t]+'([A-Za-z0-9_.:-]*)'", line)
        if not main or option is None or option[1] in values:
            raise ValueError("unsupported or duplicate factory UCI option")
        values[option[1]] = option[2]
    if values.get(b"enabled") != b"0":
        raise ValueError("factory UCI configuration is not disabled")
    return config


def check_elf(content, target):
    if len(content) < ELF.size:
        raise ValueError("ELF truncated")
    field = ELF.unpack_from(content)
    ident, kind, machine, version, entry, start = field[:6]
    ehsize, phsize, phcount = field[8:11]
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or kind != 2 or machine != MACHINES[target]
            or version != 1 or ehsize != ELF.size or phsize != PROGRAM.size or not 1 <= phcount <= 128
            or start < ELF.size or start + phcount * phsize > len(content)):
        raise ValueError("ELF is not the requested static executable")
    executable_entry = False
    for i in range(phcount):
        kind, flags, offset, address, _, filesz, memsz, alignment = PROGRAM.unpack_from(content, start + i * phsize)
        if kind in (2, 3):
            raise ValueError("dynamic executable is not supported")
        if kind != 1:
            continue
        # Load offsets and virtual addresses must agree at the minimum
        # x86-64/arm64 Linux page granularity and at the declared ELF alignment.
        # A valid hash cannot fix an unmappable or overflowing segment.
        if (filesz > memsz or offset + filesz > len(content)
                or address + memsz > (1 << 64) - 1
                or (address - offset) % 4096
                or (alignment > 1 and (alignment & (alignment - 1)
                                       or (address - offset) % alignment))):
            raise ValueError("invalid ELF segment")
        executable_entry |= bool(flags & 1 and address <= entry < address + filesz)
    if not executable_entry:
        raise ValueError("ELF entry is not in a loaded executable segment")


def archive_member(name, mode, size):
    item = tarfile.TarInfo(name)
    item.size, item.mode = size, mode
    return item


def manifest_bytes(kind, target, rows):
    manifest = {
        **kind,
        "target": target,
        "deviceQualification": "not-run",
        "files": [{"path": name, "mode": format(mode, "04o"), "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
                  for name, mode, raw in rows],
    }
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()


def upgrade_kind(prior, init_digest, helper_digest):
    return {"format": UPGRADE_FORMAT, "expectedInstalledBinarySha256": prior,
            "requiredInitSha256": init_digest, "requiredSplitReaderSha256": helper_digest}


def verify_upgrade(archive, approved_archive, target, installed_binary, installed_init, installed_split_reader):
    """Check copied, explicitly supplied artifacts. Never extract or write them."""
    receipt, _, _, _ = _checked_upgrade(archive, approved_archive, target, installed_binary,
                                     installed_init, installed_split_reader)
    return receipt


def _checked_upgrade(archive, approved_archive, target, installed_binary, installed_init, installed_split_reader):
    if not SHA256.fullmatch(approved_archive):
        raise ValueError("invalid approved archive SHA-256")
    observed = []
    packed = read_input(archive, MAX_ARCHIVE, observed=observed)
    if hashlib.sha256(packed).hexdigest() != approved_archive:
        raise ValueError("archive SHA-256 does not match the independently approved value")

    block = tarfile.BLOCKSIZE
    cursor = 0

    def member(name, mode, limit):
        nonlocal cursor
        header = bytes(unpacked[cursor:cursor + block])
        item = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        if (not 0 < item.size <= limit
                or header != archive_member(name, mode, item.size).tobuf(format=tarfile.USTAR_FORMAT)):
            raise ValueError("archive member does not match the permitted upgrade layout")
        start = cursor + block
        stop = start + item.size
        cursor = stop + (-item.size) % block
        if cursor > len(unpacked) or any(unpacked[stop:cursor]):
            raise ValueError("archive member is truncated or malformed")
        return unpacked[start:stop]

    try:
        # gzip.GzipFile silently joins members and skips zero trailers.
        # As with fresh staging, require exactly one bounded stream.
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        unpacked = memoryview(decoder.decompress(packed, MAX_ARCHIVE + 1))
        if not decoder.eof or decoder.unused_data or len(unpacked) > MAX_ARCHIVE:
            raise ValueError("expected one bounded upgrade stream")
        payload = member("payload/happy", 0o755, MAX_BINARY)
        raw = bytes(member("manifest.json", 0o644, MAX_MANIFEST))
        end = 2 * block + (-(cursor + 2 * block)) % tarfile.RECORDSIZE
        if len(unpacked) != cursor + end or any(unpacked[cursor:]):
            raise ValueError("archive has extra members or an invalid terminator")
    except (tarfile.TarError, zlib.error) as error:
        raise ValueError("invalid OpenWrt upgrade archive") from error

    try:
        metadata = json.loads(raw)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ValueError("invalid OpenWrt upgrade manifest") from error
    if not isinstance(metadata, dict):
        raise ValueError("invalid OpenWrt upgrade manifest")
    old = metadata.get("expectedInstalledBinarySha256")
    init = metadata.get("requiredInitSha256")
    helper = metadata.get("requiredSplitReaderSha256")
    new = hashlib.sha256(payload).hexdigest()
    if (not isinstance(old, str) or not SHA256.fullmatch(old) or old == new
            or not isinstance(init, str) or not SHA256.fullmatch(init)
            or not isinstance(helper, str) or not SHA256.fullmatch(helper)
            or raw != manifest_bytes(upgrade_kind(old, init, helper), target, [("payload/happy", 0o755, payload)])):
        raise ValueError("upgrade manifest does not match package or expected target")
    check_elf(payload, target)
    installed = read_input(installed_binary, MAX_BINARY, observed=observed)
    if hashlib.sha256(installed).hexdigest() != old:
        raise ValueError("installed binary does not match the expected predecessor")
    check_elf(installed, target)
    installed_init_bytes = read_input(installed_init, MAX_INIT, observed=observed)
    if hashlib.sha256(installed_init_bytes).hexdigest() != init:
        raise ValueError("installed init script does not match the required version")
    if hashlib.sha256(read_input(installed_split_reader, MAX_UCI_HELPER, observed=observed)).hexdigest() != helper:
        raise ValueError("installed split reader does not match the required version")
    require_split_reader_pin(installed_init_bytes, helper)
    # Each held input passed its own bounded read. A copied pathname may
    # nonetheless have been replaced while the other inputs were checked.
    if any(input_stamp(os.lstat(path)) != pin for path, pin in observed):
        raise ValueError("upgrade input changed before verification completed")
    receipt = {"archiveSha256": approved_archive, "target": target, "installedBinarySha256": old,
               "installedInitSha256": init, "installedSplitReaderSha256": helper,
               "replacementBinarySha256": new, "deviceQualification": "not-run"}
    return receipt, payload, observed, installed


def disabled_copy(config, digest, approvals, receipt):
    """Use the trusted sibling's default split HTTPS parser, never its legacy switches."""
    import subprocess
    import sys

    app, files, port = approvals
    if not SHA256.fullmatch(digest) or hashlib.sha256(config).hexdigest() != digest:
        raise ValueError("expected approved pre-upgrade UCI bytes")
    args = [sys.executable, "-IBS", str(ROOT / "prepare-disabled-restore.py"),
            "--backup-sha256=" + digest, "--approved-app-uuid=" + app,
            "--approved-files-uuid=" + files, "--approved-port=" + port]
    try:
        result = subprocess.run(args, input=config, capture_output=True, timeout=10, check=True)
    except subprocess.SubprocessError as error:
        raise ValueError("expected an approved committed dual-disk HTTPS configuration") from error
    disabled = result.stdout
    if (disabled != config.replace(b"\toption enabled '1'\n", b"\toption enabled '0'\n")
            or disabled.count(b"\toption enabled '0'\n") != 1):
        raise ValueError("unexpected disabled copy")
    receipt.update(previousUciSha256=digest, disabledUciSha256=hashlib.sha256(disabled).hexdigest())
    return disabled


def check_upgrade_state(archive, approved_archive, target, installed_binary, installed_init,
                        installed_split_reader, prepared, previous, replacement, installed_uci, previous_uci,
                        *, approvals=None, export_previous=None):
    """Compare snapshots only. No process, state compatibility or rollback decision."""
    if not all(SHA256.fullmatch(s) for s in (previous, replacement, previous_uci)) or previous == replacement:
        raise ValueError("expected distinct program pins and an approved pre-upgrade UCI digest")
    prior = prepared / "previous" / "happy"
    candidate = prepared / "payload" / "happy"
    files = (prior, candidate, archive, installed_binary, installed_init, installed_split_reader, installed_uci)
    directories = []
    owner = os.geteuid()
    roots = {"payload", "previous"}
    layout = [(prepared, roots), (prior.parent, {"happy"}), (candidate.parent, {"happy"})]
    private = {prior, candidate}
    if approvals is not None:
        disabled = prepared / "disabled" / "disabled-happy"
        roots.add("disabled")
        layout.append((disabled.parent, {disabled.name}))
        files += (disabled,)
        private.update((installed_uci, disabled))
    for path, names in layout:
        info = path.lstat()
        if (not path.is_absolute() or not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True) != path
                or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != owner or set(os.listdir(path)) != names):
            raise ValueError("expected the exact private retained upgrade directory")
        directories.append((path, input_stamp(info)))
    pins = {}
    for path in files:
        info = path.lstat()
        if (not path.is_absolute() or not stat.S_ISREG(info.st_mode) or path.resolve(strict=True) != path
                or info.st_nlink != 1 or (info.st_dev, info.st_ino) in pins
                or (path in private and (info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o600))):
            raise ValueError("expected distinct canonical copies and private retained programs")
        pins[info.st_dev, info.st_ino] = (path, input_stamp(info))
    receipt, payload, observed, old = _checked_upgrade(
        archive, approved_archive, target, prior, installed_init, installed_split_reader)
    if (receipt["installedBinarySha256"] != previous or receipt["replacementBinarySha256"] != replacement
            or read_input(candidate, MAX_BINARY, observed=observed) != payload):
        raise ValueError("retained pair does not match approved upgrade")
    current = read_input(installed_binary, MAX_BINARY, observed=observed)
    if current != old and current != payload:
        raise ValueError("observed program is neither approved generation")
    config = read_input(installed_uci, 65536, observed=observed)
    if hashlib.sha256(config).hexdigest() != previous_uci:
        raise ValueError("observed UCI bytes differ from the pre-upgrade configuration")
    if approvals is not None:
        expected = disabled_copy(config, previous_uci, approvals, receipt)
        if read_input(disabled, 1024, observed=observed) != expected:
            raise ValueError("retained disabled copy differs")
    if (set(observed) != set(pins.values())
            or any(input_stamp(path.lstat()) != pin or path.resolve(strict=True) != path
                   for path, pin in observed + directories)):
        raise ValueError("upgrade evidence changed during comparison")
    receipt.update(previousBinarySha256=previous, installedBinarySha256=hashlib.sha256(current).hexdigest(),
                   installedUciSha256=previous_uci, observedProgram="previous" if current == old else "replacement")
    if export_previous is not None:
        if approvals is None or current != payload or prepared in export_previous.parents:
            raise ValueError("export requires the replacement, retained disabled UCI and a separate destination")
        copies = {"previous": ("happy", old), "disabled": ("disabled-happy", expected)}
        with private_output(export_previous) as destination:
            publish_copies(export_previous, destination, copies, observed + directories)
        receipt["exportedPreviousSha256"] = previous
    return receipt


def prepare_upgrade(archive, approved_archive, target, installed_binary, installed_init,
                    installed_split_reader, replacement, output, *, retain_previous=None,
                    retain_uci=None, previous_uci=None, approvals=None):
    """Publish only the already-checked in-memory programs, never tar-supplied paths."""
    if not SHA256.fullmatch(replacement):
        raise ValueError("expected an approved ELF digest")
    args = archive, approved_archive, target, installed_binary, installed_init, installed_split_reader
    if any(value is not None for value in (retain_uci, previous_uci, approvals)):
        if None in (retain_previous, retain_uci, previous_uci, approvals):
            raise ValueError("retaining UCI requires both programs, original UCI pin, both UUIDs and port")
    for path in (archive, installed_binary, installed_init, installed_split_reader):
        if not path.is_absolute() or path.resolve(strict=True) != path or path.lstat().st_nlink != 1:
            raise ValueError("expected canonical single-link copies")
    with private_output(output) as destination:
        receipt, payload, observed, installed = _checked_upgrade(*args)
        if receipt["replacementBinarySha256"] != replacement:
            raise ValueError("replacement ELF differs from independent approval")
        copies = {"payload": ("happy", payload)}
        if retain_previous is not None:
            if receipt["installedBinarySha256"] != retain_previous:
                raise ValueError("previous ELF differs from independent approval")
            copies["previous"] = ("happy", installed)
            receipt["retainedPreviousSha256"] = retain_previous
        if retain_uci is not None:
            original = retain_uci.lstat()
            if (not retain_uci.is_absolute() or retain_uci.resolve(strict=True) != retain_uci
                    or not stat.S_ISREG(original.st_mode) or original.st_nlink != 1
                    or original.st_uid != os.geteuid() or stat.S_IMODE(original.st_mode) != 0o600
                    or any(os.path.samestat(original, path.lstat()) for path, _ in observed)):
                raise ValueError("use a distinct private 0600 UCI snapshot")
            config = read_input(retain_uci, 1024, observed=observed)
            if observed[-1] != (retain_uci, input_stamp(original)):
                raise ValueError("UCI snapshot changed")
            copies["disabled"] = ("disabled-happy", disabled_copy(config, previous_uci, approvals, receipt))
        publish_copies(output, destination, copies, observed)
        return receipt


@contextmanager
def private_output(output):
    import ctypes
    import sys
    if (sys.platform != "linux" or os.geteuid() == 0
            or not output.is_absolute() or output.name in ("", ".", "..")
            or output.parent.resolve(strict=True) != output.parent or os.path.lexists(output)):
        raise ValueError("use a non-root Linux account, a new canonical directory")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise ValueError("atomic no-replace rename unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(output.parent, flags)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("expected private 0700 output parent")
        yield parent, info, flags, rename
    finally:
        os.close(parent)


def publish_copies(output, destination, copies, observed, *, recheck=True):
    # Source, IPK and APK staging also call this with an explicit True.
    if recheck is not True:
        raise ValueError("published copies must be checked")
    import ctypes
    parent, info, flags, rename = destination

    def same_parent():
        # Publishing changes the parent timestamps, not its identity or custody.
        now = output.parent.lstat()
        return (output.parent.resolve(strict=True) == output.parent and os.path.samestat(info, now)
                and (now.st_uid, now.st_gid, now.st_mode) == (info.st_uid, info.st_gid, info.st_mode))

    with tempfile.TemporaryDirectory(prefix=".happy-upgrade-", dir=output.parent) as tmp:
        ready = Path(tmp) / "ready"
        ready.mkdir(mode=0o700)
        for name, (filename, content) in copies.items():
            folder = ready / name
            folder.mkdir(mode=0o700)
            candidate = folder / filename
            fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
                if os.write(fd, content) != len(content):
                    raise ValueError("incomplete staged file")
                os.fsync(fd)
                held = os.fstat(fd)
                if held.st_nlink != 1 or stat.S_IMODE(held.st_mode) != 0o600 or held.st_size != len(content):
                    raise ValueError("unsafe or incomplete staged file")
                observed.append((candidate, input_stamp(held)))
                os.lseek(fd, 0, os.SEEK_SET)
                for offset in range(0, len(content), 65536):
                    if os.read(fd, 65536) != content[offset:offset + 65536]:
                        raise ValueError("staged file readback differs")
            finally:
                os.close(fd)
        directories = [(ready / name, {filename}) for name, (filename, _) in copies.items()]
        for directory, members in [*directories, (ready, set(copies))]:
            fd = os.open(directory, flags)
            try:
                held = os.fstat(fd)
                if (stat.S_IMODE(held.st_mode) != 0o700 or held.st_uid != os.geteuid()
                        or set(os.listdir(fd)) != members):
                    raise ValueError("unexpected staged layout")
                observed.append((directory, input_stamp(held)))
                os.fsync(fd)
            finally:
                os.close(fd)
        if not same_parent() or any(path.resolve(strict=True) != path or input_stamp(path.lstat()) != pin
                                    for path, pin in observed):
            raise ValueError("handoff input or destination changed")
        if rename(parent, os.fsencode(ready.relative_to(output.parent)), parent, os.fsencode(output.name), 1):
            raise OSError(ctypes.get_errno(), "cannot publish new replacement directory")
        os.fsync(parent)
        # No rollback on a late failure: the complete directory may already be visible.
        if not same_parent():
            raise ValueError("publication parent changed")
        for path, pin in observed:
            current = output / path.relative_to(ready) if ready in path.parents or path == ready else path
            stamp = input_stamp(current.lstat())
            # The directory moved by renameat2 acquires a new ctime.
            if (current.resolve(strict=True) != current
                    or (stamp[:-1] != pin[:-1] if path == ready else stamp != pin)):
                raise ValueError("published batch or original inputs changed")


def fresh_install_rows(payload):
    """Common native files, in manifest order, for staging, APK and IPK."""
    init = read_input(ROOT / "files" / "happy.init", MAX_INIT)
    config = disabled_factory_uci(read_input(ROOT / "files" / "happy.config", 4096))
    # Ship only defaults accepted by the documented, offline setup tool.
    # A new disabled default must be reviewed and pinned there as well.
    if not matches_factory(config):
        raise ValueError("factory UCI configuration differs from the offline first-install planner")
    return [
        ("etc/config/happy", 0o644, config),
        ("etc/init.d/happy", 0o755, init),
        ("usr/sbin/happy", 0o755, payload),
        (UCI_HELPER, 0o644, split_reader(init)),
    ]


def build(binary, approved, target, output, *, upgrade_from=None):
    if not SHA256.fullmatch(approved):
        raise ValueError("invalid approved SHA-256")
    if upgrade_from is not None and (not SHA256.fullmatch(upgrade_from) or upgrade_from == approved):
        raise ValueError("upgrade needs a distinct approved installed binary SHA-256")
    payload = read_input(binary, MAX_BINARY)
    if hashlib.sha256(payload).hexdigest() != approved:
        raise ValueError("binary SHA-256 does not match")
    check_elf(payload, target)
    if upgrade_from is None:
        rows = fresh_install_rows(payload)
        kind = {"format": "happy-openwrt-procd-staging-v1"}
    else:
        init = read_input(ROOT / "files" / "happy.init", MAX_INIT)
        helper = split_reader(init)
        # Upgrade archives are staging inputs, not overlays. Even extracting
        # the archive cannot overwrite an installed binary, UCI or procd.
        rows = [("payload/happy", 0o755, payload)]
        kind = upgrade_kind(upgrade_from, hashlib.sha256(init).hexdigest(), hashlib.sha256(helper).hexdigest())
    rows.append(("manifest.json", 0o644, manifest_bytes(kind, target, rows)))
    parent = output.parent
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".happy-openwrt-", mode="w+b") as tmp:
        with gzip.GzipFile(fileobj=tmp.file, filename="", mode="wb", compresslevel=9, mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                for path, mode, data in rows:
                    tar.addfile(archive_member(path, mode, len(data)), io.BytesIO(data))
        tmp.flush()
        os.fsync(tmp.fileno())
        # Never replace an existing output or follow an output symlink.
        # The caller can bind its readback to the original writer's inode.
        written = os.fstat(tmp.fileno())
        os.link(tmp.name, output)
        return written


class SingleInput(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each staging input only once")
        setattr(namespace, self.dest, values)


def verify_main(argv, *, prepare=False, check=False):
    option = "--prepare-upgrade" if prepare else "--verify-upgrade"
    description = ("Stage the verified replacement and optionally the previous program; never install either."
                   if prepare else "Verify an OpenWrt upgrade and copied installed files without extracting.")
    if check:
        option = "--check-upgrade-state"
        description = "Compare copied program and UCI against an approved retained upgrade; do not install."
    parser = argparse.ArgumentParser(description=description, prog="stage-openwrt.py " + option, allow_abbrev=False)
    if prepare:
        parser.add_argument("--replacement-sha256", action=SingleInput, required=True)
        parser.add_argument("--retain-previous-sha256", action=SingleInput,
                            help="Also keep previous/happy using a separately approved predecessor digest")
        parser.add_argument("--retain-uci", action=SingleInput, type=Path,
                            help="Include a disabled approved split HTTPS copy with both programs")
        parser.add_argument("--output", action=SingleInput, required=True, type=Path)
    if check:
        parser.add_argument("--export-previous", action=SingleInput, type=Path,
                            help="Export only the previous program and disabled UCI for offline review")
        parser.add_argument("--prepared", action=SingleInput, required=True, type=Path)
        parser.add_argument("--previous-sha256", action=SingleInput, required=True)
        parser.add_argument("--replacement-sha256", action=SingleInput, required=True)
        parser.add_argument("--installed-uci", action=SingleInput, required=True, type=Path)
    if check or prepare:
        parser.add_argument("--previous-uci-sha256", action=SingleInput, required=check)
        for flag in ("--approved-app-uuid", "--approved-files-uuid", "--approved-port"):
            parser.add_argument(flag, action=SingleInput)
    parser.add_argument("--archive", action=SingleInput, required=True, type=Path)
    parser.add_argument("--archive-sha256", action=SingleInput, required=True)
    parser.add_argument("--target", action=SingleInput, required=True, choices=sorted(MACHINES))
    parser.add_argument("--installed-binary", action=SingleInput, required=True, type=Path)
    parser.add_argument("--installed-init", action=SingleInput, required=True, type=Path)
    parser.add_argument("--installed-split-reader", action=SingleInput, required=True, type=Path)
    args = parser.parse_args(argv)
    approvals = None
    if check or prepare:
        values = (args.approved_app_uuid, args.approved_files_uuid, args.approved_port)
        if any(value is not None for value in values):
            if not all(values):
                parser.error("provide both approved UUIDs and port together")
            approvals = values
    try:
        inputs = (args.archive, args.archive_sha256, args.target, args.installed_binary,
                  args.installed_init, args.installed_split_reader)
        if check:
            result = check_upgrade_state(*inputs, args.prepared, args.previous_sha256, args.replacement_sha256,
                                         args.installed_uci, args.previous_uci_sha256, approvals=approvals,
                                         export_previous=args.export_previous)
        elif prepare:
            result = prepare_upgrade(*inputs, args.replacement_sha256, args.output,
                                     retain_previous=args.retain_previous_sha256, retain_uci=args.retain_uci,
                                     previous_uci=args.previous_uci_sha256, approvals=approvals)
        else:
            result = verify_upgrade(*inputs)
    except (OSError, ValueError) as error:
        parser.exit(1, f"OpenWrt upgrade verification rejected: {error}\n")
    print(json.dumps(result, sort_keys=True))


def main():
    import sys
    if sys.argv[1:2] == ["--check-upgrade-state"]:
        verify_main(sys.argv[2:], check=True)
        return
    if sys.argv[1:2] in (["--verify-upgrade"], ["--prepare-upgrade"]):
        verify_main(sys.argv[2:], prepare=sys.argv[1] == "--prepare-upgrade")
        return

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary", action=SingleInput, required=True, type=Path)
    parser.add_argument("--sha256", action=SingleInput, required=True)
    parser.add_argument("--target", action=SingleInput, required=True, choices=sorted(MACHINES))
    parser.add_argument("--output", action=SingleInput, required=True, type=Path)
    parser.add_argument("--upgrade-from", action=SingleInput, metavar="INSTALLED_BINARY_SHA256",
                        help="stage only the replacement binary for this already approved installed binary")
    args = parser.parse_args()
    try:
        build(args.binary, args.sha256, args.target, args.output, upgrade_from=args.upgrade_from)
    except (OSError, ValueError) as error:
        parser.exit(1, f"OpenWrt staging rejected: {error}\n")


if __name__ == "__main__":
    main()
