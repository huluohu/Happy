#!/usr/bin/env python3
"""Draft or compare Happy's native Linux loopback FRP profile; never start it.

Use only for an approved local target. Requires the original matching frpc and
frps pair, not the client-only supplement. No listener, binary, filesystem ACL
admission, account or authorization is tested here. Supply the actual management
port and, if configured, SMB port. Happy validates deployment separately.
The draft is for --frp-native-local-profile on an enrolled loopback HTTPS
installation. It does not enable the service or retire an individual proxy.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import stat
import sys
from contextlib import ExitStack, contextmanager


def port(value):
    if not value.isascii() or not value.isdecimal() or len(value) > 5 or value[0] == "0":
        raise argparse.ArgumentTypeError("expected a canonical high port")
    n = int(value)
    if not 1024 <= n <= 65535:
        raise argparse.ArgumentTypeError("port outside 1024..65535")
    return n


def draft(args, supplement):
    # Exactly the two installed roles in the fixed version of the supplement.
    _, _, client, server = supplement["PINS"][args.arch]
    prefix = "/" + supplement["HELPERS"]
    if (prefix != "/usr/local/libexec/happy" or client == server or
            any(len(pin) != 64 or pin == "0" * 64 or any(c not in "0123456789abcdef" for c in pin)
                for pin in (client, server))):
        raise ValueError
    profile = {
        "version": 1, "clientBinary": prefix + "/frpc", "clientSHA256": client,
        "serverBinary": prefix + "/frps", "serverSHA256": server,
        "controlPort": args.control_port, "relayPort": args.relay_port,
        "targetPort": args.approved_target_port, "mode": args.mode, "fastLink": args.fast_link,
    }
    return (json.dumps(profile, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


@contextmanager
def private_directory(directory):
    path = Path(directory)
    if (path.anchor != "/" or len(path.parts) < 2 or ".." in path.parts or
            str(path) != directory or len(os.fsencode(path / "frp.json")) > 4096):
        raise ValueError
    uid = os.geteuid()
    with ExitStack() as stack:
        fd = None
        for part in path.parts:
            fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                raise ValueError
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError
        yield fd


def compare(directory, expected):
    # Compare only our canonical draft, not arbitrary JSON which might contain
    # other material. No executable paths or hashes are accepted from the file.
    with private_directory(directory) as root:
        before = os.stat("frp.json", dir_fd=root, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or
                before.st_nlink != 1 or before.st_uid != os.geteuid() or before.st_size != len(expected)):
            raise ValueError
        fd = os.open("frp.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        with os.fdopen(fd, "rb") as source:
            def unchanged(info):
                return os.path.samestat(before, info) and info.st_ctime_ns == before.st_ctime_ns

            if not unchanged(os.fstat(fd)) or source.read(len(expected) + 1) != expected:
                raise ValueError
            with private_directory(directory) as again:
                if (not os.path.samestat(os.fstat(root), os.fstat(again)) or
                        not unchanged(os.stat("frp.json", dir_fd=again, follow_symlinks=False))):
                    raise ValueError


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="Redirect a draft once to frp.json in a new private 0700 directory "
               "(umask 077; set -C). Repeat the same options plus --check-dir "
               "to compare its exact 0600 bytes without writing. Never redirect check output to the file.")
    if not sys.platform.startswith("linux"):
        parser.error("Linux only")
    supplement = runpy.run_path(str(Path(__file__).resolve().with_name("frp-native-supplement.py")))
    parser.add_argument("--arch", required=True, choices=sorted(supplement["PINS"]))
    parser.add_argument("--mode", required=True, choices=("tcp", "udp", "stcp", "sudp"))
    for key in ("control-port", "relay-port", "approved-target-port", "management-port"):
        parser.add_argument("--" + key, type=port, required=True)
    parser.add_argument("--smb-port", type=port, help="reserve the native Happy SMB port")
    parser.add_argument("--fast-link", action="store_true")
    parser.add_argument("--check-dir", metavar="ABSOLUTE_DIR", help="read-only comparison of frp.json")
    options = [arg.partition("=")[0] for arg in argv if arg.startswith("--")]
    if len(set(options)) != len(options):
        parser.error("supply each option once")
    args = parser.parse_args(argv)
    ports = [args.management_port, args.control_port, args.relay_port, args.approved_target_port]
    if args.smb_port is not None:
        ports.append(args.smb_port)
    if len(set(ports)) != len(ports):
        parser.error("declared service ports conflict")
    try:
        data = draft(args, supplement)
        if args.check_dir is not None:
            compare(args.check_dir, data)
            data = b'{"matchesDraft":true}\n'
        if sys.stdout.buffer.write(data) != len(data):
            raise OSError
        sys.stdout.buffer.flush()
    except (OSError, ValueError, KeyError):
        parser.error("local profile unavailable, unsafe or different; no startup authorized")


if __name__ == "__main__":
    main(sys.argv[1:])
