"""Host-only receipt. Never store the TLS private key or use a receipt as proof of a write."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys

pin = runpy.run_path(str(Path(__file__).with_name("local-image-pin.py")))
snapshot, identity = pin["snapshot"], pin["_identity"]


def require(ok):
    if not ok:
        raise ValueError


def private_parent(path):
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
            and path.parent.stat().st_uid == os.geteuid() and stat.S_IMODE(path.parent.stat().st_mode) == 0o700)
    require(path.parent.is_dir())


def inputs(path, fresh, *, directory=None):
    if directory is None:
        private_parent(path)
    else:
        require(not fresh)
    if fresh:
        require(os.access(path.parent, os.W_OK | os.X_OK, effective_ids=True))
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("occupied")

    def digest(name, limit):
        source = path.parent / name if directory is None else name

        def metadata():
            return os.stat(source, dir_fd=directory, follow_symlinks=False)

        info = metadata()
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= limit)
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory), "rb") as handle:
            if directory is not None:
                require(identity(os.fstat(handle.fileno())) == identity(info))
            raw = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
        if directory is None:
            require(len(raw) == info.st_size and os.path.samestat(info, after)
                    and after.st_ctime_ns == info.st_ctime_ns and os.path.samestat(after, metadata()))
        else:
            require(len(raw) == info.st_size and identity(after) == identity(info) == identity(metadata()))
        return sha256(raw).hexdigest()

    return digest("management-tls.json", 98304) + " " + digest("management-ca.pem", 1048576)


def receipt(mode, path, proof, identity, *selection, directory=None):
    if directory is None:
        private_parent(path)
    else:
        require(mode == "read")
    binding = sha256(json.dumps(selection).encode()).hexdigest()
    if mode == "save":
        require(re.fullmatch("[a-f0-9]{64}", identity) and len(proof.split()) == 4)
        data = json.dumps([binding, proof, identity]).encode()
        require(len(data) <= 1024)
        with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    else:
        require(mode == "read")
    _, raw = snapshot(path, directory=directory)
    saved, original, stamp = json.loads(raw)
    require(saved == binding and re.fullmatch("[a-f0-9]{64}", stamp)
            and re.fullmatch("[a-zA-Z0-9:/._+-]+( [a-zA-Z0-9:/._+-]+){3}", original)
            and (mode != "save" or (original, stamp) == (proof, identity)))
    return original + " " + stamp


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] in ("preflight", "inputs"):
            print(inputs(Path(sys.argv[2]), sys.argv[1] == "preflight"))
        else:
            require(len(sys.argv) == 11)
            print(receipt(sys.argv[1], Path(sys.argv[2]), *sys.argv[3:]))
    except (ValueError, OSError, TypeError, RecursionError):
        sys.exit("Check both private inputs and initial receipt directory or existing receipt. Stop; do not reinitialize.")
