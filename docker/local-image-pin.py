"""Canonical Compose image override shared by the local installer and upgrader."""
import os
import stat


def service(image, architecture):
    return (
        "services:\n  happy:\n    build: !reset null\n"
        f'    image: "{image}"\n    pull_policy: never\n    platform: linux/{architecture}\n'
    ).encode("utf-8")


def content(image, architecture, volume):
    return service(image, architecture) + (
        f'volumes:\n  happy_data:\n    external: true\n    name: "{volume}"\n'
    ).encode("utf-8")


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def snapshot(path, *, directory=None):
    """Read a small private regular file without following links or blocking on a FIFO."""
    name = path if directory is None else path.name

    def metadata():
        return os.stat(name, dir_fd=directory, follow_symlinks=False)

    try:
        initial = metadata()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o600
            or initial.st_uid != os.geteuid() or initial.st_nlink != 1
            or not 0 < initial.st_size <= 1024):
        raise ValueError("unrecognized local image override")
    identity = _identity(initial)
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory), "rb") as handle:
        if _identity(os.fstat(handle.fileno())) != identity:
            raise ValueError("local image override changed")
        data = handle.read(1025)
        if len(data) != initial.st_size or _identity(os.fstat(handle.fileno())) != identity:
            raise ValueError("local image override changed")
    if _identity(metadata()) != identity:
        raise ValueError("local image override changed")
    return identity, data
