"""Private Baidu setup candidate: review two host-owned inputs then stream them."""

import base64
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess

_SELECTION = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


def read_private_leaf(absolute, limit):
    """No symlinks or non-private final parent/leaf."""
    path = pathlib.Path(absolute)
    if (not path.is_absolute() or str(path) != absolute or absolute.startswith("//") or
            any(c in ("", ".", "..") for c in path.parts[1:]) or len(path.parts) < 3):
        raise ValueError("invalid local input")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    current = os.open("/", flags)
    try:
        for child in path.parts[1:-1]:
            nxt = os.open(child, flags, dir_fd=current)
            os.close(current)
            current = nxt
        directory = os.fstat(current)
        if directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) != 0o700:
            raise ValueError("local input directory is not private")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=current)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or
                stat.S_IMODE(st.st_mode) != 0o600 or not 0 < st.st_size <= limit):
                raise ValueError("local input is not private")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit+1)
            after = os.fstat(fd)
            fresh = os.stat(path.name, dir_fd=current, follow_symlinks=False)
            signature = lambda item: (item.st_dev,item.st_ino,item.st_uid,item.st_gid,item.st_mode,
                                      item.st_ctime_ns,item.st_mtime_ns,item.st_nlink,item.st_size)
            if signature(after) != signature(st) or signature(after) != signature(fresh) or len(raw) != st.st_size:
                raise ValueError("local input changed")
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(current)


def prepare_frame(selection, profile_path, key_path, profile_sha, key_sha, callback=None):
    if not _SELECTION.fullmatch(selection):
        raise ValueError("invalid owner selection")
    decoded = base64.urlsafe_b64decode(selection + "=")
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != selection:
        raise ValueError("invalid owner selection")
    profile, key = read_private_leaf(profile_path, 8192), read_private_leaf(key_path, 4096)
    if (profile_sha == key_sha or hashlib.sha256(profile).hexdigest() != profile_sha or
            hashlib.sha256(key).hexdigest() != key_sha):
        raise ValueError("reviewed local input changed")
    if callback is not None:
        def unique(fields):
            data = dict(fields)
            if len(data) != len(fields):
                raise ValueError("ambiguous reviewed profile")
            return data
        checked=json.loads(profile.decode("utf-8"),object_pairs_hook=unique)
        if (not isinstance(checked,dict) or set(checked)!={"version","clientId","folder","callback"}
                or type(checked["version"]) is not int or checked["version"]!=1 or checked["callback"]!=callback):
            raise ValueError("registered callback does not match reviewed profile")
    data = {"version":1, "selection":selection, "profile":base64.b64encode(profile).decode(),
            "appKey":base64.b64encode(key).decode(), "profileSha256":profile_sha, "appKeySha256":key_sha}
    return json.dumps(data,separators=(",",":")).encode("ascii")


def stage_enrollment(inspect, invoke, selected, raw):
    # Imports the controller's same-running-container policy, never applies a
    # generic Engine command received from a URL or the provider.
    from baidu_host_relay_engine import checked_engine_session
    if not isinstance(raw,bytes) or not 0 < len(raw) <= 18<<10:
        return False
    try:
        if not checked_engine_session(inspect(), selected):
            return False
        argv=["exec","--interactive","--user","10001:10001",selected["id"],
              "/usr/local/bin/happy","baidu-container-setup-in"]
        reply=invoke(argv,raw)
        return reply==b"staged\n" and checked_engine_session(inspect(),selected)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
