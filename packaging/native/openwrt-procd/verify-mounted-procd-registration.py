#!/usr/bin/env python3
"""Compare two captured stock procd registration replies; never call the router."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_REPLY = 32768
STATE = "/mnt/happy-data/state"


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def read_capture(path):
    if not getattr(os, "O_PATH", 0):
        raise OSError("Linux path-only open is unavailable")
    held = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(held)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_REPLY:
            raise ValueError("expected a bounded regular capture")
        # Linux procfd resolves to the held object, never the unchecked
        # pathname. Fail if procfd cannot reopen it; no fallback data open.
        fd = os.open(f"/proc/self/fd/{held}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if stamp(os.fstat(fd)) != stamp(before):
                raise ValueError("capture changed during reopen")
            data = stream.read(before.st_size + 1)
            if (len(data) != before.st_size or stamp(os.fstat(fd)) != stamp(before)
                    or stamp(os.fstat(held)) != stamp(before)
                    or stamp(path.lstat()) != stamp(before)):
                raise ValueError("capture changed during read")
        return data, (before.st_dev, before.st_ino)
    finally:
        os.close(held)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous controller reply")
        result[key] = value
    return result


def invalid(_):
    raise ValueError("invalid controller value")


def exact_object(value, keys):
    if type(value) is not dict or value.keys() != set(keys):
        raise ValueError("unexpected or missing controller scope")
    return value


def controller_instance(raw, port, *, split=False):
    listen = "127.0.0.1:" + port
    expected = ["/usr/sbin/happy", "--data", STATE, "--listen", listen,
                "--password-policy", STATE + "/password-policy.json",
                "--management-origin", "https://" + listen,
                "--management-tls-input", STATE + "/management-tls.json",
                "--management-trust-ca"]
    if split:
        expected.append("--require-enrolled-media-root=/mnt/happy-user-files")
    root = exact_object(json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                                   parse_float=invalid, parse_constant=invalid), ("happy",))
    service = exact_object(root["happy"], ("instances",))
    instances = exact_object(service["instances"], ("instance1",))
    view = instances["instance1"]
    if type(view) is not dict or type(view.get("running")) is not bool:
        raise ValueError("missing exact procd pending indicator")
    running = view["running"]
    dynamic = "pid" if running else "exit_code"
    keys = ("running", "command", "user", "group", "term_timeout", dynamic)
    attempt = None
    if split and "data" in view:
        keys += ("data",)
        attempt = exact_object(view["data"], ("happy_attempt",))["happy_attempt"]
        if type(attempt) is not str or not re.fullmatch(
                r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", attempt):
            raise ValueError("invalid registration attempt")
    exact_object(view, keys)
    integer = view[dynamic]
    if (view["command"] != expected or view["user"] != "happy" or view["group"] != "happy"
            or type(view["term_timeout"]) is not int or view["term_timeout"] != 5
            or type(integer) is not int or not int(running) <= integer < 2**32):
        raise ValueError("controller settings differ from the reviewed profile")
    return ("pending" if running else "stopped"), integer, attempt


class SingleInput(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each observation option only once")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def main():
    args = argparse.ArgumentParser(allow_abbrev=False,
        description="Compare two separately acquired local OpenWrt 25.12.6 controller captures "
                    "for the mounted HTTPS Happy profile. No readiness or new-start proof.")
    args.add_argument("--manual-binding", action=SingleInput, nargs=0,
                      help="bind two byte-identical split replies for --manual-split; not a launch receipt")
    args.add_argument("--port", required=True, action=SingleInput)
    args.add_argument("--split", action=SingleInput, nargs=0, help="require the dual-mount service argument")
    args.add_argument("before", type=Path)
    args.add_argument("after", type=Path)
    options = args.parse_args()
    try:
        if not re.fullmatch(r"[1-9][0-9]{3,4}", options.port) or not 1024 <= int(options.port) <= 65535:
            raise ValueError("invalid approved management port")
        if options.manual_binding:
            paths = (options.before, options.after)
            attrs = [path.lstat() for path in paths]
            if not options.split or not all(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600 for info in attrs):
                raise ValueError("expected private split captures")
        before, a = read_capture(options.before)
        after, b = read_capture(options.after)
        first = controller_instance(before, options.port, split=options.split)
        second = controller_instance(after, options.port, split=options.split)
        if a == b or first != second:
            raise ValueError("controller observation is reused or changed")
        receipt = {"claim": "matching-controller-metadata-only", "instance": "happy/instance1",
                   "reported": first[0], "readiness": "not-verified"}
        if options.manual_binding:
            if before != after or any(stamp(path.lstat()) != stamp(info) for path, info in zip(paths, attrs)):
                raise ValueError("manual observation requires two identical split replies")
            # Only issue observations accepted by check-boot-registration.sh
            # --manual-split. Stopped exit codes retain the full uint32 range.
            state = "running" if first[0] == "pending" else "stopped"
            if state == "running" and not 2 <= first[1] <= 4194304:
                raise ValueError("invalid manual observation PID")
            observation = f"{state}:{first[1]}"
            prefix = f"happy-manual-split-v1\n{options.port}\n{observation}\n".encode("ascii")
            receipt.update(observation=observation, bindingSHA256=hashlib.sha256(prefix + before).hexdigest())
    except (ValueError, OSError, RecursionError) as error:
        print("Happy registration refused: " + (str(error) if type(error) is ValueError
                                                 else "cannot inspect controller capture"), file=sys.stderr)
        return 1
    print(json.dumps(receipt, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
