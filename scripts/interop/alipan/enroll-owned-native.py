#!/usr/bin/env python3
"""Test fixture only: enroll a disposable owner through the real Linux PTY."""
import errno
import os
import pathlib
import pty
import re
import select
import signal
import sys
import time


def main(binary, state, policy):
    if any(not pathlib.Path(p).is_absolute() for p in (binary, state, policy)):
        raise ValueError("absolute fixture paths required")
    pid, fd = pty.fork()
    if not pid:
        os.execv(binary, [binary, "--data", state, "--identity-action",
                          "initialize-interactive", "--password-policy", policy])
    waited = False
    try:
        data = bytearray()
        deadline = time.monotonic() + 15

        def read_until(needle):
            while needle not in data:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or len(data) > 65536 or not select.select([fd], [], [], remaining)[0]:
                    raise ValueError("missing or oversized native enrollment prompt")
                try:
                    chunk = os.read(fd, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    raise ValueError("native enrollment stopped before confirmation")
                data.extend(chunk)

        password = b"synthetic native Alipan operator password"
        for prompt, answer in ((b"Username: ", b"fixture-owner"),
                               (b"Display name: ", b"Ali native operator"),
                               (b"New password (hidden): ", password),
                               (b"Confirm password (hidden): ", password)):
            read_until(prompt)
            os.write(fd, answer + b"\n")
        read_until(b"Type the exact plan ID")
        plan = re.search(rb'"id":"([0-9a-f]{48})"', data)
        if not plan or password in data:
            raise ValueError("native enrollment plan or terminal redaction invalid")
        os.write(fd, plan[1] + b"\n")
        while True:
            exited, status = os.waitpid(pid, os.WNOHANG)
            if exited:
                break
            if time.monotonic() >= deadline:
                raise ValueError("native enrollment timed out after confirmation")
            time.sleep(0.02)
        waited = True
        if status != 0:
            raise ValueError("native enrollment failed")
    finally:
        os.close(fd)
        if not waited:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


if __name__ == "__main__":
    main(*sys.argv[1:])
