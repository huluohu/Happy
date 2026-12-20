"""Private framed exchange between the reviewed helper and its local container."""
import contextlib
import os
import selectors
import struct
import subprocess
import threading
import time

_FRAME_LIMIT = 18 << 10


def _exact(stream, count, send=None):
    fd = stream.fileno()
    was_blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        due = time.monotonic() + 5.0
        seen = bytearray()
        offset = 0
        with selectors.DefaultSelector() as selected:
            selected.register(fd, selectors.EVENT_WRITE if send is not None else selectors.EVENT_READ)
            while offset < count:
                left = due - time.monotonic()
                if left <= 0 or not selected.select(left):
                    raise TimeoutError("private setup exchange timed out")
                try:
                    if send is None:
                        data = os.read(fd, count - offset)
                        if not data:
                            raise ValueError("private setup exchange closed")
                        seen.extend(data)
                        offset += len(data)
                    else:
                        n = os.write(fd, send[offset:])
                        if not n:
                            raise ValueError("private setup exchange closed")
                        offset += n
                except (BlockingIOError, InterruptedError):
                    continue
        return bytes(seen)
    finally:
        os.set_blocking(fd, was_blocking)


def _initial(process, raw, expected):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _FRAME_LIMIT:
        raise ValueError("invalid private setup frame")
    packet = struct.pack(">I", len(raw)) + raw
    _exact(process.stdin, len(packet), packet)
    if _exact(process.stdout, len(expected)) != expected:
        raise ValueError("private setup prerequisites did not match")


def _pump(source, sink):
    try:
        while True:
            packet = os.read(source.fileno(), 4096)
            if not packet:
                return
            remaining = memoryview(packet)
            while remaining:
                count = os.write(sink.fileno(), remaining)
                if count == 0:
                    return
                remaining = remaining[count:]
    except (OSError, ValueError):
        pass
    finally:
        sink.close()


@contextlib.contextmanager
def run_baidu_sync_exchange(host, container, host_config, enrollment_config):
    """Own the two exact child processes; do not print either pipe's contents."""
    workers = []
    try:
        _initial(host, host_config, b"journal-bound\n")
        _initial(container, enrollment_config, b"journal-ready\n")
        for source, sink in ((host.stdout, container.stdin), (container.stdout, host.stdin)):
            worker = threading.Thread(target=_pump, args=(source, sink), daemon=True)
            worker.start()
            workers.append(worker)
        yield lambda: host.poll() is None and container.poll() is None
    finally:
        for child in (container, host):
            if child.poll() is None:
                child.terminate()
        for child in (container, host):
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for worker in workers:
            worker.join(timeout=1)
        for child in (container, host):
            child.stdin.close()
            child.stdout.close()
