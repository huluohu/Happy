"""Private bounded pipe client for one exact stopped mounted-restore helper."""
import os
import select
import struct
import subprocess
import time


def build_scope(pins, target_roots, original_roots):
    all_roots = (*target_roots, *original_roots)
    if (len(pins) != 9 or len(target_roots) != 2 or len(original_roots) != 2
            or any(type(part) is not bytes or len(part) != 32 or not any(part) for part in pins)
            or any(type(root) not in (tuple, list) or len(root) != 2 or
                   any(type(x) is not int or not 0 < x < 1 << 64 for x in root) for root in all_roots)
            or len(set(map(tuple, all_roots))) != 4 or all_roots[0][0] == all_roots[1][0]):
        raise ValueError("mounted_ready_scope_unverified")
    return b"HPV9R001" + b"".join(pins) + struct.pack(">8Q", *(x for pair in all_roots for x in pair))


def bounded_helper_handshake(argv, env, request, verify, write_observation, *, timeout=145):
    """Run the attached, caller-verified helper, not the stopped Happy target.

    `verify(stage)` must inspect and revalidate the selected container, exact
    current custody and receipt pins. `write_observation` may only write a
    private unconfirmed/no-replay record, not a successful readiness record;
    it returns a function re-reading that record under host custody.
    """
    refused = "mounted_ready_helper_unconfirmed"
    if len(request) != 360 or not 0 < timeout <= 145 or not callable(verify) or not callable(write_observation):
        raise ValueError(refused)
    deadline = time.monotonic() + timeout

    def remain():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError(refused)
        return remaining

    verify("before_attach")
    remain()
    process = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0, close_fds=True)
    try:
        rx, tx = process.stdout.fileno(), process.stdin.fileno()
        os.set_blocking(rx, False)
        os.set_blocking(tx, False)

        def read(size, *, eof=False):
            readback = bytearray()
            while len(readback) < size:
                if not select.select([rx], [], [], remain())[0]:
                    raise ValueError(refused)
                try:
                    part = os.read(rx, size - len(readback))
                except BlockingIOError:
                    continue
                if not part and eof and not readback:
                    return b""
                if not part:
                    raise ValueError(refused)
                readback.extend(part)
            return bytes(readback)

        def send(data):
            pending = memoryview(data)
            while pending:
                if not select.select([], [tx], [], remain())[1]:
                    raise ValueError(refused)
                try:
                    wrote = os.write(tx, pending)
                except BlockingIOError:
                    continue
                if wrote <= 0:
                    raise ValueError(refused)
                pending = pending[wrote:]

        send(request)
        observed, checked_after, check_receipt, previous_nonce = None, False, None, set()
        for _ in range(257):
            kind = read(1)
            if kind == b"F":
                if observed is None or not checked_after or read(32) != observed:
                    raise ValueError(refused)
                process.stdin.close()
                if read(1, eof=True) or process.wait(timeout=remain()) != 0:
                    raise ValueError(refused)
                verify("after_exit")
                remain()
                if not check_receipt():
                    raise ValueError(refused)
                return observed
            if kind not in (b"C", b"O"):
                raise ValueError(refused)
            nonce = read(32)
            if nonce in previous_nonce:
                raise ValueError(refused)
            previous_nonce.add(nonce)
            if kind == b"C":
                verify("before_checkpoint_ack")
                if check_receipt is not None:
                    if not check_receipt():
                        raise ValueError(refused)
                    checked_after = True
            else:
                if observed is not None:
                    raise ValueError(refused)
                observed = read(32)
                if not any(observed):
                    raise ValueError(refused)
                verify("before_observation_write")
                check_receipt = write_observation(observed)
                verify("after_observation_write")
                if not callable(check_receipt) or not check_receipt():
                    raise ValueError(refused)
            send(b"A" + nonce)
        raise ValueError(refused)
    finally:
        process.stdin.close()
        process.stdout.close()
        if process.poll() is None:
            process.kill()  # only the local attach CLI child; never a Docker object
        process.wait(timeout=2)
