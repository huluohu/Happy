#!/usr/bin/env python3
"""Actual loopback UDP/Visitor witness using an owned fixture and verified binaries."""
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ADDR = "127.0.0.1"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Protocol(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"reply\x00\xff:" + data[::-1], self.client_address)


def datagram_exchange(process, relay, log):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError("Happy exited: " + log.read())
        nonce = secrets.token_bytes(512)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(.25)
            # Linux may otherwise autobind to the still-unopened destination
            # port and hand our request back as a loopback self-echo.
            sock.bind((ADDR, 0))
            if sock.getsockname()[1] == relay:
                continue
            sock.connect((ADDR, relay))
            try:
                sock.send(nonce)
                answer = sock.recv(2048)
            except (TimeoutError, ConnectionRefusedError):
                continue
            if answer != b"reply\x00\xff:" + nonce[::-1]:
                raise RuntimeError("unexpected UDP payload")
        return
    raise RuntimeError("no exact datagram response")


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def main():
    happy, frps, frpc = (Path(x).resolve() for x in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="happy-udp-witness-") as tmp:
        for mode in ("udp", "sudp"):
            with (socketserver.UDPServer((ADDR, 0), Protocol) as target,
                  socket.socket() as ctl_reservation,
                  socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay_reservation):
                ctl_reservation.bind((ADDR, 0))
                relay_reservation.bind((ADDR, 0))
                control, relay = ctl_reservation.getsockname()[1], relay_reservation.getsockname()[1]
                dest = target.server_address[1]
                assert len({control, relay, dest}) == 3
                ctl_reservation.close()
                relay_reservation.close()
                worker = threading.Thread(target=target.serve_forever, daemon=True)
                worker.start()
                try:
                    args = [str(happy), "frp-local", f"--mode={mode}", f"--control-port={control}",
                            f"--relay-port={relay}", f"--target-port={dest}", f"--frps-binary={frps}",
                            f"--frpc-binary={frpc}", f"--frps-sha256={digest(frps)}",
                            f"--frpc-sha256={digest(frpc)}"]
                    with (Path(tmp)/"happy.log").open("w+") as log:
                        process = subprocess.Popen(args, cwd=tmp, env={**os.environ, "TMPDIR": tmp},
                                                   stdout=log, stderr=log)
                        try:
                            for _ in range(3):
                                datagram_exchange(process, relay, log)
                        finally:
                            stop(process)
                        if process.returncode != 0:
                            raise RuntimeError(f"ungraceful Happy exit: {process.returncode}")
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as closed:
                        closed.bind((ADDR, relay))
                    if list(Path(tmp).glob("happy-private-frp-*")):
                        raise RuntimeError("temporary credentials left behind")
                    print(f"{mode}: three fresh exact UDP round trips; listener and credentials closed")
                finally:
                    target.shutdown()
                    worker.join()


if __name__ == "__main__":
    main()
