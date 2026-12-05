#!/usr/bin/env python3
"""Run actual Samba SMB3 client against Happy's one-file loopback share."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

server,client=map(lambda x: str(Path(x).resolve()),sys.argv[1:3])
directory = len(sys.argv)==4 and sys.argv[3]=="directory"
def call(args, **kw):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=7, **kw)
def ready(p, port):
    for _ in range(60):
        if p.poll() is not None:
            raise RuntimeError("Happy did not start")
        try:
            with socket.create_connection(("127.0.0.1",port),.10):
                return
        except OSError:
            time.sleep(.05)
    raise RuntimeError("port not available")
def report(r,what):
    if r.returncode != 0: raise RuntimeError(what+": "+r.stdout[-2500:])

os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="happy-owned-smb-witness.") as tmp:
    tmp=Path(tmp)
    for d in ("source","secrets","downloads"):
        (tmp/d).mkdir(mode=0o700)
    src=tmp/"source"/"witness.bin"
    original=bytes(range(256))*13+b"Happy owned SMB read-only exact fixture\x00"
    src.write_bytes(original)
    if directory:
        nested=src.parent/"nested"
        nested.mkdir(mode=0o700)
        (nested/"second.bin").write_bytes(bytes([9,255,0,128]))
    auth=tmp/"secrets"/"credentials.json"
    passw=secrets.token_hex(24)
    who="fixture-user"
    auth.write_text(json.dumps(dict(username=who,password=passw)))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1",0))
        port=reservation.getsockname()[1]
    choice=f"--directory={src.parent}" if directory else f"--file={src}"
    args=[server,"smb-local",choice,f"--credentials={auth}",f"--port={port}"]
    with (tmp/"process.log").open("w+") as log:
        p=subprocess.Popen(args,cwd=tmp,stdout=log,stderr=log)
        try:
            try:
                ready(p,port)
            except RuntimeError:
                log.seek(0)
                raise RuntimeError("Happy SMB startup: "+log.read())
            checked=call([client,f"127.0.0.1:{port}",str(auth),str(src)]+(["directory"] if directory else []))
            report(checked,"independent signed SMB3.1.1 witness failed")
            print(checked.stdout.strip())
        finally:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try: p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill(); p.wait()
                    raise RuntimeError("Happy SMB did not stop cleanly")
        assert p.returncode==0
        try:
            with socket.create_connection(("127.0.0.1",port),.1):
                raise RuntimeError("Happy SMB listener retained after stop")
        except OSError:
            pass
