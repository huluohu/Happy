#!/usr/bin/env python3
"""Configure reviewed Baidu directory access for one standard Happy container."""

import argparse
import base64
import contextlib
import getpass
import http.server
import json
import os
import pathlib
import re
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

from baidu_host_profile import prepare_frame, stage_enrollment
from baidu_host_sync import run_baidu_sync_exchange
from baidu_host_relay_engine import checked_engine_session, transfer_callback, valid_callback

INSPECT = ('{"id":{{json .Id}},"image":{{json .Image}},'
           '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
           '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
           '"user":{{json .Config.User}},"running":{{json .State.Running}},'
           '"started":{{json .State.StartedAt}},"readOnly":{{json .HostConfig.ReadonlyRootfs}},'
           '"privileged":{{json .HostConfig.Privileged}},'
           '"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}}')
MESSAGES = {
    "received": (200, "授权回调已收到，尚未连接。请回到大喜，核对目录并确认授权。"),
    "declined": (200, "未授予百度网盘权限。请回到大喜查看状态。"),
    "invalid": (400, "授权回调无效。请回到原来的大喜页面。"),
    "inactive": (503, "本次授权已不再有效。请回到大喜，重新核对接入状态。"),
}


def check_private_inputs_outside_mounts(mounts, inputs):
    if not isinstance(mounts, list):
        raise ValueError("unexpected container mount roster")
    expected = {"/var/lib/happy": "volume", "/var/lib/happy-storage": "bind"}
    originals = {}
    for mount in mounts:
        if not isinstance(mount, dict):
            raise ValueError("unexpected container mount")
        kind, target, root = (mount.get(k) for k in ("Type", "Destination", "Source"))
        if target == "/tmp" and kind == "tmpfs":
            continue
        if target not in expected or target in originals or kind != expected[target] or mount.get("RW") is not True:
            raise ValueError("unexpected storage topology")
        if not isinstance(root, str) or not os.path.isabs(root) or os.path.realpath(root) != root or root == "/":
            raise ValueError("unverified storage source")
        originals[target] = root
    if originals.keys() != expected.keys() or len(set(originals.values())) != 2:
        raise ValueError("expected the original two storage roots")
    for path in inputs:
        canonical = os.path.realpath(path)
        if canonical != path or any(os.path.commonpath((root, canonical)) in (root, canonical) for root in originals.values()):
            raise ValueError("app material must stay outside backups")
    return tuple(sorted(originals.items()))


def capture(command, input_bytes=None, limit=128, timeout=5.0, env=None):
    if (not 0 < limit <= 8192 or input_bytes is not None and
            (not isinstance(input_bytes, bytes) or not 0 < len(input_bytes) <= 18 << 10)):
        raise ValueError("invalid local process frame")
    due = time.monotonic() + timeout
    proc = subprocess.Popen(command, shell=False, env=env,
                            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    output = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            os.set_blocking(proc.stdout.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ)
            offset = 0
            if proc.stdin is not None:
                os.set_blocking(proc.stdin.fileno(),False)
                selector.register(proc.stdin,selectors.EVENT_WRITE)
            while selector.get_map():
                remaining=due-time.monotonic()
                if remaining<=0:
                    raise TimeoutError("local process timed out")
                ready=selector.select(remaining)
                for key, event in ready:
                    if event==selectors.EVENT_WRITE:
                        try:
                            offset+=os.write(proc.stdin.fileno(),input_bytes[offset:offset+4096])
                        except (BlockingIOError,InterruptedError):
                            continue
                        if offset==len(input_bytes):
                            selector.unregister(proc.stdin)
                            proc.stdin.close()
                    elif event==selectors.EVENT_READ:
                        try:
                            part=os.read(proc.stdout.fileno(), min(1024,limit+1-len(output)))
                        except (BlockingIOError,InterruptedError):
                            continue
                        if not part:
                            selector.unregister(proc.stdout)
                            proc.stdout.close()
                        else:
                            output.extend(part)
                            if len(output)>limit:
                                raise ValueError("oversize local process output")
        if proc.wait(timeout=max(.001,due-time.monotonic()))!=0:
            raise ValueError("local process refused")
        return bytes(output)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if proc.stdin is not None:
            proc.stdin.close()
        proc.stdout.close()


def local_engine(path):
    socket_file = pathlib.Path(path)
    if (not socket_file.is_absolute() or str(socket_file)!=path or path.startswith("//") or
            os.path.realpath(path)!=path):
        raise ValueError("invalid local Engine socket")
    initial=os.lstat(path)
    if not stat.S_ISSOCK(initial.st_mode) or initial.st_uid not in (0,os.geteuid()) or initial.st_mode&0o002:
        raise ValueError("untrusted local Engine socket")
    binary=shutil.which("docker")
    if not binary or not os.path.isabs(binary):
        raise ValueError("Docker CLI not found")
    pinned=os.path.realpath(binary)
    if not os.path.isfile(pinned) or not os.access(pinned,os.X_OK):
        raise ValueError("Docker CLI not executable")
    # Explicit --host; ignore CLI contexts/settings that could replace it.
    env={k:v for k,v in os.environ.items() if k not in {
        "DOCKER_HOST","DOCKER_CONTEXT","DOCKER_TLS","DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH","DOCKER_CONFIG","DOCKER_API_VERSION"
    }}
    def local_command(argv):
        if not os.path.samestat(initial, os.lstat(path)):
            raise ValueError("local Docker socket replaced")
        return [pinned, "--host", "unix://"+path, *argv]

    def run(argv, raw=None, *, limit=128, timeout=5):
        return capture(local_command(argv), raw, limit, timeout, env)

    def spawn(argv):
        return subprocess.Popen(local_command(argv), env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    run.spawn = spawn
    return run


def callback_handler(hostport, path, deliver):
    class Callback(http.server.BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(4.5)
            super().setup()

        def log_message(self, *_args):
            pass

        def send_error(self, _code, _message=None, _explain=None):
            # The default parser includes the malformed request line in
            # its error response. Never echo callback material.
            self.reply("invalid")

        def do_GET(self):
            full=self.path.partition("?")
            line=self.requestline.split(" ")
            if (len(line)!=3 or line[1]!=self.path or self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[hostport]
                or self.headers.get_all("Content-Length") not in (None,["0"])
                or self.headers.get_all("Transfer-Encoding") is not None or self.headers.get_all("Trailer") is not None
                or full[0]!=path or full[1]!="?" or not 1<=len(full[2])<=12000):
                outcome="invalid"
            else:
                try:
                    outcome=deliver(full[2].encode("ascii"))
                except (UnicodeError, OSError, ValueError, subprocess.SubprocessError):
                    outcome="inactive"
            self.reply(outcome)

        def reply(self, outcome):
            status, text=MESSAGES.get(outcome,MESSAGES["inactive"])
            body=text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type","text/plain; charset=utf-8")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Connection","close")
            self.end_headers()
            self.wfile.write(body)
    return Callback


class CallbackServer(http.server.HTTPServer):
    def handle_error(self, _request, _client_address):
        pass


@contextlib.contextmanager
def sync_exchange(run, inspect, selection, source, custody, profile_path, raw, journal, identity, fingerprint):
    if not checked_engine_session(inspect(), selection) or custody() != source:
        raise ValueError("expected the reviewed original container")
    enrollment = json.loads(raw)
    profile = json.loads(base64.b64decode(enrollment["profile"], validate=True))
    enrollment["version"] = 2
    local = {"version": 1, "directory": journal, "identity": identity, "fingerprint": fingerprint,
             "app": profile["clientId"], "folder": profile["folder"]}
    config = json.dumps(local, separators=(",", ":")).encode("utf-8")
    staged = json.dumps(enrollment, separators=(",", ":")).encode("ascii")
    with tempfile.TemporaryDirectory(prefix=".happy-journal-", dir=os.path.dirname(profile_path)) as temp:
        executable = os.path.join(temp, "happy")
        run(["cp", selection["id"]+":/usr/local/bin/happy", executable], timeout=20)
        metadata = os.lstat(executable)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_nlink != 1
                or not 0 < metadata.st_size <= (150 << 20) or custody() != source
                or not checked_engine_session(inspect(), selection)):
            raise ValueError("cannot verify the exact running image's host helper")
        os.chmod(executable, 0o700)
        host = subprocess.Popen([executable, "baidu-host-journal-in"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env={"PATH": os.defpath, "LANG": "C.UTF-8"})
        try:
            bridge = run.spawn(["exec", "--interactive", "--user", "10001:10001", selection["id"],
                                "/usr/local/bin/happy", "baidu-container-sync-in"])
        except BaseException:
            host.kill()
            host.wait()
            host.stdin.close()
            host.stdout.close()
            raise
        with run_baidu_sync_exchange(host, bridge, config, staged) as alive:
            yield alive


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine",default="/run/docker.sock",help="exact local Docker Unix socket")
    parser.add_argument("--container",required=True,help="full container ID from the reviewed installation")
    parser.add_argument("--image-id",required=True,help="immutable locally recorded Happy image ID")
    parser.add_argument("--project",required=True)
    parser.add_argument("--callback",required=True,help="exact approved HTTP 127.0.0.1 callback")
    parser.add_argument("--profile",required=True)
    parser.add_argument("--profile-sha256",required=True)
    parser.add_argument("--key-file",required=True)
    parser.add_argument("--key-sha256",required=True)
    parser.add_argument("--sync-journal", help="original private host journal outside both Happy mounts")
    parser.add_argument("--sync-journal-identity")
    parser.add_argument("--sync-journal-fingerprint")
    args = parser.parse_args()
    journal_inputs = (args.sync_journal, args.sync_journal_identity, args.sync_journal_fingerprint)
    sync = any(v is not None for v in journal_inputs)
    if sync and (not all(journal_inputs) or not os.path.isabs(args.sync_journal) or
                 any(not re.fullmatch(r"[0-9a-f]{64}", v) for v in journal_inputs[1:])):
        raise ValueError("sync requires the original journal and both reviewed pins")
    run=local_engine(args.engine)
    if not re.fullmatch(r"[0-9a-f]{64}",args.container) or not valid_callback(args.callback):
        raise ValueError("invalid selection")
    def inspect():
        return json.loads(run(["container","inspect","--format",INSPECT,args.container], limit=8192))
    current=inspect()
    selection={"id":args.container,"image":args.image_id,"project":args.project,"started":current.get("started")}
    if not checked_engine_session(current,selection):
        raise ValueError("not the reviewed, healthy installation")
    address=urllib.parse.urlsplit(args.callback)
    # App key bytes come only from the reviewed local private file.
    if sys.stdin.isatty():
        ticket=getpass.getpass("在大喜生成的一次性接入码：")
    else:
        ticket=sys.stdin.buffer.readline(48).rstrip(b"\n").decode("ascii")
    def custody():
        return check_private_inputs_outside_mounts(
            json.loads(run(["container","inspect","--format","{{json .Mounts}}",args.container],limit=8192)),
            (args.profile,args.key_file) + ((args.sync_journal,) if sync else ()))
    source=custody()
    raw=prepare_frame(ticket,args.profile,args.key_file,args.profile_sha256,args.key_sha256,args.callback)
    outcome = None
    def deliver(query):
        nonlocal outcome
        result=transfer_callback(inspect,run,selection,args.callback,query)
        if result in ("received", "declined"):
            outcome = result
        return result
    with CallbackServer(("127.0.0.1",address.port),
                                callback_handler(address.netloc,address.path,deliver)) as httpd:
        if httpd.socket.family != socket.AF_INET or custody() != source:
            raise ValueError("the local setup was not staged")
        if sync:
            handoff = sync_exchange(run, inspect, selection, source, custody, args.profile, raw, *journal_inputs)
        else:
            if not stage_enrollment(inspect, run, selection, raw) or custody() != source:
                raise ValueError("the local setup was not staged")
            handoff = contextlib.nullcontext(lambda: True)
        with handoff as alive:
            print("请回到大喜确认接入，再完成百度网盘授权。", flush=True)
            deadline = time.monotonic()+300
            while outcome is None and time.monotonic() < deadline and alive():
                httpd.timeout = min(1.0, max(.001, deadline-time.monotonic()))
                httpd.handle_request()
            if outcome is None:
                raise ValueError("no confirmed local callback")
            if sync and outcome == "received":
                print("保持此助手运行以允许同步；关闭后，大喜将停止写入。", flush=True)
                while alive():
                    if custody() != source or not checked_engine_session(inspect(), selection):
                        raise ValueError("the reviewed container changed")
                    time.sleep(1)


if __name__=="__main__":
    try:
        main()
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError, KeyboardInterrupt):
        print("未完成百度网盘本地接入。请核对容器、登记的回调和主机文件，然后回到大喜重新检查。", file=sys.stderr)
        sys.exit(1)
