#!/usr/bin/env python3
"""Own TLS CA, real native roles, and actual Chromium. Linux-only QA.
Usage: script HAPPY FRPS FRPC CHROMIUM [--visitor-only-status]
Requires OpenSSL, certutil and websocket-client.
"""
import contextlib
import errno
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import websocket

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("frp_native_fixture", here/"test-frp-separate-peers.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
CHROME = str(Path(sys.argv[4]).resolve())
OWNER = "frp-owned-test"
PASSWORD = "synthetic lifecycle caretaker phrase"
PATH = "/.well-known/happy-frp-readiness"
BODY = b"owned FRP proof bytes \x00\xff"
PORT_COUNT = 4


def until(fn, timeout=16):
    expiry = time.monotonic()+timeout
    while time.monotonic()<expiry:
        result = fn()
        if result:
            return result
        time.sleep(.16)
    raise AssertionError("condition did not become true")


def write_private(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w") as f:
        f.write(value)


def enroll(home, uid=None):
    data = home/"data"; data.mkdir(mode=0o700)
    policy = home/"policy.json"
    write_private(policy, json.dumps({"version":1,"source":"FRP owned fixture","license":"test authored","entries":["synthetic blocked phrase only"]}))
    if uid is not None:
        for entry in (data, policy): os.chown(entry, uid, uid)
    command = (base.HAPPY, "-data", str(data), "-identity-action", "initialize-interactive", "-password-policy", str(policy))
    prompts = [(rb"Username: ", OWNER.encode()), (rb"Display name: ", b"FRP fixture"), (rb"New password \(hidden\): ", PASSWORD.encode()),
               (rb"Confirm password \(hidden\): ", PASSWORD.encode()), (rb"Type the exact plan ID to confirm; any other line cancels: ([A-Za-z0-9_-]+)", None)]
    pid, fd = pty.fork()
    if not pid:
        if uid is not None:
            os.setgroups([]); os.setgid(uid); os.setuid(uid)
        os.execv(command[0], command)
    buffer = b""; seen = b""; waited = False
    try:
        end = time.monotonic()+24
        while time.monotonic()<end and select.select([fd], [], [], max(0, end-time.monotonic()))[0]:
            try:
                data_read = os.read(fd, 32768)
            except OSError as e:
                if e.errno != errno.EIO: raise
                break
            if not data_read: break
            buffer += data_read; seen += data_read
            while prompts and (m := re.search(prompts[0][0], buffer)):
                _, response = prompts.pop(0)
                os.write(fd, (m[1] if response is None else response)+b"\n")
                buffer = buffer[m.end():]
        if b'"job":' not in seen or prompts:
            raise AssertionError("owner not enrolled: "+seen[-380:].decode(errors="replace").replace(PASSWORD, "[synthetic secret]"))
        assert PASSWORD.encode() not in seen
        _, status = os.waitpid(pid, 0); waited = True
        assert status == 0
        return data
    finally:
        os.close(fd)
        if not waited:
            try: os.kill(pid, signal.SIGKILL)
            except ProcessLookupError: pass
            os.waitpid(pid, 0)


class Browser:
    def __init__(self, ws):
        self.ws = ws
        self.seq=0

    def call(self, method, **params):
        self.seq+=1
        self.ws.send(json.dumps(dict(id=self.seq, method=method, params=params)))
        while True:
            row=json.loads(self.ws.recv())
            if row.get("id")==self.seq:
                assert "error" not in row, row
                result=row["result"]
                if "exceptionDetails" in result:
                    raise AssertionError(result["exceptionDetails"].get("text"))
                return result

    def js(self, expression):
        return self.call("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True).get("result",{}).get("value")

    def after(self, expression):
        try:
            return until(lambda: self.js(expression) is True, timeout=17)
        except AssertionError as e:
            raise AssertionError(expression + ": " + str(self.js("document.body?.innerText.slice(-650)"))) from e

    def state(self, role, state):
        self.after(f'document.querySelector(\'[data-testid="frp-peer-{role}"]\')?.dataset.state === "{state}"')


def browser_targets(port):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
            return json.load(r)
    except OSError:
        return None


def run_trial(visitor_only_status=False):
    accepted = threading.Event()
    good = threading.Event()
    visits = []
    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            visits.append(self.path)
            if self.path != PATH: self.send_error(404); return
            payload=BODY if good.is_set() else b"unexpected bytes"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            if good.is_set(): accepted.set()
        def log_message(self, *_): pass
    with tempfile.TemporaryDirectory(prefix="happy-frp-ui-") as tmp, contextlib.ExitStack() as cleanup, http.server.ThreadingHTTPServer((base.HOST, 0), Target) as target:
        root=Path(tmp)
        thread=threading.Thread(target=target.serve_forever, daemon=True);thread.start()
        cleanup.callback(target.shutdown)
        listener_paths={}
        with contextlib.ExitStack() as ports:
            ctl, visitor, web, debug = [ports.enter_context(base.reserve(base.CONTROL_IP if i==0 else base.HOST)).getsockname()[1] for i in range(PORT_COUNT)]
        status=root/"status";status.mkdir(mode=0o700)
        role_status = dict.fromkeys(("relay", "connector", "visitor"), status)
        if visitor_only_status:
            for role in ("relay", "connector"):
                role_status[role] = root / (role + "-status")
                role_status[role].mkdir(mode=0o700)

        def separate_role_status(role, expected):
            try:
                return (role_status[role] / (role + ".status")).read_text().split()[1:] == [expected]
            except FileNotFoundError:
                return False
        shared, wrong, token = (secrets.token_hex(32) for _ in range(3))
        for role in ("relay","connector","visitor"):
            dest = base.credentials(root, role, base.CONTROL_IP if role=="relay" else None)
            listener_paths[role]=dest
            (dest/"token").write_text(token)
            if role!="relay": (dest/"visitor-secret").write_text(shared if role=="connector" else wrong)
            for f in dest.iterdir(): f.chmod(0o600)
        # Separate HTTPS server leaf; visitor credentials above remain client-only.
        mgmt = base.credentials(root, "management", base.HOST)
        tls=root/"management.json"
        write_private(tls, json.dumps({"certificatePEM": (mgmt/"role-cert.pem").read_text(), "privateKeyPEM": (mgmt/"role-key.pem").read_text()}))
        ca=root/"owned-ca.pem"; (root/"owned-ca-key.pem").unlink()
        nss=root/"profile-home"/".pki"/"nssdb";nss.mkdir(mode=0o700,parents=True)
        browser_env={**os.environ, "HOME":str(root/"profile-home")}
        subprocess.run(["certutil","-N","-d",f"sql:{nss}","--empty-password"],env=browser_env,check=True,capture_output=True)
        subprocess.run(["certutil","-A","-d",f"sql:{nss}","-n","Happy-owned-fixture","-t","C,,","-i",str(ca)],env=browser_env,check=True,capture_output=True)
        data=enroll(root)
        origin=f"https://{base.HOST}:{web}"
        env={**os.environ,"TMPDIR":str(root)}
        def stop(p):
            if p.poll() is None: p.terminate()
            try:p.wait(5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        def spawn(name, args, proc_env=env):
            log=root/(name+".log")
            with log.open("wb") as out:
                p=subprocess.Popen(args,env=proc_env,cwd=root,stdout=out,stderr=out)
            cleanup.callback(stop,p)
            return p,log
        manage,console=spawn("manager",[base.HAPPY,"-data",str(data),"-listen",f"{base.HOST}:{web}","-management-origin",origin,"-management-tls-input",str(tls),"-frp-peer-status-dir",str(status)])
        def start(role):
            binary=base.FRPS if role=="relay" else base.FRPC
            options=[base.HAPPY,"frp-peer","--mode=stcp",f"--role={role}",f"--binary={binary}",f"--sha256={base.digest(binary)}",
                f"--credentials={listener_paths[role]}",f"--control-ip={base.CONTROL_IP}",f"--control-port={ctl}",f"--status-dir={role_status[role]}"]
            if role=="connector":options+=[f"--target-port={target.server_port}"]
            if role=="visitor":options+=[f"--visitor-port={visitor}",f"--probe-sha256={hashlib.sha256(BODY).hexdigest()}"]
            return spawn(role,options)
        def ready():
            if manage.poll() is not None:raise AssertionError(console.read_text()[-1200:])
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca))).open(origin+"/api/frp-peer/status",timeout=1):
                    raise AssertionError("anonymous request unexpectedly accepted")
            except urllib.error.HTTPError as e:return e.code==403
            except urllib.error.URLError:return False
        until(ready)
        chrome,chromelog=spawn("chrome",[CHROME,"--no-sandbox","--disable-gpu","--no-proxy-server","--disable-background-networking",
            "--disable-component-update","--no-first-run",f"--remote-debugging-port={debug}",f"--user-data-dir={root/'chromium'}","about:blank"],browser_env)
        tabs=until(lambda:browser_targets(debug))
        ws=websocket.create_connection(tabs[0]["webSocketDebuggerUrl"],timeout=12,suppress_origin=True)
        cleanup.callback(ws.close)
        page=Browser(ws)
        assert not page.call("Page.navigate",url=origin+"/").get("errorText")
        page.after('Boolean(document.getElementById("login-username") && document.getElementById("login-password"))')
        page.js('''(()=>{const values='''+json.dumps([OWNER,PASSWORD])+''';for(const [i,id] of ["login-username","login-password"].entries()){const el=document.getElementById(id);el.value=values[i];el.dispatchEvent(new Event("input",{bubbles:true}));}document.getElementById("login-password").form.requestSubmit()})()''')
        page.after('''!document.getElementById("login-password") && [...document.querySelectorAll(".navigation-destination")].some(x=>x.textContent.includes("M23"))''')
        page.js('''[...document.querySelectorAll(".navigation-destination")].find(x=>x.textContent.includes("M23")).click()''')
        page.state("visitor","unknown")
        relay,_=start("relay");connector,_=start("connector");vp,_=start("visitor")
        for role in ("relay", "connector"):
            until(lambda: separate_role_status(role, "running"))
            page.state(role, "unknown" if visitor_only_status else "running")
        page.state("visitor","probe-failed")
        assert visits==[], visits
        print("PASS real Chromium: processes are distinct from an authorized visitor request; wrong key reaches no target",flush=True)
        vkey=listener_paths["visitor"]/"visitor-secret"
        vkey.unlink()
        page.state("visitor","revoked");until(lambda:vp.poll() is not None)
        assert vp.returncode!=0
        write_private(vkey,shared)
        time.sleep(1.2);assert vp.poll() is not None
        page.state("visitor","revoked")
        vp,_=start("visitor")
        until(lambda:len(visits)>0);page.state("visitor","probe-failed")
        good.set()
        page.state("visitor","probe-match");assert accepted.is_set() and set(visits)=={PATH}
        valid = page.js('''(async()=>{const s=await (await fetch("/api/state")).json();const p="/api/frp-peer/status";const auth={"X-Happy-Owner":s.ownerStamp,"X-Happy-Session":s.sessionStamp};let out=[];for (const [url, options] of [[p,{headers:auth}],[p+"?x",{headers:auth}],[p,{headers:{...auth,"X-Happy-Owner":"0".repeat(64)}}],[p,{method:"POST",headers:auth}]]){const r=await fetch(url,options);out.push([r.status,r.headers.get("Cache-Control"),await r.json()]);}return out})()''')
        assert [x[0] for x in valid]==[200,400,403,405], valid
        assert valid[0][1]=="no-store" and valid[0][2]=={
            "enabled":True, "visitor":"probe-match",
            "relay":"unknown" if visitor_only_status else "running",
            "connector":"unknown" if visitor_only_status else "running",
        }
        if visitor_only_status:
            # Positive evidence of a live visitor path does not establish
            # that this console can monitor either independently scoped role.
            for role in ("relay", "connector"):
                assert separate_role_status(role, "running")
                page.state(role,"unknown")
            page.after("""document.querySelector('[data-testid="frp-peer-panel"]')?.textContent.includes('仅查看本机部署')""")
            print("PASS the visitor probe matches, while separately monitored processes remain unknown in this browser",flush=True)
        print("PASS exact target bytes, HTML owner login, read-only closed JSON, forged owner stamp and mutation denied",flush=True)
        vkey.unlink()
        page.state("visitor","revoked");until(lambda:vp.poll() is not None)
        stop(connector)
        until(lambda: separate_role_status("connector", "stopped"))
        page.state("connector","unknown" if visitor_only_status else "stopped")
        final_count=len(visits);time.sleep(1.2);assert len(visits)==final_count
        assert all(secret not in console.read_text() for secret in (token,shared,wrong))
        print("PASS credential withdrawal reaches the actual console, no subsequent target requests; connector stop respects status scope",flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6) or (len(sys.argv) == 6 and sys.argv[5] != "--visitor-only-status"):
        raise SystemExit(__doc__)
    run_trial(visitor_only_status=len(sys.argv) == 6)
