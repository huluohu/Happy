#!/usr/bin/env python3
"""Owned stock Docker callback transport fixture (never exchanges with Baidu)."""

import errno
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
API = "/api/cloud-storage/baidu/"
OWNER = "owned-happy"
PASSWORD = "own synthetic fixture phrase 84"
KEY = "owned-not-a-real-baidu-key"


def require(cond, message):
    if not cond:
        raise RuntimeError(message)


def response_data(response):
    raw = response.read(131073)
    if response.status == 204:
        require(not raw, "HTTP 204 unexpectedly returned a body")
        return response.status, None
    require(len(raw) <= 131072, "Owned management response exceeded the limit")
    return response.status, json.loads(raw)


def execute(argv, *, stage, stdin=None, env=None, timeout=90):
    result = subprocess.run(argv, input=stdin, capture_output=True, env=env, timeout=timeout)
    require(result.returncode == 0, stage + " failed")
    return result.stdout


def port():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def ceremony(cmd, env):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(cmd[0], cmd, env)
    deadline = time.monotonic() + 40
    output = bytearray()
    accepted = False
    receipt = None
    try:
        while time.monotonic() < deadline:
            if not select.select([fd],[],[],.2)[0]:
                continue
            try:
                chunk = os.read(fd,4096)
            except OSError as e:
                if e.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            output.extend(chunk)
            require(len(output)<32768,"owner enrollment output limit")
            for line in output.split(b"\n")[:-1]:
                if line.startswith(b"{"):
                    record = json.loads(line)
                    receipt = record.get("job",receipt)
                    plan = record.get("plan")
                    if (not accepted and b"Type the exact plan ID" in output and plan and
                            plan.get("operation")=="identity.local_initialize" and re.fullmatch(r"[a-f0-9]{48}",plan.get("id",""))):
                        os.write(fd,(plan["id"]+"\n").encode())
                        accepted = True
        end, status = os.waitpid(pid,0) if time.monotonic()<deadline else os.waitpid(pid,os.WNOHANG)
        require(end==pid and os.waitstatus_to_exitcode(status)==0 and accepted and receipt and receipt.get("status")=="succeeded"
                and PASSWORD.encode() not in output,
                "owned local-account confirmation failed")
        pid=None
    finally:
        os.close(fd)
        if pid is not None:
            try:
                os.kill(pid,signal.SIGTERM)
                os.waitpid(pid,0)
            except (ProcessLookupError,ChildProcessError):
                pass


def tls_files(directory):
    ca,key,leaf,leafkey,csr,ext=(directory/name for name in ("ca.pem","ca.key","leaf.pem","leaf.key","leaf.csr","leaf.ext"))
    ext.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
    run=lambda args:execute(["openssl",*map(str,args)],stage="owned CA/leaf generation",timeout=15)
    run(["req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=Owned Happy Engine Test CA",
         "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
         "-days","1","-keyout",key,"-out",ca])
    run(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",leafkey,"-out",csr])
    run(["x509","-req","-in",csr,"-CA",ca,"-CAkey",key,"-CAcreateserial","-days","1","-extfile",ext,"-out",leaf])
    bundle=json.dumps({"certificatePEM":leaf.read_text()+ca.read_text(),"privateKeyPEM":leafkey.read_text()}).encode()
    return ca,bundle


def main(image):
    require(sys.flags.optimize==0 and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_REPOSITORY")=="huluohu/Happy" and os.environ.get("GITHUB_REF")=="refs/heads/main"
            and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_SHA")==execute(
                ["git","rev-parse","HEAD"],stage="checkout identity").decode().strip(),"owned hosted push required")
    require(re.fullmatch("happy-baidu-owned:[a-f0-9]{40}",image) is not None,"owned image only")
    engine=["docker","--host","unix:///run/docker.sock"]
    engine_env={k:v for k,v in os.environ.items() if k not in {
        "DOCKER_HOST","DOCKER_CONTEXT","DOCKER_TLS","DOCKER_TLS_VERIFY","DOCKER_CERT_PATH","DOCKER_CONFIG","DOCKER_API_VERSION"}}
    def docker(args, *, name, stdin=None, timeout=90):
        return execute(engine+args,stage=name,stdin=stdin,env=engine_env,timeout=timeout)
    image_id=docker(["image","inspect","--format","{{.Id}}",image],name="local candidate image").decode().strip()
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",image_id) is not None,"unverified image")
    with tempfile.TemporaryDirectory(prefix="happy-baidu-owned-") as tmp:
        directory=Path(tmp); media=directory/"media"; media.mkdir()
        execute(["sudo","-n","chown","10001:10001",str(media)],stage="owned fixture file root")
        ca,tls=tls_files(directory)
        project="happy-baidu-fixture-"+secrets.token_hex(6)
        web_port,cb_port=port(),port()
        require(web_port!=cb_port,"fixture ports were not distinct")
        callback=f"http://127.0.0.1:{cb_port}/baidu/owned-callback"
        origin=f"https://localhost:{web_port}"
        subnet=f"172.29.{int(project[-2:],16)}.0/24"
        compose_env={**engine_env,"COMPOSE_DISABLE_ENV_FILE":"1","HAPPY_HUB_REPOSITORY":"docker.io/fixture/unused",
                     "HAPPY_HUB_INDEX":"0"*64,"HAPPY_HUB_ARCH":"amd64","HAPPY_PORT":str(web_port),
                     "HAPPY_STORAGE_SUBNET":subnet,"HAPPY_STORAGE_DIR":str(media)}
        prefix=["compose","--project-directory",str(ROOT),"-p",project]
        rendered=json.loads(execute(engine+prefix+["-f",str(ROOT/"docker-compose.yml"),"config","--format","json"],
                                   stage="root Compose render",env=compose_env))
        service=rendered["services"]["happy"]
        require(service["image"]=="docker.io/fixture/unused@sha256:"+"0"*64 and service["pull_policy"]=="never"
                and len(service["volumes"])==2 and service["read_only"] is True,"root Compose boundary changed")
        # Only the image reference is local, not a Hub publish/pull or user override.
        service["image"]=image
        model=directory/"exact-local-image.json"; model.write_text(json.dumps(rendered))
        launch=prefix+["-f",str(model)]
        dc=lambda args,**kwargs:docker(launch+args,**kwargs)
        policy=json.dumps({"version":1,"source":"owned CI fixture","license":"CC0","entries":["banned owned fixture"]}).encode()
        owner=json.dumps({"username":OWNER,"displayName":"Owned test","newPassword":PASSWORD,"confirmPassword":PASSWORD}).encode()
        importer=(ROOT/"docker/receive-private-file.sh").read_text()
        helper=None
        try:
            for leaf,raw in [("management-tls.json",tls),("management-ca.pem",ca.read_bytes()),
                             ("password-policy.json",policy),("owner-input.json",owner)]:
                pin=[hashlib.sha256(raw).hexdigest()] if leaf.startswith("management-") else []
                dc(["run","--rm","--no-deps","-T","--entrypoint","/bin/sh","happy","-c",importer,"--",leaf,*pin],
                   name="owned private input "+leaf,stdin=raw)
            ceremony(engine+launch+["run","--rm","--no-deps","-it","happy","-data","/var/lib/happy","-identity-action",
                     "initialize","-identity-input","/var/lib/happy/owner-input.json","-password-policy","/var/lib/happy/password-policy.json"],engine_env)
            dc(["run","--rm","--no-deps","-T","--entrypoint","/bin/rm","happy","-f","/var/lib/happy/owner-input.json"],
               name="retire owned input")
            dc(["up","-d","--no-build","--wait","--wait-timeout","55"],name="stock Engine split-root HTTPS startup")
            cid=dc(["ps","-q","--no-trunc","happy"],name="owned container identity").decode().strip()
            require(re.fullmatch(r"[a-f0-9]{64}",cid) is not None and image_id==docker(
                ["container","inspect","--format","{{.Image}}",cid],name="exact running candidate").decode().strip(),"image identity changed")
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            stamp=""
            def ui(path,data=None,method="GET"):
                headers={"Origin":origin,"Sec-Fetch-Site":"same-origin"}
                if stamp:headers["X-Happy-Session"]=stamp
                if data is not None:headers["Content-Type"]="application/json"
                req=urllib.request.Request(origin+path,headers=headers,method=method,
                                           data=None if data is None else json.dumps(data).encode())
                try:
                    with opener.open(req,timeout=5) as r:return response_data(r)
                except urllib.error.HTTPError as e:
                    return e.code,None
            require(ui("/api/auth/mode")[1].get("kind")=="local-account","owner mode not enrolled")
            require(ui("/api/login",{"username":OWNER,"password":PASSWORD},"POST")[0]==200,"owned HTTPS login")
            stamp=ui("/api/state")[1]["sessionStamp"]
            p,k=directory/"profile.json",directory/"app-key"
            k.write_text(KEY)
            k.chmod(0o600)
            sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()

            def drive(sync, exact_callback, opts=()):
                nonlocal helper
                p.write_text(json.dumps({"version":1,"clientId":"owned-engine-app","folder":"/owned","callback":exact_callback}))
                p.chmod(0o600)
                original=ui(API+"status")[1]
                require(original.get("baiduContainerEnrollment") is True and
                        (not sync or original.get("baiduContainerSyncEnrollment") is True),"qualified container did not open setup")
                mode="sync/" if sync else ""
                action="setup/container/"
                ticket=ui(API+action+mode+"prepare",method="POST")[1]["ticket"]
                helper=subprocess.Popen([sys.executable,"-B",str(ROOT/"docker/baidu-directory-enroll.py"),"--container",cid,
                    "--image-id",image_id,"--project",project,"--callback",exact_callback,
                    "--profile",str(p),"--profile-sha256",sha(p),"--key-file",str(k),"--key-sha256",sha(k),*opts],
                    stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=engine_env)
                helper.stdin.write((ticket+"\n").encode())
                helper.stdin.close()
                until=time.monotonic()+22
                while True:
                    status,_=ui(API+action+mode+"confirm",method="POST")
                    if status==200:break
                    require(status==412 and helper.poll() is None and time.monotonic()<until,"trusted host-to-container handoff")
                    time.sleep(.2)
                selection=ui(API+"status")[1]
                require(selection.get("folder")=="/owned" and selection.get("connected") is False
                        and selection.get("baiduManagedSync" if sync else "baiduManagedReadonly") is True
                        and not selection.get("baiduUpload"),"unreviewed connection appeared")
                require(selection.get("baiduScheduleUpload") is True if sync else not selection.get("baiduScheduleUpload"),
                        "the original journal did not admit only the selected capability")
                if sync:
                    for schedule in ("upload-schedule", "pair-schedule"):
                        status, schedule_state=ui(API+schedule+"/status")
                        require(status==200 and schedule_state.get("state")=="idle",
                                "confirmed managed sync did not reach the original scheduler")
                status, exact=ui(API+"directory/begin-reviewed",{"folder":"/owned","callback":exact_callback,"appId":"owned-engine-app",
                    "installedSelection":selection["baiduInstalledSelection"]},"POST")
                require(status==200,"protected directory review")
                target=urllib.parse.urlsplit(exact["url"])
                query=urllib.parse.parse_qs(target.query)
                require(target.hostname=="pan.baidu.com" and query.get("redirect_uri")==[exact_callback],"unexpected provider consent")
                # Never request the provider URL or finish the synthetic exchange.
                owned=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with owned.open(exact_callback+"?"+urllib.parse.urlencode({"state":query["state"][0],"code":"owned-engine-callback"}),timeout=12) as r:
                    require(r.status==200 and b"owned-engine-callback" not in r.read(2048),"local callback not received")
                if not sync:
                    require(helper.wait(timeout=7)==0,"host callback receipt did not resolve")
                fresh=ui(API+"status")[1]
                require(fresh.get("ready") is True and fresh.get("connected") is False,"callback did not wait for explicit owner exchange")
                require(ui(API+"directory/cancel",{"review":fresh["baiduDirectoryReview"]},"POST")[0]==200,"owner could not cancel callback")
                require(ui(API+action+"reset",{"selection":selection["baiduInstalledSelection"]},"POST")[0]==412,
                        "an earlier selection reset a newer review")
                ended=ui(API+"status")[1]
                require(ended.get("baiduContainerReselect") is True and ended.get("connected") is False,
                        "configured disconnected selection cannot be replaced")
                require(ui(API+action+"reset",{"selection":ended["baiduInstalledSelection"]},"POST")[0]==204,
                        "owner could not retire the reviewed configuration without logout")
                if sync:
                    require(helper.wait(timeout=7)==0,"reset did not retire the owned host broker")
                last=ui(API+"status")[1]
                require(last.get("available") is False and last.get("baiduContainerEnrollment") is True,
                        "configuration remained active or administrator had to sign in again")

            drive(False, callback)
            print("PASS: stock Engine root Compose (local image), actual owner HTTPS, native stdin/same-UID socket and exact loopback callback. No provider network or token exchange.",flush=True)
            journal=directory/"original-journal"; journal.mkdir(mode=0o700)
            initializer=directory/"happy-fixture"
            docker(["cp",cid+":/usr/local/bin/happy",str(initializer)],name="copy exact owned fixture binary")
            initializer.chmod(0o700)
            pins=json.loads(execute([str(initializer),"baidu-upload-journal","--init-new",str(journal)],
                                   stage="initialize owned original journal"))
            sync_port=port()
            require(sync_port not in (web_port,cb_port),"sync fixture callback collided")
            drive(True, f"http://127.0.0.1:{sync_port}/baidu/owned-callback", ["--sync-journal",str(journal),"--sync-journal-identity",pins["uploadJournalIdentity"],
                         "--sync-journal-fingerprint",pins["uploadJournalFingerprint"]])
            require(sorted(f.name for f in journal.iterdir())==["baidu-journal.identity"],"pre-consent flow wrote an upload reservation")
            print("PASS: same stock Engine, separately reviewed sync choice and pinned host journal, local callback, no pre-consent write, and exact cancellation. No provider network or token exchange.",flush=True)
        finally:
            if helper is not None and helper.poll() is None:
                helper.terminate()
                try:helper.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    helper.kill()
                    helper.wait()
            dc(["down","--volumes","--remove-orphans"],name="remove only owned fixture project")
            execute(["sudo","-n","chown",f"{os.getuid()}:{os.getgid()}",str(media)],stage="return owned fixture file root")


if __name__=="__main__":
    try:
        require(len(sys.argv)==2,"exact local test image required")
        main(sys.argv[1])
    except (RuntimeError,OSError,ValueError,KeyError,AttributeError,TypeError,subprocess.SubprocessError) as err:
        if isinstance(err,RuntimeError): print(str(err),file=sys.stderr)
        else:
            # A source line and exception class locate the failure without
            # logging URLs, response bodies, callback state, or helper input.
            tb = err.__traceback__
            line = 0
            while tb is not None:
                if tb.tb_frame.f_code.co_filename == __file__:
                    line = tb.tb_lineno
                tb = tb.tb_next
            print(f"Owned Docker Baidu fixture failed without proof "
                  f"({type(err).__name__}, source line {line}).",file=sys.stderr)
        sys.exit(1)
