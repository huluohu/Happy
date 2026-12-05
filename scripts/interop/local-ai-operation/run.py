"""Genuine Happy and Chromium; owned inference and TCP or shared HTTP fixtures."""
import base64
from contextlib import ExitStack, contextmanager, closing
import http.cookiejar
from html.parser import HTMLParser
from urllib.parse import urlencode, urlsplit
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import hashlib
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from urllib.error import HTTPError

binary,chrome=map(lambda x:str(Path(x).resolve(strict=True)),sys.argv[1:3])
mode = sys.argv[3] if len(sys.argv)==4 else ""
wss_mode = mode in ("https-wss","https-wss-auth","https-wss-basic")
basic_protected = mode in ("https-auth-basic","https-wss-basic")
protected = mode in ("https-auth","https-wss-auth") or basic_protected
https_mode = wss_mode or protected or mode in ("https","https-mixed","https-cold","https-stale")
cold_mode = mode in ("http-cold","https-cold")
bulk_mode = mode == "bulk"
http_mode = mode in ("http","http-cold","http-stale") or https_mode or bulk_mode
batch_extra = "owned-web-c"
assert http_mode or not sys.argv[3:]
here=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("terminal_fixture",here.parents[1]/"check-local-identity-terminal.py")
terminal=importlib.util.module_from_spec(spec)
sys.dont_write_bytecode=True
spec.loader.exec_module(terminal)
password="owned local suggestion synthetic owner phrase"
counters={"inferences":0}
target="owned-web-a" if http_mode else "owned-forward"
sibling="owned-web-b"
counts={target:0,sibling:0,batch_extra:0}
lock=threading.Lock()
connections={}
wire_roots=None
wire_fingerprints={}
old_visitor="old synthetic visitor marker DTH3r95q"
new_visitor="fresh synthetic visitor marker W5sv74zx"
old_cookie=active_cookie=""
old_basic="Basic "+base64.b64encode(("owned-visitor:"+old_visitor).encode()).decode()
new_basic="Basic "+base64.b64encode(("owned-visitor:"+new_visitor).encode()).decode()
active_basic=""
credential_headers_seen=[]
upgrade_calls=0
ws_frames=[]
wss_saved=None
wss_started=0.0
if wss_mode:
    from websockets.exceptions import ConnectionClosed, InvalidStatus
    from websockets.sync.client import connect

def model_clean(raw):
    return all(not secret or secret.encode() not in raw for secret in ("owned-visitor",old_visitor,new_visitor,old_cookie.partition("=")[2],active_cookie.partition("=")[2],old_basic.split()[1],new_basic.split()[1]))

def authority(name):
    return f"{name}.example.test:{forward_port}"
def http_probe(connection, name, path="/witness/payload"):
    before=connection.sock
    headers={"Host":authority(name)}
    if protected and isinstance(connection,HTTPSConnection) and name==target:
        if active_cookie:headers["Cookie"]=active_cookie
        if active_basic:headers["Authorization"]=active_basic
    connection.request("GET",path,headers=headers)
    response=connection.getresponse()
    body=response.read()
    kept=before is None or connection.sock is before
    if isinstance(connection,HTTPSConnection):
        fp=hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        assert fp==wire_fingerprints[name],(name,fp,wire_fingerprints[name])
    return response.status, body, kept
def new_connection(listen,name):
    if wire_roots is None:return HTTPConnection("127.0.0.1",listen,timeout=2)
    authority_host=authority(name).split(":")[0]
    context=ssl.create_default_context(cafile=str(wire_roots))
    c=HTTPSConnection(authority_host,listen,timeout=2,context=context)
    c._create_connection=lambda _,timeout,source: socket.create_connection(("127.0.0.1",listen),timeout,source)
    return c
@contextmanager
def http_connection(listen,name=target):
    c=new_connection(listen,name)
    try:yield c
    finally:c.close()
class Upstream(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*args): pass
    def do_GET(self):
        global upgrade_calls
        marker=self.server.route_name
        if protected and any(self.headers.get(n) for n in ("Cookie","Authorization","X-Happy-Session","X-Happy-Owner")):
            credential_headers_seen.append(marker)
        if wss_mode and marker==target and self.headers.get("Upgrade")=="websocket":
            assert self.path=="/payload"
            key=self.headers.get("Sec-WebSocket-Key")
            assert key and len(base64.b64decode(key,validate=True))==16
            upgrade_calls+=1
            raw=hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            self.send_response(101)
            self.send_header("Connection","Upgrade")
            self.send_header("Upgrade","websocket")
            self.send_header("Sec-WebSocket-Accept",base64.b64encode(raw).decode())
            self.end_headers()
            self.close_connection=True
            try:
                while True:
                    head=self.rfile.read(2)
                    if not head:return
                    assert head[1]>=128 and head[1]<254
                    mask=self.rfile.read(4)
                    encoded=self.rfile.read(head[1]&127)
                    frame=bytes(v^mask[i%4] for i,v in enumerate(encoded))
                    if head[0]==0x88:
                        self.wfile.write(bytes((0x88,len(frame)))+frame);self.wfile.flush();return
                    assert head[0]==0x81 and frame in (b"owned-before",b"owned-after")
                    ws_frames.append(frame.decode())
                    reply=b"echo:"+frame
                    self.wfile.write(bytes((0x81,len(reply)))+reply)
                    self.wfile.flush()
            except OSError:
                return

        if self.path!="/witness/live":counts[marker]+=1
        data=(marker+":"+self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
listen_port,forward_port,spare_port=port(),port(),port()
origin=f"http://127.0.0.1:{listen_port}"

class SiblingWitness:
    def __init__(self):
        self.stop=threading.Event()
        self.started=threading.Event()
        self.errors=[]
        self.total=0
        self.thread=threading.Thread(target=self.run,daemon=True)
    def run(self):
        with http_connection(forward_port,sibling) as w:
            while not self.stop.is_set():
                try:
                    seen=http_probe(w,sibling,"/witness/live")
                    expected=(200,(sibling+":/witness/live").encode(),True)
                    if seen!=expected:self.errors.append(repr(seen))
                except (OSError,HTTPException) as error:
                    self.errors.append(repr(error))
                self.total+=1
                self.started.set()
                self.stop.wait(.025)
    def start(self):
        self.thread.start()
        assert self.started.wait(4)
    def finish(self):
        self.stop.set()
        self.thread.join(4)
        assert not self.thread.is_alive()
        assert self.total>=7 and not self.errors,(self.total,self.errors)
        print(f"PASS sibling stayed readable on one retained socket across the running-browser changes ({self.total} probes)",flush=True)
def tls_wire(name, roots, fingerprint):
    authority_host=authority(name).split(":")[0]
    context=ssl.create_default_context(cafile=str(roots))
    with http_connection(forward_port) as ordinary:
        before=http_probe(ordinary,name)
        if mode=="https-mixed" and name==target:
            assert before[:2]==(200,(target+":/payload").encode()),before
        else:
            assert before[:2]==(426,b"plaintext_not_approved\n"),before
    connection=HTTPSConnection(authority_host,forward_port,timeout=3,context=context)
    connection._create_connection=lambda _,timeout,source_address: socket.create_connection(("127.0.0.1",forward_port),timeout,source_address)
    try:
        seen=http_probe(connection,name)
        actual=hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        expected=(name+(":/payload" if name==target else ":/witness/payload")).encode()
        assert seen[:2]==(200,expected),seen
        assert actual==fingerprint,(actual,fingerprint)
    finally:connection.close()
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        raw=self.request.recv(80)
        if raw==b"happy-owned-probe":self.request.sendall(b"happy-owned-echo")
def visitor_request(method,path,cookie="",form=None,basic=""):
    headers={"Host":authority(target),"Accept":"text/html"}
    if cookie:headers["Cookie"]=cookie
    if basic:headers["Authorization"]=basic
    payload=None
    if form is not None:
        headers.update({"Origin":"https://"+authority(target),"Content-Type":"application/x-www-form-urlencoded"})
        payload=urlencode(form)
    with http_connection(forward_port,target) as c:
        c.request(method,path,body=payload,headers=headers)
        r=c.getresponse()
        return r.status,r.read(),dict(r.getheaders())

class VisitorForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.path=None
        self.csrf=None
    def handle_starttag(self,tag,attrs):
        row=dict(attrs)
        if tag=="form" and row.get("id")=="auth-form":
            assert row.get("method")=="post"
            self.path=row.get("action")
        if tag=="input" and row.get("name")=="csrf":self.csrf=row.get("value")

def visitor_sign_in(secret):
    code,body,_=visitor_request("GET","/witness/.happy-auth/login")
    if code!=200:return code,""
    form=VisitorForm()
    form.feed(body.decode())
    action=urlsplit(form.path or "")
    assert not action.scheme and not action.netloc and action.path=="/witness/.happy-auth/login"
    assert form.csrf and len(form.csrf)==48
    code, _, headers=visitor_request("POST",form.path,form={"csrf":form.csrf,"username":"owned-visitor","password":secret})
    return code,headers.get("Set-Cookie","").split(";")[0]

def prove_protected(phase):
    global active_cookie,active_basic
    before=counts[target]
    if basic_protected:
        old=visitor_request("GET","/witness/payload",basic=old_basic)
        fresh=visitor_request("GET","/witness/payload",basic=new_basic)
        if phase=="paused":
            assert old[0]==fresh[0]==503 and counts[target]==before
            return {"oldDenied":True,"freshAccessDenied":True,"targetCalls":0}
        assert phase=="restored" and old[0]==401
        assert fresh[:2]==(200,(target+":/payload").encode()) and counts[target]==before+1
        active_basic=new_basic
        return {"oldDenied":True,"oldPasswordDenied":True,"freshProofWorks":True,"targetCalls":1}
    old=visitor_request("GET","/witness/payload",cookie=old_cookie)
    if phase=="paused":
        login_code,_=visitor_sign_in(new_visitor)
        assert old[0]==login_code==503 and counts[target]==before,(old[0],login_code,counts[target]-before)
        return {"oldDenied":True,"freshAccessDenied":True,"targetCalls":0}
    assert phase=="restored"
    assert old[0]==401 and counts[target]==before,(old[0],counts[target]-before)
    assert visitor_sign_in(old_visitor)[0]==401
    code,replacement=visitor_sign_in(new_visitor)
    assert code==303 and replacement and replacement!=old_cookie
    result=visitor_request("GET","/witness/payload",cookie=replacement)
    assert result[:2]==(200,(target+":/payload").encode()) and counts[target]==before+1
    active_cookie=replacement
    return {"oldDenied":True,"oldPasswordDenied":True,"freshProofWorks":True,"targetCalls":1}

def new_wss(old=False):
    host=authority(target).split(":")[0]
    ctx=ssl.create_default_context(cafile=str(wire_roots))
    peer=socket.create_connection(("127.0.0.1",forward_port),timeout=2)
    headers={}
    if protected:
        if basic_protected:headers["Authorization"]=old_basic if old else active_basic
        else:headers["Cookie"]=old_cookie if old else active_cookie
    try:
        return connect("wss://"+authority(target)+"/witness/payload",sock=peer,
                       ssl=ctx,server_hostname=host,origin="https://"+authority(target),
                       additional_headers=headers,proxy=None,compression=None,open_timeout=2,close_timeout=.2,
                       ping_interval=None,max_size=256)
    except BaseException:
        peer.close()
        raise
def witness_wss(phase):
    before=upgrade_calls
    if phase=="active":
        assert wss_saved.state.name=="OPEN"
        return {"initialUpgraded":True,"oldSocketOpen":True}
    assert phase in ("paused","restored")
    try:wss_saved.recv(timeout=2)
    except ConnectionClosed:pass
    else:raise AssertionError("old WebSocket remained readable")
    if phase=="paused":
        assert time.monotonic()-wss_started<60,"configured 90-second time limit could mask shutdown"
        try:
            with new_wss():raise AssertionError("paused route accepted a new WebSocket")
        except InvalidStatus as denied:
            assert denied.response.status_code==503,denied.response.status_code
        assert upgrade_calls==before and ws_frames==["owned-before"]
        return {"oldClosed":True,"newRejected":True,"newUpstreamHandshakes":0}
    if protected:
        try:
            with new_wss(old=True):raise AssertionError("old credential opened a protected WebSocket")
        except InvalidStatus as denied:
            assert denied.response.status_code==401,denied.response.status_code
        assert upgrade_calls==before
    with new_wss() as fresh:
        fresh.send("owned-after")
        assert fresh.recv(timeout=2)=="echo:owned-after"
    assert upgrade_calls==before+1 and ws_frames==["owned-before","owned-after"]
    return {"oldClosed":True,"freshEcho":True,"newUpstreamHandshakes":1}

class Inference(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send(self,value,status=200):
        data=json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if wss_mode and self.path in ("/wss-active","/wss-paused","/wss-restored"):
            with lock:return self.send(witness_wss(self.path.removeprefix("/wss-")))
        if protected and self.path in ("/protected-paused","/protected-restored"):
            with lock:return self.send(prove_protected(self.path.removeprefix("/protected-")))
        if bulk_mode and self.path=="/bulk-extra":
            with lock, http_connection(forward_port,batch_extra) as client:
                before=counts[batch_extra]
                code, body, _ = http_probe(client,batch_extra)
                return self.send({"status":code,"body":body.decode(),"requests":counts[batch_extra]-before})
        if self.path!="/fixture":return self.send({},404)
        if http_mode:
            with lock:
                for name in (target,sibling):
                    if name not in connections:connections[name]=new_connection(forward_port,name)
                old_a,old_b=connections[target],connections[sibling]
                before_a,before_b=counts[target],counts[sibling]
                try:
                    a=http_probe(old_a,target)
                    with http_connection(forward_port) as fresh:
                        fresh_a=http_probe(fresh,target)
                    b=http_probe(old_b,sibling)
                except (OSError,HTTPException):
                    # The public request-witness never interprets a transport
                    # error as "stopped"; require exact HTTP evidence.
                    return self.send({"probe":"transient_transport_error"},503)
                forward=a[:2]==fresh_a[:2]==(200,(target+":/payload").encode())
                stopped=a[:2]==fresh_a[:2]==(503,b"rule_unavailable\n")
                return self.send({
                    **counters,"forward":forward,
                    "routeExact":forward or stopped,
                    "targetCalls":counts[target]-before_a,
                    "siblingCalls":counts[sibling]-before_b,
                    "keptTargetSocket":a[2],
                    "keptSiblingSocket":b[2],
                    "siblingUnchanged":b[:2]==(200,(sibling+":/witness/payload").encode()),
                })
        alive=False
        try:
            with socket.create_connection(("127.0.0.1",forward_port),.5) as s:
                s.sendall(b"happy-owned-probe");alive=s.recv(80)==b"happy-owned-echo"
        except OSError:pass
        self.send({**counters,"forward":alive})
    def do_POST(self):
        if self.path!="/api/generate" or not 1<=int(self.headers.get("Content-Length","0"))<=16000:return self.send({},400)
        raw=self.rfile.read(int(self.headers["Content-Length"]))
        assert model_clean(raw)
        row=json.loads(raw)
        if row.get("model")!="owned:fixture" or row.get("stream") is not False or "suggest-disable" not in row.get("prompt","") or target not in row["prompt"]:return self.send({},400)
        counters["inferences"]+=1
        self.send({"model":"owned:fixture","done":True,"response":json.dumps({"action":"suggest-disable","service":target},separators=(",",":"))})

with socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo) as echo, ThreadingHTTPServer(("127.0.0.1",0),Inference) as engine, tempfile.TemporaryDirectory(prefix="happy-owned-suggestion-") as work:
    fixture_stack=ExitStack()
    fixtures={}
    try:
        if http_mode:
            for name in ((target,sibling,batch_extra) if bulk_mode else (target,sibling)):
                service=fixture_stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Upstream))
                service.route_name=name
                fixtures[name]=service
        for service in (echo,engine,*fixtures.values()):
            threading.Thread(target=service.serve_forever,daemon=True).start()
    except BaseException:
        fixture_stack.close()
        raise
    back=echo.server_address[1]
    endpoint=engine.server_address[1]
    d=Path(work)
    terminal.private_json(d/"policy.json",{"version":1,"source":"owned local AI operation witness","license":"CC0","entries":["synthetic denied password"]})
    terminal.private_json(d/"input.json",{"username":"terminal-owner","displayName":"Owned browser witness","newPassword":password,"confirmPassword":password})
    terminal.ceremony(binary,d,"initialize",True,password)
    (d/"input.json").unlink()
    with (d/"happy.log").open("wb") as log:
        launch=[binary,f"--data={work}",f"--listen=127.0.0.1:{listen_port}",f"--password-policy={d/'policy.json'}",f"--local-ai-endpoint-port={endpoint}","--local-ai-endpoint-model=owned:fixture"]
        p=subprocess.Popen(launch,stdout=log,stderr=log)
        jar=http.cookiejar.CookieJar()
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
        stamp={}
        def request(path,body=None):
            q=urllib.request.Request(origin+path,data=None if body is None else json.dumps(body).encode(),headers={"Content-Type":"application/json","Origin":origin,**stamp})
            with client.open(q,timeout=2) as r:return json.load(r)
        def sign_in():
            stamp.clear()
            jar.clear()
            for _ in range(120):
                try:request("/api/auth/mode");break
                except OSError:time.sleep(.1)
            else:raise RuntimeError("Happy startup failed")
            request("/api/login",{"username":"terminal-owner","password":password})
            state=request("/api/state")
            stamp.update({"X-Happy-Session":state["sessionStamp"],"X-Happy-Owner":state["ownerStamp"]})
            return state
        try:
            sign_in()
            routes=(sibling,target,batch_extra) if bulk_mode else (sibling,target) if http_mode else (target,)
            for name in routes:
                is_http=name in fixtures
                payload={"name":name,"listen":f"127.0.0.1:{forward_port}","target":f"127.0.0.1:{fixtures[name].server_address[1] if is_http else back}","enabled":True}
                if is_http:
                    payload.update({"kind":"http","httpHost":authority(name)})
                    if name==target:
                        payload.update({"httpPathPrefix":"/witness","httpStripPrefix":True})
                        if wss_mode:payload.update({"webSocket":True,"webSocketMaxSeconds":90})
                plan=request("/api/preview",payload)
                request("/api/execute",{"planId":plan["id"],"confirm":True,"key":"owned-fixture-setup-"+name})
                for _ in range(60):
                    if request("/api/state")["appliedVersion"]==plan["version"]+1:break
                    time.sleep(.1)
                else:raise RuntimeError("fixture apply did not complete")
            for _ in range(60):
                with client.open(f"http://127.0.0.1:{endpoint}/fixture",timeout=2) as r:
                    if json.load(r)["forward"]:break
                time.sleep(.1)
            else:raise RuntimeError("fixture forward did not respond")
            if https_mode:
                def run_ssl(*args):
                    subprocess.run(["openssl",*args],cwd=work,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                run_ssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","2","-subj","/CN=Happy owned temporary CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem")
                fingerprints={}
                for name in (target,sibling):
                    host=authority(name).split(":")[0]
                    run_ssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-subj","/CN="+host,"-keyout",name+".key","-out",name+".csr")
                    (d/(name+".ext")).write_text("subjectAltName=DNS:"+host+"\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n")
                    run_ssl("x509","-req","-days","1","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-extfile",name+".ext","-out",name+".pem")
                    leaf=(d/(name+".pem")).read_text()
                    fingerprints[name]=hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf)).hexdigest()
                    wire_fingerprints[name]=fingerprints[name]
                    try:
                        cp=request("/api/certificates/preview",{"name":name+"-cert","pem":leaf+(d/"ca.pem").read_text(),"enabled":True})
                    except HTTPError as e:
                        print(e.read(),file=sys.stderr);raise
                    request("/api/execute",{"planId":cp["id"],"confirm":True,"key":"owned-tls-certificate-"+name})
                    for _ in range(60):
                        if request("/api/state")["appliedVersion"]==cp["version"]+1:break
                        time.sleep(.1)
                    else:raise RuntimeError("fixture certificate was not applied")
                version=request("/api/state")["version"]
                seals=[]
                for name in (target,sibling):
                    material=request("/api/http/tls/material",{"certificate":name+"-cert","version":version,"keyPEM":(d/(name+".key")).read_text()})
                    seals.append({"certificate":name+"-cert","materialId":material["id"],"hosts":[authority(name).split(":")[0]]})
                plain_hosts=[authority(target).split(":")[0]] if mode=="https-mixed" else []
                preview=request("/api/http/tls/preview",{"listen":f"127.0.0.1:{forward_port}","enabled":True,"lock":False,"version":version,"certificates":seals,"httpHosts":plain_hosts,"redirectHosts":[]})
                job=request("/api/http/tls/execute",{"planId":preview["id"],"confirm":True,"key":"owned-front-tls-approval"})
                assert job["status"]=="succeeded", job
                tls=request("/api/http/tls")["items"]
                assert len(tls)==1 and tls[0]["enabled"] and tls[0]["status"]=="active" and tls[0]["httpHosts"]==plain_hosts and not tls[0]["redirectHosts"],tls
                for name in (target,sibling):tls_wire(name,d/"ca.pem",fingerprints[name])
                print("PASS native baseline: two exact SNI peers, distinct certified fingerprints, exact bytes and transport policy",flush=True)
                for connection in connections.values():connection.close()
                connections.clear()
                wire_roots=d/"ca.pem"
            if protected:
                source=next(s for s in request("/api/state")["services"] if s["name"]==target)
                stop=request("/api/preview",{**source,"enabled":False})
                request("/api/execute",{"planId":stop["id"],"confirm":True,"key":"owned-stop-for-initial-credential-staging"})
                stage=request("/api/http/auth/stage",{"service":target,"users":[{"username":"owned-visitor","password":old_visitor}]})
                protected_spec={**source,"httpAuth":{"version":"rebuild-v1","mode":"basic" if basic_protected else "session"}}
                plan=request("/api/http/auth/preview",{"stageId":stage["id"],"spec":protected_spec})
                request("/api/execute",{"planId":plan["id"],"confirm":True,"key":"owned-approved-initial-session-policy"})
                for _ in range(70):
                    if request("/api/state")["appliedVersion"]==plan["version"]+1:break
                    time.sleep(.1)
                else:raise RuntimeError("protected route did not apply")
                if basic_protected:
                    active_basic=old_basic
                    assert visitor_request("GET","/witness/payload",basic=old_basic)[:2]==(200,(target+":/payload").encode())
                else:
                    code,old_cookie=visitor_sign_in(old_visitor)
                    assert code==303 and old_cookie
                    active_cookie=old_cookie
                    assert visitor_request("GET","/witness/payload",cookie=old_cookie)[:2]==(200,(target+":/payload").encode())
                assert visitor_request("GET","/witness/payload")[0]==401
                print("PASS prior synthetic visitor proof actually reached the protected route",flush=True)
            if wss_mode:
                wss_saved=new_wss()
                wss_started=time.monotonic()
                wss_saved.send("owned-before")
                assert wss_saved.recv(timeout=2)=="echo:owned-before"
                assert upgrade_calls==1
                print("PASS original real WSS connection made an actual round-trip over the target",flush=True)
            env={**os.environ,"OWNED_LOCAL_TEST_PASSWORD":password}
            if protected:env.update(OWNED_VISITOR_OLD=old_visitor,OWNED_VISITOR_NEW=new_visitor)
            monitor=SiblingWitness() if http_mode else None
            if monitor:monitor.start()
            try:
                subprocess.run(["node",str(here/"browser.mjs"),origin,str(endpoint),str(d/"chromium"),chrome,*([mode,str(spare_port),f"127.0.0.1:{back}"] if http_mode else [])],check=True,timeout=120,env=env)
            finally:
                if monitor:monitor.finish()
            if protected:
                assert not credential_headers_seen,credential_headers_seen
                data_files=list(d.glob("state*.json"))+list(d.glob("*audit*.json*"))
                assert data_files
                for evidence in data_files:
                    raw=evidence.read_bytes()
                    assert model_clean(raw)
                    assert b"owned-visitor" not in raw
                print("PASS synthetic credentials and visitor cookies absent from durable configuration and upstream headers",flush=True)
            if https_mode and not cold_mode:
                wire_roots=None
                for name in (target,sibling):tls_wire(name,d/"ca.pem",fingerprints[name])
                assert request("/api/http/tls")["items"]==tls
                print("PASS final fresh TLS handshakes retained both fingerprints and bytes; original transport policy unchanged",flush=True)
            if cold_mode:
                pending=json.loads((d/"chromium"/"owned-unconfirmed.json").read_text())
                original=request("/api/state")
                assert original["version"]==original["appliedVersion"]==pending["stopVersion"]
                p.kill()
                assert p.wait(8)!=0
                for connection in connections.values():connection.close()
                connections.clear()
                p=subprocess.Popen(launch,stdout=log,stderr=log)
                recovered=sign_in()
                if https_mode:
                    # The process may persist locking old TLS material as a
                    # new revision; independent service configuration stays exact.
                    assert recovered["version"]>=original["version"],(original["version"],recovered["version"])
                else:
                    assert recovered["version"]==recovered["appliedVersion"]==original["version"]
                assert recovered["services"]==original["services"]
                assert next(s for s in recovered["services"] if s["name"]==target)["enabled"] is False
                try:
                    request("/api/execute",{"planId":pending["planId"],"confirm":True,"key":"owned-reject-unconfirmed-restore-after-cold-restart"})
                except HTTPError as e:
                    problem=json.load(e)
                    assert problem.get("code")=="plan_missing",problem
                else:raise AssertionError("cold restart let an unconfirmed restore execute")
                if https_mode:
                    locked=request("/api/http/tls")["items"]
                    assert len(locked)==1 and not locked[0]["materialAvailable"] and locked[0]["status"]=="locked",locked
                    assert locked[0]["certificates"]==tls[0]["certificates"]
                    assert locked[0]["httpHosts"]==tls[0]["httpHosts"]==[]
                    a_before,b_before=counts[target],counts[sibling]
                    # Approval keys are process-only: listeners must not
                    # silently switch to plaintext or use new signing keys.
                    for name in (target,sibling):
                        with http_connection(forward_port,name) as encrypted:
                            try:http_probe(encrypted,name)
                            except (OSError,HTTPException):pass
                            else:raise AssertionError("cold TLS listener silently used a new signer")
                        with closing(HTTPConnection("127.0.0.1",forward_port,timeout=2)) as plaintext:
                            try:http_probe(plaintext,name)
                            except (OSError,HTTPException):pass
                            else:raise AssertionError("cold TLS listener silently downgraded")
                    assert (a_before,b_before)==(counts[target],counts[sibling])
                    print("PASS native HTTPS restart retained stopped configuration, locked old certificates, refused old restore, no downgrade or upstream traffic",flush=True)
                else:
                    with client.open(f"http://127.0.0.1:{endpoint}/fixture",timeout=5) as r:
                        witness=json.load(r)
                    assert witness=={"inferences":1,"forward":False,"routeExact":True,"targetCalls":0,"siblingCalls":1,"keptTargetSocket":True,"keptSiblingSocket":True,"siblingUnchanged":True},witness
                    print("PASS independent native restart kept exact stopped rule and sibling; old restore plan refused, zero target requests",flush=True)
                assert request("/api/state")["version"]==recovered["version"]
        except BaseException:
            print((d/"happy.log").read_text(errors="replace")[-2500:],file=sys.stderr);raise
        finally:
            p.terminate()
            try:p.wait(8)
            except subprocess.TimeoutExpired:p.kill();p.wait(8)
            if wss_saved is not None:wss_saved.close()
            for connection in connections.values():connection.close()
            for service in fixtures.values():service.shutdown()
            fixture_stack.close()
    engine.shutdown();echo.shutdown()
