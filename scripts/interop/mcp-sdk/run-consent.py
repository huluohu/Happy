"""Run the owned two-process HTTPS fixture; it cannot connect to third-party providers."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

binary, pack, chrome, certutil = map(lambda x: str(Path(x).resolve(strict=True)),sys.argv[1:])
here=Path(__file__).resolve().parent
mod=here.parents[1]/"check-local-identity-terminal.py"
spec=importlib.util.spec_from_file_location("terminal_fixture",mod)
terminal=importlib.util.module_from_spec(spec)
sys.dont_write_bytecode=True
spec.loader.exec_module(terminal)
secret="owned MCP consent test fixture owner passphrase"
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
def run(*args, **kwargs):
    return subprocess.run(args,check=True,**kwargs)
def stop(proc):
    proc.terminate()
    try:proc.wait(8)
    except subprocess.TimeoutExpired:
        proc.kill();proc.wait(8)

with tempfile.TemporaryDirectory(prefix="owned-happy-consent-") as directory:
    d=Path(directory)
    ca=d/"ca.pem"
    with (d/"ssl.log").open("wb") as log:
        def ossl(*a):run("openssl",*a,cwd=d,stdout=log,stderr=log)
        ossl("req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-noenc","-subj","/CN=Owned Happy MCP fixture CA","-days","1","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem")
        for name,san in [("manager","DNS:localhost"),("provider","IP:127.0.0.1")]:
            ossl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-noenc","-subj","/CN="+name,"-keyout",name+".key","-out",name+".csr")
            (d/"extensions").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n")
            ossl("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-extfile","extensions","-out",name+".pem")
    clean_ctx=ssl.create_default_context(cafile=str(ca))
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=clean_ctx))
    def ready(url):
        for _ in range(120):
            try:
                with opener.open(url,timeout=1) as response:
                    if response.status==200:return
            except OSError:time.sleep(.1)
        raise RuntimeError("owned fixture readiness failed")
    modern=os.environ.get("OWNED_MCP_STATELESS_FIXTURE")
    modern_modes=("modern-json","modern-sse","modern-tcp-loss","modern-progress-loss","modern-input-required")
    modes=modern_modes if modern else ("happy-approval",) if os.environ.get("OWNED_MCP_MANAGED_WITNESS")=="1" else ("reauthorize",) if os.environ.get("OWNED_MCP_REAUTHORIZE_WITNESS")=="1" else ("provider","local")
    for mode in modes:
        mp,pp=port(),port()
        origin,issuer=f"https://localhost:{mp}",f"https://127.0.0.1:{pp}"
        data,private=d/(mode+"-data"),d/(mode+"-private")
        for p in (data,private):p.mkdir(mode=0o700)
        policy={"version":1,"source":"owned MCP browser acceptance","license":"CC0","entries":["synthetic sample denied"]}
        terminal.private_json(data/"policy.json",policy)
        terminal.private_json(data/"input.json",{"username":"terminal-owner","displayName":"Owned MCP witness","newPassword":secret,"confirmPassword":secret})
        terminal.ceremony(binary,data,"initialize",True,secret)
        (data/"input.json").unlink()
        tls=data/"tls.json"
        terminal.private_json(tls,{"certificatePEM":(d/"manager.pem").read_text()+ca.read_text(),"privateKeyPEM":(d/"manager.key").read_text()})
        profile=private/"profile.json"
        terminal.private_json(profile,{"version":1,"state":"oauth_pending","protocol":"2025-11-25","endpoint":issuer+"/mcp","rootPEM":ca.read_text(),"issuer":issuer,"publicClientId":"owned-browser-reader","scope":"tools:read","browserCallback":origin+"/api/mcp/external/oauth/callback","revocationEndpoint":issuer+"/revoke"})
        if mode=="happy-approval":
            terminal.private_json(profile,{"version":1,"state":"connected","protocol":"2025-11-25","endpoint":issuer+"/mcp","rootPEM":ca.read_text(),"accessToken":"owned-manual-reader-token-fixture","requireHappyApproval":True})
        if mode in modern_modes:
            terminal.private_json(profile,{"version":1,"state":"connected","protocol":"2026-07-28","endpoint":issuer+"/mcp","rootPEM":ca.read_text(),"accessToken":"owned-modern-mcp-fixture-reader","requireHappyApproval":True})
        peer_args=[str(Path(modern).resolve(strict=True)), "-port",str(pp),"-cert",str(d/"provider.pem"),"-key",str(d/"provider.key"),"-mode",mode.removeprefix("modern-")] if modern else ["node",str(Path(pack)/"provider-consent.mjs"),str(pp),origin,str(d/"provider.pem"),str(d/"provider.key"),mode]
        peer=subprocess.Popen(peer_args)
        try:
            ready(issuer+("/fixture-counts" if modern else "/fixture-observation"))
            for stage in (["initial","restart","disconnected"] if mode=="happy-approval" else ["initial","restart"] if mode=="local" else ["initial"]):
                with (d/(mode+"-"+stage+".log")).open("wb") as log:
                    main=subprocess.Popen([binary,"--data="+str(data),"--listen=127.0.0.1:"+str(mp),"--management-origin="+origin,"--management-tls-input="+str(tls),"--mcp-external-input="+str(profile),"--mcp-external-approved-tool=version_info"],stdout=log,stderr=log)
                    try:
                        ready(origin+"/api/auth/mode")
                        run("node",str(here/"browser-consent.mjs"),origin,issuer,mode,stage,str(d/(mode+"-"+stage+"-browser")),chrome,certutil,str(ca),timeout=120,env={**os.environ,"NODE_EXTRA_CA_CERTS":str(ca),"OWNED_MCP_TEST_PASSWORD":secret})
                    except BaseException:
                        print("Happy process status",main.poll(),file=sys.stderr)
                        print((d/(mode+"-"+stage+".log")).read_text(errors="replace")[-2800:],file=sys.stderr)
                        raise
                    finally:stop(main)
        finally:stop(peer)
