"""Owned Dex + Chromium acceptance. Do not point it at external services."""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("browser_fixture", HERE.parent / "passkey-browser" / "run.py")
browser_fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(browser_fixture)
terminal = browser_fixture.terminal
OWNER_PASSWORD = "synthetic Happy acceptance owner password"
DEX_USER = "owned-person@example.test"
DEX_PASSWORD = "synthetic Dex acceptance user password"
DEX_PASSWORD_HASH = "$2b$12$iAxznAbduJRYPTjvnXe6IOIqnplMSLHAW8uXLm/vpgdYe5.ruGfvq"
DEX_SECRET = "synthetic disposable client secret for native fixture"
USER_ID = "d340dfbb-fff7-49c5-95fc-5be6ed966e45"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, **kwargs)


def make_tls(root, name, san):
    directory = root / name
    directory.mkdir(0o700)
    with (directory / "openssl.log").open("w") as out:
        opts = {"cwd": directory, "stdout": out, "stderr": out}
        command("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=Owned " + name + " test CA",
                "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", "ca.key", "-out", "ca.pem", **opts)
        command("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=" + name,
                "-keyout", "leaf.key", "-out", "leaf.csr", **opts)
        (directory / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n")
        command("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext",
                "-out", "leaf.pem", **opts)
    return directory


def dex_subject():
    user, connector = USER_ID.encode(), b"local"
    assert len(user) < 128 and len(connector) < 128
    wire = bytes((0x0A, len(user))) + user + bytes((0x12, len(connector))) + connector
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode()


def main():
    p = argparse.ArgumentParser()
    for arg in ("happy", "chromium", "certutil", "dex", "dex-web"):
        p.add_argument("--" + arg, required=True, type=Path)
    p.add_argument("--screenshot", type=Path)
    args = p.parse_args()
    h, c, certutil, dex, dex_web = [
        n.resolve(strict=True) for n in (args.happy, args.chromium, args.certutil, args.dex, args.dex_web)]
    if args.screenshot and args.screenshot.exists():
        raise FileExistsError(args.screenshot)
    with tempfile.TemporaryDirectory(prefix="happy-oidc-dex-owned-") as tmp:
        root = Path(tmp)
        state = root / "state"
        profile = root / "profile"
        paths = (root / ".pki" / "nssdb", root / ".local" / "share" / "pki" / "nssdb")
        for directory in (state, profile, *paths):
            directory.mkdir(0o700, parents=True)
        terminal.private_json(state / "policy.json", {
            "version": 1, "source": "owned demo", "license": "CC0 synthetic",
            "entries": ["synthetic denied password phrase"]})
        terminal.private_json(state / "input.json", {
            "username": "terminal-owner", "displayName": "Owned OIDC browser",
            "newPassword": OWNER_PASSWORD, "confirmPassword": OWNER_PASSWORD})
        terminal.ceremony(h, state, "initialize", True, OWNER_PASSWORD)
        (state / "input.json").unlink()
        management = make_tls(root, "happy", "DNS:localhost")
        provider = make_tls(root, "dex", "IP:127.0.0.1")
        for directory in paths:
            db = "sql:" + str(directory)
            command(certutil, "-N", "--empty-password", "-d", db)
            for authority in (management, provider):
                command(certutil, "-A", "-d", db, "-n", authority.name, "-t", "C,,",
                        "-i", authority / "ca.pem")
        terminal.private_json(state / "tls.json", {
            "certificatePEM": (management / "leaf.pem").read_text(),
            "privateKeyPEM": (management / "leaf.key").read_text()})
        happy_bind = f"127.0.0.1:{browser_fixture.port()}"
        dex_bind = f"127.0.0.1:{browser_fixture.port()}"
        assert happy_bind != dex_bind
        origin = "https://localhost:" + happy_bind.rsplit(":", 1)[1]
        issuer = "https://" + dex_bind + "/dex"
        callback = origin + "/api/oidc/callback"
        oauth = state / "oidc.json"
        terminal.private_json(oauth, {"version": 2, "providers": {"owned-dex": {
            "clientSecret": base64.b64encode(DEX_SECRET.encode()).decode(),
            "issuer": issuer, "trustRoots": [base64.b64encode(
                subprocess.check_output(["openssl", "x509", "-in", provider / "ca.pem", "-outform", "DER"])
            ).decode()]}}})
        dex_cfg = root / "dex.json"
        terminal.private_json(dex_cfg, {
            "issuer": issuer, "storage": {"type": "memory"}, "web": {"https": dex_bind,
            "tlsCert": str(provider / "leaf.pem"), "tlsKey": str(provider / "leaf.key")},
            "frontend": {"dir": str(dex_web)}, "logger": {"level": "error"},
            "oauth2": {"responseTypes": ["code"], "skipApprovalScreen": True,
                       "pkce": {"enforce": True, "codeChallengeMethodsSupported": ["S256"]}},
            "enablePasswordDB": True,
            "staticClients": [{"id": "happy-owned", "name": "Owned Happy", "secret": DEX_SECRET,
                              "redirectURIs": [callback]}],
            "staticPasswords": [{"email": DEX_USER, "username": "owned-user", "userID": USER_ID,
                                 "hash": DEX_PASSWORD_HASH}],
        })
        env = {**os.environ, "HOME": str(root), "XDG_CONFIG_HOME": str(root / ".config"),
               "XDG_DATA_HOME": str(root / ".local" / "share")}
        browser = dexp = happy = child = None
        def start(log, *argv, custom_env=None):
            with log.open("ab") as output:
                return subprocess.Popen(argv, stdout=output, stderr=output,
                        env=custom_env, stdin=subprocess.DEVNULL)
        try:
            dexp = start(root / "dex.log", dex, "serve", dex_cfg)
            def discovery():
                probe = subprocess.run(["curl", "--noproxy", "*", "-fsS", "--max-time", "2",
                    "--cacert", provider / "ca.pem", issuer + "/.well-known/openid-configuration"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                return json.loads(probe.stdout) if probe.returncode == 0 else None
            metadata = browser_fixture.wait_for(discovery, dexp, "independent Dex HTTPS", root / "dex.log")
            assert metadata["issuer"] == issuer
            assert "S256" in metadata["code_challenge_methods_supported"]
            assert "client_secret_basic" in metadata["token_endpoint_auth_methods_supported"]
            for f in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                assert metadata[f].startswith(issuer + "/")
            def start_happy():
                log = root / "happy.log"
                process = start(log, h, "--data", state, "--listen", happy_bind,
                    "--management-origin", origin, "--management-tls-input", state / "tls.json",
                    "--oidc-secrets", oauth)
                health = [h, "--healthcheck", "--listen", happy_bind, "--management-origin", origin,
                          "--management-ca", management / "ca.pem"]
                try:
                    browser_fixture.wait_for(lambda: subprocess.run(health, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, timeout=5).returncode == 0, process, "trusted Happy HTTPS", log)
                except BaseException:
                    browser_fixture.stop(process)
                    raise
                return process

            happy = start_happy()
            browser = start(root / "browser.log", c, "--remote-debugging-address=127.0.0.1",
                "--remote-debugging-port=0", "--disable-background-networking", "--disable-component-update",
                "--window-size=1360,900", "--user-data-dir=" + str(profile), "about:blank", custom_env=env)
            portfile = profile / "DevToolsActivePort"
            debug = browser_fixture.wait_for(lambda: portfile.read_text().splitlines()[0]
                if portfile.exists() else None, browser, "Chromium CDP", root / "browser.log")
            cfg = root / "browser-fixture.json"
            terminal.private_json(cfg, {"origin": origin, "issuer": issuer, "subject": dex_subject(),
                "ownerPassword": OWNER_PASSWORD, "dexUser": DEX_USER, "dexPassword": DEX_PASSWORD,
                "endpoints": {f: metadata[f] for f in ("authorization_endpoint", "token_endpoint", "jwks_uri")}})
            env["HAPPY_OIDC_HANDOFF"] = str(root)
            if args.screenshot:
                env["HAPPY_OIDC_SCREENSHOT"] = str(args.screenshot.resolve())
            child = subprocess.Popen(["node", HERE / "journey.mjs", f"http://127.0.0.1:{debug}", cfg],
                env=env, stdin=subprocess.DEVNULL)
            browser_fixture.wait_for(lambda: (root / "mapping-approved").exists(), child,
                                     "browser mapping approval", seconds=70)
            previous = happy.pid
            browser_fixture.stop(happy)
            happy = start_happy()
            assert happy.pid != previous, "native process was not restarted"
            (root / "native-restarted").touch(mode=0o600)
            assert child.wait(timeout=100) == 0, "native browser OIDC journey failed"
        finally:
            for proc in (child, browser, happy, dexp):
                browser_fixture.stop(proc)
    print("Native HTTPS + Chromium + independently built Dex lifecycle passed")


if __name__ == "__main__":
    main()
