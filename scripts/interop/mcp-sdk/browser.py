"""Real browser witness for the synthetic, fixed TLS loopback UI in the test guest."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.request import ProxyHandler, build_opener

import websocket

origin, public_ca = sys.argv[1:]
if re.fullmatch(r"https://localhost:[1-9][0-9]{3,4}", origin) is None:
    raise SystemExit("outside approved owned browser fixture")
with open("/app/happy-owned-isolated-mcp", "rt", encoding="utf-8") as marker:
    if marker.read() != "two-owned-guests-no-external-route\n":
        raise SystemExit("offline guest marker absent")
credential = sys.stdin.read(128)
opener = build_opener(ProxyHandler({}))
chrome = "/usr/lib/chromium/chromium-headless-shell"

def wait(fn, description, timeout=18):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
        except (OSError, ValueError, KeyError, IndexError):
            pass
        time.sleep(0.12)
    raise RuntimeError(description)

def run(home):
    home = Path(home)
    nss = home / ".pki/nssdb"
    nss.mkdir(mode=0o700, parents=True)
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"))
    for argv in (["-N", "--empty-password"], ["-A", "-n", "owned-management", "-t", "C,,", "-i", public_ca]):
        subprocess.run(["/usr/bin/certutil", "-d", "sql:" + str(nss), *argv],
                       check=True, capture_output=True, timeout=5, env=env)
    profile = home / "browser"
    args = [chrome, "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
            "--no-first-run", "--disable-background-networking", "--disable-component-update",
            "--disable-sync", "--no-proxy-server", "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0", "--lang=zh-CN", "--window-size=1360,900",
            f"--user-data-dir={profile}", "about:blank"]
    with open("/app/browser-stderr.log", "wb") as logs:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=logs, env=env)
        try:
            def tab():
                port = (profile / "DevToolsActivePort").read_text().splitlines()[0]
                with opener.open(f"http://127.0.0.1:{int(port)}/json/list", timeout=2) as f:
                    return next((t["webSocketDebuggerUrl"] for t in json.load(f) if t["type"] == "page"), None)
            ws = websocket.create_connection(wait(tab, "Chromium did not start", 20),
                                             timeout=5, suppress_origin=True)
            print("MCP_BROWSER_STEP chromium", flush=True)
            sequence = 0
            def call(method, params=None):
                nonlocal sequence
                sequence += 1
                ws.send(json.dumps({"id": sequence, "method": method, "params": params or {}}))
                while True:
                    ret = json.loads(ws.recv())
                    if ret.get("id") == sequence:
                        if "error" in ret:
                            raise ValueError(method)
                        return ret["result"]
            def js(expression):
                r = call("Runtime.evaluate", {"expression": expression, "returnByValue": True, "awaitPromise": True})
                return r.get("result", {}).get("value")
            def click(selector):
                encoded = json.dumps(selector)
                return wait(lambda: js(f"""(() => {{
                  const el=document.querySelector({encoded});
                  if(!el || el.disabled || !el.getClientRects().length) return false;
                  el.click(); return true;
                }})()"""), f"expected owner control not reachable: {selector}")
            call("Page.enable")
            page = call("Page.navigate", {"url": origin + "/"})
            if "errorText" in page:
                raise RuntimeError("trusted management HTTPS browser navigation failed")
            wait(lambda: js("location.origin===" + json.dumps(origin) +
                            " && !!document.querySelector('#login-username')"), "trusted login panel absent")
            print("MCP_BROWSER_STEP verified-tls-login-page", flush=True)
            js("""(() => {
              const set = (id,value) => {const n=document.getElementById(id);
                Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(n,value);
                n.dispatchEvent(new Event('input',{bubbles:true}));};
              set('login-username','mcp-sdk-owner'); set('login-password',""" + json.dumps(credential) + """); return true;
            })()""")
            click("form:has(#login-username) button.primary")
            group = 'button[aria-controls="nav-group-automation"]'
            wait(lambda: js("!!document.querySelector(" + json.dumps(group) + ") && !document.getElementById('login-username')"),
                 "administrator did not sign in")
            print("MCP_BROWSER_STEP original-admin-signed-in", flush=True)
            if not js("document.querySelector(" + json.dumps(group) + ").getAttribute('aria-expanded') === 'true'"):
                click(group)
            wait(lambda: js("""(() => {
              const page=[...document.querySelectorAll('#nav-group-automation .navigation-destination')]
                .find(el => el.getClientRects().length && /MCP/.test(el.textContent));
              if(!page)return false;page.click();return true;
            })()"""), "MCP management destination absent")
            print("MCP_BROWSER_STEP mcp-page", flush=True)
            click('[data-testid="external-mcp-check"]')
            click('[data-testid="external-mcp-call"]')
            wait(lambda: js("""document.getElementById('mcp-external-review')?.innerText.includes('mcp.sdk.test:18571') &&
                               document.getElementById('mcp-external-review')?.innerText.includes('version_info')"""),
                 "exact source and tool missing from operator review")
            print("MCP_BROWSER_STEP approved-private-peer-and-tool", flush=True)
            click("#mcp-external-review button.danger")
            wait(lambda: js("""(() => {
              const e=document.querySelector('[data-testid="external-mcp"] [role="alert"]');
              return !!e && /(服务商拒绝了当前凭据|provider rejected the current credentials)/i.test(e.innerText);
            })()"""), "actual browser did not render the specific provider refusal")
            assert not js("!!document.querySelector('#mcp-external-review,#mcp-external-tool-result')")
            assert not js("""/owned-sdk-peer-|owned-provider-credential-body/.test(document.body.innerText)""")
            js("document.querySelector('[data-testid=external-mcp]').scrollIntoView({block:'center'}); true")
            shot = call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})
            Path("/app/happy-mcp-credential-rejected.png").write_bytes(base64.b64decode(shot["data"], validate=True))
            version = call("Browser.getVersion")["product"]
            print("MCP_BROWSER_PROTECTED_REJECTION_WITNESSED", version, "actual signed management HTTPS")
            ws.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

with tempfile.TemporaryDirectory(prefix="owned-browser-") as home:
    run(home)
