"""Disposable local fixture only; uses the public test credential, never a user secret."""
import argparse
import http.cookiejar
import json
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("--append", action="store_true")
args = parser.parse_args()
base = "http://127.0.0.1:16666"
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def post(path, body):
    request = urllib.request.Request(base + "/api/" + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Origin": base, "Authorization": "Bearer SYNTHETIC_HEADER_DO_NOT_EXPORT"})
    with opener.open(request, timeout=3) as response:
        data = response.read(65537)
        if len(data) > 65536:
            raise RuntimeError("Fixture response exceeds bound")
        return data, response.headers

post("login", {"token": "happy-local-test-only-credential-2026"})
for index in range(1 if args.append else 30):
    name = "audit-later" if args.append else ("audit-alpha" if index % 2 == 0 else "audit-beta")
    spec = {"kind": "tcp", "name": name, "listen": "127.0.0.1:18110", "target": "127.0.0.1:19110", "enabled": False}
    plan = json.loads(post("preview", spec)[0])
    post("execute", {"planId": plan["id"], "key": plan["id"] + "-SYNTHETIC_KEY_DO_NOT_EXPORT", "confirm": True})
page = json.loads(post("audit/query", {"limit": 25})[0])
artifact, headers = post("audit/export", {"query": {"limit": 25, "cursor": page["cursor"]}, "locale": "zh-Hans"})
for marker in [b"SYNTHETIC_", b"Authorization", b"local-owner", b"happy-local-test-only-credential"]:
    if marker in artifact:
        raise RuntimeError("Redaction failure in isolated fixture")
print("Actual API: rows=%d next=%s export=%s redaction=PASS" % (len(page["entries"]), bool(page.get("nextCursor")), headers.get("Content-Type")))
