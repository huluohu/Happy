#!/usr/bin/env python3
"""Lab API client for happy-d-wave: sign in as the lab owner over the management port.

The password stays in memory; nothing here prints it."""
import http.client, json, ssl

HOST, PORT, ORIGIN = "127.0.0.1", 16666, "http://127.0.0.1:16666"
LAB_CA = "/home/happy/d2-tls/private/cert.pem"


class Client:
    def __init__(self, password_file, port=PORT, ca=None):
        self.password = open(password_file).read().strip()
        self.host, self.port = HOST, port
        self.origin = "%s://%s:%d" % ("https" if ca else "http", HOST, port)
        if ca:
            self.conn = http.client.HTTPSConnection(HOST, port, timeout=20,
                                                     context=ssl.create_default_context(cafile=ca))
        else:
            self.conn = http.client.HTTPConnection(HOST, port, timeout=20)
        self.jar = {}
        self.stamps = {}

    def call(self, method, path, body=None, extra=None, raw=None):
        headers = {"Origin": self.origin}
        if self.jar.get("cookie"):
            headers["Cookie"] = self.jar["cookie"]
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        headers.update(self.stamps)
        headers.update(extra or {})
        self.conn.request(method, path, data, headers)
        res = self.conn.getresponse()
        payload = res.read()
        if res.getheader("Set-Cookie"):
            self.jar["cookie"] = res.getheader("Set-Cookie").split(";")[0]
        try:
            return res.status, dict(res.getheaders()), json.loads(payload)
        except ValueError:
            return res.status, dict(res.getheaders()), payload

    def login(self):
        self.call("GET", "/api/auth/mode")  # the sign-in page's first request; it sets the pre-login cookie
        status, _, _ = self.call("POST", "/api/login", {"username": "owner", "password": self.password})
        status, _, state = self.call("GET", "/api/state")
        if isinstance(state, dict):
            self.stamps = {"X-Happy-Session": state.get("sessionStamp", ""), "X-Happy-Owner": state.get("ownerStamp", "")}
        return status, {k: state.get(k) for k in ("version", "identityVersion", "canWrite")} if isinstance(state, dict) else state
