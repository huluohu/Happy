#!/usr/bin/env python3
"""Seed only the owned loopback16679 disposable layout fixture via real APIs.
All XDB source rows are project-authored CC0-1.0; no user or upstream data.
"""
import base64
import http.cookiejar
import json
import secrets
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
url = 'http://127.0.0.1:16679'
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url + '/api/' + path, data=data, headers={'Content-Type': 'application/json', 'Origin': url})
    with client.open(request, timeout=15) as response:
        return json.load(response)

call('auth/mode')
call('login', {'username': 'fixture-owner', 'password': 'synthetic browser owner fixture'})
for name, family, priority, source in [
    ('documentation-v4-fallback', 'v4', 3, '隔离演示 · 项目合成 XDB · 回落顺位验证'),
    ('documentation-ipv6-long-name-reference-dataset', 'v6', 4, '隔离演示 · 项目合成 XDB · 长来源文本边界验证 / Project-authored documentation dataset'),
]:
    raw = (root / 'internal/core/testdata/ipdb' / (family + '.xdb')).read_bytes()
    plan = call('ipdb/preview', {'name': name, 'priority': priority, 'source': source, 'license': 'CC0-1.0 · Happy test data', 'data': base64.b64encode(raw).decode()})
    result = call('execute', {'planId': plan['id'], 'key': 'layout-polish-' + secrets.token_hex(12), 'confirm': True})
    assert result['status'] == 'succeeded', result
state = call('state')
print(json.dumps({'version': state['version'], 'services': [{'name': s['name'], 'source': s['database']['source'], 'license': s['database']['license'], 'sha256': s['database']['sha256']} for s in state['services'] if s['kind'] == 'ipdb']}, ensure_ascii=False))
call('logout', {})
