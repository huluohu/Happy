#!/usr/bin/env python3
"""Initialize only disposable synthetic IPDB data through actual local APIs."""
import argparse,base64,http.cookiejar,json,struct,urllib.request
from pathlib import Path

parser=argparse.ArgumentParser();parser.add_argument('--base',default='/tmp/happy-ipdb-order-browser');parser.add_argument('--mode',choices=['setup','bump'],default='setup');args=parser.parse_args()
base=Path(args.base)
assert base.parent==Path('/tmp') and base.name.startswith('happy-ipdb-')
base.mkdir(mode=0o700,exist_ok=True)
url='http://127.0.0.1:16666'
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(path,body=None):
 data=None if body is None else json.dumps(body).encode()
 req=urllib.request.Request(url+'/api/'+path,data=data,headers={'Content-Type':'application/json','Origin':url})
 with opener.open(req,timeout=10) as response:return json.load(response)
call('login',{'token':'happy-local-test-only-credential-2026'})
def apply(plan):
 import secrets
 job=call('execute',{'planId':plan['id'],'key':'fixture-'+secrets.token_hex(12),'confirm':True});assert job['status']=='succeeded',job
if args.mode=='bump':
 apply(call('preview',{'kind':'tcp','name':'concurrent-marker','listen':'127.0.0.1:18882','target':'127.0.0.1:19882','enabled':False}))
else:
 original=(Path(__file__).resolve().parents[1]/'internal/core/testdata/ipdb/v4.xdb').read_bytes()
 missing=bytearray(original);start,end=struct.unpack_from('<II',missing,8)
 for pos in range(start,end+1,14):
  low,high=struct.unpack_from('<II',missing,pos)
  if low<=0xc0000208<=high:struct.pack_into('<HI',missing,pos+8,0,0)
 replacement=original.replace(b'TEST|Documentation|Synthetic',b'TEST|Primary-v2---|Synthetic')
 assert len(replacement)==len(original) and replacement!=original
 for name,data,priority,source in [('primary',bytes(missing),1,'Synthetic primary v1 (miss)'),('backup',original,2,'Synthetic backup v1'),('primary',replacement,1,'Synthetic primary v2')]:
  apply(call('ipdb/preview',{'name':name,'source':source,'license':'Project-authored synthetic fixture','priority':priority,'data':base64.b64encode(data).decode()}))
state=call('state');print(json.dumps({'version':state['version'],'services':[{'name':s['name'],'priority':s.get('ipdbPriority',0),'source':s.get('database',{}).get('source','')} for s in state['services']]},ensure_ascii=False))
