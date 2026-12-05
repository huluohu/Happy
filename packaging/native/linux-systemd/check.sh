#!/bin/sh
# Portable/owned-tree tests only. Even on Linux no native syscall/host test runs.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"
exec python3 - "$root" <<'PY'
import hashlib,json,os,pathlib,shlex,subprocess,sys,time
root=pathlib.Path(sys.argv[1]); subtree=root/'packaging/native/linux-systemd'
# Opt-in native qualification is compile-only here, never a runtime test tag.
if 'happy_native_qualification' in os.environ.get('GOFLAGS',''):
    raise SystemExit('Refusing native qualification GOFLAGS for portable check')
if os.environ.get('GOOS') or os.environ.get('GOARCH'):
    raise SystemExit('Unset GOOS/GOARCH; check controls compile-only targets')
out=root/'.cache'/('native-portable-check-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()))
out.mkdir(parents=True,exist_ok=False)
def closure():
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(subtree.rglob('*')) if p.is_file()}
before=closure(); (out/'source-before.json').write_text(json.dumps(before,indent=2)+'\n')
steps=[]
def run(label,args,env=None):
    print(label,flush=True); start=time.monotonic()
    with (out/(label+'.log')).open('w') as f:
        f.write('$ '+shlex.join(args)+'\n');f.flush()
        result=subprocess.run(args,cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
    rec={'label':label,'command':args,'exit':result.returncode,'wallSeconds':round(time.monotonic()-start,3)}
    steps.append(rec);(out/'steps.json').write_text(json.dumps(steps,indent=2)+'\n')
    if result.returncode:raise SystemExit(str(out/(label+'.log')))
    return out/(label+'.log')
files=[str(p.relative_to(root)) for p in sorted(subtree.rglob('*.go'))]
fmt=subprocess.run(['gofmt','-l',*files],capture_output=True,text=True)
(out/'format.log').write_text(fmt.stdout+fmt.stderr)
if fmt.returncode or fmt.stdout.strip():raise SystemExit('gofmt required: '+fmt.stdout)
go=['sh','scripts/go.sh'];pkg='./packaging/native/linux-systemd'
run('vet',go+['vet',pkg+'/...'])
normal=run('test',go+['test','-json','-count=1',pkg+'/...'])
race=run('race',go+['test','-race','-json','-count=1',pkg+'/...'])
run('deterministic',go+['test','-count=1','-v',pkg+'/internal/native','-run','^TestBundleDeterministicBytesAndSourceIdentity$'])
counts={}
for name,p in [('test',normal),('race',race)]:
    records=[]
    for line in p.read_text().splitlines():
        if line.startswith('{'):records.append(json.loads(line))
    counts[name]={a:sum(x.get('Action')==a and bool(x.get('Test')) for x in records) for a in ['pass','fail','skip']}
    counts[name]['topLevelPass']=sum(x.get('Action')=='pass' and bool(x.get('Test')) and '/' not in x['Test'] for x in records)
(out/'test-counts.json').write_text(json.dumps(counts,indent=2)+'\n')
for arch in ['amd64','arm64']:
    env=os.environ.copy();env.update(GOOS='linux',GOARCH=arch,CGO_ENABLED='0',GOAMD64='v1',GOARM64='v8.0')
    run('vet-linux-'+arch,go+['vet',pkg+'/...'],env)
    run('helper-'+arch,go+['build','-trimpath','-buildvcs=false','-o',str(out/('happy-native-linux-'+arch)),pkg+'/cmd/happy-native'],env)
    run('native-tests-'+arch,go+['test','-c','-tags=happy_native_qualification','-o',str(out/('native-linux-'+arch+'.test')),pkg+'/internal/native'],env)
    run('cli-tests-'+arch,go+['test','-c','-o',str(out/('cli-linux-'+arch+'.test')),pkg+'/cmd/happy-native'],env)
artifacts={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.name.startswith(('happy-native-linux-','native-linux-','cli-linux-'))}
(out/'artifacts.sha256').write_text(''.join(h+'  '+n+'\n' for n,h in artifacts.items()))
after=closure();(out/'source-after.json').write_text(json.dumps(after,indent=2)+'\n')
if before!=after:raise SystemExit('Source changed during closure')
print(json.dumps({'evidence':str(out),'counts':counts,'artifacts':artifacts,'sourceUnchanged':True},indent=2),flush=True)
PY
