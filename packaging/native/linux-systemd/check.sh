#!/bin/sh
# Portable/owned-tree tests only. Even on Linux no native syscall/host test runs.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"
exec python3 - "$root" <<'PY'
import hashlib,json,os,pathlib,re,shlex,signal,subprocess,sys,time
root=pathlib.Path(sys.argv[1]); subtree=root/'packaging/native/linux-systemd'
# Opt-in native qualification is compile-only here, never a runtime test tag.
if 'happy_native_qualification' in os.environ.get('GOFLAGS',''):
    raise SystemExit('Refusing native qualification GOFLAGS for portable check')
if os.environ.get('GOOS') or os.environ.get('GOARCH'):
    raise SystemExit('Unset GOOS/GOARCH; check controls compile-only targets')
out=root/'.cache'/('native-portable-check-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()))
out.mkdir(mode=0o700,parents=True,exist_ok=False)
def closure():
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(subtree.rglob('*')) if p.is_file()}
before=closure(); (out/'source-before.json').write_text(json.dumps(before,indent=2)+'\n')
steps=[]
def go_failure_summary(log):
    # Non-JSON and raw Output strings are never published. Go test may include
    # credentials, host paths or arbitrary fixture output in diagnostics.
    scope='happy.local/happy/packaging/native/linux-systemd'
    failed, active, paused = set(), set(), set()
    timeout, race, build = False, False, False
    with log.open(encoding='utf-8',errors='replace') as stream:
        for line in stream:
            if not line.startswith('{') or len(line)>65536:
                continue
            try:
                event=json.loads(line)
            except ValueError:
                continue
            if not isinstance(event,dict):
                continue
            action=event.get('Action')
            output=event.get('Output','')
            if isinstance(output,str):
                timeout |= output.startswith('panic: test timed out after ')
                race |= output.strip()=='WARNING: DATA RACE'
            build |= action=='build-fail' or bool(event.get('FailedBuild'))
            package=event.get('Package')
            if not isinstance(package,str) or not re.fullmatch(re.escape(scope)+r'(?:/[A-Za-z0-9_-]+)*',package):
                continue
            name=event.get('Test','')
            if not isinstance(name,str):
                continue
            name=name.partition('/')[0]
            if name and not re.fullmatch(r'(?:Test|Fuzz|Example)[A-Za-z0-9_]{0,100}',name):
                continue
            label=package.removeprefix(scope) or '.'
            if name:
                label += ':'+name
            full_test=event.get('Test','')
            key=(label,full_test)
            if action in ('start','run','cont'):
                paused.discard(key)
                active.add(key)
            elif action=='pause':
                active.discard(key)
                paused.add(key)
            elif action in ('pass','fail','skip'):
                active.discard(key)
                paused.discard(key)
                if action=='fail':
                    failed.add(label)
    return {'timeoutReported':timeout,'raceReported':race,'buildFailureReported':build,
            'failed':sorted(failed)[:20],'unfinished':sorted({k[0] for k in active})[:20],
            'paused':sorted({k[0] for k in paused})[:20]}

def owned_child(args,cwd,env,log,watchdog):
    # Match go test's 10m test alarm plus its 1m outer grace. The
    # owned process group is separate from the Actions runner/shell.
    child=None
    previous=signal.getsignal(signal.SIGTERM)
    def interrupted(_signal,_frame):
        raise SystemExit('Linux native race operation interrupted')
    signal.signal(signal.SIGTERM,interrupted)
    try:
        child=subprocess.Popen(args,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            return child.wait(timeout=watchdog)
        except subprocess.TimeoutExpired:
            log.write('Linux native race external watchdog expired\n')
            log.flush()
            return 124
    finally:
        # A timed-out leader has not been reaped, so its process group
        # cannot be confused with a reused PID. Never signal shared groups.
        if child is not None and child.returncode is None:
            try:
                os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        signal.signal(signal.SIGTERM,previous)

def run(label,args,env=None,*,cwd=root,watchdog=None):
    print(label,flush=True); start=time.monotonic()
    with (out/(label+'.log')).open('w') as f:
        f.write('$ '+shlex.join(args)+'\n');f.flush()
        if watchdog is None:
            code=subprocess.run(args,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT).returncode
        else:
            code=owned_child(args,cwd,env,f,watchdog)
    rec={'label':label,'command':args,'exit':code,'wallSeconds':round(time.monotonic()-start,3)}
    steps.append(rec);(out/'steps.json').write_text(json.dumps(steps,indent=2)+'\n')
    log=out/(label+'.log')
    if code:
        if label=='test' or label=='race' or label.startswith('race-native-'):
            print(label+' failure summary: '+json.dumps(go_failure_summary(log),sort_keys=True),flush=True)
        raise SystemExit(f'{label} exited {code}; local detail: {log}')
    return log
files=[str(p.relative_to(root)) for p in sorted(subtree.rglob('*.go'))]
fmt=subprocess.run(['gofmt','-l',*files],capture_output=True,text=True)
(out/'format.log').write_text(fmt.stdout+fmt.stderr)
if fmt.returncode or fmt.stdout.strip():raise SystemExit('gofmt required: '+fmt.stdout)
go=['sh','scripts/go.sh'];pkg='./packaging/native/linux-systemd'
run('vet',go+['vet',pkg+'/...'])
normal=run('test',go+['test','-json','-count=1',pkg+'/...'])
scope='happy.local/happy/packaging/native/linux-systemd'
native=scope+'/internal/native'
# Discover every package; only native gets a separate race-test binary.
packages=run('race-packages',go+['list','-race',pkg+'/...']).read_text().splitlines()[1:]
if (native not in packages or scope+'/cmd/happy-native' not in packages
        or len(packages)!=len(set(packages))
        or not all(re.fullmatch(re.escape(scope)+r'(?:/[A-Za-z0-9_-]+)*',name) for name in packages)):
    raise SystemExit('unexpected Linux native Go package roster')
race=[run('race',go+['test','-race','-json','-count=1',*[p for p in packages if p!=native]])]
# A package-defined TestMain runs even for -test.list, unlike the
# standard generated entrypoint. Never collect a roster through that hook.
native_dir=(subtree/'internal/native').resolve(strict=True)
space=r'(?:\s+|/\*.*?\*/|//[^\n]*\n)'
if any(re.search(r'\bfunc'+space+r'+TestMain'+space+r'*\(',file.read_text(),re.S)
       for file in native_dir.glob('*_test.go')):
    raise SystemExit('custom Linux native TestMain is unsupported by the race roster gate')
runner=out/'race-native-runner.test'
run('race-native-compile',go+['test','-race','-c','-o',str(runner),native])
with runner.open('rb') as file:
    runner_sha=hashlib.file_digest(file,'sha256').hexdigest()
toolchain=run('race-native-toolchain',go+['env','-json','GOROOT','GOVERSION']).read_text().splitlines()[1:]
go_env=json.loads('\n'.join(toolchain))
sdk=pathlib.Path(go_env['GOROOT'])
pinned=(root/'.go-version').read_text().strip()
sdk_bin=sdk/'bin'
sdk_go=sdk_bin/'go'
if (go_env.get('GOVERSION')!='go'+pinned or not sdk.is_absolute() or sdk.resolve(strict=True)!=sdk
        or not sdk_go.is_file() or not os.access(sdk_go,os.X_OK)):
    raise SystemExit('Linux native race runner requires the repository-pinned toolchain')
native_env=os.environ.copy()
native_env.update(PWD=str(native_dir),PATH=str(sdk_bin)+os.pathsep+native_env.get('PATH',os.defpath))
backup_deadline=11*60
listed=run('race-native-list',[str(runner),'-test.list=.'],native_env,
           cwd=native_dir,watchdog=backup_deadline).read_text().splitlines()[1:]
if listed and listed[-1]=='PASS':
    listed.pop()
if (not listed or len(listed)!=len(set(listed)) or
        not all(re.fullmatch(r'(?:Test|Fuzz|Example|Benchmark)[A-Za-z0-9_]{0,100}',name) for name in listed)):
    raise SystemExit('unexpected Linux native race executable test roster')
tests=[name for name in listed if not name.startswith('Benchmark')]
if len(tests)<3:
    raise SystemExit('Linux native race executable has fewer than three tests')

def shard_receipts(log,names):
    # Test/Example/Fuzz seed runs all use the Go test JSON event contract.
    # Subtest names do not establish completeness in place of their parent.
    desired=set(names)
    running, terminal = set(), set()
    package_pass=0
    for line in log.read_text().splitlines()[1:]:
        event=json.loads(line)
        if event.get('Package')!=native:
            raise SystemExit('unexpected package in Linux native race shard receipts')
        action,name=event['Action'],event.get('Test','')
        if not name:
            package_pass+=action=='pass'
            if action in ('fail','skip'):
                raise SystemExit('Linux native race shard has no successful package terminal')
        elif '/' not in name:
            if name not in desired:
                raise SystemExit('unexpected Linux native race top-level receipt')
            if action=='run':
                if name in running:
                    raise SystemExit('duplicate Linux native race top-level run')
                running.add(name)
            elif action in ('pass','skip'):
                if name not in running or name in terminal:
                    raise SystemExit('invalid Linux native race top-level terminal')
                terminal.add(name)
            elif action=='fail':
                raise SystemExit('failed Linux native race top-level test')
    if running!=desired or terminal!=desired or package_pass!=1:
        raise SystemExit('incomplete Linux native race shard receipts')

# Six-way round-robin splits each former three-way shard in two, so slow
# fixtures share less of the same 10-minute alarm. Keep one runner/binary,
# sequential execution and a maximum of six 11-minute watchdog windows.
shard_count=min(len(tests),6)
for i in range(shard_count):
    names=tests[i::shard_count]
    with runner.open('rb') as file:
        if hashlib.file_digest(file,'sha256').hexdigest()!=runner_sha:
            raise SystemExit('Linux native race executable changed')
    matcher='^('+'|'.join(names)+')$'
    log=run('race-native-'+str(i+1),[str(sdk_go),'tool','test2json','-t','-p',native,
               str(runner),'-test.v=test2json','-test.count=1','-test.timeout=10m','-test.run='+matcher],native_env,
               cwd=native_dir,watchdog=backup_deadline)
    shard_receipts(log,names)
    race.append(log)
run('deterministic',go+['test','-count=1','-v',pkg+'/internal/native','-run','^TestBundleDeterministicBytesAndSourceIdentity$'])
counts={}
for name,logs in [('test',[normal]),('race',race)]:
    records=[]
    for log in logs:
        for line in log.read_text().splitlines():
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
