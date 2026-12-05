"""Own no-network volume and local temp files; no user secrets or project service."""
from pathlib import Path
import argparse, secrets, subprocess, sys
root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument('--image', default='happy-docker-check:arm64')
args = parser.parse_args()
receiver = (root/'docker/receive-private-file.sh').read_text()
volume = 'happy-private-test-' + secrets.token_hex(6)
def command(script, data=None, expected=0):
    result=subprocess.run(['docker','run','--rm','-i','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--mount','type=volume,source='+volume+',target=/var/lib/happy','--entrypoint','/bin/sh',args.image,'-c',script,'--','owner-input.json'],input=data,capture_output=True,timeout=20)
    assert (result.returncode==0)==(expected==0), 'private file command result mismatch'
    return result.stdout
try:
    command('printf synthetic-original > /var/lib/happy/owner-input.json; chmod 0644 /var/lib/happy/owner-input.json')
    command('cat() { printf synthetic-partial; return 1; };\n'+receiver,b'synthetic-new',1)
    assert command('cat /var/lib/happy/owner-input.json')==b'synthetic-original', 'failed transfer truncated prior input'
    command(receiver,b'synthetic-new')
    assert command('stat -c %u:%g:%a /var/lib/happy/owner-input.json').strip()==b'10001:10001:600'
    assert command('cat /var/lib/happy/owner-input.json')==b'synthetic-new'
    assert not command('find /var/lib/happy -name ".private-input.*"'), 'private temp was retained'
finally:
    subprocess.run(['docker','volume','rm',volume],capture_output=True,check=True)
subprocess.run([sys.executable, str(root/'scripts/check-cold-backup.py')], check=True)
subprocess.run([sys.executable, '-B', str(root/'scripts/test-docker-upgrade-local.py')], check=True)
print('PASS: actual-container private receiver checks; separate synthetic-CLI backup orchestration checks (not Docker backup acceptance)')
