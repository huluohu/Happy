"""Own no-network volume and local temp files; no user secrets or project service."""
from pathlib import Path
import argparse, os, secrets, shlex, stat, subprocess, tempfile
root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument('--image', default='happy-docker-check:arm64')
args = parser.parse_args()
receiver = (root/'docker/receive-private-file.sh').read_text()
backup_script = (root/'docker/cold-backup.sh').read_text()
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
for fail in (False,True):
    with tempfile.TemporaryDirectory(prefix='happy-cold-backup-test-') as temporary:
        folder=Path(temporary);(folder/'docker').mkdir();(folder/'backup').mkdir(mode=0o755)
        script=folder/'docker/cold-backup.sh';script.write_text(backup_script)
        old=folder/'backup/happy-volume.tar.gz';old.write_bytes(b'prior synthetic backup');old.chmod(0o644)
        fake='docker() { case "$*" in *stop*) return 0;; *) printf synthetic-archive; return '+('1' if fail else '0')+';; esac; }; '
        result=subprocess.run(['sh','-c',fake+'. '+shlex.quote(str(script)),str(script)],capture_output=True,timeout=5)
        assert (result.returncode==0)!=fail
        assert old.read_bytes()==b'prior synthetic backup', 'old backup overwritten'
        created=[p for p in (folder/'backup').iterdir() if p!=old]
        if fail:assert not created, 'failed new backup retained'
        else:
            assert len(created)==1 and stat.S_IMODE(created[0].stat().st_mode)==0o600
            assert created[0].read_bytes()==b'synthetic-archive'
print('PASS: existing0644 input atomically becomes0600; failure preserves old data; unique0600 backup preserves old archive and removes failed new output')
