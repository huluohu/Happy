"""Drive two independent disposable Debian guests on an isolated virtual LAN.

No host networking or customer state is used. Pass known host-side tool and
kernel inputs. Guest logs and the disposable ext4 artifact stay local.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import lzma
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import pexpect

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tool-tree",required=True,type=pathlib.Path,
    help="root of verified Debian packages containing QEMU, kernel/modules, cpio, busybox-static and e2fsprogs")
parser.add_argument("--happy",required=True,type=pathlib.Path)
parser.add_argument("--witness",required=True,type=pathlib.Path)
parser.add_argument("--work-dir",type=pathlib.Path)
args=parser.parse_args()
root=args.tool_tree.resolve(strict=True)
repo=pathlib.Path(__file__).resolve().parents[4]
binary=args.happy.resolve(strict=True)
witness=args.witness.resolve(strict=True)
libs=root/"usr/lib/x86_64-linux-gnu"
mods,= (root/"usr/lib/modules").iterdir()
kernel,= (root/"boot").glob("vmlinuz*")
env={**os.environ,"LD_LIBRARY_PATH":str(libs)}
work=pathlib.Path(tempfile.mkdtemp(prefix="happy-owned-smb-pair-",dir=args.work_dir))
def run(*a, **kw):
    return subprocess.run(a,check=True,env=env,**kw)
def fixture_json(path, val): 
    path.write_text(json.dumps(val))
    path.chmod(0o600)
def prepare_seed():
    seed=work/'seed';seed.mkdir(0o700)
    pick=importlib.util.spec_from_file_location('term',repo/'scripts/check-local-identity-terminal.py')
    term=importlib.util.module_from_spec(pick);sys.dont_write_bytecode=True;pick.loader.exec_module(term)
    fixture_json(seed/'policy.json',{'version':1,'source':'owned QEMU witness','license':'CC0','entries':['synthetic rejected value']})
    secret='owned synthetic QEMU management login phrase'
    fixture_json(seed/'input.json',{'username':'terminal-owner','displayName':'Owned QEMU witness','newPassword':secret,'confirmPassword':secret})
    term.ceremony(binary,seed,'initialize',True,secret)
    (seed/'input.json').unlink()
    (seed/'policy.json').unlink()
    return seed
seed=prepare_seed()
cert=work/'cert';cert.mkdir(0o700)
with (cert/'openssl.log').open('w') as op:
    def ssl(*a):run('openssl',*a,cwd=cert,stdout=op,stderr=op)
    ssl('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-subj','/CN=Owned QEMU SMB root','-days','1',
        '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.pem')
    ssl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-subj','/CN=owned.test','-keyout','tls.key','-out','tls.csr')
    (cert/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:owned.test\n')
    ssl('x509','-req','-in','tls.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-extfile','ext','-out','tls.pem')
creds={
    'main':('snapshot-owner','owned-synthetic-688-secret-snapshot-password'),
    'writer':('workspace-writer','owned-synthetic-111-secret-workspace-password'),
    'reviewer':('workspace-reviewer','owned-synthetic-222-secret-reviewer-password')}
apparatus=['failover','net_failover','virtio_net','virtio_blk','crc32c-intel','crc32c_generic','jbd2','mbcache','crc16','ext4']
def initramfs(side):
    r=work/side;r.mkdir(0o700)
    for n in ['bin','proc','sys','dev','fixtures','mnt','mnt/fixture','mnt/disk','etc','modules']:
        (r/n).mkdir(exist_ok=True)
    shutil.copy2(root/'usr/bin/busybox',r/'bin/busybox')
    for app in ['sh','mount','mkdir','cp','chmod','chown','ip','insmod','sleep','cat','grep','rm','sync','sha256sum','su','id','uname','poweroff','kill','ls','wc','df','mv','umount']:
        (r/'bin'/app).symlink_to('busybox')
    (r/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\nfixture:x:10001:10001:fixture:/mnt/fixture:/bin/sh\n')
    (r/'etc/group').write_text('root:x:0:\nfixture:x:10001:\n')
    ip='192.168.57.10' if side=='server' else '192.168.57.21'
    command='''#!/bin/sh
set -e
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
hostname happy-SIDE
for m in failover net_failover virtio_net virtio_blk crc32c-intel crc32c_generic jbd2 mbcache crc16 ext4; do
  insmod /modules/$m.ko || true
done
ip link set lo up
ip link set eth0 up
ip addr add IPV4/24 dev eth0
'''
    (r/'bin/hostname').symlink_to('busybox')
    if side=='server':
        command+='''
mount -t ext4 /dev/vda /mnt/disk
mkdir -p /mnt/disk/happy /mnt/disk/published /mnt/disk/project
[ -e /mnt/disk/happy/state.json ] || cp /fixtures/seed/* /mnt/disk/happy/
cp /fixtures/witness.bin /mnt/disk/published/witness.bin
chmod 700 /mnt/disk/happy /mnt/disk/published /mnt/disk/project /mnt/fixture
chmod 600 /mnt/disk/published/witness.bin
cp /fixtures/profile.json /fixtures/active.json /fixtures/ca.pem /fixtures/main.json /fixtures/reviewer.json /fixtures/writer.json /mnt/fixture/
chown -R 10001:10001 /mnt/disk/happy /mnt/disk/published /mnt/disk/project /mnt/fixture
chmod 600 /mnt/fixture/*.json
'''
        shutil.copy2(binary,r/'bin/happy')
        shutil.copytree(seed,r/'fixtures/seed')
        (r/'fixtures/witness.bin').write_bytes(b'default independent snapshot\0\xff')
        fixture_json(r/'fixtures/active.json',{'certificatePEM':(cert/'tls.pem').read_text()+(cert/'ca.pem').read_text(),'privateKeyPEM':(cert/'tls.key').read_text()})
        shutil.copy2(cert/'ca.pem',r/'fixtures/ca.pem')
        fixture_json(r/'fixtures/profile.json',{'version':1,'directory':'/mnt/disk/published','credentialFile':'/mnt/fixture/main.json','port':14445,
            'privateLAN':{'address':'192.168.57.10','client':'192.168.57.21'},'persistentWorkspace':{'name':'project-files','directory':'/mnt/disk/project','writerCredentialFile':'/mnt/fixture/writer.json','readerCredentialFiles':['/mnt/fixture/reviewer.json'],'backend':'directory','privateLANWritable':True}})
        for n,(u,p) in creds.items():fixture_json(r/'fixtures'/f'{n}.json',{'username':u,'password':p})
    else:
        command+='''
ip addr add 192.168.57.22/24 dev eth0
cp /fixtures/*.json /mnt/fixture/
chmod 700 /mnt/fixture
chown -R 10001:10001 /mnt/fixture
chmod 600 /mnt/fixture/*.json
'''
        shutil.copy2(witness,r/'bin/witness')
        for n,(u,p) in creds.items():fixture_json(r/'fixtures'/f'{n}.json',{'username':u,'password':p})
    command+='''
echo FIXTURE-READY
export PS1='FIXTURE# '
exec /bin/sh -i </dev/ttyS0 >/dev/ttyS0 2>&1
'''
    (r/'init').write_text(command.replace('SIDE',side).replace('IPV4',ip))
    (r/'init').chmod(0o755)
    for mod in apparatus:
        src=next(mods.rglob(mod+'.ko.xz'))
        (r/'modules'/f'{mod}.ko').write_bytes(lzma.decompress(src.read_bytes()))
    files=b''.join((b'./'+os.fsencode(str(p.relative_to(r)))+b'\0') for p in sorted(r.rglob('*')))
    p=subprocess.run([root/'usr/bin/cpio','--null','-o','-H','newc','--owner=0:0','--quiet'],cwd=r,input=files,stdout=subprocess.PIPE,check=True,env=env)
    path=work/f'{side}.cpio.gz'
    with gzip.open(path,'wb',compresslevel=2) as gz:
        gz.write(p.stdout)
    return path
sinit,cinit=initramfs('server'),initramfs('client')
disk=work/'disk.ext4'
with disk.open('wb') as f:f.truncate(96<<20)
run(root/'usr/sbin/mke2fs','-q','-t','ext4','-F',disk)
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
peers=[]
def vm(side,init):
    net=f"socket,id=owned,{('listen' if side=='server' else 'connect')}=127.0.0.1:{port}"
    args=['-nodefaults','-no-reboot','-accel','tcg','-M','q35','-m','448M','-smp','1','-L',str(root/'usr/share/qemu'),
          '-bios',str(root/'usr/share/seabios/bios-256k.bin'),'-nographic','-serial','stdio','-monitor','none','-kernel',str(kernel),
          '-initrd',str(init),'-append','console=ttyS0 quiet panic=-1 net.ifnames=0','-netdev',net,'-device','virtio-net-pci,netdev=owned,romfile=,mac=52:54:00:ba:00:'+('10' if side=='server' else '21')]
    if side=='server':args+=['-drive',f'if=none,id=store,file={disk},format=raw,cache=directsync','-device','virtio-blk-pci,drive=store']
    child=pexpect.spawn(str(root/'usr/bin/qemu-system-x86_64'),args,env=env,encoding='utf-8',codec_errors='replace',timeout=45)
    child.logfile_read=(work/f'{side}-{len(peers)}.log').open('w')
    peers.append(child)
    child.expect_exact('FIXTURE# ')
    print(side,'independent guest booted',flush=True)
    return child
def shell(child, cmd, expected=0):
    child.sendline(cmd+"; echo 'FSTATUS''_'$?")
    child.expect(r'FSTATUS_([0-9]+)',timeout=30)
    answer=child.before
    status=int(child.match.group(1))
    child.expect_exact('FIXTURE# ')
    if status!=expected:raise RuntimeError(f'guest command returned {status}: {cmd}: {answer}')
    return answer
try:
    s=vm('server',sinit);c=vm('client',cinit)
    print(shell(s,'uname -r; id; ip -4 addr show eth0; df /mnt/disk'),flush=True)
    print(shell(c,'uname -r; id; ip -4 addr show eth0'),flush=True)
    startup='su fixture -s /bin/sh -c "exec /bin/happy --data=/mnt/disk/happy --listen=127.0.0.1:16666 --management-origin=https://owned.test:16666 --management-tls-input=/mnt/fixture/active.json --smb-native-profile=/mnt/fixture/profile.json" >/tmp-happy.log 2>&1 & echo $! >/tmp-happy.pid'
    ready='for z in 1 2 3 4 5 6 7 8; do /bin/happy --healthcheck --listen=127.0.0.1:16666 --management-origin=https://owned.test:16666 --management-ca=/mnt/fixture/ca.pem && break; sleep 1; done; /bin/happy --healthcheck --listen=127.0.0.1:16666 --management-origin=https://owned.test:16666 --management-ca=/mnt/fixture/ca.pem'
    # BusyBox su execs the requested shell. Check actual Happy uid separately.
    shell(s,startup);shell(s,ready)
    report=shell(s,'grep "^Uid:" /proc/$(cat /tmp-happy.pid)/status')
    assert '10001' in report,report
    result=shell(c,'su fixture -s /bin/sh -c "/bin/witness ordinary-initial"')
    assert 'ORDINARY-ordinary-initial-ENCRYPTED-ROLE-AND-EXACT-BYTES-PASS' in result,result
    expected=hashlib.sha256(b'isolated encrypted SMB workspace\x00\xff\n'*70000).hexdigest()
    value=shell(s,'sha256sum "/mnt/disk/project/团队 文件/报告.bin"; sync')
    assert expected in value,value
    shell(s,'kill -TERM $(cat /tmp-happy.pid); sleep 2')
    shell(s,startup);shell(s,ready)
    result=shell(c,'su fixture -s /bin/sh -c "/bin/witness ordinary-restart"')
    assert 'ORDINARY-ordinary-restart-ENCRYPTED-ROLE-AND-EXACT-BYTES-PASS' in result,result
    # Shut down both kernels, not just Happy. Reattach the same ext4 image to
    # the clean server boot and continue over a newly initialized virtual link.
    shell(s,'kill -TERM $(cat /tmp-happy.pid); sleep 2; sync; umount /mnt/disk')
    for guest in (c,s):
        guest.sendline('poweroff -f')
        guest.expect_exact(pexpect.EOF,timeout=18)
        guest.close()
    s=vm('server',sinit);c=vm('client',cinit)
    shell(s,startup);shell(s,ready)
    result=shell(c,'su fixture -s /bin/sh -c "/bin/witness ordinary-restart"')
    assert 'ORDINARY-ordinary-restart-ENCRYPTED-ROLE-AND-EXACT-BYTES-PASS' in result,result
    assert expected in shell(s,'sha256sum "/mnt/disk/project/团队 文件/报告.bin"')
    print('EXT4-FILES-AND-ACL-SURVIVED-REBOOT-OF-BOTH-GUESTS',flush=True)
    c.sendline('su fixture -s /bin/sh -c "/bin/witness ordinary-hold"')
    c.expect_exact('ORDINARY-HOLD-ESTABLISHED')
    shell(s,'mv /mnt/fixture/reviewer.json /mnt/fixture/reviewer.revoked')
    c.expect_exact('ORDINARY-HOLD-CLOSED-ON-REVOKE',timeout=6)
    c.expect_exact('FIXTURE# ')
    assert 'ORDINARY-LISTENER-STOPPED' in shell(c,'su fixture -s /bin/sh -c "/bin/witness ordinary-stopped"')
    shell(s,ready)
    assert expected in shell(s,'sha256sum "/mnt/disk/project/团队 文件/报告.bin"')
    print('TWO-INDEPENDENT-DEBIAN-LINUX-ENCRYPTED-SMB-DIRECTORY-READ-WRITE-REVOCATION-PASS',flush=True)
finally:
    print('fixture evidence:',work,flush=True)
    for child in peers:
        child.close(force=True)
