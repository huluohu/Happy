#!/usr/bin/env python3
"""Real shell/owned filesystem, synthetic Docker CLI only. Never container acceptance."""
from pathlib import Path
import hashlib, json, os, shutil, stat, subprocess, tarfile, tempfile, unittest
ROOT=Path(__file__).resolve().parents[1]
FAKE=r'''#!/usr/bin/env python3
import json,os,subprocess,sys
from pathlib import Path
args=sys.argv[1:];mode=os.environ['CASE'];p=Path(os.environ['FIXTURE'])
with (p/'calls').open('a') as f:f.write(json.dumps(args)+'\n')
cid='a'*64;image='sha256:'+'b'*64
foreign='c'*64; mountpoint='/var/lib/docker/volumes/owned_happy_data/_data'
listed=([foreign] if mode=='missing-source-inventory' else [cid])
if mode in ('shared-before-stop','bind-alias','unrelated-attachment') or (mode=='shared-after-stop' and (p/'stopped').exists()) or (mode=='shared-after-copy' and (p/'ran').exists()) or (mode=='sync-shared' and (p/'foreign-during-sync').exists()):
 listed.append(foreign)
if args==['container','ls','--all','--quiet','--no-trunc']:
 if mode=='bad-inventory':print(cid+'\n'+cid)
 else:print('\n'.join(listed))
 sys.exit()
if args[:2]==['container','inspect'] and args[3]=='[{{json .Id}},{{json .Mounts}}]':
 for selected in args[4:]:
  if mode=='vanished-inventory':sys.exit(1)
  if selected==cid:
   rows=[dict(Type='volume',Name='owned_happy_data',Source=mountpoint+'-moved' if mode=='source-dir-changed' and (p/'stopped').exists() else mountpoint,Destination='/var/lib/happy')]
  if selected==cid and mode.startswith('regional-'):
   rows[0]['RW']=True
   rows.append(dict(Type='bind',Source=(mountpoint+'/input' if mode=='regional-overlap' else '/opt/owned-sensitive'),Destination='/run/happy-cloud',RW=mode=='regional-writable'))
  if selected==cid:pass
  elif mode=='bind-alias':
   rows=[dict(Type='bind',Source='/var/lib/docker/volumes/owned_happy_data',Destination='/other')]
  elif mode=='unrelated-attachment':
   rows=[dict(Type='volume',Name='unrelated_data',Source='/var/lib/docker/volumes/unrelated_data/_data',Destination='/other')]
  else:
   rows=[dict(Type='volume',Name='owned_happy_data',Source=mountpoint,Destination='/other')]
  print(json.dumps([selected,rows]))
 sys.exit()
if args[:5]==['compose','ps','--all','--quiet','happy']:
 print('' if mode=='missing' else cid+'\n'+'c'*64 if mode=='multiple' else cid);sys.exit()
if args[:2]==['container','inspect']:
 if mode=='inspect-fail':sys.exit(1)
 stopped=(p/'stopped').exists() or mode in ('already-stopped','resume-already-stopped');ran=(p/'ran').exists()
 if mode=='post-stop-inspect-fail' and stopped or mode=='post-copy-inspect-fail' and ran:sys.exit(1)
 if mode=='changed-id' and stopped:cid='c'*64
 if mode=='changed-image' and stopped:image='sha256:'+'d'*64
 volume='volume:owned_happy_data'
 if mode.startswith('regional-'):
  volume += ';regional-input:ro' if mode!='regional-writable' else ';unexpected'
 if mode=='regional-reordered':
  counter=p/'inspection-count'
  n=int(counter.read_text())+1 if counter.exists() else 1
  counter.write_text(str(n))
  if n%2:volume=';'.join(reversed(volume.split(';')))
 if mode=='wrong-mount':volume='bind:'
 if mode=='extra-mount':volume+=':unexpected:'
 if mode in ['runtime-tmpfs','tmpfs-changed']:volume+=';tmpfs:tmp'
 if mode=='runtime-tmpfs-first':volume='tmpfs:tmp;'+volume
 if mode=='duplicate-tmpfs':volume+=';tmpfs:tmp;tmpfs:tmp'
 if mode=='unexpected-tmpfs':volume+=';unexpected'
 if mode=='tmpfs-changed' and stopped:volume+=';unexpected'
 if mode=='duplicate-destination':volume+=';volume:second_data'
 if mode=='changed-mount' and stopped:volume='volume:other_happy_data'
 service='other' if mode=='wrong-service' else 'happy'
 started='0001-01-01T00:00:00Z' if mode=='never-started' else '2026-11-18T00:00:00Z'
 if mode=='restarted' and ran or mode=='changed-started' and stopped or (p/'restarted-during-sync').exists():started='2026-11-18T01:00:00Z'
 running='true' if not stopped or mode=='still-running' or mode=='restarted-running' and ran else 'false'
 if (p/'resumed').exists():
  running='true'
  if mode!='resume-same-epoch':started='2026-11-18T01:00:00Z'
  if mode=='resume-changed-image':image='sha256:'+'d'*64
 rows=[cid,image,'10001:10001',service,'owned',volume,started,running]
 if '.State.Health' in args[3]:
  status='healthy'
  if mode=='resume-original-unhealthy' or mode=='resume-unhealthy' and (p/'resumed').exists():status='unhealthy'
  if mode=='resume-starting' and (p/'resumed').exists() and not (p/'health-observed').exists():
   (p/'health-observed').touch()
   status='starting'
  rows.append(status)
 print('|'.join(rows));sys.exit()
if args[:2]==['container','start']:
 if mode=='resume-start-refused':sys.exit(1)
 (p/'resumed').touch();sys.exit()
if args[:2]==['container','stop'] or args[:3]==['compose','stop','happy']:
 if mode=='stop-fail':sys.exit(1)
 (p/'stopped').touch();sys.exit()
if args[:2]==['volume','inspect']:
 if mode=='volume-inspect-fail':sys.exit(1)
 print('owned_happy_data');sys.exit()
if args==['container','cp','--archive',cid+':/var/lib/happy','-']:
 (p/'copied').touch()
 d=p/('other' if mode=='regional-foreign-root' else 'happy');d.mkdir()
 (d/'state.json').write_bytes(b'operator state byte witness')
 subprocess.run(['tar','-C',str(p),'-cf','-',d.name],check=True)
 sys.exit(1 if mode=='regional-copy-fails' else 0)
if args[0]=='run' or args[:2]==['compose','run']:
 (p/'ran').touch()
 if mode=='container-removed':sys.exit(125)
 if mode=='malformed-archive':
  sys.stdout.buffer.write(b'not a gzip archive')
 else:
  data=p/'source'
  data.mkdir()
  if mode!='missing-state':
   (data/'state.json').write_bytes(b'operator state byte witness')
  subprocess.run(['tar','-C',str(data),'-czf','-','.'],check=True)
 sys.exit(1 if mode=='archive-fail' else 0)
raise SystemExit('unexpected synthetic Docker command: '+repr(args))
'''
SYNC_SPY=r"""import errno,os
from pathlib import Path
sync=os.fsync
def tracked(fd):
 path=Path(os.readlink('/proc/self/fd/'+str(fd)))
 fixture=Path(os.environ['FIXTURE'])
 phase='archive' if path.parent==fixture/'backup' else 'backup' if path==fixture/'backup' else 'project' if path==fixture else 'other'
 with (fixture/'sync-calls').open('a') as log:
  log.write(phase+'\n')
 if os.environ['CASE']=='sync-fail-'+phase:
  raise OSError(errno.EIO, 'synthetic fsync error')
 result=sync(fd)
 if phase=='project' and os.environ['CASE']=='sync-restarted':
  (fixture/'restarted-during-sync').touch()
 if phase=='project' and os.environ['CASE']=='sync-shared':
  (fixture/'foreign-during-sync').touch()
 return result
os.fsync=tracked
"""

class BackupTests(unittest.TestCase):
 def invoke(self,mode,argv=()):
  temp=tempfile.TemporaryDirectory(prefix='happy-backup-owned-');self.addCleanup(temp.cleanup);p=Path(temp.name)
  (p/'docker').mkdir();shutil.copyfile(ROOT/'docker/cold-backup.sh',p/'docker/cold-backup.sh')
  shutil.copyfile(ROOT/'docker/verify-cold-backup.py',p/'docker/verify-cold-backup.py')
  shutil.copyfile(ROOT/'docker/archive-regional-data.py',p/'docker/archive-regional-data.py')
  (p/'bin').mkdir();cli=p/'bin/docker';cli.write_text(FAKE);cli.chmod(0o700)
  (p/'backup').mkdir();old=p/'backup/retained.tar.gz';old.write_bytes(b'old immutable backup');old.chmod(0o644)
  if mode=='backup-symlink':
   (p/'backup').rename(p/'retained-dir');(p/'backup').symlink_to(p/'retained-dir',target_is_directory=True)
  env={**os.environ,'PATH':str(p/'bin')+os.pathsep+os.environ['PATH'],'CASE':mode,'FIXTURE':str(p)}
  env.pop('HAPPY_BACKUP_EXPECT_CONTAINER', None)
  if mode=='wrong-expected-container':
   env['HAPPY_BACKUP_EXPECT_CONTAINER']='c'*64
  if mode=='matching-expected-container':
   env['HAPPY_BACKUP_EXPECT_CONTAINER']='a'*64
  if mode.startswith('sync-'):
   (p/'spy').mkdir();(p/'spy/sitecustomize.py').write_text(SYNC_SPY)
   env['PYTHONPATH']=str(p/'spy')
  r=subprocess.run(['sh',str(p/'docker/cold-backup.sh'),*argv],env=env,capture_output=True,timeout=10)
  calls=[json.loads(s) for s in (p/'calls').read_text().splitlines()] if (p/'calls').exists() else []
  self.assertEqual(old.read_bytes(),b'old immutable backup');self.assertEqual(stat.S_IMODE(old.stat().st_mode),0o644)
  self.assertFalse(any(a[:2]==['compose','run'] for a in calls))
  for a in calls:
   if a[:2]==['container','stop']:self.assertEqual(a,['container','stop','--time','10','a'*64])
  return p,r,calls
 def test_regional_backup_reads_exact_volume_not_bind(self):
  p,r,calls=self.invoke('regional-ok',('--regional-https',))
  self.assertEqual(r.returncode,0,r.stderr.decode())
  self.assertIn(b'Captured instance remains stopped.',r.stdout)
  self.assertEqual([a for a in calls if len(a)>1 and a[1]=='cp'],[['container','cp','--archive','a'*64+':/var/lib/happy','-']])
  self.assertFalse(any(a[0]=='run' or '/run/happy-cloud' in a for a in calls))
  [archive]=[a for a in (p/'backup').iterdir() if a.name!='retained.tar.gz']
  self.assertEqual(stat.S_IMODE(archive.stat().st_mode),0o600)
  with tarfile.open(archive) as t:
   self.assertEqual(t.getnames(),['.','./state.json'])
   self.assertEqual(t.extractfile('./state.json').read(),b'operator state byte witness')
 def test_regional_reordered_same_mount_set_checks_and_copies(self):
  for mode in (('--regional-https','--check'),('--regional-https',)):
   with self.subTest(mode=mode):
    p,r,_=self.invoke('regional-reordered',mode)
    self.assertEqual(r.returncode,0,r.stderr.decode())
    self.assertEqual((p/'copied').exists(),len(mode)==1)
 def test_regional_profile_is_opt_in_and_still_refuses_other_mounts(self):
  for mode,argv in [('regional-ok',()),('regional-writable',('--regional-https',)),('regional-overlap',('--regional-https',)),('success',('--regional-https',))]:
   with self.subTest(mode=mode,argv=argv):
    p,r,_=self.invoke(mode,argv)
    self.assertNotEqual(r.returncode,0)
    self.assertFalse((p/'stopped').exists())
    self.assertFalse((p/'copied').exists())
 def test_regional_copy_errors_never_keep_partial_archive(self):
  for mode in ('regional-copy-fails','regional-foreign-root'):
   with self.subTest(mode=mode):
    p,r,_=self.invoke(mode,('--regional-https',))
    self.assertNotEqual(r.returncode,0)
    self.assertEqual(r.stdout,b'')
    self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_preflight_without_stopping_or_archiving(self):
  p,r,calls=self.invoke('unrelated-attachment',('--check',))
  self.assertEqual(r.returncode,0,r.stderr.decode())
  self.assertIn(b'Cold backup preflight passed:',r.stdout)
  self.assertIn(b'project=owned',r.stdout)
  self.assertIn(b'container='+b'a'*64,r.stdout)
  self.assertIn(b'running=true',r.stdout)
  self.assertNotIn(b'SHA-256:',r.stdout)
  self.assertFalse(any(a[:2]==['container','stop'] or a[0]=='run' for a in calls))
  self.assertEqual(len(list((p/'backup').iterdir())),1)
  p,r,calls=self.invoke('already-stopped',('--check',))
  self.assertEqual(r.returncode,0,r.stderr.decode())
  self.assertIn(b'running=false',r.stdout)
  self.assertFalse(any(a[:2]==['container','stop'] or a[0]=='run' for a in calls))
  p,r,_=self.invoke('shared-before-stop',('--check',))
  self.assertNotEqual(r.returncode,0)
  self.assertFalse((p/'stopped').exists())
  self.assertFalse((p/'ran').exists())
 def test_resume_starts_only_the_same_container_after_verified_archive(self):
  p,r,calls=self.invoke('resume-starting',('--resume-after-backup',))
  self.assertEqual(r.returncode,0,r.stderr.decode())
  [archive]=[f for f in (p/'backup').iterdir() if f.name!='retained.tar.gz']
  with tarfile.open(archive) as content:
   self.assertEqual(content.extractfile('./state.json').read(),b'operator state byte witness')
  self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest().encode(),r.stdout)
  self.assertIn(b'healthy',r.stdout)
  [started]=[a for a in calls if a[:2]==['container','start']]
  self.assertEqual(started,['container','start','a'*64])
  self.assertGreater(calls.index(started),next(i for i,a in enumerate(calls) if a[0]=='run'))

 def test_resume_does_not_start_stopped_or_unverified_source(self):
  for mode in ('resume-already-stopped','resume-original-unhealthy','shared-after-copy','sync-fail-project'):
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode,('--resume-after-backup',))
    self.assertNotEqual(r.returncode,0)
    self.assertFalse(any(a[:2]==['container','start'] for a in calls))
    self.assertFalse((p/'resumed').exists())
    self.assertEqual(len(list((p/'backup').iterdir())),1)

 def test_resume_failure_preserves_and_identifies_the_verified_backup(self):
  for mode in ('resume-start-refused','resume-unhealthy','resume-changed-image','resume-same-epoch'):
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode,('--resume-after-backup',))
    self.assertNotEqual(r.returncode,0)
    [archive]=[f for f in (p/'backup').iterdir() if f.name!='retained.tar.gz']
    self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest().encode(),r.stdout)
    self.assertNotIn(b'and is healthy',r.stdout)
    self.assertEqual([a for a in calls if a[:2]==['container','start']],[['container','start','a'*64]])

 def test_unknown_cli_arguments_do_not_touch_docker(self):
  for args in (('--check','extra'),('--other',)):
   with self.subTest(args=args):
    p,r,calls=self.invoke('success',args)
    self.assertEqual(r.returncode,2)
    self.assertFalse(calls)
    self.assertFalse((p/'stopped').exists())
 def test_foreign_volume_owner_or_alias_refuses_before_stopping_happy(self):
  for mode in ('shared-before-stop','bind-alias','bad-inventory','missing-source-inventory','vanished-inventory'):
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode)
    self.assertNotEqual(r.returncode,0,r.stdout.decode())
    self.assertEqual(r.stdout,b'')
    self.assertFalse((p/'stopped').exists())
    self.assertFalse((p/'ran').exists())
    self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_foreign_attachment_after_stop_never_reports_or_keeps_a_new_backup(self):
  for mode in ('shared-after-stop','source-dir-changed','shared-after-copy','sync-shared'):
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode)
    self.assertNotEqual(r.returncode,0,r.stdout.decode())
    self.assertEqual(r.stdout,b'')
    self.assertTrue((p/'stopped').exists())
    self.assertEqual((p/'ran').exists(),mode not in ('shared-after-stop','source-dir-changed'))
    self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_unrelated_mount_does_not_block_pinned_happy_backup(self):
  p,r,calls=self.invoke('unrelated-attachment')
  self.assertEqual(r.returncode,0,r.stderr.decode())
  self.assertEqual(sum(a[:2]==['container','ls'] for a in calls),4)
  self.assertTrue((p/'ran').exists())
 def test_missing_project_cannot_start_or_archive(self):
  p,r,calls=self.invoke('missing');self.assertNotEqual(r.returncode,0);self.assertFalse((p/'ran').exists());self.assertFalse((p/'stopped').exists())
 def test_exact_optional_source_id_is_checked_before_stop(self):
  _,r,calls=self.invoke('wrong-expected-container')
  self.assertEqual(r.returncode,1)
  self.assertEqual(r.stderr,b'backup_expected_instance_changed\n')
  self.assertEqual(calls,[['compose','ps','--all','--quiet','happy']])
  _,r,_=self.invoke('matching-expected-container')
  self.assertEqual(r.returncode,0,r.stderr.decode())
  self.assertIn(b'Captured instance remains stopped.',r.stdout)
 def test_closed_identity_and_stop_failures(self):
  for mode in ['multiple','inspect-fail','wrong-mount','extra-mount','duplicate-destination','duplicate-tmpfs','unexpected-tmpfs','tmpfs-changed','wrong-service','volume-inspect-fail','never-started','changed-mount','changed-id','changed-image','changed-started','post-stop-inspect-fail','still-running','stop-fail','backup-symlink']:
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode);self.assertNotEqual(r.returncode,0);self.assertFalse((p/'ran').exists());self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_archive_failure_or_restart_discards_only_new_output(self):
  for mode in ['archive-fail','restarted','restarted-running','post-copy-inspect-fail','container-removed']:
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode);self.assertNotEqual(r.returncode,0);self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_unusable_archive_is_not_reported_as_a_backup(self):
  for mode in ['malformed-archive','missing-state']:
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode)
    self.assertNotEqual(r.returncode,0,r.stdout.decode())
    self.assertNotIn(b'Private cold archive:',r.stdout)
    self.assertEqual(len(list((p/'backup').iterdir())),1)
 def test_only_the_default_runtime_tmpfs_may_accompany_the_named_volume(self):
  for mode in ('runtime-tmpfs','runtime-tmpfs-first'):
   with self.subTest(mode=mode):
    p,r,calls=self.invoke(mode)
    self.assertEqual(r.returncode,0,r.stderr.decode())
    self.assertIn(b'Private cold archive:',r.stdout)
    self.assertEqual(sum(a[0]=='run' for a in calls),1)

 def test_backup_requires_archive_and_both_directories_to_be_durable(self):
  phases=['archive','backup','project']
  for failure in (None,*phases):
   with self.subTest(failure=failure):
    p,r,calls=self.invoke('sync-ok' if not failure else 'sync-fail-'+failure)
    actual=(p/'sync-calls').read_text().splitlines() if (p/'sync-calls').exists() else []
    self.assertEqual(actual,phases if not failure else phases[:phases.index(failure)+1])
    self.assertEqual(r.returncode,0 if not failure else 1)
    self.assertEqual(b'Private cold archive:' in r.stdout,not failure)
    self.assertTrue((p/'stopped').exists())
    if failure:
     self.assertIn(b'backup_archive_durability_unconfirmed',r.stderr)
     self.assertEqual(len(list((p/'backup').iterdir())),1)

 def test_restart_during_validation_is_not_a_successful_backup(self):
  p,r,calls=self.invoke('sync-restarted')
  self.assertEqual(r.returncode,1)
  self.assertEqual(r.stdout,b'')
  self.assertEqual(r.stderr,b'backup_source_changed_during_validation\n')
  self.assertEqual(len(list((p/'backup').iterdir())),1)

 def test_success_pins_existing_container_image_readonly_and_private_archive(self):
  p,r,calls=self.invoke('success');self.assertEqual(r.returncode,0,r.stderr.decode());runs=[a for a in calls if a[0]=='run'];self.assertEqual(len(runs),1);run=runs[0]
  for flag,value in [('--volumes-from','a'*64+':ro'),('--pull','never'),('--network','none'),('--user','10001:10001'),('--entrypoint','/bin/tar')]:self.assertEqual(run[run.index(flag)+1],value)
  self.assertIn('sha256:'+'b'*64,run);self.assertIn('--read-only',run);self.assertNotIn('--mount',run);self.assertEqual(run[run.index('--cap-drop')+1],'ALL');self.assertEqual(run[run.index('--security-opt')+1],'no-new-privileges:true');self.assertNotIn(['compose','run'],[a[:2] for a in calls])
  made=[f for f in (p/'backup').iterdir() if f.name!='retained.tar.gz'];self.assertEqual(len(made),1);self.assertEqual(stat.S_IMODE(made[0].stat().st_mode),0o600);self.assertTrue((p/'stopped').exists())
  digest=hashlib.sha256(made[0].read_bytes()).hexdigest()
  self.assertIn(('SHA-256: '+digest).encode(),r.stdout)
  recovery=p/'fresh-recovery';recovery.mkdir(mode=0o700)
  stage=subprocess.run(
   ['python3',str(ROOT/'docker/stage-cold-restore.py'),str(made[0]),
    '--sha256',digest,'--private-parent',str(recovery)],
   capture_output=True,timeout=10)
  self.assertEqual(stage.returncode,0,stage.stderr.decode())
  [staged]=recovery.iterdir()
  self.assertEqual((staged/'state.json').read_bytes(),b'operator state byte witness')
  with tarfile.open(made[0]) as data:
   self.assertEqual(data.extractfile('./state.json').read(),b'operator state byte witness')
if __name__=='__main__':unittest.main()
