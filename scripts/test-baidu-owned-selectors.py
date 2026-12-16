"""Run only the checked-in wrappers, with a fake Go executable and no browser."""
import json, os, pathlib, subprocess, sys, tempfile, unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
DIR=ROOT/'scripts/interop/baidu'
class Modes(unittest.TestCase):
 def run_mode(self,name,expected,**allowed):
  with tempfile.TemporaryDirectory() as tmp:
   go=pathlib.Path(tmp)/'go'
   go.write_text('#!'+sys.executable+'\n'+
     'import os,sys,json\nprint(json.dumps([sys.argv[1:],{k:v for k,v in os.environ.items() if k.startswith(("HAPPY_TEST_","HAPPY_REGIONAL_", "HAPPY_GOOGLE_UPLOAD_SCREENSHOT"))},os.environ["GOCACHE"]]))\n')
   go.chmod(0o700)
   junk={f'HAPPY_TEST_{k}':'1' for k in ('BAIDU_SYNC_RELAY','BAIDU_RELAY','BAIDU_TIMED_UPLOAD_GRANT_LOSS','BAIDU_NATIVE_ACCOUNT_DRIFT','115_OFFICIAL_SCHEDULE','QUARK_PROCESS','ALIPAN_NATIVE_WRITE','BAIDU_ATTEMPT_FUTURE_MODE')}
   env={**os.environ,**junk,**allowed,'HAPPY_GOOGLE_UPLOAD_SCREENSHOT':'nope.png','HAPPY_REGIONAL_TEST_PICKER':'1','PATH':tmp+os.pathsep+os.defpath,'GOCACHE':tmp}
   r=subprocess.run(['sh',DIR/(name+'.sh'),'/bin/true'],env=env,check=True,text=True,capture_output=True,timeout=5)
   argv,selected,cache=json.loads(r.stdout)
   self.assertEqual(selected,dict(expected,HAPPY_REGIONAL_CHROMIUM='/bin/true'))
   self.assertEqual(argv,['test','./internal/server','-run','^TestRegionalOwnedChromiumConsentListDownloadDisconnect$','-count=1','-v'])
   self.assertEqual(cache,tmp)
 def test_lifecycle_default(self):
  self.run_mode('owned-lifecycle',{'HAPPY_TEST_BAIDU_LIFECYCLE':'1'},HAPPY_TEST_BAIDU_TIMED_UPLOAD='1',HAPPY_TEST_BAIDU_PRESET='1')
 def test_lifecycle_documented_override(self):
  self.run_mode('owned-lifecycle',{'HAPPY_TEST_BAIDU_LIFECYCLE':'1','HAPPY_TEST_BAIDU_EARLY_WRITE':'instant'},HAPPY_TEST_BAIDU_EARLY_WRITE='instant')
 def test_scheduled_pair(self):
  self.run_mode('scheduled-pair',{'HAPPY_TEST_BAIDU_TIMED_PAIR':'1','HAPPY_TEST_BAIDU_PRESET':'1'},HAPPY_TEST_BAIDU_PRESET='1',HAPPY_TEST_BAIDU_EARLY_WRITE='instant')
 def test_scheduled_upload(self):
  self.run_mode('scheduled-upload',{'HAPPY_TEST_BAIDU_LIFECYCLE':'1','HAPPY_TEST_BAIDU_TIMED_UPLOAD':'1','HAPPY_TEST_BAIDU_EARLY_WRITE':'lost'},HAPPY_TEST_BAIDU_PRESET='1')
 def test_scheduled_upload_grant_loss(self):
  self.run_mode('scheduled-upload-grant-loss',{'HAPPY_TEST_BAIDU_LIFECYCLE':'1','HAPPY_TEST_BAIDU_TIMED_UPLOAD':'1','HAPPY_TEST_BAIDU_TIMED_UPLOAD_GRANT_LOSS':'1'},HAPPY_TEST_BAIDU_TIMED_UPLOAD_GRANT_LOSS='0',HAPPY_TEST_BAIDU_PRESET='1',HAPPY_TEST_BAIDU_EARLY_WRITE='instant')
 def test_two_way_fill(self):
  self.run_mode('two-way-fill',{'HAPPY_TEST_BAIDU_PAIR':'1'},HAPPY_TEST_BAIDU_PRESET='1')
if __name__=='__main__': unittest.main()
