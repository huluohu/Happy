// A known-owned mock occupies the fixed port. The journey must never adopt it.
const assert=require('node:assert/strict');const http=require('node:http');const path=require('node:path');const {spawn}=require('node:child_process');
(async()=>{
 const requests=[];const mock=http.createServer((req,res)=>{requests.push(req.url);res.setHeader('Content-Type','application/json');res.end('{"ready":true}');});
 await new Promise((resolve,reject)=>{mock.once('error',reject);mock.listen(16679,'127.0.0.1',resolve);});
 let child;
 try{
  const result=await new Promise((resolve,reject)=>{child=spawn(process.execPath,[path.join(__dirname,'check-m02-journey-browser.cjs')],{env:{...process.env,HAPPY_JOURNEY_OWNERSHIP_PROBE:'1'},stdio:['ignore','pipe','pipe']});let output='';const timer=setTimeout(()=>reject(new Error('owned probe deadline pid '+child.pid)),20000);child.on('error',reject);child.stdout.on('data',b=>output+=b);child.stderr.on('data',b=>output+=b);child.on('exit',(code,signal)=>{clearTimeout(timer);resolve({code,signal,output});});});
  assert.notEqual(result.code,0,'journey adopted another process health response: '+result.output);assert.equal(result.output.includes('OWNED_START_OK'),false);assert.match(result.output,/owned fixture exited/);assert.match(result.output,/address already in use/);assert.equal(requests.length,0,'journey contacted mock without owned child handshake');console.log('PASS ownership: existing loopback service not probed/adopted; own child bind failure bounded and cleanup completed');
 }finally{if(child&&child.exitCode===null&&!child.signalCode)child.kill('SIGINT');await new Promise(r=>mock.close(r));}
})().catch(e=>{console.error(e);process.exitCode=1});
