import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";

const [origin,engine,profile,chrome,mode,sparePort,spareTarget]=process.argv.slice(2);
const mixed = mode==="https-mixed";
const staleMode = mode==="https-stale"||mode==="http-stale";
const wssMode=["https-wss","https-wss-auth","https-wss-basic"].includes(mode);
const basicProtected=mode==="https-auth-basic"||mode==="https-wss-basic";
const protectedMode=mode==="https-auth"||mode==="https-wss-auth"||basicProtected;
const tls = wssMode||protectedMode||mode==="https"||mode==="https-cold"||mode==="https-stale"||mixed;
const oldVisitor=process.env.OWNED_VISITOR_OLD,newVisitor=process.env.OWNED_VISITOR_NEW;
if(protectedMode)assert(oldVisitor?.startsWith("old synthetic")&&newVisitor?.startsWith("fresh synthetic"));
const bulk=mode==="bulk";
const http = mode==="http"||mode==="http-cold"||mode==="http-stale"||tls||bulk;
const cold = mode==="http-cold"||mode==="https-cold";
if(http)assert(/^127\.0\.0\.1:\d{4,5}$/.test(spareTarget)&&/^\d{4,5}$/.test(sparePort));
const target = http ? "owned-web-a" : "owned-forward";
const action = http ? "http.configure" : "tcp.configure";
const scope = tls ? "existing shared HTTPS route" : http ? "shared HTTP route" : "TCP forward";
assert(/^http:\/\/127\.0\.0\.1:\d{4,5}$/.test(origin)&&/^\d{4,5}$/.test(engine));
const secret=process.env.OWNED_LOCAL_TEST_PASSWORD;
assert(secret?.startsWith("owned "));
const provider="http://127.0.0.1:"+engine+"/fixture";
const status=async()=>{
 const response=await fetch(provider);
 assert(response.ok,"fixture probe did not produce HTTP evidence");
 return await response.json();
};
async function check(inferences,forward){
 const found=await status();
 assert.deepEqual(found, http ? {
  inferences,forward,routeExact:true,targetCalls:forward ? 2 : 0,siblingCalls:1,
  keptTargetSocket:true,keptSiblingSocket:true,siblingUnchanged:true,
 } : {inferences,forward});
}
async function until(f,msg,timeout=20000){
 for(let end=Date.now()+timeout;Date.now()<end;){try {const r=await f();if(r)return r;}catch{}await delay(140);}
 throw Error(msg);
}
const proc=spawn(chrome,["--headless","--no-first-run","--disable-background-networking","--disable-sync","--no-proxy-server","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--window-size=1440,1000","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{stdio:"ignore"});
let ws;const observed=[];
const nativePreviews=[];
let executeRequests=0;
const bulkRequests=[],bulkResponses=[];
try {
 const port=await until(async()=>(await readFile(profile+"/DevToolsActivePort","utf8")).split("\n")[0],"Chromium startup failed");
 const tab=(await (await fetch("http://127.0.0.1:"+port+"/json/list")).json()).find(x=>x.type==="page");
 ws=new WebSocket(tab.webSocketDebuggerUrl);const pending=new Map();
 await new Promise((r,j)=>{ws.addEventListener("open",r,{once:true});ws.addEventListener("error",j,{once:true});});
 ws.addEventListener("close",()=>{for(const p of pending.values())p.reject(Error("Chromium control socket closed"));pending.clear();});
 ws.addEventListener("message",({data})=>{const r=JSON.parse(data);if(r.method==="Network.requestWillBeSent"){
  const path=new URL(r.params.request.url).pathname;
  if(path==="/api/execute")executeRequests++;
  if(path.startsWith("/api/services/bulk-stop/"))bulkRequests.push([path,r.params.request.postData]);
 }if(r.method==="Network.responseReceived"){const url=new URL(r.params.response.url);if((url.pathname==="/api/preview"||url.pathname==="/api/http/auth/preview")&&r.params.response.status===200)nativePreviews.push(r.params.requestId);if(url.pathname.startsWith("/api/services/bulk-stop/"))bulkResponses.push([url.pathname,r.params.requestId,r.params.response.status]);if(url.pathname.startsWith("/api/assistant/local"))observed.push([url.pathname,r.params.response.status]);}const p=pending.get(r.id);if(!p)return;pending.delete(r.id);r.error?p.reject(Error(r.error.message)):p.resolve(r.result);});
 let id=0;
 const cdp=(method,params={})=>new Promise((resolve,reject)=>{
  const i=++id;
  const timer=setTimeout(()=>{pending.delete(i);reject(Error("Chromium command deadline: "+method));},8000);
  pending.set(i,{resolve:x=>{clearTimeout(timer);resolve(x);},reject:e=>{clearTimeout(timer);reject(e);}});
  try{ws.send(JSON.stringify({id:i,method,params}));}
  catch(e){clearTimeout(timer);pending.delete(i);reject(e);}
 });
 async function js(expression){const r=await cdp("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
 async function click(s){return await until(()=>js(`(()=>{const e=document.querySelector(${JSON.stringify(s)});if(!e||e.disabled||!e.getClientRects().length)return false;e.click();return true;})()`),"missing visible control "+s);}
 async function fill(selector,value){return await js(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('input',{bubbles:true}));return true;})()`);}
 async function audit(){return await js(`(async()=>{
  const bag=await (await fetch('/api/state')).json();
  const a=await fetch('/api/audit/query',{method:'POST',headers:{'Content-Type':'application/json','X-Happy-Session':bag.sessionStamp,'X-Happy-Owner':bag.ownerStamp},body:JSON.stringify({service:'${target}',limit:25,status:'succeeded'})});
  if(!a.ok)return null;return (await a.json()).entries.map(x=>({jobId:x.jobId,actor:x.actor,action:x.action,service:x.service}));
 })()`);}
 async function management(path,body) {
  return await js(`(async()=>{
   const state=await (await fetch('/api/state')).json();
   const r=await fetch(${JSON.stringify(path)},{method:'POST',headers:{'Content-Type':'application/json','X-Happy-Session':state.sessionStamp,'X-Happy-Owner':state.ownerStamp},body:${JSON.stringify(JSON.stringify(body))}});
   return {status:r.status,result:await r.json()};
  })()`);
 }
 async function latestPreview(start,target) {
  return until(async()=>{
   for(const requestId of nativePreviews.slice(start)) {
    const proof=await cdp("Network.getResponseBody",{requestId});
    if(proof.base64Encoded)throw Error("unexpected encoding");
    const preview=JSON.parse(proof.body);
    if(preview?.after?.name===target)return preview;
   }
   return null;
  },"successful native preview response unavailable");
 }
 await cdp("Network.enable");await cdp("Page.enable"); assert(!((await cdp("Page.navigate",{url:origin+"/"})).errorText));
 await until(()=>js("!!document.getElementById('login-username')"),"login absent");
 await fill("#login-username","terminal-owner");await fill("#login-password",secret);
 await click("form:has(#login-username) button.primary");
 await until(()=>js("!!document.querySelector('.console-connection.connected')"),"fresh owner did not sign in");
 if(bulk) {
  const extra=async()=>await(await fetch("http://127.0.0.1:"+engine+"/bulk-extra")).json();
  const jobs=()=>js("(async()=> (await (await fetch('/api/state')).json()).jobs)()");
  const states=()=>js("(async()=> Object.fromEntries((await (await fetch('/api/state')).json()).services.map(s=>[s.name,s.enabled])))()");
  const initialJobs=await jobs();
  const auditRecords=async name=>{
   const r=await management("/api/audit/query",{service:name,limit:25,status:"succeeded"});
   assert.equal(r.status,200);
   return r.result.entries;
  };
  const auditBefore=Object.fromEntries(await Promise.all(
   ["owned-web-a","owned-web-b","owned-web-c"].map(async n=>[n,await auditRecords(n)])));
  const before=await states();
  assert.deepEqual(before,{"owned-web-a":true,"owned-web-b":true,"owned-web-c":true});
  await check(0,true);
  assert.deepEqual(await extra(),{status:200,body:"owned-web-c:/witness/payload",requests:1});
  if(await js(`document.querySelector('[aria-controls="nav-group-security"]').getAttribute("aria-expanded")==="false"`))
   await click('[aria-controls="nav-group-security"]');
  await until(()=>js(`(()=>{const e=[...document.querySelectorAll('#nav-group-security .navigation-destination')].find(v=>v.querySelector('.navigation-module')?.innerText.trim()==='M02');if(!e?.getClientRects().length)return false;e.click();return true;})()`),"real Web navigation missing");
  await click("#bulk-stop-select-owned-web-b");
  await click("button.orb");
  await click(".assistant-body details:has(#assistant-command-bulk-stop) > summary");
  await click("#assistant-command-bulk-stop");
  assert.equal(await js("document.querySelector('#query').value"),"批量停用服务");
  await click("form:has(#query) button.primary");
  await until(()=>js("document.activeElement?.id==='bulk-stop-title'"),"focus was not placed on the review destination");
  assert.equal(await js("document.querySelector('#assistant-panel').getClientRects().length"),0);
  assert.equal(await js("!!document.querySelector('#bulk-stop-select-page')"),false);
  assert.equal(await js("document.querySelector('#bulk-stop-select-owned-web-b').checked"),false);
  assert.equal(await js("document.querySelector('#bulk-stop-preview').disabled"),true);
  assert.deepEqual(bulkRequests,[]);
  await click("#bulk-stop-select-owned-web-a");
  await click("#bulk-stop-select-owned-web-c");
  await click("#bulk-stop-preview");
  const previewResponse=await until(()=>bulkResponses.find(([p])=>p.endsWith("/preview")),"no native bulk preview response");
  const previewBody=JSON.parse((await cdp("Network.getResponseBody",{requestId:previewResponse[1]})).body);
  assert.equal(previewResponse[2],200,JSON.stringify(previewBody));
  assert(previewBody.expiresAt.endsWith("Z"),"native bulk preview did not emit UTC: "+previewBody.expiresAt);
  await until(()=>js("!!document.querySelector('#bulk-stop-review')"),"the immutable review did not render");
  const names=await js("[...document.querySelectorAll('#bulk-stop-review > ol > li')].map(e=>e.innerText.split(' · ')[0].trim()).sort()");
  assert.deepEqual(names,["owned-web-a","owned-web-c"]);
  assert.equal(bulkRequests.filter(([p])=>p.endsWith("/execute")).length,0);
  assert.deepEqual(await states(),before);
  assert.deepEqual(await jobs(),initialJobs);
  await check(0,true);
  assert.deepEqual(await extra(),{status:200,body:"owned-web-c:/witness/payload",requests:1});
  console.log("PASS the exact local command only navigates; explicit selection and preview leave listeners and audit unchanged");
  // Return to the assistant with a live review. It cannot hide or discard it.
  await click("button.orb");
  await click("#assistant-command-bulk-stop");
  await click("form:has(#query) button.primary");
  await until(()=>js("!!document.querySelector('#assistant-bulk-stop-unavailable')"),"pending review was not protected");
  assert.deepEqual(await states(),before);
  await click("#assistant-panel header button");
  await click("#bulk-stop-cancel");
  await until(()=>js("!!document.querySelector('#bulk-stop-close')"),"cancelled review did not show its result");
  const cancelled=await management("/api/services/bulk-stop/status",{batchId:previewBody.batchId});
  assert.equal(cancelled.result.state,"cancelled");
  assert(cancelled.result.items.every(i=>i.state==="not_attempted"));
  assert.deepEqual(await states(),before);
  assert.deepEqual(await jobs(),initialJobs);
  await check(0,true);
  await click("#bulk-stop-close");
  await click("#bulk-stop-select-owned-web-a");
  await click("#bulk-stop-select-owned-web-c");
  await click("#bulk-stop-preview");
  await until(()=>js("!!document.querySelector('#bulk-stop-review')"),"second exact review not available");
  const capture=await until(()=>{
   const successful=bulkResponses.filter(([p,,code])=>p.endsWith("/preview")&&code===200);
   return successful.length===2 && successful[1];
  },"new native manifest absent");
  const manifest=JSON.parse((await cdp("Network.getResponseBody",{requestId:capture[1]})).body);
  assert.notEqual(manifest.batchId,previewBody.batchId);
  assert.deepEqual(manifest.items.map(i=>i.name).sort(),names);
  console.log("PASS a pending review blocked another handoff; cancellation left every original item not attempted and required a new explicit selection");
  await click("#bulk-stop-approve");
  await until(()=>js("!!document.querySelector('#bulk-stop-close')"),"confirmed batch did not reach terminal result");
  const terminal=await js("document.querySelector('#bulk-stop-review').innerText");
  assert.equal([...terminal.matchAll(/已确认成功/g)].length,2,terminal);
  assert.deepEqual(await states(),{"owned-web-a":false,"owned-web-b":true,"owned-web-c":false});
  await check(0,false);
  assert.deepEqual(await extra(),{status:503,body:"rule_unavailable\n",requests:0});
  const newJobs=(await jobs()).filter(j=>!initialJobs.some(x=>x.id===j.id));
  assert.deepEqual(newJobs.map(j=>j.planId).sort(),manifest.items.map(i=>i.childPlanId).sort());
  assert(newJobs.every(j=>j.status==="succeeded"));
  for(const name of names){
   const matching=(await auditRecords(name)).filter(row=>!auditBefore[name].some(old=>old.id===row.id));
   assert.equal(matching.length,1);
   assert.equal(matching[0].service,name);
   assert.equal(matching[0].action,"http.configure");
   assert.equal(matching[0].actor,auditBefore[name][0].actor);
  }
  assert.deepEqual(await auditRecords("owned-web-b"),auditBefore["owned-web-b"]);
  const finished=await management("/api/services/bulk-stop/status",{batchId:manifest.batchId});
  assert.equal(finished.status,200);
  for(const key of ["acceptedAt","deadlineAt","finishedAt"])
   assert(finished.result[key].endsWith("Z"),key);
  const receipts=await management("/api/services/bulk-stop/receipts",{
   items:manifest.items.map(({name,childPlanId})=>({name,childPlanId})),
  });
  assert.equal(receipts.status,200);
  assert.deepEqual(receipts.result.items.map(item=>item.job?.id).sort(),newJobs.map(j=>j.id).sort());
  const execRequests=bulkRequests.filter(([p])=>p.endsWith("/execute"));
  assert.equal(execRequests.length,1);
  const beforeReplay=newJobs.map(x=>x.id).sort();
  const replay=await management("/api/services/bulk-stop/execute",JSON.parse(execRequests[0][1]));
  assert([200,202,409,410].includes(replay.status),JSON.stringify(replay));
  assert.deepEqual((await jobs()).filter(j=>!initialJobs.some(x=>x.id===j.id)).map(x=>x.id).sort(),beforeReplay);
  assert.equal(executeRequests,0);
  assert.equal(observed.filter(([p])=>p.endsWith("prepare")||p.endsWith("execute")).length,0);
  console.log("PASS only two approved rules stopped (two real HTTP routes), both audit receipts matched; unselected same-port HTTP preserved its connection; replay made no new write");
 } else {
 const initial=await until(()=>audit(),"initial audit unavailable");
 const routes=()=>js(`(async()=> (await (await fetch('/api/state')).json()).services.filter(s=>s.name==='owned-web-a'||s.name==='owned-web-b'))()`);
 const initialRoutes=http ? await routes() : null;
 if(http)assert.equal(initialRoutes.length,2);
 let prePause;
 if(protectedMode) {
  prePause=await management("/api/http/auth/stage",{
   service:target,users:[{username:"owned-visitor",password:oldVisitor}],
  });
  assert.equal(prePause.status,200,JSON.stringify(prePause.result));
 }
 async function protection(phase){
   const r=await fetch("http://127.0.0.1:"+engine+"/protected-"+phase);
   assert(r.ok,"visitor wire check failed");
   return await r.json();
 }
 async function wss(phase){
  const r=await fetch("http://127.0.0.1:"+engine+"/wss-"+phase);
  assert(r.ok,"actual WSS probe failed");
  return await r.json();
 }
 await click("button.orb");
 await until(()=>js(`(()=>{const label=[...document.querySelectorAll('.local-ai-conversation fieldset label')].find(e=>e.textContent.trim()==='${target}'); const cb=label?.querySelector('input');if(!cb||cb.disabled)return false;cb.click();return true;})()`),"approved evidence choice missing");
 await click("#local-ai-opt-in-service-suggestion");
 await fill("#query","请判断是否建议暂时停止这个已选的测试转发。");
 await click("form:has(#query) button.primary");
 try{await until(()=>js(`document.getElementById("local-ai-review")?.innerText.includes("suggest-disable")`),"approved AI prompt did not show proposal instruction",8000);}
 catch(e){console.error("HAPPY_AI_WITNESS",observed,await js(`(()=>({checked:document.querySelector("#local-ai-opt-in-service-suggestion")?.checked, status:[...document.querySelectorAll(".local-ai-conversation [role=status]")].map(e=>e.innerText), review:!!document.getElementById("local-ai-review")}))()`));throw e;}
 await check(0,true);
 await click("#local-ai-review button.primary");
 await until(()=>js("!!document.getElementById('local-ai-review-service-suggestion')"),"approved structured response not offered for review");
 await check(1,true);
 assert.equal(await js("!!document.getElementById('assistant-service-review')"),false);
 console.log("PASS one owned inference response did not create a plan or change the actual "+scope);
 const originalPreviewStart=nativePreviews.length;
 await click("#local-ai-review-service-suggestion");
 if(mixed) {
  await until(()=>js(`[...document.querySelectorAll('.assistant-body [role=status]')].some(e=>e.textContent.includes("当前授权上下文中没有可用的服务操作"))`),"mixed-mode refusal not announced",6000);
  assert(nativePreviews.length===0&&executeRequests===0);
  assert.equal(await js("!!document.getElementById('assistant-service-review')"),false);
  assert.deepEqual(await routes(),initialRoutes);
  assert.deepEqual(await audit(),initial);
  await check(1,true);
  console.log("PASS live mixed HTTPS/HTTP listener refused assistant review without preview, mutation or audit change");
 } else {
 await until(()=>js(`document.getElementById('assistant-service-review')?.innerText.includes('${target}')`),"suggestion did not enter existing operator review");
 await check(1,true);
 if(wssMode)assert.deepEqual(await wss("active"),{initialUpgraded:true,oldSocketOpen:true});
 if(staleMode){
  const pending=await latestPreview(originalPreviewStart,target);
  assert.equal(pending.after.enabled,false);
  const replacement=await management("/api/preview",{
   name:"owned-disabled-revision",listen:"127.0.0.1:"+sparePort,target:spareTarget,enabled:false,
  });
  assert.equal(replacement.status,200,JSON.stringify(replacement));
  assert.equal(replacement.result.version,pending.version);
  const advance=await management("/api/execute",{
   planId:replacement.result.id,confirm:true,key:"owned-stale-test-unrelated-config",
  });
  assert(advance.status>=200&&advance.status<300,JSON.stringify(advance));
  await until(()=>js(`(async()=>{const s=await (await fetch('/api/state')).json();return s.version===${pending.version+1}&&s.appliedVersion===s.version;})()`),"unrelated applied version did not advance");
  // Native check rejects the stale capability, whether or not the browser
  // already refreshed. The real confirmation also re-reads before dispatch.
  const stale=await management("/api/execute",{
   planId:pending.id,confirm:true,key:"owned-stale-test-original-plan",
  });
  assert(stale.status===409||stale.status===410,JSON.stringify(stale));
  const executed=executeRequests;
  await click("#assistant-service-review button.primary");
  await until(()=>js(`!document.querySelector('#assistant-service-review')`),"stale confirmation was not retired");
  assert.equal(executeRequests,executed,"browser sent stale confirmation instead of retiring it");
  assert.deepEqual(await routes(),initialRoutes);
  await check(1,true);
  assert.deepEqual(await audit(),initial);
  console.log("PASS separate committed revision retired the assistant stop review; native stale confirmation rejected without touching either route",stale.status,JSON.stringify(stale.result));
 } else {
 await click("#assistant-service-review button.primary");
 await until(async()=>!(await status()).forward,"confirmed stop did not stop actual "+scope);
 const disabled=await until(async()=>{const a=await audit();return a?.length>initial.length?a:null;},"stop audit row did not arrive");
 if(http){
  assert.deepEqual(await routes(),initialRoutes.map(s=>s.name===target?{...s,enabled:false}:s));
  // An exact "enable service" command cannot create unrelated HTTP authority.
  const oldID=await js(`document.querySelector('#assistant-service-review')?.innerText`);
  const locale=await js('document.documentElement.lang');
  assert.equal(locale,"zh-Hans");
  await fill("#query","启用服务 "+target);
  await click("form:has(#query) button.primary");
  assert.equal(await js(`document.querySelector('#assistant-service-review')?.innerText`),oldID);
  await check(1,false);
 }
 console.log("PASS separate user approval disabled only the selected "+scope+" and produced original-admin audit");
 if(wssMode)assert.deepEqual(await wss("paused"),{oldClosed:true,newRejected:true,newUpstreamHandshakes:0});
 const pendingRestoreStart=nativePreviews.length;
 const oldPlan=protectedMode?await latestPreview(originalPreviewStart,target):null;
 await click("#assistant-service-reverse");
 if(protectedMode){
  assert.deepEqual(await protection("paused"),{oldDenied:true,freshAccessDenied:true,targetCalls:0});
  await js(`(()=>{const d=document.querySelector('#service-draft-discard');if(d&&!d.disabled)d.click();})()`);
  await until(()=>js(`!!document.getElementById('business-auth-password')?.getClientRects().length && !document.getElementById('assistant-panel')?.getClientRects().length`),"private owner authorization editor did not open");
  assert.equal(await js(`document.getElementById('business-auth-password').value`),"");
  const attempts=executeRequests;
  const targetSpec=initialRoutes.find(x=>x.name===target);
  assert.equal(targetSpec.httpAuth.mode,basicProtected?"basic":"session");
  const previousStage=await management("/api/http/auth/preview",{stageId:prePause.result.id,spec:targetSpec});
  assert(previousStage.status>=400&&previousStage.status<500,JSON.stringify(previousStage));
  await fill("#business-auth-username","owned-visitor");
  await fill("#business-auth-password",newVisitor);
  await click("form:has(#name) button.primary");
  await until(()=>js(`!!document.querySelector('#review button.primary') && !!document.querySelector('#business-auth-local-review')`),"private credentials did not produce independent owner review");
  const freshPlan=await latestPreview(pendingRestoreStart,target);
  assert.equal(freshPlan.after.enabled,true);
  assert.equal(freshPlan.businessAuthUserCount,1);
  assert.notEqual(freshPlan.id,oldPlan.id);
  assert.equal(executeRequests,attempts,"secrets staged but configuration executed before approval");
  assert.deepEqual(await protection("paused"),{oldDenied:true,freshAccessDenied:true,targetCalls:0});
  if(wssMode)assert.deepEqual(await wss("paused"),{oldClosed:true,newRejected:true,newUpstreamHandshakes:0});
  const replay=await management("/api/execute",{planId:oldPlan.id,confirm:true,key:"owned-stale-protected-confirmation"});
  assert(replay.status>=400&&replay.status<500,JSON.stringify(replay));
  await click("#review button.primary");
  const restored=await until(async()=>{const a=await audit();return a?.length>disabled.length?a:null;},"protected restore audit missing");
  assert.deepEqual(await protection("restored"),{oldDenied:true,oldPasswordDenied:true,freshProofWorks:true,targetCalls:1});
  await check(1,true);
  const added=restored.filter(a=>!initial.some(b=>b.jobId===a.jobId));
  assert.equal(new Set(added.map(a=>a.jobId)).size,2);
  assert(added.every(a=>a.service===target&&initial.some(b=>b.actor===a.actor)&&a.action===action));
  const effective=s=>({...s,httpAction:s.httpAction??"proxy",upstreamScheme:s.upstreamScheme??"http",httpForwardHeaders:s.httpForwardHeaders??"strip"});
  assert.deepEqual((await routes()).map(effective),initialRoutes.map(effective));
  const exposed=await js(`(async()=>{
   const state=await (await fetch('/api/state')).text();
   const bag=JSON.parse(state);
   const response=await fetch('/api/audit/query',{method:'POST',headers:{'Content-Type':'application/json','X-Happy-Session':bag.sessionStamp,'X-Happy-Owner':bag.ownerStamp},body:JSON.stringify({service:'${target}',limit:25})});
   if(!response.ok)throw Error("raw audit unavailable");
   return state+await response.text();
  })()`);
  for(const marker of [oldVisitor,newVisitor,"owned-visitor",prePause.result.id])assert(!exposed.includes(marker));
  if(wssMode){
   assert.deepEqual(await wss("restored"),{oldClosed:true,freshEcho:true,newUpstreamHandshakes:1});
   console.log("PASS protected WSS restored only for replacement visitor proof, with prior socket and credential closed");
  }
  console.log("PASS previous visitor proof and owner approvals refused; replacement proof worked only after separate native confirmation");
 } else {
 await until(()=>js(`document.getElementById('assistant-service-review')?.innerText.includes('${target}')`),"fresh inverse review missing");
 await check(1,false);
 if(wssMode)assert.deepEqual(await wss("paused"),{oldClosed:true,newRejected:true,newUpstreamHandshakes:0});
 if(cold){
  const unconfirmed=await latestPreview(pendingRestoreStart,target);
  assert.equal(unconfirmed.after.enabled,true);
  assert.equal(unconfirmed.before.enabled,false);
  await writeFile(profile+"/owned-unconfirmed.json",JSON.stringify({
   planId:unconfirmed.id,
   stopVersion:unconfirmed.version,
  }),{mode:0o600,flag:"wx"});
  console.log("PASS distinct restore preview deliberately left unconfirmed, using",(await cdp("Browser.getVersion")).product);
 } else {
 await click("#assistant-service-review button.primary");
 await until(async()=>(await status()).forward,"confirmed reversal did not restore actual "+scope);
 const restored=await until(async()=>{const a=await audit();return a?.length>disabled.length?a:null;},"reversal audit row did not arrive");
 const added=restored.filter(a=>!initial.some(b=>b.jobId===a.jobId));
 assert.equal(new Set(added.map(a=>a.jobId)).size,2);
 assert(added.every(a=>a.service===target&&initial.some(b=>b.actor===a.actor)&&a.action===action),JSON.stringify(added));
 await check(1,true);
 if(http)assert.deepEqual(await routes(),initialRoutes);
 if(wssMode){
  assert.deepEqual(await wss("restored"),{oldClosed:true,freshEcho:true,newUpstreamHandshakes:1});
  console.log("PASS original TLS WebSocket closed on approved stop; zero pending handshakes; confirmed restore allowed an independent fresh echo");
 }
 console.log("PASS separately reviewed reversal restored the "+scope+"; two distinct audited owner actions, one inference");

 }
 }
 }
 }
 }
 console.log("HAPPY_RUISHOU_SUGGESTION_WITNESSED",(await cdp("Browser.getVersion")).product);
}finally{
 if(ws)ws.close();
 if(proc.exitCode===null){proc.kill("SIGTERM");await new Promise(r=>proc.once("exit",r));}
}
