/* A real Chromium operator sequence for the isolated synthetic two-process fixture. */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import path from "node:path";

const [origin, issuer, mode, stage, home, chrome, certutil, ca] = process.argv.slice(2);
const modernModes=["modern-json","modern-sse","modern-tcp-loss","modern-progress-loss","modern-input-required"];
const modern=modernModes.includes(mode);
const resourceModes = ["resource-result", "resource-mixed-result", "resource-replaced-result", "resource-lost-result"];
assert(/^https:\/\/localhost:\d{4,5}$/.test(origin) && /^https:\/\/127\.0\.0\.1:\d{4,5}$/.test(issuer));
assert(["provider","local","dropped-result","tool-result","assistant-local-disconnect","happy-approval","reauthorize",...resourceModes,...modernModes].includes(mode) && ["initial","restart","disconnected"].includes(stage));
const credential=process.env.OWNED_MCP_TEST_PASSWORD;
const username=process.env.OWNED_MCP_TEST_USERNAME??"terminal-owner";
assert(["terminal-owner","mcp-dashboard"].includes(username));
assert(credential && credential.startsWith("owned "));
const nss=path.join(home,".pki/nssdb"), profile=path.join(home,"profile");
await mkdir(nss,{mode:0o700,recursive:true});
const env={...process.env,HOME:home,XDG_CONFIG_HOME:path.join(home,"config")};
for(const args of [["-N","--empty-password"],["-A","-n","fixture-ca","-t","C,,","-i",ca]])
 assert.equal(spawnSync(certutil,["-d","sql:"+nss,...args],{env}).status,0);
const proc=spawn(chrome,["--headless","--disable-background-networking","--disable-component-update","--disable-sync","--no-proxy-server",
 "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1","--no-first-run","--window-size=1360,900",
 "--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{env,stdio:"ignore"});
const sockets=[];
async function until(check,msg,timeout=22000) {
 for(const end=Date.now()+timeout;Date.now()<end;){try {const x=await check();if(x)return x;}catch{} await delay(110);}
 throw Error(msg);
}
try {
 const port=await until(async()=>(await readFile(path.join(profile,"DevToolsActivePort"),"utf8")).split("\n")[0],"Chromium startup failed");
 const tabs=async()=> (await (await fetch("http://127.0.0.1:"+port+"/json/list")).json()).filter(x=>x.type==="page");
 async function attach(tab) {
  const ws=new WebSocket(tab.webSocketDebuggerUrl);sockets.push(ws);
  await new Promise((r,j)=>{ws.addEventListener("open",r,{once:true});ws.addEventListener("error",j,{once:true});});
  let next=0; const requests=new Map();
  ws.addEventListener("message",({data})=>{
   const r=JSON.parse(data), p=requests.get(r.id);if(!p)return;requests.delete(r.id);
   if(r.error)p.reject(Error(r.error.message));else p.resolve(r.result);
  });
  async function cdp(method,params={}){
   return new Promise((resolve,reject)=>{const id=++next;requests.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
  }
  async function js(expression){
   const r=await cdp("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
   if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;
  }
  async function click(selector){
   await until(()=>js(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e||e.disabled||!e.getClientRects().length)return false;e.click();return true;})()`),"absent visible control "+selector);
  }
  await cdp("Page.enable");
  return {cdp,js,click};
 }
 const stat=async()=>await (await fetch(issuer+"/fixture-observation")).json();
 const main=await attach((await tabs())[0]);
 async function go(p){const r=await main.cdp("Page.navigate",{url:p});assert(!r.errorText,r.errorText);}
 await go(origin+"/");
 await until(()=>main.js("!!document.getElementById('login-username')"),"no trusted login page");
 await main.js(`(()=>{for(const [id,v] of ${JSON.stringify([["login-username",username],["login-password",credential]])}){
 const n=document.getElementById(id);n.value=v;n.dispatchEvent(new Event('input',{bubbles:true}));}return true;})()`);
 await main.click("form:has(#login-username) button.primary");
 await until(()=>main.js("!!document.querySelector('.console-connection.connected')"),"actual owner login failed");
 const nav='button[aria-controls="nav-group-automation"]';
 const throughAssistant=process.env.OWNED_MCP_TEST_ENTRY==="assistant";
 async function openMCPPage(){
  if(!await main.js(`document.querySelector(${JSON.stringify(nav)}).getAttribute('aria-expanded')==='true'`)) await main.click(nav);
  await until(()=>main.js(`(()=>{const m=[...document.querySelectorAll('#nav-group-automation .navigation-destination')].find(e=>e.getClientRects().length&&/MCP/.test(e.textContent));if(!m)return false;m.click();return true;})()`),"can't open MCP management");
 }
 async function openAssistantMCP(action = "tool"){
  await main.click("button.orb");
  if(!await main.js("document.querySelector('.assistant-body details:has(#assistant-command-external-mcp)').open"))
   await main.click(".assistant-body details:has(#assistant-command-external-mcp) > summary");
  await main.click("#assistant-command-external-" + (action==="tool" ? "mcp" : action));
  await main.click("form:has(#query) button.primary");
  await until(()=>main.js("document.activeElement?.id==='mcp-external-title' && !!document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]')"),"assistant did not open its only approval panel");
  assert.equal(await main.js("document.querySelectorAll('[data-testid=external-mcp]').length"),1);
  assert(await main.js("document.getElementById('mcp-heading').parentElement.inert"));
 }
 if(!throughAssistant) await openMCPPage();
 const t=n=>'[data-testid="external-mcp-'+n+'"]';
 async function approveFromFixture(id){
  return main.js(`(async()=>{const state=await(await fetch('/api/state')).json();
    return (await fetch('/api/mcp/external/execute',{method:'POST',headers:{
     'Content-Type':'application/json','X-Happy-Session':state.sessionStamp,'X-Happy-Owner':state.ownerStamp,
    },body:JSON.stringify({planId:${JSON.stringify(id)},confirm:true})})).status;})()`);
 }
 if(mode==="happy-approval" || modern){
  const observed=async()=>await (await fetch(issuer+(modern?"/fixture-counts":"/fixture-managed-observation"))).json();
  const verify=(tools,requests,dropped=0)=>observed().then(row=>assert.deepEqual(row,modern?{tools,requests,dropped,rejected:0}:{tools,requests}));
  const initialRequests=modern?3:5;
  const pending="document.querySelector('[data-testid=external-mcp-authorize]')";
  const button=(action)=>`!!document.querySelector(${JSON.stringify(t(action))})`;
  if(throughAssistant && stage==="initial") await openAssistantMCP();
  else await openMCPPage();
  await main.click(t("check"));
  if(stage==="disconnected"){
   await until(()=>main.js("[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(x=>/断开|disconnected/i.test(x.textContent))"),"restart revived disconnected profile");
   assert.equal(await main.js(button("authorize")),false);
   assert.equal(await main.js(button("call")),false);
   await verify(1,5);
   console.log("PASS managed enrollment remains disconnected after a second process restart; no new SDK request");
  } else {
   await until(()=>main.js("!!"+pending),"native profile was silently authorized");
   assert.equal(await main.js(button("call")),false);
   assert.equal(await main.js(`(async()=>{const state=await(await fetch('/api/state')).json();
    return (await fetch('/api/mcp/external/preview',{method:'POST',headers:{'Content-Type':'application/json',
     'X-Happy-Session':state.sessionStamp,'X-Happy-Owner':state.ownerStamp},body:'{"action":"call"}'})).status;})()`),409);
   await verify(stage==="initial"?0:1,stage==="initial"?0:5);
   await main.js(`(()=>{const original=fetch.bind(window);window.ownedIds={};
     window.fetch=async(...args)=>{const r=await original(...args);
       if(args[0]==='/api/mcp/external/preview'&&r.status===200){const p=await r.clone().json();window.ownedIds[p.action]=p.id;}
       return r;
     };return true})()`);
   await main.click(t("authorize"));
   await until(()=>main.js("!!document.getElementById('mcp-external-review')"),"no source review");
   assert(await main.js(`document.getElementById('mcp-external-review').innerText.includes(${JSON.stringify(issuer+"/mcp")})`));
   await verify(stage==="initial"?0:1,stage==="initial"?0:5);
   const enrollment=await main.js("window.ownedIds.authorize");
   await main.click("#mcp-external-review button.danger");
   await until(()=>main.js(button("call")),"authorized source did not expose tool");
   assert.equal(await approveFromFixture(enrollment),409);
   await verify(stage==="initial"?0:1,stage==="initial"?0:5);
   await main.click(t("call"));
   await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('version_info')"),"no exact second review");
   const call=await main.js("window.ownedIds.call");
   if(stage==="initial"){
    await verify(0,0);
    await main.click("#mcp-external-review button.danger");
    const dropped=mode==="modern-tcp-loss" || mode==="modern-progress-loss";
    const unconfirmed=dropped || mode==="modern-input-required";
    if(unconfirmed) {
      await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=alert]')].some(e=>/结果未确认|result is unconfirmed|unconfirmed/i.test(e.textContent))`),"lost or incomplete result was not presented as unconfirmed");
      assert.equal(await main.js("!!document.querySelector('#mcp-external-tool-result')"),false);
    } else {
      const expected=modern?"Owned stateless version read":"Owned SDK confirmed one version read";
      await until(()=>main.js(`document.querySelector('#mcp-external-tool-result + pre')?.textContent.includes(${JSON.stringify(expected)})`),"approved tool never returned the owned result");
    }
    assert.equal(await approveFromFixture(call),409);
    await verify(1,initialRequests,dropped?1:0);
    assert.equal(await main.js("document.body.innerText.includes('owned-fixture-state')"),false);
    console.log("PASS Happy/RuiShou authorizes the source and one exact SDK tool call separately; no request before tool confirmation or replay",mode);
   } else {
    await main.click("#mcp-external-review button:not(.danger)");
    await until(()=>main.js("!document.getElementById('mcp-external-review')"),"review was not cancelled");
    await main.click(t("disconnect"));
    await main.click("#mcp-external-review button.danger");
    await until(()=>main.js(button("authorize")+"===false && "+button("call")+"===false"),"disconnect left action enabled");
    assert.equal(await approveFromFixture(call),409);
    await verify(1,5);
    console.log("PASS first restart did not carry authorization; local disconnect retired all calls without contacting provider");
   }
  }
 } else if(mode==="assistant-local-disconnect"){
  assert(throughAssistant && stage==="initial");
  const observed=async()=>assert.deepEqual(await (await fetch(issuer+"/fixture-tool-observation")).json(),{tools:0,requests:0});
  const slot="#assistant-external-mcp-slot";
  const dialog="#mcp-external-review";
  const disconnected=`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/本机已断开|Locally disconnected|Disconnected locally/i.test(e.textContent))`;
  await main.js(`(()=>{const original=fetch.bind(window);window.ownedLocalApprovals=[];window.ownedModelTraffic=0;
   window.fetch=async(...xs)=>{
    if(xs[0].startsWith('/api/assistant/local/') &&
       !(xs[0]==='/api/assistant/local/descriptor' && !xs[1]?.body))window.ownedModelTraffic++;
    const res=await original(...xs);
    if(xs[0]==='/api/mcp/external/preview'&&res.status===200){
     const p=await res.clone().json();
     if(p.action==="disconnect")window.ownedLocalApprovals.push(p.id);
    }return res;
   };return true;})()`);
  async function reviewLocal(){
   await openAssistantMCP("disconnect");
   await main.click(t("check"));
   await main.click(t("disconnect"));
   const review=await until(()=>main.js(`document.querySelector(${JSON.stringify(dialog)})?.innerText`),"local disconnect review did not arrive");
   assert(review.includes(issuer+"/mcp"));
   assert(/不联系来源|without contacting the provider|does not contact/i.test(review));
   assert(!review.includes(issuer+"/revoke"));
   for (const action of ["list","call","resources","revoke","oauth-preview"])
    assert(!await main.js(`!!document.querySelector(${JSON.stringify(slot+" "+t(action))})`));
   assert(!await main.js("document.body.innerText.includes('owner-mcp-fixture-access-token')"));
   await observed();
   const id=await main.js("window.ownedLocalApprovals.at(-1)");
   assert(/^[a-f0-9]{48}$/.test(id));
   return id;
  }
  await observed();
  const cancelled=await reviewLocal();
  await main.click("#assistant-panel header button");
  await until(()=>main.js("!document.querySelector('#mcp-external-review') && !document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]')"),"abandoned disconnect review did not retire");
  assert.equal(await approveFromFixture(cancelled),409);
  await observed();
  // Re-entering with the original still connected proves the cancellation
  // did not change the profile, even for expired local access.
  const approved=await reviewLocal();
  assert.notEqual(approved,cancelled);
  await main.click(dialog+" button.danger");
  await until(()=>main.js(disconnected),"successful local disconnect not presented");
  assert.equal(await approveFromFixture(approved),409);
  await observed();
  assert.equal(await main.js("window.ownedModelTraffic"),0);
  await go(origin+"/");
  await until(()=>main.js("!!document.querySelector('.console-connection.connected')"),"owner session was lost during reload");
  await openMCPPage();
  await main.click(t("check"));
  await until(()=>main.js(disconnected),"local disconnect was not durable across reload");
  assert(!await main.js(`!!document.querySelector(${JSON.stringify(t("disconnect"))})`));
  assert(!await main.js(`!!document.querySelector(${JSON.stringify(t("revoke"))})`));
  await observed();
  await writeFile(path.join(home,"owned-approval-id"),approved,{mode:0o600});
  console.log("PASS assistant local-only disconnect: zero source trips or model calls, unused and used approvals rejected, disconnected after reload.");
 } else if(resourceModes.includes(mode)){
  assert(throughAssistant && stage==="initial");
  const witness=async()=>{
   const response=await fetch(issuer+"/fixture-resource-observation");
   assert(response.ok);
   return response.json();
  };
  const counts=async(lists,reads,requests)=>assert.deepEqual(await witness(),{lists,reads,requests});
  const approval="#mcp-external-review button.primary";
  const capture=(target)=>main.js("window.ownedResourceApprovals["+JSON.stringify(target)+"]");
  const unknown=`[...document.querySelectorAll('[data-testid=external-mcp] [role=alert]')].some(e=>/结果未确认|result is unconfirmed|unconfirmed/i.test(e.textContent))`;
  // Record only synthetic review IDs and count dashboard model requests.
  await main.js(`(()=>{const original=fetch.bind(window);window.ownedModelCalls=0;window.ownedResourceApprovals={};
   window.fetch=async(...xs)=>{
    if(/^\\/api\\/assistant\\/local\\/(prepare|execute)$/.test(xs[0]))window.ownedModelCalls++;
    const res=await original(...xs);
    if(xs[0].startsWith('/api/mcp/external/') && res.status===200){
     const body=await res.clone().json();
     if(body.action && body.id)window.ownedResourceApprovals[body.action]=body.id;
    }return res;
   };return true;})()`);
  async function reviewOne(previousLists){
   await main.click(t("check"));
   for (const action of ["list","call","disconnect","revoke","oauth-preview"])
    assert.equal(await main.js(`!!document.querySelector(${JSON.stringify(t(action))})`),false);
   await main.click(t("resources"));
   await counts(previousLists,0,4*previousLists);
   await main.click(approval);
   await until(()=>main.js("document.querySelectorAll('[data-testid=external-mcp-resource-select]').length===2"),"missing isolated resource names");
   assert(await main.js(`!document.querySelector('[data-testid=external-mcp]').innerText.includes('fixture://')`));
   await counts(previousLists+1,0,4*(previousLists+1));
   await until(()=>main.js(`(()=>{const e=[...document.querySelectorAll('[data-testid=external-mcp-resource-select]')]
    .find(e=>e.textContent.trim()==='运行说明');if(!e||e.disabled)return false;e.click();return true;})()`),"the chosen resource is absent");
   await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('运行说明')"),"first approval must name the selected resource");
   assert(!await main.js("document.getElementById('mcp-external-review').innerText.includes('fixture://')"));
   await counts(previousLists+1,0,4*(previousLists+1));
   await main.click(approval);
   await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('fixture://private/owned')"),"second approval must name the exact selected resource ID");
   await counts(previousLists+2,0,4*(previousLists+2));
   const id=await capture("resource-read");
   assert(/^[a-f0-9]{48}$/.test(id));
   return id;
  }
  await openAssistantMCP("resource");
  const abandoned=await reviewOne(0);
  await main.click("#assistant-panel header button");
  await until(()=>main.js("!document.querySelector('#mcp-external-review') && !document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]')"),"abandoned resource approval did not retire");
  assert.equal(await approveFromFixture(abandoned),409);
  await counts(2,0,8);
  await openAssistantMCP("resource");
  const approved=await reviewOne(2);
  assert.notEqual(approved,abandoned);
  await main.click(approval);
  if(mode==="resource-result"){
   await until(()=>main.js("document.querySelector('#assistant-external-mcp-slot #mcp-external-text-result + pre')?.textContent==='owned plain text <literal>'"),"selected literal resource result missing");
  } else {
   await until(()=>main.js(unknown),"an unusable result must remain unconfirmed");
   assert(!await main.js("!!document.getElementById('mcp-external-text-result')"));
   await main.click(t("check"));
   await until(()=>main.js(`!!document.querySelector(${JSON.stringify(t("resources"))}) && ${unknown}`),"local status check cleared uncertainty");
  }
  assert(!await main.js("document.body.innerText.includes('owned synthetic sibling marker')"));
  assert.equal(await main.js("window.ownedModelCalls"),0);
  assert.equal(await approveFromFixture(approved),409);
  await counts(5,1,21);
  await main.click("#assistant-panel header button");
  await until(()=>main.js("!document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]') && !document.getElementById('mcp-heading').parentElement.inert"),"return did not preserve the single panel");
  assert(!await main.js("!!document.getElementById('mcp-external-text-result')"));
  await main.click(t("revoke"));
  await main.click("#mcp-external-review button.danger");
  await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/i.test(e.textContent))`),"explicit revoke did not disconnect");
  await go(origin+"/");
  await until(()=>main.js("!!document.querySelector('.console-connection.connected')"),"browser reload did not restore the existing session");
  await openMCPPage();
  await main.click(t("check"));
  await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/i.test(e.textContent))`),"revoked resource connection returned after reload");
  await counts(5,1,22);
  await writeFile(path.join(home,"owned-approval-id"),approved,{mode:0o600});
  console.log("PASS "+mode+": zero body reads before exact approval; one selected read, no sibling text, no model dispatch or replay.");
 } else if(mode==="dropped-result" || mode==="tool-result"){
  assert.equal(stage,"initial");
  const witness=async()=>{
   const response=await fetch(issuer+"/fixture-tool-observation");
   assert(response.ok);
   return response.json();
  };
  assert.deepEqual(await witness(),{tools:0,requests:0});
  // Capture only the owned test approval's identifier, never credentials or headers.
  await main.js(`(()=>{const original=fetch.bind(window);window.ownedModelCalls=0;window.ownedExternalCalls=0;window.fetch=async(...xs)=>{
   if(/^\\/api\\/assistant\\/local\\/(prepare|execute)$/.test(xs[0]))window.ownedModelCalls++;
   if(xs[0]==="/api/mcp/external/execute")window.ownedExternalCalls++;
   const res=await original(...xs);
   if(xs[0]==="/api/mcp/external/preview"&&res.status===200){
    const saved=await res.clone().json();
    if(saved.action==="call")window.ownedCallApproval=saved.id;
   } return res;
  }; return true;})()`);
  if(throughAssistant) await openAssistantMCP();
  await main.click(t("check"));
  await main.click(t("call"));
  await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('version_info')"),"review omitted the configured tool");
  if(throughAssistant) {
   for(const action of ["list","resources","disconnect","revoke","oauth-preview"])
    assert.equal(await main.js(`!!document.querySelector(${JSON.stringify(t(action))})`),false);
   assert.equal(await main.js("window.ownedExternalCalls"),0);
  }
  assert.deepEqual(await witness(),{tools:0,requests:0});
  assert(await main.js(`document.getElementById('mcp-external-review').innerText.includes(${JSON.stringify(issuer+"/mcp")})`));
  const initialReview=await main.js("window.ownedCallApproval");
  assert(/^[a-f0-9]{48}$/.test(initialReview));
  if(throughAssistant){
   await main.click("#assistant-panel header button");
   await until(()=>main.js("!document.querySelector('#mcp-external-review') && !document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]')"),"the abandoned assistant review did not retire");
   assert.equal(await approveFromFixture(initialReview),409);
   await openAssistantMCP();
   await main.click(t("check"));
   await main.click(t("call"));
   await until(()=>main.js("!!document.getElementById('mcp-external-review')"),"new assistant check could not obtain a fresh review");
  }
  const original=await main.js("window.ownedCallApproval");
  if(throughAssistant)assert.notEqual(original,initialReview);
  assert(/^[a-f0-9]{48}$/.test(original));
  assert.deepEqual(await witness(),{tools:0,requests:0});
  await main.click("#mcp-external-review button.danger");
  const unknown=`[...document.querySelectorAll('[data-testid=external-mcp] [role=alert]')].some(e=>/结果未确认|result is unconfirmed|unconfirmed/i.test(e.textContent))`;
  if(mode==="dropped-result"){
   await until(()=>main.js(unknown),"the dispatched call must show uncertainty, not an ordinary failure");
   assert.equal(await main.js("!!document.getElementById('mcp-external-tool-result')"),false);
   assert.equal(await main.js(`!!document.querySelector(${JSON.stringify(t("call"))})`),false);
   await main.click(t("check"));
   await until(()=>main.js(`!!document.querySelector(${JSON.stringify(t("call"))})`),"local status not available");
   assert(await main.js(unknown),"the local connection status hid an unknown tool result");
  }else {
   await until(()=>main.js("document.querySelector('#mcp-external-tool-result + pre')?.textContent==='owned result over TLS' && document.getElementById('mcp-external-tool-result').textContent.includes('version_info')"),"owned text result missing");
   if(throughAssistant) assert(await main.js("!!document.querySelector('#assistant-external-mcp-slot #mcp-external-tool-result')"));
  }
  if(throughAssistant){
   assert.equal(await main.js("window.ownedModelCalls"),0);
   await main.click("#assistant-panel header button");
   await until(()=>main.js("!document.querySelector('#assistant-external-mcp-slot [data-testid=external-mcp]') && !!document.querySelector('[data-testid=external-mcp]') && !document.getElementById('mcp-heading').parentElement.inert"),"return did not preserve the single management instance");
  }
  assert.equal(await approveFromFixture(original),409);
  assert.deepEqual(await witness(),{tools:1,requests:5});
  await main.click(t("revoke"));
  await main.click("#mcp-external-review button.danger");
  await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/i.test(e.textContent))`),"explicit revoke did not disconnect");
  await go(origin+"/");
  await until(()=>main.js("!!document.querySelector('.console-connection.connected')"),"browser reload did not restore the existing session");
  await openMCPPage();
  await main.click(t("check"));
  await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/i.test(e.textContent))`),"revoked connection came back after reload");
  assert.equal(await main.js(`!!document.querySelector(${JSON.stringify(t("call"))})`),false);
  assert.deepEqual(await witness(),{tools:1,requests:6});
  await writeFile(path.join(home,"owned-approval-id"),original,{mode:0o600});
  console.log("PASS "+(throughAssistant?"assistant ":"management ")+
   (mode==="dropped-result"?"showed uncertainty after lost result and local check":"showed the owned literal result")+
   "; original approval refused, local revocation remained after reload");
 } else {
 await main.click(t("check"));
 if(stage==="restart"){
  await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/.test(e.textContent))`),"local disconnect lost after restart");
  assert.equal(await main.js(`!!document.querySelector(${JSON.stringify(t("call"))})`),false);
  assert.deepEqual(await stat(),{tools:1,initialize:1,exchange:1,approvals:1,denials:0,refuses:0,valid:1});
  console.log("PASS local disconnect survived actual Happy restart, still-valid peer saw no dispatch");
 } else {
  async function consent(decision){
   const old=new Set((await tabs()).map(x=>x.id));
   await main.click(t("oauth-preview"));
   await main.click(t("oauth-start"));
   await main.click(t("oauth-consent"));
   const row=await until(async()=>(await tabs()).find(x=>!old.has(x.id)&&x.url.startsWith(issuer+"/authorize?")),"provider consent tab never opened");
   const peer=await attach(row);
   await peer.click("#"+decision);
   await until(()=>peer.js("document.body.innerText.includes('No tool has been called')"),"provider never returned to fixed trusted callback");
   await main.click(t("oauth-status"));
   if(decision==="deny"){
    await until(()=>main.js(`[...document.querySelectorAll('#mcp-oauth-title ~ [role=status]')].some(e=>/拒绝|declined/.test(e.textContent))`),"denial not displayed");
    await main.click(t("oauth-cancel"));
   }else await until(()=>main.js(`!!document.querySelector(${JSON.stringify(t("oauth-finish"))})`),"original owner ready state absent");
   return peer;
  }
  if(mode==="provider") {await consent("deny");assert.deepEqual(await stat(),{tools:0,initialize:0,exchange:0,approvals:0,denials:1,refuses:0,valid:0});}
  const providerTab=await consent("allow");
  assert.deepEqual(await stat(),{tools:0,initialize:0,exchange:0,approvals:1,denials:mode==="provider"?1:0,refuses:0,valid:0});
  console.log("PASS actual provider consent returned, zero token exchanges and zero tool executions before Happy completion");
  await main.click(t("oauth-finish"));
  if(mode==="reauthorize"){
   const snapshot=()=>stat().then(s=>[s.tools,s.initialize,s.exchange,s.approvals,s.denials,s.refuses]);
   await main.js(`(()=>{const original=window.fetch.bind(window);window.fetch=async (...args)=>{
    const response=await original(...args);
    if(args[0]==="/api/mcp/external/preview" && response.ok){
     const p=await response.clone().json();
     if(p.action==="call")window.ownedPriorRead=p.id;
    }
    return response;
   };})()`);
   await until(()=>main.js(`!!document.querySelector('${t("call")}')`),"initial browser authorization did not connect");
   const issueReview=()=>main.js(`(async()=>{const state=await(await fetch('/api/state')).json();
    const r=await fetch('/api/mcp/external/preview',{method:'POST',headers:{
     'Content-Type':'application/json','X-Happy-Session':state.sessionStamp,'X-Happy-Owner':state.ownerStamp,
    },body:JSON.stringify({action:"call"})});
    return {status:r.status,id:(await r.json()).id};})()`);
   const old=await issueReview();
   assert.equal(old.status,200);
   assert.match(old.id,/^[a-f0-9]{48}$/);
   assert.deepEqual(await snapshot(),[0,0,1,1,0,0]);
   await new Promise(r=>setTimeout(r,8300));
   await main.click(t("check"));
   await until(()=>main.js(`!!document.querySelector('${t("oauth-preview")}') && !document.querySelector('${t("call")}')`),"expired source remained callable or could not be reauthorized");
   assert.equal((await issueReview()).status,409);
   assert.deepEqual(await snapshot(),[0,0,1,1,0,0]);
   await consent("deny");
   assert.deepEqual(await snapshot(),[0,0,1,1,1,0]);
   await consent("allow");
   assert.deepEqual(await snapshot(),[0,0,1,2,1,0]);
   await main.click(t("oauth-finish"));
   await until(()=>main.js(`!!document.querySelector('${t("call")}')`),"new browser authorization did not connect");
   assert.equal(await approveFromFixture(old.id),409);
   await main.click(t("call"));
   await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('version_info')"),"new credential did not require separate tool approval");
   assert.deepEqual(await snapshot(),[0,0,2,2,1,0]);
   await main.click("#mcp-external-review button.danger");
   await until(()=>main.js("document.querySelector('#mcp-external-tool-result + pre')?.innerText.includes('Owned SDK confirmed one version read')"),"reauthorized tool result missing");
   assert.deepEqual(await snapshot(),[1,1,2,2,1,0]);
   assert.equal(await approveFromFixture(await main.js("window.ownedPriorRead")),409);
   assert.deepEqual(await snapshot(),[1,1,2,2,1,0]);
   await main.click(t("disconnect"));await main.click("#mcp-external-review button.danger");
   await until(()=>main.js(`!document.querySelector('${t("oauth-preview")}') && !document.querySelector('${t("call")}')`),"disconnected source retained browser authorization");
   assert.deepEqual(await snapshot(),[1,1,2,2,1,0]);
   assert.equal(await main.js("/owned-test-/.test(document.body.innerText)"),false);
   console.log("PASS real expired browser grant: explicit denial retained old state, new consent and separate exact call, no replay or background request");
  }else{
  await main.click(t("call"));
  await until(()=>main.js("document.getElementById('mcp-external-review')?.innerText.includes('version_info')"),"review did not name exact tool");
  assert.deepEqual(await stat(),{tools:0,initialize:0,exchange:1,approvals:1,denials:mode==="provider"?1:0,refuses:0,valid:1});
  await main.click("#mcp-external-review button.danger");
  try {
   await until(()=>main.js("document.querySelector('#mcp-external-tool-result + pre')?.innerText.includes('Owned SDK confirmed one version read')"),"independent provider read absent",8000);
  } catch (e) {
   console.error("MCP_OWNED_WITNESS", await stat(), await main.js("document.querySelector('[data-testid=external-mcp] [role=alert]')?.innerText"));
   throw e;
  }
  assert.deepEqual(await stat(),{tools:1,initialize:1,exchange:1,approvals:1,denials:mode==="provider"?1:0,refuses:0,valid:1});
  console.log("PASS actual Happy confirmation dispatched one read to official SDK after browser authorization");
  if(mode==="provider"){
   const r=await providerTab.cdp("Page.navigate",{url:issuer+"/fixture-revoke"});
   assert(!r.errorText,r.errorText);
   const peer=providerTab;await peer.click("#revoke");
   await until(()=>peer.js("!!document.querySelector('#revoked')"),"provider failed to invalidate access");
   await main.click(t("call")); await main.click("#mcp-external-review button.danger");
   await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=alert]')].some(e=>/拒绝了当前凭据|provider rejected/i.test(e.textContent))`),"resource 401 did not become explicit provider rejection");
   assert.deepEqual(await stat(),{tools:1,initialize:1,exchange:1,approvals:1,denials:1,refuses:1,valid:0});
   console.log("PASS provider revocation returned resource HTTP 401 with zero additional tool executions");
  }else{
   await main.click(t("disconnect"));await main.click("#mcp-external-review button.danger");
   await until(()=>main.js(`[...document.querySelectorAll('[data-testid=external-mcp] [role=status]')].some(e=>/断开|disconnected/.test(e.textContent))`),"local disconnect not displayed");
   assert.deepEqual(await stat(),{tools:1,initialize:1,exchange:1,approvals:1,denials:0,refuses:0,valid:1});
   console.log("PASS local disconnect did not contact upstream, peer credential remained valid");
  }
  assert.equal(await main.js("/owned-test-/.test(document.body.innerText)"),false);
  }
 }
 console.log("MCP_BROWSER_CONSENT_VERIFIED",(await main.cdp("Browser.getVersion")).product,mode,stage);
 }
} finally {
 for(const s of sockets)s.close();
 if(proc.exitCode===null){proc.kill("SIGTERM");await new Promise(r=>proc.once("exit",r));}
}
