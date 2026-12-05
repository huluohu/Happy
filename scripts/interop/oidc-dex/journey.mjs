/* Owned, authenticated browser acceptance using the product UI on both origins. */
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
const [debug, fixture] = process.argv.slice(2);
const cfg=JSON.parse(await fs.readFile(fixture,'utf8'));
const {origin,issuer,subject,endpoints}=cfg;
assert.match(debug,/^http:\/\/127\.0\.0\.1:\d+$/);
assert.match(origin,/^https:\/\/localhost:\d+$/);
assert.match(issuer,/^https:\/\/127\.0\.0\.1:\d+\/dex$/);
const observed=[];
function onMessage(m){
  if (m.method==="Network.responseReceived") {
    const u=new URL(m.params.response.url);
    if(u.origin===origin&&u.pathname.startsWith("/api/"))
      observed.push([u.pathname,m.params.response.status]);
  }
}
async function open(target,onEvent=()=>{}) {
  const ws=new WebSocket(target), waiting=new Map();
  let seq=0;
  ws.addEventListener("message",({data})=>{
    const m=JSON.parse(data);
    onEvent(m);
    const q=waiting.get(m.id);
    if(q){
      waiting.delete(m.id);
      if(m.error)q.reject(Error(m.error.message));else q.resolve(m.result);
    }
  });
  await new Promise((resolve,reject)=>{ws.onopen=resolve; ws.onerror=reject;});
  return {ws, send(method,params={}){
    const id=++seq;
    return new Promise((resolve,reject)=>{
      waiting.set(id,{resolve,reject});
      ws.send(JSON.stringify({id,method,params}));
    });
  }};
}
const list=async()=> (await fetch(debug+"/json/list")).json();
const ownerPage=(await list()).find(t=>t.type==="page");
assert.ok(ownerPage);
const owner=await open(ownerPage.webSocketDebuggerUrl,onMessage);
const manager=await open((await (await fetch(debug+"/json/version")).json()).webSocketDebuggerUrl);
let active=owner, remote, browserContextId;
const cdp=(...args)=>active.send(...args);
async function newSeparateBrowserContext(){
  ({browserContextId}=await manager.send("Target.createBrowserContext"));
  const {targetId}=await manager.send("Target.createTarget",{url:"about:blank",browserContextId});
  const target=(await list()).find(t=>t.id===targetId);
  assert.ok(target,"independent browser profile page");
  remote=await open(target.webSocketDebuggerUrl,onMessage);
  active=remote;
  await cdp("Page.enable");
  await cdp("Network.enable");
}
const q=JSON.stringify;
async function evaluate(expression, userGesture=false) {
  const r=await cdp('Runtime.evaluate',{expression,returnByValue:true,userGesture,awaitPromise:true});
  if(r.exceptionDetails)throw Error(r.exceptionDetails.text);
  return r.result.value;
}
async function until(expression,label) {
  for(let i=0;i<110;i++){
    if(await evaluate(expression).catch(()=>false))return;
    await new Promise(r=>setTimeout(r,120));
  }
  const hint=await evaluate('JSON.stringify([location.origin,location.pathname,document.querySelector("#oidc-error")?.textContent,document.querySelector("#status")?.textContent,Array.from(document.querySelectorAll(":invalid")).map(e=>e.id)])').catch(()=>null);
  throw Error(label+' not observed: '+hint+' '+JSON.stringify(observed.slice(-16)));
}
const el=s=>'document.querySelector('+q(s)+')';
const ready=s=>'Boolean(((e)=>e&&e.getClientRects().length&&!e.matches(":disabled"))('+el(s)+'))';
async function click(sel) {
  await until(ready(sel),sel);
  await evaluate(el(sel)+'.click()',true);
}
async function type(sel,value) {
  await until(ready(sel),sel);
  await evaluate('((e)=>{e.value='+q(value)+';e.dispatchEvent(new Event("input",{bubbles:true}));})('+el(sel)+')');
}
async function select(sel,value) {
  await until(ready(sel),sel);
  await evaluate('((e)=>{e.value='+q(value)+';e.dispatchEvent(new Event("change",{bubbles:true}));})('+el(sel)+')');
}
async function navigate() {
  const r=await cdp('Page.navigate',{url:origin});
  assert.ok(!r.errorText,r.errorText);
  await until('location.origin==='+q(origin)+' && isSecureContext && !!document.querySelector("#app")','verified management HTTPS');
}
async function ownerLogin() {
  await type('#login-username','terminal-owner'); await type('#login-password',cfg.ownerPassword);
  await click('form:has(#login-password) button.primary');
  await until(ready('#account-trigger'),'signed-in original local owner');
}
async function signout() {
  await click('#account-trigger');await click('#account-popover .account-signout button');
  await until(ready('#login-password'),'account signed out');
}
async function openOIDC() {
  const group='button[aria-controls="nav-group-security"]';
  await until(ready(group),'security menu');
  if(await evaluate(el(group)+'.getAttribute("aria-expanded")')!=='true')await click(group);
  const button='Array.from(document.querySelectorAll("#nav-group-security button")).find(e=>/第三方|Third-party sign-in/.test(e.querySelector(".navigation-label")?.textContent??""))';
  await until('Boolean('+button+'?.getClientRects().length)','third-party authentication menu');
  await evaluate('('+button+').click()',true);
  await until(ready('#oidc-preview'),'configuration form');
}
async function approve() {
  const after=observed.length;
  await type('#oidc-current-password',cfg.ownerPassword);
  await click('#oidc-preview');
  await click('#oidc-review button.primary');
  await until('!document.querySelector("#oidc-review")','approval closed');
  await until(ready('#oidc-preview'),'configuration readback');
  assert.ok(observed.slice(after).some(([p,s])=>p==='/api/oidc/execute'&&s===200),'happy accepted exact confirmation');
}
async function flow(success) {
  const since=observed.length;
  await click('#oidc-login-begin');
  await click('#oidc-login-continue');
  await until('location.origin==='+q(new URL(issuer).origin)+' && isSecureContext && '+ready('#login'),'trusted independent Dex login');
  await type('#login',cfg.dexUser);
  await type('#password',cfg.dexPassword);
  await click('#submit-login');
  if(success)await until(ready('#account-trigger'),'browser session from approved OIDC mapping');
  else await until('location.pathname==="/api/oidc/callback" && !!document.querySelector("#status")?.textContent.includes("Sign-in failed")','unmapped or revoked Dex login refused');
  assert.ok(observed.slice(since).some(([p,s])=>p==='/api/oidc/complete'&&(success?s===200:s===401)),'callback completed with expected server result');
  if(!success)assert.equal(await evaluate(ready('#account-trigger')),false);
}
try {
  await cdp('Page.enable');await cdp('Network.enable');await navigate();await ownerLogin();await openOIDC();
  for(const [selector,value] of Object.entries({
    '#oidc-provider-id':'owned-dex','#oidc-issuer':issuer,'#oidc-client-id':'happy-owned',
    '#oidc-authorization':endpoints.authorization_endpoint,'#oidc-token':endpoints.token_endpoint,
    '#oidc-keys':endpoints.jwks_uri,'#oidc-discovery-ips':'127.0.0.1','#oidc-token-ips':'127.0.0.1',
    '#oidc-key-ips':'127.0.0.1'
  }))await type(selector,value);
  await select('#oidc-client-auth','client_secret_basic');
  await click('#oidc-enabled');
  await approve();
  await until('Array.from(document.querySelectorAll("#oidc-provider-select option")).some(e=>e.value==="owned-dex")','provider installed from browser');
  console.log('approved private Dex issuer from Happy UI');
  await signout();await flow(false);
  console.log('unmapped Dex identity could not sign in');
  await navigate();await ownerLogin();await openOIDC();
  await select('#oidc-mode','mapping');
  await select('#oidc-mapping-provider','owned-dex');
  await type('#oidc-subject',subject);
  await until('Array.from(document.querySelectorAll("#oidc-account option")).some(e=>e.textContent.includes("terminal-owner"))','original account selectable');
  const account=await evaluate('Array.from(document.querySelectorAll("#oidc-account option")).find(e=>e.textContent.includes("terminal-owner")).value');
  await select('#oidc-account',account);
  await approve();
  await until('Array.from(document.querySelectorAll("tr")).some(e=>e.textContent.includes('+q(subject)+'))','exact subject mapped');
  const handoff=process.env.HAPPY_OIDC_HANDOFF;
  assert.ok(handoff?.startsWith("/tmp/happy-oidc-dex-owned-"));
  await fs.writeFile(handoff+"/mapping-approved","ready\n",{mode:0o600});
  let restarted=false;
  for(let i=0;i<160;i++){
    try{await fs.access(handoff+"/native-restarted");restarted=true;break;}catch{ /* wait for owned parent */ }
    await new Promise(r=>setTimeout(r,125));
  }
  assert.ok(restarted,"native restart was not observed");
  await navigate();await ownerLogin();
  await newSeparateBrowserContext();
  await navigate();await flow(true);
  console.log('Dex sign-in after native restart succeeded only with explicit owner mapping');
  active=owner;
  await openOIDC();
  const mapping='Array.from(document.querySelectorAll("tr")).find(e=>e.textContent.includes('+q(subject)+'))';
  await until('Boolean('+mapping+'?.querySelector("button"))','existing mapping edit');
  await evaluate('('+mapping+').querySelector("button").click()',true);
  const revoke='form:has(#oidc-subject) label.check input[type=checkbox]';
  if(!await evaluate(el(revoke)+'.checked'))await click(revoke);
  await approve();
  await until(mapping+'?.textContent.match(/停用|禁用|Disabled/i)','revocation visible');
  if(process.env.HAPPY_OIDC_SCREENSHOT){
    const {data}=await cdp('Page.captureScreenshot',{format:'png'});
    await fs.writeFile(process.env.HAPPY_OIDC_SCREENSHOT,Buffer.from(data,'base64'),{mode:0o600,flag:'wx'});
  }
  assert.equal(await evaluate(ready("#account-trigger")),true,"original password session survived");
  active=remote;
  const after=observed.length;
  await navigate();
  await until(ready("#login-password"),"the separate OIDC-authenticated session was revoked");
  assert.ok(observed.slice(after).some(([p,s])=>p==="/api/state"&&s===401),"revoked session could not read state");
  await flow(false);
  await navigate();await ownerLogin();
  console.log('the existing Dex session and fresh Dex login were denied; original password sign-in still works');
} finally {
  remote?.ws.close();
  owner.ws.close();
  if(browserContextId)await manager.send("Target.disposeBrowserContext",{browserContextId});
  manager.ws.close();
}
