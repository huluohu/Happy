import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {createHash, randomBytes} from 'node:crypto';
const [debug, origin, fixture] = process.argv.slice(2);
const {password} = JSON.parse(await fs.readFile(fixture, 'utf8'));
assert.match(debug, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.match(origin, /^https:\/\/localhost:\d+$/);
const target = (await (await fetch(debug + '/json/list')).json()).find(t => t.type === 'page');
assert.ok(target, 'debug page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
const pending = new Map(), responses = [];
let id = 0, pauseHistoryRefresh = false, heldStateRead;
ws.addEventListener('message', ({data}) => {
  const m = JSON.parse(data);
  if (m.method === 'Fetch.requestPaused') {
    if (pauseHistoryRefresh && !heldStateRead) heldStateRead = m.params.requestId;
    else void cdp('Fetch.continueRequest',{requestId:m.params.requestId}).catch(()=>{});
  }
  if (m.method === 'Network.responseReceived' && m.params.response.url.startsWith(origin + '/api/'))
    responses.push([new URL(m.params.response.url).pathname, m.params.response.status]);
  if (!m.id || !pending.has(m.id)) return;
  const {resolve,reject} = pending.get(m.id);
  pending.delete(m.id);
  if (m.error) reject(Error(m.error.message));
  else resolve(m.result);
});
await new Promise((resolve,reject) => {ws.onopen=resolve; ws.onerror=reject;});
function cdp(method, params={}) {
  const n = ++id;
  return new Promise((resolve,reject) => {
    pending.set(n,{resolve,reject});
    ws.send(JSON.stringify({id:n,method,params}));
  });
}
const q = JSON.stringify;
async function evaluate(expression, userGesture=false) {
  const r = await cdp('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture});
  if (r.exceptionDetails) throw Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}
const pause = ms => new Promise(r=>setTimeout(r,ms));
async function until(expression,label) {
  for (let i=0;i<110;i++) {
    if (await evaluate(expression).catch(()=>false)) return;
    await pause(120);
  }
  const last=await evaluate('JSON.stringify([location.href,isSecureContext,document.body?.innerText?.slice(0,1200)])').catch(()=>null);
  throw Error(label + ' not observed. ' + JSON.stringify(last) + ' ' + JSON.stringify(responses.slice(-15)));
}
const elem = sel => 'document.querySelector('+q(sel)+')';
const ready = sel => '((e)=>e&&e.getClientRects().length&&!e.disabled)('+elem(sel)+')';
async function click(sel) {
  await until(ready(sel),sel);
  await evaluate(elem(sel)+'.click()',true);
}
async function type(sel,value) {
  await until(ready(sel),sel);
  await evaluate('((e)=>{e.value='+q(value)+';e.dispatchEvent(new Event("input",{bubbles:true}));})('+elem(sel)+')');
}
async function passwordLogin() {
  await type('#login-username','terminal-owner');
  await type('#login-password',password);
  await click('form:has(#login-password) button.primary');
  await until(ready('#account-trigger'),'signed-in owner menu');
}
async function signOut() {
  await click('#account-trigger');
  await click('#account-popover .account-signout button');
  await until(ready('#login-password'),'signed-out password form');
}
const root = process.env.HAPPY_RCLONE_BROWSER_ROOT;
assert.ok(root);
const name = '分离的 rclone 副本.txt';
const content = 'Verified rclone destination; 独立副本。\n';
const sha = createHash('sha256').update(content).digest('hex');
const key = () => 'k-' + randomBytes(16).toString('hex');
async function fixtureFile() {
  // The disposable source is produced via the same public File Browser ingress
  // as the UI upload. The rclone review, run, and download below are UI clicks.
  return evaluate(`(async()=>{
    const state=await (await fetch('/api/state')).json();
    const headers={'X-Happy-Session':state.sessionStamp,'Content-Type':'application/json'};
    const call=async (path,body,extra={})=>{
      const r=await fetch(path,{method:'POST',headers:{...headers,...extra},
        body:typeof body==='string'?body:JSON.stringify(body)});
      if(!r.ok) throw Error(path+' '+r.status+' '+await r.text());
      return r.json();
    };
    const init=await call('/api/files/initialize/preview',{version:state.version});
    await call('/api/files/initialize/execute',{planId:init.id,key:${q(key())}});
    const blob=new TextEncoder().encode(${q(content)});
    const stage=await call('/api/files/stages',{name:${q(name)},bytes:blob.length});
    await call('/api/files/stages/body',${q(content)},{'Content-Type':'application/octet-stream','X-Happy-File-Stage':stage.id});
    const fileState=await (await fetch('/api/files',{headers})).json();
    const plan=await call('/api/files/preview',{version:fileState.version,operation:'publish',stageId:stage.id});
    const receipt=await call('/api/files/execute',{planId:plan.id,key:${q(key())}});
    return receipt.after;
  })()`);
}
async function openRclone() {
  const tab = '[...document.querySelectorAll(".navigation-label")].find(e=>e.textContent.trim().toLowerCase().includes("rclone"))?.closest("button")';
  await until('!!('+tab+')','rclone navigation');
  const group = '((tab)=>tab&&tab.closest("[id^=nav-group-]")?.id)('+tab+')';
  const id = await evaluate(group);
  if (id) {
    const selector = 'button[aria-controls="'+id+'"]';
    if (await evaluate(elem(selector)+'?.getAttribute("aria-expanded")') === 'false')
      await click(selector);
  }
  await until('Boolean(('+tab+')?.getClientRects().length)','visible rclone navigation');
  await evaluate('('+tab+').click()',true);
  await until(ready('#rclone-source'),'rclone module loaded');
}
async function downloaded(directory, probes = 100) {
  await fs.mkdir(directory);
  await cdp('Page.setDownloadBehavior',{behavior:'allow',downloadPath:directory});
  await click('#rclone-download');
  for (let i=0;i<probes;i++) {
    try {
      const actual = await fs.readFile(directory+'/'+name);
      assert.equal(createHash('sha256').update(actual).digest('hex'),sha);
      assert.equal(actual.toString('utf8'),content);
      return;
    } catch(e) {
      if (e.code!=='ENOENT') throw e;
    }
    await pause(100);
  }
  throw Error('no actual Chromium download: '+JSON.stringify(responses.slice(-14))+' '+(await evaluate('document.querySelector("#rclone-error")?.textContent')));
}
try {
  await cdp('Page.enable');
  await cdp('Network.enable');
  const nav = await cdp('Page.navigate',{url:origin});
  assert.ok(!nav.errorText,nav.errorText);
  await until('location.origin === '+q(origin)+' && isSecureContext','trusted Happy HTTPS');
  await passwordLogin();
  const source=await fixtureFile();
  assert.equal(source.sha256,sha);
  await cdp('Page.navigate',{url:origin});
  await openRclone();
  await until(elem('#rclone-source')+'?.querySelector("option[value='+source.id+']")','published source visible');
  await evaluate(`(()=>{const s=document.querySelector('#rclone-source');s.value=${q(source.id)};s.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  await click('#rclone-preview');
  await until(elem('#rclone-review')+'?.textContent.includes('+q(sha)+')','owner review bound to the exact file');
  await click('#rclone-review button.primary');
  await downloaded(root+'/first-download');
  console.log('owner review, real rclone transfer, and exact Chromium download passed');
  await signOut();
  await fs.writeFile(root+'/ready','restart\n',{mode:0o600});
  for(let i=0;i<160;i++){
    try {await fs.access(root+'/restarted');break;}catch(e){if(i===159)throw e;}
    await pause(125);
  }
  await cdp('Page.navigate',{url:origin});
  await passwordLogin();
  await openRclone();
  const selectedHistory='[...document.querySelectorAll(".rclone-history li")].find(e=>e.textContent.includes('+q(name)+'))?.querySelector("button")';
  await until('Boolean('+selectedHistory+')','retained copy in history after restart');
  // Hold the routine state refresh triggered by adoption of the exact
  // downloaded-copy receipt. The authenticated user should not get a failed
  // action just because that separate fresh state read is in flight.
  await cdp('Fetch.enable',{patterns:[{urlPattern:origin+'/api/state',requestStage:'Request'}]});
  pauseHistoryRefresh = true;
  await evaluate('('+selectedHistory+').click()',true);
  for (let i=0;i<100&&!heldStateRead;i++) await pause(35);
  assert.ok(heldStateRead,'history receipt triggered the independent root refresh');
  try {
    await downloaded(root+'/second-download', 40);
  } finally {
    pauseHistoryRefresh = false;
    await cdp('Fetch.continueRequest',{requestId:heldStateRead}).catch(()=>{});
    await cdp('Fetch.disable');
  }
  assert.equal(responses.filter(([p,s])=>p==='/api/rclone/download'&&s===200).length,2);
  if (process.env.HAPPY_RCLONE_BROWSER_SCREENSHOT) {
    const {data}=await cdp('Page.captureScreenshot',{format:'png'});
    await fs.writeFile(process.env.HAPPY_RCLONE_BROWSER_SCREENSHOT,Buffer.from(data,'base64'),{mode:0o600,flag:'wx'});
  }
  console.log('same verified copy downloaded from history after native restart');
} finally { ws.close(); }
