/* Owned, isolated browser fixture. Browser TLS validation and application WebAuthn
   remain enabled; the authenticator itself is a Chromium virtual CTAP2 device. */
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
const [debug, origin, fixture] = process.argv.slice(2);
const {password} = JSON.parse(await fs.readFile(fixture, 'utf8'));
assert.match(debug, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.match(origin, /^https:\/\/localhost:\d+$/);
const target = (await (await fetch(debug + '/json/list')).json()).find(t => t.type === 'page');
assert.ok(target, 'debug page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
const pending = new Map(), responses = [];
let id = 0;
ws.addEventListener('message', ({data}) => {
  const m = JSON.parse(data);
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
  const last=await evaluate('JSON.stringify([location.href,isSecureContext,typeof PublicKeyCredential,document.body?.innerText?.slice(0,1200)])').catch(()=>null);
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
async function openKeys() {
  const group='button[aria-controls="nav-group-security"]';
  await until(ready(group),'security navigation');
  if (await evaluate(elem(group)+'.getAttribute("aria-expanded")') !== 'true') await click(group);
  const key='[...document.querySelectorAll("#nav-group-security button")].find(e=>e.querySelector(".navigation-label")?.textContent.trim()==="Passkey")';
  await until('Boolean('+key+'?.getClientRects().length)','Passkey navigation item');
  await evaluate('('+key+').click()',true);
  await until(ready('#passkey-refresh-devices'),'passkey management panel');
}
const label = 'Owned browser verification key';
const listKey = idPrefix => '[id^="'+idPrefix+'"]';
try {
  await cdp('Page.enable');
  await cdp('Network.enable');
  await cdp('WebAuthn.enable');
  const {authenticatorId}=await cdp('WebAuthn.addVirtualAuthenticator',{options:{
    protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true
  }});
  const navigation = await cdp('Page.navigate',{url:origin});
  assert.ok(!navigation.errorText, navigation.errorText);
  await until('location.origin === '+q(origin)+' && isSecureContext && !!window.PublicKeyCredential','trusted HTTPS and WebAuthn');
  await passwordLogin();
  await openKeys();
  await type('#passkey-label', label);
  await type('#passkey-password', password);
  await click('#passkey-prepare');
  await until(elem('#passkey-review')+'?.textContent.includes('+q(label)+')','actual WebAuthn registration review');
  await click('#passkey-review button.primary');
  await until(ready(listKey('passkey-select-remove-')),'confirmed persisted credential');
  const count=(await cdp('WebAuthn.getCredentials',{authenticatorId})).credentials.length;
  assert.equal(count,1,'exactly one authenticator credential');
  console.log('enrolled');
  await signOut();
  if (process.env.HAPPY_PASSKEY_RESTART_SYNC) {
    const handoff=process.env.HAPPY_PASSKEY_RESTART_SYNC;
    await fs.writeFile(handoff+'/ready','restart\n',{mode:0o600});
    let run=false;
    for(let i=0;i<160;i++){
      try {await fs.access(handoff+'/restarted');run=true;break;}catch{/* owned parent */ }
      await pause(125);
    }
    assert.ok(run,'native process restart was not confirmed');
    await cdp('Page.navigate',{url:origin});
  }
  await type('#passkey-login-username','terminal-owner');
  await click('#passkey-login-begin');
  await until(ready('#account-trigger'),'browser passkey authenticated');
  assert.ok(responses.some(([p,s])=>p==='/api/passkey/login-finish'&&s===200),'positive WebAuthn server finish');
  console.log('signed in after restart');
  await openKeys();
  await click(listKey('passkey-select-remove-'));
  await type('#passkey-password',password);
  await click('#passkey-prepare');
  await until(elem('#passkey-review')+'?.textContent.includes('+q(label)+')','delete review');
  await until(elem('#passkey-remove-session-note')+'?.textContent.trim().length > 0','explicit current-session warning');
  await click('#passkey-review button.primary');
  await until(ready('#login-password'),'deleting the current credential ended its session');
  assert.ok(responses.some(([p,s])=>p==='/api/passkey/execute'&&s===200));
  assert.ok(responses.some(([p,s])=>p==='/api/passkey/receipt'&&s===401),'revoked session cannot read receipt');
  assert.equal((await cdp('WebAuthn.getCredentials',{authenticatorId})).credentials.length,1,'browser still holds removed credential');
  console.log('revocation ended the credential-backed session');
  const after=responses.length;
  await type('#passkey-login-username','terminal-owner');
  await click('#passkey-login-begin');
  await until('!!document.querySelector(".passkey-login [role=alert], #passkey-root-check-session")','revoked key rejected in browser');
  assert.equal(await evaluate(ready('#account-trigger')),null);
  assert.ok(responses.slice(after).some(([p,s])=>p==='/api/passkey/login-begin'&&s===401),'server refused revoked credential');
  assert.ok(!responses.slice(after).some(([p,s])=>p.endsWith('/login-finish')&&s===200));
  console.log('revoked credential rejected');
  await passwordLogin();
  await openKeys();
  const beforeReceipt=responses.length;
  await click(listKey('passkey-read-'));
  await until(ready('#passkey-prepare'),'original receipt verified; inventory is ready');
  assert.ok(responses.slice(beforeReceipt).some(([p,s])=>p==='/api/passkey/receipt'&&s===200));
  assert.ok(!responses.slice(beforeReceipt).some(([p])=>p==='/api/passkey/execute'));
  assert.equal(await evaluate('Boolean('+elem(listKey('passkey-select-remove-'))+')'),false);
  console.log('original password login verified exact deletion receipt and empty inventory');
  if (process.env.HAPPY_PASSKEY_SCREENSHOT) {
    const {data}=await cdp('Page.captureScreenshot',{format:'png'});
    await fs.writeFile(process.env.HAPPY_PASSKEY_SCREENSHOT,Buffer.from(data,'base64'),{mode:0o600});
  }
} finally {
  ws.close();
}
