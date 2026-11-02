// Consolidated acceptance of existing capabilities; only owned child/temp/loopback resources.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');
const management = 'http://localhost:16679';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const listen = s => new Promise((resolve, reject) => { s.once('error', reject); s.listen(0, '127.0.0.1', () => resolve(s.address().port)); });
const request = (port, uri, headers = {}, method = 'GET') => new Promise((resolve, reject) => {
  const r = http.request({ hostname: '127.0.0.1', port, path: uri, method, headers }, res => {
    let body = ''; res.on('data', b => body += b); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
  });
  r.on('error', reject); r.setTimeout(2500, () => r.destroy(new Error('owned loopback deadline'))); r.end();
});
async function stop(child) {
  if (!child || !child.pid || child.exitCode !== null || child.signalCode) return;
  await new Promise((resolve,reject)=>{
    const done=()=>{clearTimeout(timer);child.removeListener('exit',ended);child.removeListener('error',failed);};
    const ended=()=>{done();resolve();},failed=e=>{done();reject(e);};
    const timer=setTimeout(()=>{done();reject(new Error('owned child did not stop: '+child.pid));},6000);
    child.once('exit',ended);child.once('error',failed);
    if(!child.kill('SIGINT')){done();if(child.exitCode!==null||child.signalCode)resolve();else reject(new Error('owned stop uncertain: '+child.pid));}
  });
}
async function closeOwnedServer(server){if(!server.listening)return;await new Promise((resolve,reject)=>{const timer=setTimeout(()=>{server.closeAllConnections?.();server.unref();reject(new Error('owned upstream close deadline'));},6000);server.close(e=>{clearTimeout(timer);e?reject(e):resolve();});});}
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'happy-m02-acceptance-'));
  fs.writeFileSync(path.join(dir, '.happy-test-only'), 'happy-m02-synthetic-v1\n', { mode: 0o600 });
  let fixture, tlsChild, browser; let childOutput = '';
  const servers = []; const records = { root: [], leaf: [] };
  const createUpstream = name => http.createServer((req, res) => {
    if (req.url === '/favicon.ico') { res.writeHead(204); res.end(); return; }
    records[name].push(req.url);
    res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rule', 'upstream-wrong'); res.setHeader('X-Metadata', name + '-public');
    res.setHeader('X-Hidden', 'unlisted'); res.setHeader('Access-Control-Allow-Origin', '*'); res.setHeader('Access-Control-Expose-Headers', '*');
    res.end(JSON.stringify({ server: name, path: req.url, cookie: req.headers.cookie || '', session: req.headers['x-happy-session'] || '', host:req.headers.host, forwardedFor:req.headers['x-forwarded-for']||'', forwardedHost:req.headers['x-forwarded-host']||'', forwardedProto:req.headers['x-forwarded-proto']||'' }));
  });
  const start = async () => {
    fixture = spawn(path.resolve(process.env.HAPPY_JOURNEY_FIXTURE || 'bin/m02-journey-fixture'), [], {
      env: { ...process.env, HAPPY_FIXTURE_SCOPE: '1', HAPPY_FIXTURE_LOCALHOST_REALM: '1', HAPPY_FIXTURE_PERSIST_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let ready=false,spawnFailure;let stdout='';
    fixture.on('error', e => {spawnFailure=e;childOutput+=String(e);});
    fixture.stdout.on('data', b => {stdout=(stdout+b).slice(-8192);ready=stdout.split('\n').includes('HAPPY_SYNTHETIC_READY '+dir);childOutput=(childOutput+b).slice(-8192);}); fixture.stderr.on('data', b => childOutput = (childOutput + b).slice(-8192));
    for (let i = 0; i < 150; i++) {
      if(spawnFailure)throw spawnFailure;
      if (fixture.exitCode !== null || fixture.signalCode) throw new Error('owned fixture exited: ' + childOutput);
      if(ready){try {const health=await request(16679,'/health/ready',{Host:'localhost:16679'});if(health.status===200&&health.headers['x-happy-test-instance']===path.basename(dir)&&fixture.exitCode===null&&!fixture.signalCode)return;}catch{/* own bound startup only */}}
      await pause(100);
    }
    throw new Error('owned fixture readiness deadline: ' + childOutput);
  };
  let primaryFailure;
  try {
    const upA = createUpstream('root'), upB = createUpstream('leaf'); servers.push(upA, upB);
    const targetA = await listen(upA), targetB = await listen(upB);
    const readerServer = http.createServer((req, res) => { res.setHeader('Content-Type', 'text/html'); res.end('<!doctype html><title>Owned public reader</title>'); }); servers.push(readerServer);
    const readerPort = await listen(readerServer), origin = 'http://127.0.0.1:' + readerPort;
    const reserve = http.createServer(); const front = await listen(reserve); await new Promise(r => reserve.close(r));
    const base = 'http://127.0.0.1:' + front;
    tlsChild = spawn(path.resolve(process.env.HAPPY_JOURNEY_TLS_FIXTURE || 'bin/m02-journey-https'), [], { stdio: ['ignore', 'pipe', 'pipe'] });
    const tlsInfo = await new Promise((resolve, reject) => {
      let text = ''; const timer = setTimeout(() => reject(new Error('owned TLS fixture startup deadline')), 8000);
      tlsChild.once('error', reject); tlsChild.stdout.on('data', b => { text += b; if (text.includes('\n')) { clearTimeout(timer); try { resolve(JSON.parse(text.split('\n')[0])); } catch (e) { reject(e); } } });
      tlsChild.stderr.on('data', b => childOutput = (childOutput + b).slice(-8192));
    });
    await start();
    if(process.env.HAPPY_JOURNEY_OWNERSHIP_PROBE==='1'){console.log('OWNED_START_OK');return;}
    const { chromium } = require(process.env.HAPPY_PLAYWRIGHT_MODULE || 'playwright');
    browser = await chromium.launch({ headless: true, args: ['--no-proxy-server'], ...(process.env.HAPPY_CHROMIUM_PATH ? { executablePath: process.env.HAPPY_CHROMIUM_PATH } : {}) });
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } }), page = await context.newPage();
    const login = async (p, who = 'owner') => {
      await p.goto(management); await p.locator('#login-username').fill('fixture-' + who); await p.locator('#login-password').fill('synthetic browser ' + who + ' fixture');
      await p.locator('form').filter({ has: p.locator('#login-password') }).locator('button.primary').click(); await p.locator('#top-locale').selectOption('en'); await p.locator('#name').waitFor();
    };
    await login(page);
    const form = page.locator('form').filter({ has: page.locator('#name') }), enabled = form.locator('input[type=checkbox]').last();
    const row = name => page.locator('.services li').filter({ hasText: name });
    const load = async name => row(name).getByRole('button', { name: 'Load configuration', exact: true }).click();
    const preview = async (status = 200) => {
      const waiting = page.waitForResponse(r => r.url().endsWith('/api/preview') && r.request().method() === 'POST');
      await form.locator('button.primary').click(); const r = await waiting; assert.equal(r.status(), status, await r.text()); const plan = await r.json(); if (status === 200) await page.locator('#review').waitFor(); return plan;
    };
    const execute = async () => { await page.locator('#review button.primary').click(); await page.locator('#review').waitFor({ state: 'detached' }); };
    const apply = async () => { const plan = await preview(); await execute(); return plan; };
    const read = async () => { const r = page.waitForResponse(r => r.url().endsWith('/api/state') && r.status() === 200); await page.getByRole('button', { name: 'Read current state', exact: true }).first().click(); await r; };
    await page.locator('#protocol').selectOption('http'); await page.locator('#name').fill('alpha'); await page.locator('#listen').fill('127.0.0.1:' + front); await page.locator('#target').fill('127.0.0.1:' + targetA);
    await page.locator('#response-header-add').click(); await page.locator('#response-header-name-0').fill('X-Rule'); await page.locator('#response-header-value-0').fill('root-public');
    await page.locator('#cors-enabled').check(); await page.locator('#cors-origins').fill(origin); await page.locator('#cors-request-headers').fill('X-Public'); await page.locator('#cors-expose-headers').fill('X-Rule, X-Metadata'); await apply();
    let result = await request(front, '/root?q=public'); assert.equal(result.headers['x-rule'], 'root-public'); assert.equal(JSON.parse(result.body).server, 'root');
    const reader = await context.newPage(); await reader.goto(origin);
    const fetchData = uri => reader.evaluate(async url => { try { const r = await fetch(url, { credentials: 'omit', cache: 'no-store' }); return { status: r.status, rule: r.headers.get('X-Rule'), metadata: r.headers.get('X-Metadata'), hidden: r.headers.get('X-Hidden'), data: await r.json() }; } catch (e) { return { error: e.name }; } }, base + uri);
    let data = await fetchData('/root'); assert.equal(data.rule, 'root-public'); assert.equal(data.metadata, 'root-public'); assert.equal(data.hidden, null);
    await row('alpha').getByRole('button', { name: 'Copy as new', exact: true }).click(); await page.locator('#name').fill('beta'); await page.locator('#target').fill('127.0.0.1:' + targetB); await page.locator('#http-path').fill('/api'); await page.locator('#http-path').locator('xpath=following-sibling::label[1]').locator('input').check(); await page.locator('#response-header-value-0').fill('leaf-public'); await enabled.check();
    await preview(); await page.locator('#review button').first().click(); await page.locator('#review').waitFor({ state: 'detached' }); assert.equal(await form.locator('button.primary').evaluate(e => e === document.activeElement), true); assert.equal(JSON.parse((await request(front, '/api/cancelled')).body).server, 'root');
    await preview();
    for (const theme of ['molin', 'jize', 'cangqiu', 'yaolu']) { await page.locator('#top-theme').selectOption(theme); for (const locale of ['zh-Hans', 'zh-Hant', 'lzh-Hant', 'en', 'fr', 'eo']) { await page.locator('#top-locale').selectOption(locale); assert.equal(await page.locator('#name').inputValue(), 'beta'); assert.equal(await page.locator('#review').count(), 1); } } await page.locator('#top-locale').selectOption('en');
    let executions = 0, hold = true;
    await page.route('**/api/state', r => hold ? r.fulfill({ status: 503, contentType: 'application/json', body: '{"code":"request_failed"}' }) : r.continue());
    await page.route('**/api/execute', async r => { executions++; const actual = await r.fetch(); assert.equal(actual.status(), 200); await r.fulfill({ status: 503, contentType: 'application/json', body: '{"code":"outcome_unknown"}' }); });
    await page.locator('#review button.primary').click(); await page.locator('#review [role=alert]').waitFor(); assert.equal(await page.locator('#cors-expose-headers').isDisabled(), true); assert.equal(await page.getByRole('button', { name: 'New service', exact: true }).isDisabled(), true); assert.equal(executions, 1);
    assert.equal((await fetchData('/api/pending?q=public')).data.server, 'leaf');
    await page.unroute('**/api/execute'); hold = false; await page.unroute('**/api/state'); await read(); await page.locator('#review').waitFor({ state: 'detached' }); assert.equal(await page.locator('#name').getAttribute('readonly'), '');
    data = await fetchData('/api/item?q=public'); assert.equal(data.data.path, '/item?q=public'); assert.equal(data.rule, 'leaf-public'); assert.equal(data.metadata, 'leaf-public');
    const beforeA = records.root.length, beforeB = records.leaf.length; assert.equal((await request(front, '/api/%2fprivate')).status, 400); assert.equal(records.root.length, beforeA); assert.equal(records.leaf.length, beforeB);
    result = await request(front, '/api/state', { Cookie: 'happy_session=synthetic; ordinary=public', 'X-Happy-Session': 'synthetic' }); assert.equal(result.status, 200); assert.equal(JSON.parse(result.body).cookie, 'ordinary=public'); assert.equal(JSON.parse(result.body).session, ''); assert.equal(JSON.parse(result.body).server, 'leaf');
    const managementRead = await context.request.get(management + '/api/state'); assert.equal(managementRead.status(),200);const ownerState=await managementRead.json();
    const managementDenied=await context.request.post(management+'/api/preview',{headers:{Origin:origin,'X-Happy-Session':ownerState.sessionStamp},data:ownerState.services.find(s=>s.name==='alpha')});assert.equal(managementDenied.status(),403);assert.equal((await managementDenied.json()).code,'origin_denied');
    const crossReader=await context.newPage();await crossReader.goto('http://localhost:'+readerPort);const crossRead=await crossReader.evaluate(async url=>{try{const r=await fetch(url,{credentials:'include',cache:'no-store'});return {status:r.status,body:await r.text()};}catch(e){return {error:e.name};}},management+'/api/state');assert.deepEqual(crossRead,{error:'TypeError'});await crossReader.close();
    await row('beta').getByRole('button', { name: 'Copy as new', exact: true }).click(); await page.locator('#name').fill('flow-jump'); await page.locator('#http-action').selectOption('redirect'); await page.locator('#target').fill('127.0.0.1:' + targetA); await page.locator('#http-path').fill('/go'); await page.locator('#http-redirect-url').fill('http://127.0.0.1:' + targetA + '/landing/{PATH}?fixed=public'); await page.locator('#http-redirect-status').selectOption('307');
    let plan = await preview(); assert.equal(plan.after.httpCORS, undefined); assert.equal(plan.after.httpResponseHeaders, undefined); assert.equal(!!plan.after.httpStripPrefix, false); await execute(); assert.equal((await request(front, '/go/hello')).status, 503);
    const contacts = records.root.length; await enabled.check(); await apply(); assert.equal(records.root.length, contacts); result = await request(front, '/go/hello?drop=source'); assert.equal(result.status, 307); assert.equal(result.headers.location, 'http://127.0.0.1:' + targetA + '/landing/go/hello?fixed=public'); assert.equal(result.headers['x-rule'], undefined); assert.equal(result.headers['access-control-expose-headers'], undefined); assert.equal(records.root.length, contacts);
    const cleanContext = await browser.newContext(), follow = await cleanContext.newPage(); await follow.goto(base + '/go/hello?drop=source'); assert.equal(follow.url(), result.headers.location); assert.equal(JSON.parse(await follow.locator('body').innerText()).path, '/landing/go/hello?fixed=public'); assert.equal(records.root.length, contacts + 1); await cleanContext.close();
    await load('alpha');await row('alpha').getByRole('button',{name:'Copy as new',exact:true}).click();await page.locator('#name').fill('flow-domain');await page.locator('#http-host').fill('public.example.test:'+front);await page.locator('#http-path').fill('/named');await page.locator('#http-path').locator('xpath=following-sibling::label[1]').locator('input').check();await page.locator('#http-preserve-host').check();await page.locator('#http-forward-headers').selectOption('socket-v1');await page.locator('#response-header-value-0').fill('domain-public');await enabled.check();await apply();
    result=await request(front,'/named/item',{Host:'public.example.test:'+front,Origin:origin,'X-Forwarded-For':'198.51.100.1','X-Forwarded-Host':'forged.example.test'});assert.equal(result.status,200);assert.equal(result.headers['x-rule'],'domain-public');const named=JSON.parse(result.body);assert.equal(named.path,'/item');assert.equal(named.host,'public.example.test:'+front);assert.equal(named.forwardedFor,'127.0.0.1');assert.equal(named.forwardedHost,'public.example.test:'+front);assert.equal(named.forwardedProto,'http');
    const untouched=records.root.length;assert.equal((await request(front,'/named/item',{Host:'unknown.example.test:'+front})).status,421);assert.equal((await request(front,'/api/item',{Host:'public.example.test:'+front})).status,404);assert.equal(records.root.length,untouched);
    for (let i = 0; i < 3; i++) { await load('alpha'); assert.equal(await page.locator('#http-action').inputValue(), 'proxy'); assert.equal(await page.locator('#http-path').inputValue(), ''); assert.equal(await page.locator('#response-header-value-0').inputValue(), 'root-public'); await load('flow-domain');assert.equal(await page.locator('#http-preserve-host').isChecked(),true);await load('flow-jump'); assert.equal(await page.locator('#cors-expose-headers').count(), 0); await load('beta');assert.equal(await page.locator('#http-host').inputValue(),'');assert.equal(await page.locator('#http-preserve-host').isChecked(),false);assert.equal(await page.locator('#http-forward-headers').inputValue(),'strip'); assert.equal(await page.locator('#http-path').inputValue(), '/api'); assert.equal(await page.locator('#response-header-value-0').inputValue(), 'leaf-public'); assert.equal(await page.locator('#cors-expose-headers').inputValue(), 'x-metadata, x-rule'); }
    const viewerContext = await browser.newContext(), viewer = await viewerContext.newPage(); await login(viewer, 'reader'); assert.equal(await viewer.locator('.services li').filter({ hasText: 'flow-jump' }).count(), 0); const scopedResponse = await viewerContext.request.get(management + '/api/state'); assert.equal(scopedResponse.status(), 200); const scoped = await scopedResponse.json(); assert.deepEqual(scoped.services.map(s => s.name).sort(), ['alpha', 'beta']); assert.equal(JSON.stringify(scoped).includes('flow-jump'), false);assert.equal(JSON.stringify(scoped).includes('flow-domain'),false);
    const deniedWrite = await viewerContext.request.post(management + '/api/preview', { headers: { Origin: management, 'X-Happy-Session': scoped.sessionStamp }, data: scoped.services.find(s => s.name === 'alpha') }); assert.equal(deniedWrite.status(), 403); await viewerContext.close();
    await new Promise(r => upB.close(r)); result = await request(front, '/api/broken'); assert.equal(result.status, 502); assert.equal(result.headers['x-rule'], undefined); assert.deepEqual(await fetchData('/api/broken'), { error: 'TypeError' }); await read(); await load('beta'); await enabled.uncheck(); await apply(); assert.equal((await request(front, '/api/stopped')).status, 503); assert.equal(JSON.parse((await request(front, '/root-alive')).body).server, 'root');
    await page.locator('#target').fill(tlsInfo.target); await page.locator('#upstream-scheme').selectOption('https'); await page.locator('#tls-name').fill('wrong.invalid'); await page.locator('#tls-roots').fill(tlsInfo.rootPEM); await enabled.check(); const wrong = await preview(400); assert.equal(wrong.code, 'tls_target_unverified'); await page.locator('#tls-name').fill(tlsInfo.serverName); await apply(); data = await fetchData('/api/repaired?public=1'); assert.equal(data.data.server, 'secure'); assert.equal(data.data.path, '/repaired?public=1'); assert.equal(data.rule, 'leaf-public'); assert.equal(data.metadata, 'secure-public');
    await page.setViewportSize({ width: 390, height: 720 }); await page.locator('#cors-request-headers').focus(); await page.keyboard.press('Tab'); assert.equal(await page.locator(':focus').getAttribute('id'), 'cors-expose-headers'); assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    if (process.env.HAPPY_BROWSER_EVIDENCE) { fs.mkdirSync(process.env.HAPPY_BROWSER_EVIDENCE, { recursive: true }); await page.locator('#cors-expose-headers').scrollIntoViewIfNeeded(); await page.screenshot({ path: path.join(process.env.HAPPY_BROWSER_EVIDENCE, 'journey-narrow.png') }); }
    const oldState = await context.request.get(management + '/api/state'); assert.equal(oldState.status(), 200); const oldStamp = (await oldState.json()).sessionStamp;
    await stop(fixture); await start(); assert.equal((await context.request.get(management + '/api/state')).status(), 401);
    await page.getByRole('button', { name: 'Read current state', exact: true }).first().click(); await page.locator('#login-username').waitFor(); await login(page); const after = await context.request.get(management + '/api/state'); const restored = await after.json(); assert.equal(after.status(), 200); assert.notEqual(restored.sessionStamp, oldStamp); assert.equal(restored.services.find(s => s.name === 'beta').upstreamScheme, 'https');
    data = await fetchData('/api/after-restart'); assert.equal(data.data.server, 'secure'); assert.equal(data.rule, 'leaf-public'); assert.equal((await request(front, '/go/after-restart')).status, 307);assert.equal((await request(front,'/named/after-restart',{Host:'public.example.test:'+front})).headers['x-rule'],'domain-public');
    await load('beta'); await enabled.uncheck(); await apply(); assert.equal((await request(front, '/api/no-fallback')).status, 503); await load('flow-jump'); await enabled.uncheck(); await apply(); assert.equal((await request(front, '/go/no-fallback')).status, 503); assert.equal(JSON.parse((await request(front, '/root-final')).body).server, 'root'); await load('flow-domain');await enabled.uncheck();await apply();assert.equal((await request(front,'/named/stopped',{Host:'public.example.test:'+front})).status,503);await load('alpha'); await enabled.uncheck(); await apply();
    await assert.rejects(() => request(front, '/all-stopped'),e=>e.code==='ECONNREFUSED'); await reader.close();
    console.log('PASS integrated M02 journey: actual shared root/prefix/domain proxy with socket-derived headers + fixed/public CORS reads + isolated redirect follow; cancel/no premature route, committed unknown/no replay,3-cycle load isolation, scope/write/management guards, upstream failure/stop/verifiedHTTPS repair,24preferences/narrow, real child restart/oldsession401/relogin/restoration, independent stop/no fallback/all socket closed. Synthetic data only; not full M02/platform/AX qualification.');
  } catch(e){primaryFailure=e;} finally {
    const cleanup=await Promise.allSettled([browser?browser.close():Promise.resolve(),stop(fixture),stop(tlsChild),...servers.map(closeOwnedServer)]);
    const errors=cleanup.filter(r=>r.status==='rejected').map(r=>r.reason);
    for(const child of [fixture,tlsChild]){if(child?.pid&&child.exitCode===null&&!child.signalCode){errors.push(new Error('owned child remains pid '+child.pid));child.stdout?.destroy();child.stderr?.destroy();child.unref();}}
    if (process.env.HAPPY_BROWSER_EVIDENCE) { fs.mkdirSync(process.env.HAPPY_BROWSER_EVIDENCE, { recursive: true }); fs.writeFileSync(path.join(process.env.HAPPY_BROWSER_EVIDENCE, 'fixture.log'), childOutput); }
    if(!fixture||!fixture.pid||fixture.exitCode!==null||fixture.signalCode)fs.rmSync(dir,{recursive:true,force:true});else errors.push(new Error('owned fixture still running pid '+fixture.pid+'; retained '+dir));
    if(errors.length)throw new AggregateError([...(primaryFailure?[primaryFailure]:[]),...errors],'owned cleanup incomplete');
    if(primaryFailure)throw primaryFailure;
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
