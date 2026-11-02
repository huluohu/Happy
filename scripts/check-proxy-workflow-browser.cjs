// Existing synthetic enrolled account only. Never creates or changes a password.
const assert = require('node:assert/strict');
const http = require('node:http');
const { chromium } = require(process.env.HAPPY_PLAYWRIGHT_MODULE || 'playwright');
const listen = server => new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',()=>resolve(server.address().port));});
(async()=>{
 const hostVariant=process.env.HAPPY_PROXY_HOST_VARIANT==='1';const observed=[];
 let fail=false,contacts=0;
 const upstream=http.createServer((request,response)=>{
  contacts++;
  if(fail){request.socket.destroy();return;}
  assert.equal(request.headers['x-happy-session'],undefined);
  observed.push({host:request.headers.host,headers:request.headers});
  response.end(request.url);
 });
 const port=await listen(upstream);
 const reservation=http.createServer();const front=await listen(reservation);await new Promise(r=>reservation.close(r));
 const businessHost='photos.example.test:'+front;
 const browser=await chromium.launch({headless:true,args:['--no-proxy-server'],...(process.env.HAPPY_CHROMIUM_PATH?{executablePath:process.env.HAPPY_CHROMIUM_PATH}:{})});
 try {
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  await page.goto('http://127.0.0.1:16679',{waitUntil:'domcontentloaded'});
  await page.locator('#login-username').fill('fixture-owner');
  await page.locator('#login-password').fill('synthetic browser owner fixture');
  await page.locator('form').filter({has:page.locator('#login-password')}).locator('button.primary').click();
  const form=page.locator('form').filter({has:page.locator('#name')});
  await page.locator('#protocol').selectOption('http');
  await page.locator('#name').fill('browser-path');
  await page.locator('#listen').fill('127.0.0.1:'+front);
  await page.locator('#target').fill('127.0.0.1:'+port);
  if(hostVariant){
   await page.locator('#http-host').fill('http://photos.example.test');await form.locator('button.primary').click();
   assert.equal(await page.locator(':focus').getAttribute('id'),'http-host');
   assert.equal(await page.locator('#http-host').getAttribute('aria-invalid'),'true');
   await page.locator('#http-host').fill(businessHost);
   await page.locator('#http-preserve-host').check();await page.locator('#http-forward-headers').selectOption('socket-v1');
  }
  await page.locator('#http-path').fill('/bad/../path');
  await form.locator('button.primary').click();
  assert.equal(await page.locator(':focus').getAttribute('id'),'http-path');
  assert.equal(await page.locator('#http-path').getAttribute('aria-invalid'),'true');
  await page.locator('#http-path').fill('/app');
  const strip=page.locator('#http-path').locator('xpath=following-sibling::label[1]').locator('input');await strip.check();
  async function preview(){
   const response=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');
   await form.locator('button.primary').click();const actual=await response;assert.equal(actual.status(),200,await actual.text());
   const body=actual.request().postDataJSON();assert.equal(body.httpPathPrefix,'/app');assert.equal(body.httpStripPrefix,true);
   if(hostVariant){assert.equal(body.httpHost,businessHost);assert.equal(body.httpPreserveHost,true);assert.equal(body.httpForwardHeaders,'socket-v1');}
   await page.locator('#review').waitFor();
  }
  // Prove both standard ports reach actual API approval without binding host low ports.
  await form.locator('input[type=checkbox]').last().uncheck();
  if(hostVariant){
   await page.locator('#target').fill('127.0.0.1:16679');
   const reply=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');await form.locator('button.primary').click();
   const actual=await reply;assert.notEqual(actual.status(),200);assert.equal((await actual.json()).code,'management_target_denied');
  }
  for(const p of [80,443]){
   await page.locator('#target').fill('127.0.0.1:'+p);await preview();
   await page.locator('#review button').first().click();await page.locator('#review').waitFor({state:'detached'});
  }
  await page.locator('#target').fill('127.0.0.1:'+port);await form.locator('input[type=checkbox]').last().check();
  await preview();
  for(const theme of ['molin','jize','cangqiu','yaolu']){
   await page.locator('#top-theme').selectOption(theme);
   for(const locale of ['zh-Hans','zh-Hant','lzh-Hant','en','fr','eo']){
    await page.locator('#top-locale').selectOption(locale);
    assert.equal(await page.locator('#http-path').inputValue(),'/app');
    if(hostVariant){assert.equal(await page.locator('#http-host').inputValue(),businessHost);assert.equal(await page.locator('#http-forward-headers').inputValue(),'socket-v1');}
    assert.equal(await page.locator('#review').count(),1);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   }
  }
  await page.locator('#top-locale').selectOption('en');
  await page.locator('#review button').first().click();await page.locator('#review').waitFor({state:'detached'});
  assert.equal(await form.locator('button.primary').evaluate(e=>e===document.activeElement),true);
  await preview();
  let holdState=true,executions=0;
  await page.route('**/api/state',async route=>{if(holdState) await route.fulfill({status:503,contentType:'application/json',body:'{"code":"request_failed"}'});else await route.continue();});
  await page.route('**/api/execute',async route=>{executions++;const actual=await route.fetch();assert.equal(actual.status(),200);await route.fulfill({status:503,contentType:'application/json',body:'{"code":"outcome_unknown"}'});});
  await page.locator('#review button.primary').click();
  await page.locator('#review [role=alert]').waitFor();await page.unroute('**/api/execute');
  assert.equal(executions,1,'unknown must not repeat a mutation');
  holdState=false;await page.unroute('**/api/state');
  const readback=hostVariant?page.waitForResponse(r=>r.url().endsWith('/api/state')&&r.status()===200):null;
  await page.getByRole('button',{name:'Read current state',exact:true}).first().click();
  if(hostVariant){
   const data=await(await readback).json();const legacy=data.services.find(s=>s.name==='legacy-host-fixture');assert.ok(legacy,'expected seeded synthetic legacy service');
   for(const key of ['httpHost','httpPreserveHost','httpForwardHeaders','httpPathPrefix','httpStripPrefix']) assert.equal(Object.hasOwn(legacy,key),false,'legacy fixture must actually omit '+key);
  }
  await page.locator('#review').waitFor({state:'detached'});
  const row=page.locator('.services li').filter({hasText:'browser-path'});
  await row.locator('summary').click();
  assert.match(await row.innerText(),/No requests observed/);
  const request=(path,host)=>new Promise((resolve,reject)=>{
   const headers=hostVariant?{Host:host||businessHost.toUpperCase(),'Forwarded':'for=untrusted','X-Forwarded-For':'203.0.113.9','X-Forwarded-Host':businessHost,'X-Forwarded-Proto':'https','X-Real-IP':'198.51.100.2','X-Original-URL':'/api/state','X-Happy-Session':'synthetic-context'}:{};
   const req=http.get({hostname:'127.0.0.1',port:front,path,headers},response=>{let body='';response.setEncoding('utf8');response.on('data',chunk=>body+=chunk);response.on('end',()=>resolve([response.statusCode,body]));});
   req.setTimeout(3000,()=>req.destroy(new Error('owned HTTP fixture timeout')));req.on('error',reject);
  });
  assert.deepEqual(await request('/app/leaf?q=a%2Bb'),[200,'/leaf?q=a%2Bb']);
  assert.deepEqual(await request('/application'),[404,'path_not_matched\n']);
  assert.deepEqual(await request('/app/%2fadmin'),[400,'invalid_proxy_path\n']);
  assert.equal(contacts,1);
  if(hostVariant){
   assert.equal(observed[0].host,businessHost);
   assert.equal(observed[0].headers['x-forwarded-for'],'127.0.0.1');assert.equal(observed[0].headers['x-forwarded-host'],businessHost);assert.equal(observed[0].headers['x-forwarded-proto'],'http');
   for(const name of ['forwarded','x-real-ip','x-original-url']) assert.equal(observed[0].headers[name],undefined);
   assert.equal((await request('/app/photo','unknown.example.test:'+front))[0],421);
   assert.equal((await request('/app/photo','photos.example.test:'+(front+1)))[0],421);
   assert.equal(contacts,1,'forged forwarded Host cannot authorize unknown Host');
   await page.locator('#http-forward-headers').selectOption('strip');
   const pending=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');await form.locator('button.primary').click();
   const actual=await pending;assert.notEqual(actual.status(),200);assert.equal((await actual.json()).code,'http_request_policy_change_requires_restart');
   await page.locator('#http-forward-headers').selectOption('socket-v1');
  }
  fail=true;assert.equal((await request('/app/fail'))[0],502);
  await page.getByRole('button',{name:'Read current state',exact:true}).first().click();
  await row.getByText('No upstream response.',{exact:false}).waitFor();
  fail=false;assert.deepEqual(await request('/app/back'),[200,'/back']);
  await page.getByRole('button',{name:'Read current state',exact:true}).first().click();
  await row.getByText('Upstream response received.',{exact:false}).waitFor();
  if(process.env.HAPPY_BROWSER_EVIDENCE){
   require('node:fs').mkdirSync(process.env.HAPPY_BROWSER_EVIDENCE,{recursive:true});
   assert.equal(await row.locator('.proxy-observations').evaluate(e=>getComputedStyle(e).display),'grid');
   for(const theme of ['molin','jize','cangqiu','yaolu']){
    await page.locator('#top-theme').selectOption(theme);
    await row.scrollIntoViewIfNeeded();await page.screenshot({path:process.env.HAPPY_BROWSER_EVIDENCE+'/'+theme+'.png'});
   }
  }
  await page.setViewportSize({width:390,height:720});
  await row.locator('summary').focus();await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  if(hostVariant){
   const legacy=page.locator('.services li').filter({hasText:'legacy-host-fixture'});
   await legacy.getByRole('button',{name:'Load configuration',exact:true}).click();
   assert.equal(await page.locator('#name').inputValue(),'legacy-host-fixture');
   assert.equal(await page.locator('#http-host').inputValue(),'');assert.equal(await page.locator('#http-preserve-host').isChecked(),false);assert.equal(await page.locator('#http-forward-headers').inputValue(),'strip');assert.equal(await page.locator('#http-path').inputValue(),'');assert.equal(await strip.isChecked(),false);
   const pending=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');await form.locator('button.primary').click();const actual=await pending;assert.equal(actual.status(),200);
   const body=actual.request().postDataJSON();assert.equal(body.name,'legacy-host-fixture');assert.equal(body.httpHost,'');assert.equal(body.httpPreserveHost,false);assert.equal(body.httpForwardHeaders,'strip');assert.equal(body.httpPathPrefix,'');assert.equal(body.httpStripPrefix,false);assert.equal(body.enabled,false);
   await page.locator('#review button').first().click();await page.locator('#review').waitFor({state:'detached'});
  }
  await row.getByRole('button',{name:'Load configuration',exact:true}).click();
  assert.equal(await page.locator('#http-path').inputValue(),'/app');
  if(hostVariant){assert.equal(await page.locator('#http-host').inputValue(),businessHost);assert.equal(await page.locator('#http-forward-headers').inputValue(),'socket-v1');}
  if(process.env.HAPPY_BROWSER_EVIDENCE){
   await page.locator('#http-path').scrollIntoViewIfNeeded();
   await page.waitForFunction(()=>{
    const help=document.querySelector('#http-path-help')?.getBoundingClientRect(),orb=document.querySelector('.orb')?.getBoundingClientRect();
    return help&&orb&&(help.right<=orb.left||help.left>=orb.right||help.bottom<=orb.top||help.top>=orb.bottom);
   });
   await page.screenshot({path:process.env.HAPPY_BROWSER_EVIDENCE+'/narrow.png'});
  }
  await form.locator('input[type=checkbox]').last().uncheck();await preview();
  await page.locator('#review button.primary').click();await page.locator('#review').waitFor({state:'detached'});
  await row.getByText('No active listener observations.',{exact:false}).waitFor();
  await assert.rejects(request('/app/closed'));
  console.log('PASS real UI/API'+(hostVariant?' business Host variant: exact domain/port/path, management target denial, actual preserved Host and socket-only reconstructed headers, forged Host rejection, stop-before-header-change, cross-service legacy omissions cleared before preview and domain reloaded; ':' legacy Host variant: ')+'standard80/443 preview, first-error focus, 24 theme/locale drafts/reviews, cancel focus, unknown committed create reconciliation, actual prefix/query use, rejected paths, passive failure/recovery, narrow keyboard and approved disable; synthetic account only');
 } finally {await browser.close();await new Promise(r=>upstream.close(r));}
})().catch(error=>{console.error(error);process.exitCode=1;});
