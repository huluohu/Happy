// Existing synthetic fixture identity only; no account creation or real secrets.
const assert=require('node:assert/strict');
const http=require('node:http');
const {chromium}=require(process.env.HAPPY_PLAYWRIGHT_MODULE||'playwright');
const listen=s=>new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',()=>resolve(s.address().port));});
(async()=>{
 const upstream=http.createServer((req,res)=>res.end('upstream:'+req.url));
 const target=await listen(upstream);const reserved=http.createServer();const port=await listen(reserved);await new Promise(r=>reserved.close(r));
 const browser=await chromium.launch({headless:true,args:['--no-proxy-server'],...(process.env.HAPPY_CHROMIUM_PATH?{executablePath:process.env.HAPPY_CHROMIUM_PATH}:{})});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  await page.goto('http://127.0.0.1:16679');
  await page.locator('#login-username').fill('fixture-owner');await page.locator('#login-password').fill('synthetic browser owner fixture');
  await page.locator('form').filter({has:page.locator('#login-password')}).locator('button.primary').click();
  await page.locator('#top-locale').selectOption('en');
  const form=page.locator('form').filter({has:page.locator('#name')});
  const row=name=>page.locator('.services li').filter({hasText:name});
  const check= form.locator('input[type=checkbox]').last();
  const preview=async(expected=200)=>{
   const pending=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');
   await form.locator('button.primary').click();const response=await pending;assert.equal(response.status(),expected,await response.text());return response;
  };
  const apply=async()=>{await preview();await page.locator('#review button.primary').click();await page.locator('#review').waitFor({state:'detached'});};
  const request=(host,path)=>new Promise((resolve,reject)=>{const req=http.get({hostname:'127.0.0.1',port,path,headers:{Host:host}},res=>{let body='';res.on('data',v=>body+=v);res.on('end',()=>resolve([res.statusCode,body]));});req.setTimeout(2000,()=>req.destroy(new Error('owned fixture timeout')));req.on('error',reject);});
  const hostA='a.example.test:'+port,hostB='b.example.test:'+port;
  await page.locator('#protocol').selectOption('http');await page.locator('#name').fill('shared-alpha');await page.locator('#listen').fill('127.0.0.1:'+port);await page.locator('#target').fill('127.0.0.1:'+target);await page.locator('#http-host').fill(hostA);
  await apply();assert.equal(await page.locator('#name').getAttribute('readonly'),'');
  assert.deepEqual(await request(hostA,'/one'),[200,'upstream:/one']);
  await row('shared-alpha').getByRole('button',{name:'Copy as new',exact:true}).click();
  assert.equal(await page.locator('#name').inputValue(),'');assert.equal(await page.locator('#name').getAttribute('readonly'),null);assert.equal(await check.isChecked(),false);assert.equal(await page.locator('#http-host').inputValue(),hostA);
  await page.locator('#name').fill('shared-beta');
  const conflict=await preview(400);assert.equal((await conflict.json()).code,'http_rule_conflict');
  assert.deepEqual(await request(hostA,'/one'),[200,'upstream:/one']);
  await page.locator('#http-host').fill(hostB);await page.locator('#http-path').fill('/app');await page.locator('#http-path').locator('xpath=following-sibling::label[1]').locator('input').check();await check.check();
  await preview();
  for(const theme of ['molin','jize','cangqiu','yaolu']){await page.locator('#top-theme').selectOption(theme);for(const locale of ['zh-Hans','zh-Hant','lzh-Hant','en','fr','eo']){await page.locator('#top-locale').selectOption(locale);assert.equal(await page.locator('#http-host').inputValue(),hostB);assert.equal(await page.locator('#review').count(),1);assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);}}
  await page.locator('#top-locale').selectOption('en');await page.locator('#review button').first().click();await page.locator('#review').waitFor({state:'detached'});assert.equal(await form.locator('button.primary').evaluate(e=>e===document.activeElement),true);
  await preview();let executions=0;let hold=true;
  await page.route('**/api/state',async route=>hold?route.fulfill({status:503,contentType:'application/json',body:'{"code":"request_failed"}'}):route.continue());
  await page.route('**/api/execute',async route=>{executions++;const actual=await route.fetch();assert.equal(actual.status(),200);await route.fulfill({status:503,contentType:'application/json',body:'{"code":"outcome_unknown"}'});});
  await page.locator('#review button.primary').click();await page.locator('#review [role=alert]').waitFor();assert.equal(await page.locator('#name').isDisabled(),true);assert.equal(await page.getByRole('button',{name:'New service',exact:true}).isDisabled(),true);assert.equal(executions,1);
  await page.unroute('**/api/execute');hold=false;await page.unroute('**/api/state');await page.getByRole('button',{name:'Read current state',exact:true}).first().click();await page.locator('#review').waitFor({state:'detached'});
  assert.equal(await page.locator('#name').getAttribute('readonly'),'','reconciled saved identity must be fixed');
  assert.deepEqual(await request(hostA,'/one'),[200,'upstream:/one']);assert.deepEqual(await request(hostB,'/app/two'),[200,'upstream:/two']);assert.equal((await request('unknown.example.test:'+port,'/app/two'))[0],421);
  if(process.env.HAPPY_BROWSER_EVIDENCE){require('node:fs').mkdirSync(process.env.HAPPY_BROWSER_EVIDENCE,{recursive:true});await row('shared-alpha').scrollIntoViewIfNeeded();await page.screenshot({path:process.env.HAPPY_BROWSER_EVIDENCE+'/shared-http-desktop.png'});}
  await row('shared-alpha').getByRole('button',{name:'Load configuration',exact:true}).click();assert.equal(await page.locator('#http-host').inputValue(),hostA);assert.equal(await page.locator('#http-path').inputValue(),'');assert.equal(await page.locator('#name').getAttribute('readonly'),'');
  await check.uncheck();await apply();assert.equal((await request(hostA,'/one'))[0],503);assert.equal((await request(hostB,'/app/two'))[0],200);
  await row('shared-beta').getByRole('button',{name:'Load configuration',exact:true}).click();assert.equal(await page.locator('#http-path').inputValue(),'/app');assert.equal(await page.locator('#http-host').inputValue(),hostB);
  await page.setViewportSize({width:390,height:720});await page.locator('#http-host').focus();assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await page.getByRole('button',{name:'New service',exact:true}).click();assert.equal(await page.locator('#name').inputValue(),'');assert.equal(await page.locator('#protocol').inputValue(),'tcp');assert.equal(await page.locator(':focus').getAttribute('id'),'name');
  await row('shared-beta').getByRole('button',{name:'Load configuration',exact:true}).click();await check.uncheck();await apply();
  console.log('PASS shared HTTP: actual create/copy/conflict, independent approval/stop, two Hosts one socket, cross-edit reset, unknown no replay, cancel focus, 24 theme/locales and narrow keyboard.');
 }finally{await browser.close();await new Promise(r=>upstream.close(r));}
})().catch(e=>{console.error(e);process.exitCode=1});
