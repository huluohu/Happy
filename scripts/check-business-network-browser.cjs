// Optional local real-browser regression. Requires an already installed browser
// and the project-owned synthetic layout-browser-fixture on loopback16679.
const assert = require('node:assert/strict');
const { chromium } = require(process.env.HAPPY_PLAYWRIGHT_MODULE || 'playwright');
(async () => {
  const browser = await chromium.launch({headless:true, args:['--no-proxy-server'],
    ...(process.env.HAPPY_CHROMIUM_PATH ? {executablePath:process.env.HAPPY_CHROMIUM_PATH}: {})});
  try {
    const page=await browser.newPage({viewport:{width:1440,height:1000}});
    await page.goto('http://127.0.0.1:16679',{waitUntil:'domcontentloaded'});
    await page.locator('#login-username').fill('fixture-owner');
    await page.locator('#login-password').fill('synthetic browser owner fixture');
    await page.locator('form').filter({has:page.locator('#login-password')}).locator('button.primary').click();
    const form=page.locator('form').filter({has:page.locator('#name')});
    await page.locator('#network-mode').waitFor();
    assert.equal(await page.locator('#network-mode').inputValue(),'false');
    await page.locator('#network-mode').selectOption('true');
    await page.locator('#name').fill('private-browser');
    await page.locator('#listen').fill('10.77.0.2:18080');
    await page.locator('#target').fill('10.77.0.3:19090');
    await form.locator('input[type=checkbox]').last().uncheck(); // no host private socket
    await form.locator('button.primary').click();
    assert.equal(await page.locator(':focus').getAttribute('id'),'network-sources');
    await page.locator('#network-sources').fill('10.77.0.4/32');
    await page.locator('#network-target').fill('10.77.0.0/24');
    const response=page.waitForResponse(r=>r.url().endsWith('/api/preview')&&r.request().method()==='POST');
    await form.locator('button.primary').click();
    const actual=await response;assert.equal(actual.status(),200);
    assert.deepEqual(actual.request().postDataJSON().network,{mode:'private-v1',sourceCIDRs:['10.77.0.4/32'],targetCIDR:'10.77.0.0/24'});
    await page.locator('#review').waitFor();
    assert.match(await page.locator('#review').innerText(),/10\.77\.0\.4\/32/);
    for(const theme of ['molin','jize','cangqiu','yaolu']){
      await page.locator('#top-theme').selectOption(theme);
      for(const locale of ['zh-Hans','zh-Hant','lzh-Hant','en','fr','eo']){
        await page.locator('#top-locale').selectOption(locale);
        assert.equal(await page.locator('#network-sources').inputValue(),'10.77.0.4/32');
        assert.equal(await page.locator('#review').count(),1);
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
      }
      if(process.env.HAPPY_BROWSER_EVIDENCE){
        await page.locator('#network-mode').scrollIntoViewIfNeeded();
        await page.screenshot({path:process.env.HAPPY_BROWSER_EVIDENCE+'/'+theme+'.png',fullPage:true});
      }
    }
    await page.locator('#review button').first().click();
    await page.locator('#review').waitFor({state:'detached'});
    assert.equal(await form.locator('button.primary').evaluate(e=>e===document.activeElement),true,'cancel restores launch focus');
    await form.locator('button.primary').click();await page.locator('#review').waitFor();
    await page.locator('#network-sources').fill('10.77.0.5/32');
    await page.locator('#review').waitFor({state:'detached'});
    await page.locator('#listen').fill('0.0.0.0:18080');await form.locator('button.primary').click();
    assert.equal(await page.locator(':focus').getAttribute('id'),'listen');
    assert.equal(await page.locator('#network-sources').getAttribute('aria-invalid'),'false');
    await page.locator('#listen').fill('10.77.0.2:18080');await page.locator('#target').fill('10.78.0.3:19090');await form.locator('button.primary').click();
    assert.equal(await page.locator(':focus').getAttribute('id'),'network-target');
    assert.equal(await page.locator('#network-sources').getAttribute('aria-invalid'),'false');
    await page.locator('#target').fill('10.77.0.3:19090');await page.locator('#protocol').selectOption('http');
    await page.locator('#network-authority').fill('127.0.0.1:16666');await form.locator('button.primary').click();
    assert.equal(await page.locator(':focus').getAttribute('id'),'network-authority');
    await page.locator('#protocol').selectOption('tcp');
    await page.setViewportSize({width:390,height:720});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    await page.locator('#network-mode').focus();await page.keyboard.press('Tab');
    assert.equal(await page.locator(':focus').getAttribute('id'),'network-sources');
    // macOS native menu selection is OS-owned and cannot be asserted through
    // this headless shell (recorded timeout). Do not call this popup validation.
    await page.locator('#network-mode').selectOption('false');
    assert.equal(await page.locator('#network-mode').inputValue(),'false');
    assert.equal(await page.locator('#network-sources').count(),0);
    console.log('PASS: real form/default/field-specific validation/exact preview, four themes × six locales, cancel focus, edit invalidation, narrow layout and keyboard Tab order; native OS popup selection remains manual/unverified');
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
