#!/usr/bin/env node
'use strict';
// Real embedded HTML, CSP and headers; synthetic HTTP form receiver only.
// No target, session or CSRF-consumption success is manufactured by this driver.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');
const net = require('node:net');
const {spawn, spawnSync, execFileSync} = require('node:child_process');
const ROOT = path.resolve(__dirname, '..');
const {fixtureGoEnvironment} = require('./fixture-go-environment.cjs');
const {go: GO, env: goEnv} = fixtureGoEnvironment(ROOT);
const NATIVE_TMP = '/var/folders/d0/sy5xx9_d1xd17_wr1077jslm0000gn/T/';
const PLAYWRIGHT = '/Users/guxiaolong/Library/Python/3.9/lib/python/site-packages/playwright/driver/package';
const CHROMIUM = '/Users/guxiaolong/Library/Caches/ms-playwright/chromium_headless_shell-1208/chrome-headless-shell-mac-arm64/chrome-headless-shell';
const BINARY = 'bin/visitor-return-browser.test';
const MANIFEST = 'bin/visitor-return-browser.manifest.json';
const OWNED = ['internal/core/visitor_return_browser_fixture_test.go', 'scripts/check-visitor-return-browser.cjs'];
const CLASS = 'actual-renderer/synthetic-http-receiver; no authentication or target continuation';
const LOCALES = ['zh-Hans', 'zh-Hant', 'lzh-Hant', 'en', 'fr', 'eo'];
const THEMES = ['molin', 'jize', 'cangqiu', 'yaolu'];
const FLAGS = new Set(['--build', '--smoke', '--red', '--matrix', '--journeys', '--preparation', '--no-interception']);
const options = {};
for (let i = 2; i < process.argv.length; i++) {
  const arg = process.argv[i];
  if (FLAGS.has(arg)) options[arg.slice(2)] = true;
  else if (arg === '--source' || arg === '--out' || arg === '--case') options[arg.slice(2)] = process.argv[++i];
  else throw Error('Unknown argument: ' + arg);
}
assert.match(options.source || '', /^[a-f0-9]{40}$/, 'Use --source with an exact frozen commit');
assert.ok(options.build || options.smoke || options.red || options.matrix || options.journeys, 'Choose a build or verification mode');
assert.ok(!options.preparation || !(options.matrix || options.journeys), 'Preparation cannot run the final matrix or journeys');
assert.ok(!options['no-interception'] || (options.journeys && options.case === 'drop-response-script-and-wire-observation'), 'No-interception is restricted to the owned response-loss diagnostic');
const SOURCE = options.source;
const OUT = path.resolve(ROOT, options.out || 'qa-reports/visitor-return/' + SOURCE);
assert.ok(OUT.startsWith(path.join(ROOT, 'qa-reports/visitor-return', SOURCE) + path.sep) || OUT === path.join(ROOT, 'qa-reports/visitor-return', SOURCE), 'Evidence must remain under the frozen source output directory');
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const fileHash = file => hash(fs.readFileSync(path.join(ROOT, file)));
const git = args => execFileSync('git', args, {cwd: ROOT, encoding: 'utf8'}).trimEnd();
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const username = 'synthetic-visitor';
const password = 'synthetic-only-not-a-real-password';
const safe = value => String(value).replaceAll(password, '[synthetic-password]').replaceAll(username, '[synthetic-username]');
const report = {
  source: SOURCE, started: new Date().toISOString(), preparation: !!options.preparation,
  fixtureClass: CLASS, productAuthentication: false, semanticEndToEnd: false,
  sourceIdentity: null, cases: [], cleanup: [], qualifications: [
    {name: 'exactly-one-wire-POST-after-response-loss', status: 'not-qualified', reason: 'Initial headless HTTP JS and no-JS runs produced two receiver POSTs for one browser document request after an empty response. Later observations distinguish wire count from script-initiated resubmission; no authentication success is inferred.'},
    {name: 'strict-business-https-browser', status: 'not-run', reason: 'No supplied trusted business origin/certificate/browser profile. Installed isolated headless Chromium is available, but no authorized trusted business domain configuration is provided. No trust writes, certificate-ignore switches, TLS error bypass, or external probe attempted.'},
    ...['native select popup', 'AX/screen reader', 'IME', 'password manager', 'true browser 200% zoom', 'BFCache eligibility'].map(name => ({name, status: 'not-qualified', reason: 'Headless DOM/layout/history evidence is not this qualification.'})),
    ...['successful authentication and target GET', 'signed/repeated-key query exact-byte continuation', 'invalid/oversized query refusal with no query-stripped target GET', 'session and intent expiry/consumption', 'duplicate POST rejection by product CSRF', 'multi-tab session/target isolation'].map(name => ({name, status: 'not-run', reason: 'Requires real product runtime over trusted business HTTPS. Synthetic receiver has no target/session state. Task5 actual-TLS evidence must be reported separately.'})),
  ],
};
let fixture, browser, origin, sequence = 0, scenarioSequence = 0, phase = 'identity';
const pending = new Map();
const pageEvidence = new WeakMap();
function requestIdentity(page, request) {
  const evidence = pageEvidence.get(page);
  if (!evidence.requests.has(request)) evidence.requests.set(request, evidence.pageId + '-request-' + (evidence.requests.size + 1));
  return {pageId: evidence.pageId, requestId: evidence.requests.get(request)};
}
function recordNavigationResult(page, response, action, item) {
  item.observations.push({observationType: 'navigation-result', source: 'playwright-navigation-return',
    action, pageId: pageEvidence.get(page).pageId, responseReturned: response !== null,
    ...(response ? requestIdentity(page, response.request()) : {}),
    actualStatus: response ? response.status() : null, headers: response ? response.headers() : null,
    url: safe(page.url()), interpretation: response ? 'Actual navigation response returned by Playwright' : 'navigation API returned null; no response status inferred; BFCache not established'});
}
function assertDocumentEvidence(item) {
  const responses = item.observations.filter(o => o.observationType === 'document-response');
  const failures = item.observations.filter(o => o.observationType === 'document-request-failed');
  assert.ok(responses.length > 0, 'Each case must retain actual browser document responses');
  for (const response of responses) {
    assert.equal(response.source, 'playwright-response-event');
    assert.ok(Number.isInteger(response.actualStatus) && response.actualStatus >= 100);
    assert.ok(response.headers && response.pageId && response.requestId);
    assert.ok(item.requests.some(r => r.pageId === response.pageId && r.requestId === response.requestId && r.method === response.method && r.url === response.url), 'Response belongs to the same case/page/request');
  }
  for (const request of item.requests.filter(r => r.type === 'document' && r.isNavigationRequest)) {
    assert.ok([...responses, ...failures].some(o => o.pageId === request.pageId && o.requestId === request.requestId), 'Document request needs actual response or explicit failure evidence');
  }
  for (const failure of failures) {
    assert.equal(failure.actualStatus, null); assert.equal(failure.headers, null); assert.ok(failure.errorText);
  }
}

function identity() {
  assert.equal(git(['rev-parse', 'HEAD']), SOURCE, 'HEAD must equal the frozen source');
  const status = git(['status', '--porcelain=v1', '--untracked-files=all']);
  const changes = status ? status.split('\n').map(line => line.slice(3)) : [];
  for (const file of changes) {
    const allowed = file.startsWith('qa-reports/visitor-return/') || (options.preparation && OWNED.includes(file));
    assert.ok(allowed, 'Unapproved dirty input: ' + file);
  }
  // Hash every tracked input, not only the UI, to bind binary dependencies and
  // embedded assets too. The two test files are added during the staged build.
  const files = [...new Set([...git(['ls-files', '-z']).split('\0').filter(Boolean), ...OWNED])]
    .filter(file => !file.startsWith('qa-reports/visitor-return/')).sort();
  const inputs = Object.fromEntries(files.map(file => [file, fileHash(file)]));
  return {source: SOURCE, tree: git(['rev-parse', 'HEAD^{tree}']), status, inputs,
    inputsSHA256: hash(JSON.stringify(inputs)), fixtureSHA256: fileHash(OWNED[0]), driverSHA256: fileHash(OWNED[1])};
}
function build() {
  phase = 'build';
  const before = identity();
  const stat = fs.statSync(NATIVE_TMP);
  assert.equal(stat.uid, 501); assert.equal(stat.mode & 0o777, 0o700);
  fs.mkdirSync(path.join(ROOT, 'bin'), {recursive: true});
  const env = {...goEnv, TMPDIR: NATIVE_TMP};
  delete env.GOTMPDIR;
  const command = ['scripts/go.sh', 'test', '-tags=visitor_return_browser', '-c', '-o', BINARY, './internal/core'];
  const start = new Date().toISOString();
  const result = spawnSync('sh', command, {cwd: ROOT, env, encoding: 'utf8', timeout: 240000, maxBuffer: 16 * 1024 * 1024});
  fs.writeFileSync(path.join(OUT, 'compile.log'), (result.stdout || '') + (result.stderr || '') + '\nexit=' + result.status + '\n');
  assert.equal(result.status, 0, 'Fixture compilation failed: ' + (result.stderr || result.error || ''));
  const after = identity();
  assert.equal(after.inputsSHA256, before.inputsSHA256, 'Build inputs changed during compilation');
  const manifest = {...after, schema: 1, compiledAt: start, command: ['sh', ...command],
    compileExit: result.status, binary: BINARY, binarySHA256: fileHash(BINARY),
    goVersion: execFileSync(GO, ['version'], {env, encoding: 'utf8'}).trim(),
    nodeVersion: process.version, environment: {GOPROXY: env.GOPROXY, GOMODCACHE: env.GOMODCACHE,
      GOCACHE: env.GOCACHE, TMPDIR: env.TMPDIR, GOTMPDIR: 'unset'}};
  fs.writeFileSync(path.join(ROOT, MANIFEST), JSON.stringify(manifest, null, 2) + '\n');
  fs.writeFileSync(path.join(OUT, 'build-manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  report.build = {command: manifest.command, exit: 0, binarySHA256: manifest.binarySHA256};
  console.log('BUILD PASS ' + manifest.binarySHA256);
}
function verifyManifest() {
  const current = identity();
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, MANIFEST), 'utf8'));
  assert.equal(manifest.source, SOURCE);
  assert.equal(manifest.tree, current.tree);
  assert.deepEqual(manifest.inputs, current.inputs, 'Current inputs differ from the compiled manifest');
  assert.equal(manifest.inputsSHA256, current.inputsSHA256);
  assert.equal(manifest.binarySHA256, fileHash(BINARY), 'Binary differs from the compiled manifest');
  report.sourceIdentity = {source: SOURCE, tree: current.tree, inputsSHA256: current.inputsSHA256,
    fixtureSHA256: current.fixtureSHA256, driverSHA256: current.driverSHA256,
    binarySHA256: manifest.binarySHA256, initialStatus: current.status};
  return manifest;
}
function command(op, args = {}) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => {pending.delete(id); reject(Error('Fixture command timeout: ' + op));}, 8000);
    pending.set(id, message => {clearTimeout(timer); message.error ? reject(Error(message.error)) : resolve(message);});
    fixture.stdin.write(JSON.stringify({id, op, ...args}) + '\n');
  });
}
async function start() {
  const manifest = verifyManifest();
  phase = 'start fixture';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Error('Fixture startup timeout')), 10000);
    fixture = spawn(path.join(ROOT, BINARY), ['-test.run=^TestVisitorReturnBrowserFixture$', '-test.timeout=10m'],
      {cwd: ROOT, env: {...process.env, HAPPY_VISITOR_RETURN_BROWSER: '1'}, stdio: ['pipe', 'pipe', 'pipe']});
    fixture.once('error', reject);
    fixture.once('exit', code => {if (!origin) {clearTimeout(timer); reject(Error('Fixture exited before ready: ' + code));}});
    readline.createInterface({input: fixture.stdout}).on('line', line => {
      fs.appendFileSync(path.join(OUT, 'fixture.log'), safe(line) + '\n');
      if (!line.startsWith('{')) return;
      try {
        const message = JSON.parse(line);
        if (message.ready) {
          assert.equal(message.fixtureClass, CLASS);
          assert.equal(message.productAuthentication, false);
          assert.equal(message.targetContinuation, false);
          assert.match(message.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
          for (const [file, digest] of Object.entries(message.embeddedSHA256)) assert.equal(digest, manifest.inputs[file], 'Embedded resource differs: ' + file);
          origin = message.origin; report.fixture = message; clearTimeout(timer); resolve();
        } else if (pending.has(message.id)) {
          pending.get(message.id)(message); pending.delete(message.id);
        }
      } catch (error) {clearTimeout(timer); reject(error);}
    });
    fixture.stderr.on('data', data => fs.appendFileSync(path.join(OUT, 'fixture.stderr.log'), safe(data)));
  });
  const {chromium} = require(PLAYWRIGHT);
  browser = await chromium.launch({headless: true, executablePath: CHROMIUM, args: ['--no-proxy-server']});
  report.browser = {version: browser.version(), executable: CHROMIUM, executableSHA256: hash(fs.readFileSync(CHROMIUM)),
    headless: true, ignoreHTTPSErrors: false, launchArgs: ['--no-proxy-server'], profile: 'new isolated context only'};
}
async function configure(kind = 'login', extra = {}) {
  const scenario = 'c' + (++scenarioSequence);
  return {...await command('configure', {scenario, kind, state: 'ready', postKind: 'credentials', ...extra}), scenario};
}
const fixtureURL = (s, locale = 'en', theme = 'jize', entry = false) => origin + (entry ? s.entryPath : s.loginPath) + '?' + new URLSearchParams({lang: locale, theme, ...(s.ri ? {ri: s.ri} : {})});
async function until(fn, label) {
  for (let i = 0; i < 120; i++) {if (await fn()) return; await sleep(25);}
  throw Error('Timed out: ' + label);
}
async function stats(s) {return command('stats', {scenario: s.scenario});}
async function render(s, kind, postKind) {return command('render', {scenario: s.scenario, kind, ...(postKind ? {postKind} : {})});}
const messages = JSON.parse(fs.readFileSync(path.join(ROOT, 'internal/core/business_auth_ui/messages.json'), 'utf8'));
const canonical = JSON.parse(fs.readFileSync(path.join(ROOT, 'web/src/themes.json'), 'utf8'));
const titleKey = kind => ({'return-unavailable': 'returnUnavailableTitle', 'session-expired': 'sessionExpiredTitle'}[kind] || kind + 'Title');
const statusFor = kind => ({login: 200, session: 200, required: 401, credentials: 401, forbidden: 403, busy: 503, locked: 503, 'return-unavailable': 410, 'session-expired': 401}[kind]);

async function pageState(page) {
  return page.evaluate(() => ({url: location.href, kind: document.documentElement.dataset.kind,
    locale: document.documentElement.lang, theme: document.documentElement.dataset.theme, title: document.title,
    heading: document.querySelector('h1')?.textContent, focus: document.activeElement?.id || document.activeElement?.tagName,
    overflow: document.documentElement.scrollWidth > innerWidth,
    forms: [...document.forms].map(form => ({id: form.id, method: form.method, action: form.action,
      fields: [...form.elements].filter(e => e.name).map(e => ({name: e.name, type: e.type, nonempty: e.value !== ''}))})),
    cspViolations: window.__visitorCSP || 0}));
}
async function inspect(page, response, kind, locale, theme, item) {
  assert.ok(response, 'Expected a real document response');
  const headers = response.headers();
  // Native autofocus is applied during rendering, after DOMContentLoaded.
  // Wait for the observable focus contract rather than sampling too early.
  if (!['login', 'session'].includes(kind)) await until(async () => page.evaluate(() => document.activeElement?.id === 'auth-heading'), 'rendered error heading focus');
  const state = await pageState(page);
  item.observations.push({observationType: 'rendered-document', source: 'playwright-navigation-return', ...requestIdentity(page, response.request()), actualStatus: response.status(), expectedStatus: statusFor(kind), headers, ...state});
  assert.equal(response.status(), statusFor(kind));
  assert.equal(state.kind, kind); assert.equal(state.locale, locale); assert.equal(state.theme, theme);
  assert.equal(headers['cache-control'], 'no-store');
  assert.equal(headers['content-language'], locale);
  assert.equal(headers['referrer-policy'], ['login', 'session'].includes(kind) ? 'strict-origin' : 'no-referrer');
  assert.ok(headers['content-security-policy'].includes("default-src 'none'"));
  assert.ok(!headers['content-security-policy'].includes('unsafe-'));
  assert.ok(headers.vary?.toLowerCase().includes('cookie'));
  assert.ok(messages[locale][titleKey(kind)], 'Localized title must exist for ' + kind);
  assert.equal(state.title, messages[locale][titleKey(kind)] + ' · Happy');
  assert.equal(state.heading, messages[locale][titleKey(kind)]);
  assert.equal(state.overflow, false); assert.equal(state.cspViolations, 0);
  assert.ok(!state.url.includes(password));
  if (!['login', 'session'].includes(kind)) {
    assert.equal(state.forms.filter(form => form.method === 'post').length, 0);
    assert.equal(state.focus, 'auth-heading');
  }
  return state;
}
async function assertReturnForms(page, s, kind) {
  const result = await page.evaluate(() => [...document.forms].map(f => ({id: f.id, method: f.method,
    action: f.action, ri: [...f.querySelectorAll('[name=ri]')].map(e => e.value),
    csrf: [...f.querySelectorAll('[name=csrf]')].map(e => e.value)})));
  const posts = result.filter(f => f.method === 'post');
  assert.equal(posts.length, kind === 'session' ? 2 : 1, 'Session must expose independent continue and logout forms');
  for (const form of posts) {
    const url = new URL(form.action);
    assert.equal(url.origin, origin);
    assert.deepEqual([...url.searchParams.keys()].sort(), ['lang', 'theme']);
    assert.deepEqual(form.ri, [s.ri], 'POST must carry the validated ri only in its hidden field');
    assert.equal(form.csrf.length, 1); assert.match(form.csrf[0], /^[a-f0-9]{48}$/);
  }
  if (kind === 'session') {
    assert.equal(new Set(posts.flatMap(f => f.csrf)).size, 2, 'Separate challenge inputs');
    assert.ok(posts.some(f => f.id === 'continue-form' && new URL(f.action).pathname.endsWith('/login')));
    assert.ok(posts.some(f => f.id === 'auth-form' && new URL(f.action).pathname.endsWith('/logout')));
  }
  assert.deepEqual(result.find(f => f.id === 'auth-preferences').ri, [s.ri], 'Preference GET must preserve ri');
}
function checkReceipt(receipt, purpose) {
  assert.equal(receipt.Method, 'POST'); assert.equal(receipt.Origin, origin);
  assert.equal(receipt.Referer, origin + '/');
  assert.equal(receipt.ContentType, 'application/x-www-form-urlencoded');
  assert.equal(receipt.CSRFMatches, true); assert.equal(receipt.RIMatches, true);
  assert.equal(receipt.ExpectedFields, true); assert.equal(receipt.Purpose, purpose);
  assert.equal(receipt.UsernamePresent, purpose === 'login');
  assert.equal(receipt.PasswordPresent, purpose === 'login');
}
async function submit(page, selector) {
  const response = page.waitForNavigation({waitUntil: 'domcontentloaded'});
  await page.locator(selector).press('Enter');
  return response;
}
async function runCase(name, javaScriptEnabled, fn, extra = {}) {
  if (options.case && !name.includes(options.case)) return;
  phase = name;
  const item = {name, javaScriptEnabled, networkInterception: !options['no-interception'], fixtureClass: CLASS, assertions: [], observations: [], requests: [], ...extra};
  report.cases.push(item);
  const context = await browser.newContext({javaScriptEnabled, viewport: {width: 390, height: 844}, serviceWorkers: 'block', ignoreHTTPSErrors: false});
  const pages = [];
  const errors = [];
  if (!options['no-interception']) await context.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    errors.push('Unexpected destination blocked: ' + safe(route.request().url())); return route.abort();
  });
  context.on('page', page => {
    pages.push(page); page.setDefaultTimeout(5000);
    pageEvidence.set(page, {pageId: 'page-' + pages.length, requests: new Map()});
    page.on('pageerror', error => errors.push(safe(error.message)));
    page.on('request', request => {
      item.requests.push({...requestIdentity(page, request), observedAt: new Date().toISOString(), method: request.method(), type: request.resourceType(), isNavigationRequest: request.isNavigationRequest(), postDataSHA256: request.method() === 'POST' ? hash(request.postData() || '') : null, url: safe(request.url())});
      if (request.url().includes(password) || request.url().includes(username)) errors.push('Credentials leaked into URL');
    });
    page.on('response', response => {
      const request = response.request();
      if (request.resourceType() !== 'document' || !request.isNavigationRequest()) return;
      item.observations.push({observationType: 'document-response', source: 'playwright-response-event',
        ...requestIdentity(page, request), observedAt: new Date().toISOString(), method: request.method(),
        url: safe(response.url()), actualStatus: response.status(), headers: response.headers()});
    });
    page.on('requestfailed', request => {
      if (request.resourceType() !== 'document' || !request.isNavigationRequest()) return;
      item.observations.push({observationType: 'document-request-failed', source: 'playwright-requestfailed-event',
        ...requestIdentity(page, request), observedAt: new Date().toISOString(), method: request.method(),
        url: safe(request.url()), actualStatus: null, headers: null, errorText: request.failure()?.errorText || 'No failure text supplied'});
    });
  });
  if (javaScriptEnabled) await context.addInitScript(() => document.addEventListener('securitypolicyviolation', () => {window.__visitorCSP = (window.__visitorCSP || 0) + 1;}));
  const page = await context.newPage();
  if (name === 'drop-response-script-and-wire-observation') {
    item.protocolRequests = []; item.protocolFailures = [];
    const protocol = await context.newCDPSession(page);
    await protocol.send('Network.enable');
    protocol.on('Network.requestWillBeSent', event => {
      if (event.request.method === 'POST') item.protocolRequests.push({observedAt: new Date().toISOString(), wallTime: event.wallTime, requestId: event.requestId, loaderId: event.loaderId, type: event.type, method: event.request.method, initiatorType: event.initiator.type, initiatorFrames: event.initiator.stack?.callFrames.map(frame => ({functionName: frame.functionName, url: frame.url, lineNumber: frame.lineNumber})), bodySHA256: hash(event.request.postData || '')});
    });
    protocol.on('Network.loadingFailed', event => item.protocolFailures.push({observedAt: new Date().toISOString(), requestId: event.requestId, errorText: event.errorText, canceled: !!event.canceled}));
  }
  try {
    await fn({page, context, item});
    assertDocumentEvidence(item);
    assert.deepEqual(errors, [], 'No script errors or nonlocal requests');
    item.status = item.limitation ? 'limited' : 'pass';
  } catch (error) {
    item.status = 'fail'; item.error = safe(error.stack || error);
    if (options.red) item.expectedPreparationFailure = error.code === 'ERR_ASSERTION' && !!item.expectedFailure && error.message.includes(item.expectedFailure);
  } finally {
    try {
      item.finalDOM = await pageState(page);
      for (const input of await page.locator('input[type=password], #auth-username').all()) await input.fill('');
      item.screenshot = path.relative(ROOT, path.join(OUT, name + (javaScriptEnabled ? '-js' : '-nojs') + '.png'));
      await page.screenshot({path: path.join(ROOT, item.screenshot), fullPage: true});
    } catch (error) {item.screenshotError = safe(error.message);}
    item.browserErrors = errors;
    await context.close();
  }
  console.log(item.status.toUpperCase() + ' ' + name + ' ' + (javaScriptEnabled ? 'JS' : 'noJS'));
}

async function smoke() {
  for (const js of [true, false]) await runCase('baseline-native-form-smoke', js, async ({page, item}) => {
    const s = await configure('login', {state: 'none'});
    let response = await page.goto(fixtureURL(s));
    await inspect(page, response, 'login', 'en', 'jize', item);
    await page.locator('#auth-submit').press('Enter');
    assert.equal((await stats(s)).posts, 0);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'auth-username');
    await page.locator('#auth-username').fill(username);
    await page.locator('#auth-username').press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'auth-password');
    await page.locator('#auth-submit').press('Enter');
    assert.equal((await stats(s)).posts, 0);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'auth-password');
    await page.locator('#auth-password').fill(password);
    response = await submit(page, '#auth-password');
    await inspect(page, response, 'credentials', 'en', 'jize', item);
    const observed = await stats(s); item.receiver = observed;
    assert.equal(observed.posts, 1); checkReceipt(observed.receipts[0], 'login');
    assert.equal(observed.receipts[0].ResponseStatus, 401);
    item.assertions.push('Native required/Tab/Enter, exact loopback Origin and origin-only Referer, unchanged renderer 401 and error focus');
  });
}
async function red() {
  // Supported by the frozen renderer: it already receives a validated Return.
  // Removing hidden ri or rewriting the retry link must fail these assertions.
  await runCase('red-js-retry-keeps-ri', true, async ({page, item}) => {
    const s = await configure('required');
    const response = await page.goto(fixtureURL(s, 'en', 'jize', true));
    item.actualStatus = response.status(); item.observations.push(await pageState(page));
    assert.equal(response.status(), 401);
    assert.equal(new URL(await page.locator('#auth-retry').getAttribute('href'), origin).searchParams.get('ri'), s.ri, 'JS retry must retain the renderer-validated ri');
  }, {expectedFailure: 'JS retry must retain the renderer-validated ri'});
  await runCase('red-login-hidden-ri', false, async ({page, item}) => {
    const s = await configure('login');
    const response = await page.goto(fixtureURL(s)); item.actualStatus = response.status();
    assert.equal(response.status(), 200);
    assert.deepEqual(await page.locator('#auth-form [name=ri]').evaluateAll(nodes => nodes.map(n => n.value)), [s.ri], 'Login POST must include the renderer-validated hidden ri');
  }, {expectedFailure: 'Login POST must include the renderer-validated hidden ri'});
  await runCase('red-session-continue-form', false, async ({page, item}) => {
    const s = await configure('session');
    const response = await page.goto(fixtureURL(s)); item.actualStatus = response.status();
    assert.equal(response.status(), 200);
    assert.equal(await page.locator('#continue-form').count(), 1, 'Ready session must expose native continue POST');
  }, {expectedFailure: 'Ready session must expose native continue POST'});
}
async function matrixFlow(page, item, locale, theme, javaScriptEnabled) {
  const s = await configure('required');
  let response = await page.goto(fixtureURL(s, locale, theme, true));
  await inspect(page, response, 'required', locale, theme, item);
  const retry = await page.locator('#auth-retry').getAttribute('href');
  assert.equal(new URL(retry, origin).searchParams.get('ri'), s.ri);
  await render(s, 'login');
  response = await submit(page, '#auth-retry');
  await inspect(page, response, 'login', locale, theme, item); await assertReturnForms(page, s, 'login');
  await page.locator('#auth-username').fill(username); await page.locator('#auth-password').fill(password);
  response = await submit(page, '#auth-password');
  await inspect(page, response, 'credentials', locale, theme, item);
  assert.equal(new URL(await page.locator('#auth-retry').getAttribute('href'), origin).searchParams.get('ri'), s.ri);
  await render(s, 'login');
  response = await submit(page, '#auth-retry');
  await inspect(page, response, 'login', locale, theme, item);
  assert.equal(await page.locator('#auth-password').inputValue(), ''); assert.equal(await page.locator('#auth-username').inputValue(), '');
  // A commanded rendering state, NOT a successful login/session transition.
  await render(s, 'session', 'return-unavailable');
  response = await page.goto(fixtureURL(s, locale, theme));
  await inspect(page, response, 'session', locale, theme, item); await assertReturnForms(page, s, 'session');
  response = await submit(page, '#continue-form button[type=submit]');
  await inspect(page, response, 'return-unavailable', locale, theme, item);
  assert.equal(new URL(await page.locator('#auth-retry').getAttribute('href'), origin).searchParams.has('ri'), false);
  const observed = await stats(s); item.receiver = observed;
  assert.equal(observed.posts, 2); checkReceipt(observed.receipts[0], 'login'); checkReceipt(observed.receipts[1], 'continue');
  assert.ok(item.requests.filter(r => r.method === 'POST').every(r => r.type === 'document'), 'Native document submissions, not fetch');
  item.assertions.push('required/login/credentials/fresh/session/continue/410 real DOM and native forms; state transitions explicitly synthetic');
}
async function matrix() {
  for (const locale of LOCALES) for (const theme of THEMES) for (const js of [true, false]) {
    await runCase('matrix-' + locale + '-' + theme, js, async ({page, item}) => matrixFlow(page, item, locale, theme, js));
  }
  for (const colorScheme of ['light', 'dark']) for (const js of [true, false]) {
    await runCase('system-' + colorScheme, js, async ({page, item}) => {
      await page.emulateMedia({colorScheme});
      await matrixFlow(page, item, 'en', 'system', js);
      const bg = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg').trim());
      assert.equal(bg, canonical.themes[colorScheme === 'dark' ? 'molin' : 'jize'].bg);
    });
  }
}
async function preferences(page, item, s, js) {
  await page.goto(fixtureURL(s));
  await page.locator('#auth-username').fill(username); await page.locator('#auth-password').fill(password);
  await page.locator('#auth-password').focus();
  const saved = await page.evaluateHandle(() => ({user: document.querySelector('#auth-username'), password: document.querySelector('#auth-password'), active: document.activeElement, csrf: document.querySelector('#auth-form [name=csrf]').value}));
  const before = item.requests.length;
  const responsesBefore = item.observations.filter(o => o.observationType === 'document-response').length;
  await page.locator('#auth-lang').selectOption('eo'); await page.locator('#auth-theme').selectOption('yaolu');
  if (js) {
    assert.equal(item.requests.length, before, 'JS preference change must not request or submit');
    const newDocumentResponses = item.observations.filter(o => o.observationType === 'document-response').length - responsesBefore;
    assert.equal(newDocumentResponses, 0);
    item.observations.push({observationType: 'no-navigation', source: 'browser-event-counts', action: 'JS preference changes', pageId: pageEvidence.get(page).pageId, actualStatus: null, headers: null, newRequests: item.requests.length - before, newDocumentResponses, url: safe(page.url())});
    assert.deepEqual(await page.evaluate(s => ({nodes: s.user === document.querySelector('#auth-username') && s.password === document.querySelector('#auth-password'), focus: s.active === document.activeElement, csrf: s.csrf === document.querySelector('#auth-form [name=csrf]').value}), saved), {nodes: true, focus: true, csrf: true});
    assert.equal(await page.locator('#auth-password').inputValue(), password);
  } else {
    await submit(page, '#auth-preferences button');
    assert.equal(new URL(page.url()).searchParams.get('ri'), s.ri);
    assert.equal(await page.locator('#auth-password').inputValue(), ''); assert.equal(await page.locator('#auth-username').inputValue(), '');
  }
  await saved.dispose(); await assertReturnForms(page, s, 'login');
  assert.equal((await stats(s)).posts, 0);
  const action = new URL(await page.locator('#auth-form').getAttribute('action'), origin);
  assert.equal(action.searchParams.get('lang'), 'eo'); assert.equal(action.searchParams.get('theme'), 'yaolu');
  item.receiver = await stats(s); item.assertions.push('Preference state retains ri without credential submission');
}
async function journeys() {
  await smoke();
  for (const js of [true, false]) {
    await runCase('preferences-preserve-ri', js, async ({page, item}) => preferences(page, item, await configure(), js));
    await runCase('two-tabs-reverse-submit', js, async ({page, context, item}) => {
      const a = await configure(), b = await configure(); const second = await context.newPage();
      await page.goto(fixtureURL(a)); await second.goto(fixtureURL(b)); assert.notEqual(a.ri, b.ri);
      for (const [p, s] of [[second, b], [page, a]]) {
        await p.locator('#auth-username').fill(username); await p.locator('#auth-password').fill(password);
        await submit(p, '#auth-password'); const observed = await stats(s); checkReceipt(observed.receipts[0], 'login');
        assert.equal(observed.posts, 1);
      }
      item.receiver = {a: await stats(a), b: await stats(b)};
      item.assertions.push('Two real tabs submit their own hidden ri/challenge in reverse order; no product destination/session claim');
    });
    await runCase('session-native-logout', js, async ({page, item}) => {
      const s = await configure('session', {postKind: 'required'});
      await page.goto(fixtureURL(s)); await assertReturnForms(page, s, 'session');
      const response = await submit(page, '#auth-form button[type=submit]');
      await inspect(page, response, 'required', 'en', 'jize', item);
      const observed = await stats(s); item.receiver = observed; assert.equal(observed.posts, 1); checkReceipt(observed.receipts[0], 'logout');
      item.assertions.push('Logout native form carries no credentials; synthetic response does not assert real logout or root redirect');
    });
    await runCase('expiry-presentation-and-root-recovery', js, async ({page, item}) => {
      for (const kind of ['session-expired', 'return-unavailable']) {
        const s = await configure(kind);
        const response = await page.goto(fixtureURL(s)); await inspect(page, response, kind, 'en', 'jize', item);
        const ri = new URL(await page.locator('#auth-retry').getAttribute('href'), origin).searchParams.get('ri');
        assert.equal(ri, kind === 'session-expired' ? s.ri : null);
        await page.locator('#auth-lang').selectOption('fr');
        if (js) assert.equal(await page.title(), messages.fr[titleKey(kind)] + ' · Happy');
      }
      item.assertions.push('Explicit expiry state/title/focus/recovery rendering, not product time/session expiration');
    });
    await runCase('real-back-forward-refresh', js, async ({page, item}) => {
      const s = await configure(); await page.goto(fixtureURL(s));
      await page.locator('#auth-password').fill(password);
      const next = await configure('required'); await page.goto(fixtureURL(next, 'fr', 'jize', true));
      recordNavigationResult(page, await page.goBack({waitUntil: 'domcontentloaded'}), 'back', item);
      assert.equal(new URL(page.url()).searchParams.get('ri'), s.ri);
      if (js) assert.equal(await page.locator('#auth-password').inputValue(), '');
      recordNavigationResult(page, await page.goForward({waitUntil: 'domcontentloaded'}), 'forward', item);
      assert.equal(new URL(page.url()).searchParams.get('ri'), next.ri);
      recordNavigationResult(page, await page.goBack({waitUntil: 'domcontentloaded'}), 'back', item);
      recordNavigationResult(page, await page.reload({waitUntil: 'domcontentloaded'}), 'reload', item);
      assert.equal(new URL(page.url()).searchParams.get('ri'), s.ri); assert.equal((await stats(s)).posts, 0);
      await assertReturnForms(page, s, 'login'); item.receiver = await stats(s);
      item.assertions.push('Real Back/Forward/reload used, no synthesized pageshow; token revival and BFCache not qualified');
    });
    await runCase('drop-response-script-and-wire-observation', js, async ({page, item}) => {
      const s = await configure('login', {drop: true}); await page.goto(fixtureURL(s));
      await page.locator('#auth-username').fill(username); await page.locator('#auth-password').fill(password);
      item.submittedFingerprints = {csrfSHA256: hash(await page.locator('#auth-form [name=csrf]').inputValue()), riSHA256: hash(await page.locator('#auth-form [name=ri]').inputValue())};
      item.driverSubmitActions = 1;
      await page.locator('#auth-password').press('Enter').catch(() => {});
      await until(async () => (await stats(s)).posts >= 1, 'dropped native POST'); await sleep(600);
      const observed = await stats(s); item.receiver = observed;
      const documentPosts = item.requests.filter(request => request.method === 'POST' && request.type === 'document');
      const otherPosts = item.requests.filter(request => request.method === 'POST' && request.type !== 'document');
      assert.equal(documentPosts.length, 1, 'Only one browser-level native document submission');
      assert.equal(otherPosts.length, 0, 'No script fetch/XHR retry');
      await until(() => item.observations.some(o => o.observationType === 'document-request-failed' && o.requestId === documentPosts[0].requestId && o.pageId === documentPosts[0].pageId), 'browser document response failure');
      const absent = item.observations.find(o => o.observationType === 'document-request-failed' && o.requestId === documentPosts[0].requestId && o.pageId === documentPosts[0].pageId);
      assert.equal(absent.errorText, 'net::ERR_EMPTY_RESPONSE'); assert.equal(absent.actualStatus, null); assert.equal(absent.headers, null);
      assert.ok(!item.observations.some(o => o.observationType === 'document-response' && o.requestId === absent.requestId && o.pageId === absent.pageId), 'Dropped POST has no browser HTTP response; do not substitute receiver status');
      assert.ok(observed.posts >= 1, 'The synthetic receiver must observe the submitted request');
      for (const receipt of observed.receipts) {
        checkReceipt(receipt, 'login'); assert.equal(receipt.ResponseDropped, true);
        assert.equal(receipt.CSRFSHA256, item.submittedFingerprints.csrfSHA256); assert.equal(receipt.RISHA256, item.submittedFingerprints.riSHA256);
        assert.equal(receipt.BodySHA256, documentPosts[0].postDataSHA256);
      }
      if (observed.posts > 1) item.limitation = 'One browser-level submit produced ' + observed.posts + ' receiver POSTs. The exactly-one-wire-POST qualification is unmet; this is not a no-resend pass.';
      item.responseLoss = {browserDocumentPosts: documentPosts.length, wirePosts: observed.posts, observationAfterArrivalMs: 600, authenticationOutcome: 'unknown', exactlyOneWirePost: observed.posts === 1 ? 'observed in this run only' : 'NOT QUALIFIED: duplicate wire request observed; not hidden or treated as successful authentication'};
      item.assertions.push('One browser-level native submit and no script fetch/XHR retry after dropped response; actual wire POST count retained separately, with no exactly-once claim');
    });
  }
  await runCase('real-interrupted-submit-history-recovery', true, async ({page, item}) => {
    const lifecycle = [], pendingSubmit = [];
    await page.exposeBinding('__visitorHistoryLifecycle', (_, value) => lifecycle.push(value));
    await page.exposeBinding('__visitorHistoryPending', (_, value) => pendingSubmit.push(value));
    await page.addInitScript(() => {
      for (const type of ['pageshow', 'pagehide']) window.addEventListener(type, event => {
        window.__visitorHistoryLifecycle({type, persisted: event.persisted,
          url: location.href, timeOrigin: performance.timeOrigin,
          navigationType: performance.getEntriesByType('navigation')[0]?.type || null});
      });
    });
    const s = await configure('login', {hold: true});
    const initial = await page.goto(fixtureURL(s));
    recordNavigationResult(page, initial, 'initial form GET', item);
    await page.locator('#auth-username').fill(username); await page.locator('#auth-password').fill(password);
    await page.evaluate(() => document.querySelector('#auth-form').addEventListener('submit', () => {
      const form = document.querySelector('#auth-form'), button = form.querySelector('[type=submit]');
      window.__visitorHistoryPending({disabled: button.disabled, busy: form.getAttribute('aria-busy'), label: button.textContent});
    }));
    item.driverSubmitActions = 1;
    const firstAction = page.locator('#auth-password').press('Enter').then(() => null, error => safe(error.message));
    await until(async () => (await stats(s)).posts === 1 && pendingSubmit.length === 1, 'held native POST and actual pending controls');
    assert.deepEqual(pendingSubmit[0], {disabled: true, busy: 'true', label: messages.en.signingIn});
    const initialPost = item.requests.find(request => request.method === 'POST' && request.type === 'document');
    assert.ok(initialPost);
    const next = await configure('required');
    const away = await page.goto(fixtureURL(next, 'fr', 'jize', true));
    recordNavigationResult(page, away, 'navigate away while POST held', item);
    item.interruptedActionError = await firstAction;
    await command('release', {scenario: s.scenario});
    await until(() => item.observations.some(o => o.observationType === 'document-request-failed' && o.pageId === initialPost.pageId && o.requestId === initialPost.requestId), 'interrupted POST failure evidence');
    assert.ok(!item.observations.some(o => o.observationType === 'document-response' && o.pageId === initialPost.pageId && o.requestId === initialPost.requestId), 'Interrupted POST has no browser response; receiver status is not substituted');
    const restored = await page.goBack({waitUntil: 'domcontentloaded'});
    recordNavigationResult(page, restored, 'back after interrupted POST', item);
    assert.equal(new URL(page.url()).searchParams.get('ri'), s.ri);
    await until(() => page.locator('#auth-form button[type=submit]').isEnabled(), 'restored submit enabled');
    const controls = await page.evaluate(() => {
      const form = document.querySelector('#auth-form'), button = form.querySelector('[type=submit]');
      return {disabled: button.disabled, busy: form.getAttribute('aria-busy'), label: button.textContent,
        usernameEditable: !document.querySelector('#auth-username').disabled && !document.querySelector('#auth-username').readOnly,
        passwordEditable: !document.querySelector('#auth-password').disabled && !document.querySelector('#auth-password').readOnly,
        passwordType: document.querySelector('#auth-password').type, passwordEmpty: document.querySelector('#auth-password').value === ''};
    });
    assert.deepEqual(controls, {disabled: false, busy: 'false', label: messages.en.signIn,
      usernameEditable: true, passwordEditable: true, passwordType: 'password', passwordEmpty: true});
    await assertReturnForms(page, s, 'login');
    await page.locator('#auth-username').fill(username); await page.locator('#auth-password').fill(password);
    assert.equal(await page.locator('#auth-username').inputValue(), username);
    assert.equal(await page.locator('#auth-password').inputValue(), password);
    assert.equal((await stats(s)).posts, 1, 'History recovery and editing do not submit automatically');
    item.driverSubmitActions++;
    const response = await submit(page, '#auth-password');
    await inspect(page, response, 'credentials', 'en', 'jize', item);
    item.receiver = await stats(s); item.pendingObservation = pendingSubmit;
    item.restoredControls = controls; item.lifecycle = lifecycle;
    assert.equal(item.receiver.posts, 2, 'Exactly the interrupted POST and one deliberate subsequent POST were received');
    const documentPosts = item.requests.filter(request => request.method === 'POST' && request.type === 'document');
    assert.equal(documentPosts.length, 2); assert.equal(item.requests.filter(request => request.method === 'POST' && request.type !== 'document').length, 0);
    for (let i = 0; i < 2; i++) {
      checkReceipt(item.receiver.receipts[i], 'login');
      assert.equal(item.receiver.receipts[i].BodySHA256, documentPosts[i].postDataSHA256);
    }
    assert.equal(response.request(), [...pageEvidence.get(page).requests.keys()].find(request => requestIdentity(page, request).requestId === documentPosts[1].requestId));
    item.historyRecovery = {returnedHTTPResponse: restored !== null,
      mechanism: restored ? 'Actual GET response on Back; history reload, not BFCache proof' : 'No navigation response returned; lifecycle observations retained, no BFCache eligibility claim',
      interruptedRequest: {pageId: initialPost.pageId, requestId: initialPost.requestId},
      deliberateRequest: {pageId: documentPosts[1].pageId, requestId: documentPosts[1].requestId}};
    item.assertions.push('A real pending native POST was interrupted by navigation; Back restored enabled/editable controls; editing then one deliberate native POST reached the synthetic receiver. No synthesized lifecycle event, real authentication or BFCache qualification.');
  });
  await runCase('js-session-double-submit-lock', true, async ({page, item}) => {
    const s = await configure('session', {hold: true, postKind: 'return-unavailable'}); await page.goto(fixtureURL(s));
    await assertReturnForms(page, s, 'session');
    const pending = [];
    await page.exposeBinding('__visitorPending', (_, value) => pending.push(value));
    // Observe the actual native submit after the product handler, before the
    // document is replaced. Do not query departing DOM after awaiting navigation.
    await page.evaluate(() => document.querySelector('#continue-form').addEventListener('submit', () => {
      const continuation = document.querySelector('#continue-form button');
      const logout = document.querySelector('#auth-form button');
      const snapshot = {continueDisabled: continuation.disabled, logoutDisabled: logout.disabled,
        continueLabel: continuation.textContent, logoutLabel: logout.textContent};
      logout.click(); // A synchronous second user-like click must be suppressed.
      window.__visitorPending(snapshot);
    }));
    const navigation = page.waitForNavigation({waitUntil: 'domcontentloaded'});
    const action = page.locator('#continue-form button').press('Enter'); action.catch(() => {});
    await until(async () => (await stats(s)).posts === 1 && pending.length === 1, 'native submit pending observation');
    assert.equal(pending[0].continueDisabled, true); assert.equal(pending[0].logoutDisabled, true);
    assert.equal(pending[0].continueLabel, messages.en.continuingOriginal); assert.equal(pending[0].logoutLabel, messages.en.signOut);
    await sleep(100); assert.equal((await stats(s)).posts, 1);
    await command('release', {scenario: s.scenario}); await navigation; await action;
    item.receiver = await stats(s); item.pendingObservation = pending;
    checkReceipt(item.receiver.receipts[0], 'continue');
    item.assertions.push('Actual submit observer sees both buttons disabled with distinct purpose labels; second synchronous click sends no additional POST');
  });
  for (const width of [390, 1440]) await runCase('layout-' + width, true, async ({page, item}) => {
    await page.setViewportSize({width, height: 900});
    for (const kind of ['login', 'session', 'return-unavailable', 'session-expired']) {
      const s = await configure(kind); const response = await page.goto(fixtureURL(s, 'fr', 'cangqiu'));
      await inspect(page, response, kind, 'fr', 'cangqiu', item);
      const overlap = await page.evaluate(() => {
        const elements = [...document.querySelectorAll('input:not([type=hidden]),select,button,a')].filter(e => !e.hidden && e.getBoundingClientRect().height > 0);
        return elements.flatMap((a, i) => elements.slice(i + 1).filter(b => {
          const x = a.getBoundingClientRect(), y = b.getBoundingClientRect();
          return Math.min(x.right, y.right) > Math.max(x.left, y.left) + 1 && Math.min(x.bottom, y.bottom) > Math.max(x.top, y.top) + 1;
        }).map(b => [a.id || a.tagName, b.id || b.tagName]));
      });
      assert.deepEqual(overlap, [], 'Interactive controls must not overlap');
    }
    item.assertions.push('French long-text controls have no overlap or horizontal overflow at ' + width + ' CSS px; not a native zoom qualification');
  });
}
async function cleanup() {
  if (browser) {await browser.close(); report.cleanup.push('Owned headless contexts/browser closed');}
  if (fixture) {
    const running = () => fixture.exitCode === null && fixture.signalCode === null;
    const waitForExit = () => new Promise(resolve => {
      if (!running()) {resolve(); return;}
      const done = () => {clearTimeout(timer); fixture.removeListener('exit', done); resolve();};
      const timer = setTimeout(done, 4000);
      fixture.once('exit', done);
    });
    if (running()) {
      // Subscribe before stop: a fast exit must not get lost between awaits.
      const stopped = waitForExit();
      try {await command('stop');} catch {}
      await stopped;
      if (running()) {fixture.kill('SIGTERM'); await waitForExit();}
    }
    report.fixtureExit = {exitCode: fixture.exitCode, signalCode: fixture.signalCode};
    assert.equal(fixture.signalCode, null, 'Fixture terminated by signal ' + fixture.signalCode);
    assert.equal(fixture.exitCode, 0, 'Fixture exited with code ' + fixture.exitCode);
    report.cleanup.push('Fixture test binary exited 0');
  }
  for (const resolve of pending.values()) resolve({error: 'Fixture stopped'});
  pending.clear();
  if (origin) {
    const server = net.createServer();
    await new Promise((resolve, reject) => {server.once('error', reject); server.listen(Number(new URL(origin).port), '127.0.0.1', resolve);});
    await new Promise(resolve => server.close(resolve)); report.cleanup.push('Owned loopback port released and rebound');
  }
  if (report.sourceIdentity) {verifyManifest(); report.cleanup.push('Frozen source, full input manifest and binary still match');}
}
(async () => {
  try {
    assert.ok(!fs.existsSync(OUT), 'Choose a fresh output directory; never overwrite prior evidence');
    fs.mkdirSync(OUT, {recursive: true});
    if (options.build) build();
    if (options.smoke || options.red || options.matrix || options.journeys) {
      await start();
      if (options.smoke) await smoke();
      if (options.red) await red();
      if (options.matrix) await matrix();
      if (options.journeys) await journeys();
    }
  } catch (error) {report.error = {phase, message: safe(error.stack || error)}; process.exitCode = 1;}
  finally {
    try {await cleanup();} catch (error) {report.cleanupError = safe(error.stack || error); process.exitCode = 1;}
    if (report.cases.some(item => item.status === 'fail')) process.exitCode = 1;
    report.finished = new Date().toISOString();
    report.summary = {passed: report.cases.filter(c => c.status === 'pass').length, limited: report.cases.filter(c => c.status === 'limited').length, failed: report.cases.filter(c => c.status === 'fail').length,
      preparationOnly: !!options.preparation, finalIntegrationPending: !!options.preparation, exit: process.exitCode || 0};
    // Never overwrite evidence if the initial fresh-directory check failed.
    if (fs.existsSync(OUT) && !fs.existsSync(path.join(OUT, 'report.json'))) fs.writeFileSync(path.join(OUT, 'report.json'), JSON.stringify(report, null, 2) + '\n');
    console.log('SUMMARY ' + JSON.stringify(report.summary));
    if (report.error) console.error(report.error.message);
    if (report.cleanupError) console.error(report.cleanupError);
  }
})();
