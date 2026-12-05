// Owned loopback fixture: no external network or account is permitted.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { setDefaultResultOrder } from "node:dns";
import { mkdir, readFile, readdir, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

setDefaultResultOrder("ipv4first");
const [origin, provider, stage, home, chrome, certutil, ca, digest, uploadEnabled, fillEnabled, extraDigest] = process.argv.slice(2);
assert(/^https:\/\/localhost:\d{4,5}$/.test(origin) && /^https:\/\/localhost:\d{4,5}$/.test(provider));
assert(["initial","restart","cold"].includes(stage));
const importEnabled=process.env.HAPPY_TEST_OWNED_IMPORT_BROWSER==="1";
const pairEnabled=process.env.HAPPY_TEST_OWNED_PAIR_BROWSER==="1";
const scheduleEnabled=process.env.HAPPY_TEST_OWNED_SCHEDULE_BROWSER==="1";
assert(/^[0-9a-f]{64}$/.test(digest) && /^[0-9a-f]{64}$/.test(extraDigest));
const pass = process.env.HAPPY_OWNED_BROWSER_PASSWORD;
assert(pass?.startsWith("owned "));
const nss = path.join(home, ".pki/nssdb");
const profile = path.join(home, "profile");
const downloads = path.join(home,"downloads");
await mkdir(nss, {mode:0o700, recursive:true});
await mkdir(downloads,{mode:0o700});
const env={...process.env,HOME:home,XDG_CONFIG_HOME:path.join(home,"config")};
for(const args of [["-N","--empty-password"],["-A","-n","owned-onedrive-fixture","-t","C,,","-i",ca]]){
  const result=spawnSync(certutil,["-d","sql:"+nss,...args],{env});
  assert.equal(result.status,0,result.stderr?.toString());
}
const chromiumArgs=["--headless","--disable-background-networking","--disable-component-update","--disable-sync","--disable-gpu","--no-proxy-server","--no-first-run","--disable-dev-shm-usage",
  "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
  "--window-size=1360,900","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"];
if(process.env.HAPPY_OWNED_CHROMIUM_NO_SANDBOX==="1") chromiumArgs.unshift("--no-sandbox");
const proc=spawn(chrome,chromiumArgs,{env,stdio:["ignore","ignore","pipe"]});
let log="";
proc.stderr.on("data",b=>{log=(log+b.toString()).slice(-12000);});
const sockets=[];
async function until(check,message,timeout=16000){
  let problem="";
  for(const end=Date.now()+timeout;Date.now()<end;){
    try{const value=await check();if(value)return value;}catch(e){problem=e.message;}
    await delay(110);
  }
  throw new Error(message+(problem?" ("+problem+")":""));
}
try{
  const dp=await until(async()=>(await readFile(path.join(profile,"DevToolsActivePort"),"utf8")).split("\n")[0],"Chromium startup failed");
  const tabs=async()=>(await(await fetch("http://127.0.0.1:"+dp+"/json/list")).json()).filter(x=>x.type==="page");
  async function attach(tab){
    const ws=new WebSocket(tab.webSocketDebuggerUrl);sockets.push(ws);
    await new Promise((r,j)=>{ws.addEventListener("open",r,{once:true});ws.addEventListener("error",j,{once:true});});
    let sequence=0;
    const jobs=new Map();
    ws.addEventListener("message",({data})=>{const m=JSON.parse(data),p=jobs.get(m.id);if(p){jobs.delete(m.id);if(m.error)p.reject(new Error(m.error.message));else p.resolve(m.result);}});
    function call(method,params={}){return new Promise((resolve,reject)=>{const id=++sequence;jobs.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});}
    async function js(expression){const r=await call("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
    async function click(selector){
      await until(()=>js(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e||e.disabled||!e.getClientRects().length)return false;e.click();return true})()`),"not a reachable control: "+selector);
    }
    await call("Page.enable");
    return {call,js,click};
  }
  const main=await attach((await tabs())[0]);
  const counts=async()=>await(await fetch(provider+"/fixture/counts")).json();
  const nav=await main.call("Page.navigate",{url:origin+"/"});
  assert(!nav.errorText,nav.errorText);
  await until(()=>main.js("location.origin==="+JSON.stringify(origin)+" && !!document.getElementById('login-username')"),"trusted Happy login absent");
  await main.js(`(()=>{for(const [id,v] of ${JSON.stringify([["login-username","fixture-owner"],["login-password",pass]])}){const n=document.getElementById(id);n.value=v;n.dispatchEvent(new Event("input",{bubbles:true}));}return true})()`);
  await main.click("form:has(#login-username) button.primary");
  await until(()=>main.js("!!document.querySelector('.console-connection.connected')"),"owner did not log in");
  const group='button[aria-controls="nav-group-storage"]';
  if(!await main.js(`document.querySelector(${JSON.stringify(group)}).getAttribute("aria-expanded")==="true"`))await main.click(group);
  await until(()=>main.js(`(()=>{const e=[...document.querySelectorAll("#nav-group-storage .navigation-destination")].find(e=>e.getClientRects().length && /Rclone/.test(e.textContent));if(!e)return false;e.click();return true})()`),"Rclone panel absent");
  await until(()=>main.js("!!document.querySelector('.onedrive-panel') && document.querySelector('.onedrive-panel').getClientRects().length"),"OneDrive panel absent");
  const panel=".onedrive-panel";
  async function button(re){
    await until(()=>main.js(`(()=>{const re=new RegExp(${JSON.stringify(re)},"i"),e=[...document.querySelectorAll("${panel} button")].find(e=>!e.disabled&&e.getClientRects().length&&re.test(e.textContent));if(!e)return false;e.click();return true})()`),"OneDrive button unavailable: "+re);
  }
  async function consentFrom(selector,scope,callbackText) {
    const auth=new URL(await until(()=>main.js(`document.querySelector(${JSON.stringify(selector)})?.href`),"consent link never rendered"));
    assert.equal(auth.origin,"https://login.microsoftonline.com");
    assert.equal(auth.pathname,"/consumers/oauth2/v2.0/authorize");
    assert.equal(auth.searchParams.get("scope"),scope);
    const address=provider.replace("localhost","127.0.0.1");
    const blank=await main.call("Target.createTarget",{url:"about:blank"});
    const tab=await until(async()=>(await tabs()).find(t=>t.id===blank.targetId),"owned provider tab absent");
    const peer=await attach(tab);
    const p=await peer.call("Page.navigate",{url:address+auth.pathname+auth.search});
    assert(!p.errorText,p.errorText);
    await peer.click("#allow");
    await until(()=>peer.js("location.origin==="+JSON.stringify(origin)+" && document.body.textContent.includes("+JSON.stringify(callbackText)+")"),"provider did not return to real Happy");
  }
  const wc=async()=>await(await fetch(provider+"/fixture/write-counts")).json();
  const uploaded=async id=>Buffer.from(await(await fetch(provider+"/fixture/write-bytes?item="+id)).arrayBuffer());
  async function fillSteps(){
    const source=await main.js(`(async()=>{
      const me=await (await fetch("/api/account/me")).json();
      const session={"X-Happy-Session":me.session.stamp};
      const root=await (await fetch("/api/files/folders?parent=root",{headers:session})).json();
      const r=await fetch("/api/files/folders/create",{method:"POST",headers:{...session,"Content-Type":"application/json"},body:JSON.stringify({parent:"root",name:"同步源",parentRevision:root.current.revision,version:root.version,generation:root.generation})});
      if(!r.ok)throw new Error("local folder create "+r.status);
      return (await r.json()).id;
    })()`);
    assert(/^d-[a-f0-9]{32}$/.test(source),source);
    async function putLocal(parent,name,value){
      const status=await main.js(`(async()=>{
        const parent=${JSON.stringify(parent)},name=${JSON.stringify(name)},body=${JSON.stringify(value)};
        const me=await (await fetch("/api/account/me")).json();
        const headers={"X-Happy-Session":me.session.stamp};
        const folder=await (await fetch("/api/files/folders?parent="+parent,{headers})).json();
        const meta=JSON.stringify({parent,name,parentRevision:folder.current.revision,version:folder.version,generation:folder.generation});
        const wire=btoa(meta).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
        return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":wire},body:new TextEncoder().encode(body)})).status;
      })()`);
      assert.equal(status,201,"local file staging failed: "+name);
    }
    await putLocal("root","outside-selected.txt","not part of the authorized folder");
    await putLocal(source,"fill-new.txt","fill-new-bytes");
    await putLocal(source,"fill-clash.txt","my version");
    const baseline=await wc();
    await main.click("[data-testid=onedrive-fill-choose]");
    await until(()=>main.js(`(()=>{const b=[...document.querySelectorAll(".onedrive-fill-folder")].find(e=>e.textContent.trim()==="同步源"&&!e.disabled);if(!b)return false;b.click();return true})()`),"local enrolled Files folder not shown");
    async function preview(){
      await main.click("[data-testid=onedrive-fill-preview]");
      await until(()=>main.js("!!document.querySelector('[data-testid=onedrive-fill-review]')"),"fill preview not shown");
      assert.equal(await main.js("document.querySelector('[data-testid=onedrive-fill-review]').innerText.includes('outside-selected.txt')"),false);
    }
    await preview();
    await putLocal(source,"fill-equal.txt","same fixture");
    await main.click("[data-testid=onedrive-fill-commit]");
    await until(()=>main.js("/来源已变化|source changed/i.test(document.querySelector('.onedrive-fill-pane [role=alert]')?.textContent ?? '')"),"changed source was not refused before write");
    assert.equal((await wc()).Sessions,baseline.Sessions);
    await preview();
    assert.equal(await main.js("/fill-equal.txt/.test(document.querySelector('[data-testid=onedrive-fill-review]').innerText)"),true);
    assert.equal(await main.js("/相同，跳过|Identical, skip/i.test(document.querySelector('[data-testid=onedrive-fill-review]').innerText)"),true);
    assert.equal(await main.js("/同名冲突|Name conflict/i.test(document.querySelector('[data-testid=onedrive-fill-review]').innerText)"),true);
    await main.click("[data-testid=onedrive-fill-commit]");
    await until(()=>main.js("/已新建并读回核对|Created and read back/i.test(document.querySelector('[data-testid=onedrive-fill-receipt]')?.innerText ?? '')"),"created fill file was not verified");
    assert.deepEqual(await uploaded("fillnew"),Buffer.from("fill-new-bytes"));
    assert.deepEqual(await uploaded("fillequal"),Buffer.from("same fixture"));
    assert.deepEqual(await uploaded("fillclash"),Buffer.from("their data"));
    const after=await wc();
    assert.equal(after.Sessions,baseline.Sessions+1);
    assert.equal(after.Transfers,baseline.Transfers+1);
    await preview();
    await main.click("[data-testid=onedrive-fill-commit]");
    await until(()=>main.js("/相同，跳过|Identical, skip/i.test(document.querySelector('[data-testid=onedrive-fill-receipt]')?.innerText ?? '')"),"repeat fill did not report skip");
    assert.equal((await wc()).Transfers,after.Transfers);
    assert.equal((await wc()).Sessions,after.Sessions);
    console.log("PASS enrolled local Files browser selection, changed-source rejection, missing-only copy, different same-name original kept, second confirmed run made zero provider writes");
  }

  async function pairedSchedule(){
    const content="owned local outbound bytes", localClash="local independent namesake";
    const target=await main.js(`(async()=>{
      const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
      const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();
      const created=await fetch("/api/files/folders/create",{method:"POST",headers:h,body:JSON.stringify({parent:"root",name:"OneDrive 双向验收",parentRevision:root.current.revision,version:root.version,generation:root.generation})});
      return (await created.json()).id;
    })()`);
    assert.match(target,/^d-[a-f0-9]{32}$/);
    async function put(name,body){
      const status=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp};const parent=${JSON.stringify(target)};const d=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const meta=JSON.stringify({parent,name:${JSON.stringify(name)},parentRevision:d.current.revision,version:d.version,generation:d.generation});const key=btoa(String.fromCharCode(...new TextEncoder().encode(meta))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...h,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":key},body:${JSON.stringify(body)}})).status})()`);
      assert.equal(status,201,"local paired test file");
    }
    await put("试用 文件.txt",localClash); await put("第二文件.txt",localClash); await put("pair-clash.txt",localClash); await put("pair-first.txt",content);
    const setMode=async mode=>assert.equal((await fetch(provider+"/fixture/pair-mode?stage="+mode,{method:"POST"})).status,204);
    async function start(){
      await main.click('[data-testid="onedrive-pair-schedule-choose"]');
      await until(()=>main.js(`(()=>{const p=document.querySelector("#onedrive-pair-schedule-label")?.parentElement;const b=[...(p?.querySelectorAll("button")||[])].find(x=>x.textContent.trim()==="OneDrive 双向验收");if(!b||b.disabled)return false;b.click();return true})()`),"paired local folder missing");
      await until(()=>main.js(`document.querySelector("#onedrive-pair-schedule-label")?.parentElement?.textContent.includes("OneDrive 双向验收 ↔ 工作子目录")`),"exact explicit pair not shown");
      await main.click('[data-testid="onedrive-pair-schedule-start"]');
    }
    const result=(state,up,down,round)=>until(()=>main.js(`(()=>{const p=document.querySelector("[data-testid=onedrive-pair-schedule-status]");return p?.dataset.state===${JSON.stringify(state)}&&+p.dataset.up===${up}&&+p.dataset.down===${down}&&+p.dataset.rounds>=${round}})()`),"pair receipt "+state+" "+up+"/"+down);
    const effects=async()=>{const x=await wc();return {Sessions:x.Sessions,Transfers:x.Transfers,Readbacks:x.Readbacks,Content:(await counts()).Content};};
    await setMode("drift");
    const before=await effects();
    await start();
    await result("check-remote-roster",0,0,1);
    assert.deepEqual(await effects(),before);
    await setMode("stable");
    await start();
    await result("complete",1,0,1);
    assert.deepEqual(await uploaded("pairfirst"),Buffer.from(content));
    assert.deepEqual(await uploaded("pairclash"),Buffer.from("remote namesake original"));
    await put("pair-second.txt",content);
    await setMode("later");
    await result("complete",2,1,2);
    await result("complete",2,1,3);
    const good=await effects();
    assert.deepEqual(good,{Sessions:before.Sessions+2,Transfers:before.Transfers+2,Readbacks:before.Readbacks+3,Content:before.Content});
    await setMode("omit-prior");
    await result("check-prior",2,1,4);
    assert.deepEqual(await effects(),good);
    await put("pair-partial.txt",content);
    await setMode("import-failure");
    await start();
    await result("pair-stopped",1,0,1);
    assert.equal(await main.js(`(()=>{const p=document.querySelector("#onedrive-pair-schedule-label")?.parentElement;return !![...(p?.querySelectorAll("li[data-outcome=verified]")||[])].find(x=>x.textContent.includes("pair-partial.txt"))&&!![...(p?.querySelectorAll("li[data-outcome=import-stopped]")||[])].find(x=>x.textContent.includes("pair-pending.txt"))})()`),true);
    assert.deepEqual(await uploaded("pairpartial"),Buffer.from(content));
    const partial={Sessions:good.Sessions+1,Transfers:good.Transfers+1,Readbacks:good.Readbacks+2,Content:good.Content};
    await delay(3300);
    assert.deepEqual(await effects(),partial);
    await setMode("stable");
    await start();
    await result("complete",0,1,1);
    await result("complete",0,1,2);
    assert.deepEqual(await effects(),{...partial,Readbacks:partial.Readbacks+1});
    await main.click("[data-testid=onedrive-pair-schedule-stop]");
    await result("stopped",0,1,2);
    await put("pair-unknown.txt",content);
    await start();
    await result("check-prior",0,0,1);
    assert.deepEqual(await uploaded("pairunknown"),Buffer.from(content));
    const ambiguous={Sessions:partial.Sessions+1,Transfers:partial.Transfers+1,Readbacks:partial.Readbacks+1,Content:partial.Content};
    assert.deepEqual(await effects(),ambiguous);
    await start();
    await result("check-prior",0,0,1);
    await delay(4400);
    assert.deepEqual(await effects(),ambiguous);
    await main.click("[data-testid=onedrive-upload-disconnect]");
    await until(()=>main.js("!document.querySelector('[data-testid=onedrive-pair-schedule-status]')"),"paired write revoke did not hide the job");
    const denied=await main.js(`(async()=>{const st=(await(await fetch("/api/account/me")).json()).session.stamp;const h={"X-Happy-Session":st,"Content-Type":"application/json"};const parent=${JSON.stringify(target)};const f=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();return (await fetch("/api/onedrive/pair-schedule/start",{method:"POST",headers:h,body:JSON.stringify({confirm:true,remoteFolder:"sub",localSource:{parent,parentRevision:f.current.revision,version:f.version,generation:f.generation}})})).status})()`);
    assert.equal(denied,409);
    await delay(4400);
    assert.deepEqual(await effects(),ambiguous);
    const local=await main.js(`(async()=>{const st=(await(await fetch("/api/account/me")).json()).session.stamp;const h={"X-Happy-Session":st,"Content-Type":"application/json"};const parent=${JSON.stringify(target)};const f=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const result={};for(const file of f.items){if(!["pair-clash.txt","pair-inbound.txt","pair-pending.txt"].includes(file.name))continue;const b=await(await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:file.id,revision:file.revision,sha256:file.sha256})})).text();result[file.name]=b}return result})()`);
    assert.deepEqual(local,{"pair-clash.txt":localClash,"pair-inbound.txt":"owned Graph later inbound bytes","pair-pending.txt":"owned Graph pending inbound bytes"});
    console.log("PASS actual OneDrive paired schedule: successful-but-different pages stop without provider bodies/writes; stable explicit run fills genuine missing only; later exact data both ways; preserved partial receipt; restart imports only pending; lost final receipt never replays");
  }
  async function uploadSteps(){
    await main.click("[data-testid=onedrive-upload-start]");
    await consentFrom("[data-testid=onedrive-upload-consent]","openid profile Files.Read","Close this tab");
    assert.equal((await wc()).Exchange,0);
    await main.click("[data-testid=onedrive-upload-advance]");
    await until(()=>main.js("document.querySelector('[data-testid=onedrive-upload-consent]')?.href.includes('Files.ReadWrite')"),"independent write consent absent");
    await consentFrom("[data-testid=onedrive-upload-consent]","openid profile Files.ReadWrite","Close this tab");
    assert.equal((await wc()).Exchange,1);
    await main.click("[data-testid=onedrive-upload-advance]");
    await until(()=>main.js("!!document.querySelector('[data-testid=onedrive-upload-file]')"),"paired same-account upload not ready");
    assert.deepEqual(await wc(),{Exchange:2,Approvals:2,Sessions:0,Transfers:0,Readbacks:0});
    if(pairEnabled){await pairedSchedule();return;}
    const ready=await wc();
    const bytes=Buffer.from("浏览器上传，用于读回验证"+String.fromCharCode(0,10),"utf8");
    const hash=createHash("sha256").update(bytes).digest("hex");
    async function review(name){
      const filename=path.join(home,name);await writeFile(filename,bytes,{mode:0o600});
      await main.call("DOM.enable");
      const dom=await main.call("DOM.getDocument");
      const pick=await main.call("DOM.querySelector",{nodeId:dom.root.nodeId,selector:"[data-testid=onedrive-upload-file]"});
      await main.call("DOM.setFileInputFiles",{nodeId:pick.nodeId,files:[filename]});
      await main.click("[data-testid=onedrive-upload-preview]");
      await until(()=>main.js(`document.querySelector('[data-testid=onedrive-upload-review]')?.textContent.includes(${JSON.stringify(hash)}) && document.querySelector('[data-testid=onedrive-upload-review]')?.textContent.includes(${JSON.stringify(name)})`),"exact staged filename or digest missing");
    }
    await review("upload-new.txt");
    assert.deepEqual(await wc(),ready);
    await main.click("[data-testid=onedrive-upload-cancel]");
    await until(()=>main.js("!document.querySelector('[data-testid=onedrive-upload-review]')"),"cancel did not clear preview");
    assert.deepEqual(await wc(),ready);
    await review("upload-new.txt");
    await main.click("[data-testid=onedrive-upload-commit]");
    await until(()=>main.js(`document.querySelector('[data-testid=onedrive-upload-receipt]')?.textContent.includes(${JSON.stringify(hash)})`),"verified upload receipt absent");
    assert.deepEqual(await uploaded("new"),bytes);
    await review("upload-race.txt");
    await main.click("[data-testid=onedrive-upload-commit]");
    await until(()=>main.js("/同名文件未被覆盖|existing file was not overwritten/i.test(document.querySelector('.onedrive-upload-pane [role=alert]')?.textContent ?? '')"),"race conflict not reported");
    assert.deepEqual(await uploaded("race"),Buffer.from("已有同名文件不被覆盖"));
    await review("upload-unknown.txt");
    await main.click("[data-testid=onedrive-upload-commit]");
    await until(()=>main.js("/结果不明|outcome unknown/i.test(document.querySelector('.onedrive-upload-pane [role=alert]')?.textContent ?? '')"),"unknown commit not shown");
    assert.deepEqual(await uploaded("unknown"),bytes);
    const after=await wc();
    await review("upload-unknown.txt");
    await main.click("[data-testid=onedrive-upload-commit]");
    await until(()=>main.js("/结果不明|outcome unknown/i.test(document.querySelector('.onedrive-upload-pane [role=alert]')?.textContent ?? '')"),"repeated operation did not stay fenced");
    assert.deepEqual(await wc(),after);
    if(fillEnabled==="true")await fillSteps();
    const stopped=await wc();
    await main.click("[data-testid=onedrive-upload-disconnect]");
    await until(()=>main.js("!!document.querySelector('[data-testid=onedrive-upload-start]')"),"upload permission stayed active");
    assert.deepEqual(await wc(),stopped);
    console.log("PASS same-account read/write grants, local preview/cancel, approved byte-exact create, namesake preservation, lost response fenced and local upload disconnect");
  }
  if(stage==="initial"){
    await main.call("Page.setDownloadBehavior",{behavior:"allow",downloadPath:downloads});
    await button("准备连接|prepare connection");
    await consentFrom(".onedrive-panel a[href]","Files.Read","Close this tab");
    assert.deepEqual(await counts(),{Exchange:0,Graph:0,Content:0,Approvals:1});
    await button("授权后完成连接|finish connecting");
    await until(()=>main.js("document.querySelector('.onedrive-entries')?.textContent.includes('上级旁支.txt')"),"second Graph page never appeared in the real browser");
    assert.equal(await main.js("document.querySelector('.onedrive-entries').textContent.includes('跨盘快捷方式')"),false);
    await button("^工作子目录$");
    await main.click("[data-testid=onedrive-narrow]");
    await until(()=>main.js("document.querySelector('.onedrive-panel h3')?.textContent.trim() === '工作子目录' && document.querySelector('.onedrive-entries')?.textContent.includes('试用 文件.txt')"),"narrowed folder/file absent");
    const sibling=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();return (await fetch("/api/onedrive/download",{method:"POST",headers:{"Content-Type":"application/json","X-Happy-Session":me.session.stamp},body:'{"itemId":"sibling"}'})).status})()`);
    assert.equal(sibling,404);
    await button("^下载$|^download$");
    const bytes=await until(async()=>{const names=await readdir(downloads);if(!names.includes("试用 文件.txt"))return false;return readFile(path.join(downloads,"试用 文件.txt"));},"browser did not save the actual Chinese filename");
    assert.equal(createHash("sha256").update(bytes).digest("hex"),digest);
    assert.equal((await counts()).Content,1);
    const chooseForZIP=async()=>{
      await main.click('.onedrive-entries input[value="file"]');
      await main.click('.onedrive-entries input[value="extra"]');
      await main.click('[data-testid="onedrive-export"]');
    };
    await chooseForZIP();
    const zipFile=path.join(downloads,"Happy-OneDrive.zip");
    await until(async()=>{const bytes=await readFile(zipFile);return bytes.length>22;},"actual ZIP was not downloaded");
    const member= name=>{
      const result=spawnSync("unzip",["-p",zipFile,name]);
      assert.equal(result.status,0,result.stderr?.toString());
      return result.stdout;
    };
    const manifest=JSON.parse(member("manifest.json"));
    assert.equal(manifest.schema,"happy-cloud-export-v1");
    assert.deepEqual(manifest.files.map(f=>f.originalName),["试用 文件.txt","第二文件.txt"]);
    for(const [i,expected] of [digest,extraDigest].entries()){
      const f=manifest.files[i], file=member(f.path);
      assert.equal(file.length,f.bytes);
      assert.equal(createHash("sha256").update(file).digest("hex"),expected);
      assert.equal(f.sha256,expected);
    }
    await unlink(zipFile);
    assert.equal((await fetch(provider+"/fixture/export-fault",{method:"POST"})).status,204);
    await main.click('[data-testid="onedrive-export"]');
    await until(()=>main.js("!!document.querySelector('.onedrive-panel [role=alert]')"),"second-file provider failure not shown");
    assert(!(await readdir(downloads)).some(n=>n.endsWith(".zip")||n.endsWith(".crdownload")));
    assert.equal((await counts()).Content,5);
    console.log("PASS actual two-file ZIP, Chinese names and independently verified checksums; no partial download on second file failure");

    if(importEnabled){
      const target=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const d=await fetch("/api/files/folders/create",{method:"POST",headers:h,body:JSON.stringify({parent:"root",name:"OneDrive 导入验证",parentRevision:root.current.revision,version:root.version,generation:root.generation})});return d.ok?(await d.json()).id:d.status})()`);
      assert.match(target,/^d-[a-f0-9]{32}$/);
      const choose=async()=>{
        await main.click('.onedrive-entries li:first-child [data-testid="onedrive-import-file"]');
        await until(()=>main.js(`[...document.querySelectorAll("[data-testid=onedrive-import-panel] button")].some(b=>b.textContent==="OneDrive 导入验证")`),"local directory choice missing");
        await main.js(`[...document.querySelectorAll("[data-testid=onedrive-import-panel] button")].find(b=>b.textContent==="OneDrive 导入验证").click()`);
        await until(()=>main.js(`document.querySelector("[data-testid=onedrive-import-panel] p")?.textContent.includes("→ OneDrive 导入验证")`),"wrong target");
        await main.click('[data-testid="onedrive-import-preview"]');
      };
      const unchanged=await counts();
      await choose();
      await until(()=>main.js('!!document.querySelector("[data-testid=onedrive-import-confirm]")'),"explicit import preview missing");
      assert.deepEqual(await counts(),unchanged);
      await main.click('[data-testid="onedrive-import-confirm"]');
      await until(()=>main.js(`document.querySelector("[data-testid=onedrive-import-panel] [role=status]")?.textContent.includes(${JSON.stringify(digest)})`),"unverified local import");
      assert.equal((await counts()).Content,unchanged.Content+1);
      const done=await counts();
      await choose();
      await until(()=>main.js(`document.querySelector("[data-testid=onedrive-import-panel] [role=status]")?.textContent.includes("已有同名，不覆盖")`),"existing destination not protected");
      assert.deepEqual(await counts(),done);
      console.log("PASS explicit OneDrive file import to a separately selected local folder, exact receipt and no provider requests for a repeated same-name file");
    }
    if(uploadEnabled==="true")await uploadSteps();

    if(importEnabled){
      const separate=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const d=await fetch("/api/files/folders/create",{method:"POST",headers:h,body:JSON.stringify({parent:"root",name:"OneDrive 变更拒绝",parentRevision:root.current.revision,version:root.version,generation:root.generation})});return d.ok?(await d.json()).id:d.status})()`);assert.match(separate,/^d-[a-f0-9]{32}$/);
      await main.click('.onedrive-entries li:first-child [data-testid="onedrive-import-file"]');
      await until(()=>main.js(`[...document.querySelectorAll("[data-testid=onedrive-import-panel] button")].some(b=>b.textContent==="OneDrive 变更拒绝")`),"fresh directory choice missing");
      await main.js(`[...document.querySelectorAll("[data-testid=onedrive-import-panel] button")].find(b=>b.textContent==="OneDrive 变更拒绝").click()`);
      await until(()=>main.js(`document.querySelector("[data-testid=onedrive-import-panel] p")?.textContent.includes("→ OneDrive 变更拒绝")`),"wrong fresh target");
      await main.click('[data-testid="onedrive-import-preview"]');
      await until(()=>main.js('!!document.querySelector("[data-testid=onedrive-import-confirm]")'),"fresh approval not rendered");
    }
    assert.equal((await fetch(provider+"/fixture/move",{method:"POST"})).status,204);
    if(importEnabled){
      const contentBefore=(await counts()).Content;
      await main.click('[data-testid="onedrive-import-confirm"]');
      await until(()=>main.js("!!document.querySelector('.onedrive-panel [role=alert]')"),"moved file was not refused during import");
      assert.equal((await counts()).Content,contentBefore);
      const items=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp};const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const d=root.children.find(x=>x.name==="OneDrive 变更拒绝");const r=await fetch("/api/files/folders?parent="+d.id,{headers:h});if(!r.ok)return r.status;return (await r.json()).items?.length??0})()`);
      assert.equal(items,0);
      console.log("PASS remote file moved after approval: no byte retrieval and no local file created");
    }
    await button("^下载$|^download$");
    await until(()=>main.js("!!document.querySelector('.onedrive-panel [role=alert]')"),"moved file did not show a refusal");
    assert.equal((await counts()).Content,importEnabled?6:5);
    if(scheduleEnabled){
      const target=await main.js(`(async()=>{
        const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
        const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();
        const created=await fetch("/api/files/folders/create",{method:"POST",headers:h,body:JSON.stringify({parent:"root",name:"OneDrive 定时验证",parentRevision:root.current.revision,version:root.version,generation:root.generation})});
        if(!created.ok)return "create:"+created.status;
        const parent=(await created.json()).id;
        const v=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();
        const data={parent,name:"试用 文件.txt",parentRevision:v.current.revision,version:v.version,generation:v.generation};
        const encoded=btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(data)))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
        const put=await fetch("/api/files/folders/upload",{method:"POST",headers:{...h,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":encoded},body:"original local namesake"});
        return put.ok?parent:"upload:"+put.status;
      })()`);
      assert.match(target,/^d-[a-f0-9]{32}$/);
      const snapshot=()=>main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=`+JSON.stringify(target)+`;const x=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const result={};for(const f of x.items){const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});if(!r.ok)return r.status;const body=await r.arrayBuffer();result[f.name]=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",body)),v=>v.toString(16).padStart(2,"0")).join("");}return result})()`);
      const setMode=async mode=>assert.equal((await fetch(provider+"/fixture/schedule-mode?stage="+mode,{method:"POST"})).status,204);
      const status=(state,n)=>until(()=>main.js(`(()=>{const p=document.querySelector("[data-testid=onedrive-schedule-status]");return p?.dataset.state===`+JSON.stringify(state)+`&&Number(p.dataset.rounds)>=`+String(n)+`})()`),"scheduled status "+state+" "+n);
      const initial=await snapshot();
      assert.deepEqual(initial,{"试用 文件.txt":createHash("sha256").update("original local namesake").digest("hex")});
      await setMode("broken");
      await main.click("[data-testid=onedrive-schedule-choose]");
      await until(()=>main.js(`(()=>{const b=[...document.querySelectorAll(".schedule-import button")].find(x=>x.textContent==="OneDrive 定时验证");if(!b||b.disabled)return false;b.click();return true})()`),"local folder picker absent");
      await until(()=>main.js(`document.querySelector(".schedule-import")?.textContent.includes("工作子目录 → OneDrive 定时验证")`),"fixed source/target not shown");
      const initialProvider=await counts();
      await main.click("[data-testid=onedrive-schedule-start]");
      await status("incomplete",1);
      assert.deepEqual(await snapshot(),initial);
      assert.equal((await counts()).Content,initialProvider.Content);
      await setMode("changed");
      await status("incomplete",2);
      assert.deepEqual(await snapshot(),initial);
      assert.equal((await counts()).Content,initialProvider.Content);
      await setMode("stable");
      await status("complete",3);
      const stored={...initial,"第二文件.txt":extraDigest};
      assert.deepEqual(await snapshot(),stored);
      assert.equal((await counts()).Content,initialProvider.Content+1);
      await status("complete",4);
      assert.deepEqual(await snapshot(),stored);
      assert.equal((await counts()).Content,initialProvider.Content+1);
      await setMode("throttled");
      await status("throttled",5);
      const frozen=await counts();
      await delay(3300); // shorter than Retry-After, longer than the fixture interval
      assert.deepEqual(await counts(),frozen);
      console.log("PASS scheduled OneDrive: bad continuation and changed cTag committed zero; stable pass stored exact bytes and kept namesake; repeated pass made no writes; 429 delayed Graph");
    }
    const before=await counts();
    await button("断开 Happy 连接|disconnect from Happy");
    await until(()=>main.js("!document.querySelector('.onedrive-entries') && !document.querySelector('.onedrive-panel [role=alert]')"),"disconnect did not clear browser state");
    if(scheduleEnabled) await delay(9400); // exceed Retry-After after disconnect
    assert.deepEqual(await counts(),before);
    await writeFile(path.join(home,"witness.json"),JSON.stringify(before),{mode:0o600});
    console.log("PASS real browser used both directory pages, narrowed access, and downloaded a byte-exact Chinese file; sibling and moved files refused; disconnect made zero provider calls");
  }else{
    const before=await counts();
    assert.equal(await main.js("!!document.querySelector('.onedrive-entries')"),false);
    await until(()=>main.js(`[...document.querySelectorAll(".onedrive-panel button")].some(e=>/准备连接|prepare connection/i.test(e.textContent) && !e.disabled)`),"restarted browser did not show disconnected state");
    const response=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();return await Promise.all(["list","download","export"].map(async action=>(await fetch("/api/onedrive/"+action,{method:"POST",headers:{"Content-Type":"application/json","X-Happy-Session":me.session.stamp},body:action==='export' ? '{"entries":[]}' : '{"itemId":"file"}'})).status))})()`);
    assert.deepEqual(response,[409,409,409]);
    if(scheduleEnabled){
      const state=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp};const s=await(await fetch("/api/onedrive/schedule/status",{headers:h})).json();const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const id=root.children.find(f=>f.name==="OneDrive 定时验证").id;const dir=await(await fetch("/api/files/folders?parent="+id,{headers:h})).json();return {active:s.active,state:s.state,hash:dir.items.find(f=>f.name==="第二文件.txt").sha256}})()`);
      assert.deepEqual(state,{active:false,state:"idle",hash:extraDigest});
      console.log("PASS scheduled job stayed inactive after process restart; imported file persisted");
    }

    if(pairEnabled){
      const check=await main.js(`(async()=>{const st=(await(await fetch("/api/account/me")).json()).session.stamp;const h={"X-Happy-Session":st};const j=await(await fetch("/api/onedrive/pair-schedule/status",{headers:h})).json();const root=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const f=root.children.find(x=>x.name==="OneDrive 双向验收");const d=await(await fetch("/api/files/folders?parent="+f.id,{headers:h})).json();return {active:j.active,state:j.state,hash:d.items.find(x=>x.name==="pair-inbound.txt").sha256}})()`);
      assert.deepEqual(check,{active:false,state:"idle",hash:createHash("sha256").update("owned Graph later inbound bytes").digest("hex")});
      const approved=await main.js(`(async()=>{const st=(await(await fetch("/api/account/me")).json()).session.stamp;const h={"X-Happy-Session":st,"Content-Type":"application/json"};const u=await(await fetch("/api/onedrive/upload/status",{headers:h})).json();return {pair:!!u.pairAvailable,configured:!!u.pairConfigured,phase:u.phase};})()`);
      assert.deepEqual(approved,{pair:stage==="restart",configured:true,phase:"idle"});
      if(stage==="cold")console.log("PASS independent cold state retained the enrolled owner and exact imports, but copying the journal marker did not restore the paired write boundary");
      else console.log("PASS genuine restart: paired work and grants did not revive; original local imported bytes survived");
    }
    if(importEnabled){
      const actual=await main.js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const rt=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const parent=rt.children.find(d=>d.name==="OneDrive 导入验证").id;const v=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();if(v.items.length!==1)return "wrong count";const f=v.items[0];const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});if(!r.ok)return r.status;return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",await r.arrayBuffer())),v=>v.toString(16).padStart(2,"0")).join("")})()`);
      assert.equal(actual,digest);
      console.log("PASS exact local OneDrive file read back by the original administrator after genuine process restart");
    }

    assert.deepEqual(await counts(),before);
    console.log("PASS fresh login after actual process restart could not access the old file and made no provider calls");
  }
  console.log((await main.call("Browser.getVersion")).product,stage,"trusted local TLS");
}catch(e){
  console.error(log);throw e;
}finally{
  for(const s of sockets)s.close();
  if(proc.exitCode===null){proc.kill("SIGTERM");await new Promise(r=>proc.once("exit",r));}
}
