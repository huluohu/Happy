import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Runs the shipping workspace script against a socket-free DOM/transport fixture.
// It does not exercise the Go server, Chromium or the Baidu service.
const source = fs.readFileSync(
  new URL("../internal/server/regional_assets/workspace.js", import.meta.url),
  "utf8",
);
const localeSource = fs.readFileSync(
  new URL("../internal/server/regional_assets/locales.js", import.meta.url),
  "utf8",
);
const otherProviderStatus = new Set([
  "google", "dropbox", "alipan-reference", "alipan-open", "115-open",
  "115-reference", "quark-reference",
].map(provider => `/api/cloud-storage/${provider}/status`));
const names = {
  edit:"data-baidu-preset-edit", editSave:"data-baidu-preset-apply-edit",
  editDenied:"data-baidu-preset-edit-denied", paused:"data-baidu-preset-paused",
  use:"data-baidu-preset-use", forget:"data-baidu-preset-forget",
  choose:"data-schedule-choose", start:"data-schedule-start"
};
class Element {
  constructor(tag, parent=null) {
    this.tag=tag; this.parent=parent; this.children=[]; this.dataset={}; this.listeners={};
  }
  get isConnected() {return this.tag==="body"||!!this.parent?.isConnected;}
  append(node){ node.parent=this;this.children.push(node); }
  replaceChildren(){ for(const child of this.children)child.parent=null;this.children=[]; }
  setAttribute(){}
  addEventListener(k,fn){this.listeners[k]=fn;}
  click(){return this.listeners.click?.();}
  querySelector(q){return this.querySelectorAll(q)[0]??null;}
  querySelectorAll(q){
    const rules=q.split(",").map(x=>/^\[data-([a-z-]+)(?:=([^\]]+))?\]$/.exec(x.trim()));
    assert.ok(rules.every(Boolean),q);
    const found=[];
    const visit=node=>{
      for(const child of node.children){
        if(rules.some(([,key,value])=>{
          const k=key.replace(/-([a-z])/g,(_,x)=>x.toUpperCase());
          return Object.hasOwn(child.dataset,k)&&(value===undefined||value===child.dataset[k]);
        }))found.push(child);
        visit(child);
      }
    };
    visit(this);
    return found;
  }
}
const a="a".repeat(48), b="b".repeat(48), c="c".repeat(48), d="d-"+"1".repeat(32);
const rootFolder={id:"root",name:"root",parent:"",revision:1};
const child={id:d,name:"new folder",parent:"root",revision:2};
const original={id:a,remote:"/approved",local:rootFolder};
const updated={id:b,remote:"/approved",local:child};
const grantA="A".repeat(43), grantB="B".repeat(43);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
async function scenario(kind){
  const journalReceipt=typeof kind==="object"?kind:null;
  const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
  body.append(root);body.append(feedback);
  const traces=[], intervals=[], unexpected=[];
  let pairReceipt=journalReceipt?.initial;
  let record=original, lost, readbackBlocked=false, readOnly=false, grant=grantA, folderReads=0;
  const result=(wire,status=200)=>({ok:status===200,status,json:async()=>structuredClone(wire)});
  const fetch=async(url,init)=>{
    const method=init?.method??"GET";
    traces.push([url,method]);
    const reject=reason=>{
      unexpected.push({method,url,reason});
      throw Error(reason);
    };
    if(url==="/api/state"&&method==="GET")return result({sessionStamp:"local-fixture"});
    if(init?.headers?.["X-Happy-Session"]!=="local-fixture")return reject("unexpected session");
    if(method==="GET"&&(url==="/api/files/folders?parent=root"||url==="/api/files/folders?parent="+d)){
      folderReads++;
      return result({current:url.endsWith("root")?rootFolder:child,children:url.endsWith("root")?[child]:[],version:3,generation:1});
    }
    const prefix="/api/cloud-storage/baidu/";
    if(!url.startsWith(prefix)){
      if(method==="GET"&&otherProviderStatus.has(url))return result({available:false});
      if(method==="GET"&&url==="/api/cloud-storage/quark-reference/schedule/status")
        return result({active:false,state:"idle"});
      return reject("unexpected provider action");
    }
    const route=url.slice(prefix.length);
    if(method!==(route==="pair-preset/save"?"POST":"GET"))return reject("unexpected request method");
    switch(route){
    case "setup/status":return result({mode:"managed-sync",settingsEditable:false});
    case "status":return result({available:true,connected:!readOnly,directory:true,folder:"/approved",baiduScheduleUpload:!readOnly,baiduDirectoryGrant:grant});
    case "schedule/status":case "upload-schedule/status":return result({active:false,state:"idle"});
    case "pair-schedule/status":return result(pairReceipt??{active:false,state:readOnly?"auth-failed":"idle"});
    case "pair-preset":{
      if(kind==="changed-grant-during-read"&&record.id===b)grant=grantB;
      return readbackBlocked?result({},503):result({preset:record});
    }
    case "pair-preset/save":{
      assert.equal(init.method,"POST");
      assert.deepEqual(JSON.parse(init.body),{id:a,local:{parent:d,parentRevision:2,version:3,generation:1}});
      if(kind==="denied")return result({},409);
      record=kind==="raced"?{...updated,id:c}:updated;
      if(kind==="ack")return result({preset:updated});
      if(kind==="changed-grant")grant=grantB;
      if(kind==="readback")readbackBlocked=true;
      return new Promise((_,reject)=>{lost=()=>reject(Error("owned fixture dropped transport reply"));});
    }
    default:return reject("unexpected request route");
    }
  };
  const env={
    fetch,queueMicrotask,structuredClone,setTimeout,
    document:{getElementById:key=>key==="workspace"?root:feedback,createElement:t=>new Element(t),hidden:false,
      documentElement:{lang:""}, querySelector:()=>null, querySelectorAll:()=>[]},
    window:{setInterval:fn=>intervals.push(fn),clearTimeout,setTimeout},
    localStorage:{getItem:()=>JSON.stringify({locale:"zh-Hans"})}
  };
  const vmOptions={contextCodeGeneration:{strings:false,wasm:false}};
  if(journalReceipt)vm.runInNewContext(localeSource,env,vmOptions);
  await vm.runInNewContext(source,env,vmOptions);
  await tick();
  const panel=root.children.find(x=>x.id==="provider-baidu").querySelector("[data-schedule-direction=pair]");
  const button=id=>panel.querySelector("["+names[id]+"]");
  if(journalReceipt){
    const check=()=>panel.querySelector("[data-baidu-scheduled-check]");
    const stop=()=>panel.querySelector("[data-schedule-stop]");
    const receipt=()=>panel.querySelector("[data-schedule-receipt]");
    const authorityReads=()=>traces.filter(([url,method])=>method==="GET"&&url==="/api/cloud-storage/baidu/status").length;
    assert.equal(receipt().dataset.state,journalReceipt.initial.state);
    const stale=check();
    assert.equal(!!stale,journalReceipt.initial.state==="check-remote","only a genuinely confirmable exact receipt offers a check");
    if(journalReceipt.after){
      const authorityBefore=authorityReads();
      pairReceipt=journalReceipt.after;
      for(const refresh of intervals)await refresh();
      await tick();
      assert.equal(receipt().dataset.state,pairReceipt.state);
      if(stale)await stale.listeners.click();
      assert.equal(authorityReads(),authorityBefore,"local record problem must not refresh provider authority");
    }
    assert.equal(check(),null,"no exact verification action for failed local evidence or ordinary completion");
    assert.equal(panel.querySelector("[data-baidu-scheduled-verifier]"),null);
    assert.equal(stop().hidden,true,"not running or waiting to retry");
    assert.equal(button("start"),null,"does not pick or start a pair from a status update");
    assert.match(button("paused").textContent,/root/,"existing local saved pair remains visible and paused");
    assert.deepEqual(traces.filter(([,m])=>m==="POST"),[],"status never starts sync, retries or reauthorizes");
    assert.deepEqual(unexpected,[]);
    if(pairReceipt.state==="pair-local-record-unverified"){
      const text=receipt().textContent;
      assert.ok(/本地/.test(text)&&/原始文件/.test(text)&&/(不要|请勿|勿).{0,4}(重传|重新上传)/.test(text)&&!/重新授权后|请重新授权|重试/.test(text),
        "BAIDU_LOCAL_RECORD_GUIDANCE_MISSING: "+text);
    }else{
      assert.match(receipt().textContent,/本轮完成|完成/);
      assert.doesNotMatch(receipt().textContent,/记录无法|原始文件/);
    }
    return;
  }
  const assertNoOtherPosts=()=>assert.deepEqual(traces.filter(([,m])=>m==="POST"),[["/api/cloud-storage/baidu/pair-preset/save","POST"]]);
  await button("edit").click();
  const picker=panel.querySelector("[data-schedule-target]");
  await picker.children.find(x=>x.textContent===child.name).click();
  const first=button("editSave");
  const sending=first.click();
  if(lost){
    assert.equal(record.local.id,d);
    const stale=button("editSave");
    if(stale)await stale.listeners.click();
    else await first.listeners.click();
    assertNoOtherPosts();
    if(kind==="readonly"){readOnly=true;grant=grantB;}
    lost();
  }
  await sending;
  await tick();
  assertNoOtherPosts();
  assert.equal(button("start"),null);
  switch(kind){
  case "ack":
    assert.equal(feedback.textContent,"baiduPresetSaved");
    assert.match(button("paused").textContent,/new folder/);
    break;
  case "denied":
    assert.match(button("paused").textContent,/root/);
    assert.notEqual(button("editSave"),first);
    assert.equal(button("editDenied").textContent,"baiduPresetDenied");
    assert.equal(folderReads,3,"folder review refreshed before any allowed manual retry");
    break;
  case "lost":case "raced":
    assert.equal(feedback.textContent,"baiduPresetEditUnconfirmed");
    assert.match(button("paused").textContent,/new folder/);
    assert.equal(button("editSave"),null);
    break;
  case "changed-grant":case "changed-grant-during-read":
    assert.equal(button("editSave"),null);
    assert.equal(button("use"),null);
    assert.equal(button("forget"),null);
    assert.equal(button("choose").hidden,true);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    break;
  case "readonly":
    assert.match(button("paused").textContent,/new folder/);
    assert.ok(panel.querySelector("[data-baidu-preset-read-only]"));
    for(const action of ["edit", "editSave", "use", "forget", "choose", "start"])assert.equal(button(action),null);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    await first.listeners.click(); // Detached stale handler cannot write.
    break;
  case "readback":
    assert.equal(button("editSave"),null);
    assert.equal(button("use"),null);
    assert.equal(button("forget"),null);
    assert.equal(button("choose").hidden,true);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    readbackBlocked=false;
    for(const refresh of intervals)await refresh();
    await tick();
    assert.equal(feedback.textContent,"baiduPresetEditUnconfirmed");
    assert.match(button("paused").textContent,/new folder/);
    break;
  }
  assertNoOtherPosts();
  assert.deepEqual(unexpected,[],"fixture saw requests outside its exact local allowlist");
}
for(const [kind,label] of Object.entries({
  lost:"reads the current paused pair after a lost save reply without attributing it",
  ack:"reports a save only after receipt and current pair match",
  raced:"does not attribute a concurrently changed preset with the same folder",
  denied:"refreshes the reviewed folder before allowing a new manual attempt",
  readback:"holds actions on failed readback until a valid local observation",
  "changed-grant":"does not enable actions after grant replacement",
  "changed-grant-during-read":"rechecks the grant after the local pair read",
  readonly:"still displays the local pair in read-only restore without offering actions",
}))test(`Baidu paused edit: ${label}`,()=>scenario(kind));

const completedPair={state:"complete",active:false,source:"root",destination:"/approved",rounds:1,
  copied:0,kept:1,uploaded:0,imported:1,totalUploaded:0,totalImported:1};
const stoppedLocal={...completedPair,state:"pair-local-record-unverified",imported:0,totalImported:0,pairRows:[
  {name:"original.txt",direction:"upload",state:"not-started"},{name:"pending.txt",direction:"import",state:"not-started"}
]};
const exactCold={...stoppedLocal,state:"check-remote",checkUploadName:"original.txt",pairRows:[
  {name:"original.txt",direction:"upload",state:"unknown"},{name:"pending.txt",direction:"import",state:"not-started"}
]};
test("Baidu local journal receipt: unavailable original gives local-only paused guidance",()=>scenario({initial:stoppedLocal}));
test("Baidu local journal receipt: a different original suppresses stale exact action without auto-start",()=>scenario({
  initial:exactCold,after:{...stoppedLocal,checkUploadName:"original.txt"}
}));
test("Baidu local journal receipt: ordinary unrelated namesake still completes without a recovery action",()=>scenario({initial:completedPair}));
