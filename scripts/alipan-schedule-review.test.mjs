import assert from "node:assert/strict";
import vm from "node:vm";
import test from "node:test";

import fs from "node:fs";
// Real workspace controls against an in-memory Happy owner session.
const source=fs.readFileSync(new URL("../internal/server/regional_assets/workspace.js",import.meta.url),"utf8");
class Element {
  constructor(tag){ this.tag=tag; this.children=[]; this.dataset={}; this.listeners={}; }
  append(child){ this.children.push(child); child.parent=this; }
  get isConnected(){ return this.tag==="body" || !!this.parent?.isConnected; }
  replaceChildren(){ for(const child of this.children) child.parent=null; this.children=[]; }
  remove(){ this.parent.children=this.parent.children.filter(node=>node!==this); this.parent=null; }
  setAttribute(){}
  addEventListener(key,fn){ this.listeners[key]=fn; }
  click(){ return this.listeners.click(); }
  querySelector(sel){
    for (const part of sel.split(",")){
      const attr=/^\[data-([a-z-]+)\]$/.exec(part.trim());
      if(!attr)continue;
      const key=attr[1].replace(/-([a-z])/g,(_,letter)=>letter.toUpperCase());
      const match=this.all().find(node=>Object.hasOwn(node.dataset,key));
      if(match)return match;
    }
    return null;
  }
  querySelectorAll(){ return []; }
  all(){ return this.children.flatMap(child=>[child,...child.all()]); }
}

// Some shared scheduler terminals are currently produced only by other adapters.
// A well-formed receipt can be shown without granting a new start.
const blocked=["future-terminal","check-local","check-remote","check-prior","auth-failed","pair-account-changed",
 "pair-media-unavailable","pair-local-record-unverified","pair-round-limit","pair-stopped",
 "alipan-upload-unknown","alipan-scope-stopped","check-remote-roster","stopped-unknown"];
const restartable=["fresh-pair-stopped","fresh-check-remote-roster","fresh-alipan-scope-stopped"];
const checks=["proof-nav","proof-nav-late","proof-nav-retired","proof-nav-replaced","proof-verified","proof-unknown","proof-offline","proof-denied","proof-no-revision","proof-invalid",
 "proof-import","proof-multiple","proof-active","proof-changed-reply","proof-late","proof-detached","proof-late-outage",
 "proof-repeated","proof-hidden","proof-other-state","proof-child","proof-extra"];
for (const mode of [...checks,...blocked,...restartable,"future-no-rows","future-running","idle-positive-count","unresolved-no-row","safe-stopped","safe-complete","safe-after-issue","idle","active","stopped","uncertain","repeat","changed","late-folder","first-read","late-start","saved","saved-active","changed-before-click","unavailable","malformed","pending-issue","recovered","different-window","malformed-row","unknown-state"]) {
 test("Alipan reference pair schedule: "+mode,async()=>{
  const body=new Element("body"),root=new Element("main"),notice=new Element("p");
  body.append(root);body.append(notice);
  const ticks=[],calls=[];
  const pane=()=>root.all().find(x=>x.id==="provider-alipan-reference");
  const panel=()=>pane().all().find(x=>x.dataset.scheduleDirection==="pair");
  const action=key=>panel().querySelector("[data-schedule-"+key+"]");
  const row={name:"z.bin",direction:"upload",state:"unknown"};
  const idle={active:false,state:"idle",rounds:0,uploaded:0,imported:0,kept:0,totalUploaded:0,totalImported:0};
  const active={...idle,state:"scanning",active:true,source:"local",destination:"approved",windowEnds:"2026-12-13T08:55:00Z"};
  const issue={...active,active:false,state:"alipan-upload-unknown",pairRows:[row]};
  const revision="a".repeat(48);
  const original={...issue,alipanReceiptRevision:revision};
  const saved=mode.startsWith("saved");
  const selection="ali-view."+"a".repeat(32);
  const preset={id:"f".repeat(48),remote:"approved / docs",local:{id:"root",revision:3,name:"local",parent:""}};
  const completed={...active,state:"complete",active:false,rounds:1,uploaded:1,totalUploaded:1};
  const stopped={...completed,state:"stopped",pairRows:[{...row,state:"verified"}]};
  let status=mode==="safe-complete"?completed:["repeat","changed","safe-stopped","different-window"].includes(mode)?stopped:idle;
  if(checks.includes(mode)){
   status=original;
   if(mode==="proof-no-revision")status=issue;
   if(mode==="proof-invalid")status={...original,alipanReceiptRevision:revision.slice(1)};
   if(mode==="proof-import")status={...original,pairRows:[{...row,direction:"import"}]};
   if(mode==="proof-multiple")status={...original,pairRows:[row,{...row,name:"b.bin"}]};
   if(mode==="proof-active")status={...original,active:true};
   if(mode==="proof-other-state")status={...original,state:"pair-stopped"};
   if(mode==="proof-child")status={...original,destination:"approved / child"};
  }
  const next=()=>new Promise(resolve=>setImmediate(resolve));
  const deferred=()=>{let done;const promise=new Promise(resolve=>{done=resolve});return {promise,done}};
  const hold=deferred();
  const prefix="/api/cloud-storage/alipan-reference/";
  let first=true;
  const reply=data=>({status:200,ok:true,redirected:false,json:async()=>structuredClone(data)});
  const fetch=async(url,init)=>{
   if(url==="/api/state")return reply({sessionStamp:"owned"});
   if(url==="/api/files/folders?parent=root"){
    if(mode==="late-folder")await hold.promise;
    return reply({current:{id:"root",revision:3,name:"local",parent:""},version:2,generation:1,children:[]});
   }
   if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=url.slice(prefix.length);
   if(op==="status")return reply({available:true,connected:true,authorized:true,alipanQR:true,alipanWrite:true,folder:"approved"});
   if(op==="pair-preset")return reply({preset:saved?preset:null});
   if(op==="folder/list"){
    const catalog={coverage:"authorized-subset",up:""};
    if(!JSON.parse(init.body).handle)return reply({...catalog,path:[],entries:[{id:"child",name:"docs",kind:"folder"}]});
    return reply({...catalog,path:["docs"],selection,entries:[]});
   }
   if(op==="pair-schedule/status"){
    if(mode==="first-read"&&first){first=false;await hold.promise}
    if(status===null)throw Error("offline");
    return reply(status);
   }
   calls.push([op,JSON.parse(init.body)]);
   if(op==="pair-schedule/check"){
    if(["proof-late","proof-late-outage","proof-repeated","proof-nav-late"].includes(mode))await hold.promise;
    if(mode==="proof-offline")throw Error("offline");
    if(mode==="proof-denied")return {ok:false,status:412};
    if(mode==="proof-extra")return reply({receiptRevision:revision,state:"verified",name:"b.bin"});
    return reply({receiptRevision:mode==="proof-changed-reply"?"b".repeat(48):revision,state:mode==="proof-unknown"?"unknown":"verified"});
   }
   if(mode==="late-start")await hold.promise;
   return reply(active);
  };
  const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)};
  await vm.runInNewContext(source,{fetch,queueMicrotask,structuredClone,window:{clearTimeout(){},setInterval:fn=>ticks.push(fn)},
   document:doc});
  await next();
  const poll=async state=>{status=state;await Promise.all(ticks.map(fn=>fn()));await next()};
  if(checks.includes(mode)){
   assert.deepEqual(calls,[]);
   const check=action("proof"),result=()=>action("proof-result");
   assert.equal(action("choose").hidden,true);
   if(["proof-no-revision","proof-invalid","proof-import","proof-multiple","proof-active","proof-other-state"].includes(mode)){
    assert.equal(check,null);return;
   }
   assert.ok(check?.textContent.includes(row.name));
   const replacement={...original,alipanReceiptRevision:"b".repeat(48)};
   if(mode.startsWith("proof-nav")){
    const request=check.click();
    if(mode!=="proof-nav-late"){
     await request;
     assert.equal(result().dataset.outcome,"verified");
    }
    const first=[["pair-schedule/check",{receiptRevision:revision}]];
    assert.deepEqual(calls,first);
    await pane().all().find(n=>n.dataset.action==="alipan-reference-browse").click();
    assert.equal(action("proof"),null,"the previous review must disappear before the next poll");
    assert.equal(result(),null);
    await pane().all().find(n=>n.dataset.action==="alipan-folder-open").click();
    await next();
    hold.done();await request;await check.click();
    assert.equal(action("proof"),null);
    assert.equal(result(),null);
    assert.deepEqual(calls,first,"navigation must not recheck the provider");
    await poll(mode==="proof-nav-retired"?issue:mode==="proof-nav-replaced"?replacement:original);
    assert.equal(action("choose").hidden,true);
    assert.equal(action("start"),null);
    assert.equal(action("receipt").dataset.state,"alipan-upload-unknown");
    assert.deepEqual(calls,first);
    if(mode==="proof-nav-retired"){
     assert.equal(action("proof"),null);assert.equal(result(),null);return;
    }
    const fresh=action("proof");
    assert.ok(fresh&&fresh!==check);
    assert.equal(result().dataset.outcome,undefined);
    await check.click();
    assert.deepEqual(calls,first);
    if(mode==="proof-nav-replaced")return;
    await fresh.click();
    assert.deepEqual(calls,[...first,...first]);
    assert.equal(result().dataset.outcome,"verified");
    assert.equal(action("start"),null);
    return;
   }
   if(mode==="proof-detached")await poll(replacement);
   if(mode==="proof-hidden")doc.hidden=true;
   const request=check.click();
   if(mode==="proof-detached"||mode==="proof-hidden"){await request;assert.deepEqual(calls,[]);return}
   if(mode==="proof-late")await poll(replacement);
   if(mode==="proof-late-outage")await poll(null);
   if(mode==="proof-repeated"){await poll(original);await check.click()}
   hold.done();await request;
   assert.deepEqual(calls,[["pair-schedule/check",{receiptRevision:revision}]]);
   if(mode==="proof-late"||mode==="proof-late-outage"){
    assert.notEqual(result()?.dataset.outcome,"verified");return;
   }
   const expected=["proof-verified","proof-repeated","proof-child"].includes(mode)?"verified":"unknown";
   assert.equal(result()?.dataset.outcome,expected);
   assert.ok(result().textContent.includes(row.name));
   await poll(status);
   assert.equal(result()?.dataset.outcome,expected);
   assert.equal(action("receipt").dataset.state,"alipan-upload-unknown");
   assert.ok(panel().all().some(n=>n.tag==="li"&&n.dataset.outcome==="unknown"));
   assert.equal(action("choose").hidden,true);
   assert.equal(action("start"),null);
   assert.equal(calls.length,1);return;
  }
  if(mode==="first-read"){
   assert.equal(action("choose").hidden,true);
   status=active;hold.done();await next();
   assert.equal(action("stop").hidden,false);assert.deepEqual(calls,[]);return;
  }
  if(saved){
   assert.equal(action("choose").hidden,true);
   await pane().all().find(n=>n.dataset.action==="alipan-reference-browse").click();
   await pane().all().find(n=>n.dataset.action==="alipan-folder-open").click();
   await next();
  }else assert.equal(action("choose").hidden,false);
  const opening=(saved?panel().querySelector("[data-baidu-preset-use]"):action("choose")).click();
  if(mode==="late-folder"){
   await poll(issue);hold.done();await opening;
   assert.equal(action("start"),null);assert.deepEqual(calls,[]);return;
  }
  await opening;
  const start=action("start");
  assert.ok(start);
  if(restartable.includes(mode)){
   await poll({...completed,state:mode.slice(6)});
   await start.click();
   assert.deepEqual(calls,[]);
   assert.equal(action("start"),null);
   assert.equal(action("choose").hidden,false);
   await action("choose").click();await action("start").click();
   assert.equal(calls.length,1);return;
  }
  if(mode==="idle-positive-count")await poll({...idle,rounds:1});
  if(["future-no-rows","future-running","unresolved-no-row"].includes(mode)){
   const state=mode==="unresolved-no-row"?"alipan-upload-unknown":"future-state";
   const running=mode==="future-running";
   await poll({...completed,active:running,state});
   assert.equal(action("receipt").dataset.state,state);
   assert.equal(action("stop").hidden,!running);
   assert.equal(action("choose").hidden,true);
  }
  if(blocked.includes(mode)){
   const state=mode==="stopped-unknown"?"stopped":mode;
   await poll(active);
   await poll({...issue,state,totalUploaded:1,rounds:1});
   assert.equal(action("receipt").dataset.state,state);
   assert.equal(action("receipt").dataset.totalUploaded,1);
   assert.ok(panel().all().some(n=>n.dataset.outcome==="unknown"&&n.textContent.startsWith("z.bin")));
   assert.equal(action("choose").hidden,true);
   assert.equal(action("stop").hidden,true);
   await action("choose").click();
  }
  if(mode==="safe-after-issue"){
   await poll(issue);await poll(issue);
   assert.equal(action("choose").hidden,true);
   await poll(idle);await start.click();
   assert.deepEqual(calls,[]);
   await action("choose").click();await action("start").click();
   assert.equal(calls.length,1);return;
  }
  if(mode==="active"||mode==="stopped"||mode==="saved-active"){
   await poll(active);
   if(mode==="stopped")await poll({...active,active:false,state:"stopped"});
  }
  if(mode==="uncertain"||mode==="pending-issue")await poll(issue);
  if(mode==="repeat")await poll(stopped);
  if(mode==="changed")await poll({...stopped,pairRows:[{...row,state:"verified",name:"different.bin"}]});
  if(mode==="changed-before-click")status=issue;
  if(mode==="different-window")await poll({...stopped,windowEnds:"2026-12-13T09:05:00Z"});
  if(mode==="unknown-state")await poll({...idle,state:"unknown"});
  if(mode==="malformed-row")await poll({...issue,pairRows:[null]});
  if(mode==="malformed")await poll({...idle,active:""});
  if(["unavailable","pending-issue","recovered"].includes(mode)){
   await poll(null);
   if(mode==="pending-issue")assert.ok(panel().all().some(n=>n.dataset.outcome==="unknown"&&n.textContent.startsWith("z.bin")));
   if(mode==="recovered"){
    await poll(idle);
    await start.click();
    assert.deepEqual(calls,[]);
    await action("choose").click();
    await action("start").click();
    assert.equal(calls.length,1);
    return;
   }
  }
  if(mode==="late-start"){
   const send=start.click();await next();
   await action("choose").click();
   const fresh=action("start");hold.done();await send;
   assert.equal(fresh,null);
   assert.equal(calls.length,1);return;
  }
  await start.click();
  if(mode==="saved"){
   assert.deepEqual(calls,[["pair-schedule/start",{confirm:true,remoteFolder:selection,localSource:{parent:"root",parentRevision:3,version:2,generation:1},presetId:preset.id}]]);
  }else if(["idle","repeat","safe-complete","safe-stopped"].includes(mode)){
   assert.deepEqual(calls,[["pair-schedule/start",{confirm:true,remoteFolder:"approved",localSource:{parent:"root",parentRevision:3,version:2,generation:1}}]]);
  }else{
   assert.deepEqual(calls,[]);
   assert.equal(action("start"),null);
  }
 });
}
