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
  setAttribute(k,v){if(k.startsWith("data-"))this.dataset[k.slice(5).replace(/-([a-z])/g,(_,letter)=>letter.toUpperCase())]=v;}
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

for(const mode of ["verified","child","unknown","different-name","missing-digest","redirected","detached","late","changed-input","no-approval","empty","hidden","older","stale-opener","repeat","hidden-response"]){
 test("Alipan read-only receipt: "+mode,async()=>{
  const body=new Element("body"),root=new Element("main"),notice=new Element("p");
  body.append(root);body.append(notice);
  const pane=()=>root.all().find(x=>x.id==="provider-alipan-reference");
  const pick=key=>pane().querySelector("[data-alipan-"+key+"]");
  const button=key=>pane().all().find(x=>x.tag==="button"&&x.textContent===key);
  const browse=()=>pane().all().find(x=>x.dataset.action==="alipan-reference-browse").click();
  const ticks=[],events=[];
  const prefix="/api/cloud-storage/alipan-reference/";
  const name="lost.bin",selection="ali-view."+"a".repeat(32),digest="f".repeat(64);
  const next=()=>new Promise(resolve=>setImmediate(resolve));
  let pending=false,connected=false,done;
  const hold=new Promise(resolve=>{done=resolve});
  const reply=data=>({status:200,ok:true,redirected:false,json:async()=>structuredClone(data)});
  const fetch=async(url,init)=>{
   if(url==="/api/state")return reply({sessionStamp:"owned"});
   if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=url.slice(prefix.length);
   if(op==="status")return reply({available:true,connected,authorized:connected,awaiting:pending,alipanQR:true,
    alipanQROrigin:"https://127.0.0.1:4431",alipanWrite:false,alipanRecovery:true,folder:"approved"});
   if(op==="pair-preset")return reply({preset:null});
   const input=init.body?JSON.parse(init.body):null;
   events.push([op,input]);
   if(op==="begin"){pending=true;return reply({url:"https://127.0.0.1:4431/owned-reference/qr-card",handle:"a".repeat(43)})}
   if(op==="qr/poll"){pending=false;connected=mode!=="no-approval";return reply({state:connected?"LoginSuccess":"QRCodeExpired"})}
   if(op==="folder/list"){
    const common={coverage:"authorized-subset",up:""};
    return reply(input.handle?{...common,path:["docs"],selection,entries:[]}:
      {...common,path:[],entries:[{id:"child",name:"docs",kind:"folder"}]});
   }
   if(op==="write/check"){
    if(["late","changed-input","repeat","hidden-response"].includes(mode))await hold;
    return {...reply({name:mode==="different-name"?"other.bin":name,state:mode==="unknown"?"unknown":"verified",
     sha256:mode==="missing-digest"?undefined:digest}),redirected:mode==="redirected"};
   }
   throw Error("unexpected request");
  };
  const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)};
  await vm.runInNewContext(source,{fetch,URL,queueMicrotask,structuredClone,window:{clearTimeout(){},setInterval:fn=>ticks.push(fn)},document:doc});
  await next();
  assert.deepEqual(events,[]);
  assert.equal(pick("check"),null);
  await button("alipanQRBegin").click();
  await button("alipanQRPoll").click();
  await next();
  assert.deepEqual(events,[["begin",{}],["qr/poll",{handle:"a".repeat(43)}]]);
  if(!connected){assert.equal(pick("check"),null);return}
  events.length=0;
  assert.equal(pick("open"),null);
  assert.equal(pane().querySelector("[data-schedule-start]"),null);
  await browse();
  await pane().all().find(x=>x.dataset.action==="alipan-folder-open").click();
  assert.equal(pick("child-open"),null);
  assert.ok(!pane().all().some(x=>x.dataset.action==="alipan-child-pair-open"));
  assert.equal(events.length,2);assert.ok(events.every(([op])=>op==="folder/list"));
  events.length=0;
  if(mode==="verified")await browse();
  if(mode==="stale-opener"){
   const open=pick("child-check");
   await browse();await open.click();
   assert.equal(pick("check-name"),null);return;
  }
  await pick(mode==="verified"?"check":"child-check").click();
  const input=pick("check-name"), submit=pick("check-submit");
  input.value=mode==="empty"?"":name;
  await Promise.all(ticks.map(fn=>fn()));await next();
  assert.ok(!events.some(([op])=>op==="write/check"));
  if(mode==="detached")await browse();
  if(mode==="older")await pick("child-check").click();
  if(mode==="hidden")doc.hidden=true;
  events.length=0;
  const request=submit.click();
  const repeat=mode==="repeat"?submit.click():null;
  if(mode==="hidden-response")doc.hidden=true;
  if(mode==="late")await browse();
  if(mode==="changed-input")input.value="other.bin";
  done();await Promise.all([request,repeat]);
  if(["detached","older","hidden","empty"].includes(mode)){
   assert.deepEqual(events,[]);return;
  }
  const expected={name,...(mode==="verified"?{}:{selection})};
  assert.deepEqual(events.filter(([op])=>op!=="folder/list"),[["write/check",expected]]);
  if(["late","changed-input","hidden-response"].includes(mode)){assert.notEqual(pick("result")?.dataset.alipanResult,"verified");return}
  const state=["verified","child","repeat"].includes(mode)?"verified":"unknown";
  assert.equal(pick("result")?.dataset.alipanResult,state);
  assert.ok(pick("result").textContent.includes(name));
  assert.ok(!pick("result").textContent.includes(digest));
  assert.equal(pane().querySelector("[data-schedule-start]"),null);
 });
}
