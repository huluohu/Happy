import assert from "node:assert/strict";
import { Blob } from "node:buffer";
import { createHash, webcrypto } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Exercise the shipping script with in-memory responses. No provider or socket.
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
  querySelector(){ return null; }
  querySelectorAll(){ return []; }
  all(){ return this.children.flatMap(child=>[child,...child.all()]); }
}

for(const mode of ["download","import","empty","missing","timestamp-only","wrong-name","wrong-version",
  "wrong-id","wrong-length","bad-body","redirect","stale","late","late-import"]) {
  test("Alipan official reviewed row: "+mode,async()=>{
    const root=new Element("main"), body=new Element("body"), notice=new Element("p");
    body.append(root);body.append(notice);
    const content=new TextEncoder().encode(mode==="empty"?"":"first");
    const digest=createHash("sha256").update(content).digest("hex");
    const file={id:"owned-file",kind:"binary",name:"资料+备份%.txt",version:"ali-v1."+"a".repeat(64),bytes:content.length};
    if(mode==="missing")delete file.version;
    if(mode==="timestamp-only")file.version="2026-12-06T00:00:00Z";
    const sent=[], saved=[];
    const action=name=>root.all().find(node=>node.dataset.action==="alipan-open-"+name);
    const reply=data=>({ok:true,status:200,redirected:false,json:async()=>structuredClone(data)});
    const prefix="/api/cloud-storage/alipan-open/";
    const fetch=async(url,init)=>{
      if(url==="/api/state")return reply({sessionStamp:"owned-session"});
      if(url==="/api/files/folders?parent=root")return reply({current:{id:"root",revision:3},version:2,generation:1,children:[]});
      if(url===prefix+"status")return reply({available:true,connected:true,authorized:true,folder:"approved"});
      if(url===prefix+"list")return reply({coverage:"authorized-subset",entries:[mode==="empty"?{...file,bytes:undefined}:file]});
      if(init.method!=="POST")return reply({available:false,active:false,state:"idle"});
      sent.push([url,JSON.parse(init.body),init.headers["X-Happy-Session"]]);
      if(url===prefix+"import")return reply({name:file.name,bytes:file.bytes,sha256:digest});
      const headers={
        "X-Happy-Alipan-ID":mode==="wrong-id"?"other":file.id,
        "X-Happy-Alipan-Version":mode==="wrong-version"?"ali-v1."+"b".repeat(64):file.version,
        "X-Happy-Alipan-Name":encodeURIComponent(mode==="wrong-name"?"other.txt":file.name),
        "Content-Length":String(mode==="wrong-length"?8:file.bytes),
        "X-Happy-SHA256":digest,
      };
      return {ok:mode!=="stale",status:mode==="stale"?409:200,redirected:mode==="redirect",headers:{get:key=>headers[key]},
        arrayBuffer:async()=>{
          if(mode==="late")await action("browse").click();
          return mode==="bad-body"?new TextEncoder().encode("later").buffer:content.buffer;
        }};
    };
    await vm.runInNewContext(source,{fetch,crypto:webcrypto,queueMicrotask,URL,Blob,structuredClone,setTimeout:fn=>queueMicrotask(fn),
      window:{setInterval(){}},document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>{
        const node=new Element(tag);
        if(tag==="a")node.click=()=>saved.push(node.download);
        return node;
      }}},{contextCodeGeneration:{strings:false,wasm:false}});
    await action("browse").click();
    if(mode==="missing"||mode==="timestamp-only"){
      assert.ok(root.all().some(node=>node.textContent===file.name));
      assert.equal(action("download"),undefined);
      assert.equal(action("import-choose"),undefined);
      assert.deepEqual(sent,[]);
    }else if(mode==="import"||mode==="late-import"){
      await action("import-choose").click();
      const confirm=action("import-confirm");
      assert.ok(confirm);
      assert.deepEqual(sent,[]);
      if(mode==="late-import")await action("browse").click();
      await confirm.click();
      assert.deepEqual(sent,mode==="late-import"?[]:[[prefix+"import",{selected:file,
        destination:{parent:"root",name:file.name,parentRevision:3,version:2,generation:1},confirm:true},"owned-session"]]);
    }else{
      await action("download").click();
      assert.deepEqual(sent,[[prefix+"download",file,"owned-session"]]);
    }
    assert.deepEqual(saved,["download","empty"].includes(mode)?[file.name]:[]);
  });
}

for(const mode of ["list","download","connected","other-folder","pending","authorized","no-status","redirect",
  "other-conflict","forbidden","superseded","new-picker","new-list","prior-picker","prior-receipt"]) {
  test("Alipan official recovery: "+mode,async()=>{
    const root=new Element("main"),body=new Element("body"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(node=>node.id==="provider-alipan-open");
    const action=name=>pane().all().find(node=>node.dataset.action==="alipan-open-"+name);
    const authorize=()=>pane().all().find(node=>node.tag==="button"&&node.textContent==="authorize");
    const file={id:"owned-file",kind:"binary",name:"one.txt",version:"ali-v1."+"a".repeat(64),bytes:5};
    const reply=(data,status=200,redirected=false)=>({ok:status===200,status,redirected,json:async()=>data});
    const prefix="/api/cloud-storage/alipan-open/",calls=[];
    const disconnected={available:true,connected:false,folder:"approved"};
    const connected={...disconnected,connected:true,authorized:true};
    const fetch=async(url,init)=>{
      if(url==="/api/state")return reply({sessionStamp:"owned-session"});
      if(url==="/api/files/folders?parent=root")return reply({current:{id:"root",revision:3},version:2,generation:1,children:[]});
      if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status"){
        if(calls.length===1)return reply(connected);
        if(mode==="superseded")await action("browse").click();
        if(mode==="new-picker")await action("import-choose").click();
        if(mode==="no-status")return reply({},503);
        if(mode==="connected")return reply(connected);
        if(mode==="other-folder")return reply({...disconnected,folder:"other"});
        if(mode==="pending")return reply({...disconnected,awaiting:true});
        if(mode==="authorized")return reply({...disconnected,authorized:true});
        return reply(disconnected,200,mode==="redirect");
      }
      if(op==="list"&&mode!=="list")return reply({coverage:"authorized-subset",entries:[file]});
      if(op==="import")return reply({name:file.name,bytes:file.bytes,sha256:"b".repeat(64)});
      if(op==="download"&&mode==="new-list")await action("browse").click();
      return reply({code:mode==="other-conflict"?"other":"cloud_storage_operation_refused"},mode==="forbidden"?403:409);
    };
    await vm.runInNewContext(source,{fetch,queueMicrotask,URL,structuredClone,window:{setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    assert.equal(authorize(),undefined);
    await action("browse").click();
    if(mode.startsWith("prior-"))await action("import-choose").click();
    if(mode==="prior-receipt")await action("import-confirm").click();
    const original=action("download");
    if(mode!=="list")await original.click();
    const expected=["status","list"];
    if(mode==="prior-receipt")expected.push("import");
    if(mode!=="list")expected.push("download");
    if(!["other-conflict","forbidden","new-list"].includes(mode))expected.push("status");
    if(["superseded","new-list"].includes(mode))expected.push("list");
    if(mode==="list"||mode==="download"){
      assert.ok(authorize());
      assert.equal(action("browse"),undefined);
      assert.equal(notice.textContent,"alipanOpenReconnect");
      if(original)await original.click();
    }else{
      assert.equal(authorize(),undefined);
      assert.ok(action("browse"));
      if(mode==="new-picker"||mode==="prior-picker")assert.ok(action("import-confirm"));
      if(mode==="prior-receipt")assert.ok(pane().all().some(node=>node.textContent==="SHA-256 "+"b".repeat(64)));
      if(["superseded","new-list"].includes(mode))assert.ok(action("download"));
    }
    assert.deepEqual(calls,expected);
  });
}

test("Alipan reconnect instructions are localized",()=>{
  const translations=fs.readFileSync(new URL("../internal/server/regional_assets/locales.js",import.meta.url),"utf8");
  const labels=new Set();
  for(const locale of ["zh-Hans","zh-Hant","lzh-Hant","en","fr","eo"]){
    const window={};
    vm.runInNewContext(translations,{window,document:{documentElement:{},querySelectorAll:()=>[],querySelector:()=>null},
      localStorage:{getItem:()=>JSON.stringify({locale})}});
    const text=window.happyRegionalTranslate("alipanOpenReconnect");
    assert.notEqual(text,"alipanOpenReconnect");
    labels.add(text);
  }
  assert.equal(labels.size,6);
});
