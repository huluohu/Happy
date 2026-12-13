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
