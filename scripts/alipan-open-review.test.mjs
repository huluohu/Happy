import assert from "node:assert/strict";
import { Blob } from "node:buffer";
import { createHash, webcrypto } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Exercise the shipping script with in-memory responses. No provider or socket.
const origin="https://happy.example";
const revision="a".repeat(64),review={folder:"approved",revision};
const target="d".repeat(64);
function localView(reply,view,library="c".repeat(64)){
  return {...reply({...view,library,target}),url:origin+"/api/cloud-storage/alipan-open/import-target"};
}
const imported=(data,status=201,redirected=false,url=origin+"/api/cloud-storage/alipan-open/import-reviewed")=>({
  ok:status>=200&&status<300,status,redirected,url,json:async()=>structuredClone({target,...data})
});
const source=fs.readFileSync(new URL("../internal/server/regional_assets/workspace.js",import.meta.url),"utf8");
// The official job status GET is separate from the grant, file and receipt
// operations tested below. Model it without altering those call ledgers.
function idleOfficialAliSchedule(path, init) {
  assert.equal(init.method, undefined);
  assert.ok(init.headers["X-Happy-Session"]);
  return {ok:true,status:200,redirected:false,url:origin+path,json:async()=>({
    active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0
  })};
}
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
  "wrong-id","wrong-length","bad-body","redirect","stale","late","late-import","old-server","wrong-revision","moved-target","other-library","target-redirect","target-origin","target-old","target-missing","target-revoked","target-unsupported","relinked",
  "before-relink","before-folder","before-missing","before-extra","before-redirect","before-origin","before-hidden",
  "after-relink","after-folder","after-origin","after-expired","after-unknown","after-hidden","after-rebrowse","download-origin","download-202"]) {
  test("Alipan official reviewed row: "+mode,async()=>{
    const root=new Element("main"), body=new Element("body"), notice=new Element("p");
    body.append(root);body.append(notice);
    const content=new TextEncoder().encode(mode==="empty"?"":"first");
    const digest=createHash("sha256").update(content).digest("hex");
    const file={id:"owned-file",kind:"binary",name:"资料+备份%.txt",version:"ali-v1."+"a".repeat(64),bytes:content.length};
    if(mode==="missing")delete file.version;
    if(mode==="timestamp-only")file.version="2026-12-06T00:00:00Z";
    const sent=[], saved=[];
    let reads=0,hidden=false,hashed=false;
    const crypto={subtle:{digest:async(algorithm,bytes)=>{
      const digest=await webcrypto.subtle.digest(algorithm,bytes);
      hashed=true;
      return digest;
    }}};
    const action=name=>root.all().find(node=>node.dataset.action==="alipan-open-"+name);
    const reply=data=>({ok:true,status:200,redirected:false,json:async()=>structuredClone(data)});
    const prefix="/api/cloud-storage/alipan-open/";
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      if(url==="/api/state")return reply({sessionStamp:"owned-session"});
      if(url===prefix+"import-target"){
        const data=JSON.parse(init.body);
        assert.deepEqual(data,{parent:data.parent,review,selected:file});
        assert.equal(init.headers["X-Happy-Session"],"owned-session");
        const view=localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
        if(mode==="target-redirect")return {...view,redirected:true};
        if(mode==="target-origin")return {...view,url:"https://other.example"+url};
        if(mode==="target-revoked")return {ok:false,status:412,redirected:false,url:origin+url,json:async()=>({code:"alipan_import_review_changed"})};
        if(mode==="target-unsupported")return {ok:false,status:404,redirected:false,url:origin+url};
        if(mode==="target-old")return {...view,status:202};
        if(mode==="target-missing")return {...view,json:async()=>({...await view.json(),target:null})};
        if(!["moved-target","other-library"].includes(mode))return view;
        const child={id:"d-"+"c".repeat(32),name:"Original",revision:1,parent:"root"};
        if(data.parent==="root")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[child]});
        if(mode==="other-library")return localView(reply,{current:child,version:2,generation:1,children:[]},"e".repeat(64));
        return localView(reply,{current:{...child,parent:"d-"+"e".repeat(32)},version:3,generation:1,children:[]});
      }
      if(url===prefix+"status"){
        reads++;
        const phase=reads===4?"before-":reads===5?"after-":"initial-";
        const data={available:true,connected:true,authorized:true,folder:"approved",
          officialAlipanReadRevision:mode==="old-server"?undefined:mode==="wrong-revision"?"bad":revision};
        if(mode===phase+"relink")data.officialAlipanReadRevision="b".repeat(64);
        if(mode===phase+"missing")delete data.officialAlipanReadRevision;
        if(mode===phase+"folder")data.folder="other";
        if(mode===phase+"extra")data.unexpected=true;
        if(mode===phase+"expired")data.connected=false;
        if(mode===phase+"hidden")hidden=true;
        if(mode===phase+"unknown")throw Error();
        if(mode===phase+"rebrowse")await action("browse").click();
        if(reads===5&&!hashed)throw Error("must hash before checking owner");
        return {...reply(data),url:(mode===phase+"origin"?"https://other.example":origin)+url,redirected:mode===phase+"redirect"};
      }
      if(url===prefix+"list")return {...reply({coverage:"authorized-subset",entries:[mode==="empty"?{...file,bytes:undefined}:file]}),url:origin+url};
      if(init.method!=="POST")return reply({available:false,active:false,state:"idle"});
      sent.push([url,JSON.parse(init.body),init.headers["X-Happy-Session"]]);
      if(mode==="relinked")return {ok:false,status:412,redirected:false,url:origin+url,json:async()=>({code:"alipan_import_review_changed"})};
      if(url===prefix+"import-reviewed")return imported({id:"f-"+"2".repeat(32),revision:1,trashed:false,name:file.name,bytes:file.bytes,sha256:digest});
      const headers={
        "X-Happy-Alipan-ID":mode==="wrong-id"?"other":file.id,
        "X-Happy-Alipan-Version":mode==="wrong-version"?"ali-v1."+"b".repeat(64):file.version,
        "X-Happy-Alipan-Name":encodeURIComponent(mode==="wrong-name"?"other.txt":file.name),
        "Content-Length":String(mode==="wrong-length"?8:file.bytes),
        "X-Happy-SHA256":digest,
      };
      return {ok:mode!=="stale",status:mode==="stale"?409:mode==="download-202"?202:200,url:(mode==="download-origin"?"https://other.example":origin)+url,redirected:mode==="redirect",headers:{get:key=>headers[key]},
        arrayBuffer:async()=>{
          if(mode==="late")await action("browse").click();
          return mode==="bad-body"?new TextEncoder().encode("later").buffer:content.buffer;
        }};
    };
    await vm.runInNewContext(source,{fetch,crypto,queueMicrotask,URL,Blob,structuredClone,setTimeout:fn=>queueMicrotask(fn),
      window:{location:{origin},setInterval(){}},document:{body,get hidden(){return hidden},getElementById:id=>id==="workspace"?root:notice,createElement:tag=>{
        const node=new Element(tag);
        if(tag==="a")node.click=()=>saved.push(node.download);
        return node;
      }}},{contextCodeGeneration:{strings:false,wasm:false}});
    await action("browse").click();
    if(mode==="before-hidden")hidden=true;
    if(mode==="old-server"||mode==="wrong-revision"){
      assert.equal(action("download"),undefined);
      assert.equal(action("import-choose"),undefined);
      assert.deepEqual(sent,[]);
    }else if(mode.startsWith("target-")){
      await action("import-choose").click();
      if(mode==="target-revoked")assert.equal(action("import-choose"),undefined);
      assert.equal(action("import-confirm"),undefined);
      assert.deepEqual(sent,[]);
    }else if(mode==="moved-target"||mode==="other-library"){
      await action("import-choose").click();
      await root.all().find(n=>n.textContent==="Original").click();
      assert.equal(action("import-confirm"),undefined);
      assert.deepEqual(sent,[]);
    }else if(mode==="relinked"){
      await action("import-choose").click();
      const confirm=action("import-confirm");
      await confirm.click();
      await confirm.click();
      assert.deepEqual(sent.map(([url,input])=>[url,input.review]),[[prefix+"import-reviewed",review]]);
      assert.equal(action("import-choose"),undefined);
      assert.equal(action("import-confirm"),undefined);
      assert.equal(root.all().some(n=>n.textContent?.startsWith("importSuccess")),false);
    }else if(mode==="missing"||mode==="timestamp-only"){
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
      assert.deepEqual(sent,mode==="late-import"?[]:[[prefix+"import-reviewed",{target,review,selected:file,
        destination:{parent:"root",name:file.name,parentRevision:3,version:2,generation:1},confirm:true},"owned-session"]]);
    }else{
      await action("download").click();
      assert.deepEqual(sent,mode.startsWith("before-")?[]:[[prefix+"download-pinned",{folder:"approved",readRevision:revision,selected:file},"owned-session"]]);
      if(mode.startsWith("after-")||["download","empty"].includes(mode)){
        assert.equal(reads,mode==="after-rebrowse"?7:5);
        assert.ok(hashed);
      }
    }
    assert.deepEqual(saved,["download","empty"].includes(mode)?[file.name]:[]);
  });
}

for(const mode of ["list","download","connected","other-folder","pending","authorized","no-status","redirect",
  "other-conflict","forbidden","superseded","new-picker","new-list","prior-picker","prior-receipt",
  "import-expired","import-pending","import-changed","import-retarget","import-rebrowse","import-denied","import-conflict",
  "import-unreadable","import-detached","import-repeat","import-lost","import-redirect","import-extra","import-success","import-other-library",
  "import-200","import-202","import-forwarded","import-foreign","import-wrong-target","import-no-url"]) {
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
    const connected={...disconnected,connected:true,authorized:true,officialAlipanReadRevision:revision};
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      if(url==="/api/state")return reply({sessionStamp:"owned-session"});
      if(url===prefix+"import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
      if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status"){
        // Admission, list and local readback are independent from transfer recovery.
        if(calls.length<=2||(mode==="new-list"&&calls.at(-2)==="download-pinned")||(calls.at(-2)==="list"&&mode!=="list")||
           (["new-list","superseded","import-rebrowse"].includes(mode)&&calls.length>6&&calls.at(-2)==="status"))
          return {...reply(connected),url:origin+url};
        if(mode!=="list"&&!mode.startsWith("import-")&&!calls.includes("download-pinned"))return {...reply(connected),url:origin+url};
        if(mode==="import-retarget")await action("import-choose").click();
        if(mode==="import-rebrowse")await action("browse").click();
        if(mode==="import-unreadable")throw Error();
        if(mode==="import-pending")return reply({...disconnected,awaiting:true});
        if(mode==="import-changed")return reply({...disconnected,folder:"renamed"});
        if(mode==="superseded")await action("browse").click();
        if(mode==="new-picker")await action("import-choose").click();
        if(mode==="no-status")return reply({},503);
        if(mode==="connected")return reply(connected);
        if(mode==="other-folder")return reply({...disconnected,folder:"other"});
        if(mode==="pending")return reply({...disconnected,awaiting:true});
        if(mode==="authorized")return reply({...disconnected,authorized:true});
        return {...reply(disconnected,200,mode==="redirect"),url:origin+url};
      }
      if(op==="list"&&mode!=="list")return {...reply({coverage:"authorized-subset",entries:[file]}),url:origin+url};
      if(op==="import-reviewed"&&mode.startsWith("import-")&&mode!=="import-success"){
        const item={id:"f-"+"2".repeat(32),revision:1,trashed:false,name:file.name,bytes:file.bytes,sha256:"b".repeat(64)};
        if(mode==="import-other-library")return imported({...item,target:"f".repeat(64)});
        if(mode==="import-200")return imported(item,200);
        if(mode==="import-202")return imported(item,202);
        if(mode==="import-forwarded")return imported(item,201,true);
        if(mode==="import-foreign")return imported(item,201,false,"https://other.example"+prefix+"import-reviewed");
        if(mode==="import-wrong-target")return imported(item,201,false,origin+prefix+"list");
        if(mode==="import-no-url")return imported(item,201,false,"");
        if(mode==="import-lost")throw Error();
        if(mode==="import-conflict")return reply({code:"files_conflict"},409);
        if(mode==="import-extra")return reply({code:"cloud_storage_operation_refused",error:"other"},409);
        return reply({code:"cloud_storage_operation_refused"},mode==="import-denied"?403:409,mode==="import-redirect");
      }
      if(op==="import-reviewed")return imported({id:"f-"+"2".repeat(32),revision:1,trashed:false,name:file.name,bytes:file.bytes,sha256:"b".repeat(64)});
      if(op==="download-pinned"&&mode==="new-list")await action("browse").click();
      return reply({code:mode==="other-conflict"?"other":"cloud_storage_operation_refused"},mode==="forbidden"?403:409);
    };
    await vm.runInNewContext(source,{fetch,queueMicrotask,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    assert.equal(authorize(),undefined);
    await action("browse").click();
    if(mode.startsWith("import-")){
      await action("import-choose").click();
      const confirm=action("import-confirm");
      if(mode==="import-detached")confirm.remove();
      await confirm.click();
      if(mode!=="import-detached")await confirm.click();
      if(mode!=="import-success")assert.equal(pane().all().some(n=>n.textContent?.startsWith("importSuccess")),false);
      const expected=["status","status","list","status"];
      if(mode!=="import-detached")expected.push("import-reviewed");
      if(["import-expired","import-repeat","import-retarget","import-rebrowse","import-pending","import-changed","import-unreadable"].includes(mode))expected.push("status");
      if(mode==="import-rebrowse")expected.push("status","list","status");
      assert.deepEqual(calls,expected);
      const expired=["import-expired","import-repeat"].includes(mode);
      assert.equal(!!authorize(),expired);
      assert.equal(!!action("browse"),!expired);
      if(expired){
        assert.equal(notice.textContent,"alipanOpenReconnect");
        assert.ok(pane().all().some(n=>n.textContent==="one.txt → root"));
      }
      if(mode==="import-retarget")assert.ok(action("import-confirm"));
      else if(mode==="import-rebrowse")assert.ok(action("import-choose"));
      else if(mode==="import-success")assert.ok(pane().all().some(n=>n.textContent==="SHA-256 "+"b".repeat(64)));
      else if(mode!=="import-detached")assert.ok(pane().all().some(n=>n.textContent==="importCheck"));
      return;
    }
    if(mode.startsWith("prior-"))await action("import-choose").click();
    if(mode==="prior-receipt")await action("import-confirm").click();
    const original=action("download");
    if(mode!=="list")await original.click();
    const expected=["status","status","list"];
    if(mode!=="list")expected.push("status");
    if(mode==="prior-receipt")expected.push("import-reviewed");
    if(mode!=="list")expected.push("status","download-pinned");
    if(!["other-conflict","forbidden","new-list"].includes(mode))expected.push("status");
    if(["superseded","new-list"].includes(mode))expected.push("status","list","status");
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
    for(const key of ["alipanInspectLocal","alipanCandidate","alipanNoEvidence"])
      assert.notEqual(window.happyRegionalTranslate(key),key);
    const text=window.happyRegionalTranslate("alipanOpenReconnect");
    assert.notEqual(text,"alipanOpenReconnect");
    labels.add(text);
  }
  assert.equal(labels.size,6);
});

// Exercise the two shipped pages as one operator flow against in-memory Happy responses.
const callback=fs.readFileSync(new URL("../internal/server/regional_assets/callback.js",import.meta.url),"utf8");
for(const mode of ["stable","refused","bad-state","duplicate","wrong-folder","conflict","late-stale","wrong-count","detached","prior-receipt"]){
 test("owned Alipan flow: "+mode,async()=>{
  const calls=[],saved=[],nav=[],folder="approved",prefix="/api/cloud-storage/alipan-open/";
  const cb="/api/cloud-storage/alipan-open/oauth/callback",state="s".repeat(43);
  let connected=false,root,notice;
  const make=id=>({id,name:id+".txt",bytes:5,kind:"binary",version:"ali-v1."+"a".repeat(64)});
  const row=make("file"), extra=make("other");
  const reply=(v,status=200)=>({ok:status===200,status,redirected:false,json:async()=>structuredClone(v)});
  const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
  const button=(label,index=0)=>pane().all().filter(n=>n.textContent===label&&n.tag==="button")[index];
  const fetch=async(url,init)=>{
    if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
   if(url==="/api/state")return {...reply({sessionStamp:"owned"}),url:origin+url};
   if(url===prefix+"import-target"&&mode==="detached")calls.push("stale-chooser");
   if(url===prefix+"import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
   if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=url.slice(prefix.length);
   const data=init.body&&JSON.parse(init.body);
   calls.push(op);
   assert.equal(init.headers["X-Happy-Session"],"owned");
   if(op==="status")return {...reply({available:true,connected,folder,...connected&&{authorized:true,officialAlipanReadRevision:revision}}),url:origin+url};
   if(op==="begin")return reply({folder,url:"https://openapi.alipan.com/oauth/authorize?state="+state});
   if(op==="complete"){
    if(mode==="wrong-folder")return reply({code:"cloud_storage_operation_refused"},409);
    assert.deepEqual(data,{state,code:"owned"});
    connected=true; return {...reply({available:true,connected,folder,authorized:true,officialAlipanReadRevision:revision}),url:origin+url};
   }
   if(!connected)throw Error("not connected");
   if(op==="list")return {...reply({coverage:"authorized-subset",entries:[row,extra]}),url:origin+url};
   if(op==="download-pinned"){
    if(data.selected.id==="other")return reply({code:"cloud_storage_operation_refused"},409);
    assert.deepEqual(data,{selected:row,folder,readRevision:revision});
    const bytes=new TextEncoder().encode(mode==="wrong-count"?"different!":"first");
    const headers={"X-Happy-Alipan-ID":row.id,"X-Happy-Alipan-Version":row.version,
     "X-Happy-Alipan-Name":row.name,"Content-Length":"5","X-Happy-SHA256":createHash("sha256").update(bytes).digest("hex")};
    return {ok:true,status:200,redirected:false,url:origin+url,headers:{get:k=>headers[k]},arrayBuffer:async()=>{
     if(mode==="late-stale")await button("download",1).click();
     return bytes.buffer;
    }};
   }
   if(op==="import-reviewed"){
    assert.deepEqual(data,{target,review,selected:row,destination:{parent:"root",name:row.name,parentRevision:3,version:2,generation:1},confirm:true});
    if(mode==="conflict")return reply({code:"files_conflict"},409);
    return imported({id:"f-"+"2".repeat(32),revision:1,trashed:false,name:row.name,bytes:5,sha256:createHash("sha256").update("first").digest("hex")});
   }
   if(op==="disconnect"){ connected=false;return reply({}); }
   throw Error(op);
  };
  const mount=async()=>{
   root=new Element("main");notice=new Element("p");
   const body=new Element("body");body.append(root);body.append(notice);
   await vm.runInNewContext(source,{fetch,location:{assign:x=>nav.push(x)},crypto:webcrypto,queueMicrotask,URL,Blob,structuredClone,setTimeout:fn=>queueMicrotask(fn),
      window:{location:{origin},setInterval(){}},document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>{
        const node=new Element(tag);
        if(tag==="a")node.click=()=>saved.push(node.download);
        return node;
      }}});
  };
  await mount();
  assert.deepEqual(calls,["status"]);
  await button("authorize").click();
  assert.deepEqual(nav,["https://openapi.alipan.com/oauth/authorize?state="+state]);
  const params=mode==="refused"?"error=access_denied":mode==="bad-state"?"code=owned&state=short":mode==="duplicate"?"state="+state+"&code=owned&code=twice":"state="+state+"&code=owned";
  notice.after=node=>notice.parent.append(node);
  await vm.runInNewContext(callback,{fetch,URL,location:{href:"https://happy.example"+cb+"?"+params,pathname:cb,replace:x=>nav.push(x)},
   history:{replaceState:(_a,_b,url)=>nav.push(url)},window:{},document:{getElementById:()=>notice,createElement:tag=>new Element(tag)}});
  if(["refused","bad-state","duplicate","wrong-folder"].includes(mode)){
   assert.equal(notice.textContent,mode==="wrong-folder"?"alipanReturnIdle":"consentfail");
   assert.deepEqual(calls,mode==="wrong-folder"?["status","status","begin","complete","status"]:["status","status","begin"]);
   assert.equal(nav.at(-1),cb);return;
  }
  assert.equal(nav.at(-1),"/cloud-storage");
  await mount();
  assert.deepEqual(calls,["status","status","begin","complete","status","status"]);
  await button("browse").click();
  const old=button("download");
  if(mode==="detached"||mode==="prior-receipt"){
   const choose=button("importChoose");
   if(mode==="prior-receipt"){await choose.click(); await button("importConfirm").click();}
   await button("download",1).click();
   assert.equal(button("download"),undefined);
   const observed=calls.slice();
   await old.click();await choose.click();
   assert.deepEqual(calls,observed);
   if(mode==="prior-receipt")assert.ok(pane().all().some(n=>n.textContent?.startsWith("importSuccess")));
   return;
  }
  await old.click();
  if(mode==="late-stale"||mode==="wrong-count"){assert.deepEqual(saved,[]);return;}
  assert.deepEqual(saved,["file.txt"]);
  await button("importChoose").click();
  await button("importConfirm").click();
  assert.ok(pane().all().some(n=>n.textContent?.startsWith(mode==="conflict"?"importCheck":"importSuccess")));
  await button("disconnect").click();
  await old.click();
  assert.deepEqual(calls,["status","status","begin","complete","status","status","status","list","status","status","download-pinned","status","import-reviewed","disconnect","status"]);
  assert.ok(button("authorize"));
 });
}

// A disconnect acknowledgement and the current local grant are different facts.
for(const mode of ["ack","invalid-folder","missing-grant","lost","still-connected","wrong-folder","unknown","redirect",
  "forbidden","stale","detached","during","verified-import","lost-import","pending-import","old-check"]){
 test("Alipan official disconnect: "+mode,async()=>{
  const body=new Element("body"),root=new Element("main"),notice=new Element("p");
  body.append(root);body.append(notice);
  const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
  const button=label=>pane().all().find(n=>n.tag==="button"&&n.textContent===label);
  const prefix="/api/cloud-storage/alipan-open/",calls=[];
  const reply=(value,status=200,redirected=false)=>({ok:status===200,status,redirected,url:origin+prefix+"status",json:async()=>value});
  const off={available:true,connected:false,folder:"approved"},on={...off,connected:true,authorized:true,officialAlipanReadRevision:revision};
  const file={id:"owned",kind:"binary",name:"one.txt",bytes:5,version:"ali-v1."+"a".repeat(64)};
  let release,started;
  const paused=new Promise(done=>{started=done;});
  const pause=()=>new Promise(done=>{release=done;started();});
  const fetch=async(url,init)=>{
    if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
   if(url==="/api/state")return reply({sessionStamp:"owned"});
   if(url===prefix+"import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
   if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=url.slice(prefix.length);
   calls.push(op);
   if(op==="list")return {...reply({coverage:"authorized-subset",entries:[file]}),url:origin+url};
   if(op==="import-reviewed"){
    if(mode==="lost-import")throw Error();
    if(mode==="pending-import")await pause();
    return imported({id:"f-"+"2".repeat(32),revision:1,trashed:false,name:file.name,bytes:file.bytes,sha256:"b".repeat(64)});
   }
   if(op==="disconnect"){
    if(mode==="during")await pause();
    if(mode==="lost")throw Error();
    return reply({disconnected:true});
   }
   if(op!=="status")throw Error();
   if(!calls.includes("disconnect")){
    if(mode==="invalid-folder")return reply({...on,folder:"root"});
    if(mode==="missing-grant")return reply({...on,authorized:false});
    return reply(on);
   }
   if(calls.at(-2)==="disconnect"){
    if(mode==="still-connected")return reply(on);
    if(mode==="wrong-folder")return reply({...off,folder:"other"});
    if(mode==="unknown"||mode==="old-check")throw Error();
    if(mode==="redirect")return reply(off,200,true);
    if(mode==="forbidden")return reply({},403);
   }
   return reply(off);
  };
  await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
   document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
  const disconnect=button("disconnect"),browse=button("browse");
  const expected=["status"];
  let pending;
  if(mode.endsWith("-import")){
   await browse.click();await button("importChoose").click();
   pending=button("importConfirm").click();
   if(mode==="pending-import")await paused;else await pending;
   expected.push("status","list","status","import-reviewed");
  }
  if(mode==="detached")disconnect.remove();
  const run=disconnect.click();
  if(mode==="during"){
   await paused;
   assert.equal(button("browse"),undefined);
   await browse.click();
   release();
  }
  await run;
  if(["detached","invalid-folder","missing-grant"].includes(mode)){assert.deepEqual(calls,expected);return;}
  expected.push("disconnect","status");
  if(mode==="pending-import"){release();await pending;}
  if(mode==="stale"){await disconnect.click();await browse.click();}
  if(mode==="still-connected"){
   assert.ok(button("browse"));
   assert.equal(notice.textContent,"alipanOpenStillConnected");
  }else{
   if(["wrong-folder","unknown","redirect","forbidden","old-check"].includes(mode)){
    assert.equal(button("authorize"),undefined);
    assert.equal(button("disconnect"),undefined);
    assert.equal(notice.textContent,"alipanOpenDisconnectUnknown");
    const check=button("alipanOpenRecheck");
    await check.click();expected.push("status");
    if(mode==="old-check")await check.click();
   }
   assert.ok(button("authorize"));
   assert.equal(button("browse"),undefined);
   assert.equal(notice.textContent,"alipanOpenReconnect");
  }
  if(mode==="verified-import")assert.ok(pane().all().some(n=>n.textContent==="SHA-256 "+"b".repeat(64)));
  if(["lost-import","pending-import"].includes(mode)){
   assert.equal(pane().all().some(n=>n.textContent?.startsWith("importSuccess")),false);
   assert.ok(pane().all().some(n=>n.textContent==="importCheck"));
   assert.ok(pane().all().some(n=>n.textContent==="one.txt → root"));
  }
  assert.deepEqual(calls,expected);
 });
}

test("Alipan connection checks are localized",()=>{
 const translations=fs.readFileSync(new URL("../internal/server/regional_assets/locales.js",import.meta.url),"utf8");
 for(const key of ["alipanOpenDisconnectUnknown","alipanOpenRecheck","alipanOpenStillConnected","alipanOpenPending","alipanReturnConnected","alipanReturnPending","alipanReturnIdle","alipanReturnUnknown"]){
  const labels=new Set();
  for(const locale of ["zh-Hans","zh-Hant","lzh-Hant","en","fr","eo"]){
   const window={};
   vm.runInNewContext(translations,{window,document:{documentElement:{},querySelectorAll:()=>[],querySelector:()=>null},
    localStorage:{getItem:()=>JSON.stringify({locale})}});
   const label=window.happyRegionalTranslate(key);
   assert.ok(label&&label!==key);
   labels.add(label);
  }
  assert.equal(labels.size,6);
 }
});

// Tab B may already have authorized this same local owner while A was idle.
// Replacing an existing grant would also cancel B's active requests.
for(const mode of ["authorized-elsewhere","current","unreadable","pending","other-folder","displaced","hidden",
  "redirect","retired","renamed","no-folder","retired-after-begin","forbidden","extra","missing-authorized"]){
 test("Alipan official reconnect: "+mode,async()=>{
  const root=new Element("main"),body=new Element("body"),notice=new Element("p");
  body.append(root);body.append(notice);
  const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
  const button=name=>pane().all().find(n=>n.tag==="button"&&n.textContent===name);
  const prefix="/api/cloud-storage/alipan-open/",calls=[],nav=[];
  const off={available:true,connected:false,folder:"approved"};
  const reply=(data,status=200,redirected=false)=>({ok:status===200,status,redirected,json:async()=>data});
  const url="https://openapi.alipan.com/oauth/authorize?state="+"a".repeat(43);
  const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)};
  const fetch=async(path,init)=>{
    if(path==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(path,init);
   if(path==="/api/state")return reply({sessionStamp:"owned"});
   if(!path.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=path.slice(prefix.length);
   calls.push(op);
   if(op==="status"){
    if(calls.length===1)return reply(off);
    if(mode==="authorized-elsewhere")return reply({...off,connected:true,authorized:true,officialAlipanReadRevision:revision});
    if(mode==="missing-authorized")return reply({...off,connected:true});
    if(mode==="pending")return reply({...off,awaiting:true});
    if(mode==="other-folder")return reply({...off,folder:"other"});
    if(mode==="unreadable")throw Error();
    if(mode==="forbidden")return reply({},403);
    if(mode==="displaced")button("authorize").remove();
    if(mode==="hidden")doc.hidden=true;
    return reply(off,200,mode==="redirect");
   }
   if(op==="begin"){
    if(mode==="retired-after-begin")button("authorize").remove();
    if(mode==="no-folder")return reply({url});
    if(mode==="extra")return reply({folder:off.folder,url,handle:"ignored"});
    return reply({folder:mode==="renamed"?"other":off.folder,url});
   }
   throw Error(op);
  };
  await vm.runInNewContext(source,{fetch,URL,location:{assign:v=>nav.push(v)},structuredClone,
   window:{setInterval(){}},document:doc});
  const original=button("authorize");
  if(mode==="retired")original.remove();
  await original.click();
  if(mode==="authorized-elsewhere"){
   assert.ok(button("browse"));assert.ok(button("disconnect"));assert.equal(button("authorize"),undefined);
   await original.click();
  }
  if(mode==="pending")assert.ok(button("alipanOpenRecheck"));
  const expected=["status"];
  if(mode!=="retired")expected.push("status");
  if(["current","renamed","no-folder","retired-after-begin","extra"].includes(mode))expected.push("begin");
  assert.deepEqual(calls,expected);
  assert.deepEqual(nav,mode==="current"?[url]:[]);
 });
}

for(const mode of ["authorized","expired","still-pending","other-folder","displaced","lost","changed","hidden","retired","malformed"]){
 test("Alipan pending approval: "+mode,async()=>{
  const root=new Element("main"),body=new Element("body"),notice=new Element("p");
  body.append(root);body.append(notice);
  const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
  const button=name=>pane().all().find(n=>n.tag==="button"&&n.textContent===name);
  const prefix="/api/cloud-storage/alipan-open/",calls=[],nav=[];
  const off={available:true,connected:false,folder:"approved"},pending={...off,awaiting:true};
  const reply=data=>({ok:true,status:200,redirected:false,json:async()=>data});
  const url="https://openapi.alipan.com/oauth/authorize?state="+"a".repeat(43);
  const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)};
  const fetch=async(path,init)=>{
    if(path==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(path,init);
   if(path==="/api/state")return reply({sessionStamp:"owned"});
   if(!path.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
   const op=path.slice(prefix.length);
   calls.push(op);
   if(op==="begin")return reply({url,folder:off.folder});
   if(op!=="status"||init.method)throw Error();
   if(calls.length===1)return reply(mode==="malformed"?{...pending,unexpected:"other"}:pending);
   if(mode==="authorized")return reply({...off,connected:true,authorized:true,officialAlipanReadRevision:revision});
   if(mode==="other-folder")return reply({...off,folder:"other"});
   if(mode==="lost")throw Error();
   if(mode==="changed")return reply({...off,authorized:true});
   if(mode==="displaced")button("alipanOpenRecheck").remove();
   if(mode==="hidden")doc.hidden=true;
   if(mode==="still-pending")return reply(pending);
   return reply(off);
  };
  await vm.runInNewContext(source,{fetch,URL,location:{assign:v=>nav.push(v)},structuredClone,
   window:{setInterval(){}},document:doc});
  assert.equal(button("authorize"),undefined);
  assert.equal(button("disconnect"),undefined);
  assert.deepEqual(calls,["status"]);
  if(mode==="malformed"){assert.equal(button("alipanOpenRecheck"),undefined);return;}
  const check=button("alipanOpenRecheck");
  assert.ok(check);
  assert.ok(pane().all().some(n=>n.textContent==="alipanOpenPending"));
  if(mode==="retired")check.remove();
  await check.click();
  assert.deepEqual(calls,mode==="retired"?["status"]:["status","status"]);
  assert.deepEqual(nav,[]);
  if(mode==="authorized"){
   assert.ok(button("browse"));assert.ok(button("disconnect"));
   await check.click();
   assert.deepEqual(calls,["status","status"]);
  }else if(mode==="expired"){
   assert.ok(button("authorize"));
   await button("authorize").click();
   assert.deepEqual(calls,["status","status","status","begin"]);
   assert.deepEqual(nav,[url]);
  }else{
   assert.equal(button("authorize"),undefined);
   assert.equal(button("disconnect"),undefined);
   if(!["displaced","retired"].includes(mode))assert.ok(button("alipanOpenRecheck"));
  }
 });
}

for(const mode of ["confirmed-first","reverse","refresh","lost","unknown-before-next","missing-id","bad-id","wrong-revision","trashed","array-digest","extras","disconnect","reconnected","full","rotate","retarget","stale-confirm"]){
  test("Alipan separate import receipts: "+mode,async()=>{
    const root=new Element("main"),body=new Element("body"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
    const button=(name,index=0)=>pane().all().filter(n=>n.tag==="button"&&n.textContent===name)[index];
    const has=line=>pane().all().some(n=>n.textContent===line);
    const files=Array.from({length:17},(_,i)=>({id:"owned-"+i,kind:"binary",name:i+".txt",bytes:5,version:"ali-v1."+i.toString(16).padStart(64,"a")}));
    const saved=i=>({id:"f-"+(i+1).toString(16).padStart(32,"0"),name:files[i].name,bytes:5,
      sha256:(i+1).toString(16).padStart(64,"b"),revision:1,trashed:false});
    const digest=i=>"SHA-256 "+saved(i).sha256;
    const prefix="/api/cloud-storage/alipan-open/",calls=[],posted=[];
    const reply=v=>({ok:true,status:200,redirected:false,json:async()=>structuredClone(v)});
    const on={available:true,connected:true,authorized:true,officialAlipanReadRevision:revision,folder:"approved"};
    let release,started,committed=0;
    const waiting=new Promise(done=>{started=done;});
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      if(url==="/api/state")return reply({sessionStamp:"owned-session"});
      if(url===prefix+"import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3+committed},version:2+committed,generation:1,children:[]});
      if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status")return {...reply(!calls.includes("disconnect")||mode==="reconnected"?on:{available:true,connected:false,folder:on.folder}),url:origin+url};
      if(op==="list")return {...reply({coverage:"authorized-subset",entries:files}),url:origin+url};
      if(op==="disconnect")return reply({disconnected:true});
      if(op!=="import-reviewed")throw Error(op);
      const input=JSON.parse(init.body);
      const i=files.findIndex(f=>f.id===input.selected.id);
      posted.push(i);
      // Delay delivery only. The next selector sees the already advanced local tree.
      assert.deepEqual(input,{target,review,selected:files[i],destination:{parent:"root",name:files[i].name,parentRevision:3+committed,version:2+committed,generation:1},confirm:true});
      committed++;
      if(!i&&["reverse","refresh","lost","disconnect","reconnected","retarget"].includes(mode)){
        await new Promise(done=>{release=done;started();});
      }
      if(mode==="full"||(!i&&["lost","unknown-before-next","rotate"].includes(mode)))throw Error();
      const item=saved(i);
      if(mode==="missing-id")delete item.id;
      if(mode==="bad-id")item.id="d-"+"1".repeat(32);
      if(mode==="wrong-revision")item.revision=2;
      if(mode==="trashed")item.trashed=true;
      if(mode==="array-digest")item.sha256=[item.sha256];
      if(mode==="extras")item.other=true;
      return imported(item);
    };
    await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    const choose=async i=>{await button("importChoose",i).click();return button("importConfirm");};
    const save=async i=>(await choose(i)).click();
    await button("browse").click();
    if(mode==="full"||mode==="rotate"){
      for(let i=0;i<17;i++)await save(i);
      assert.deepEqual(posted,Array.from({length:mode==="full"?16:17},(_,i)=>i));
      assert.ok(has("0.txt → root")&&has("importCheck"));
      assert.equal(pane().all().filter(n=>n.dataset.alipanImportReceipt).length,16);
      if(mode==="rotate"){assert.ok(has(digest(16)));assert.equal(has(digest(1)),false);}
      return;
    }
    const first=await choose(0);
    if(mode==="stale-confirm"){
      await choose(1);await first.click();
      assert.deepEqual(posted,[]);assert.ok(button("importConfirm"));return;
    }
    const run=first.click();
    if(["confirmed-first","unknown-before-next"].includes(mode)){
      await run;await save(1);
    }else if(["reverse","refresh","lost","disconnect","reconnected","retarget"].includes(mode)){
      await waiting;
      if(mode==="disconnect"||mode==="reconnected"){
        await button("disconnect").click();release();await run;
        assert.equal(has(digest(0)),false);
        assert.equal(has("importCheck"),mode==="disconnect");
        assert.deepEqual(calls,["status","status","list","status","import-reviewed","disconnect","status"]);return;
      }
      if(mode==="refresh")await button("browse").click();
      if(mode==="retarget")await choose(1);else await save(1);
      release();await run;
    }else{
      await run;
      assert.ok(has("importCheck"));assert.equal(has(digest(0)),false);
      assert.deepEqual(posted,[0]);return;
    }
    await first.click();
    assert.equal(calls.filter(x=>x==="status").length,mode==="refresh"?5:3);
    assert.deepEqual(posted,mode==="retarget"?[0]:[0,1]);
    if(mode==="retarget")assert.ok(button("importConfirm"));
    else assert.ok(has(digest(1)));
    if(mode==="lost"||mode==="unknown-before-next")assert.ok(has("0.txt → root")&&has("importCheck"));
    else{
      assert.ok(has(digest(0)));
      for(const i of mode==="retarget"?[0]:[0,1]){
        const receipt=pane().all().find(n=>n.dataset.alipanImportReceipt==="stored"&&n.all().some(x=>x.textContent===digest(i)));
        assert.ok(receipt.all().some(x=>x.textContent==="ID "+saved(i).id));
        assert.ok(receipt.all().some(x=>x.textContent===i+".txt → root"));
      }
    }
  });
}

for(const mode of ["found","missing","retry","wrong-target","redirect","bad-item","extra","lost","new-page","retired","disconnected","old-evidence",
  "after-renewal","after-disconnect","after-folder","after-lost","after-url","after-malformed","after-detach","after-retry","partial-receipt"]){
  test("Alipan local-only observation after lost receipt: "+mode,async()=>{
    const root=new Element("main"),body=new Element("body"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
    const button=name=>pane().all().find(n=>n.tag==="button"&&n.textContent===name);
    const has=line=>pane().all().some(n=>n.textContent===line);
    const file={id:"owned-file",kind:"binary",name:"data.txt",bytes:5,version:"ali-v1."+"f".repeat(64)};
    const dest={parent:"root",name:file.name,parentRevision:3,version:2,generation:1};
    const candidate={id:"f-"+"8".repeat(32),name:file.name,bytes:5,sha256:"b".repeat(64),revision:1,trashed:false};
    const calls=[],prefix="/api/cloud-storage/alipan-open/";
    let probes=0,release,started;
    const waiting=new Promise(done=>{started=done;});
    const reply=v=>({ok:true,status:200,redirected:false,json:async()=>structuredClone(v)});
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      if(url==="/api/state")return reply({sessionStamp:"owned"});
      if(!url.startsWith(prefix))return reply({available:false,active:false,state:"idle"});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status"&&probes){
        assert.equal(init.method??"GET","GET");
        assert.equal(init.headers["X-Happy-Session"],"owned");
        const current={available:true,connected:true,authorized:true,folder:review.folder,officialAlipanReadRevision:revision};
        if(mode==="after-renewal")current.officialAlipanReadRevision="d".repeat(64);
        if(mode==="after-folder")current.folder="changed";
        if(mode==="after-malformed")delete current.officialAlipanReadRevision;
        if(mode==="after-disconnect")return {...reply({available:true,connected:false,folder:review.folder}),url:origin+url};
        if(mode==="after-lost"||mode==="after-retry"&&probes===1)throw Error("unavailable");
        if(mode==="after-detach")await new Promise(done=>{release=done;started();});
        return {...reply(current),url:mode==="after-url"?origin+"/other":origin+url};
      }
      if(op==="status")return {...reply({available:true,connected:true,authorized:true,folder:review.folder,officialAlipanReadRevision:revision}),url:origin+url};
      if(op==="list")return {...reply({coverage:"authorized-subset",entries:[file]}),url:origin+url};
      if(op==="import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
      if(op==="import-reviewed"&&mode==="partial-receipt")return {...reply(candidate),status:201,url:origin+url};
      if(op==="import-reviewed")throw Error("lost");
      if(op==="disconnect")return reply({disconnected:true});
      if(op==="import-observe"){
        probes++;
        assert.deepEqual(JSON.parse(init.body),{review,selected:file,target,destination:dest});
        assert.equal(init.headers["X-Happy-Session"],"owned");
        if(mode==="lost"||mode==="retry"&&probes===1||mode==="old-evidence"&&probes===2)throw Error("read failed");
        if(mode==="retired")await new Promise(done=>{release=done;started();});
        const result={target,candidate};
        if(mode==="missing")delete result.candidate;
        if(mode==="bad-item")result.candidate={...candidate,bytes:6};
        if(mode==="extra")result.stored=true;
        if(mode==="wrong-target")result.target="a".repeat(64);
        return {...reply(result),url:origin+url,redirected:mode==="redirect"};
      }
      throw Error(op);
    };
    await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    for(const name of ["browse","importChoose","importConfirm"])await button(name).click();
    const check=button("alipanInspectLocal");
    assert.ok(check);
    const expected=["status","status","list","status","import-target","import-reviewed"];
    assert.deepEqual(calls,expected);
    if(mode==="new-page"){
      root.replaceChildren();
      await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
        document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
      await check.click();
      assert.equal(button("alipanInspectLocal"),undefined);
      assert.deepEqual(calls,[...expected,"status"]);return;
    }
    if(mode==="disconnected"){
      await button("disconnect").click();await check.click();
      assert.equal(probes,0);assert.equal(button("alipanInspectLocal"),undefined);return;
    }
    const pending=check.click();
    if(mode==="retired"||mode==="after-detach"){await Promise.race([waiting,pending.then(()=>assert.fail("expected held read"))]);await check.click();root.replaceChildren();release();await pending;assert.equal(probes,1);assert.ok(!check.parent.all().some(n=>n.textContent==="ID "+candidate.id));return;}
    await pending;
    expected.push("import-observe");
    if(["found","old-evidence","partial-receipt"].includes(mode)||mode.startsWith("after-"))expected.push("status");
    if(mode==="retry"||mode==="after-retry"){
      assert.ok(has("alipanNoEvidence"));
      await check.click();expected.push("import-observe","status");
    }
    if(mode==="old-evidence"){
      assert.ok(has("ID "+candidate.id));await check.click();expected.push("import-observe");
    }
    const found=["found","retry","after-retry","partial-receipt"].includes(mode);
    assert.deepEqual(calls,expected);
    assert.equal(has("ID "+candidate.id),found);
    assert.equal(has("SHA-256 "+candidate.sha256),found);
    assert.ok(has(found?"alipanCandidate":"alipanNoEvidence"));
    assert.ok(has("importCheck"));
    assert.equal(pane().all().find(n=>n.dataset.alipanImportReceipt).dataset.alipanImportReceipt,"unconfirmed");
  });
}

for(const mode of ["original","renewed","new-pending","legacy","malformed","lost","wrong-status-url","wrong-status"]){
  test("Alipan reviewed disconnect: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
    const button=label=>pane().all().find(n=>n.tag==="button"&&n.textContent===label);
    const prefix="/api/cloud-storage/alipan-open/",calls=[];
    const idle={available:true,connected:false,folder:review.folder};
    const current={...idle,connected:true,authorized:true,officialAlipanReadRevision:revision};
    const replacement={...current,officialAlipanReadRevision:"b".repeat(64)};
    const pending={...idle,awaiting:true};
    let bad=true,reads=0;
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      const reply=(value,status=200)=>({ok:status===200,status,redirected:false,url:origin+url,json:async()=>structuredClone(value)});
      if(url==="/api/state")return reply({sessionStamp:"local"});
      if(!url.startsWith(prefix))return reply({available:false});
      const op=url.slice(prefix.length);
      calls.push([op,init.body&&JSON.parse(init.body)]);
      if(op==="disconnect"){
        if(mode==="lost")throw Error("lost reply");
        if(["renewed","new-pending"].includes(mode))return reply({code:"alipan_disconnect_review_changed"},412);
        return reply({disconnected:true});
      }
      if(op!=="status")throw Error(op);
      reads++;
      if(reads===1){
        if(mode==="legacy"){const before={...current};delete before.officialAlipanReadRevision;return reply(before);}
        if(mode==="malformed")return reply({...current,officialAlipanReadRevision:"invalid"});
        return reply(current);
      }
      if(bad&&mode==="wrong-status-url")return {...reply(idle),url:origin+"/other"};
      if(bad&&mode==="wrong-status")return reply({...replacement,officialAlipanReadRevision:"invalid"});
      if(mode==="new-pending"&&reads===2)return reply(pending);
      return reply(["renewed","legacy","malformed","new-pending"].includes(mode)?replacement:idle);
    };
    await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    const old=button("disconnect");
    await old.click();
    await old.click();
    const expected=[["status",undefined]];
    if(!["legacy","malformed"].includes(mode))expected.push(["disconnect",review]);
    expected.push(["status",undefined]);
    assert.deepEqual(calls,expected);
    if(["new-pending","wrong-status","wrong-status-url"].includes(mode)){
      assert.ok(!button("disconnect")&&!button("authorize"));
      if(mode==="new-pending")assert.ok(pane().all().some(n=>n.textContent==="alipanOpenPending"));
      const check=button("alipanOpenRecheck");
      bad=false;
      await check.click();
      await check.click();
      expected.push(["status",undefined]);
    }
    if(["renewed","legacy","malformed","new-pending"].includes(mode)){
      assert.ok(button("browse")&&button("disconnect"));
      if(mode==="renewed"){
        await button("disconnect").click();
        expected.push(["disconnect",{...review,revision:replacement.officialAlipanReadRevision}],["status",undefined]);
      }
    }else assert.ok(button("authorize"));
    assert.deepEqual(calls,expected);
  });
}

// The callback code is single-use. Local status can describe the current
// account, but cannot retroactively confirm a lost exchange.
for(const mode of ["ok","lost","malformed","wrong-url","redirect","accepted","refused","unreadable",
  "replacement","folder-changed","missing-revision","pending","idle","late","canceled","wrong-owner",
  "status-redirect","status-url","status-extra","bad-folder","session-ended","double-check","other-provider","left-before","left-after"]){
 test("Alipan callback readback: "+mode,async()=>{
  const provider=mode==="other-provider"?"115-open":"alipan-open";
  const prefix="/api/cloud-storage/"+provider+"/",cb=prefix+"oauth/callback";
  const state="s".repeat(43),code="fixture-approval",stamp="fixture-local";
  const calls=[],nav=[],body=new Element("body"),message=new Element("p");
  body.append(message);
  message.after=node=>body.append(node);
  const location={origin,pathname:cb,href:origin+cb+"?"+(mode==="canceled"?"error=access_denied":"state="+state+"&code="+code),
    replace:dest=>nav.push(dest)};
  const current={available:true,connected:true,authorized:true,folder:"approved",officialAlipanReadRevision:revision};
  const idle={available:true,connected:false,folder:"approved"};
  let release,paused=false,leave;
  const pause=new Promise(done=>{release=done;});
  const fetch=async(url,init)=>{
    if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
   const reply=(value,status=200)=>({url:origin+url,status,ok:status>=200&&status<300,redirected:false,json:async()=>structuredClone(value)});
   calls.push([url,init]);
   if(mode==="left-before"&&url==="/api/state")leave?.();
   if(mode==="left-after"&&url===prefix+"complete")leave?.();
   if(url==="/api/state")return mode==="wrong-owner"?reply({},401):reply({sessionStamp:stamp});
   if(url===prefix+"complete"){
    if(mode==="lost")throw Error("lost");
    if(mode==="malformed")return reply({...current,extra:true});
    if(mode==="wrong-url")return {...reply(current),url:origin+"/other"};
    if(mode==="redirect")return {...reply(current),redirected:true};
    if(mode==="accepted")return reply(current,202);
    if(mode==="refused")return reply({code:"cloud_storage_operation_refused"},409);
    return reply(current);
   }
   if(url!==prefix+"status")throw Error("unexpected");
   if(calls.length>3){
    if(mode==="double-check"){paused=true;await pause;}
    return reply(current);
   }
   if(mode==="unreadable"||mode==="double-check")throw Error("offline");
   if(mode==="session-ended")return reply({},401);
   if(mode==="late")message.remove();
   if(mode==="replacement")return reply({...current,officialAlipanReadRevision:"b".repeat(64)});
   if(mode==="folder-changed")return reply({...current,folder:"other"});
   if(mode==="missing-revision")return reply({...idle,connected:true,authorized:true});
   if(mode==="pending")return reply({...idle,awaiting:true});
   if(mode==="idle")return reply(idle);
   if(mode==="status-redirect")return {...reply(current),redirected:true};
   if(mode==="status-url")return {...reply(current),url:origin+"/other"};
   if(mode==="status-extra")return reply({...current,another:true});
   if(mode==="bad-folder")return reply({...current,folder:"root"});
   return reply(current);
  };
  await vm.runInNewContext(callback,{fetch,URL,location,history:{replaceState:(_a,_b,path)=>nav.push(path)},
    window:{addEventListener:(name,fn)=>{if(name==="pagehide")leave=fn;}},document:{getElementById:()=>message,createElement:tag=>new Element(tag)}});
  const paths=()=>calls.map(([url])=>url);
  const check=()=>body.all().find(n=>n.tag==="button"&&n.textContent==="alipanOpenRecheck");
  if(mode==="left-before"||mode==="left-after"){
   assert.deepEqual(paths(),mode==="left-before"?["/api/state"]:["/api/state",prefix+"complete"]);
   assert.deepEqual(nav,[cb]);assert.equal(check(),undefined);return;
  }
  if(mode==="canceled"||mode==="wrong-owner"){
   assert.deepEqual(paths(),mode==="canceled"?[]:["/api/state"]);
   assert.deepEqual(nav,[cb]);assert.equal(message.textContent,"consentfail");return;
  }
  const expected=["/api/state",prefix+"complete"];
  if(mode!=="other-provider")expected.push(prefix+"status");
  assert.deepEqual(paths(),expected);
  assert.equal(calls[1][1].method,"POST");
  assert.deepEqual(JSON.parse(calls[1][1].body),{state,code});
  if(mode==="ok"||mode==="other-provider"){assert.deepEqual(nav,[cb,"/cloud-storage"]);return;}
  assert.deepEqual(nav,[cb]);
  if(mode==="late"){assert.equal(check(),undefined);return;}
  const connected=["lost","malformed","wrong-url","redirect","accepted","refused","replacement","folder-changed"];
  assert.equal(message.textContent,connected.includes(mode)?"alipanReturnConnected":
    mode==="pending"?"alipanReturnPending":mode==="idle"?"alipanReturnIdle":"alipanReturnUnknown");
  const button=check();
  assert.ok(button?.isConnected);
  const run=button.click();
  if(mode==="double-check"){assert.ok(paused);await button.click();release();}
  await run;
  assert.deepEqual(paths(),[...expected,prefix+"status"]);
  for(const [,init] of calls.slice(2)){
   assert.equal(init.method||"GET","GET");assert.equal(init.body,undefined);
   assert.equal(init.headers["X-Happy-Session"],stamp);
   assert.equal(init.cache,"no-store");assert.equal(init.redirect,"error");
  }
  assert.deepEqual(nav,[cb]);
  assert.equal(message.textContent,"alipanReturnConnected");
 });
}

for(const mode of ["current","renewed","between-replacement","expired","pending","unreadable","stale-read","retired","wrong-url","wrong-folder","status-extra","before-lost","late-before","late-after","detached","list-202","list-redirect","list-foreign"]){
  test("Alipan list presentation: "+mode,async()=>{
    const root=new Element("main"),body=new Element("body"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
    const button=key=>pane().all().find(n=>n.tag==="button"&&n.textContent===key);
    const idle={available:true,connected:false,folder:"approved"};
    const auth={...idle,connected:true,authorized:true,officialAlipanReadRevision:revision};
    const prefix="/api/cloud-storage/alipan-open/",calls=[];
    const row={name:"approved.txt",id:"blob",kind:"binary",bytes:4,version:"ali-v1."+"a".repeat(64)};
    let now=auth,lists=0,reads=0,replacementQueries=0;
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      const reply=value=>({ok:true,status:200,url:origin+url,redirected:false,json:async()=>structuredClone(value)});
      if(url==="/api/state")return reply({sessionStamp:"owned"});
      if(!url.startsWith(prefix))return reply({available:false});
      const action=url.slice(prefix.length);
      calls.push([action,init.method||"GET"]);
      if(action==="status"){
        reads++;
        if(mode==="before-lost"&&reads===2)throw Error("unavailable");
        if(mode==="late-before"&&reads===2||mode==="late-after"&&reads===3)await button("browse").click();
        if(mode==="status-extra"&&lists)return reply({...now,unknown:true});
        if(lists&&mode==="unreadable")throw Error("lost status");
        if(lists&&mode==="wrong-url")return {...reply(now),url:origin+"/different"};
        const observed=reply(now);
        if(mode==="between-replacement"&&reads===2)now={...auth,officialAlipanReadRevision:"b".repeat(64)};
        return observed;
      }
      if(action!=="list")throw Error("unexpected");
      lists++;
      if(mode==="between-replacement"){
        if(init.headers["X-Happy-Alipan-Folder"]===auth.folder&&
           init.headers["X-Happy-Alipan-Read-Revision"]===auth.officialAlipanReadRevision){
          return {...reply({code:"cloud_storage_operation_refused"}),ok:false,status:409};
        }
        replacementQueries++;
      }
      if(mode==="detached")pane().remove();
      if(mode==="stale-read")now={...auth,officialAlipanReadRevision:"b".repeat(64)};
      if(mode==="expired")now=idle;
      if(mode==="pending")now={...idle,awaiting:true};
      if(mode==="wrong-folder")now={...auth,folder:"other"};
      if(mode==="retired"&&lists===1){
        await button("browse").click();
        return reply({coverage:"authorized-subset",entries:[{...row,name:"obsolete.txt"}]});
      }
      const response=reply({coverage:"authorized-subset",entries:[row]});
      if(mode==="list-202")response.status=202;
      if(mode==="list-foreign")response.url=origin+"/other";
      if(mode==="list-redirect")response.redirected=true;
      return response;
    };
    await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    if(mode==="renewed")now={...auth,officialAlipanReadRevision:"b".repeat(64)};
    const panel=pane();
    await button("browse").click();
    if(mode==="detached"){assert.ok(!panel.all().some(n=>n.textContent===row.name));return;}
    if(mode==="between-replacement")assert.equal(replacementQueries,0,"old browse reached the replacement authorization");
    const show=["current","retired","late-before","late-after"].includes(mode);
    assert.equal(pane().all().some(n=>n.textContent===row.name),show);
    assert.ok(!pane().all().some(n=>n.textContent==="obsolete.txt"));
    assert.equal(!!button("download"),show);
    assert.equal(!!button("importChoose"),show);
    assert.equal(lists,["retired","late-after"].includes(mode)?2:["renewed","before-lost"].includes(mode)?0:1);
    if(mode==="current")assert.deepEqual(calls.map(([op])=>op),["status","status","list","status"]);
    assert.ok(calls.every(([op,method])=>method==="GET"&&["list","status"].includes(op)));
  });
}

for(const mode of ["list-renewed","download-renewed","list-pending","download-pending","same-grant","foreign-status","unconfirmed-copy"]){
  test("Alipan stopped read refreshes only the exact local view: "+mode,async()=>{
    const root=new Element("main"),body=new Element("body"),notice=new Element("p");
    body.append(root);body.append(notice);
    const pane=()=>root.all().find(n=>n.id==="provider-alipan-open");
    const action=name=>pane().all().find(n=>n.dataset.action==="alipan-open-"+name);
    const button=label=>pane().all().find(n=>n.tag==="button"&&n.textContent===label);
    const prefix="/api/cloud-storage/alipan-open/", folder="approved";
    const old={available:true,connected:true,authorized:true,folder,officialAlipanReadRevision:revision};
    const replacement={...old,officialAlipanReadRevision:"b".repeat(64)};
    const pending={available:true,connected:false,awaiting:true,folder};
    const file={id:"owned-file",kind:"binary",name:"original.txt",version:"ali-v1."+"a".repeat(64),bytes:5};
    let observed=old,reads=0,stopped=0;
    const calls=[];
    const fetch=async(url,init)=>{
      if(url==="/api/cloud-storage/alipan-open/schedule/status")return idleOfficialAliSchedule(url,init);
      const reply=(value,status=200,resultURL=origin+url)=>({ok:status===200,status,url:resultURL,redirected:false,json:async()=>structuredClone(value)});
      if(url==="/api/state")return reply({sessionStamp:"owned"});
      if(!url.startsWith(prefix))return reply({available:false});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status")return reply(observed,200,mode==="foreign-status"&&stopped?origin+"/other-status":origin+url);
      if(op==="list"){
        if(mode.startsWith("list-")&&!stopped){
          assert.equal(init.headers["X-Happy-Alipan-Read-Revision"],old.officialAlipanReadRevision);
          observed=mode.endsWith("pending")?pending:replacement;
          stopped++;
          return reply({code:"cloud_storage_operation_refused"},409);
        }
        reads++;
        assert.equal(init.headers["X-Happy-Alipan-Read-Revision"],observed.officialAlipanReadRevision);
        return reply({coverage:"authorized-subset",entries:[observed===old?file:{...file,name:"replacement.txt"}]});
      }
      if(op==="import-target")return localView(reply,{current:{id:"root",name:"root",parent:"",revision:3},version:2,generation:1,children:[]});
      if(op==="import-reviewed"&&mode==="unconfirmed-copy")throw Error("lost local acknowledgement");
      if(op==="download-pinned"){
        const picked=JSON.parse(init.body);
        assert.equal(picked.readRevision,old.officialAlipanReadRevision);
        assert.equal(picked.selected.id,file.id);
        stopped++;
        if(mode!=="same-grant")observed=mode.endsWith("pending")?pending:replacement;
        return reply({code:"cloud_storage_operation_refused"},409);
      }
      assert.fail("unexpected OAuth, transfer, or write: "+op);
    };
    await vm.runInNewContext(source,{fetch,URL,structuredClone,window:{location:{origin},setInterval(){}},
      document:{body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new Element(tag)}});
    const oldBrowse=action("browse");
    await oldBrowse.click();
    if(mode==="unconfirmed-copy"){
      await action("import-choose").click();
      await action("import-confirm").click();
      assert.ok(button("alipanInspectLocal"));
    }
    if(!mode.startsWith("list-"))await action("download").click();
    const expected=mode.startsWith("list-")?["status","status","list","status"]:
      ["status","status","list","status","status","download-pinned","status"];
    if(mode==="unconfirmed-copy")expected.splice(4,0,"import-target","import-reviewed");
    assert.deepEqual(calls,expected);
    assert.equal(stopped,1);
    const foundOriginal=()=>pane().all().some(n=>n.textContent==="original.txt");
    const foundReplacement=()=>pane().all().some(n=>n.textContent==="replacement.txt");
    assert.equal(foundOriginal(),false);
    assert.equal(foundReplacement(),false);
    if(mode==="same-grant"||mode==="foreign-status"||mode==="unconfirmed-copy"){
      assert.equal(action("browse"),oldBrowse);
      assert.equal(button("authorize"),undefined);
      assert.equal(notice.textContent,"alipanOpenReadRefused");
      if(mode==="unconfirmed-copy")assert.ok(button("alipanInspectLocal"),"unresolved local receipt was retired");
      return;
    }
    assert.equal(oldBrowse.isConnected,false,"retired reader still owns the browse control");
    await oldBrowse.click();
    assert.deepEqual(calls,expected);
    if(mode.endsWith("pending")){
      assert.equal(action("browse"),undefined);
      assert.equal(button("authorize"),undefined);
      assert.equal(notice.textContent,"alipanOpenPending");
      // A separate browser completed its own consent. A local recheck only
      // repaints those controls, and does not list under that replacement.
      observed=replacement;
      await button("alipanOpenRecheck").click();
      expected.push("status");
      assert.deepEqual(calls,expected);
    }
    assert.ok(action("browse"));
    assert.equal(foundReplacement(),false);
    await action("browse").click();
    assert.deepEqual(calls,[...expected,"status","list","status"]);
    assert.ok(foundReplacement());
    assert.equal(reads,mode.startsWith("list-")?1:2);
  });
}


// The shipped official UI never creates a background job from load, polling,
// reconnection or local folder review alone.
class ScheduleElement extends Element {
  querySelector(q) {
    const key=q.slice(6,-1).replace(/-([a-z])/g,(_,x)=>x.toUpperCase());
    return this.all().find(node=>Object.hasOwn(node.dataset,key))??null;
  }
}
for(const mode of ["start","qr-start","qr-replacement","cold","no-grant","replacement","wrong-library","lost-start","stale-job","stop","stop-busy"]){
  test("official Alipan inbound schedule "+mode,async()=>{
    const body=new ScheduleElement("body"),root=new ScheduleElement("main"),notice=new ScheduleElement("p");
    body.append(root);body.append(notice);
    const prefix="/api/cloud-storage/alipan-open/", folder="owned-folder", job="e".repeat(48), observation="b".repeat(64);
    const local={current:{id:"root",name:"library",parent:"",revision:5},version:3,generation:2,children:[]};
    const child={id:"d-"+"f".repeat(32),name:"owned child",parent:"root",revision:1};
    const idle={active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
    const waiting={...idle,active:true,state:"waiting",source:folder,destination:local.current.name,
      windowEnds:"2030-04-01T12:00:00Z",officialAlipanReadRevision:revision,officialAlipanJob:job};
    let state=mode==="cold"?{available:true,connected:false,folder}:{available:true,connected:true,authorized:true,folder,
      ...(mode==="no-grant"?{}:{officialAlipanReadRevision:revision}),
      ...(mode.startsWith("qr-")?{officialAlipanQR:true}:{})};
    let receipt=idle;
    const writes=[];
    const reply=(url,data,status=200)=>({ok:status===200,status,redirected:false,url:origin+url,
      json:async()=>structuredClone(data)});
    const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new ScheduleElement(tag)};
    const fetch=async(url,init)=>{
      if(url==="/api/state")return reply(url,{sessionStamp:"owned-session"});
      if(url.startsWith("/api/files/folders?parent=")){
        const sub=url.endsWith(child.id);
        return {...reply(url,sub?{...local,current:child}:{...local,children:mode==="wrong-library"?[child]:[]}),
          headers:{get:key=>key==="X-Happy-Folder-Observation"?(sub?"c".repeat(64):observation):null}};
      }
      if(!url.startsWith(prefix))return reply(url,{available:false});
      const action=url.slice(prefix.length);
      if(action==="status")return reply(url,state);
      if(action==="schedule/status")return reply(url,receipt);
      if(action==="schedule/start"){
        writes.push([action,JSON.parse(init.body)]);
        if(mode==="lost-start")throw Error("owned response loss");
        if(mode==="stale-job")return reply(url,{code:"alipan_schedule_review_changed"},409);
        receipt=waiting;
        return reply(url,receipt);
      }
      if(action==="schedule/stop"){
        writes.push([action,JSON.parse(init.body)]);
        if(mode==="stop-busy")return reply(url,{code:"cloud_storage_busy"},409);
        receipt={...waiting,active:false,state:"stopped"};
        return reply(url,{stopped:true});
      }
      throw Error("unexpected background "+action);
    };
    await vm.runInNewContext(source,{fetch,queueMicrotask,URL,crypto:webcrypto,document:doc,
      window:{location:{origin},setInterval(){}}},{contextCodeGeneration:{strings:false,wasm:false}});
    await new Promise(resolve=>setImmediate(resolve));
    const pane=root.all().find(n=>n.id==="provider-alipan-open");
    const panel=pane.all().find(n=>n.dataset.scheduleDirection==="inbound");
    const pick=panel.querySelector("[data-schedule-choose]");
    assert.deepEqual(writes,[]);
    if(mode==="cold"||mode==="no-grant"){
      assert.ok(pick?.hidden);
      assert.equal(panel.querySelector("[data-schedule-start]"),null);
      return;
    }
    assert.ok(pick?.isConnected&&!pick.hidden);
    await pick.click();
    assert.deepEqual(writes,[]);
    if(mode==="wrong-library"){
      await panel.all().find(n=>n.textContent===child.name).click();
      assert.equal(panel.querySelector("[data-schedule-start]"),null);
      assert.deepEqual(writes,[]);
      return;
    }
    const start=panel.querySelector("[data-schedule-start]");
    assert.ok(start?.isConnected);
    if(mode==="replacement"||mode==="qr-replacement")state={...state,officialAlipanReadRevision:"d".repeat(64)};
    await start.click();
    await start.click();
    if(mode==="replacement"||mode==="qr-replacement"){
      assert.deepEqual(writes,[]);
      assert.equal(notice.textContent,"alipanOpenScheduleReviewChanged");
      return;
    }
    assert.deepEqual(writes,[["schedule/start",{confirm:true,sourceFolder:folder,readRevision:revision,
      previousJob:"idle",localObservation:observation,destination:{parent:"root",parentRevision:5,version:3,generation:2}}]]);
    if(mode==="lost-start"||mode==="stale-job"){
      assert.equal(notice.textContent,mode==="lost-start"?"alipanOpenScheduleStartUnknown":"alipanOpenScheduleReviewChanged");
      return;
    }
    if(mode==="stop"||mode==="stop-busy"){
      const stop=panel.querySelector("[data-schedule-stop]");
      assert.ok(stop?.isConnected&&!stop.hidden);
      await stop.click();
      assert.deepEqual(writes.at(-1),["schedule/stop",{job}]);
      if(mode==="stop-busy"){
        assert.equal(notice.textContent,"baiduStopUnconfirmed");
        assert.equal(stop.hidden,true);
        await stop.click();
        assert.equal(writes.length,2);
        receipt={...waiting,active:false,state:"stopped"};
        await panel.querySelector("[data-schedule-refresh]").click();
        assert.equal(panel.querySelector("[data-schedule-receipt]").dataset.state,"stopped");
        assert.equal(writes.length,2);
      }
    }
  });
}

for(const mode of ["original","no terminal attempt","115 field","old grant","different job","stale response"]){
  test("Alipan timed import checks only the exact local publication: "+mode,async()=>{
    const body=new ScheduleElement("body"),root=new ScheduleElement("main"),notice=new ScheduleElement("p");
    body.append(root);body.append(notice);
    const prefix="/api/cloud-storage/alipan-open/",folder="owned-folder",job="e".repeat(48),other="f".repeat(48);
    const name="owned.txt",digest="e".repeat(64),writes=[];
    const local={current:{id:"root",name:"library",parent:"",revision:5},version:3,generation:2,children:[]};
    const idle={active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
    const waiting={...idle,active:true,state:"waiting",source:folder,destination:local.current.name,
      windowEnds:"2030-04-01T12:00:00Z",officialAlipanReadRevision:revision,officialAlipanJob:job};
    const issue={...waiting,active:false,state:"check-local",rounds:1,totalCopied:3,officialAlipanCheckImportName:name};
    const candidate={id:"f-"+"1".repeat(32),name,bytes:0,revision:1,trashed:false,sha256:digest};
    const state={available:true,connected:true,authorized:true,folder,officialAlipanReadRevision:revision};
    let receipt=idle, release;
    const reply=(url,data)=>({ok:true,status:200,redirected:false,url:origin+url,json:async()=>structuredClone(data)});
    const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:notice,createElement:tag=>new ScheduleElement(tag)};
    const fetch=async(url,init)=>{
      if(url==="/api/state")return reply(url,{sessionStamp:"owned-session"});
      if(url.startsWith("/api/files/folders?parent="))return {...reply(url,local),headers:{get:()=>"b".repeat(64)}};
      if(!url.startsWith(prefix))return reply(url,{available:false});
      const action=url.slice(prefix.length);
      if(action==="status")return reply(url,state);
      if(action==="schedule/status")return reply(url,receipt);
      writes.push([action,JSON.parse(init.body)]);
      if(action==="schedule/start"){
        receipt={...issue};
        if(mode==="no terminal attempt")delete receipt.officialAlipanCheckImportName;
        if(mode==="115 field"){delete receipt.officialAlipanCheckImportName;receipt.official115CheckImportName=name;}
        if(mode==="old grant"){delete receipt.officialAlipanCheckImportName;delete receipt.officialAlipanReadRevision;}
        if(mode==="different job")receipt.officialAlipanJob=other;
        return reply(url,waiting);
      }
      if(action==="schedule/check-import"){
        if(mode==="stale response")await new Promise(resolve=>{release=resolve});
        return reply(url,{job,candidate});
      }
      throw Error("unexpected action "+action);
    };
    await vm.runInNewContext(source,{fetch,queueMicrotask,URL,crypto:webcrypto,document:doc,
      window:{location:{origin},setInterval(){}}},{contextCodeGeneration:{strings:false,wasm:false}});
    const tick=()=>new Promise(resolve=>setImmediate(resolve));
    await tick();
    const pane=root.all().find(n=>n.id==="provider-alipan-open");
    const panel=pane.all().find(n=>n.dataset.scheduleDirection==="inbound");
    const get=key=>panel.querySelector("[data-schedule-"+key+"]");
    await get("choose").click();
    await get("start").click();
    const check=get("check-import");
    assert.equal(!!check,mode==="original"||mode==="stale response","only the current stopped Alipan job offers its local check");
    assert.equal(writes.length,1);
    if(!check)return;
    const pending=check.click();
    if(mode==="stale response"){
      await tick();
      receipt={...issue,officialAlipanJob:other};
      await get("refresh").click();
      release();
    }
    await pending;
    await check.click();
    assert.deepEqual(writes.slice(1),[["schedule/check-import",{job,readRevision:revision}]]);
    const shows=label=>pane.all().some(n=>n.textContent?.includes(label));
    assert.equal(shows("alipanCandidate"),mode==="original");
    assert.equal(shows("SHA-256 "+digest),mode==="original");
    assert.equal(shows("importSuccess"),false);
    if(mode==="original")assert.equal(get("receipt").dataset.totalCopied,"3");
  });
}

test("Alipan official clean install: review in-app QR settings before requesting authorization",async()=>{
  const root=new Element("main"),body=new Element("body"),notice=new Element("p");
  body.append(root);body.append(notice);
  const prefix="/api/cloud-storage/alipan-open/",revision="r".repeat(43);
  const review={revision,appId:"owned-app",account:"owned-account",drive:"owned-drive",folder:"owned-folder",downloadOrigin:"https://bytes.example"};
  const calls=[];
  let configured=false;
  const fetch=async(url,init)=>{
    const reply=(data,status=200)=>({ok:status>=200&&status<300,status,redirected:false,url:origin+url,json:async()=>structuredClone(data)});
    if(url==="/api/state")return reply({sessionStamp:"owner"});
    if(!url.startsWith(prefix))return reply({available:false});
    const action=url.slice(prefix.length);
    calls.push([action,init.method||"GET"]);
    if(action==="setup/status")return reply({editable:true,configured:false,revision});
    if(action==="setup/device"){
      assert.deepEqual(JSON.parse(init.body),review);
      configured=true;
      return reply({configured:true});
    }
    if(action==="schedule/status")return idleOfficialAliSchedule(url,init);
    if(action==="status")return reply(configured?
      {available:true,connected:false,folder:review.folder,officialAlipanQR:true,officialAlipanSetup:true}:
      {available:false,connected:false,officialAlipanSetup:true});
    assert.fail("requested an unreviewed provider step: "+action);
  };
  const document={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:notice};
  await vm.runInNewContext(source,{document,window:{location:{origin},setInterval(){}},queueMicrotask,setTimeout,URL,fetch,crypto:webcrypto},
    {contextCodeGeneration:{strings:false,wasm:false}});
  await new Promise(resolve=>setImmediate(resolve));
  const pane=root.all().find(node=>node.id==="provider-alipan-open");
  assert.ok(pane&&!pane.hidden,"the unconfigured official Alipan card must allow first use");
  const by=key=>pane.all().find(node=>Object.hasOwn(node.dataset,"officialAlipanSetup"+key));
  await by("Open").click();
  for(const [field,value] of Object.entries({App:review.appId,Account:review.account,Drive:review.drive,Folder:review.folder,Origin:review.downloadOrigin}))
    by(field).value=value;
  await by("Review").click();
  assert.equal(calls.some(([,method])=>method==="POST"),false);
  await by("Confirm").click();
  assert.equal(configured,true);
  assert.deepEqual(calls.filter(([,method])=>method==="POST"),[["setup/device","POST"]]);
  assert.ok(pane.all().find(node=>node.dataset.action==="alipan-open-device-start"),"the new official QR mode needs an explicit start");
});
