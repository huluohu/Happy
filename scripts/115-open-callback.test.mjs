import { createServer } from "node:http";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../internal/server/regional_assets/workspace.js", import.meta.url), "utf8");
class Element {
  constructor(tag) { this.tag=tag; this.dataset={}; this.attrs={}; this.listeners={}; this.children=[]; }
  get isConnected() { return this.tag==="body" || !!this.parent?.isConnected; }
  remove() { if(this.parent)this.parent.children=this.parent.children.filter(n=>n!==this); this.parent=null; }
  append(child) { child.parent=this; this.children.push(child); }
  replaceChildren() { for(const node of this.children) node.parent=null; this.children=[]; }
  setAttribute(key,value) { this.attrs[key]=value; }
  addEventListener(event,fn) { this.listeners[event]=fn; }
  click() { return this.listeners.click(); }
  all() { return this.children.flatMap(node=>[node,...node.all()]); }
  querySelector(q) {
    const key=q.slice(6,-1).replace(/-([a-z])/g,(_,x)=>x.toUpperCase());
    return this.all().find(node=>Object.hasOwn(node.dataset,key)) || null;
  }
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const result=(data,status=200)=>({status,ok:status>=200&&status<300,redirected:false,json:async()=>data});
// Local DOM and same-origin Happy responses only; no live provider exchanges.
for (const mode of ["fresh","waiting","waiting-done","waiting-timeout","late-waiting","late-done","wrong-folder","lost","wrong-mode","hidden","device","wrong-challenge","already-connected"]) {
  test("115 official approval: "+mode,async()=>{
    const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
    body.append(root); body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const prefix="/api/cloud-storage/115-open/";
    const state={available:true,connected:false,folder:"9007199254740993"};
    const waiting={...state,awaiting:true};
    const done={...state,connected:true,authorized:true,official115ReadRevision:"d".repeat(64)};
    const calls=[], navigation=[];
    const consent="https://passportapi.115.com/open/authorize?state=owned";
    let local=mode.startsWith("waiting")?waiting:mode==="device"?{...state,official115Device:true}:mode==="already-connected"?done:state;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      if(action==="schedule/status"&&init.method!=="POST")return result({active:false,state:"idle"});
      calls.push(action);
      if(action==="status"&&init.method!=="POST")return local?result(local):result({},503);
      if(action==="begin"&&init.method==="POST")return result({folder:mode==="wrong-challenge"?"19":state.folder,url:consent});
      throw Error("Unexpected request");
    };
    await vm.runInNewContext(source,{
      document:page,location:{assign:url=>navigation.push(url)},window:{setInterval(){}},
      crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL,
    },{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const button=key=>pane.all().find(n=>n.tag==="button"&&n.textContent===key);
    assert.deepEqual(calls,["status"]);
    calls.length=0;
    if(mode==="device"||mode==="already-connected"){
      assert.ok(!button("authorize"));
      assert.ok(button(mode==="device"?"official115DeviceStart":"disconnect"));
      assert.deepEqual(calls,[]);
      return;
    }
    if(mode.startsWith("waiting")){
      assert.ok(!button("authorize"));
      const check=button("official115CallbackRecheck");
      assert.ok(check?.isConnected);
      local=mode==="waiting-done"?done:mode==="waiting-timeout"?state:waiting;
      await check.click();
      await tick();
      await check.click();
      assert.deepEqual(calls,["status"]);
      assert.ok(button(mode==="waiting-done"?"disconnect":mode==="waiting-timeout"?"authorize":"official115CallbackRecheck"));
    }else{
      const launch=button("authorize");
      assert.ok(launch?.isConnected);
      if(mode==="late-waiting")local=waiting;
      if(mode==="late-done")local=done;
      if(mode==="lost")local=null;
      if(mode==="wrong-mode")local={...state,official115Device:true};
      if(mode==="wrong-folder")local={...state,folder:"9007199254740992"};
      if(mode==="hidden")page.hidden=true;
      await launch.click();
      await tick();
      if(mode==="late-waiting"||mode==="late-done"){
        assert.ok(button(mode==="late-waiting"?"official115CallbackRecheck":"disconnect"));
        await launch.click();
      }
      assert.deepEqual(calls,mode==="hidden"?[]:mode==="fresh"||mode==="wrong-challenge"?["status","begin"]:["status"]);
    }
    assert.deepEqual(navigation,mode==="fresh"?[consent]:[]);
  });
}

for (const mode of ["fresh","changed","expired","device-expired","wrong-folder","unrelated","timeout","name","version","sha1","sha256","length","late-list","late-status","old-target","import-lost","import-refused","import-done","list-expired","import-ambiguous","import-late","import-201-redirect",
  "import-wrong-target","import-no-target","import-path-library","import-preview-lost","import-preview-invalid","import-replaced","import-device","import-path-ok","import-path-classic","import-path-move","import-path-rename","import-path-revision",
  "import-path-version","import-path-generation","import-path-profile","import-path-redirect","import-path-stale",
  "import-wrong-url","import-no-id","import-revised","import-trashed","import-bad-sha","import-extra",
  "import-parallel","import-parallel-lost","import-new-grant","import-new-folder","import-new-device","import-new-missing"]) {
  test("115 reviewed selection: "+mode,async()=>{
    const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
    body.append(root);body.append(feedback);
    const actions=[],saved=[];
    const create=tag=>{
      const el=new Element(tag);
      if(tag==="a")el.click=()=>saved.push(el.download);
      return el;
    };
    const prefix="/api/cloud-storage/115-open/";
    const folder="9007199254740993",device=(mode==="device-expired"||mode==="import-device")?{official115Device:true}:{};
    const connected={available:true,authorized:true,connected:true,folder,official115ReadRevision:"a".repeat(64),...device};
    const disconnected={available:true,connected:false,folder,...device};
    const data=Buffer.from("one"), sha=algorithm=>createHash(algorithm).update(data).digest("hex");
    const file={name:"one.txt",id:"51",bytes:3,kind:"binary",version:sha("sha1")+":20"};
    const origin="https://happy.test";
    const another={...file,name:"two.txt",id:"52",version:createHash("sha1").update("two").digest("hex")+":21"};
    const created=(other=false,edit={})=>({
      ...result({target:(other?"c":"f").repeat(64),id:"f-"+(other?"b":"a").repeat(32),revision:1,trashed:false,
        name:other?another.name:file.name,bytes:3,
        sha256:other?createHash("sha256").update("two").digest("hex"):sha("sha256"),...edit},201),
      url:origin+prefix+"import-reviewed",
    });
    const pathCase=mode.startsWith("import-path-");
    const parent={id:"d-"+"1".repeat(32),name:"parent",revision:3,parent:"root"};
    const child={id:"d-"+"2".repeat(32),name:"target",revision:4,parent:parent.id};
    const mounted=mode==="import-path-classic"?{}:{mountedMedia:"mounted-media-v1"};
    const parallel=mode.startsWith("import-parallel")||mode.startsWith("import-new-");
    const denied=()=>result({code:"cloud_storage_operation_refused"},409);
    let status=connected, release, ready, first=true, review;
    const waiting=new Promise(resolve=>{ready=resolve;});
    const hold=()=>new Promise(resolve=>{release=resolve;ready();});
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url===prefix+"import-target"){
        const {source,parent:parentID}=JSON.parse(init.body);
        assert.equal(init.method,"POST");
        assert.deepEqual(source,{folder:status.folder,readRevision:status.official115ReadRevision,selected:source.selected.id===file.id?file:another});
        const preview=dir=>{
          if(mode==="import-preview-lost")throw Error();
          return {...result({library:"d".repeat(64),target:mode==="import-preview-invalid"?"":(source.selected.id===file.id?"f":"c").repeat(64),...dir}),url:origin+url};
        };
        if(parentID==="root"){
          actions.push("folders");
          return preview({current:{id:"root",name:"library",parent:"",revision:1},version:2,generation:4,children:pathCase?[parent]:[]});
        }
        if(pathCase&&parentID===parent.id){
          actions.push("parent");
          return preview({current:parent,children:[child],version:2,generation:4,...mounted});
        }
        if(pathCase&&parentID===child.id){
          actions.push("target");
          const dir={current:{...child},children:[],version:2,generation:4,...mounted};
          switch(mode){
            case "import-path-library":dir.library="e".repeat(64);break;
            case "import-path-move":
              dir.current.parent="root";dir.current.revision++;dir.version++;dir.generation++;break;
            case "import-path-rename":dir.current.name="elsewhere";break;
            case "import-path-revision":dir.current.revision++;break;
            case "import-path-version":dir.version++;break;
            case "import-path-generation":dir.generation++;break;
            case "import-path-profile":delete dir.mountedMedia;break;
            case "import-path-redirect":return {...preview(dir),redirected:true};
          }
          return preview(dir);
        }
        throw Error("unexpected folder");
      }
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      if(action==="schedule/status"&&init.method!=="POST")return result({active:false,state:"idle"});
      actions.push(action);
      if(action==="status")return status===null?hold():{...result(status),url:origin+prefix+"status"};
      if(action==="list"&&mode==="list-expired")return denied();
      if(action==="disconnect")return result({disconnected:true});
      if(action==="list"&&parallel)return result({coverage:"authorized-subset",entries:[file,another]});
      if(action==="list")return result({coverage:"authorized-subset",entries:[{...file,name:first?"one.txt":"new.txt"}]});
      if(action==="import-reviewed"){
        if(pathCase)review=JSON.parse(init.body);
        if(parallel)return JSON.parse(init.body).source.selected.id===file.id?hold():created(true);
        if(mode==="import-wrong-target")return created(false,{target:"c".repeat(64)});
        if(mode==="import-no-target"){const item=await created().json();delete item.target;return {...result(item,201),url:origin+url};}
        if(mode==="import-wrong-url")return {...created(),url:origin+"/api/cloud-storage/baidu/import"};
        if(mode==="import-no-id")return created(false,{id:""});
        if(mode==="import-revised")return created(false,{revision:2});
        if(mode==="import-trashed")return created(false,{trashed:true});
        if(mode==="import-bad-sha")return created(false,{sha256:[sha("sha256")]});
        if(mode==="import-extra")return created(false,{other:true});
        if(mode==="import-replaced")return {...result({code:"official115_import_changed"},412),url:origin+url};
        if(mode==="import-refused")return denied();
        if(mode==="import-lost")throw Error();
        if(mode==="import-ambiguous")return result({code:"files_conflict"},409);
        if(mode==="import-late")return hold();
        if(mode==="import-201-redirect")return {...created(),redirected:true};
        return created();
      }
      if(action!=="download-pinned")throw Error();
      review=JSON.parse(init.body);
      if(mode.endsWith("expired")||mode==="import-late")status=disconnected;
      if(mode==="wrong-folder")status={...disconnected,folder:"12"};
      if(mode==="late-status")status=null;
      if(mode==="timeout")throw Error();
      if(mode==="unrelated")return result({code:"unrelated"},409);
      if(mode==="late-list")return hold();
      if(!["fresh","name","version","length","sha1","sha256"].includes(mode))return denied();
      const bytes=mode==="length"?Buffer.from("on"):mode==="sha1"?Buffer.from("two"):data;
      const headers=new Map([["X-Happy-115-ID",file.id],["X-Happy-115-Version",mode==="version"?"bad":file.version],
        ["X-Happy-115-Name",mode==="name"?"other.txt":file.name],["Content-Length","3"],
        ["X-Happy-SHA256",mode==="sha256"?"a".repeat(64):createHash("sha256").update(bytes).digest("hex")]]);
      return {...result(null),url:origin+prefix+"download-pinned",headers,arrayBuffer:async()=>Uint8Array.from(bytes).buffer};
    };
    await vm.runInNewContext(source,{
      document:{body,hidden:false,createElement:create,getElementById:id=>id==="workspace"?root:feedback},
      window:{location:{origin},setInterval(){}},crypto:webcrypto,fetch,queueMicrotask,setTimeout:fn=>queueMicrotask(fn),URL,Blob,
    },{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const control=key=>pane.all().find(n=>n.dataset.action==="115-open-"+key);
    const show=text=>pane.all().some(n=>n.textContent?.includes(text));
    if(mode==="list-expired"){
      status=disconnected;
      await control("browse").click();
      assert.deepEqual(actions,["status","list","status"]);
      assert.ok(show("authorize")&&!control("download"));
      return;
    }
    await control("browse").click();
    const download=control("download"), choose=control("import-choose");
    assert.ok(download&&choose);
    if(mode==="old-target"||mode.startsWith("import-"))await choose.click();
    const confirm=control("import-confirm");
    if(mode.startsWith("import-preview-")){
      assert.ok(!confirm&&!show("importSuccess"));
      assert.deepEqual(actions.slice(-2),["list","folders"]);
      return;
    }
    actions.length=0;
    if(mode==="import-replaced"||mode==="import-device"){
      await confirm.click();await confirm.click();
      assert.deepEqual(actions,["import-reviewed"]);
      if(mode==="import-device")assert.ok(show("importSuccess"));
      else assert.ok(!show("importSuccess")&&!control("import-confirm")&&!control("import-choose"));
      return;
    }
    if(pathCase){
      const folderButton=name=>pane.all().find(n=>n.tag==="button"&&n.textContent===name);
      await folderButton("parent").click();
      const oldTarget=folderButton("target");
      if(mode==="import-path-stale"){
        await choose.click();
        await oldTarget.click();
        assert.deepEqual(actions,["parent","folders"]);
        assert.ok(control("import-confirm")&&folderButton("parent"));
        return;
      }
      await oldTarget.click();
      await confirm.click();
      assert.deepEqual(actions,["parent","target"]);
      const accepted=control("import-confirm");
      if(!["import-path-ok","import-path-classic"].includes(mode)){
        if(accepted)await accepted.click();
        assert.deepEqual(actions,["parent","target"]);
        assert.ok(!accepted&&show("importUnavailable"));
        await choose.click();
        assert.ok(control("import-confirm")&&folderButton("parent"));
        assert.deepEqual(actions,["parent","target","folders"]);
        return;
      }
      assert.ok(show("one.txt → library / parent / target"));
      await accepted.click();
      assert.deepEqual(review,{source:{folder,readRevision:connected.official115ReadRevision,selected:file},target:"f".repeat(64),destination:{parent:child.id,name:file.name,parentRevision:4,version:2,generation:4},confirm:true});
      assert.ok(show("importSuccess")&&show("SHA-256 "+sha("sha256")));
      assert.deepEqual(actions,["parent","target","import-reviewed"]);
      return;
    }
    if(mode==="import-refused")status=disconnected;
    if(parallel){
      const saving=confirm.click();
      await waiting;
      if(mode.startsWith("import-new-")){
        status=mode==="import-new-grant"?{...connected,official115ReadRevision:"b".repeat(64)}:
          mode==="import-new-device"?{...connected,official115Device:true}:
          mode==="import-new-missing"?{available:true,connected:true,authorized:true,folder}:{...connected,folder:"12"};
        await pane.all().find(n=>n.textContent==="disconnect").click();
        await control("browse").click();
        assert.ok(!show("one.txt → library"));
        if(mode==="import-new-missing"){
          assert.ok(!control("import-choose"));
          release(created());
          await saving;
          assert.ok(!show("importSuccess")&&!show("SHA-256 "+sha("sha256")));
          assert.deepEqual(actions,["import-reviewed","disconnect","status","list"]);
          return;
        }
      }
      const next=pane.all().filter(n=>n.dataset.action==="115-open-import-choose")[1];
      await next.click();
      const other=control("import-confirm");
      await other.click();
      await other.click();
      release(mode==="import-parallel-lost"?result({},503):created());
      await saving;
      await confirm.click();
      if(!mode.startsWith("import-new-")){
        assert.ok(show("one.txt → library"));
        assert.ok(show(mode==="import-parallel-lost"?"importCheck":"SHA-256 "+sha("sha256")));
      }
      const seen=pane.all().filter(n=>n.tag==="section"&&n.attrs.role==="status"&&n.all().some(x=>x.textContent?.includes(" → library")));
      const text=n=>n.all().map(x=>x.textContent).join(" ");
      assert.equal(seen.length,mode.startsWith("import-new-")?1:2);
      const last=text(seen.at(-1));
      assert.ok(last.includes("two.txt → library")&&last.includes("importSuccess")&&last.includes("ID f-"+"b".repeat(32)));
      assert.ok(!last.includes(sha("sha256"))&&!last.includes("importCheck"));
      if(seen.length===2){
        const original=text(seen[0]);
        assert.ok(original.includes("one.txt → library"));
        if(mode==="import-parallel-lost"){
          assert.ok(original.includes("importCheck")&&!original.includes("importSuccess")&&!original.includes("SHA-256"));
        }else assert.ok(original.includes("importSuccess")&&original.includes("ID f-"+"a".repeat(32))&&original.includes(sha("sha256")));
      }
      assert.deepEqual(actions,["import-reviewed",...(mode.startsWith("import-new-")?["disconnect","status","list"]:[]),"folders","import-reviewed"]);
      return;
    }
    if(mode==="import-late"){
      const saving=confirm.click();
      await waiting;
      await download.click();
      assert.ok(show("authorize")&&!download.isConnected);
      release(created());
      await saving;
      assert.ok(show("SHA-256 "+sha("sha256"))&&show("authorize"));
      assert.deepEqual(actions,["import-reviewed","status","download-pinned","status"]);
      return;
    }
    if(mode.startsWith("import-")){
      await confirm.click();
      await confirm.click();
      assert.deepEqual(actions,mode==="import-refused"?["import-reviewed","status"]:["import-reviewed"]);
      if(mode==="import-refused")assert.ok(show("authorize"));
      if(mode==="import-done"){
        assert.ok(show("SHA-256 "+sha("sha256")));
      }else assert.ok(show("importCheck"));
      if(mode!=="import-done"){
        assert.ok(!download.isConnected&&!choose.isConnected);
        return;
      }
      actions.length=0;
    }
    const running=download.click();
    if(mode.startsWith("late-")){
      if(mode==="late-list")await waiting;
      else {await tick();assert.ok(release);}
      first=false;
      await control("browse").click();
      release(mode==="late-list"?denied():result(disconnected));
      await running;
      assert.ok(control("download")?.isConnected&&show("new.txt"));
      assert.ok(!show("authorize"));
      assert.deepEqual(saved,[]);
      return;
    }
    await running;
    assert.deepEqual(review,{folder,readRevision:connected.official115ReadRevision,selected:file});
    if(mode==="fresh"){
      assert.deepEqual(saved,[file.name]);
      assert.deepEqual(actions,["status","download-pinned","status"]);
      return;
    }
    assert.deepEqual(saved,[]);
    assert.ok(!download.isConnected&&!choose.isConnected);
    await download.click();
    await choose.click();
    if(confirm)await confirm.click();
    const probe=["changed","expired","device-expired","wrong-folder","old-target","import-done"].includes(mode);
    assert.deepEqual(actions,probe?["status","download-pinned","status"]:["status","download-pinned"]);
    if(mode==="import-done")assert.ok(show("SHA-256 "+sha("sha256")));
    if(mode.endsWith("expired"))assert.ok(show(mode==="expired"?"authorize":"official115DeviceStart"));
    else {
      assert.ok(!show("authorize"));
      first=false;
      await control("browse").click();
      assert.ok(control("download")?.isConnected&&show("new.txt"));
    }
  });
}

const library115="c".repeat(64);
const child115={id:"d-"+"3".repeat(32),name:"Documents",revision:1,parent:"root"};
const localFolder115=(current={name:"library",id:"root",parent:"",revision:5},value=library115)=>({
  ...result({current,version:6,generation:7,children:[]}),
  url:"https://happy.test/api/files/folders?parent="+current.id,
  headers:{get:key=>key==="X-Happy-Folder-Observation"?value:null}
});
for(const mode of ["fresh","device","wrong","missing","no-library","invalid-library","foreign-library","swapped-library","same-library","hidden","replaced","lost","late","failure","denied"]){
  test("115 scheduled read original authorization: "+mode,async()=>{
    const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
    body.append(root);body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const revision="a".repeat(64);
    const original={available:true,connected:true,authorized:true,folder:"0",official115ReadRevision:revision};
    if(mode==="device")original.official115Device=true;
    if(mode==="missing")delete original.official115ReadRevision;
    if(mode==="wrong")original.official115ReadRevision="not-an-id";
    const prefix="/api/cloud-storage/115-open/";
    const calls=[],starts=[];
    let status=original, release;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url==="/api/files/folders?parent=root"){
        calls.push("folders");
        const rsp=localFolder115();
        if(mode==="no-library")delete rsp.headers;
        if(mode==="invalid-library")rsp.headers={get:()=>"z".repeat(64)};
        if(mode==="foreign-library")rsp.url="https://other.test"+url;
        if(mode.endsWith("-library"))rsp.json=async()=>({...await localFolder115().json(),children:[child115]});
        return rsp;
      }
      if(url==="/api/files/folders?parent="+child115.id){
        calls.push("child");
        return localFolder115(child115,mode==="swapped-library"?"d".repeat(64):library115);
      }
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      if(action==="schedule/status"&&init.method!=="POST")return result({state:"idle",active:false,rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0});
      calls.push(action);
      if(action==="status"){
        if(status===null)return new Promise(resolve=>{release=resolve;});
        if(status===false)throw Error();
        return result(status);
      }
      if(action==="schedule/start"&&init.method==="POST"){
        starts.push(JSON.parse(init.body));
        if(mode==="failure")throw Error();
        if(mode==="denied")return result({code:"official115_review_changed"},409);
        return result({state:"waiting",active:true,rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0,source:"0",destination:"library",windowEnds:"2030-04-01T12:00:00Z",official115Job:"f".repeat(48),official115ReadRevision:revision});
      }
      throw Error("unexpected action");
    };
    await vm.runInNewContext(source,{
      document:page,window:{location:{origin:"https://happy.test"},setInterval(){}},crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL,
    },{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const pick=pane.querySelector("[data-schedule-choose]");
    if(mode==="missing"||mode==="wrong"){
      assert.ok(!pick||pick.hidden);
      assert.deepEqual(calls,["status"]);
      return;
    }
    assert.ok(pick?.isConnected&&!pick.hidden);
    await pick.click();
    if(["no-library","invalid-library","foreign-library"].includes(mode)){
      assert.ok(!pane.querySelector("[data-schedule-start]"));
      assert.deepEqual(starts,[]);return;
    }
    if(["swapped-library","same-library"].includes(mode)){
      const child=pane.all().find(n=>n.textContent===child115.name);
      await child.click();
      const start=pane.querySelector("[data-schedule-start]");
      if(mode==="same-library"){
        await start.click();
        assert.equal(starts[0].localObservation,library115);
        assert.equal(starts[0].destination.parent,child115.id);
      }else{
        assert.ok(!start);
        assert.deepEqual(starts,[]);
      }
      return;
    }
    const start=pane.querySelector("[data-schedule-start]");
    assert.ok(start?.isConnected);
    assert.deepEqual(calls,["status","folders"]);
    calls.length=0;
    if(mode==="hidden")page.hidden=true;
    if(mode==="replaced")status={...original,official115ReadRevision:"b".repeat(64)};
    if(mode==="lost")status=false;
    if(mode==="late")status=null;
    const run=start.click();
    if(mode==="late"){
      await tick();
      assert.ok(release);
      await pick.click();
      release(result(original));
    }
    await run;
    await tick();
    if(mode==="hidden"||mode==="late"){
      assert.deepEqual(starts,[]);
      assert.deepEqual(calls,mode==="late"?["status","folders"]:[]);
      return;
    }
    assert.ok(!start.isConnected);
    await start.click();
    if(mode==="lost"||mode==="replaced"){
      assert.deepEqual(calls,["status"]);
      assert.deepEqual(starts,[]);
      return;
    }
    assert.deepEqual(calls,["status","schedule/start"]);
    assert.deepEqual(starts,[{sourceFolder:"0",confirm:true,readRevision:revision,previousJob:"idle",localObservation:library115,destination:{parent:"root",parentRevision:5,version:6,generation:7}}]);
    if(mode==="failure")assert.equal(feedback.textContent,"official115StartUnknown");
    if(mode==="denied")assert.equal(feedback.textContent,"official115ReviewChanged");
  });
}

for(const mode of ["start","stop","lost-start","lost-stop","expired-poll","hidden-stop","cancelled","stop-after-retire","active-between","stop-pending","lost-stop-status"]){
  test("115 scheduled read stale status: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const original={available:true,connected:true,authorized:true,folder:"0",official115ReadRevision:"c".repeat(64)};
    const prefix="/api/cloud-storage/115-open/";
    const starting=["start","lost-start","expired-poll","cancelled","active-between"].includes(mode);
    const idle={state:"idle",active:false,rounds:0,copied:0,kept:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0,skipped:0};
    const active={...idle,source:"0",destination:"library",state:"waiting",active:true,windowEnds:"2030-04-01T12:00:00Z",official115Job:"f".repeat(48),official115ReadRevision:original.official115ReadRevision};
    const stopped={...active,state:"stopped",active:false,rounds:1,copied:1,totalCopied:1};
    const before=starting?idle:active;
    const calls=[],polls=[];
    let release,status=before,hold=false,finish;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url==="/api/files/folders?parent=root")return localFolder115();
      if(!url.startsWith(prefix))return result({available:false});
      const op=url.slice(prefix.length);
      calls.push(op);
      if(op==="status")return result(original);
      if(op==="schedule/status"){
        if(hold){
          hold=false;
          return new Promise(resolve=>{release=resolve;});
        }
        if(mode==="lost-stop-status"&&status===stopped)throw Error("status lost");
        return result(status);
      }
      if(op==="schedule/start"||op==="schedule/stop"){
        status=starting?active:stopped;
        if(mode==="stop-pending"&&!finish)await new Promise(done=>{finish=done;});
        if(mode==="hidden-stop")page.hidden=true;
        if(mode.startsWith("lost-"))throw Error("reply lost");
        return result(starting?active:{stopped:true});
      }
      throw Error("unexpected");
    };
    await vm.runInNewContext(source,{document:page,window:{location:{origin:"https://happy.test"},setInterval:fn=>polls.push(fn)},fetch,queueMicrotask,setTimeout,URL});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const control=key=>pane.querySelector("[data-schedule-"+key+"]");
    const stop=control("stop"),choose=control("choose"),receipt=control("receipt");
    assert.equal(receipt.dataset.state,before.state);
    if(starting)await choose.click();
    const start=control("start");
    if(mode==="cancelled"){
      await pane.all().find(n=>n.textContent==="cancelFill").click();
      await start.click();
      assert.deepEqual(calls,["status","schedule/status"]);
      return;
    }
    if(mode==="active-between"){
      for(status of [active,stopped]){
        for(const poll of polls)poll();
        await tick();
      }
      await start.click();
      assert.equal(calls.includes("schedule/start"),false);
      assert.ok(!start.isConnected&&!choose.hidden);
      await choose.click();
      await control("start").click();
      assert.equal(calls.filter(x=>x==="schedule/start").length,1);
      return;
    }
    if(mode==="stop-after-retire"){
      status=stopped;
      for(const poll of polls)poll();
      await tick();
      assert.ok(stop.hidden);
      await stop.click();
      assert.equal(calls.includes("schedule/stop"),false);
      return;
    }
    hold=true;
    for(const poll of polls)poll();
    await tick();
    assert.ok(release);
    const run=starting?start.click():stop.click();
    if(mode==="stop-pending"){
      await tick();
      const again=stop.click();finish();await again;
    }
    await run;
    if(mode==="hidden-stop"){
      page.hidden=false;
      for(const poll of polls)poll();
      await tick();
    }
    release(result(mode==="expired-poll"?{...stopped,state:"auth-failed"}:before));
    await tick();
    if(mode==="lost-stop-status"){
      assert.ok(stop.hidden);
      await stop.click();
      assert.equal(calls.filter(x=>x==="schedule/stop").length,1);
      return;
    }
    assert.equal(receipt.dataset.state,status.state);
    assert.equal(stop.hidden,!starting||mode==="lost-start");
    assert.equal(choose.hidden,starting);
    assert.deepEqual(calls,["status","schedule/status","schedule/status",...(starting?["status","schedule/start"]:["schedule/stop"]),"schedule/status"]);
  });
}

// Real loopback HTTP for the displayed folder, status and bytes. The owner
// stays the same across a replacement grant. No real 115 account or host.
for (const mode of ["valid","device","pre-replaced","post-replaced","post-folder","post-device",
  "post-expired","post-missing","post-lost","post-late","post-hidden","pre-missing","pre-wrong-mode","pre-late","pre-lost","post-wrong-url","post-unknown","post-device-lost","unsupported","stale-at-dispatch"]) {
  test("115 retained download: "+mode, {timeout:8000}, async t=>{
    const folder="9007199254740993",prefix="/api/cloud-storage/115-open/";
    const status={available:true,authorized:true,connected:true,folder,official115ReadRevision:"a".repeat(64),
      ...(["device","post-device-lost"].includes(mode)?{official115Device:true}:{})};
    const bytes=Buffer.from("same bytes");
    const digest=alg=>createHash(alg).update(bytes).digest("hex");
    const file={id:"99",name:"review.txt",bytes:bytes.length,kind:"binary",version:digest("sha1")+":23"};
    const calls=[],saved=[],posted=[];
    const page={hidden:false,body:new Element("body")},root=new Element("main"),feedback=new Element("p");
    page.body.append(root);page.body.append(feedback);
    page.createElement=tag=>{
      const el=new Element(tag);
      if(tag==="a")el.click=()=>saved.push(el.download);
      return el;
    };
    page.getElementById=id=>id==="workspace"?root:feedback;
    const server=createServer(async(req,res)=>{
      const send=data=>{res.setHeader("Content-Type","application/json");res.end(JSON.stringify(data));};
      if(req.headers["x-happy-session"]!=="fixture-owner"||!req.url.startsWith(prefix)){
        res.writeHead(403);res.end();return;
      }
      const action=req.url.slice(prefix.length);
      calls.push(action);
      if(req.method==="GET"&&action==="status")return send(status);
      if(req.method==="GET"&&action==="list")return send({coverage:"authorized-subset",entries:[file]});
      if(req.method!=="POST"||action!=="download-pinned"){res.writeHead(400);res.end();return;}
      let body="";
      for await(const chunk of req)body+=chunk;
      posted.push(JSON.parse(body));
      if(mode==="unsupported"){res.writeHead(404);res.end();return;}
      if(mode==="stale-at-dispatch"){
        status.official115ReadRevision="b".repeat(64);
        res.statusCode=409;send({code:"cloud_storage_operation_refused"});return;
      }
      // An independent tab changes the local lease after the file was read.
      if(mode==="post-replaced")status.official115ReadRevision="b".repeat(64);
      if(mode==="post-folder")status.folder="19";
      if(mode==="post-device")status.official115Device=true;
      if(mode==="post-expired"){
        status.connected=false;
        delete status.authorized;
        delete status.official115ReadRevision;
      }
      if(mode==="post-device-lost")delete status.official115Device;
      if(mode==="post-unknown")status.extra=true;
      if(mode==="post-missing")delete status.official115ReadRevision;
      res.writeHead(200,{"X-Happy-115-ID":file.id,"X-Happy-115-Version":file.version,
        "X-Happy-115-Name":file.name,"Content-Length":bytes.length,"X-Happy-SHA256":digest("sha256")});
      res.end(bytes);
    });
    await new Promise((resolve,reject)=>server.once("error",reject).listen(0,"127.0.0.1",resolve));
    t.after(()=>{server.close();server.closeAllConnections();});
    const origin="http://127.0.0.1:"+server.address().port;
    let browse;
    const localFetch=async(path,init)=>{
      if(path==="/api/state")return result({sessionStamp:"fixture-owner"});
      if(!path.startsWith(prefix))return result({available:false});
      if(path===prefix+"schedule/status")return result({active:false,state:"idle"});
      const r=await fetch(origin+path,init);
      if(path===prefix+"status"&&browse&&!posted.length){
        if(mode==="pre-late")await browse.click();
        if(mode==="pre-lost")throw Error("lost preflight status");
      }
      if(path===prefix+"status"&&posted.length){
        if(mode==="post-wrong-url")return {...result(status),url:origin+"/api/state"};
        if(mode==="post-lost")throw Error("lost Happy status");
        if(mode==="post-late")await browse.click();
        if(mode==="post-hidden")page.hidden=true;
      }
      return r;
    };
    await vm.runInNewContext(source,{document:page,window:{location:{origin},setInterval(){}},
      crypto:webcrypto,fetch:localFetch,queueMicrotask,setTimeout:fn=>queueMicrotask(fn),URL,Blob},
      {contextCodeGeneration:{strings:false,wasm:false}});
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const control=key=>pane.all().find(n=>n.dataset.action==="115-open-"+key);
    browse=control("browse");
    await browse.click();
    const download=control("download");
    if(mode==="pre-replaced")status.official115ReadRevision="b".repeat(64);
    if(mode==="pre-missing")delete status.official115ReadRevision;
    if(mode==="pre-wrong-mode")status.official115Device="false";
    await download.click();
    const valid=mode==="valid"||mode==="device", pre=mode.startsWith("pre-");
    assert.deepEqual(saved,valid?[file.name]:[]);
    assert.deepEqual(posted,pre?[]:[{folder,readRevision:"a".repeat(64),selected:file}]);
    const late=mode==="post-late"||mode==="pre-late";
    assert.deepEqual(calls,["status","list","status",...(pre?[]:mode==="unsupported"?["download-pinned"]:["download-pinned","status"]),
      ...(late?["list"]:[])]);
    if(late)assert.ok(!download.isConnected&&control("download")?.isConnected);
    if(mode==="post-expired")assert.ok(pane.all().some(n=>n.textContent==="authorize"));
    if(mode==="pre-replaced"||mode==="post-replaced"){
      assert.ok(!download.isConnected);
      await download.click();
      assert.equal(posted.length,pre?0:1);
      await control("browse").click();
      await control("download").click();
      assert.deepEqual(saved,[file.name]);
      assert.equal(posted.length,pre?1:2);
      assert.deepEqual(posted.at(-1),{folder,readRevision:"b".repeat(64),selected:file});
    }
  });
}

for(const device of [false,true])for(const mode of ["swap","same","lost","malformed","cross","retired","bad-status","stop"]){
  test("115 job receipt "+(device?"device ":"callback ")+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const revision="c".repeat(64),job="a".repeat(48),other="b".repeat(48);
    const auth={available:true,connected:true,authorized:true,folder:"0",official115ReadRevision:revision};
    if(device)auth.official115Device=true;
    const idle={active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
    const active={...idle,active:true,state:"waiting",source:"0",destination:"library",windowEnds:"2030-04-01T12:00:00Z",official115Job:job,official115ReadRevision:revision};
    const issue={...active,state:"check-local",active:false,rounds:3,totalCopied:5};
    const polls=[],posts=[],gets=[];
    let status=idle;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url==="/api/files/folders?parent=root")return localFolder115();
      if(!url.startsWith("/api/cloud-storage/115-open/"))return result({available:false});
      const action=url.slice("/api/cloud-storage/115-open/".length);
      if(init.method!=="POST"){
        gets.push(action);
        if(action==="status")return result(auth);
        if(action==="schedule/status")return result(status);
      }else{
        posts.push([action,JSON.parse(init.body)]);
        if(action==="schedule/start"){
          status=mode==="stop"?active:issue;
          if(mode==="lost")throw Error("lost");
          if(mode==="malformed")return result({...active,destination:"other"});
          return result(active);
        }
        if(action==="schedule/stop"){status=issue;return result({stopped:true});}
      }
      throw Error("unexpected request");
    };
    await vm.runInNewContext(source,{document:page,window:{location:{origin:"https://happy.test"},setInterval:fn=>polls.push(fn)},fetch,queueMicrotask,setTimeout,URL});
    const poll=async()=>{for(const fn of polls)fn();await tick()};
    await tick();
    const pane=root.all().find(n=>n.id==="provider-115-open");
    const get=key=>pane.querySelector("[data-schedule-"+key+"]");
    await get("choose").click();
    const launch=get("start");
    if(mode==="swap"||mode==="bad-status"){
      status=mode==="swap"?issue:{...issue,totalCopied:-1};
      await poll();
      await launch.click();
      assert.equal(posts.length,0);
      assert.ok(!launch.isConnected);
      if(mode==="bad-status")assert.ok(get("choose").hidden);
      return;
    }
    await launch.click();
    assert.equal(posts[0][1].previousJob,"idle");
    assert.equal(posts[0][1].readRevision,revision);
    if(mode==="stop"){
      await get("stop").click();
      assert.deepEqual(posts[1],["schedule/stop",{job}]);
      return;
    }
    assert.ok(get("receipt").textContent.includes(job));
    assert.equal(get("receipt").dataset.totalCopied,"5");
    if(mode==="cross"||mode==="same"||mode==="retired"){
      await get("choose").click();
      const stale=get("start");
      if(mode==="cross")status={...issue,official115Job:other};
      if(mode==="retired"){status={...issue};delete status.official115ReadRevision;}
      await poll();
      assert.equal(stale.isConnected,mode==="same");
      if(mode!=="same")await stale.click();
    }
    const before=gets.length;
    await get("refresh").click();
    assert.deepEqual(gets.slice(before),["schedule/status"]);
    assert.equal(posts.length,1);
    const detail=get("verification").textContent;
    if(mode==="lost"||mode==="malformed")assert.match(detail,/official115StartUnknown/);
    else if(mode==="cross"||mode==="retired")assert.ok(detail.includes("baiduScheduledTaskNotVerified")&&detail.includes(job));
    else assert.equal(detail,"");
  });
}

for(const device of [false,true])for(const mode of ["fast","slow","expired","miss","drift","drift-status","missing-end","invalid-date","unexpected","idle-end","extra-post","early","next-at-end","next-terminal","replaced","reopen","grant-drift"]){
  test("115 grant window "+(device?"device ":"callback ")+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const revision="e".repeat(64),job="1".repeat(48),end="2033-02-01T01:00:00.123456789Z";
    const auth={available:true,connected:true,authorized:true,folder:"0",official115ReadRevision:revision};
    if(device)auth.official115Device=true;
    const idle={active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
    const waiting={...idle,active:true,state:"waiting",source:"0",destination:"library",official115Job:job,official115ReadRevision:revision,windowEnds:end};
    const last={...waiting,state:"complete",active:false,rounds:1,copied:1,totalCopied:1};
    const polls=[],posts=[];
    let status=mode==="idle-end"?{...idle,windowEnds:end}:idle,disconnected=false;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url==="/api/files/folders?parent=root")return localFolder115();
      if(!url.startsWith("/api/cloud-storage/115-open/"))return result({available:false});
      const action=url.slice("/api/cloud-storage/115-open/".length);
      if(init.method!=="POST"){
        if(action==="status")return result(disconnected?{available:true,connected:false,folder:"0",...(device?{official115Device:true}:{})}:auth);
        if(action==="schedule/status"){
          if(!status)throw Error("no response");
          return result(status);
        }
      }
      posts.push(action);
      if(action!=="schedule/start")throw Error("unexpected write");
      status=mode==="early"?{...last,active:true,next:"2033-02-01T01:00:00.123456788Z"}:last;
      if(mode==="drift")status={...last,windowEnds:"2033-02-01T01:30:00Z"};
      if(mode==="missing-end")return result({...waiting,windowEnds:undefined});
      if(mode==="invalid-date")return result({...waiting,windowEnds:"2033-02-30T01:00:00Z"});
      if(mode==="extra-post")return result({...waiting,next:end});
      return result(waiting);
    };
    class Clock extends Date { static now(){return mode==="fast"?4102444800000:0;} }
    await vm.runInNewContext(source,{document:page,window:{location:{origin:"https://happy.test"},happyRegionalTranslate:k=>k==="baiduPairWindowEnds"?"{time}":k,setInterval:fn=>polls.push(fn)},fetch,Date:Clock,queueMicrotask,setTimeout,URL});
    const poll=async()=>{for(const fn of polls)fn();await tick()};
    await tick();
    const pane=root.all().find(n=>n.id==="provider-115-open"),get=key=>pane.querySelector("[data-schedule-"+key+"]");
    if(mode==="idle-end"){assert.ok(get("choose").hidden);return;}
    await get("choose").click();
    await get("start").click();await tick();
    assert.deepEqual(posts,["schedule/start"]);
    if(["missing-end","invalid-date","extra-post"].includes(mode)){
      assert.match(get("verification").textContent,/official115StartUnknown/);return;
    }
    if(mode==="drift"){assert.ok(get("choose").hidden&&get("receipt").dataset.windowEnds!==status.windowEnds);return;}
    assert.equal(get("receipt").dataset.windowEnds,end);
    assert.ok(get("receipt").textContent.includes(new Date(end).toLocaleString()));
    if(mode==="early"){assert.ok(!get("stop").hidden);return;}
    assert.match(get("receipt").textContent,/official115Ended/);
    assert.ok(!get("choose").hidden);
    await get("choose").click();
    const stale=get("start");
    assert.ok(stale.isConnected);
    if(mode==="fast"||mode==="slow"){await poll();assert.ok(stale.isConnected);return;}
    if(mode==="miss")status=null;
    if(mode==="expired"||mode==="replaced"){
      status={...last};delete status.official115ReadRevision;
      if(mode==="expired")disconnected=true;
      else auth.official115ReadRevision="9".repeat(64);
    }
    if(mode==="drift-status")status={...last,windowEnds:"2033-02-01T00:30:00Z"};
    if(mode==="reopen")status={...last,active:true,next:"2033-02-01T00:59:00Z"};
    if(mode==="grant-drift")status={...last,official115ReadRevision:"8".repeat(64)};
    if(mode==="unexpected")status={...last,stopJob:"a".repeat(64)};
    if(mode==="next-at-end")status={...last,active:true,next:end};
    if(mode==="next-terminal")status={...last,next:"2033-02-01T00:58:00Z"};
    await poll();await stale.click();
    assert.deepEqual(posts,["schedule/start"]);
    assert.ok(!stale.isConnected&&get("stop").hidden);
    if(mode!=="replaced")assert.ok(get("choose").hidden);
    if(mode==="replaced")assert.equal(get("start"),null);
  });
}

for(const mode of ["ok","renewed","lost","same","bad-status","wrong-url","no-revision","device","device-finished","device-orphan","device-replaced"]){
  test("115 reviewed close: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const document={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const origin="https://happy.test",prefix="/api/cloud-storage/115-open/";
    const device=mode.startsWith("device"),handle="q".repeat(43),revision="a".repeat(64);
    const idle={available:true,connected:false,folder:"57",...(device?{official115Device:true}:{})};
    const auth={...idle,connected:true,authorized:true,official115ReadRevision:revision};
    const replacement={...auth,official115ReadRevision:"b".repeat(64)};
    let state=device?mode==="device-orphan"?{...idle,awaiting:true}:idle:auth;
    if(mode==="no-revision")delete state.official115ReadRevision;
    let broken=mode==="bad-status"||mode==="wrong-url";
    const calls=[],scheduled=[];
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      if(action==="schedule/status")return result({active:false,state:"idle"});
      calls.push([action,init.body&&JSON.parse(init.body)]);
      const reply=(data,status=200)=>({...result(data,status),url:origin+url});
      if(action==="status"){
        if(broken&&calls.some(([a])=>a==="disconnect"))return mode==="bad-status"?reply({},503):{...reply(state),url:origin+"/other"};
        return reply(state);
      }
      if(action==="begin"){
        state={...idle,awaiting:true};
        return reply({folder:idle.folder,handle,qrPng:"iVBORw0KGgoAAA=="});
      }
      if(action==="disconnect"){
        if(mode==="renewed"||mode==="device-finished"){state=replacement;return reply({code:"official115_review_changed"},412);}
        if(mode==="device-replaced"){state={...idle,awaiting:true};return reply({code:"official115_review_changed"},412);}
        if(mode!=="same")state=idle;
        if(mode==="lost")throw Error("lost");
        return reply({disconnected:true});
      }
      throw Error("unexpected request");
    };
    await vm.runInNewContext(source,{document,window:{location:{origin},setInterval(){}},crypto:webcrypto,fetch,queueMicrotask,
      setTimeout:fn=>scheduled.push(fn),URL},{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(n=>n.id==="provider-115-open");
    const button=key=>pane.all().find(n=>n.tag==="button"&&n.textContent===key);
    const check=()=>button("official115CallbackRecheck");
    if(mode==="device-orphan"){
      assert.ok(!button("cancelFill"));
      state=idle;
      await check().click();
      assert.ok(button("official115DeviceStart"));
      assert.deepEqual(calls.map(([a])=>a),["status","status"]);
      return;
    }
    if(device)await button("official115DeviceStart").click();
    calls.length=0;
    const old=button(device?"cancelFill":"disconnect");
    await old.click();
    await old.click();
    for(const fn of scheduled)await fn();
    if(mode==="no-revision"){
      assert.ok(!calls.some(([action])=>action==="disconnect"));
      return;
    }
    const payload=device?{handle}:{readRevision:revision};
    assert.deepEqual(calls,[["disconnect",payload],["status",undefined]]);
    if(broken){
      assert.ok(!button("disconnect")&&!button("authorize"));
      assert.ok(check()?.isConnected);
      broken=false;
      await check().click();
      assert.deepEqual(calls,[["disconnect",payload],["status",undefined],["status",undefined]]);
    }
    if(state.connected){
      assert.ok(button("disconnect")&&button("browse"));
      assert.notEqual(feedback.textContent,"disconnected");
    }else if(state.awaiting){
      assert.ok(check()&&!button("cancelFill"));
    }else{
      assert.ok(button(device?"official115DeviceStart":"authorize"));
    }
  });
}

for(const mode of ["begin-lost","begin-wrong-folder","begin-bad-qr","begin-unverified","begin-status-lost",
  "poll-lost","poll-pending","poll-status-lost","poll-wrong-mode","poll-wrong-folder","poll-wrong-url",
  "poll-missing-revision","poll-bad-answer","poll-expired","normal"]){
  test("115 scan recovery: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const document={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const origin="https://happy.test",prefix="/api/cloud-storage/115-open/",handle="g".repeat(43);
    const idle={available:true,connected:false,folder:"73",official115Device:true};
    const pending={...idle,awaiting:true},connected={...idle,connected:true,authorized:true,official115ReadRevision:"a".repeat(64)};
    const posts=[],timers=[];
    let local=idle,broken=true,reads=0;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      const reply=(value,status=200)=>({...result(value,status),url:origin+url});
      if(action==="schedule/status")return reply({active:false,state:"idle"});
      if(action==="status"){
        reads++;
        if(broken&&local===pending&&mode==="begin-status-lost")throw Error("offline");
        if(broken&&local===connected){
          if(mode==="poll-status-lost")throw Error("offline");
          if(mode==="poll-wrong-mode"){const other={...local};delete other.official115Device;return reply(other);}
          if(mode==="poll-wrong-folder")return reply({...local,folder:"74"});
          if(mode==="poll-missing-revision"){const other={...local};delete other.official115ReadRevision;return reply(other);}
          if(mode==="poll-wrong-url")return {...reply(local),url:origin+"/other"};
        }
        return reply(local);
      }
      posts.push([action,JSON.parse(init.body)]);
      if(action==="begin"){
        local=pending;
        if(mode==="begin-lost")throw Error("lost");
        return reply({handle,folder:mode==="begin-wrong-folder"?"74":"73",
          qrPng:mode==="begin-bad-qr"?"bad":"iVBORw0KGgoAAA=="},mode==="begin-unverified"?202:200);
      }
      if(action==="device/poll"){
        if(mode==="normal"&&posts.length===2)return reply({state:"scanned"});
        if(mode==="poll-expired"){local=idle;return reply({state:"expired"});}
        if(mode==="poll-pending")throw Error("lost");
        local=connected;
        if(mode==="poll-lost")throw Error("lost");
        if(mode==="poll-bad-answer")return reply({state:"wait"},202);
        return reply({state:"connected"});
      }
      throw Error("unexpected request");
    };
    await vm.runInNewContext(source,{document,window:{location:{origin},setInterval(){}},crypto:webcrypto,
      fetch,queueMicrotask,setTimeout:fn=>timers.push(fn),URL},{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(n=>n.id==="provider-115-open");
    const button=key=>pane.all().find(n=>n.tag==="button"&&n.textContent===key);
    const start=button("official115DeviceStart");
    await start.click();
    if(!mode.startsWith("begin-")){
      assert.ok(button("cancelFill"));
      await timers.shift()();
      if(mode==="normal"){
        assert.ok(pane.all().some(n=>n.textContent==="official115DeviceConfirm"));
        await timers.shift()();
      }
    }
    if(["begin-status-lost","poll-status-lost","poll-wrong-mode","poll-wrong-folder","poll-wrong-url","poll-missing-revision"].includes(mode)){
      assert.ok(!button("browse")&&!button("official115DeviceStart")&&!button("cancelFill"));
      const recheck=button("official115CallbackRecheck");
      assert.ok(recheck?.isConnected);
      const before=reads;
      broken=false;
      await recheck.click();
      await recheck.click();
      assert.equal(reads,before+1);
    }
    if(local===pending){
      assert.ok(button("official115CallbackRecheck")&&!button("cancelFill")&&!button("official115DeviceStart"));
      assert.notEqual(feedback.textContent,"official115DeviceExpired");
      const before=reads;
      local=connected;
      broken=false;
      await button("official115CallbackRecheck").click();
      assert.equal(reads,before+1);
      assert.ok(button("browse")&&button("disconnect"));
    }else if(local===connected){
      assert.ok(button("browse")&&button("disconnect"));
      assert.notEqual(feedback.textContent,"official115DeviceExpired");
    }else assert.ok(button("official115DeviceStart"));
    assert.equal(timers.length,0);
    const expected=[["begin",{}]];
    if(!mode.startsWith("begin-"))expected.push(["device/poll",{handle}]);
    if(mode==="normal")expected.push(["device/poll",{handle}]);
    assert.deepEqual(posts,expected);
  });
}

for(const mode of ["candidate","none","wrong-target","wrong-digest","replacement","replayed-click"]){
  test("115 checks only the original Happy folder after a lost import reply: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const prefix="/api/cloud-storage/115-open/",origin="https://happy.test";
    const folder="73", pin="a".repeat(64), seal="b".repeat(64);
    const file={name:"owned.txt",kind:"binary",id:"51",bytes:3,version:createHash("sha1").update("abc").digest("hex")+":20"};
    const digest=createHash("sha256").update("abc").digest("hex");
    const connected={available:true,connected:true,authorized:true,folder,official115ReadRevision:pin};
    let status=connected;
    const actions=[];
    const calls=[];
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length), reply=(value,code=200)=>({...result(value,code),url:origin+url});
      if(action==="schedule/status")return reply({active:false,state:"idle"});
      actions.push(action);
      if(action==="status")return reply(status);
      if(action==="list")return reply({coverage:"authorized-subset",entries:[file]});
      if(action==="import-target"){
        assert.deepEqual(JSON.parse(init.body),{source:{folder,readRevision:pin,selected:file},parent:"root"});
        return reply({current:{id:"root",name:"root",parent:"",revision:2},version:3,generation:5,children:[],library:"c".repeat(64),target:seal});
      }
      if(action==="import-reviewed"){
        calls.push(JSON.parse(init.body));
        throw Error("dropped response after original dispatch");
      }
      if(action==="import-observe"){
        const {confirm,...original}=calls[0];
        assert.equal(confirm,true);
        assert.deepEqual(JSON.parse(init.body),original);
        if(mode==="replacement")status={...connected,official115ReadRevision:"d".repeat(64)};
        if(mode==="none")return reply({target:seal});
        return reply({target:mode==="wrong-target"?"e".repeat(64):seal,candidate:{
          id:"f-"+"1".repeat(32),name:file.name,bytes:file.bytes,
          revision:1,trashed:false,sha256:mode==="wrong-digest"?"bad":digest,
        }});
      }
      return assert.fail("unexpected requests: "+action);
    };
    await vm.runInNewContext(source,{document:{body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback},
      window:{location:{origin},setInterval(){}},crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL,Blob},{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-open");
    const control=key=>pane.all().find(n=>n.dataset.action==="115-open-"+key);
    const show=label=>pane.all().some(n=>n.textContent?.includes(label));
    await control("browse").click();
    await control("import-choose").click();
    const old=control("import-confirm");
    await old.click();
    await old.click();
    assert.equal(calls.length,1);
    assert.ok(show("importCheck")&&!show("importSuccess"));
    const inspector=control("import-observe");
    assert.ok(inspector,"the lost original must offer a local-only check");
    assert.equal(actions.includes("import-observe"),false);
    await inspector.click();
    assert.ok(!show("importSuccess"));
    const candidate=["candidate","replayed-click"].includes(mode);
    assert.equal(show("alipanCandidate"),candidate);
    assert.equal(show("SHA-256 "+digest),candidate);
    assert.equal(show("alipanNoEvidence"),!candidate);
    if(mode==="replayed-click"){
      body.replaceChildren();
      await inspector.click();
    }
    assert.equal(calls.length,1);
    assert.equal(actions.filter(x=>x==="import-observe").length,1);
  });
}

for(const mode of ["candidate","different job","no attempt","retired grant","change during check"]){
  test("115 scheduled local candidate stays bound to the original stopped job: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const prefix="/api/cloud-storage/115-open/",origin="https://happy.test";
    const revision="c".repeat(64),job="a".repeat(48),other="b".repeat(48),name="owned.txt";
    const auth={available:true,connected:true,authorized:true,folder:"0",official115ReadRevision:revision};
    const idle={active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
    const active={...idle,active:true,state:"waiting",source:"0",destination:"library",windowEnds:"2030-04-01T12:00:00Z",official115Job:job,official115ReadRevision:revision};
    const issue={...active,state:"check-local",active:false,rounds:3,totalCopied:5,official115CheckImportName:name};
    const candidate={id:"f-"+"1".repeat(32),name,bytes:3,revision:1,trashed:false,sha256:createHash("sha256").update("abc").digest("hex")};
    const polls=[],posts=[];
    let status=idle,release;
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(url==="/api/files/folders?parent=root")return localFolder115();
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length),reply=value=>({...result(value),url:origin+url});
      if(action==="status")return reply(auth);
      if(action==="schedule/status")return reply(status);
      posts.push([action,JSON.parse(init.body)]);
      if(action==="schedule/start"){
        status={...issue};
        if(mode==="different job")status.official115Job=other;
        if(mode==="no attempt"||mode==="retired grant")delete status.official115CheckImportName;
        if(mode==="retired grant")delete status.official115ReadRevision;
        return reply(active);
      }
      if(action==="schedule/check-import"){
        if(mode==="change during check")await new Promise(resolve=>{release=resolve});
        return reply({job,candidate});
      }
      return assert.fail("unexpected request: "+action);
    };
    await vm.runInNewContext(source,{document:page,window:{location:{origin},setInterval:fn=>polls.push(fn)},fetch,queueMicrotask,setTimeout,URL});
    await tick();
    const pane=root.all().find(n=>n.id==="provider-115-open");
    const get=key=>pane.querySelector("[data-schedule-"+key+"]");
    const show=label=>pane.all().some(n=>n.textContent?.includes(label));
    await get("choose").click();
    await get("start").click();
    const check=get("check-import");
    assert.equal(!!check,mode==="candidate"||mode==="change during check", "an eligible stopped job must show only its candidate check");
    assert.equal(posts.length,1);
    if(!check)return;
    const pending=check.click();
    if(mode==="change during check"){
      await tick();
      status={...issue,official115Job:other};
      for(const fn of polls)fn();
      await tick();
      release();
    }
    await pending;
    await check.click();
    assert.deepEqual(posts.slice(1),[["schedule/check-import",{job,readRevision:revision}]]);
    assert.equal(show("alipanCandidate"),mode==="candidate");
    assert.equal(show("SHA-256 "+candidate.sha256),mode==="candidate");
    assert.equal(show("importSuccess"),false);
    if(mode==="candidate")assert.equal(get("receipt").dataset.totalCopied,"5");
  });
}

test("115 clean installation: save reviewed device settings without starting a scan",async()=>{
  const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
  body.append(root);body.append(feedback);
  const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
  const prefix="/api/cloud-storage/115-open/",origin="https://happy.test",rev="A".repeat(43);
  const setup={revision:rev,appId:"owned115",folder:"9007199254740993",downloadOrigin:"https://files115.example"};
  const calls=[];
  let saved=false;
  const fetch=async(url,init)=>{
    if(url==="/api/state")return result({sessionStamp:"local"});
    if(!url.startsWith(prefix))return result({available:false});
    const action=url.slice(prefix.length);
    const reply=(data,status=200)=>({...result(data,status),url:origin+url});
    calls.push([action,init.method||"GET"]);
    if(action==="status")return saved?reply({available:true,connected:false,folder:setup.folder,official115Device:true}):
      reply({available:false,connected:false,official115Setup:true});
    if(action==="setup/status")return reply({editable:true,configured:false,revision:rev});
    if(action==="setup/device"){
      assert.equal(init.method,"POST");
      assert.deepEqual(JSON.parse(init.body),setup);
      saved=true;
      return reply({configured:true});
    }
    if(action==="schedule/status")return reply({active:false,state:"idle"});
    throw Error("Unexpected request");
  };
  await vm.runInNewContext(source,{
    document:page,location:{assign(){assert.fail("must not navigate");}},window:{setInterval(){},location:{origin}},
    crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL,
  },{contextCodeGeneration:{strings:false,wasm:false}});
  await tick();
  const pane=root.all().find(node=>node.id==="provider-115-open");
  assert.ok(pane&&!pane.hidden,"the unconfigured official card must offer operator setup");
  const get=id=>pane.querySelector("[data-official115-setup-"+id+"]");
  assert.ok(get("open"));
  await get("open").click();
  get("app").value=setup.appId;
  get("folder").value=setup.folder;
  get("origin").value=setup.downloadOrigin;
  await get("review").click();
  assert.ok(get("confirm"));
  assert.equal(calls.some(([,method])=>method==="POST"),false);
  await get("confirm").click();
  assert.equal(saved,true);
  assert.deepEqual(calls.filter(([,method])=>method==="POST"),[["setup/device","POST"]]);
  assert.ok(pane.all().find(x=>x.tag==="button"&&x.textContent==="official115DeviceStart"));
});

test("115 device disconnect returns directly to in-app settings and a fresh scan",async()=>{
  const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
  body.append(root);body.append(feedback);
  const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
  const prefix="/api/cloud-storage/115-open/",origin="https://happy.test",folder="73",pin="d".repeat(64);
  let local={available:true,connected:true,authorized:true,folder,official115Device:true,official115ReadRevision:pin};
  const posts=[];
  const fetch=async(url,init)=>{
    if(url==="/api/state")return result({sessionStamp:"local"});
    if(!url.startsWith(prefix))return result({available:false});
    const action=url.slice(prefix.length),reply=(data,status=200)=>({...result(data,status),url:origin+url});
    if(action==="status")return reply(local);
    if(action==="schedule/status")return reply({active:false,state:"idle"});
    if(action==="disconnect"){
      posts.push([action,JSON.parse(init.body)]);
      local={available:true,connected:false,folder,official115Device:true,official115Setup:true};
      return reply({disconnected:true});
    }
    assert.fail("unexpected request: "+action);
  };
  await vm.runInNewContext(source,{document:page,window:{setInterval(){},location:{origin}},crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL},
    {contextCodeGeneration:{strings:false,wasm:false}});
  await tick();
  const pane=root.all().find(node=>node.id==="provider-115-open");
  await pane.all().find(x=>x.tag==="button"&&x.textContent==="disconnect").click();
  assert.deepEqual(posts,[["disconnect",{readRevision:pin}]]);
  assert.ok(pane.querySelector("[data-official115-setup-open]"),"should return to the owner settings control");
  assert.ok(pane.all().find(x=>x.tag==="button"&&x.textContent==="official115DeviceStart"));
});
