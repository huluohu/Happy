import assert from "node:assert/strict";
import { File } from "node:buffer";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Only the isolated reference contract. No network, browser profile or provider.
const source = fs.readFileSync(new URL("../internal/server/regional_assets/workspace.js", import.meta.url), "utf8");
class Element {
  constructor(tag) { this.tag=tag; this.dataset={}; this.attrs={}; this.listeners={}; this.children=[]; }
  get isConnected() { return this.tag==="body" || !!this.parent?.isConnected; }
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
const result=(data,status=200)=>({status,ok:status===200,redirected:false,json:async()=>data});
const previewModes=["expired","changed-session","status-failed","other-410","unavailable","superseded","new-file","disconnected","success"];
for(const operation of ["preview","check"]) for(const mode of previewModes) {
  test("115 reference upload "+operation+": "+mode,async()=>{
    const check=operation==="check", route="write/"+operation;
    const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
    body.append(root); body.append(feedback);
    const prefix="/api/cloud-storage/115-reference/";
    const state={available:true,connected:true,authorized:true,reference115Write:true,referenceOrigin:"https://127.0.0.1:8942",folder:"owned-folder"};
    const calls=[];
    let finish, ready, changed=false;
    const waiting=new Promise(resolve=>{ready=resolve});
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result({sessionStamp:"local"});
      if(!url.startsWith(prefix))return result({available:false});
      const action=url.slice(prefix.length);
      calls.push(action);
      if(action==="status") {
        if(changed&&mode==="status-failed")return result({},503);
        return result({...state,connected:!changed||mode==="changed-session",authorized:!changed||mode==="changed-session"});
      }
      if(action==="pair-schedule/status")return result({active:false,state:"idle"});
      if(action==="pair-preset")return result({preset:null});
      if(action==="disconnect"){changed=true;return result({});}
      if(action===route){
        assert.equal(init.method,"POST");
        assert.equal(JSON.parse(init.body).name,"sample.txt");
        return new Promise(resolve=>{finish=resolve;ready();});
      }
      throw Error("Unexpected action");
    };
    await vm.runInNewContext(source,{
      document:{body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback},
      window:{setInterval(){}},crypto:webcrypto,fetch,queueMicrotask,setTimeout,URL,
    },{contextCodeGeneration:{strings:false,wasm:false}});
    await tick();
    const pane=root.all().find(node=>node.id==="provider-115-reference");
    const field=suffix=>pane.all().find(n=>Object.hasOwn(n.attrs,"data-reference115-"+suffix));
    const button=key=>pane.all().find(n=>n.tag==="button"&&n.textContent===key);
    calls.length=0;
    await field(check?"check":"open").click();
    const input=field(check?"check-name":"upload");
    if(check)input.value="sample.txt";
    else input.files=[new File(["abc"],"sample.txt")];
    const submit=field(check?"check-submit":"preview");
    const pending=submit.click();
    await waiting;
    if(mode==="superseded")await field(check?"open":"check").click();
    if(mode==="new-file"){
      if(check)input.value="other.txt";
      else input.files=[new File(["replacement"],"other.txt")];
    }
    if(mode==="disconnected")await button("disconnect").click();
    await tick();
    const before=[...calls], notice=feedback.textContent;
    changed=true;
    if(mode==="success")finish(result(check?{name:"sample.txt",state:"verified"}:{review:"a".repeat(43),folder:state.folder}));
    else finish(result({code:mode==="other-410"?"unrelated":"cloud_storage_grant_expired"},mode==="unavailable"?503:410));
    await pending;
    await tick();
    if(["superseded","new-file","disconnected"].includes(mode)){
      assert.deepEqual(calls,before);
      assert.equal(feedback.textContent,notice);
      if(mode==="superseded")assert.ok(field(check?"upload":"check-name"));
      if(mode==="new-file")assert.ok(input.isConnected);
      if(mode==="disconnected")assert.ok(button("reference115Consent"));
    } else if(["expired","changed-session","status-failed"].includes(mode)){
      assert.deepEqual(calls,[route,"status"]);
      assert.equal(input.isConnected,false);
      assert.equal(field("open"),undefined);
      assert.equal(field("confirm"),undefined);
      if(mode==="expired"){
        assert.ok(button("reference115Consent"));
        assert.equal(feedback.textContent,"reference115Expired");
      }else{
        assert.ok(button("baiduSetupReload"));
        assert.equal(button("reference115Consent"),undefined);
      }
      await submit.click();
      assert.deepEqual(calls,[route,"status"]);
    }else{
      assert.deepEqual(calls,[route]);
      assert.ok(field("open"));
      assert.ok(mode==="success"?field(check?"result":"confirm"):field("result"));
    }
  });
}
