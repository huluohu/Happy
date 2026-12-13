import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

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
// Local DOM and same-origin Happy responses only; no live provider exchanges.
for (const mode of ["fresh","waiting","waiting-done","waiting-timeout","late-waiting","late-done","wrong-folder","lost","wrong-mode","hidden","device","wrong-challenge","already-connected"]) {
  test("115 official approval: "+mode,async()=>{
    const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
    body.append(root); body.append(feedback);
    const page={body,hidden:false,createElement:tag=>new Element(tag),getElementById:id=>id==="workspace"?root:feedback};
    const prefix="/api/cloud-storage/115-open/";
    const state={available:true,connected:false,folder:"9007199254740993"};
    const waiting={...state,awaiting:true};
    const done={...state,connected:true,authorized:true};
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
