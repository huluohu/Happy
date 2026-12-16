import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source=fs.readFileSync(new URL("../internal/server/regional_assets/workspace.js",import.meta.url),"utf8");
class Element {
  constructor(tag, parent=null) {
    this.tag=tag; this.parent=parent; this.children=[]; this.dataset={}; this.listeners={};
  }
  contains(node){return node===this||this.children.some(child=>child.contains(node));}
  get isConnected() {return this.tag==="body"||!!this.parent?.isConnected;}
  append(node){ node.parent=this;this.children.push(node); }
  remove(){if(this.parent){this.parent.children=this.parent.children.filter(x=>x!==this);this.parent=null;}}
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

const origin="https://happy.test",prefix="/api/cloud-storage/baidu/",grant="A".repeat(43);
const folder={id:"root",name:"library",parent:"",revision:2};
const item={id:"f-"+"1".repeat(32),name:"original.txt",bytes:5,sha256:"e".repeat(64),revision:1,trashed:false};
const observation="a".repeat(64);
for(const mode of ["equal","refused","retired grant","legacy profile"]){
  test("Baidu cold original timed upload: "+mode,async()=>{
    const body=new Element("body"),root=new Element("main"),feedback=new Element("p");
    body.append(root);body.append(feedback);
    const doc={body,hidden:false,getElementById:id=>id==="workspace"?root:feedback,createElement:tag=>new Element(tag)};
    const posts=[];
    const authority={available:true,connected:true,authorized:true,directory:true,folder:"/approved",baiduDirectoryGrant:grant,
      baiduScheduleUpload:mode!=="legacy profile"};
    const result=(url,data,code=200)=>({status:code,ok:code===200,redirected:false,url:origin+url,json:async()=>structuredClone(data)});
    const fetch=async(url,init)=>{
      if(url==="/api/state")return result(url,{sessionStamp:"owned"});
      if(url==="/api/files/folders?parent=root")return {...result(url,{current:folder,children:[],items:[item],version:2,generation:5}),
        headers:{get:key=>key==="X-Happy-Folder-Observation"?observation:null}};
      if(!url.startsWith(prefix))return result(url,{available:false});
      const route=url.slice(prefix.length);
      if(route==="status"&&!init.method)return result(url,authority);
      if(route.endsWith("/status")&&!init.method)return result(url,{active:false,state:"idle"});
      if(route==="pair-preset"&&!init.method)return result(url,{preset:null});
      posts.push([route,JSON.parse(init.body)]);
      if(route==="verify-timed-upload-original"){
        assert.deepEqual(posts[0][1],{grant,folder,item,localObservation:observation});
        if(mode==="retired grant")authority.baiduDirectoryGrant="B".repeat(43);
        return mode==="refused"?result(url,{code:"baidu_recovery_receipt_unverified"},412):result(url,{comparison:"equal"});
      }
      return assert.fail("unexpected route "+route);
    };
    await vm.runInNewContext(source,{document:doc,window:{location:{origin},setInterval(){}},fetch,URL,queueMicrotask});
    const tick=()=>new Promise(r=>setImmediate(r));
    await tick();
    const open=root.querySelector("[data-baidu-timed-original-open]");
    assert.equal(!!open,mode!=="legacy profile","eligible operator needs an original Happy file picker");
    assert.deepEqual(posts,[]);
    if(!open)return;
    await open.click();
    const select=root.querySelector("[data-baidu-timed-original-file]");
    assert.ok(select);
    assert.deepEqual(posts,[]);
    await select.click();
    const check=root.querySelector("[data-baidu-timed-original-check]");
    assert.ok(check);
    assert.deepEqual(posts,[]);
    await check.click();
    const out=root.querySelector("[data-baidu-timed-original-result]");
    assert.ok(out);
    assert.match(out.textContent,mode==="equal"?/baiduVerifyFileMatch/:/baiduHistoryUnknown/);
    assert.doesNotMatch(out.textContent,/baiduHistoryStored|importSuccess/);
    assert.equal(posts.length,1);
  });
}
