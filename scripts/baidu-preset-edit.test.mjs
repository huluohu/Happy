import assert from "node:assert/strict";
import fs from "node:fs";
import {Blob,File} from "node:buffer";
import {createHash,webcrypto} from "node:crypto";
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
const a="a".repeat(48), b="b".repeat(48), c="c".repeat(48), d="d-"+"1".repeat(32);
const rootFolder={id:"root",name:"root",parent:"",revision:1};
const child={id:d,name:"new folder",parent:"root",revision:2};
const original={id:a,remote:"/approved",local:rootFolder};
const updated={id:b,remote:"/approved",local:child};
const grantA="A".repeat(43), grantB="B".repeat(43);
const reviewFingerprint=grant=>createHash("sha256").update("happy:baidu:saved-pair-start:v1\x00").update(createHash("sha256").update(grant).digest()).digest("hex");
const savedReviewFingerprint=grant=>createHash("sha256").update("happy:baidu:pair-preset-save:v1\x00").update(createHash("sha256").update(grant).digest()).digest("hex");
const tick=()=>new Promise(resolve=>setImmediate(resolve));
async function scenario(kind){
  const containerMode=kind?.containerMode;
  let containerReady=false, containerConfirm=0;
  const containerTimers=[];

  const guarded=typeof kind==="string"&&kind.startsWith("guard-stop-");
  const [, ,mode,outcome]=guarded?kind.split("-"):[];
  const guardedRoute=mode==="pair"?"pair-schedule":mode==="outbound"?"upload-schedule":"schedule";
  const observed="1".repeat(64), replacement="2".repeat(64), stopBodies=[];
  let currentStop={active:true,state:"scanning",stopJob:observed,source:"root",destination:"/approved",rounds:2,totalUploaded:2,totalImported:1};
  let delayStopPoll=false, releaseStopPoll, stopReadOffline=false, releaseStop;
  const disconnecting=typeof kind==="string"&&kind.startsWith("disconnect-");
  let finishDisconnect, invalidGrant=false;
  const revisionA="1".repeat(64), revisionB="2".repeat(64);
  let connectionRevision=kind==="disconnect-legacy"?undefined:revisionA;
  const handoff=kind?.importHandoff||kind?.attachmentHandoff||(typeof kind==="string"&&kind.startsWith("handoff-")?kind.slice(8):"");
  const savedNames=[];
  const compare=typeof kind==="string"&&kind.startsWith("compare-source-")?kind.slice("compare-source-".length):"";
  const plainBaidu=compare==="reference"||kind==="disconnect-readonly"||handoff.startsWith("plain-");
  const target=kind?.target, leaf={id:"d-"+"2".repeat(32),name:"photos",parent:d,revision:3};
  let firstWalk=true;
  const expectedTree=["mounted","ordinary"].includes(target)?{version:5,generation:8}:{version:7,generation:10};
  const importGate=kind?.importGate;
  let releaseImportGate;
  const save=kind?.save||(target&&!kind.multi?"target":"");
  let finishSave;
  const batchAck=kind?.batchAck, deliver=[], batches=[];
  const batch=!!batchAck||!!target||!!save||typeof kind==="string"&&kind.startsWith("baidu-batch-");
  const entries=[{id:"71",name:"keep.txt",bytes:4,kind:"binary"},{id:"72",name:"remove.txt",bytes:6,kind:"binary"}];
  if(kind?.listedDigest)for(const row of entries)row.version="baidu-md5-v1."+createHash("md5").update(row.name).digest("hex");
  if(batchAck)entries.push({id:"73",name:"last.txt",bytes:2,kind:"binary"});
  let finishBatch;
  const commits=[];
  const direct=typeof kind==="string"&&kind.startsWith("direct-verify-")?kind.slice("direct-verify-".length):"";
  let payloadSeen, compareBatchReads=0, delayedOriginal;
  const invalidSingle=direct.startsWith("single-bad-")?direct.slice("single-bad-".length):"";
  let invalidReplyPending=!!invalidSingle;
  const holdOriginal=direct==="stale-status";
  const batchAuth=typeof kind==="string"&&kind.startsWith("device-grant-")?kind.slice("device-grant-".length):"";
  let redirectStatus=false, batchWritable=true;
  const orphan=!!kind?.settling||kind==="orphan-swapped"||!!batchAuth||kind==="orphan-lost"||kind==="orphan-mismatch";
  const settling=kind?.settling;
  let acceptedBatch=false,finishDeviceBatch;
  const originals=orphan||direct?["first","other"].map((data,i)=>({name:"part"+i+".txt",size:data.length,
    sha256:createHash("sha256").update(data).digest("hex")})):[];
  const coldRead=typeof kind==="string"&&kind.startsWith("preset-read-");
  let presetReadIssue=kind==="preset-read-busy"?"busy":coldRead||kind?.receiptWithoutPreset==="unavailable"?"unavailable":"";
  const pickerMode=kind?.picker;
  let pickerReply=kind?.reply;
  const saveReply=typeof kind==="string"&&kind.match(/^(first|edit)-reply-(.+)$/)?.[2];
  const firstSave=!!saveReply&&kind.startsWith("first-")||pickerMode==="first"||kind==="first-save"||kind==="first-save-durability-unknown"||kind==="first-save-unrelated-receipt";
  const detachedFinish=kind==="cold-app-detached-finish";
  const fillLost=typeof kind==="string"&&kind.startsWith("one-way-receipt-")?kind.slice("one-way-receipt-".length):"";
  const fillPlan=["equal","not-visible","conflict","not-visible"].map((result,i)=>({
    name:"original"+i+".txt",bytes:5+i,sha256:String(i+1).repeat(64),result,
  }));
  const fillChecks=[];
  const oneWay=typeof kind==="string"&&kind.startsWith("one-way-");
  const closedPair=typeof kind==="string"&&kind.startsWith("manual-pair-");
  let pairPreviews=0, finishPairCommit;
  const custody=typeof kind==="string"&&kind.startsWith("setup-");
  const coldSetup=custody&&kind.startsWith("setup-cold-");
  let setupFolder="/approved", unknownCustody=false;
  const recovery=closedPair&&kind.startsWith("manual-pair-recovery-")?kind.slice("manual-pair-recovery-".length):"";
  const reviewedUpload={name:"local.txt",bytes:5,sha256:"a".repeat(64),trashed:false,revision:1};
  const planned=[{name:"local.txt",direction:"upload",state:"planned"},{name:"remote.txt",direction:"import",state:"planned"}];
  const localJob=custody&&kind.startsWith("setup-job-");
  let job="d".repeat(64), completeStop;
  let manualOnly=kind==="setup-manual";
  const modeFixture=custody&&kind.startsWith("setup-mode-");
  const modePosts=[];
  const liveLoss=kind==="setup-job-live";
  const initialLoss=kind==="setup-job-initial";
  const restored=custody&&kind.startsWith("setup-restore-")?kind.slice("setup-restore-".length):"";
  const delayedLocal=kind==="setup-job-returned"||kind==="setup-job-returned-terminal";
  let holdLocal=false, releaseLocal;
  const staleIdle=kind==="setup-job-idle"||delayedLocal||!!restored;
  if(restored==="unavailable")presetReadIssue="unavailable";
  let ready=modeFixture||kind==="setup-cold-loss"||initialLoss||staleIdle||liveLoss||kind==="setup-loss", failStatus=false;
  const manualReselect=kind==="manual-upload-reselect";
  const prior=typeof kind==="string"&&kind.startsWith("manual-prior-")?kind.slice("manual-prior-".length):"";
  const receiptMode=kind?.singleReceipt;
  const singleGate=kind?.singleGate;
  const manualUpload=!!singleGate||!!receiptMode||!!prior||kind==="manual-upload-uncertain"||manualReselect;
  let dropManualUpload, releaseSingleCheck;
  const singleWrites=[];
  const retiredCancel=kind==="cold-app-retired-cancel";
  const forgetting=typeof kind==="string"&&kind.startsWith("cold-forget-");
  let releaseForget;
  const mediaStop=typeof kind==="string"&&kind.startsWith("cold-media-stop-");
  const terminal=typeof kind==="string"&&kind.startsWith("terminal-window-")?kind.slice("terminal-window-".length):"";
  const singleWindow=typeof kind==="string"&&kind.match(/^(?:cold-inbound|direct-outbound)-window-(.+)$/)?.[1];
  const timedStatus=state=>({...result(state),headers:{get:key=>key.toLowerCase()==="date"?serverTime:null}});
  let serverTime="Sun, 13 Dec 2026 09:58:00 GMT", redirectRead=false;
  const savedRestart=!!terminal||kind==="cold-app-saved-restart"||forgetting||mediaStop;
  const localProbe=kind?.localProbe;
  const firstView=kind?.firstView;
  let interrupted=firstView;
  const inbound=typeof kind==="string"&&kind.startsWith("cold-inbound-");
  const directSchedule=typeof kind==="string"&&/^direct-(pair|outbound)-/.test(kind);
  const stoppedUpload=directSchedule&&kind.startsWith("direct-outbound-recovery-")?kind.slice("direct-outbound-recovery-".length):"";
  const revisit=kind?.revisit||(stoppedUpload.startsWith("revisit-")?stoppedUpload.slice(8):"");
  let uploadReceipt, localReceiptOffline=false, receiptBusy=false;
  const direction=directSchedule?kind.split("-")[1]:null;
  const directRoute=direction==="pair"?"pair-schedule/start":"upload-schedule/start";
  const navigation=directSchedule&&kind.includes("-browse-")?kind.split("-browse-")[1]:"";
  let releaseNavigation, notifyHeld;
  const navigationHeld=new Promise(resolve=>{notifyHeld=resolve;});
  const holdNavigation=reply=>new Promise(resolve=>{releaseNavigation=()=>resolve(reply);notifyHeld();});
  const directStarts=[],directReviews=[];
  const reviewTicket="b".repeat(48);
  const inboundRequests=[];
  let inboundStarted=false,inboundReceipt;
  const finishStatusFault=kind?.finishStatusFault;
  const finishRecovery=kind?.finishRecovery;
  let finishLost=false, releaseFinishRecovery;
  let injectFinishStatusFault=false;
  const changedCallback=kind==="cold-app-callback-changed";
  const replacedFinish=kind==="cold-app-finish-review-replaced";
  const managedInstalled=kind==="managed-installed"||kind==="managed-installed-missing";
  const installedSelection="R".repeat(43);
  const coldConsent=managedInstalled||inbound||!!localProbe||savedRestart||kind==="cold-app-consent"||detachedFinish||retiredCancel||
    changedCallback||replacedFinish||!!finishStatusFault||!!finishRecovery, consentPolls=[];
  const initialDirectoryCallback="http://127.0.0.1:36217/baidu-callback";
  let directoryCallback=initialDirectoryCallback;
  const authorizeURL=()=>{
    const query=new URLSearchParams({authorization_type:"directory",response_type:"code",
      scope:"basic,netdisk",redirect_uri:directoryCallback,client_id:"owned-preview",
      state:(begins===1?"s":"w").repeat(43)});
    return "https://pan.baidu.com/union/oauth/authorize?"+query;
  };
  let reviewID=grantB, begins=0;
  let awaiting=false, callbackReady=false, holdFinishStatus=false, releaseFinishStatus;
  const priorStatus=prior==="late"||terminal==="post-window-active"?Promise.withResolvers():null;
  const reopening=typeof kind==="object"?kind.reopen:null;
  const mountReview=kind?.mountReview;
  const verification=typeof kind==="object"?kind.verify:null;
  const journalReceipt=typeof kind==="object"&&!reopening&&!verification?kind:null;
  const body=new Element("body"), root=new Element("main"), feedback=new Element("p");
  body.append(root);body.append(feedback);
  const traces=[], intervals=[], unexpected=[];
  let pairReceipt=verification?exactCold:journalReceipt?.initial, finishRead, holdPairRefresh=false, releasePairRefresh;
  let heldVerification, releaseVerification;
  const verificationReached=new Promise(resolve=>{heldVerification=resolve;});
  let refusedAdmission=false, verifiedReads=0, permitStart=false, digestGate, digestReached, lostStart=kind?.lostStart, rejectedStart=kind?.rejectedStart;
  const suspendStart=kind?.suspendStart;
  let signalSave;
  const saveStarted=new Promise(resolve=>{signalSave=resolve;});
  let pauseDigest=0;
  const visibilityListeners=new Set();
  const setHidden=hidden=>{
    env.document.hidden=hidden;
    for(const listener of visibilityListeners)listener({type:"visibilitychange"});
  };
  const originalBody = new TextEncoder().encode("owned original bytes for read-only Baidu test");
  let record=firstSave||restored||directSchedule||kind?.receiptWithoutPreset==="empty"?null:(reopening||localProbe||pickerMode==="saved")?updated:original, lost, readbackBlocked=false;
  let readOnly=localProbe==="readonly"||kind==="preset-read-readonly", grant=terminal?grantA:coldConsent||coldSetup?null:grantA, folderReads=0;
  const startReply=(route,mode)=>{
    const [source,destination]=route==="inbound"?["/approved","root"]:["root","/approved"];
    const waiting={active:true,state:"waiting",source,destination,rounds:0,copied:0,uploaded:0,imported:0,
      totalUploaded:0,totalImported:0,kept:0,skipped:0,windowEnds:"2030-05-04T12:34:56.123456789Z"};
    switch(mode){
    case "accepted":return {...result(waiting),status:202};
    case "extra":return result({...waiting,code:"unexpected"});
    case "truncated":return {...result(waiting),json:async()=>{throw SyntaxError("truncated Start");}};
    case "other-local":return result({...waiting,[route==="inbound"?"destination":"source"]:"other"});
    case "other-remote":return result({...waiting,[route==="inbound"?"source":"destination"]:"/other"});
    case "old":return result({...waiting,rounds:1,kept:1});
    case "inactive":return result({...waiting,active:false,state:"idle"});
    case "no-window":delete waiting.windowEnds;break;
    }
    return result(waiting);
  };
  const result=(wire,status=200)=>({ok:status===200,status,json:async()=>structuredClone(wire)});
  const observation="f".repeat(64);
  const library=kind?.importLibrary||((directSchedule||inbound)&&kind.split("-library-")[1]);
  const fetch=async(url,init)=>{
    const response=await serve(url,init);
    if(!url.startsWith("/api/files/folders?parent=")||!response.ok)return response;
    const childRead=!url.endsWith("=root");
    const id=library==="absent"?null:library==="malformed"?"not-an-observation":
      library==="swapped"&&childRead?"d".repeat(64):observation;
    return {url:"https://happy.test"+url,redirected:false,...response,
      headers:{get:name=>name==="X-Happy-Folder-Observation"?id:null},
      ...(library==="redirected"?{redirected:true}:library==="different-url"?{url:"https://happy.test/other"}:{})};
  };
  const serve=async(url,init)=>{
    const method=init?.method??"GET";
    traces.push([url,method]);
    if(kind?.history==="owner-gone"&&url==="/api/cloud-storage/baidu/status"&&traces.some(([p])=>p.endsWith("/pair-schedule/history")))return result({code:"unauthorized"},401);
    const reject=reason=>{
      unexpected.push({method,url,reason});
      throw Error(reason);
    };
    if(url==="/api/state"&&method==="GET")return result({sessionStamp:"local-fixture"});
    if(init?.headers?.["X-Happy-Session"]!=="local-fixture")return reject("unexpected session");
    if(containerMode&&url.startsWith("/api/cloud-storage/baidu/")){
      const path=url.split("/baidu/")[1], reply=(value,status=200)=>({...result(value,status),url:"https://happy.test"+url,redirected:false});
      if(path==="setup/status")return reply({mode:"not-configured",writeCustody:"not-applicable",consent:"not-applicable"});
      if(path==="status")return reply(containerReady?{available:true,connected:false,folder:"/approved",directory:true,...(containerMode==="sync"?{baiduManagedSync:true}:{baiduManagedReadonly:true}),
        baiduInstalledSelection:grantA,baiduContainerReselect:true,baiduDirectoryCallback:"http://127.0.0.1:8902/baidu/oauth"}:{available:false,connected:false,baiduContainerEnrollment:containerMode!=="disabled",...(containerMode==="sync"?{baiduContainerSyncEnrollment:true}:{})});
      if(!path.startsWith("setup/container/"))return reject("unexpected container route");
      assert.equal(method,"POST");
      if(path==="setup/container/reset"){
        assert.deepEqual(JSON.parse(init.body),{selection:grantA});
        assert.ok(containerReady);
        containerReady=false;
        return {...reply({},204),ok:true};
      }
      assert.equal(init.body,undefined);
      if(path.endsWith("/prepare"))return containerMode==="pending"?reply({},409):reply({ticket:grantA});
      if(path.endsWith("/cancel"))return reply({},204);
      if(path.endsWith("/confirm")){
        containerConfirm++;
        if(containerMode==="lost")throw Error("owned response lost");
        if(containerConfirm===1)return reply({},412);
        containerReady=true;
        return reply({configured:true});
      }
    }
    if(target&&method==="GET"&&url.startsWith("/api/files/folders?parent=")){
      const at=url.split("parent=")[1], current=at==="root"?rootFolder:at===d?child:leaf;
      assert.equal(current.id,at);
      const listing={current:{...current},children:at==="root"?[child]:at===d?[leaf]:[],
        version:firstWalk?5:7,generation:firstWalk?8:10};
      if(at!=="root"&&target!=="ordinary")listing.mountedMedia="mounted-media-v1";
      const reply=result(listing);
      if(at===leaf.id&&firstWalk){
        firstWalk=false;
        if(target==="moved"){
          listing.current.parent="root";
          listing.current.revision++;
          listing.version++;
          listing.generation++;
        }
        if(target==="ancestor"){listing.version++;listing.generation++;}
        if(target==="renamed")listing.current.name="other";
        if(target==="revision")listing.current.revision++;
        if(target==="generation")listing.generation++;
        if(target==="profile")delete listing.mountedMedia;
        if(target==="unsupported")listing.mountedMedia="future-media";
        if(target==="partial")reply.status=206;
        if(target==="redirect")reply.redirected=true;
      }
      return reply;
    }
    if(method==="GET"&&(url==="/api/files/folders?parent=root"||url==="/api/files/folders?parent="+d)){
      folderReads++;
      if((navigation==="folder"||kind?.latePicker)&&folderReads===1)return holdNavigation(result({current:rootFolder,children:[child],version:3,generation:1}));
      if(save)return result({current:url.endsWith("root")?rootFolder:child,children:url.endsWith("root")?[child]:[],
        ...(url.endsWith("root")?{}:{mountedMedia:"mounted-media-v1"}),version:3,generation:1,items:[],trash:[]});
      if(pickerMode&&(url.endsWith(d)||pickerReply==="root-profile")){
        const current=url.endsWith(d)?child:rootFolder;
        if(pickerReply==="read-only")return result({code:"files_storage_read_only"},503);
        const folder={current,children:[],version:3,generation:pickerReply==="zero"?0:1};
        if(pickerReply!=="ordinary")folder.mountedMedia=pickerReply==="unsupported"?"future-media":"mounted-media-v1";
        const reply=result(folder);
        if(pickerReply==="redirect")reply.redirected=true;
        if(pickerReply==="late")return new Promise(resolve=>{finishRead=()=>resolve(reply);});
        return reply;
      }
      if(recovery){
        const items=recovery==="absent"?[]:recovery==="ambiguous"?[reviewedUpload,reviewedUpload]:[reviewedUpload];
        return result({current:rootFolder,children:[child],items,version:3,generation:1});
      }
      if(localProbe){
        assert.equal(url,"/api/files/folders?parent="+d);
        if(localProbe==="missing")return result({code:"files_not_found"},404);
        if(localProbe==="readonly-mount")return result({code:"files_storage_read_only"},503);
        if(localProbe==="remounted")return result({code:"files_storage_unavailable"},503);
        const current={...child,revision:child.revision+1};
        if(localProbe==="renamed")current.name="renamed";
        if(localProbe==="moved")current.parent="d-"+"2".repeat(32);
        if(localProbe==="replaced")current.id="d-"+"3".repeat(32);
        if(localProbe==="preset-changed")record={...updated,id:c};
        const shape={current,children:[],version:4,generation:1};
        if(localProbe==="mounted"||folderReads>1)shape.mountedMedia="mounted-media-v1";
        if(localProbe==="folder-unknown-profile"&&folderReads===1)shape.mountedMedia="future-media";
        if(localProbe==="folder-no-children"&&folderReads===1)delete shape.children;
        const listing=result(shape);
        if(localProbe==="folder-partial"&&folderReads===1)listing.status=206;
        if(localProbe==="folder-redirect"&&folderReads===1)listing.redirected=true;
        if(localProbe==="retired")return new Promise(resolve=>{finishRead=()=>resolve(listing)});
        return listing;
      }
      if(url.endsWith(d)&&mountReview){
        if(folderReads===1||mountReview==="still"){
          const error=result({code:mountReview==="unknown"?"files_storage_uncertain":"files_storage_read_only"},503);
          if(mountReview==="redirected")error.redirected=true;
          return error;
        }
        if(mountReview==="media")return result({code:"files_storage_unavailable"},503);
        if(mountReview==="replaced")record={...updated,id:c};
        if(mountReview==="account")grant=grantB;
        if(mountReview==="expired")grant=null;
        if(mountReview==="status-failed"&&folderReads===2)failStatus=true;
        if(mountReview==="pair-failed"&&folderReads===2)presetReadIssue="unavailable";
        if(mountReview==="busy")pairReceipt={active:false,presetLocked:true,state:"complete"};
        const current={...child,revision:child.revision+1};
        if(mountReview==="moved")current.parent="d-"+"2".repeat(32);
        const listing=result({current,children:[],version:4,generation:1,
          ...(mountReview==="ordinary"||mountReview==="changed-again"&&folderReads===2?{}:
            {mountedMedia:["unrecognized","changed-again"].includes(mountReview)?"future-media":"mounted-media-v1"})});
        if(mountReview==="late")return new Promise(resolve=>{finishRead=()=>resolve(listing)});
        return listing;
      }
      if(url.endsWith(d)&&reopening==="missing")return result({code:"files_not_found"},404);
      if(url.endsWith(d)&&reopening==="moved")return result({current:{...child,name:"moved folder"},children:[],version:3,generation:1});
      if(url.endsWith(d)&&reopening==="stale")return new Promise(resolve=>{
        finishRead=()=>resolve(result({current:child,children:[],version:3,generation:1}));
      });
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
    if(route==="pair-schedule/compare-current"){
      assert.equal(method,"POST");
      const file={name:"original.txt",size:5,sha256:createHash("sha256").update("hello").digest("hex")};
      assert.deepEqual(JSON.parse(init.body),{preset:original.id,grant:grantA,file});
      const wire={comparison:"equal",file,preset:original.id};
      switch(kind.history){
      case "current-denied":return result({code:"baidu_recovery_receipt_unverified"},412);
      case "current-moved":record=updated;break;
      case "current-revision":record={...original,local:{...original.local,revision:original.local.revision+1}};break;
      case "current-grant":grant=grantB;break;
      case "current-stale-file":wire.file.sha256="e".repeat(64);break;
      case "current-conflict":wire.comparison="conflict";break;
      case "current-missing":wire.comparison="not-visible";break;
      case "current-receipt":wire.storedId="78";break;
      case "current-redirect":return {...result(wire),redirected:true};
      case "current-hidden":setHidden(true);setHidden(false);break;
      case "current-changed":panel.querySelector("[data-baidu-history-file]").listeners.change();break;
      }
      return result(wire);
    }
    if(route==="pair-schedule/history"){
      if(kind.history?.startsWith("current-"))return result({code:"baidu_recovery_receipt_unverified"},412);
      assert.equal(method,"POST");
      const expected={name:"original.txt",size:5,sha256:createHash("sha256").update("hello").digest("hex")};
      assert.deepEqual(JSON.parse(init.body),{preset:original.id,grant:grantA,file:expected});
      const wire={storedId:"78",file:expected,preset:original.id};
      switch(kind.history){
      case "hidden-reply":setHidden(true);setHidden(false);break;
      case "offline":throw Error("lost");
      case "missing":return result({code:"baidu_recovery_receipt_unverified"},412);
      case "uncertain":return {...result(wire),status:202};
      case "redirect":return {...result(wire),redirected:true};
      case "wrong-id":wire.storedId="0078";break;
      case "overflow":wire.storedId="18446744073709551616";break;
      case "wrong-file":wire.file.sha256="b".repeat(64);break;
      case "wrong-preset":wire.preset=updated.id;break;
      case "changed-grant":grant=grantB;break;
      case "replaced":record=updated;break;
      case "forgotten":record=null;break;
      }
      return result(wire);
    }
    if(guarded&&route===guardedRoute+"/status"&&method==="GET"){
      if(stopReadOffline)throw Error("owned local status unavailable");
      const reply=result(currentStop);
      if(stopBodies.length&&outcome==="offlineMalformed")return {...reply,status:202};
      if(delayStopPoll){
        delayStopPoll=false;
        return new Promise(resolve=>{releaseStopPoll=()=>resolve(reply);});
      }
      return reply;
    }
    if(guarded&&route===guardedRoute+"/stop"&&method==="POST"){
      stopBodies.push(JSON.parse(init.body));
      if(outcome==="changed")return result({code:"cloud_storage_busy"},409);
      if(outcome.startsWith("leave"))return new Promise((resolve,reject)=>{
        releaseStop=()=>outcome==="leaveAck"?resolve(result({stopped:true})):reject(Error("lost after navigation"));
      });
      if(outcome.startsWith("offline")){
        stopReadOffline=true;
        throw Error("stop reply unavailable");
      }
      if(outcome==="lost")throw Error("response lost");
      if(outcome==="malformed")return result({stopped:false});
      currentStop={...currentStop,active:false,state:"stopped",stopJob:undefined};
      return result({stopped:true});
    }
    if(compare&&route==="compare"&&method==="POST"){
      payloadSeen=JSON.parse(init.body);
      if(compare==="changed-after")grant=grantB;
      if(compare==="retired")return result({code:"baidu_recovery_grant_unverified"},412);
      if(compare==="expired")return result({code:"cloud_storage_grant_expired"},410);
      const answer=result({source:child.name,destination:compare==="other"?"/other":setupFolder,rows:[fillPlan[0]]});
      if(compare==="redirect")answer.redirected=true;
      return answer;
    }
    if(stoppedUpload&&route==="verify-upload-receipt"&&method==="POST"){
      payloadSeen=JSON.parse(init.body);
      if(stoppedUpload==="changed")return result({code:"baidu_recovery_snapshot_mismatch"},422);
      if(stoppedUpload==="account")return result({code:"baidu_recovery_account_unverified"},412);
      if(stoppedUpload==="replaced")return result({code:"baidu_recovery_grant_unverified"},412);
      if(stoppedUpload==="after")grant=grantB;
      if(stoppedUpload.startsWith("delayed-")){
        // The original POST is already answered. Change only Happy's current
        // local receipt before the browser receives the comparison.
        uploadReceipt={active:false,state:"check-remote",source:"root",destination:"/approved",
          checkUploadName:"local.txt",checkUploadReceiptRevision:"c".repeat(48)};
        if(stoppedUpload==="delayed-offline")localReceiptOffline=true;
        if(stoppedUpload==="delayed-revision")uploadReceipt.checkUploadReceiptRevision="e".repeat(48);
        if(stoppedUpload==="delayed-name")uploadReceipt.checkUploadName="other.txt";
        if(stoppedUpload==="delayed-state")uploadReceipt.state="check-prior";
        if(stoppedUpload==="delayed-source")uploadReceipt.source="different";
        if(stoppedUpload==="delayed-destination")uploadReceipt.destination="/different";
        if(stoppedUpload==="delayed-idle")uploadReceipt={active:false,state:"idle"};
        if(stoppedUpload==="delayed-running")uploadReceipt={active:true,state:"waiting",source:"root",destination:"/approved"};
        if(stoppedUpload==="delayed-extra")return result({result:"equal",receiptRevision:"e".repeat(48)});
        if(stoppedUpload==="delayed-partial")return {...result({result:"equal"}),status:206};
        if(stoppedUpload==="delayed-redirect")return {...result({result:"equal"}),redirected:true};
        if(stoppedUpload==="delayed-lost")throw Error("lost owned verdict");
      }
      if(stoppedUpload==="unavailable"||stoppedUpload.startsWith("retry-"))failStatus=true;
      return result({result:stoppedUpload==="prior"?"not-visible":"equal"});
    }
    if(directSchedule&&route===directRoute.replace("/start","/review")&&method==="POST"){
      directReviews.push(JSON.parse(init.body));
      if(navigation==="review"&&directReviews.length===1)return holdNavigation(result({accountReview:reviewTicket}));
      if(kind.endsWith("-review-denied"))return result({code:"baidu_schedule_account_changed"},409);
      if(kind.endsWith("-review-lost"))throw Error("lost review");
      if(kind.endsWith("-review-invalid"))return result({accountReview:"bad"});
      if(kind.endsWith("-review-redirect"))return Object.assign(result({accountReview:reviewTicket}),{redirected:true});
      return result({accountReview:reviewTicket});
    }
    if(directSchedule&&route===directRoute&&method==="POST"){
      directStarts.push(JSON.parse(init.body));
      if(navigation==="sent")return holdNavigation(startReply(direction));
      if(kind.endsWith("-media"))return result({code:direction==="pair"?"baidu_pair_media_unavailable":"files_storage_unavailable"},503);
      if(kind.endsWith("-lost"))throw Error("no reply");
      if(kind.endsWith("-replaced"))return result({code:"baidu_schedule_review_changed"},409);
      return startReply(direction,kind.split("-ack-")[1]);
    }
    if(method!==(((disconnecting||save==="detach")&&route==="disconnect"||route==="pair-preset/save"||journalReceipt?.stopWhileReading&&route==="pair-schedule/stop"||verification&&["verify-pair-receipt","pair-schedule/start"].includes(route)||
      (journalReceipt?.partialRestart||journalReceipt?.afterEmpty)&&route==="pair-schedule/start"||
      inbound&&route==="schedule/start"||
      localJob&&route==="pair-schedule/local-stop"||
      coldConsent&&["directory/begin-reviewed","directory/finish","directory/cancel"].includes(route)||
      savedRestart&&["pair-preset/forget","pair-schedule/start"].includes(route)||
      orphan&&["device-batch/preview","device-batch/commit","verify-file"].includes(route)||
      handoff&&["download","export"].includes(route)||
      save&&route==="import-reviewed"||
      batch&&["batch/preview","batch/commit"].includes(route)||
      manualUpload&&["upload/preview","upload/commit","verify-file"].includes(route)||
      fillLost&&route==="verify-file"||
      oneWay&&["fill/preview","fill/commit"].includes(route)||
      direct&&["verify-file","verify-files"].includes(route)||
      recovery&&route==="verify-file"||
      closedPair&&["pair/preview","pair/commit"].includes(route)||modeFixture&&route==="setup/mode")?"POST":"GET"))return reject("unexpected request method");
    switch(route){
    case "disconnect":
      assert.deepEqual(JSON.parse(init.body),{revision:revisionA});
      if(save==="detach"){grant=null;return result({disconnected:true});}
      return new Promise((resolve,reject)=>{finishDisconnect=()=>{
        grant=["disconnect-replaced","disconnect-stale","disconnect-ack-then-new"].includes(kind)?grantB:null;
        connectionRevision=grant?revisionB:undefined;
        if(kind==="disconnect-pending")awaiting=true;
        if(kind==="disconnect-stale"||kind==="disconnect-pending")return resolve(result({code:"baidu_disconnect_review_required"},409));
        if(kind==="disconnect-old-busy")return resolve(result({code:"cloud_storage_busy"},409));
        if(kind==="disconnect-redirected")return resolve({...result({code:"baidu_disconnect_draining"},409),redirected:true});
        if(kind==="disconnect-busy")resolve(result({code:"baidu_disconnect_draining"},409));
        else if(["disconnect-ack","disconnect-readonly","disconnect-ack-then-new"].includes(kind))resolve(result({disconnected:true}));
        else reject(Error("lost reply"));
      };});
    case "pair-schedule/local-status":
      if(!custody||manualOnly||ready)return reject("unexpected local job read");
      if(holdLocal){
        holdLocal=false;
        const old=result(kind==="setup-job-returned-terminal"?{running:false,state:"check-remote",rounds:1,totalUploaded:3,totalImported:2}:{running:true,job,state:"waiting",rounds:1,totalUploaded:3,totalImported:2});
        return new Promise(resolve=>{releaseLocal=()=>resolve(old);});
      }
      return result(localJob?{running:!!job,job,state:job?"waiting":"check-remote",rounds:1,totalUploaded:3,totalImported:2}:
        {running:false,rounds:0,totalUploaded:0,totalImported:0});
    case "pair-schedule/local-stop":
      assert.deepEqual(JSON.parse(init.body),{job});
      return new Promise(resolve=>{completeStop=()=>{
        if(kind==="setup-job-replaced"){
          job="f".repeat(64);
          resolve(result({code:"cloud_storage_busy"},409));
        }else{
          job="";
          resolve(result({stopped:true}));
        }
      };});
    case "setup/mode": {
      const body=JSON.parse(init.body);
      modePosts.push(body);
      assert.ok(modeFixture);
      assert.deepEqual(body,{revision:revisionA,expected:"timed",mode:"manual"});
      manualOnly=true;
      grant=null;
      if(kind==="setup-mode-lost")throw TypeError("owned fixture lost mode response");
      if(kind==="setup-mode-unknown")return result({code:"baidu_mode_unconfirmed"},409);
      return result({state:"mode_saved",mode:"manual"});
    }
    case "setup/status":return result(managedInstalled?{mode:"managed-read-only",directory:true,consent:grant?"connected":awaiting?"pending":"required",settingsEditable:false,writeCustody:"not-applicable"}:custody?{mode:manualOnly?(kind==="setup-mode-unknown"?"mode-change-unconfirmed":"managed-manual-upload"):"managed-sync",
      directory:true,consent:(modeFixture&&!grant)?"required":coldSetup?(awaiting?"pending":"required"):"connected",settingsEditable:modeFixture,writeCustody:unknownCustody?"unknown":ready?"ready":"blocked"}:{mode:readOnly?"managed-read-only":"managed-sync",settingsEditable:false});
    case "status":{
      if(finishLost&&finishRecovery){
        assert.equal(init.headers["X-Happy-Session"],"local-fixture");
        if(finishRecovery==="new-owner")return result({code:"unauthorized"},401);
        if(finishRecovery.startsWith("closed")&&!awaiting&&!grant){
          return result({available:true,connected:false,directory:true,folder:setupFolder,
            baiduDirectoryCallback:finishRecovery==="closed-changed"?directoryCallback+"-changed":directoryCallback,
            ...(finishRecovery==="closed-ambiguous"?{ready:true}:{})});
        }
      }
      if(finishLost&&finishRecovery==="missing"){
        finishLost=false;
        throw Error("owned local read was lost");
      }
      if(importGate){
        const current={available:true,connected:true,authorized:true,folder:setupFolder,
          baiduDisconnectRevision:revisionA,...(importGate.startsWith("plain-")?{}:{directory:true,baiduDirectoryGrant:grantA})};
        if(!traces.some(([url])=>url.endsWith("/baidu/list")))return result(current);
        if(importGate==="revision"||importGate==="plain-revision")current.baiduDisconnectRevision=revisionB;
        if(importGate==="grant")current.baiduDirectoryGrant=grantB;
        if(importGate==="directory")current.folder="/another";
        if(importGate==="owner")current.authorized=false;
        if(importGate==="blocked")return result({},503);
        if(importGate==="redirect")return {...result(current),redirected:true};
        if(importGate==="next"||importGate==="cancel")return new Promise(resolve=>{
          releaseImportGate=()=>resolve(result({...current,baiduDirectoryGrant:grantB}));
        });
        return result(current);
      }
      if(singleGate){
        const current={available:true,connected:true,authorized:true,directory:true,folder:setupFolder,
          baiduDisconnectRevision:revisionA,
          baiduDirectoryGrant:grantA,baiduUpload:true,baiduScheduleUpload:singleGate!=="manual",baiduAddOnly:true};
        if(!traces.some(([path])=>path.endsWith("/upload/preview")))return result(current);
        if(singleGate==="reconnected")current.baiduDirectoryGrant=grantB;
        if(singleGate==="missing")delete current.baiduDirectoryGrant;
        if(singleGate==="revoked")current.connected=false;
        if(singleGate==="revision")current.baiduDisconnectRevision=revisionB;
        if(singleGate==="policy")delete current.baiduAddOnly;
        if(singleGate==="moved")current.folder="/changed";
        if(singleGate==="blocked")current.baiduUpload=false;
        if(singleGate==="owner")current.authorized=false;
        if(singleGate==="offline")return result({},503);
        if(singleGate==="redirect")return {...result(current),redirected:true};
        if(singleGate==="replace"||singleGate==="cancel")return new Promise(resolve=>{
          releaseSingleCheck=()=>resolve(result(current));
        });
        return result(current);
      }
      if(interrupted){
        if(interrupted==="offline")throw TypeError("temporary local outage");
        return result({code:"unavailable"},interrupted);
      }
      if(failStatus)return result({code:"unavailable"},503);
      if(invalidGrant==="owner")return result({code:"cloud_storage_owner_required"},403);
      if(invalidGrant)return result({available:true,connected:true,authorized:true,directory:true,folder:"/approved"});
      if(plainBaidu)return result({available:true,connected:!!grant,authorized:!!grant,folder:setupFolder,baiduDisconnectRevision:connectionRevision});
      if(managedInstalled)return result({available:true,connected:!!grant,authorized:!!grant,directory:true,folder:setupFolder,
        baiduManagedReadonly:true,baiduDirectoryCallback:directoryCallback,
        ...(grant?{baiduDirectoryGrant:grant,baiduDisconnectRevision:connectionRevision}:awaiting?
          {awaiting:true,ready:callbackReady,baiduDirectoryReview:reviewID,...(!callbackReady?{baiduPendingUrl:authorizeURL()}:{})}:
          kind==="managed-installed-missing"?{}:{baiduInstalledSelection:installedSelection})});
      const response=result({...((disconnecting||handoff||batch||modeFixture)&&grant?{baiduDisconnectRevision:connectionRevision}:{}),
        baiduDirectoryCallback:directoryCallback,
        ...(disconnecting&&awaiting?{awaiting:true,ready:false,baiduDirectoryReview:reviewID}:{}),
        available:true,connected:!readOnly&&!!grant,authorized:!!grant,directory:true,folder:setupFolder,baiduScheduleUpload:custody?ready&&!manualOnly:!readOnly,baiduDirectoryGrant:compare==="incomplete"||directSchedule&&kind.endsWith("-missing")?undefined:grant,baiduUpload:custody?ready&&!coldSetup:manualUpload||oneWay||closedPair||orphan,
        ...(coldConsent&&awaiting?{awaiting:true,ready:callbackReady,baiduDirectoryReview:reviewID,
          ...(!callbackReady?{baiduPendingUrl:authorizeURL()}:{})}:{})});
      if(injectFinishStatusFault){
        injectFinishStatusFault=false;
        if(finishStatusFault==="redirect")return {...response,redirected:true};
        const body=await response.json();
        const invalid={ready:{ready:"true"},retired:{awaiting:false},connected:{connected:true},unavailable:{available:false}}[finishStatusFault];
        assert.ok(invalid);
        return result({...body,...invalid});
      }
      if(holdOriginal&&delayedOriginal===true)return new Promise(resolve=>{
        delayedOriginal=()=>resolve(response);
      });
      if(kind.refreshOriginal==="redirected authority"&&refusedAdmission)response.redirected=true;
      if(terminal||singleWindow||journalReceipt?.afterEmpty){
        const exact=await response.json();
        exact.baiduUpload=!!grant;
        if(singleWindow&&inbound&&inboundReceipt){
          // Directory reads need no upload journal.
          delete exact.baiduUpload;
          delete exact.baiduScheduleUpload;
        }
        response.json=async()=>structuredClone(exact);
        response.redirected=redirectRead;
      }
      if(batchAuth){
        response.redirected=redirectStatus;
        if(!batchWritable)return result({connected:true,authorized:true,available:true,directory:true,
          folder:setupFolder,baiduDirectoryGrant:grant,baiduUpload:true,baiduScheduleUpload:false});
      }
      if(holdFinishStatus){
        holdFinishStatus=false;
        return new Promise(resolve=>{
          releaseFinishStatus=()=>resolve(response);
          priorStatus?.resolve();
        });
      }
      return response;
    }
    case "list":
      if(kind.browseGrant){
        const second=traces.filter(([url])=>url.endsWith("/baidu/list")).length===2;
        assert.equal(init.headers["X-Happy-Baidu-Directory-Grant"],second?grantB:grantA);
        if(kind.browseGrant==="stale"&&!second){
          grant=grantB;
          return result({code:"baidu_directory_review_changed"},412);
        }
        return result({coverage:"authorized-subset",entries});
      }
      if(managedInstalled&&grant)return result({coverage:"authorized-subset",entries});
      if(guarded&&outcome.startsWith("leave")){
        if(outcome==="leaveGrant"||outcome==="leaveFolder"){
          grant=grantB;
          if(outcome==="leaveFolder")setupFolder="/changed";
          return result({code:"cloud_storage_grant_expired"},410);
        }
        return result({coverage:"authorized-subset",entries:[]});
      }
      if(revisit)return result({coverage:"authorized-subset",entries:[]});
      if(navigation)return navigation==="refused"?result({code:"cloud_storage_operation_refused"},409):result({coverage:"authorized-subset",entries:[]});
      if(kind==="preset-read-navigation")return result({coverage:"authorized-subset",entries:[]});
      if(!batch&&!handoff)return reject("unplanned browse");
      return result({coverage:"authorized-subset",entries});
    case "download":
    case "export":{
      if(kind.attachmentServerReview){
        assert.equal(init.headers["X-Happy-Baidu-Directory-Grant"],grantA);
        return result({code:"baidu_directory_review_changed"},412);
      }
      const body=JSON.parse(init.body);
      assert.deepEqual(body,route==="download"?{id:entries[0].id,selected:entries[0]}:{selected:entries});
      if(handoff.endsWith("-expired")){grant=null;return result({code:"cloud_storage_grant_expired"},410);}
      const data=new TextEncoder().encode("keep");
      const digest=createHash("sha256").update(data).digest("hex");
      return {...result({}),headers:{get:key=>key==="X-Happy-SHA256"?digest:null},arrayBuffer:async()=>{
        if(handoff.endsWith("-after"))connectionRevision=revisionB;
        if(handoff.endsWith("-after-grant"))grant=grantB;
        if(handoff.endsWith("-after-failure"))failStatus=true;
        return data.buffer;
      }};
    }
    case "import-reviewed":{
      const review={folder:"/approved",revision:revisionA,grant:plainBaidu||importGate?.startsWith("plain-")?"":grantA};
      assert.deepEqual(JSON.parse(init.body).review,review);
      if(importGate==="changed-library")return {...result({code:"baidu_import_review_changed"},412),redirected:false,url:"https://happy.test/api/cloud-storage/baidu/import-reviewed"};
      if(importGate==="replaced-at-post")return result({code:"baidu_import_review_changed"},412);
      if(importGate==="unsupported")return result({code:"not_found"},404);
      if(target){
        assert.deepEqual(JSON.parse(init.body),{selected:entries[0],review,localObservation:observation,confirm:true,
          destination:{name:"keep.txt",parent:leaf.id,parentRevision:3,...expectedTree}});
        return {...result({localObservation:observation,id:"f-"+"3".repeat(32),name:"keep.txt",bytes:4,
          sha256:createHash("sha256").update("keep").digest("hex"),revision:1,trashed:false}),
          status:201,redirected:false,url:"https://happy.test/api/cloud-storage/baidu/import-reviewed"};
      }
      assert.deepEqual(JSON.parse(init.body),{selected:entries[0],review,localObservation:observation,confirm:true,
        destination:{name:"keep.txt",parent:d,parentRevision:2,version:3,generation:1}});
      return new Promise((resolve,reject)=>{finishSave=()=>{
        if(save.endsWith("lost"))return reject(Error("missing owned local reply"));
        const item={id:"f-"+"3".repeat(32),name:"keep.txt",bytes:4,sha256:createHash("sha256").update("keep").digest("hex"),revision:1,trashed:false};
        if(save!=="missing-library")item.localObservation=save==="other-library"?"d".repeat(64):observation;
        if(save==="missing-id")delete item.id;
        if(save==="wrong-id")item.id=d;
        if(save==="trashed")item.trashed=true;
        if(save==="no-trash")delete item.trashed;
        if(save==="revision")item.revision=2;
        if(save==="name")item.name="other.txt";
        if(save==="length")item.bytes++;
        if(save==="hash")item.sha256="invalid";
        const url="https://happy.test/api/cloud-storage/baidu/"+(save==="other"?"list":"import-reviewed");
        resolve({...result(item),ok:true,status:save==="accepted"?202:save==="generic"?200:201,redirected:save==="redirect",url});
      };});
    }
    case "batch/preview":
    case "batch/commit":{
      const payload=JSON.parse(init.body);
      const committing=route==="batch/commit";
      batches.push(payload);
      assert.equal(payload.confirm,committing);
      const respond=data=>{
        data.localObservation=observation;
        data.selection=committing?payload.selection:"p".repeat(43);
        if(batchAck==="fake-ticket"&&!committing)delete data.selection;
        if(batchAck==="fake-library"&&!committing||batchAck==="wrong-library"&&committing)data.localObservation="d".repeat(64);
        if(batchAck==="wrong-ticket"&&committing)data.selection="q".repeat(43);
        return {...result(data),url:"https://happy.test/api/cloud-storage/baidu/"+route,redirected:false};
      };
      const row=({name,bytes})=>committing?{name,bytes,status:"stored",sha256:createHash("sha256").update(name).digest("hex")}:{name,bytes,status:"available"};
      if(batchAck){
        const local=payload.destination.parent===d;
        assert.deepEqual(payload.destination,{parent:local?d:"root",parentRevision:local?2:1,version:3,generation:1});
        const rows=payload.selected.map(row), data={destination:local?child.name:"root",rows};
        if(batchAck==="skipped"||batchAck==="changed-review"&&!committing){
          rows[2].status="exists";
          delete rows[2].sha256;
        }
        if(!committing){
          if(batchAck==="fake-stale")return {...respond({code:"baidu_import_review_changed"}),ok:false,status:412,json:async()=>({code:"baidu_import_review_changed"})};
          if(batchAck==="fake-stored")rows[0].status="stored";
          if(batchAck==="fake-dir")data.destination="another";
          return respond(data);
        }
        const index=commits.length, reply=respond(data);
        commits.push(payload.selected);
        return new Promise((resolve,reject)=>{deliver.push(()=>{
          if(batchAck==="lost"||batchAck==="reverse-lost"&&index===0||batchAck==="capacity"||batchAck==="recycle"&&index===0)return reject(Error("unconfirmed"));
          const mark=(i,status)=>{rows[i].status=status;delete rows[i].sha256;};
          if(batchAck==="partial"||batchAck==="reverse"&&index===0){
            mark(1,"check-destination");mark(2,"not-run");
          }
          if(batchAck==="skipped")mark(1,"check-destination");
          if(batchAck==="read-lost")reply.json=async()=>{throw Error("partial body");};
          if(batchAck==="unavailable")mark(0,"source-unavailable");
          if(batchAck==="revoked"){reply.ok=false;reply.status=403;}
          if(batchAck==="retired"||batchAck==="ambiguous"){
            reply.ok=false;reply.status=412;
            reply.json=async()=>({code:"baidu_import_review_changed"});
            if(batchAck==="ambiguous")reply.redirected=true;
          }
          if(batchAck==="202")reply.status=202;
          if(batchAck==="redirect")reply.redirected=true;
          if(batchAck==="url")reply.url+="2";
          if(batchAck==="destination")data.destination="another";
          if(batchAck==="short")rows.pop();
          if(batchAck==="order")rows.reverse();
          if(batchAck==="repeat")rows[1]=rows[0];
          if(batchAck==="size")rows[1].bytes++;
          if(batchAck==="missing")delete rows[1].sha256;
          if(batchAck==="hash")rows[1].sha256="A".repeat(64);
          if(batchAck==="unexpected")rows[1].status="source-unavailable";
          if(batchAck==="exists")mark(1,"exists");
          if(batchAck==="preview")mark(1,"available");
          if(batchAck==="after-break")mark(1,"check-destination");
          resolve(reply);
        });});
      }
      if(target){
        assert.deepEqual(payload.destination,{parent:leaf.id,parentRevision:3,...expectedTree});
        assert.deepEqual(payload.selected,entries);
        return respond({destination:leaf.name,rows:entries.map(row)});
      }
      assert.deepEqual(payload.destination,{parent:"root",parentRevision:1,version:3,generation:1});
      if(committing)commits.push(payload.selected);
      const reply=respond({destination:"root",rows:payload.selected.map(row)});
      if(!finishBatch&&(committing||kind==="baidu-batch-delayed"))
        return new Promise(resolve=>{finishBatch=()=>resolve(reply);});
      return reply;
    }
    case "fill/preview":
    case "fill/commit":{
      assert.ok(oneWay);
      const commit=route==="fill/commit";
      const folder=fillLost||kind==="one-way-child"?d:"root";
      const review="F".repeat(43);
      assert.deepEqual(JSON.parse(init.body),commit?{folder,review,confirm:true}:{folder});
      if(fillLost){
        const draft={source:child.name,destination:"/approved",rows:fillPlan};
        if(!commit)return result({...draft,review});
        if(fillLost==="lost")throw Error("lost reply after dispatch");
        const rows=fillPlan.map(row=>({...row,result:row.result==="not-visible"?"stored":row.result}));
        const receipt={...draft,rows};
        if(fillLost==="source")receipt.source="replacement";
        if(fillLost==="destination")receipt.destination="/other";
        if(fillLost==="hash")rows[1].sha256="a".repeat(64);
        if(fillLost==="truncated")rows.pop();
        if(fillLost==="wrong-order")rows.reverse();
        if(["stopped","reserved","impossible"].includes(fillLost)){
          rows[1].result=fillLost==="reserved"?"reserved":"unknown";
          if(fillLost!=="impossible")rows[3].result="not-attempted";
        }
        if(["before","after","late","expired"].includes(fillLost))throw Error("lost result");
        return result(receipt);
      }
      if(kind==="one-way-during")grant=grantB;
      return result({source:folder===d?child.name:kind==="one-way-renamed"?"renamed":"root",
        destination:kind==="one-way-path"?"/changed":"/approved",...(commit?{}:{review}),
        rows:[{name:"owned.txt",bytes:5,sha256:"b".repeat(64),result:commit?"stored":"not-visible"}]});
    }
    case "pair/preview":
      assert.ok(closedPair);
      assert.equal(JSON.parse(init.body).grant,grantA);
      assert.equal(JSON.parse(init.body).confirm,false);
      if(kind==="manual-pair-during")grant=grantB;
      return result({local:"root",remote:kind==="manual-pair-path"?"/other":"/approved",review:(++pairPreviews===1?"x":"y").repeat(43),steps:recovery?planned:planned.slice(0,1),kept:0});
    case "pair/commit":{
      assert.ok(closedPair);
      const payload=JSON.parse(init.body);
      assert.equal(payload.remote,"/approved");
      assert.equal(payload.grant,grantA);
      assert.equal(payload.confirm,true);
      if(recovery){
        assert.equal(payload.review,"x".repeat(43));
        if(recovery==="lost")throw Error("commit reply lost");
        const saved=recovery==="local";
        const steps=[{...planned[0],state:saved?"verified":"unknown"},{...planned[1],state:saved?"unknown":"not-started"}];
        const receipt={local:"root",remote:"/approved",stopped:true,uploaded:saved?1:0,imported:0,kept:0,steps};
        if(recovery==="count")receipt.uploaded=1;
        if(recovery==="wrong")receipt.remote="/unrelated";
        if(recovery==="order")receipt.steps.reverse();
        if(recovery==="completion")receipt.stopped=false;
        const reply=result(receipt);
        if(recovery==="redirect")reply.redirected=true;
        return reply;
      }
      const response=result({local:"root",remote:"/approved",stopped:false,uploaded:1,imported:0,kept:0,steps:[{name:"local.txt",direction:"upload",state:"verified"}]});
      if(payload.review==="y".repeat(43))return new Promise(resolve=>{finishPairCommit=()=>resolve(response);});
      return response;
    }
    case "device-batch/preview":{
      assert.deepEqual(JSON.parse(init.body),{items:originals});
      if(batchAuth==="during")grant=grantB;
      if(batchAuth==="refused-review")return result({code:"cloud_storage_unavailable"},404);
      const reply=result({folder:"/approved",review:"r".repeat(43),items:originals});
      if(batchAuth==="redirect-review")reply.redirected=true;
      return reply;
    }
    case "device-batch/commit":
      assert.equal(init.headers["X-Happy-Upload-Review"],"r".repeat(43));
      assert.equal(await init.body.text(),"firstother");
      acceptedBatch=true;
      if(settling)return new Promise((resolve,reject)=>{finishDeviceBatch=()=>{
        if(settling==="lost")return reject(Error("owned response lost"));
        const reply=result({rows:originals.map((item,i)=>({name:item.name,status:"stored",sha256:item.sha256,id:String(91+i)}))});
        if(settling==="accepted")reply.status=202;
        if(settling==="redirected")reply.redirected=true;
        if(settling==="partial")return resolve(result({stopped:true,rows:[
          {name:originals[0].name,status:"unknown"},{name:originals[1].name,status:"not-attempted"}]}));
        resolve(reply);
      };});
      if(batchAuth)return result({stopped:false,grantExpired:false,rows:originals.map((item,i)=>({
        name:item.name,status:"stored",sha256:item.sha256,id:String(91+i)}))});
      if(kind==="orphan-lost"||kind==="orphan-swapped")throw Error("owned fixture lost the batch receipt");
      return result({rows:[{name:originals[0].name,status:"stored",id:"91",sha256:originals[0].sha256},
        {name:"different.txt",status:"not-attempted"}]});
    case "upload/preview":
      assert.ok(manualUpload);
      if(!manualReselect)assert.deepEqual(JSON.parse(init.body),{name:"original.txt",size:originalBody.length,
        sha256:createHash("sha256").update(originalBody).digest("hex"),grant:grantA});
      return result({review:"r".repeat(43)});
    case "upload/commit":
      assert.ok(manualUpload);
      assert.equal(init.headers["X-Happy-Upload-Review"],"r".repeat(43));
      assert.deepEqual(new Uint8Array(init.body),originalBody);
      if(singleGate){
        singleWrites.push(new Uint8Array(init.body).slice());
        return result({status:"stored",name:"original.txt",id:"71",sha256:createHash("sha256").update(originalBody).digest("hex")});
      }
      if(receiptMode&&receiptMode!=="lost")return new Promise(resolve=>{dropManualUpload=()=>{
        const saved={status:"stored",id:"18446744073709551614",name:"original (1).txt",
          sha256:createHash("sha256").update(originalBody).digest("hex")};
        if(receiptMode==="missing-id")delete saved.id;
        if(receiptMode==="reserved")return resolve(result({status:"reserved"}));
        if(receiptMode==="conflict")return resolve(result({status:"conflict"}));
        resolve({...result(saved),status:receiptMode==="accepted"?202:200});
      };});
      return new Promise((_,reject)=>{dropManualUpload=()=>reject(Error("owned fixture lost the commit reply"));});
    case "verify-files":
    case "verify-file":
      if(fillLost){
        fillChecks.push(JSON.parse(init.body));
        if(fillLost==="after")grant=grantB;
        if(fillLost==="expired")return result({code:"baidu_recovery_grant_unverified"},412);
        if(fillLost==="late")return new Promise(resolve=>{finishRead=()=>resolve(result({result:"equal"}));});
        return result({result:fillChecks.length===1?"equal":"not-visible"});
      }
      if(direct){
        payloadSeen=JSON.parse(init.body);
        if(route==="verify-files"){
          // Another tab reconnects to the same path after the page's status GET.
          if(direct==="between")grant=grantB;
          if(payloadSeen.grant&&payloadSeen.grant!==grant)return result({code:"baidu_recovery_grant_unverified"},412);
          compareBatchReads++;
          if(direct==="redirect")return {...result({results:["equal","equal"]}),redirected:true};
          if(direct==="wrong-batch")return result({code:"baidu_recovery_account_unverified"},412);
        }
        if(direct==="wrong")return result({code:"baidu_recovery_account_unverified"},412);
        if(direct==="swap"||direct==="single-swap")grant=grantB;
        if(direct==="offline")failStatus=true;
        if(invalidReplyPending){
          invalidReplyPending=false;
          const reply=result({result:"equal"});
          if(invalidSingle==="redirect")reply.redirected=true;
          if(invalidSingle==="201"||invalidSingle==="202")reply.status=Number(invalidSingle); // fetch.ok is true
          if(invalidSingle==="extra")reply.json=async()=>({result:"equal",other:"conflict"});
          if(invalidSingle==="unknown")reply.json=async()=>({result:"stored"});
          if(invalidSingle==="empty")reply.json=async()=>null;
          if(invalidSingle==="delayed")reply.json=()=>new Promise(resolve=>{finishRead=()=>resolve({result:"equal",stale:true});});
          if(invalidSingle==="invalid")reply.json=async()=>{throw Error("truncated");};
          return reply;
        }
        const reply=route==="verify-file"?result({result:"equal"}):result({results:["equal","conflict"]});
        if(direct==="late")return new Promise(resolve=>{finishRead=()=>resolve(reply);});
        return reply;
      }
      if(recovery){
        assert.deepEqual(JSON.parse(init.body),{name:"local.txt",size:5,sha256:"a".repeat(64),grant:grantA});
        if(recovery==="expired")return result({code:"baidu_recovery_grant_unverified"},412);
        if(recovery==="late")return new Promise(resolve=>{finishRead=()=>resolve(result({result:"equal"}));});
        if(recovery==="replaced")grant=grantB;
        return result({result:recovery==="missing"?"not-visible":"equal"});
      }
      if(orphan){
        const input=JSON.parse(init.body);
        const i=originals.findIndex(item=>item.name===input.name);
        assert.ok(i>=0);
        assert.deepEqual(input,{...originals[i],grant:grantA});
        if(kind==="orphan-swapped")grant=grantB;
        return i===0?result({result:"equal"}):result({code:"baidu_recovery_grant_unverified"},412);
      }
      assert.ok(manualUpload);
      assert.deepEqual(JSON.parse(init.body),{name:"original.txt",size:originalBody.length,
        sha256:createHash("sha256").update(originalBody).digest("hex"),grant:grantA});
      if(prior){
        if(prior==="redirect")return {...result({result:"equal"}),redirected:true};
        if(prior==="after")grant=grantB;
        if(prior==="unavailable")failStatus=true;
        if(prior==="moved")setupFolder="/new";
        if(prior==="late")holdFinishStatus=true;
        return result({result:"equal"});
      }
      return result({code:"cloud_storage_grant_expired"},410);
    case "directory/begin-reviewed":{
      assert.ok(coldConsent&&!grant&&!awaiting);
      const request=JSON.parse(init.body);
      if(changedCallback&&request.callback!==directoryCallback){
        assert.deepEqual(request,{folder:setupFolder,callback:initialDirectoryCallback});
        return result({code:"baidu_setup_profile_changed"},412);
      }
      assert.deepEqual(request,{folder:setupFolder,callback:directoryCallback,...(managedInstalled?{installedSelection}:{})});
      awaiting=true;
      if(++begins===2)reviewID="d".repeat(43);
      return result({folder:setupFolder,url:authorizeURL(),baiduDirectoryReview:reviewID});
    }
    case "directory/cancel":
      assert.ok(retiredCancel,"only retired cancel test allows this closed route");
      assert.deepEqual(JSON.parse(init.body),{review:grantB});
      assert.notEqual(reviewID,grantB);
      return result({code:"cloud_storage_operation_refused"},409);
    case "directory/finish":
      assert.ok(coldConsent&&!grant&&awaiting&&callbackReady);
      assert.deepEqual(JSON.parse(init.body),{review:reviewID});
      if(finishRecovery&&!finishLost){
        finishLost=true;
        if(finishRecovery.startsWith("closed")){
          awaiting=false;
          callbackReady=false;
          if(finishRecovery==="closed-refused")return result({code:"cloud_storage_operation_refused"},409);
          throw Error("owned ambiguous Finish reply after review ended");
        }
        if(finishRecovery!=="pending"){
          grant=finishRecovery==="replaced"?grantA:reviewID;
          awaiting=false;
        }
        if(finishRecovery==="detached")return new Promise((_,reject)=>{
          releaseFinishRecovery=()=>reject(Error("owned lost reply after navigation"));
        });
        throw Error("owned ambiguous Finish reply");
      }
      grant=reviewID;
      awaiting=false;
      return result({available:true,authorized:true,connected:true,directory:true,folder:setupFolder,
        baiduDirectoryCallback:directoryCallback,baiduDirectoryGrant:grant,...(managedInstalled?
          {baiduManagedReadonly:true,baiduDisconnectRevision:connectionRevision}:{baiduScheduleUpload:true})});
    case "schedule/start":{
      const payload=JSON.parse(init.body);
      inboundRequests.push(payload);
      if(kind==="cold-inbound-replaced")return result({code:"cloud_storage_disconnected"},409);
      if(kind==="cold-inbound-media")return result({code:"files_storage_unavailable"},503);
      inboundStarted=true;
      if(kind==="cold-inbound-unknown")throw Error("lost local receipt");
      return startReply("inbound",kind.split("-ack-")[1]);
    }
    case "schedule/status":return timedStatus(inboundReceipt??{active:inboundStarted,state:inboundStarted?"waiting":"idle"});
    case "upload-schedule/status":
      if(receiptBusy)return result({code:"cloud_storage_busy"},409);
      if(localReceiptOffline)return result({},503);
      if(stoppedUpload==="retry-late-grant"&&payloadSeen&&!failStatus){
        grant=grantB;
        return result({active:false,state:"check-remote",source:"root",destination:"/approved",
          checkUploadName:"local.txt",checkUploadReceiptRevision:"c".repeat(48)});
      }
      return timedStatus(uploadReceipt??(stoppedUpload?
      {active:false,state:stoppedUpload==="prior"||stoppedUpload==="retry-prior"?"check-prior":"check-remote",source:"root",destination:"/approved",
       ...(stoppedUpload==="previous-confirmed"?{rounds:2,copied:0,uploaded:0,totalUploaded:1,kept:1}:{}),
       ...(grant===grantA?{checkUploadName:"local.txt",checkUploadReceiptRevision:stoppedUpload==="no-revision"?undefined:"c".repeat(48)}:{})}:{active:false,state:"idle"}));
    case "pair-schedule/stop":
      assert.ok(journalReceipt.stopWhileReading);
      assert.deepEqual(JSON.parse(init.body),{job:observed});
      pairReceipt=journalReceipt.after;
      return result({stopped:true});
    case "pair-schedule/status":{
      if(receiptBusy)return result({code:"cloud_storage_busy"},409);
      if(initialLoss&&job)ready=false;
      if((initialLoss||staleIdle)&&!ready)return result({code:"cloud_storage_unavailable"},404);
      if(liveLoss)return ready?result({active:true,stopJob:observed,state:"waiting",rounds:1,totalUploaded:3,totalImported:2}):result({code:"cloud_storage_unavailable"},404);
      const response=result(pairReceipt?.active?{stopJob:observed,...pairReceipt}:pairReceipt??{active:false,state:readOnly?"auth-failed":"idle"});
      if(kind.refreshOriginal==="redirected receipt"&&refusedAdmission)response.redirected=true;
      if(terminal)response.headers={get:name=>name.toLowerCase()==="date"?serverTime:null};
      if(holdPairRefresh){
        holdPairRefresh=false;
        return new Promise(resolve=>{releasePairRefresh=()=>resolve(response);});
      }
      return response;
    }
    case "verify-pair-receipt":{
      assert.ok(verification);
      const payload=JSON.parse(init.body);
      assert.deepEqual(payload,{grant:grantA,name:"original.txt",size:originalBody.length,sha256:createHash("sha256").update(originalBody).digest("hex"),receiptRevision:pairReceipt.checkUploadReceiptRevision});
      const serverRevision=kind?.changedAtAdmission&&!refusedAdmission?kind.changedAtAdmission:pairReceipt.checkUploadReceiptRevision;
      if(payload.receiptRevision!==serverRevision){
        refusedAdmission=true;
        pairReceipt={...exactCold,checkUploadReceiptRevision:serverRevision};
        return result({code:"baidu_recovery_grant_unverified"},412);
      }
      if(kind.refreshOriginal&&!refusedAdmission){
        refusedAdmission=true;
        return result({code:"baidu_recovery_grant_unverified"},412);
      }
      if(kind.accountAtVerification)return Object.assign(result({code:"baidu_recovery_account_unverified"},412),
        {redirected:kind.accountAtVerification==="redirected"});
      verifiedReads++;
      // The verification result was serialized for A; the owner view can
      // change in another tab before this response reaches the old page.
      if(kind.lateReceipt==="grant")grant=grantB;
      if(kind.lateReceipt==="missing")grant=null;
      if(kind.lateReceipt==="job")pairReceipt={...pairReceipt,checkUploadReceiptRevision:"c".repeat(48)};
      if(kind.lateReceipt==="source")pairReceipt={...pairReceipt,source:"changed"};
      if(kind.lateReceipt==="active")pairReceipt={...pairReceipt,active:true};
      if(kind.lateReceipt==="unreadable")failStatus=true;
      if(kind.lateReceipt==="absent")pairReceipt={...pairReceipt,checkUploadName:undefined};
      if(kind.lateReceipt==="locked")pairReceipt={...pairReceipt,presetLocked:true};
      if(kind.lateReceipt==="wrong-name")pairReceipt={...pairReceipt,checkUploadName:"other.txt"};
      if(kind.lateReceipt==="wrong-revision")return result({result:verification,receiptRevision:"a".repeat(48)});
      if(kind.lateReceipt==="lost")throw Error("response unavailable");
      if(kind.lateReceipt==="redirect")return {...result({result:verification}),redirected:true};
      if(kind.lateReceipt==="accepted")return {ok:true,status:202,json:async()=>({result:verification})};
      if(kind.stopDuringVerification||kind.refreshWhileVerifying)return new Promise(resolve=>{
        releaseVerification=()=>resolve(result({result:verification}));
        heldVerification();
      });
      return result({result:verification});
    }
    case "pair-preset/forget":
      assert.ok(savedRestart);
      assert.deepEqual(JSON.parse(init.body),{id:a});
      if(forgetting)return new Promise((resolve,reject)=>{releaseForget=()=>{
        record=kind==="cold-forget-replaced"?updated:null;
        if(kind==="cold-forget-grant")grant=grantA;
        if(kind==="cold-forget-offline")failStatus=true;
        if(kind==="cold-forget-accepted")resolve({...result({preset:null}),status:202});
        else if(kind==="cold-forget-redirect")resolve({...result({preset:null}),redirected:true});
        else if(kind==="cold-forget-lost")reject(Error("reply lost"));
        else resolve(result({preset:kind==="cold-forget-replaced"?updated:null}));
      };});
      record=null;
      return result({preset:null});
    case "pair-schedule/start":{
      assert.ok((verification==="equal"||savedRestart||journalReceipt?.partialRestart||journalReceipt?.afterEmpty)&&permitStart,"receipt alone must not start a round");
      if(terminal.startsWith("post-window-")&&JSON.parse(init.body).reviewedGrant!==reviewFingerprint(grant))
        return result({code:"baidu_preset_unavailable"},409);
      assert.deepEqual(JSON.parse(init.body),{confirm:true,remoteFolder:"/approved",localSource:{parent:"root",parentRevision:1,version:3,generation:1},presetId:a,reviewedGrant:reviewFingerprint(grant)});
      if(rejectedStart){
        const refusal=rejectedStart;
        rejectedStart=false;
        if(refusal==="storage")return result({code:"files_storage_unavailable"},503);
        if(refusal==="mount-proof")return result({code:"baidu_pair_media_unavailable"},503);
        if(refusal==="read-only-storage")return result({code:"files_storage_read_only"},503);
        if(refusal==="uncertain-storage")return result({code:"files_storage_uncertain"},503);
        if(refusal==="redirected-storage")return Object.assign(result({code:"files_storage_unavailable"},503),{redirected:true});
        if(refusal==="untyped-503")return result({code:"unrecognized_problem"},503);
        return result({},409);
      }
      if(lostStart){
        const mode=lostStart;
        lostStart=false;
        if(typeof mode==="string")return startReply("pair",mode);
        throw Error("owned fixture dropped Start response");
      }
      pairReceipt={...completedPair,state:"waiting",active:true};
      return startReply("pair");
    }
    case "pair-preset":
      if(journalReceipt?.afterEmpty==="late-grant"&&pairReceipt===journalReceipt.after)grant=grantB;
      if(localProbe&&folderReads===1){
        if(localProbe==="saved-partial")return {...result({preset:record}),status:206};
        if(localProbe==="saved-redirect")return {...result({preset:record}),redirected:true};
        if(localProbe==="saved-extra")return result({preset:record,code:"files_storage_uncertain"});
      }
      if(presetReadIssue==="busy")return result({},409);
      if(presetReadIssue==="unavailable")return result({},503);
      if(presetReadIssue==="incomplete")return result({});{
      if(kind==="changed-grant-during-read"&&record.id===b)grant=grantB;
      return readbackBlocked?result({},503):result({preset:record});
    }
    case "pair-preset/save":{
      signalSave();
      assert.equal(init.method,"POST");
      const savedReply=receipt=>{
        if(saveReply==="superseded")record={...receipt,id:c};
        if(saveReply==="redirect")return {...result({preset:receipt}),redirected:true};
        if(saveReply==="accepted")return {...result({preset:receipt},202),ok:true};
        if(saveReply==="extra")return result({preset:receipt,code:"unknown"});
        return result({preset:receipt});
      };
      if(firstSave){
        assert.deepEqual(JSON.parse(init.body),{id:"",local:{parent:"root",parentRevision:1,version:3,generation:1},reviewedGrant:savedReviewFingerprint(grantA)});
        record=original;
        if(saveReply)return savedReply(record);
        if(kind==="first-save-durability-unknown")return result({code:"baidu_preset_save_outcome_unknown"},503);
        if(kind==="first-save-unrelated-receipt")return result({preset:updated});
        return result({preset:record});
      }
      assert.deepEqual(JSON.parse(init.body),{id:a,local:{parent:d,parentRevision:2,version:3,generation:1},reviewedGrant:savedReviewFingerprint(grantA)});
      if(kind==="denied")return result({},409);
      if(kind!=="lost-before-commit")record=kind==="raced"?{...updated,id:c}:updated;
      if(saveReply)return savedReply(updated);
      if(kind==="ack")return result({preset:updated});
      if(kind==="durability-unknown"){
        readbackBlocked=true;
        return result({code:"baidu_preset_save_outcome_unknown"},503);
      }
      if(kind==="changed-grant")grant=grantB;
      if(kind==="readback")readbackBlocked=true;
      return new Promise((_,reject)=>{lost=()=>reject(Error("owned fixture dropped transport reply"));});
    }
    default:return reject("unexpected request route");
    }
  };
  const env={
    fetch,queueMicrotask,structuredClone,setTimeout:kind==="preset-read-busy"?((fn,ms)=>{
      assert.equal(ms,125);
      queueMicrotask(fn);
    }):setTimeout,crypto:{subtle:{digest:async (alg,input)=>{
      if(pauseDigest>0&&--pauseDigest===0){
        await new Promise(resolve=>{digestGate=resolve;digestReached();});
      }
      return webcrypto.subtle.digest(alg,input);
    }}},TextEncoder,URL,Blob,
    document:{body,getElementById:key=>key==="workspace"?root:feedback,createElement:t=>{
      const node=new Element(t);
      if(handoff&&t==="a")node.click=()=>savedNames.push(node.download);
      node.focus=()=>{if(node.isConnected)env.document.activeElement=node;};
      return node;
    },activeElement:body,hidden:false,
      addEventListener:(event,fn)=>{if(event==="visibilitychange")visibilityListeners.add(fn);},
      removeEventListener:(event,fn)=>{if(event==="visibilitychange")visibilityListeners.delete(fn);},
      documentElement:{lang:""}, querySelector:()=>null, querySelectorAll:()=>[]},
    window:{location:{origin:"https://happy.test"},setInterval:fn=>intervals.push(fn),clearTimeout,setTimeout:containerMode?fn=>containerTimers.push(fn):coldConsent||disconnecting?fn=>consentPolls.push(fn):setTimeout},
    localStorage:{getItem:()=>JSON.stringify({locale:"zh-Hans"})}
  };
  const vmOptions={contextCodeGeneration:{strings:false,wasm:false}};
  if(singleWindow||kind?.history||firstView||guarded||compare||stoppedUpload||handoff||journalReceipt||reopening||verification||coldConsent||manualUpload||oneWay||closedPair||batch||orphan||custody)vm.runInNewContext(localeSource,env,vmOptions);
  await vm.runInNewContext(source,env,vmOptions);
  await tick();
  if(containerMode){
    const p=root.children.find(x=>x.id==="provider-baidu");
    const q=(key)=>p.querySelector("[data-baidu-container-"+key+"]");
    const posts=()=>traces.filter(([,method])=>method==="POST").map(([path])=>path.split("/container/")[1]);
    if(containerMode==="disabled"){
      assert.equal(q("prepare"),null);assert.deepEqual(posts(),[]);return;
    }
    assert.ok(q("prepare")?.isConnected);
    if(containerMode==="sync"){
      assert.ok(q("prepare-sync")?.isConnected);
      await q("prepare-sync").click();
      assert.deepEqual(posts(),["sync/prepare"]);
      assert.equal(q("prepare"),null);
      assert.equal(q("prepare-sync"),null);
      await q("confirm").click();
      assert.deepEqual(posts(),["sync/prepare","sync/confirm"]);
      await q("confirm").click();
      assert.equal(containerReady,true);
      assert.deepEqual(posts(),["sync/prepare","sync/confirm","sync/confirm"]);
      assert.ok(q("reselect")?.isConnected, "configured but disconnected sync should allow reselection");
      await q("reselect").click();
      assert.equal(containerReady,false);
      assert.ok(q("prepare")?.isConnected);
      assert.ok(q("prepare-sync")?.isConnected);
      assert.deepEqual(posts(),["sync/prepare","sync/confirm","sync/confirm","reset"]);
      return;
    }
    assert.equal(q("prepare-sync"),null);
    await q("prepare").click();
    if(containerMode==="pending"){
      assert.ok(q("reset")?.isConnected);
      await q("reset").click();
      assert.equal(q("reset"),null);
      assert.deepEqual(posts(),["prepare","cancel"]);
      return;
    }
    assert.ok(q("enrollment")?.isConnected);assert.equal(q("ticket").textContent,grantA);
    assert.deepEqual(posts(),["prepare"]);
    if(containerMode==="expire"){
      containerTimers[0]();assert.equal(q("ticket"),null);assert.deepEqual(posts(),["prepare"]);
      await q("cancel").click();assert.ok(q("prepare")?.isConnected);
      assert.deepEqual(posts(),["prepare","cancel"]);return;
    }
    await q("confirm").click();
    assert.deepEqual(posts(),["prepare","confirm"]);
    if(containerMode==="lost"){
      assert.equal(q("ticket"),null);assert.equal(q("confirm"),null);assert.equal(containerReady,false);
      return;
    }
    assert.ok(q("ticket")?.isConnected);
    await q("confirm").click();
    assert.equal(q("ticket"),null);assert.equal(containerReady,true);
    assert.deepEqual(posts(),["prepare","confirm","confirm"]);
    return;
  }
  const panel=root.children.find(x=>x.id==="provider-baidu").querySelector("[data-schedule-direction=pair]");
  const button=id=>panel.querySelector("["+names[id]+"]");
  if(kind.browseGrant){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const browse=pane.querySelector("[data-action=baidu-browse]");
    assert.ok(browse);
    const offset=traces.length;
    await browse.click();
    const attempts=traces.slice(offset).filter(([url])=>url.endsWith("/baidu/list"));
    assert.equal(attempts.length,1);
    if(kind.browseGrant==="stale"){
      assert.equal(browse.isConnected,false);
      assert.equal(pane.querySelector("[data-action=baidu-download]"),null);
      assert.equal(traces.slice(offset).filter(([,method])=>method==="POST").length,0);
      assert.equal(feedback.textContent,env.window.happyRegionalTranslate("baiduDownloadRebrowse"));
      await browse.click();
      assert.equal(traces.slice(offset).filter(([url])=>url.endsWith("/baidu/list")).length,1);
      const current=pane.querySelector("[data-action=baidu-browse]");
      assert.ok(current?.isConnected && current!==browse);
      await current.click();
      assert.equal(traces.slice(offset).filter(([url])=>url.endsWith("/baidu/list")).length,2);
      assert.ok(pane.querySelector("[data-action=baidu-download]"));
    }else{
      assert.ok(pane.querySelector("[data-action=baidu-download]"));
    }
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(revisit){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const zone=verification?panel:pane.querySelector("[data-schedule-direction=outbound]");
    const q=name=>zone.querySelector("[data-baidu-"+name+"]");
    const posts=()=>traces.filter(([,m])=>m==="POST").map(([p])=>p.split("/baidu/")[1]);
    const expected=verification?"verify-pair-receipt":"verify-upload-receipt";
    const choose=async()=>{
      await q("scheduled-check").click();
      const input=q("verify-file-input");
      assert.ok(input?.isConnected,"a visible original check must open its actual file review");
      assert.equal(input.files?.length??0,0);
      const bytes=verification?originalBody:new TextEncoder().encode("hello");
      input.files=[{name:verification?"original.txt":"local.txt",size:bytes.length,arrayBuffer:async()=>bytes.slice().buffer}];
      input.listeners.change();
      return q("verify-file-run");
    };
    if(revisit==="busy-status"){
      const stale=q("scheduled-check");
      assert.ok(stale?.isConnected);
      receiptBusy=true;
      await Promise.all(intervals.map(poll=>poll()));
      await tick();
      assert.ok(!q("scheduled-check"));
      await stale.listeners.click();
      assert.ok(!q("scheduled-verifier"));
      assert.deepEqual(posts(),[]);
      receiptBusy=false;
      await Promise.all(intervals.map(poll=>poll()));
      await tick();
      assert.ok(q("scheduled-check")&&q("scheduled-check")!==stale);
      await q("scheduled-check").click();
      assert.ok(q("verify-file-input"));
      assert.deepEqual(posts(),[]);
      return;
    }
    const original=q("scheduled-check");
    assert.ok(original?.isConnected);
    const run=["picked","sent","done","spent"].includes(revisit)?await choose():null;
    let pending;
    if(revisit==="sent"){pending=run.click();await verificationReached;}
    if(revisit==="done"||revisit==="spent")await run.click();
    await pane.querySelector("[data-action=baidu-browse]").click();
    for(const fn of intervals)await fn();
    await tick();
    if(pending){releaseVerification();await pending;}
    if(revisit==="spent"){
      assert.ok(q("verify-account-unverified"));
      assert.equal(q("scheduled-refresh-status"),null);
      assert.equal(q("scheduled-check"),null);
      assert.deepEqual(posts(),[expected]);
      return;
    }
    if(revisit==="done")assert.equal(q("verify-file-result")?.dataset.baiduVerifyFileResult,"equal");
    const sent=revisit==="sent"||revisit==="done";
    if(revisit==="same"&&q("scheduled-check"))await choose();
    const refresh=q("scheduled-refresh-status");
    assert.ok(refresh?.isConnected,"a retired verifier needs an explicit status read");
    await original.listeners.click();
    if(run)await run.listeners.click();
    assert.equal(q("verify-file-input"),null);
    assert.deepEqual(posts(),sent?[expected]:[]);
    if(revisit==="owner")invalidGrant="owner";
    if(revisit==="grant")grant=grantB;
    if(revisit==="folder")setupFolder="/changed";
    if(revisit==="job"||revisit==="scope"){
      const change=revisit==="job"?{checkUploadReceiptRevision:"d".repeat(48)}:{source:"other"};
      if(verification)pairReceipt={...pairReceipt,...change};
      else uploadReceipt={active:false,state:"check-remote",source:"root",destination:"/approved",
        checkUploadName:"local.txt",checkUploadReceiptRevision:"c".repeat(48),...change};
    }
    if(revisit==="late"){
      holdPairRefresh=true;
      const old=refresh.click();
      await tick();
      await pane.querySelector("[data-action=baidu-browse]").click();
      releasePairRefresh();
      await old;
      assert.equal(q("scheduled-check"),null);
      await refresh.listeners.click();
      assert.equal(q("scheduled-check"),null);
      assert.deepEqual(posts(),[]);
      await q("scheduled-refresh-status").click();
      await choose();
      assert.deepEqual(posts(),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const before=traces.length;
    await refresh.click();
    const job=verification?"pair-schedule/status":"upload-schedule/status";
    const exact=!["scope","job"].includes(revisit);
    assert.deepEqual(traces.slice(before).map(([path,m])=>[path.split("/baidu/")[1],m]),
      [[job,"GET"],...(exact?[["status","GET"]]:[])]);
    const denied=["owner","grant","folder","job","scope"].includes(revisit);
    if(denied){
      assert.equal(q("scheduled-check"),null);
      assert.equal(q("verify-file-input"),null);
    }else{
      const fresh=await choose();
      assert.notEqual(fresh,run);
      if(!sent){
        await fresh.click();
        assert.equal(q("verify-file-result")?.dataset.baiduVerifyFileResult,"equal");
      }
    }
    assert.deepEqual(posts(),sent||!denied?[expected]:[]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(navigation){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const mode=navigation==="inbound"?"inbound":direction;
    const zone=pane.querySelector("[data-schedule-direction="+mode+"]");
    const target=zone.querySelector("[data-schedule-target]");
    const choose=zone.querySelector("[data-schedule-choose]");
    const receipt=zone.querySelector("[data-schedule-receipt]");
    const browse=()=>pane.querySelector("[data-action=baidu-browse]").click();
    const action=()=>target.querySelector(mode==="inbound"?"[data-schedule-start]":"[data-baidu-schedule-review]");
    assert.ok(choose.isConnected&&!choose.hidden);
    const opened=choose.click();
    if(navigation!=="folder")await opened;
    const launch=action();
    if(navigation!=="folder")assert.ok(launch?.isConnected);
    let pending;
    if(navigation==="review"||navigation==="approved"||navigation==="sent"){
      pending=launch.click();
      if(navigation==="review")await Promise.race([navigationHeld,pending]);
      else await pending;
    }
    const original=target.querySelector("[data-schedule-start]")||launch;
    if(navigation==="sent"){
      pending=original.click();
      await Promise.race([navigationHeld,pending]);
    }
    await browse();
    if(navigation==="away"){setHidden(true);setHidden(false);await browse();}
    assert.equal(receipt.isConnected,true);
    if(navigation==="sent"){
      assert.equal(original.isConnected,true,"an in-flight submission remains with its own receipt");
      assert.equal(directStarts.length,1);
      const waiting={active:true,state:"waiting",stopJob:observed,source:"root",destination:"/approved"};
      if(mode==="pair")pairReceipt=waiting;else uploadReceipt=waiting;
      releaseNavigation();
      await pending;
      assert.equal(receipt.dataset.state,"waiting");
      assert.equal(original.isConnected,false);
      assert.equal(directStarts.length,1);
      assert.equal(receipt.isConnected,true);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const before=traces.length;
    if(original)await original.click();
    assert.equal(traces.length,before,"retired launch may not request or post");
    assert.equal(target.children.length,0,"browse left an inert choice or checking indicator");
    assert.ok(choose.isConnected&&!choose.hidden);
    await choose.click();
    const fresh=action();
    assert.ok(fresh?.isConnected);
    if(navigation==="folder"||navigation==="review"){
      releaseNavigation();
      await (pending||opened);
      assert.equal(action(),fresh,"late old selection must not replace the new review");
    }
    if(mode!=="inbound"){
      await fresh.click();
      assert.ok(target.querySelector("[data-schedule-start]")?.isConnected);
      assert.equal(directReviews.length,["review","approved"].includes(navigation)?2:1);
      assert.equal(directReviews.at(-1).localSource.parent,"root");
      assert.equal(directReviews.at(-1).remoteFolder,"/approved");
    }
    assert.deepEqual(directStarts,[]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(kind?.history){
    const q=name=>panel.querySelector("[data-baidu-history-"+name+"]");
    assert.ok(q("open")?.isConnected,"paused saved pair needs explicit receipt lookup");
    await q("open").click();
    const changed=["changed-grant","replaced","forgotten","current-grant","current-moved","current-revision"].includes(kind.history);
    let prior;
    if(changed){
      await button("use").click();
      prior=button("start");
      assert.ok(prior?.isConnected,"a saved start may be open alongside history");
    }
    const input=q("file"),run=q("read"),historical=q("result"),currentResult=q("current");
    input.files=[new File(["hello"],"original.txt")];
    input.listeners.change();
    const pending=run.click();
    if(kind.history==="double")await run.click();
    if(kind.history==="hidden-input"){setHidden(true);setHidden(false);}
    if(kind.history==="changed-input"){
      input.files=[new File(["other"],"original.txt")];
      input.listeners.change();
    }
    await pending;
    const posts=traces.filter(([,m])=>m==="POST").map(([p])=>p);
    assert.equal(visibilityListeners.size,0,"no pending history visibility listener");
    assert.deepEqual(posts,["changed-input","hidden-input"].includes(kind.history)?[]:["/api/cloud-storage/baidu/pair-schedule/history"]);
    const outcome=historical.textContent||"";
    if(["stored","double"].includes(kind.history))assert.match(outcome,/原.*78/);
    else assert.equal(outcome.includes("78"),false);
    if(kind.history.startsWith("current-")){
      assert.match(outcome,/未找到可确认的原回执/);
      assert.match(q("scope").textContent,/不补.*回执.*不.*计划.*不.*上传/);
      const compare=q("compare");
      assert.ok(compare?.isConnected);
      const reading=compare.click();
      if(kind.history==="current-double")await compare.click();
      await reading;
      assert.equal(visibilityListeners.size,0);
      assert.deepEqual(traces.filter(([,m])=>m==="POST").map(([p])=>p),[
        "/api/cloud-storage/baidu/pair-schedule/history","/api/cloud-storage/baidu/pair-schedule/compare-current"]);
      const verdict=currentResult.textContent||"";
      if(["current-good","current-double"].includes(kind.history))assert.match(verdict,/内容相同/);
      else if(kind.history==="current-conflict")assert.match(verdict,/同名冲突/);
      else if(kind.history==="current-missing")assert.match(verdict,/授权范围内未看到/);
      else assert.doesNotMatch(verdict,/内容相同|同名冲突|授权范围内未看到/);
      assert.doesNotMatch(verdict,/原上传已核验|78\b/);
      if(kind.history!=="current-changed")assert.equal(historical.textContent,outcome);
      input.listeners.change();
      assert.equal(currentResult.textContent,"");
    }
    if(changed){
      assert.equal(prior.isConnected,false,"discard stale start after receipt scope change");
      assert.equal(button("use"),null);
      assert.equal(q("read"),null);
      const retry=panel.querySelector(kind.history.includes("grant")?"[data-baidu-preset-reload]":"[data-baidu-preset-recheck]");
      assert.ok(retry?.isConnected,"explicitly renew the observed scope");
      const before=traces.length;
      await prior.click();
      assert.equal(traces.length,before,"stale click cannot send a request");
      if(!kind.history.includes("grant")){
        await retry.click();
        assert.ok(traces.slice(before).every(([,method])=>method==="GET"));
        assert.equal(button("start"),null,"a recheck cannot inherit launch approval");
        if(kind.history==="forgotten")assert.equal(button("use"),null);
        else assert.ok(button("use")?.isConnected,"the current pair can be reviewed afresh");
      }
    }else assert.ok(button("use")?.isConnected);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(firstView){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const retry=()=>pane.querySelector("[data-baidu-setup-refresh]");
    const reads=()=>traces.filter(([p])=>p.endsWith("/baidu/status")).length;
    assert.equal(reads(),1);
    assert.equal(button("paused"),null);
    if([401,403].includes(firstView)){
      await retry().click();
      assert.equal(reads(),1);
      assert.equal(button("paused"),null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const first=retry();
    assert.ok(first?.isConnected,"the owner can retry the lost initial status without refreshing the entire app");
    await first.click();
    await tick();
    assert.equal(reads(),2);
    assert.equal(retry(),first);
    assert.equal(button("paused"),null);
    interrupted=null;
    if(firstView==="offline")pairReceipt=currentStop;
    const fresh=retry();
    const pending=fresh.click();
    await fresh.listeners.click();
    await pending;
    await tick();
    assert.equal(reads(),3);
    await retry().click();
    assert.equal(reads(),3,"usual setup refresh is not a replacement view");
    assert.equal(!!button("paused")?.isConnected,firstView!=="offline");
    assert.equal(panel.querySelector("[data-schedule-receipt]").dataset.state,firstView==="offline"?"scanning":"idle");
    const stop=panel.querySelector("[data-schedule-stop]");
    assert.equal(stop.hidden,firstView!=="offline");
    assert.equal(button("choose").hidden,firstView==="offline");
    assert.ok(traces.every(([path,method])=>method==="GET"&&!path.endsWith("/list")&&!path.startsWith("/api/files/")));
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(guarded){
    const zone=root.children.find(x=>x.id==="provider-baidu").querySelector("[data-schedule-direction="+mode+"]");
    const stop=()=>zone.querySelector("[data-schedule-stop]");
    const state=()=>zone.querySelector("[data-schedule-receipt]").dataset.state;
    const notice=()=>zone.querySelector("[data-baidu-stop-unknown]");
    const poll=async()=>{await Promise.all(intervals.map(fn=>fn()));await tick();};
    const old=stop();
    assert.equal(old.hidden,false);
    if(outcome.startsWith("leave")){
      const pane=root.children.find(x=>x.id==="provider-baidu");
      const receipt=zone.querySelector("[data-schedule-receipt]");
      const pending=old.click();
      await tick();
      assert.equal(typeof releaseStop,"function");
      await pane.querySelector("[data-action=baidu-browse]").click();
      await tick();
      const next=zone.querySelector("[data-schedule-receipt]");
      assert.equal(receipt===next,outcome==="leave"||outcome==="leaveAck");
      const count=traces.length;
      currentStop={...currentStop,state:"waiting",stopJob:replacement};
      stopReadOffline=outcome==="leave";
      releaseStop();
      await pending;
      assert.ok(!next.hidden,"late Stop must not hide the current page");
      assert.ok(!notice().textContent,"late Stop does not own the new notice");
      assert.equal(zone.querySelector("[data-baidu-stop-refresh]"),null);
      assert.equal(traces.length,count,"old completion must not fetch in the new view");
      stopReadOffline=false;
      await poll();
      assert.equal(state(),"waiting","independent polling remains available");
      assert.equal(stop().hidden,false);
      await old.listeners.click();
      assert.deepEqual(stopBodies,[{job:observed}]);
    }else if(outcome.startsWith("offline")){
      const receipt=zone.querySelector("[data-schedule-receipt]");
      const retry=()=>zone.querySelector("[data-baidu-stop-refresh]");
      await old.click();
      assert.equal(receipt.hidden,true,"pre-stop scanning is not the current state after a lost stop and status outage");
      assert.match(notice().textContent,/未确认/);
      assert.equal(stop().hidden,true);
      const recheck=retry();
      assert.ok(recheck?.isConnected);
      await recheck.click();
      assert.equal(receipt.hidden,true);
      assert.ok(retry()?.isConnected);
      stopReadOffline=false;
      currentStop={...currentStop,active:false,state:"stopped",stopJob:undefined};
      const before=traces.length;
      if(outcome==="offlinePoll")await poll();
      else{
        if(outcome==="offlineCurrent")currentStop={...currentStop,active:true,state:"scanning",stopJob:observed};
        if(outcome==="offlineChanged")currentStop={...currentStop,active:true,state:"waiting",stopJob:replacement};
        if(outcome==="offlineGrant")grant=grantB;
        if(outcome==="offlineOwner")failStatus=true;
        await retry().click();
        if(["offlineGrant","offlineOwner","offlineChanged","offlineMalformed"].includes(outcome)){
          assert.equal(receipt.hidden,true,"old review cannot adopt a different task or changed authority");
          assert.equal(stop().hidden,true);
          assert.match(notice().textContent,/未确认/);
        }
        assert.ok(traces.slice(before).some(([path,method])=>method==="GET"&&path.endsWith("/"+guardedRoute+"/status")));
      }
      if(["offline","offlinePoll","offlineCurrent"].includes(outcome)){
        assert.equal(receipt.hidden,false);
        assert.equal(state(),outcome==="offlineCurrent"?"scanning":"stopped");
        assert.equal(stop().hidden,outcome!=="offlineCurrent");
        assert.match(notice().textContent,/未确认/,"a later terminal read is not the original stop acknowledgement");
        assert.equal(retry(),null);
        const count=traces.length;
        await recheck.listeners.click();
        assert.equal(traces.length,count,"late click is inert after a fresh status");
      }
      if(outcome==="offlineChanged"){
        await poll();
        assert.equal(receipt.hidden,false);
        assert.equal(state(),"waiting","a normal poll can still show the independently observed replacement");
        assert.match(notice().textContent,/未确认/);
        assert.notEqual(stop(),old);
        assert.equal(retry(),null);
      }
      await old.listeners.click();
      assert.deepEqual(stopBodies,[{job:observed}]);
      assert.ok(traces.slice(before).every(([path,method])=>method==="GET"&&
        (path.endsWith("/status")||path.endsWith("/pair-preset"))));
    }else if(outcome==="observed"||outcome==="missing"){
      currentStop={...currentStop,stopJob:outcome==="missing"?undefined:replacement};
      await poll();
      await old.listeners.click();
      assert.deepEqual(stopBodies,[],"detached control cannot stop a replacement");
      assert.equal(stop().hidden,outcome==="missing");
      if(outcome==="observed"){
        await stop().click();
        assert.deepEqual(stopBodies,[{job:replacement}]);
        assert.equal(state(),"stopped");
      }
    }else{
      delayStopPoll=true;
      const stale=poll();
      assert.equal(typeof releaseStopPoll,"function");
      if(outcome==="changed")currentStop={...currentStop,stopJob:replacement,state:"waiting"};
      await old.click();
      const immediate=state();
      releaseStopPoll();
      await stale;
      await old.listeners.click();
      assert.deepEqual(stopBodies,[{job:observed}]);
      const latest=outcome==="changed"?"waiting":outcome==="drained"?"stopped":"scanning";
      assert.equal(immediate,latest);
      assert.equal(state(),latest);
      assert.equal(stop().hidden,outcome==="drained");
      if(outcome!=="drained"){
        assert.match(notice()?.textContent??"",/未确认/);
        await poll();
        assert.deepEqual(stopBodies,[{job:observed}]);
      }else assert.ok(!notice()?.textContent);
    }
    assert.equal(traces.filter(([,method])=>method==="POST").length,stopBodies.length);
    assert.deepEqual(unexpected,[]);
    return;
  }
  async function exerciseWindow(pane,section){
    const initial=grant;
    const posts=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url.split("/baidu/")[1]);
    const reads=()=>traces.filter(([url])=>url.endsWith("/baidu/status")).length;
    const poll=async()=>{for(const refresh of intervals)await refresh();await tick();};
    const receipt=()=>section.querySelector("[data-schedule-receipt]");
    const windowEnds="2026-12-13T10:00:00.123456789Z";
    const update=(state,active=false,end=windowEnds)=>{
      const wire={state,active,source:inbound?"/approved":"root",destination:inbound?"root":"/approved",
        rounds:2,copied:1,kept:0,windowEnds:end,...(active?{stopJob:observed}:{})};
      if(inbound)inboundReceipt=wire;else uploadReceipt=wire;
    };
    assert.equal(receipt().dataset.windowEnds,undefined,"idle has no deadline");
    if(singleWindow==="display"){
      update("scanning",true);
      await poll();
      assert.equal(receipt().dataset.windowEnds,windowEnds);
      assert.match(receipt().textContent,/本次任务最晚运行至 .*到期不会自动续跑/);
      update("scanning",true,"not-a-date");
      await poll();
      assert.equal(receipt().dataset.windowEnds,undefined);
      assert.doesNotMatch(receipt().textContent,/Invalid Date|最晚运行/);
      if(inbound)inboundReceipt=null;else uploadReceipt=null;
      await poll();
      assert.equal(receipt().dataset.windowEnds,undefined);
      assert.equal(receipt().textContent,"");
      return;
    }
    const terminal=["stopped","incomplete","check-local"].includes(singleWindow)?singleWindow:"complete";
    update(terminal);
    await poll();
    const before=reads();
    await poll();
    assert.equal(reads(),before);
    await section.querySelector("[data-schedule-choose]").click();
    if(!inbound)await section.querySelector("[data-baidu-schedule-review]").click();
    const start=section.querySelector("[data-schedule-start]");
    assert.ok(start?.isConnected);
    const prior=posts(),reviewedReads=reads();
    if(singleWindow==="offline")failStatus=true;
    else if(singleWindow==="replaced"||singleWindow==="click")grant=initial===grantA?grantB:grantA;
    else if(singleWindow!=="current")grant=null;
    serverTime="Sun, 13 Dec 2026 10:00:01 GMT";
    if(singleWindow!=="click")await poll();
    assert.deepEqual(posts(),prior,"a timer cannot submit or renew");
    if(singleWindow==="current"){
      assert.equal(reads(),reviewedReads+1,"the authenticated server clock triggers the authority read");
      assert.equal(section.querySelector("[data-schedule-start]"),start);
      await poll();
      assert.equal(reads(),reviewedReads+1);
      await start.click();
      await start.listeners.click();
      assert.deepEqual(posts(),[...prior,inbound?"schedule/start":"upload-schedule/start"]);
    }else{
      await start.listeners.click();
      assert.equal(start.isConnected,false,"old confirmation retired");
      assert.deepEqual(posts(),prior,"stale or unverified window cannot submit");
      if(!grant)assert.ok(pane.querySelector("[data-baidu-directory-begin]"));
      else assert.ok(section.querySelector("[data-baidu-preset-reload]"));
    }
    assert.deepEqual(unexpected,[]);
  }
  if(directSchedule){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const section=pane.querySelector("[data-schedule-direction="+direction+"]");
    if(singleWindow)return exerciseWindow(pane,section);
    if(stoppedUpload){
      const action=name=>section.querySelector("[data-baidu-"+name+"]");
      if(stoppedUpload==="busy-status"){
        const stale=action("scheduled-check");
        assert.ok(stale);
        receiptBusy=true;
        await Promise.all(intervals.map(poll=>poll()));
        await tick();
        assert.equal(action("scheduled-check"),null);
        await stale.click();
        assert.equal(action("scheduled-verifier"),null);
        assert.ok(!traces.some(([,method])=>method==="POST"));
        receiptBusy=false;
        await Promise.all(intervals.map(poll=>poll()));
        await tick();
        const current=action("scheduled-check");
        assert.ok(current&&current!==stale);
        await current.click();
        assert.ok(action("verify-file-input"));
        assert.ok(!traces.some(([,method])=>method==="POST"));
        return;
      }
      if(stoppedUpload==="no-revision"){
        assert.equal(action("scheduled-check"),null);
        assert.ok(!traces.some(([,method])=>method==="POST"));
        return;
      }
      await action("scheduled-check").click();
      const picker=action("verify-file-input"),run=action("verify-file-run");
      const value=stoppedUpload==="changed"?"other":"hello";
      picker.files=[new File([value],"local.txt")];
      if(stoppedUpload==="before")grant=grantB;
      if(stoppedUpload==="retry-before")failStatus=true;
      await run.click();
      const posts=()=>traces.filter(([,method])=>method==="POST").map(([path])=>path.split("/baidu/")[1]);
      const expected=stoppedUpload==="before"||stoppedUpload==="retry-before"?[]:["verify-upload-receipt"];
      assert.deepEqual(posts(),expected);
      if(expected.length)assert.deepEqual(payloadSeen,{grant:grantA,name:"local.txt",size:5,receiptRevision:"c".repeat(48),
        sha256:createHash("sha256").update(value).digest("hex")});
      if(stoppedUpload.startsWith("delayed-")){
        assert.equal(action("scheduled-upload-guidance"),null);
        assert.equal(action("verify-file-result"),null);
        assert.equal(run.isConnected,false);
        assert.equal(pane.querySelector("[data-baidu-outbound-recovery-notice]"),null);
        const refresh=action("scheduled-refresh-status");
        assert.ok(refresh?.isConnected);
        await run.listeners.click();
        if(["delayed-revision","delayed-lost","delayed-offline"].includes(stoppedUpload)){
          localReceiptOffline=false;
          const before=traces.length;
          await refresh.click();
          assert.deepEqual(traces.slice(before).map(([path,m])=>[path.split("/baidu/")[1],m]),
            [["upload-schedule/status","GET"],["status","GET"]]);
          await action("scheduled-check").click();
          assert.equal(action("verify-file-input").files?.length??0,0);
        }
      }else if(stoppedUpload==="unavailable"||stoppedUpload.startsWith("retry-")){
        assert.equal(action("verify-file-result"),null);
        assert.equal(run.isConnected,false);
        assert.equal(pane.querySelector("[data-baidu-outbound-recovery-notice]"),null);
        const refresh=action("scheduled-refresh-status");
        assert.ok(refresh?.isConnected,"a local status failure does not permanently retire the receipt");
        failStatus=stoppedUpload==="retry-offline";
        if(stoppedUpload==="retry-grant")grant=grantB;
        if(stoppedUpload==="retry-folder")setupFolder="/changed";
        if(stoppedUpload==="retry-source")uploadReceipt={active:false,state:"check-remote",source:"other",destination:"/approved",
          checkUploadName:"local.txt",checkUploadReceiptRevision:"c".repeat(48)};
        const before=traces.length;
        await refresh.click();
        await tick();
        const reads=traces.slice(before).map(([path,method])=>[path.split("/baidu/")[1],method]);
        assert.deepEqual(reads,[["upload-schedule/status","GET"],...(stoppedUpload==="retry-source"?[]:[["status","GET"]])]);
        const restored=["unavailable","retry-before","retry-prior"].includes(stoppedUpload);
        assert.equal(!!action("scheduled-check"),restored);
        assert.equal(action("verify-file-input"),null);
        await run.listeners.click();
        if(stoppedUpload==="retry-offline"){
          failStatus=false;
          await refresh.click();
          assert.ok(action("scheduled-check")?.isConnected,"the owner may recheck after an outage");
        }
        if(restored){
          await action("scheduled-check").click();
          assert.ok(action("verify-file-input")?.isConnected);
          assert.equal(action("verify-file-input").files?.length??0,0);
        }
      }else if(stoppedUpload==="replaced"){
        assert.equal(action("verify-file-result"),null);
        assert.equal(pane.querySelector("[data-baidu-outbound-recovery-notice]"),null);
        uploadReceipt={active:false,state:"check-remote",source:"root",destination:"/approved",checkUploadName:"local.txt",checkUploadReceiptRevision:"d".repeat(48)};
        await action("scheduled-refresh-status").click();
        await tick();
        assert.ok(pane.querySelector("[data-baidu-scheduled-check]"));
        await run.listeners.click();
      }else if(stoppedUpload==="changed"||stoppedUpload==="account"){
        assert.equal(action("verify-file-result"),null);
        assert.ok(action(stoppedUpload==="changed"?"manual-recovery-mismatch":"verify-account-unverified"));
      }else if(["before","after"].includes(stoppedUpload)){
        assert.equal(action("verify-file-result"),null);
        assert.ok(pane.querySelector("[data-baidu-outbound-recovery-notice]"));
        assert.equal(run.isConnected,false);
        await run.listeners.click();
      }else{
        const status=stoppedUpload==="prior"?"not-visible":"equal";
        assert.equal(action("verify-file-result").dataset.baiduVerifyFileResult,status);
        const guidance=action("scheduled-upload-guidance");
        assert.match(guidance.textContent,status==="equal"?/手动确认启动/:/不会重传/);
        assert.equal(section.querySelector("[data-schedule-start]"),null);
        await section.querySelector("[data-schedule-choose]").click();
        assert.ok(section.querySelector("[data-baidu-schedule-review]")?.isConnected);
        assert.equal(section.querySelector("[data-schedule-start]"),null);
      }
	  if(stoppedUpload==="previous-confirmed"){
        const receipt=section.querySelector("[data-schedule-receipt]");
        assert.equal(receipt.dataset.totalUploaded,"1");
        assert.match(receipt.textContent,/本次任务累计确认上传 1 个文件/);
        assert.equal(receipt.dataset.copied,0);
      }
      assert.deepEqual(posts(),expected,"comparison and folder review cannot start or retry");
      assert.deepEqual(unexpected,[]);
      return;
    }
    await section.querySelector("[data-schedule-choose]").click();
    const preflight=()=>section.querySelector("[data-baidu-schedule-review]");
    const submit=()=>section.querySelector("[data-schedule-start]");
    if(library){
      if(library==="swapped"||library==="unchanged"){
        const old=preflight();
        assert.ok(old?.isConnected);
        await old.parent.children.find(n=>n.textContent===child.name).click();
        await old.listeners.click();
        assert.ok(!old.isConnected);
      }
      if(library==="unchanged"){
        await preflight().click();
        assert.equal(directReviews.length,1);
        assert.equal(directReviews[0].localSource.parent,d);
        assert.equal(directReviews[0].localObservation,observation);
        assert.ok(submit()?.isConnected);
      }else{
        assert.equal(preflight(),null);
        assert.equal(submit(),null);
        assert.deepEqual(directReviews,[]);
      }
      assert.deepEqual(directStarts,[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    assert.ok(preflight()?.isConnected);
    assert.equal(submit(),null);
    assert.deepEqual(directReviews,[],"folder navigation may not contact the account");
    const domain=direction==="pair"?"happy:baidu:scheduled-pair:v1\x00":"happy:baidu:scheduled-upload:v1\x00";
    const review=createHash("sha256").update(domain).update(createHash("sha256").update(grantA).digest()).digest("hex");
    assert.deepEqual(directStarts,[]);
    const prepare=async()=>{
      const button=preflight();
      const count=directReviews.length;
      const attempt=button.click();
      await button.listeners.click();
      await attempt;
      await button.listeners.click();
      assert.deepEqual(directStarts,[],"review is not permission to start");
      assert.equal(directReviews.length,count+1);
      assert.deepEqual(directReviews.at(-1),{confirm:true,remoteFolder:"/approved",localObservation:observation,
        localSource:{parent:"root",parentRevision:1,version:3,generation:1},reviewedGrant:review});
      return submit();
    };
    if(kind.endsWith("-missing")){
      await preflight().click();
      assert.deepEqual(directReviews,[]);
      assert.equal(submit(),null);
      return;
    }
    const start=await prepare();
    if(kind.includes("-review-")){
      assert.equal(start,null);
      assert.equal(preflight(),null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    assert.ok(start?.isConnected);
    if(kind.startsWith("direct-outbound-retire-")){
      const reconnected=kind.endsWith("-reconnected");
      const poll=async(state,name="local.txt",revision="c".repeat(48),kept=0)=>{
        uploadReceipt={active:state==="waiting",state,source:"root",destination:"/approved",rounds:1,copied:0,kept,
          ...(["check-remote","check-prior"].includes(state)&&!kind.endsWith("-unnamed")&&!kind.endsWith("-expired")&&!reconnected?{checkUploadName:name,checkUploadReceiptRevision:revision}:{})};
        for(const refresh of intervals)await refresh();
        await tick();
        assert.equal(section.querySelector("[data-schedule-receipt]").dataset.state,state);
      };
      if(kind.endsWith("-expired")||reconnected){
        // The task receipt arrives before the separate directory status.
        // The server already withdrew the grant and withheld the filename.
        const original=section.querySelector("[data-schedule-choose]");
        grant=reconnected?grantB:null;
        holdFinishStatus=true;
        const terminal=kind.includes("-remote")?"check-remote":kind.includes("-prior")?"check-prior":"auth-failed";
        const refreshing=poll(terminal);
        await tick();
        assert.equal(typeof releaseFinishStatus,"function");
        await start.listeners.click();
        assert.deepEqual(directStarts,[],"old Start submitted while the revoked directory status was pending");
        assert.equal(start.isConnected,false);
        releaseFinishStatus();
        await refreshing;
        await tick();
        assert.equal(section.querySelector("[data-baidu-scheduled-check]"),null);
        assert.equal(original.isConnected,false,"the old directory controls must be retired");
        assert.equal(section.querySelector("[data-schedule-choose]").hidden,!reconnected);
        assert.equal(!!pane.querySelector("[data-baidu-directory-begin]"),!reconnected);
        assert.equal(submit(),null);
        assert.deepEqual(traces.filter(([,method])=>method==="POST").map(([path])=>path.split("/baidu/")[1]),["upload-schedule/review"]);
        assert.deepEqual(unexpected,[]);
        return;
      }
      let pending;
      if(kind.endsWith("-hashing")){
        pauseDigest=1;
        const gate=new Promise(resolve=>{digestReached=resolve;});
        pending=start.click();
        await Promise.race([gate,pending]);
        assert.equal(typeof digestGate,"function");
      }
      // A different tab can run this same schedule while a review is open.
      const running=kind.endsWith("-running");
      if(running)await poll("waiting");
      const finished=["stopped","complete","incomplete"].find(state=>kind.includes("-"+state));
      const terminal=finished??(running?"stopped":kind.includes("-remote")?"check-remote":kind.includes("-prior")?"check-prior":kind.includes("-account")?"upload-account-changed":kind.includes("-mount")?"pair-media-unavailable":"check-local");
      await poll(terminal);
      if(pending){digestGate();await pending;}
      await start.listeners.click();
      assert.deepEqual(directStarts,[],"old folder review survived a newer upload or media stop");
      assert.equal(start.isConnected,false);
      assert.equal(section.querySelector("[data-schedule-start]"),null);
      const reads=folderReads;
      await section.querySelector("[data-schedule-choose]").click();
      assert.equal(folderReads,reads+1);
      let fresh=await prepare();
      assert.ok(fresh?.isConnected);
      await poll(terminal);
      assert.equal(section.querySelector("[data-schedule-start]"),fresh,"unchanged receipt retired a fresh review");
      if(finished){
        // Same state and folders, but a different result from a later round.
        await poll(terminal,undefined,undefined,1);
        assert.equal(fresh.isConnected,false);
        await fresh.listeners.click();
        await section.querySelector("[data-schedule-choose]").click();
        fresh=await prepare();
      }
      if(["check-remote","check-prior"].includes(terminal)&&!kind.endsWith("-unnamed")){
        const check=()=>section.querySelector("[data-baidu-scheduled-check]");
        assert.match(check().textContent,/local[.]txt/);
        await poll(terminal,"local.txt","d".repeat(48));
        assert.equal(fresh.isConnected,false,"replacement job kept the same name but changed the receipt");
        await fresh.listeners.click();
        await section.querySelector("[data-schedule-choose]").click();
        fresh=await prepare();
        await poll(terminal,"another.txt");
        assert.equal(fresh.isConnected,false);
        await fresh.listeners.click();
        assert.match(check().textContent,/another[.]txt/);
        await section.querySelector("[data-schedule-choose]").click();
        fresh=await prepare();
      }
      assert.deepEqual(directStarts,[]);
      await fresh.click();
      await fresh.listeners.click();
      assert.deepEqual(directStarts,[{confirm:true,remoteFolder:"/approved",localSource:{parent:"root",parentRevision:1,version:3,generation:1},reviewedGrant:review,accountReview:reviewTicket}]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.endsWith("-replaced"))grant=grantB;
    if(kind.endsWith("-missing")){
      await start.click();
      assert.deepEqual(directStarts,[]);
    }else if(kind.endsWith("-hidden")||kind.endsWith("-reselect")){
      pauseDigest=1;
      const gate=new Promise(resolve=>{digestReached=resolve;});
      const attempt=start.click();
      await Promise.race([gate,attempt]);
      assert.equal(typeof digestGate,"function");
      if(kind.endsWith("-hidden")){setHidden(true);setHidden(false);}
      else await section.querySelector("[data-schedule-choose]").click();
      digestGate();
      await attempt;
      assert.deepEqual(directStarts,[]);
    }else{
      const attempt=start.click();
      await start.listeners.click();
      await attempt;
      await start.listeners.click();
      assert.deepEqual(directStarts,[{confirm:true,remoteFolder:"/approved",localSource:{parent:"root",parentRevision:1,version:3,generation:1},reviewedGrant:review,accountReview:reviewTicket}]);
      assert.equal(start.isConnected,false);
      if(kind.endsWith("-media"))assert.equal(feedback.textContent,direction==="pair"?"baiduPairMediaUnavailable":"baiduPresetLocalUnverified");
      if(kind.endsWith("-lost")||kind.includes("-ack-"))assert.equal(feedback.textContent,"baiduPresetStartOutcomeUnknown");
      if(kind.endsWith("-fresh"))assert.notEqual(feedback.textContent,"baiduPresetStartOutcomeUnknown");
      if(kind.endsWith("-replaced"))assert.equal(feedback.textContent,"baiduPresetStartRefused");
    }
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(pickerMode){
    const picker=panel.querySelector("[data-schedule-target]");
    const note=()=>picker.querySelector("[data-baidu-pair-location]");
    const save=()=>panel.querySelector("[data-baidu-preset-save]");
    const open=async()=>{
      await button({first:"choose",edit:"edit",saved:"use"}[pickerMode]).click();
      if(pickerMode!=="saved"&&pickerReply!=="root-profile")
        await picker.children.find(x=>x.textContent===child.name).click();
    };
    const initial=record;
    const pending=open();
    if(pickerReply==="late"){
      await tick();
      pairReceipt={state:"scanning",active:true,rounds:0};
      for(const refresh of intervals)await refresh();
      finishRead();
      await pending;
      assert.equal(note(),null);
      assert.equal(button("start"),null);
      assert.equal(save(),null);
      assert.equal(button("editSave"),null);
    }else{
      await pending;
      if(!["mounted","ordinary"].includes(pickerReply)){
        assert.equal(!!button("start"),false,"an unproven selection never arms a start");
        assert.equal(picker.querySelector("[data-baidu-schedule-review]"),null);
        assert.equal(!!save(),false,"an unproven selection never arms a first save");
        assert.equal(!!button("editSave"),false,"an unproven selection never arms a replacement");
        const warning=picker.querySelector("[data-baidu-preset-local-unverified]");
        assert.match(warning?.textContent??"",pickerReply==="read-only"?/只读/:/未启动/);
        assert.equal(note(),null);
        const reads=folderReads;
        for(const refresh of intervals)await refresh();
        assert.equal(folderReads,reads,"no background read or re-selection");
        pickerReply="mounted";
        await open();
      }
      assert.ok(note()?.isConnected,"show the applicable rule at the reviewed location");
      if(pickerReply==="ordinary")assert.match(note().textContent,/未标明挂载类型/);
      else assert.match(note().textContent,/唯一挂载标识.*停止/);
      assert.equal(!!button("start"),pickerMode==="saved");
      assert.equal(!!picker.querySelector("[data-baidu-schedule-review]"),pickerMode==="first");
      assert.equal(!!save(),pickerMode==="first");
      assert.equal(!!button("editSave"),pickerMode==="edit");
    }
    assert.equal(record,initial);
    assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(handoff){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const all=node=>[node,...node.children.flatMap(all)];
    const zip=handoff.includes("-export-");
    const browse=()=>pane.querySelector("[data-action=baidu-browse]").click();
    await browse();
    if(zip)for(const box of all(pane).filter(n=>n.type==="checkbox")){
      box.checked=true;box.listeners.change();
    }
    const original=zip?all(pane).find(n=>n.tag==="button"&&n.textContent===env.window.happyRegionalTranslate("export")+" (2)"):
      pane.querySelector("[data-action=baidu-download]");
    assert.ok(original);
    if(kind.importHandoff){
      const txt=key=>env.window.happyRegionalTranslate(key);
      const button=key=>all(pane).find(n=>n.tag==="button"&&n.textContent.startsWith(txt(key)));
      const choose=pane.querySelector("[data-action=baidu-import-choose]");
      const oldBrowse=pane.querySelector("[data-action=baidu-browse]");
      let opener=choose, confirm, pending, loading;
      if(kind.batchAck){
        for(const box of all(pane).filter(x=>x.type==="checkbox")){
          box.checked=true;box.listeners.change();
        }
        opener=button("batchOpen");
      }
      if(kind.latePicker){
        loading=opener.click();
        await navigationHeld;
      }else{
        await opener.click();
        await all(pane).find(n=>n.tag==="button"&&n.textContent===child.name).click();
        if(kind.batchAck)await button("batchPreview").click();
        confirm=kind.batchAck?button("batchCommit"):pane.querySelector("[data-action=baidu-import-confirm]");
        assert.ok(confirm?.isConnected);
        if(kind.sent){pending=confirm.click();if(!kind.batchAck)await tick();}
      }
      const trace=traces.length;
      if(handoff.endsWith("-before"))connectionRevision=revisionB;
      if(handoff.endsWith("-before-grant"))grant=grantB;
      await original.click();
      const valid=handoff.endsWith("-ok");
      if(kind.latePicker){releaseNavigation();await loading;}
      if(valid){
        assert.ok(confirm.isConnected);
        pending=confirm.click();
        if(!kind.batchAck)await tick();
      }else{
        if(confirm){
          const stale=confirm.listeners.click();
          assert.ok(!traces.slice(trace).some(([url])=>url.endsWith("/import-reviewed")||url.endsWith("/batch/commit")),
            "the old selection dispatched after the same list was retired");
          await stale;
        }
        assert.ok(!button("batchCommit")&&!button("batchPreview")&&!pane.querySelector("[data-action=baidu-import-confirm]"));
        await opener.listeners.click();
        await oldBrowse.listeners.click();
        assert.ok(pane.querySelector("[data-baidu-attachment-reload]"));
      }
      if(pending){
        if(kind.batchAck)deliver[0]();else finishSave();
        await pending;
        const lines=all(pane).map(n=>n.textContent||"").join(" ");
        assert.ok(lines.includes("root / new folder"));
        if(kind.save==="lost"||kind.batchAck==="lost")assert.ok(lines.includes(txt("importCheck")));
        else assert.ok(lines.includes(createHash("sha256").update(kind.batchAck?"keep.txt":"keep").digest("hex")));
      }
      const wanted=handoff.includes("-before")?["status"]:handoff.endsWith("-expired")?["status","download"]:["status","download","status"];
      if(valid)wanted.push(...(kind.batchAck?["batch/commit"]:["status","import-reviewed"]));
      assert.deepEqual(traces.slice(trace).map(([url])=>url.split("/baidu/")[1]),wanted);
      if(!valid&&!handoff.endsWith("-expired")){
        await pane.querySelector("[data-baidu-attachment-reload]").click();
        await browse();
        await pane.querySelector("[data-action=baidu-import-choose]").click();
        assert.ok(pane.querySelector("[data-action=baidu-import-confirm]"));
        assert.deepEqual(traces.slice(trace).filter(([,m])=>m==="POST").map(([url])=>url.split("/baidu/")[1]),wanted.filter(x=>x==="download"));
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.attachmentServerReview){
      const at=traces.length;
      await original.click();
      assert.deepEqual(traces.slice(at).map(([url])=>url.split("/baidu/")[1]),["status",zip?"export":"download"]);
      assert.equal(original.isConnected,false);
      assert.ok(pane.querySelector("[data-baidu-attachment-reload]"));
      assert.deepEqual(savedNames,[]);
      await original.click();
      assert.deepEqual(traces.slice(at).map(([url])=>url.split("/baidu/")[1]),["status",zip?"export":"download"]);
      return;
    }

    if(handoff.endsWith("-before"))connectionRevision=revisionB;
    if(handoff.endsWith("-before-grant"))grant=grantB;
    if(handoff.endsWith("-before-move"))setupFolder="/else";
    if(handoff.endsWith("-before-failure"))failStatus=true;
    const post=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url.split("/baidu/")[1]);
    const offset=traces.length;
    if(handoff.endsWith("-late")){
      pauseDigest=1;
      const reached=new Promise(resolve=>digestReached=resolve);
      const pending=original.click();
      await reached;
      await browse();
      digestGate();
      await pending;
    }else await original.click();
    const happy=handoff.endsWith("-ok");
    assert.deepEqual(savedNames,happy?[zip?"Happy-baidu-export.zip":"keep.txt"]:[]);
    const expected=handoff.includes("-before")?[]:[zip?"export":"download"];
    assert.deepEqual(post(),expected);
    if(happy){
      assert.deepEqual(traces.slice(offset).map(([url])=>url.split("/baidu/")[1]),["status",expected[0],"status"]);
    }else if(handoff.endsWith("-late")){
      assert.ok(pane.querySelector("[data-action=baidu-download]"));
    }else{
      assert.equal(original.isConnected,false);
      const reload=pane.querySelector("[data-baidu-attachment-reload]");
      assert.ok(reload);
      if(handoff.endsWith("-expired"))assert.equal(feedback.textContent,env.window.happyRegionalTranslate("baiduBrowseGrantExpired"));
      failStatus=false;
      await reload.click();
      await original.click();
      assert.deepEqual(post(),expected);
      assert.equal(traces.filter(([url])=>url.endsWith("/baidu/list")).length,1);
      assert.deepEqual(savedNames,[]);
    }
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(disconnecting){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const disconnect=()=>pane.querySelector("[data-baidu-directory-disconnect]");
    const retry=()=>pane.querySelector("[data-baidu-disconnect-recheck]");
    if(plainBaidu){
      const old=pane.querySelector("[data-baidu-read-disconnect]");
      assert.ok(old);
      const before=traces.length;
      const pending=old.click();
      await old.listeners.click();
      finishDisconnect();
      await pending;
      assert.equal(feedback.textContent,"disconnected");
      assert.deepEqual(traces.slice(before).filter(([,method])=>method==="POST"),[["/api/cloud-storage/baidu/disconnect","POST"]]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const old=disconnect();
    if(kind==="disconnect-legacy"){
      const before=traces.length;
      await old.click();
      assert.ok(retry());
      assert.equal(button("use"),null);
      connectionRevision=revisionB;
      await retry().click();
      await tick();
      assert.ok(disconnect());
      assert.deepEqual(traces.slice(before).filter(([,m])=>m==="POST"),[]);
      return;
    }
    await button("use").click();
    const start=button("start");
    assert.ok(start?.isConnected);
    const before=traces.length;
    if(kind==="disconnect-stale")connectionRevision=revisionB;
    const pending=old.click();
    assert.equal(start.isConnected,false);
    assert.equal(disconnect(),null);
    await start.listeners.click();
    await old.listeners.click();
    assert.equal(traces.length,before+1);
    failStatus=kind==="disconnect-ack"||kind==="disconnect-replaced";
    finishDisconnect();
    await pending;
    await tick();
    if(failStatus){
      assert.ok(retry());
      assert.equal(button("use"),null);
      assert.equal(disconnect(),null);
      assert.notEqual(feedback.textContent,"disconnected");
      for(const fn of intervals)await fn();
      assert.equal(button("use"),null);
      failStatus=false;
      invalidGrant="owner";
      await retry().click();
      assert.ok(retry());
      assert.equal(disconnect(),null);
      assert.equal(button("use"),null);
      await pane.querySelector("[data-baidu-setup-refresh]").click();
      assert.ok(retry());
      assert.equal(button("use"),null);
      invalidGrant=true;
      await retry().click();
      assert.ok(retry());
      assert.equal(disconnect(),null);
      assert.equal(button("use"),null);
      invalidGrant=false;
      const recheck=retry();
      await recheck.click();
      await tick();
      await recheck.listeners.click();
    }
    assert.equal(retry(),null);
    assert.equal(button("start"),null);
    assert.equal(!!button("use"),!!grant);
    assert.equal(!!disconnect(),!!grant);
    assert.equal(!!pane.querySelector("[data-baidu-directory-begin]"),!grant&&!awaiting);
    assert.equal(feedback.textContent,kind==="disconnect-ack"?"disconnected":
      kind==="disconnect-busy"?"baiduDisconnectPendingStop":
      ["disconnect-stale","disconnect-pending"].includes(kind)?"baiduDisconnectNoChange":"baiduDisconnectUnconfirmed");
    await start.listeners.click();
    await old.listeners.click();
    assert.deepEqual(traces.slice(before).filter(([,method])=>method==="POST"),[["/api/cloud-storage/baidu/disconnect","POST"]]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(custody){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const refresh=pane.querySelector("[data-baidu-setup-refresh]");
    const reload=()=>pane.querySelector("[data-baidu-setup-reload]");
    if(modeFixture){
      assert.ok(!pane.querySelector("[data-baidu-mode-review]"),"ambient status must not issue a mode control");
      await refresh.click();
      await tick();
      const review=pane.querySelector("[data-baidu-mode-review]");
      assert.ok(review?.isConnected);
      await review.click();
      assert.deepEqual(modePosts,[]);
      const confirm=pane.querySelector("[data-baidu-mode-confirm]");
      assert.ok(confirm?.isConnected);
      await confirm.click();
      await confirm.listeners.click();
      await tick();
      assert.equal(modePosts.length,1,JSON.stringify({traces,unexpected,notice:feedback.textContent}));
      assert.equal(pane.querySelector("[data-baidu-setup]").dataset.mode,
        kind==="setup-mode-unknown"?"mode-change-unconfirmed":"managed-manual-upload");
      assert.ok(!pane.querySelector("[data-baidu-mode-review]"));
      assert.match(feedback.textContent,/(?:lost|unknown)$/.test(kind)?/结果未确认/:/已保存/);
      if(kind==="setup-mode-unknown"){
        await refresh.click();
        await tick();
        assert.match(pane.querySelector("[data-baidu-setup]").textContent,/定时任务不能重新启动/);
        assert.doesNotMatch(pane.querySelector("[data-baidu-setup]").textContent,/已由主机配置为手动上传/);
        assert.ok(!pane.querySelector("[data-baidu-mode-review]"));
      }
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[["/api/cloud-storage/baidu/setup/mode","POST"]]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(restored){
      const poll=async()=>{for(const fn of intervals)await fn();};
      const retry=()=>panel.querySelector("[data-baidu-preset-recheck]");
      const reads=()=>traces.filter(([path])=>path.endsWith("/pair-preset")).length;
      const choose=button("choose");
      assert.equal(choose.hidden,false);
      if(restored==="unavailable")assert.ok(retry());
      ready=false;
      await poll();
      assert.equal(choose.hidden,true);
      assert.ok(!retry());
      const before=reads();
      record=restored==="absent"?null:original;
      presetReadIssue=["retry","late"].includes(restored)?"unavailable":"";
      if(restored==="grant")grant=grantB;
      if(restored==="active")pairReceipt={active:true,state:"waiting"};
      ready=true;
      await poll();
      if(restored==="active"){
        assert.equal(reads(),before);
        assert.equal(choose.hidden,true);
        assert.ok(!button("use"));
        pairReceipt={active:false,state:"idle"};
        await poll();
      }
      assert.equal(reads(),before+1,"restoring the schedule must retire the old unavailable or empty preset");
      if(["retry","late"].includes(restored)){
        assert.ok(retry());
        assert.equal(choose.hidden,true);
        await choose.listeners.click();
        assert.equal(folderReads,0);
        await poll();
        assert.equal(reads(),before+1,"failed readback remains explicitly retryable");
        presetReadIssue="";
        if(restored==="late"){
          holdFinishStatus=true;
          const pending=retry().click();
          await tick();
          assert.equal(typeof releaseFinishStatus,"function");
          ready=false;
          await poll();
          releaseFinishStatus();
          await pending;
          assert.ok(!button("use"));
          assert.equal(choose.hidden,true);
          ready=true;
          await poll();
        }else await retry().click();
      }
      if(restored==="grant"){
        assert.ok(!button("use"));
        assert.ok(panel.querySelector("[data-baidu-preset-reload]"));
        assert.equal(choose.hidden,true);
      }else{
        assert.equal(!!button("use")?.isConnected,!!record);
        assert.equal(choose.hidden,false);
        assert.equal(folderReads,0);
        await choose.click();
        assert.equal(!!panel.querySelector("[data-baidu-preset-save]"),!record,"only a new empty read permits first-save");
      }
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(coldSetup){
      const check=available=>{
        assert.ok(button("paused")?.isConnected);
        assert.equal(!!panel.querySelector("[data-baidu-preset-read-only]"),!available);
        assert.equal(!!panel.querySelector("[data-baidu-preset-reconnect]"),available);
        assert.ok(panel.querySelector("[data-baidu-preset-local-check]"));
        assert.ok(pane.querySelector("[data-baidu-directory-begin]"));
        assert.equal(button("use"),null);
        assert.equal(button("edit"),null);
        assert.equal(button("start"),null);
        assert.equal(button("choose")?.hidden??true,true);
        assert.equal(pane.querySelector("[data-action=baidu-device-batch-open]"),null);
      };
      const initial=ready;
      check(initial);
      await refresh.click();
      assert.equal(reload(),null);
      ready=!initial;
      await refresh.click();
      check(initial);
      const old=reload();
      assert.ok(old,"the owner can reload changed storage before consenting");
      awaiting=true;
      await refresh.click();
      assert.equal(reload(),null,"a pending review must stay in place");
      const before=traces.length;
      await old.listeners.click();
      assert.equal(traces.length,before);
      awaiting=false;
      await refresh.click();
      assert.ok(reload());
      if(kind==="setup-cold-stale"){
        holdFinishStatus=true;
        const late=reload().click();
        await tick();
        assert.equal(typeof releaseFinishStatus,"function");
        ready=initial;
        await refresh.click();
        releaseFinishStatus();
        await late;
        assert.equal(reload(),null);
        check(initial);
        ready=!initial;
        await refresh.click();
      }
      if(kind==="setup-cold-changed"){
        setupFolder="/different";
        await reload().click();
        check(initial);
        await refresh.click();
        assert.equal(reload(),null);
        setupFolder="/approved";
        unknownCustody=true;
        await refresh.click();
        assert.equal(reload(),null);
        unknownCustody=false;
        await refresh.click();
        grant=grantB;
        await reload().click();
        check(initial);
        assert.equal(reload(),null);
        grant=null;
        await refresh.click();
      }
      if(kind==="setup-cold-flap")ready=initial;
      if(kind==="setup-cold-retry"){
        failStatus=true;
        await reload().click();
        check(initial);
        failStatus=false;
        await refresh.click();
      }
      await reload().click();
      await tick();
      check(ready);
      assert.equal(reload(),null);
      assert.deepEqual(traces.filter(([path,m])=>m!=="GET"||path.endsWith("/list")||path.startsWith("/api/files/")),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(localJob){
      const stop=()=>pane.querySelector("[data-baidu-local-pair-stop]");
      const view=()=>pane.querySelector("[data-baidu-local-pair-state]");
      const posts=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url);
      if(liveLoss){
        assert.equal(stop(),null);
        const normal=panel.querySelector("[data-schedule-stop]");
        assert.equal(normal.hidden,false);
        ready=false;
        for(const fn of intervals)await fn();
        assert.equal(normal.hidden,true);
        await normal.listeners.click();
        assert.deepEqual(posts(),[]);
        for(const fn of intervals)await fn();
        assert.equal(traces.filter(([path])=>path.endsWith("/pair-schedule/local-status")).length,1);
      }
      if(initialLoss||staleIdle){
        const choose=panel.querySelector("[data-schedule-choose]");
        if(staleIdle){
          assert.equal(choose.hidden,false);
          await choose.click();
          assert.ok(panel.querySelector("[data-baidu-schedule-review]"));
          ready=false;
          for(const fn of intervals)await fn();
        }
        assert.ok(stop(),"a missing mount must not hide an already running job");
        assert.equal(choose.hidden,true);
        const reads=folderReads;
        await choose.listeners.click();
        assert.equal(folderReads,reads);
        assert.equal(panel.querySelector("[data-schedule-start]"),null);
        assert.equal(panel.querySelector("[data-baidu-schedule-review]"),null);
        for(const fn of intervals)await fn();
        assert.equal(traces.filter(([path])=>path.endsWith("/pair-schedule/local-status")).length,1);
      }
      const old=stop();
      assert.ok(old,"owner can reach an existing job without upload storage");
      if(delayedLocal){
        holdLocal=true;
        const pending=refresh.click();
        await tick();
        assert.equal(typeof releaseLocal,"function");
        // The journal returns and a newer normal poll has already observed
        // that the old job is gone, before its last local GET arrives.
        ready=true;
        job="";
        pairReceipt={...completedPair,state:"stopped",totalUploaded:3,totalImported:2};
        for(const fn of intervals)await fn();
        assert.equal(view(),null);
        releaseLocal();
        await pending;
        assert.equal(!!stop(),false,"do not resurrect a retired worker's stop control");
        assert.equal(!!view(),false,"do not put the stale worker totals back");
        assert.equal(panel.querySelector("[data-schedule-choose]").hidden,false);
        await old.listeners.click();
        // Losing custody again must still offer the current worker, never
        // the retired one. No new action or automatic retry is requested.
        job="f".repeat(64);
        ready=false;
        for(const fn of intervals)await fn();
        assert.ok(stop()?.isConnected);
        assert.equal(view().dataset.baiduLocalPairState,"waiting");
        assert.equal(traces.filter(([path])=>path.endsWith("/pair-schedule/local-status")).length,3);
        assert.deepEqual(posts(),[]);
        assert.deepEqual(unexpected,[]);
        return;
      }
      assert.match(view().textContent,/3.*2/);
      assert.equal(!!panel.querySelector("[data-schedule-choose]")?.hidden,liveLoss||initialLoss||staleIdle);
      job="e".repeat(64);
      await refresh.click();
      await old.listeners.click();
      assert.deepEqual(posts(),[]);
      let oldPoll;
      if(staleIdle){
        ready=true;
        holdPairRefresh=true;
        oldPoll=Promise.all(intervals.map(fn=>fn()));
        assert.equal(typeof releasePairRefresh,"function");
      }
      const current=stop();
      const pending=current.click();
      await current.listeners.click();
      assert.deepEqual(posts(),["/api/cloud-storage/baidu/pair-schedule/local-stop"]);
      assert.equal(stop(),null);
      if(kind==="setup-job-refresh"){
        await refresh.click();
        assert.ok(view(),"refresh must not lose an in-flight local stop");
        assert.equal(stop(),null);
      }
      if(initialLoss||staleIdle){
        ready=true;
        for(const fn of intervals)await fn();
        assert.ok(view(),"the returned mount must not hide a pending stop");
        assert.equal(panel.querySelector("[data-schedule-choose]").hidden,true);
      }
      completeStop();
      await pending;
      if(staleIdle){
        releasePairRefresh();
        await oldPoll;
      }
      assert.equal(view().dataset.baiduLocalPairState,job?"unconfirmed":"drained");
      await current.listeners.click();
      assert.equal(posts().length,1);
      if(initialLoss||staleIdle){
        for(const fn of intervals)await fn();
        assert.equal(view(),null);
        assert.equal(panel.querySelector("[data-schedule-choose]").hidden,false);
        assert.equal(posts().length,1);
        assert.deepEqual(unexpected,[]);
        return;
      }
      await refresh.click();
      assert.equal(!!stop(),!!job);
      assert.equal(view().dataset.baiduLocalPairState,job?"waiting":"check-remote");
      assert.equal(posts().length,1);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const check=(writable)=>{
      const label=env.window.happyRegionalTranslate("baiduUploadOpen");
      assert.equal(pane.children.some(x=>x.children.some(y=>y.textContent===label)),writable);
      assert.equal(!!pane.querySelector("[data-action=baidu-device-batch-open]"),writable&&!manualOnly);
      assert.equal(!!panel.querySelector("[data-schedule-choose]"),writable&&!manualOnly);
    };
    check(ready);
    await refresh.click();
    assert.equal(reload(),null);
    ready=!ready;
    await refresh.click();
    check(!ready); // The health probe must not discard a pending selection or receipt.
    const first=reload();
    assert.ok(first,"offer an explicit action reload after custody changes");
    ready=!ready;
    await refresh.click();
    assert.equal(reload(),null);
    const before=traces.length;
    await first.listeners.click();
    assert.equal(traces.length,before,"a detached reload cannot discard a newer review");
    ready=!ready;
    await refresh.click();
    if(kind==="setup-retry"){
      failStatus=true;
      await reload().click();
      check(false);
      failStatus=false;
      await refresh.click();
      assert.ok(reload(),"allow retry after a failed local status read");
    }
    if(kind==="setup-flap")ready=false;
    await reload().click();
    await tick();
    check(ready); // Read fresh session capabilities; never infer them from a previous check.
    assert.equal(reload(),null);
    assert.deepEqual(traces.filter(([path,m])=>m!=="GET"||path.endsWith("/list")),[]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(direct){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const query=id=>pane.querySelector("[data-baidu-verify-"+id+"]");
    const single=direct.startsWith("single")||direct==="wrong";
    const files=["first","other"].slice(0,single?1:2).map((bytes,i)=>new File([bytes],originals[i].name));
    const posts=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url.split("/baidu/")[1]);
    await query("file-open").click();
    const field=query("file-input"),run=query("file-run");
    field.files=files;
    if(holdOriginal){
      delayedOriginal=true;
      const old=run.click();
      const deadline=Date.now()+3000;
      while(delayedOriginal===true&&Date.now()<deadline)await new Promise(resolve=>setTimeout(resolve,5));
      assert.equal(typeof delayedOriginal,"function");
      await query("file-open").click();
      grant=grantB;
      const fresh=query("file-input");
      fresh.files=files;
      await query("file-run").click();
      delayedOriginal();
      await old;
      assert.ok(query("reload")?.isConnected);
      assert.deepEqual(posts(),[]);
      assert.equal(compareBatchReads,0);
      assert.equal(query("file-input"),null);
      return;
    }
    if(direct==="before")grant=grantB;
    if(direct==="move")setupFolder="/elsewhere";
    if(direct==="hash"){
      const read=files[1].arrayBuffer.bind(files[1]);
      files[1].arrayBuffer=async()=>{grant=grantB;return read();};
    }
    const done=run.click();
    if(invalidSingle==="delayed"){
      while(!finishRead)await tick();
      field.listeners.change();
      await run.click();
      finishRead();
      await done;
      assert.equal(query("file-result")?.dataset.baiduVerifyFileResult,"equal");
      assert.equal(query("unconfirmed"),null);
      assert.deepEqual(posts(),["verify-file","verify-file"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(direct==="late"){
      while(!finishRead)await tick();
      await query("file-open").click();
      finishRead();
    }
    await done;
    const skipped=["before","hash","move"].includes(direct);
    assert.deepEqual(posts(),skipped?[]:[single?"verify-file":"verify-files"]);
    if(invalidSingle){
      assert.equal(query("file-result"),null,"no verdict for a noncanonical comparison");
      assert.ok(query("unconfirmed")?.isConnected);
      assert.equal(field.value,"");
      await run.listeners.click();
      assert.deepEqual(posts(),["verify-file"],"no retry with the retired selection");
      field.files=files;
      field.listeners.change();
      await run.click();
      assert.equal(query("file-result")?.dataset.baiduVerifyFileResult,"equal");
      assert.equal(query("unconfirmed"),null);
      assert.deepEqual(posts(),["verify-file","verify-file"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(!skipped&&!single){
      assert.equal(compareBatchReads,direct==="between"?0:1,"fresh replacement directory must never receive an earlier selection");
    }
    if(direct==="between"){
      const at=traces.findIndex(([url])=>url.endsWith("/verify-files"));
      assert.deepEqual(traces.slice(at+1),[],"no extra read after a definite grant mismatch");
    }
    if(!skipped)assert.deepEqual(payloadSeen,single?{...originals[0],grant:grantA}:{files:originals,grant:grantA});
    assert.deepEqual(pane.querySelectorAll("[data-baidu-verify-row]").map(x=>x.dataset.baiduVerifyRow),
      direct==="single"?["equal"]:direct==="multi"?["equal","conflict"]:[]);
    if(direct==="wrong"||direct==="wrong-batch")assert.ok(query("account-unverified"));
    else if(!["single","multi","late"].includes(direct)){
      assert.equal(!!query("file-input"),false);
      grant=grantB;failStatus=false;setupFolder="/approved";
      await query("reload").click();
      await tick();
      await run.listeners.click();
      assert.ok(query("file-open")?.isConnected);
      assert.equal(!!query("file-input"),false);
      assert.deepEqual(posts(),skipped?[]:[single?"verify-file":"verify-files"]);
    }
    if(direct==="late")assert.ok(query("file-input")?.isConnected);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(orphan){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const action=key=>pane.querySelector("[data-action=baidu-device-batch-"+key+"]");
    const posts=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url.split("/baidu/")[1]);
    const files=["first","other"].map((bytes,i)=>new File([bytes],originals[i].name));
    await action("open").click();
    const picker=pane.querySelector("[data-baidu-device-batch-files]");
    picker.files=files;
    if(batchAuth){
      const preview=action("preview");
      if(batchAuth==="before")grant=grantB;
      if(batchAuth==="hash"){
        const read=files[1].arrayBuffer.bind(files[1]);
        files[1].arrayBuffer=async()=>{grant=grantB;return read();};
      }
      await preview.click();
      const skipped=["before","hash"].includes(batchAuth);
      const confirmed=!skipped&&!["during","redirect-review","refused-review"].includes(batchAuth);
      const confirm=action("confirm");
      assert.equal(!!confirm,confirmed,"review belongs to the grant displayed when choosing the files");
      const expected=skipped?[]:["device-batch/preview"];
      assert.deepEqual(posts(),expected);
      if(confirm){
        if(batchAuth==="current")await preview.listeners.click();
        if(batchAuth==="replaced")grant=grantB;
        if(batchAuth==="expired")grant=null;
        if(batchAuth==="failed")failStatus=true;
        if(batchAuth==="folder")setupFolder="/other";
        if(batchAuth==="redirect-status")redirectStatus=true;
        if(batchAuth==="blocked")batchWritable=false;
        if(batchAuth==="late")holdFinishStatus=true;
        const commit=confirm.click();
        if(batchAuth==="late"){
          await tick();
          assert.equal(typeof releaseFinishStatus,"function");
          await action("open").click();
          releaseFinishStatus();
        }
        await commit;
        await confirm.listeners.click();
      }
      if(batchAuth==="current"){
        expected.push("device-batch/commit");
        assert.equal(pane.querySelectorAll("[data-baidu-device-batch-status=stored]").length,2);
      }else if(batchAuth==="late"){
        assert.ok(pane.querySelector("[data-baidu-device-batch-files]"));
        assert.equal(pane.querySelector("[data-baidu-device-batch-reload]"),null);
      }else{
        assert.equal(!!action("confirm"),false);
        const reload=pane.querySelector("[data-baidu-device-batch-reload]");
        assert.ok(reload?.isConnected);
        grant=grantB;failStatus=false;redirectStatus=false;batchWritable=true;setupFolder="/approved";
        await reload.click();
        await tick();
        await preview.listeners.click();
        assert.ok(action("open")?.isConnected);
        assert.equal(!!action("confirm"),false);
        assert.equal(!!pane.querySelector("[data-baidu-device-batch-files]"),false,"fresh consent cannot inherit files");
      }
      assert.equal(acceptedBatch,batchAuth==="current");
      assert.deepEqual(posts(),expected,"no body on displaced, detached or unverified consent");
      assert.deepEqual(unexpected,[]);
      return;
    }
    await action("preview").click();
    const confirm=action("confirm");
    if(settling){
      const open=action("open");
      const cancel=confirm.parent.children.find(n=>n.tag==="button"&&n!==confirm);
      const routes=["device-batch/preview"];
      if(settling==="draft"||settling==="checking"){
        holdFinishStatus=settling==="checking";
        const pending=holdFinishStatus?confirm.click():null;
        await tick();
        await cancel.click();
        if(pending){releaseFinishStatus();await pending;}
        assert.equal(action("confirm"),null);
        await confirm.listeners.click();
      }else{
        const sent=confirm.click();
        await tick();
        assert.equal(typeof finishDeviceBatch,"function");
        routes.push("device-batch/commit");
        if(settling==="cancel")await cancel.listeners.click();
        else if(!["accepted","redirected"].includes(settling))await open.click();
        assert.equal(confirm.isConnected,true,"submitted batch must keep its receipt panel");
        await confirm.listeners.click();
        finishDeviceBatch();
        await sent;
        assert.ok(!open.hidden&&!open.disabled);
        const rows=pane.querySelectorAll("[data-baidu-device-batch-status]");
        const lost=["lost","accepted","redirected"].includes(settling);
        assert.deepEqual(rows.map(row=>row.dataset.baiduDeviceBatchStatus),lost?["unknown","unknown"]:
          settling==="partial"?["unknown","not-attempted"]:["stored","stored"]);
        for(const [i,row] of rows.entries()){
          assert.ok(row.textContent.includes(originals[i].name));
          if(settling!=="partial")assert.ok(row.children.some(n=>n.textContent?.includes(originals[i].sha256)));
          if(lost)assert.ok(row.querySelector("[data-baidu-device-batch-recovery]"));
        }
        if(settling==="partial")assert.ok(pane.querySelector("[data-baidu-device-batch-verify]"));
      }
      await open.click();
      assert.ok(pane.querySelector("[data-baidu-device-batch-files]"));
      await confirm.listeners.click();
      await cancel.listeners.click();
      assert.ok(pane.querySelector("[data-baidu-device-batch-files]"));
      assert.deepEqual(posts(),routes);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await confirm.click();
    await confirm.listeners.click();
    assert.equal(acceptedBatch,true,"the upload reached the transport with the original bytes and review");
    assert.deepEqual(posts(),["device-batch/preview","device-batch/commit"]);
    const rows=pane.querySelectorAll("[data-baidu-device-batch-status]");
    assert.deepEqual(rows.map(row=>row.dataset.baiduDeviceBatchStatus),["unknown","unknown"],
      "a lost or mismatched reply must preserve all reviewed items without claiming a write");
    for(const [i,row] of rows.entries()){
      assert.ok(row.textContent.includes(originals[i].name));
      assert.ok(row.children.some(n=>n.textContent?.includes(originals[i].sha256)));
      await row.querySelector("[data-baidu-device-batch-recovery]").click();
      const input=row.querySelector("[data-baidu-verify-file-input]");
      const verify=row.querySelector("[data-baidu-verify-file-run]");
      input.files=[new File(["wrong"],originals[i].name)];
      await verify.click();
      assert.ok(row.querySelector("[data-baidu-manual-recovery-mismatch]"));
      assert.equal(posts().length,2+i,"same name and length but different bytes stay local");
      input.files=[files[i]];
      await verify.click();
      if(kind==="orphan-swapped"){
        assert.equal(row.querySelector("[data-baidu-verify-file-result]"),null);
        assert.equal(row.querySelector("[data-baidu-verify-file-run]"),null);
        assert.ok(row.children.some(n=>n.textContent?.includes(originals[i].sha256)));
        assert.equal(row.dataset.baiduDeviceBatchStatus,"unknown");
        await verify.listeners.click();
        continue;
      }
      if(i===0)assert.ok(row.querySelector("[data-baidu-verify-file-result=equal]"));
      else{
        assert.equal(row.querySelector("[data-baidu-verify-file-run]"),null);
        await verify.listeners.click();
      }
      assert.equal(row.dataset.baiduDeviceBatchStatus,"unknown","matching content is not upload proof");
    }
    assert.deepEqual(posts(),["device-batch/preview","device-batch/commit","verify-file",...(kind==="orphan-swapped"?[]:["verify-file"])]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(batch){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const all=node=>[node,...node.children.flatMap(all)];
    const control=key=>all(pane).find(x=>x.tag==="button"&&x.textContent.startsWith(env.window.happyRegionalTranslate(key)));
    await pane.querySelector("[data-action=baidu-browse]").click();
    if(batchAck){
      const boxes=all(pane).filter(x=>x.type==="checkbox");
      for(const box of boxes){box.checked=true;box.listeners.change();}
      const stage=async local=>{
        await control("batchOpen").click();
        if(local)await all(pane).find(x=>x.tag==="button"&&x.textContent===child.name).click();
        await control("batchPreview").click();
        return control("batchCommit");
      };
      const rows=node=>all(node).filter(x=>x.dataset.batchStatus).map(x=>x.dataset.batchStatus);
      const receipts=()=>pane.querySelectorAll("[data-baidu-batch-receipt]");
      const lines=node=>all(node).map(x=>x.textContent||"").join(" ");
      if(kind.importLibrary){
        await control("batchOpen").click();
        if(kind.importLibrary==="swapped")await all(pane).find(x=>x.tag==="button"&&x.textContent===child.name).click();
        assert.ok(!control("batchPreview"),"offered a different library");
        assert.deepEqual(batches,[]);
        return;
      }
      const first=await stage(true);
      if(batchAck==="pinned"){
        assert.ok(first);
        const pending=first.click();
        deliver[0]();
        await pending;
        assert.equal(batches.length,2);
        for(const body of batches){
          assert.deepEqual(body.review,{folder:"/approved",revision:revisionA,grant:grantA});
          assert.equal(body.localObservation,observation);
        }
        assert.equal(batches[0].selection,undefined);
        assert.equal(batches[1].selection,"p".repeat(43));
        assert.deepEqual(rows(pane),["stored","stored","stored"]);
        return;
      }
      if(batchAck.startsWith("fake-")){
        assert.ok(!first);
        assert.deepEqual(rows(pane),[]);
        assert.equal(commits.length,0);
        return;
      }
      const pending=first.click();
      await first.listeners.click();
      assert.equal(commits.length,1);
      if(batchAck.startsWith("reverse")){
        boxes[2].checked=false;boxes[2].listeners.change();
        const other=await stage(false);
        const second=other.click();
        deliver[1]();
        await second;
        assert.deepEqual(rows(pane),["stored","stored"]);
      }
      if(batchAck==="detach")await pane.querySelector("[data-baidu-directory-disconnect]").click();
      if(batchAck==="cap-pending"){
        const waiting=[pending];
        for(let i=1;i<17;i++)waiting.push((await stage(true)).click());
        assert.equal(commits.length,16);
        assert.equal(receipts().length,16);
        assert.ok(lines(pane).includes(env.window.happyRegionalTranslate("baiduBatchReceiptsFull")));
        for(const settle of deliver.reverse())settle();
        await Promise.all(waiting);
        assert.equal(receipts().length,16);
        assert.equal(rows(pane).length,48);
        return;
      }
      deliver[0]();
      await pending;
      await first.listeners.click();
      if(batchAck==="detach"){
        assert.equal(receipts().length,0);
        assert.deepEqual(rows(pane),[]);
        assert.ok(!lines(pane).includes("keep.txt"));
        return;
      }
      if(batchAck==="capacity"||batchAck==="recycle"){
        for(let i=1;i<17;i++){
          const next=await stage(true);
          const done=next.click();
          deliver[i]?.();
          await done;
        }
        assert.equal(commits.length,batchAck==="capacity"?16:17);
        assert.equal(receipts().length,16);
        assert.equal(receipts()[0].dataset.baiduBatchReceipt,"unconfirmed");
        return;
      }
      const partial=["reverse","partial"].includes(batchAck);
      const want=batchAck==="skipped"?["stored","check-destination","exists"]:partial?["stored","check-destination","not-run"]:
        batchAck==="ok"?["stored","stored","stored"]:batchAck==="unavailable"?["source-unavailable","stored","stored"]:[];
      assert.deepEqual(rows(pane),batchAck.startsWith("reverse")?[...want,"stored","stored"]:want);
      const saved=receipts()[0];
      assert.ok(saved?.isConnected);
      assert.ok(lines(saved).includes("root / new folder"));
      for(const entry of entries)assert.ok(lines(saved).includes(entry.name));
      if(batchAck==="retired"){
        assert.equal(saved.dataset.baiduBatchReceipt,"settled");
        assert.ok(lines(saved).includes(env.window.happyRegionalTranslate("baiduManualImportChanged")));
      }else if(!want.length){
        assert.equal(saved.dataset.baiduBatchReceipt,"unconfirmed");
        assert.ok(lines(saved).includes(env.window.happyRegionalTranslate("importCheck")));
        assert.ok(!lines(saved).includes("SHA-256"));
      }else if(partial)assert.ok(lines(saved).includes(createHash("sha256").update("keep.txt").digest("hex")));
      if(batchAck.startsWith("reverse")){
        assert.deepEqual(rows(receipts()[1]),["stored","stored"]);
        assert.ok(!lines(receipts()[1]).includes(child.name));
      }
      assert.equal(commits.length,batchAck.startsWith("reverse")?2:1);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(target){
      const open=async()=>{
        if(kind.multi){
          const boxes=all(pane).filter(x=>x.type==="checkbox");
          for(const box of boxes){box.checked=true;box.listeners.change();}
          await control("batchOpen").click();
        }else await pane.querySelector("[data-action=baidu-import-choose]").click();
      };
      let departed;
      const walk=async()=>{
        await open();
        for(const name of [child.name,leaf.name]){
          const next=all(pane).find(x=>x.tag==="button"&&x.textContent===name);
          departed??=next;
          await next.click();
        }
      };
      const action=()=>kind.multi?control("batchPreview"):pane.querySelector("[data-action=baidu-import-confirm]");
      const posts=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url.split("/baidu/")[1]);
      await walk();
      if(!["mounted","ordinary"].includes(target)){
        assert.ok(!action(),"changed path was offered for approval: "+target);
        assert.deepEqual(posts(),[]);
        assert.ok(all(pane).some(x=>x.textContent===env.window.happyRegionalTranslate("importUnavailable")));
        await walk();
      }
      assert.ok(all(pane).some(x=>x.textContent?.includes("root / new folder / photos")));
      assert.deepEqual(posts(),[]);
      const send=action(), before=traces.length;
      await departed.listeners.click();
      assert.equal(traces.length,before,"retired breadcrumb replaced the new destination");
      assert.equal(action(),send);
      await send.click();
      if(kind.multi)await control("batchCommit").click();
      await send.listeners.click();
      assert.deepEqual(posts(),kind.multi?["batch/preview","batch/commit"]:["import-reviewed"]);
      assert.deepEqual(unexpected,[]);
      if(!kind.multi)assert.ok(all(pane).some(x=>x.textContent===env.window.happyRegionalTranslate("importSuccess")));
      return;
    }
    if(save){
      const choose=pane.querySelectorAll("[data-action=baidu-import-choose]");
      await choose[0].click();
      if(!kind.importLibrary||kind.importLibrary==="swapped")
        await all(pane).find(x=>x.tag==="button"&&x.textContent===child.name).click();
      if(kind.importLibrary){
        assert.ok(!pane.querySelector("[data-action=baidu-import-confirm]"));
        assert.ok(all(pane).some(x=>x.textContent===env.window.happyRegionalTranslate("importUnavailable")));
        assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
        return;
      }
      const confirm=pane.querySelector("[data-action=baidu-import-confirm]");
      const trace=traces.length;
      const pending=confirm.click();
      if(importGate){
        const ok=importGate==="same"||importGate==="plain-same";
        const refused=importGate==="changed-library"||importGate==="replaced-at-post"||importGate==="unsupported";
        await confirm.listeners.click();
        if(importGate==="cancel"||importGate==="next"){
          assert.equal(typeof releaseImportGate,"function");
          if(importGate==="cancel")await control("cancelFill").click();
          else await choose[1].click();
          releaseImportGate();
        }
        await tick();
        if(ok)assert.equal(typeof finishSave,"function");
        finishSave?.();
        await pending;
        await confirm.listeners.click();
        const activity=traces.slice(trace).filter(([url])=>url.includes("/baidu/"));
        assert.deepEqual(activity.map(([url,method])=>[url.split("/baidu/")[1],method]),
          [["status","GET"],...(ok||refused?[["import-reviewed","POST"]]:[])]);
        assert.equal(confirm.isConnected,false);
        if(ok)assert.ok(all(pane).some(n=>n.textContent===env.window.happyRegionalTranslate("importSuccess")));
        else if(refused){
          assert.ok(all(pane).some(n=>n.textContent===env.window.happyRegionalTranslate(importGate==="changed-library"?"baiduManualImportChanged":"importCheck")));
          assert.ok(!all(pane).some(n=>n.textContent===env.window.happyRegionalTranslate("importSuccess")));
        }else if(importGate==="next"){
          assert.ok(all(pane).some(n=>n.textContent?.includes("remove.txt → root")));
          assert.ok(pane.querySelector("[data-action=baidu-import-confirm]"));
        }else if(importGate!=="cancel"){
          assert.ok(pane.querySelector("[data-baidu-attachment-reload]"));
          assert.equal(pane.querySelector("[data-action=baidu-import-choose]"),null);
        }
        assert.deepEqual(unexpected,[]);
        return;
      }
      await tick();
      assert.equal(typeof finishSave,"function");
      const moved=save.startsWith("next-");
      if(moved)await choose[1].click();
      if(save==="detach")await pane.querySelector("[data-baidu-directory-disconnect]").click();
      const later=all(pane).find(x=>x.textContent?.includes("remove.txt → root"));
      finishSave();
      await pending;
      const valid=save==="stored"||save==="next-stored";
      const lines=all(pane).map(x=>x.textContent||"").join(" ");
      if(save==="detach"){
        assert.ok(!lines.includes("keep.txt →"));
        assert.ok(!lines.includes(env.window.happyRegionalTranslate("importSuccess")));
      }else{
        assert.equal(lines.includes(env.window.happyRegionalTranslate("importSuccess")),valid);
        assert.equal(lines.includes(env.window.happyRegionalTranslate("importCheck")),!valid);
        assert.ok(lines.includes("keep.txt → root / new folder"));
        if(moved)assert.ok(later?.isConnected&&pane.querySelector("[data-action=baidu-import-confirm]"));
        if(valid)assert.ok(lines.includes("f-"+"3".repeat(32))&&lines.includes(createHash("sha256").update("keep").digest("hex")));
      }
      await confirm.listeners.click();
      assert.deepEqual(traces[trace],["/api/cloud-storage/baidu/status","GET"]);
      const activity=traces.slice(trace+1).filter(([url])=>save!=="detach"||url.endsWith("/import-reviewed")||url.startsWith("/api/files/"));
      assert.deepEqual(activity,[["/api/cloud-storage/baidu/import-reviewed","POST"],...(moved?[["/api/files/folders?parent=root","GET"]]:[])]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const checks=all(pane).filter(x=>x.type==="checkbox");
    assert.equal(checks.length,2);
    const select=(n,value)=>{checks[n].checked=value;checks[n].listeners.change();};
    select(0,true);
    select(1,true);
    await control("batchOpen").click();
    const preview=control("batchPreview").click();
    if(kind==="baidu-batch-delayed"){
      select(1,false);
      finishBatch();
      await preview;
      assert.equal(!!control("batchCommit"),false,"late preview must not authorize a removed file");
      assert.deepEqual(commits,[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await preview;
    const old=control("batchCommit");
    assert.ok(old);
    if(kind==="baidu-batch-change"){
      select(1,false);
      const stale=old.listeners.click();
      assert.deepEqual(commits,[],"a file unchecked after preview must never be submitted");
      await stale;
      assert.equal(old.isConnected,false);
      await control("batchOpen").click();
      await control("batchPreview").click();
    }
    const commit=control("batchCommit");
    const pending=commit.click();
    const duplicate=commit.listeners.click();
    const expected=kind==="baidu-batch-change"?entries.slice(0,1):entries;
    assert.deepEqual(commits,[expected],"one reviewed batch must dispatch exactly once");
    await duplicate;
    select(0,false);
    finishBatch();
    await pending;
    assert.equal(pane.querySelectorAll("[data-batch-status=stored]").length,expected.length,"retain the receipt for work already sent");
    await commit.listeners.click();
    assert.equal(commits.length,1);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(compare){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const all=node=>[node,...node.children.flatMap(all)];
    const pick=label=>all(pane).find(node=>node.tag==="button"&&node.textContent===label);
    const posts=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url.split("/baidu/")[1]);
    const open=pick("对比百度网盘目录");
    if(compare==="incomplete"){
      assert.ok(!open);
      assert.deepEqual(posts(),[]);
      return;
    }
    await open.click();
    await pick(child.name).click();
    const run=pane.querySelector("[data-action=baidu-compare]");
    if(compare==="changed-before")grant=grantB;
    if(compare==="unavailable")failStatus=true;
    await run.click();
    const success=compare==="current"||compare==="reference";
    const rows=pane.querySelectorAll("[data-baidu-compare-result]").map(n=>n.dataset.baiduCompareResult);
    assert.deepEqual(rows,success?["equal"]:[]);
    const skipped=compare==="changed-before"||compare==="unavailable";
    if(!success){
      assert.ok(pane.querySelector("[data-baidu-fill-reload]"));
      await run.listeners.click();
    }
    assert.deepEqual(posts(),skipped?[]:["compare"]);
    if(!skipped)assert.deepEqual(payloadSeen,compare==="reference"?{folder:d}:{folder:d,grant:grantA});
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(oneWay){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const action=id=>pane.querySelector("[data-action=baidu-"+id+"]");
    const posts=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url.split("/baidu/")[1]);
    await action("fill-open").click();
    if(fillLost||kind==="one-way-child")
      await action("fill-preview").parent.children.find(n=>n.textContent===child.name).click();
    if(kind==="one-way-before")grant=grantB;
    const preview=action("fill-preview");
    await preview.click();
    const confirm=action("fill-commit");
    if(fillLost){
      await confirm.click();
      await confirm.listeners.click();
      assert.deepEqual(posts(),["fill/preview","fill/commit"]);
      assert.equal(action("fill-commit"),null);
      const exact=fillLost==="reserved"||fillLost==="stopped";
      const states=()=>pane.querySelectorAll("[data-baidu-fill-result]").map(n=>n.dataset.baiduFillResult);
      const original=exact?["equal",fillLost==="reserved"?"reserved":"unknown","conflict","not-attempted"]:["unknown","unknown"];
      assert.deepEqual(states(),original);
      const checks=pane.querySelectorAll("[data-baidu-fill-verify]");
      assert.equal(checks.length,exact?1:2);
      const wanted=[];
      for(const [i,control] of checks.entries()){
        const item=fillPlan[i===0?1:3];
        const row=control.parent.parent;
        assert.ok(control.textContent.includes(item.name));
        if(fillLost==="before")grant=grantB;
        const pending=control.click();
        if(fillLost==="late"){
          await tick();
          assert.equal(typeof finishRead,"function");
          await action("pair-open").click();
          finishRead();
        }
        await pending;
        await control.listeners.click();
        if(fillLost!=="before")wanted.push({grant:grantA,name:item.name,size:item.bytes,sha256:item.sha256});
        assert.deepEqual(fillChecks,wanted);
        if(fillLost==="late"){
          assert.ok(pane.querySelector("[data-pair-preview]"));
          assert.equal(pane.querySelector("[data-baidu-fill-verify-outcome]"),null);
          break;
        }
        const closed=["before","after","expired"].includes(fillLost);
        const outcome=closed?"closed":i===0?"equal":"not-visible";
        assert.ok(row.textContent.includes(item.name)&&row.textContent.includes(item.sha256));
        assert.ok(row.querySelector("[data-baidu-fill-verify-outcome="+outcome+"]"));
        assert.deepEqual(states(),original,"an explicit comparison cannot settle an unknown write");
        assert.equal(folderReads,2,"no second read of local file content");
        if(closed)break;
      }
      assert.deepEqual(posts(),["fill/preview","fill/commit",...wanted.map(()=>"verify-file")]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const success=kind==="one-way-child"||kind==="one-way-success";
    if(success||kind.startsWith("one-way-confirm-")){
      assert.ok(confirm);
      if(kind==="one-way-confirm-change")grant=grantB;
      if(kind==="one-way-confirm-lost")failStatus=true;
      if(["one-way-confirm-pair","one-way-confirm-cancel"].includes(kind))holdFinishStatus=true;
      const pending=confirm.click();
      await confirm.listeners.click();
      if(["one-way-confirm-pair","one-way-confirm-cancel"].includes(kind)){
        assert.equal(typeof releaseFinishStatus,"function");
        if(kind==="one-way-confirm-pair")await action("pair-open").click();
        else await confirm.parent.children.find(n=>n.textContent===env.window.happyRegionalTranslate("cancelFill")).click();
        releaseFinishStatus();
      }
      await pending;
      await confirm.listeners.click();
    }
    await preview.listeners.click();
    assert.equal(action("fill-commit"),null);
    const expected=kind==="one-way-before"?[]:["fill/preview"];
    if(success){
      expected.push("fill/commit");
      assert.ok(pane.querySelector("[data-baidu-fill-result=stored]"));
    }else if(kind==="one-way-confirm-cancel"){
      assert.equal(preview.isConnected,false);
      assert.equal(confirm.isConnected,false);
      assert.equal(pane.querySelector("[data-baidu-fill-reload]"),null);
    }else if(kind==="one-way-confirm-pair"){
      assert.ok(pane.querySelector("[data-pair-preview]"));
    }else{
      const reload=pane.querySelector("[data-baidu-fill-reload]");
      assert.ok(reload);
      failStatus=false;
      await reload.click();
      await tick();
      assert.ok(action("fill-open"));
    }
    assert.deepEqual(posts(),expected);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(closedPair){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const control=name=>pane.querySelector("[data-"+name+"]");
    const posts=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url);
    await control("action=baidu-pair-open").click();
    if(recovery){
      await control("pair-preview").click();
      const confirm=control("pair-confirm");
      await confirm.click();
      await confirm.listeners.click();
      const lost=["lost","wrong","order","count","completion","redirect"].includes(recovery);
      const state=lost?"unconfirmed":"stopped";
      assert.ok(control("pair-state="+state),"retain reviewed rows, not an unsupported completion");
      assert.equal(control("pair-confirm"),null);
      const rows=pane.querySelectorAll("[data-pair-result]");
      assert.deepEqual(rows.map(x=>[x.dataset.pairDirection,x.dataset.pairResult]),[
        ["upload",recovery==="local"?"verified":"unknown"],["import",lost||recovery==="local"?"unknown":"not-started"]]);
      const expected=["/api/cloud-storage/baidu/pair/preview","/api/cloud-storage/baidu/pair/commit"];
      assert.deepEqual(posts(),expected);
      const check=control("baidu-pair-snapshot-check");
      if(["absent","ambiguous","local"].includes(recovery)){
        assert.equal(check,null,"never offer an upload check on an import or uncertain snapshot");
      }else{
        assert.ok(check?.isConnected);
        const run=check.click();
        await tick();
        if(recovery==="late"){
          assert.equal(typeof finishRead,"function");
          await control("action=baidu-pair-open").click();
          finishRead();
        }
        await run;
        await check.listeners.click();
        assert.deepEqual(posts(),[...expected,"/api/cloud-storage/baidu/verify-file"]);
        if(recovery==="late"){
          assert.equal(control("baidu-pair-snapshot-result"),null);
          assert.ok(control("pair-preview"));
        }else{
          const wanted=["expired","replaced"].includes(recovery)?"closed":recovery==="missing"?"not-visible":"equal";
          assert.ok(control("baidu-pair-snapshot-result="+wanted));
          assert.ok(control("pair-state="+state),"a comparison is not a successful prior commit");
          assert.equal(button("start"),null);
          assert.equal(folderReads,1,"use the reviewed snapshot, not a new local file");
        }
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind!=="manual-pair-closed-confirm"){
      if(kind==="manual-pair-before")grant=grantB;
      const preview=control("pair-preview");
      await preview.click();
      const confirm=control("pair-confirm");
      if(kind.startsWith("manual-pair-confirm-")){
        assert.ok(confirm);
        if(kind==="manual-pair-confirm-replaced")grant=grantB;
        if(kind==="manual-pair-confirm-unavailable")failStatus=true;
        if(kind==="manual-pair-confirm-late")holdFinishStatus=true;
        const pending=confirm.click();
        if(holdFinishStatus||releaseFinishStatus){
          assert.equal(typeof releaseFinishStatus,"function");
          await confirm.parent.children.find(n=>n.textContent===env.window.happyRegionalTranslate("cancelFill")).click();
          releaseFinishStatus();
        }
        await pending;
        await confirm.listeners.click();
      }
      assert.equal(control("pair-confirm"),null,"no stale manual confirmation");
      await preview.listeners.click();
      const expected=kind==="manual-pair-before"?[]:["/api/cloud-storage/baidu/pair/preview"];
      assert.deepEqual(posts(),expected,"neither displaced preview nor stale commit can be sent");
      if(kind!=="manual-pair-confirm-late"){
        const reload=control("baidu-pair-reload");
        assert.ok(reload);
        failStatus=false;
        await reload.click();
        await tick();
        assert.deepEqual(posts(),expected,"reload never replays or authorizes");
        assert.equal(control("pair-confirm"),null);
        assert.ok(control("action=baidu-pair-open"));
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    await control("pair-preview").click();
    const stale=control("pair-confirm");
    const cancel=stale.parent.children.find(n=>n.textContent===env.window.happyRegionalTranslate("cancelFill"));
    assert.ok(cancel,"explicit cancel is visible on the exact preview");
    await cancel.click();
    assert.equal(stale.isConnected,false);
    await stale.listeners.click();
    assert.deepEqual(posts(),["/api/cloud-storage/baidu/pair/preview"],
      "cancelled preview must never send a queued old two-way mutation");
    await control("action=baidu-pair-open").click();
    await control("pair-preview").click();
    const current=control("pair-confirm");
    const committed=current.click();
    await tick();
    assert.equal(typeof finishPairCommit,"function");
    const second=current.listeners.click();
    assert.equal(posts().filter(path=>path.endsWith("/commit")).length,1);
    await second;
    finishPairCommit();
    await committed;
    assert.equal(pane.querySelector("[data-pair-state=complete]")?.dataset.pairState,"complete");
    await current.listeners.click();
    assert.deepEqual(posts(),["/api/cloud-storage/baidu/pair/preview","/api/cloud-storage/baidu/pair/preview",
      "/api/cloud-storage/baidu/pair/commit"],"a new explicit current review is single-use");
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(manualUpload){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const action=s=>pane.querySelector("[data-action="+s+"]");
    const postRoutes=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url);
    const section=pane.children.find(n=>n.className==="actions"&&n.children.some(x=>x.textContent===env.window.happyRegionalTranslate("baiduUploadOpen")));
    const open=section.children.find(n=>n.textContent===env.window.happyRegionalTranslate("baiduUploadOpen"));
    assert.ok(open);
    await open.click();
    const area=pane.children.find(n=>n.className==="regional-import");
    const container=[area,...area.children].find(n=>n.children.some(x=>x.tag==="label"&&x.children.some(y=>y.tag==="input")));
    assert.ok(container);
    const input=container.children.find(x=>x.tag==="label").children[0];
    if(manualReselect){
      let releaseOriginal;
      const originalBytes=originalBody.slice();
      input.files=[{name:"original.txt",size:originalBytes.length,arrayBuffer:()=>new Promise(resolve=>{
        releaseOriginal=()=>resolve(originalBytes.buffer);
      })}];
      const review=container.children.find(n=>n.tag==="button");
      const retired=review.click();
      assert.equal(typeof releaseOriginal,"function");
      const newBody=new TextEncoder().encode("replacement content");
      input.files=[{name:"replacement.txt",size:newBody.length,arrayBuffer:async()=>newBody.slice().buffer}];
      input.listeners.change?.();
      releaseOriginal();
      await retired;
      assert.deepEqual(postRoutes(),[],"superseded file must not send even its preview");
      assert.equal(action("baidu-upload-confirm"),null);
      assert.ok(originalBytes.every(x=>x===0),"retired bytes were cleared");
      await review.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview"]);
      assert.ok(action("baidu-upload-confirm"));
      assert.ok(container.children.some(n=>n.textContent?.startsWith("replacement.txt")));
      assert.deepEqual(unexpected,[]);
      return;
    }
    input.files=[{name:"original.txt",size:originalBody.length,arrayBuffer:async()=>originalBody.slice().buffer}];
    await container.children.find(n=>n.tag==="button").click();
    const confirm=action("baidu-upload-confirm");
    assert.ok(confirm?.isConnected);
    const cancel=container.children.find(n=>n.tag==="button"&&n!==confirm);
    if(receiptMode==="draft"){
      await open.click();
      assert.equal(confirm.isConnected,false);
      await confirm.listeners.click();
      await cancel.listeners.click();
      assert.ok(container.children.some(n=>n.tag==="label"),"a retired Cancel cannot clear a new draft");
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview"]);
      return;
    }
    const dispatch=confirm.click();
    if(singleGate){
      if(singleGate==="cancel"||singleGate==="replace"){
        assert.equal(typeof releaseSingleCheck,"function");
        if(singleGate==="cancel")await cancel.click();
        else await open.click();
        releaseSingleCheck();
      }
      if(singleGate==="double")await confirm.listeners.click();
      await dispatch;
      const allowed=["same","manual","double"].includes(singleGate);
      assert.equal(singleWrites.length,allowed?1:0,"old confirmation must not send file bytes");
      const routes=traces.slice(traces.findIndex(([url])=>url.endsWith("/upload/preview")));
      assert.deepEqual(routes.map(([url,method])=>[url.split("/baidu/")[1],method]),[
        ["upload/preview","POST"],["status","GET"],...(allowed?[["upload/commit","POST"]]:[])]);
      if(allowed){
        assert.deepEqual(singleWrites[0],originalBody);
        assert.ok(area.querySelector("[data-baidu-device-receipt=settled]"));
      }else if(singleGate==="replace")assert.ok(container.children.some(n=>n.tag==="label"));
      else if(singleGate!=="cancel")assert.ok(pane.querySelector("[data-baidu-upload-reload]"));
      assert.equal(confirm.isConnected,false);
      await confirm.listeners.click();
      assert.equal(singleWrites.length,allowed?1:0);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await tick();
    assert.equal(typeof dropManualUpload,"function");
    if(kind.receiptLimit){
      const rows=()=>area.querySelectorAll("[data-baidu-device-receipt]");
      const first=rows()[0];
      dropManualUpload();
      await dispatch;
      for(let i=1;i<17;i++){
        await open.click();
        const picker=container.children.find(n=>n.tag==="label").children[0];
        picker.files=input.files;
        await container.children.find(n=>n.tag==="button").click();
        dropManualUpload=null;
        const click=action("baidu-upload-confirm").click();
        await tick();
        dropManualUpload?.();
        await click;
      }
      assert.equal(rows().length,16);
      assert.equal(first.isConnected,receiptMode==="lost");
      assert.equal(postRoutes().filter(url=>url.endsWith("/upload/commit")).length,receiptMode==="lost"?16:17);
      if(receiptMode==="lost")assert.equal(area.querySelectorAll("[data-baidu-manual-recovery]").length,16);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.switchPicker){
      const expected=["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit"];
      const lines=node=>[node.textContent||"",...node.children.map(lines)].join(" ");
      if(kind.switchPicker==="disconnect"){
        await pane.querySelector("[data-baidu-directory-disconnect]").click();
        dropManualUpload();
        await dispatch;
        assert.ok(!lines(pane).includes("original.txt →")&&!lines(pane).includes("18446744073709551614"));
        assert.deepEqual(postRoutes(),expected);
        return;
      }
      const batch=kind.switchPicker==="batch";
      if(batch)await action("baidu-device-batch-open").click();
      else await pane.querySelector("[data-baidu-verify-file-open]").click();
      const next=batch?action("baidu-device-batch-preview"):pane.querySelector("[data-baidu-verify-file-input]");
      assert.ok(next?.isConnected);
      dropManualUpload();
      await dispatch;
      await confirm.listeners.click();
      assert.ok(next.isConnected,"settlement must not replace the new picker");
      assert.deepEqual(postRoutes(),expected);
      const text=lines(area);
      assert.ok(text.includes("original.txt → /approved")&&text.includes(createHash("sha256").update(originalBody).digest("hex")),
        "the originally submitted filename, folder and digest must remain identifiable");
      if(receiptMode==="stored"){
        assert.match(text,/original \(1\)\.txt/);
        assert.match(text,/18446744073709551614/);
      }else{
        assert.ok(!text.includes(env.window.happyRegionalTranslate("baiduUploadStored")));
        const recovery=pane.querySelector("[data-baidu-manual-recovery]");
        assert.ok(recovery?.isConnected);
        await recovery.click();
        const review=area.querySelector("[data-baidu-device-receipt=unconfirmed]");
        const verify=review.querySelector("[data-baidu-verify-file-input]");
        verify.files=input.files;
        grant=grantB;
        const start=traces.length;
        await review.querySelector("[data-baidu-verify-file-run]").click();
        assert.deepEqual(traces.slice(start),[["/api/cloud-storage/baidu/status","GET"]]);
        assert.ok(next.isConnected&&!review.querySelector("[data-baidu-verify-file-result]"));
      }
      assert.deepEqual(postRoutes(),expected);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(receiptMode){
      const routes=["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit"];
      if(receiptMode==="cancel")await cancel.listeners.click();
      else if(!["accepted","missing-id"].includes(receiptMode))await open.listeners.click();
      assert.equal(confirm.isConnected,true,"do not discard the outstanding receipt");
      if(!["accepted","missing-id"].includes(receiptMode))assert.ok(open.disabled||open.hidden);
      dropManualUpload();
      await dispatch;
      assert.ok(!open.disabled&&!open.hidden);
      assert.equal(confirm.isConnected,false);
      await confirm.listeners.click();
      assert.deepEqual(postRoutes(),routes);
      const receipt=area.querySelector("[data-baidu-device-receipt]");
      assert.ok(receipt?.isConnected);
      const text=receipt.children.map(n=>n.textContent).join(" ");
      if(["stored","cancel"].includes(receiptMode)){
        assert.match(text,/original \(1\)\.txt/);
        assert.match(text,/18446744073709551614/);
        assert.ok(text.includes(createHash("sha256").update(originalBody).digest("hex")));
      }else if(receiptMode==="conflict"){
        assert.ok(text.includes(env.window.happyRegionalTranslate("fill-conflict")));
      }else{
        assert.ok(!text.includes(env.window.happyRegionalTranslate("baiduUploadStored")));
        assert.ok(text.includes("original.txt → /approved"));
        assert.ok(text.includes(createHash("sha256").update(originalBody).digest("hex")));
        const check=pane.querySelector("[data-baidu-manual-recovery]");
        assert.ok(check?.isConnected);
        await check.click();
        assert.ok(pane.querySelector("[data-baidu-verify-file-run]"));
      }
      await open.click();
      assert.ok(container.children.some(n=>n.tag==="label"));
      assert.equal(action("baidu-upload-confirm"),null);
      assert.deepEqual(postRoutes(),routes);
      assert.deepEqual(unexpected,[]);
      return;
    }
    const retryWhilePending=confirm.listeners.click();
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit"],
      "queued confirmation must not resend an in-flight approved write");
    await retryWhilePending;
    dropManualUpload();
    await dispatch;
    assert.equal(confirm.isConnected,false);
    assert.ok(pane.querySelector("[data-baidu-manual-recovery]"),"uncertain original remains read-only recoverable");
    await confirm.listeners.click();
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit"],
      "old detached confirmation must not resend after unknown outcome");
    await pane.querySelector("[data-baidu-manual-recovery]").click();
    const compare= pane.querySelector("[data-baidu-verify-file-input]");
    compare.files=input.files;
    if(prior==="redirect"){
      const row=area.querySelector("[data-baidu-device-receipt=unconfirmed]");
      const run=row.querySelector("[data-baidu-verify-file-run]");
      await run.click();
      assert.ok(row.isConnected&&row.querySelector("[data-baidu-verify-unconfirmed]"));
      assert.equal(row.querySelector("[data-baidu-verify-file-result]"),null);
      await run.listeners.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit","/api/cloud-storage/baidu/verify-file"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(prior){
      if(prior==="before")grant=grantB;
      if(prior==="folder")setupFolder="/new";
      if(prior==="offline")failStatus=true;
      const blocked=["before","folder","offline"].includes(prior);
      const run=pane.querySelector("[data-baidu-verify-file-run]");
      const from=traces.length;
      const done=run.click();
      if(prior==="late"){
        // WebCrypto completes on a worker, not after a fixed number of event-loop turns.
        assert.equal(await Promise.race([priorStatus.promise.then(()=>true),done.then(()=>false)]),true,
          "verification must reach the second authority read before its result can be retired");
        assert.equal(typeof releaseFinishStatus,"function");
        compare.listeners.change();
        releaseFinishStatus();
      }
      await done;
      const observed=()=>traces.slice(from).map(([path,method])=>[path.split("/baidu/")[1],method]);
      const expected=[["status","GET"],...(blocked?[]:[["verify-file","POST"],["status","GET"]])];
      assert.deepEqual(observed(),expected);
      const verdict=pane.querySelector("[data-baidu-verify-file-result]");
      if(prior==="current")assert.equal(verdict.dataset.baiduVerifyFileResult,"equal");
      else{
        assert.equal(verdict,null);
        if(prior!=="late"){
          assert.equal(run.isConnected,false);
          await run.listeners.click();
        }
      }
      assert.ok(area.querySelector("[data-baidu-device-receipt=unconfirmed]").children.some(n=>n.textContent?.includes(createHash("sha256").update(originalBody).digest("hex"))));
      assert.deepEqual(observed(),expected);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await pane.querySelector("[data-baidu-verify-file-run]").click();
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/upload/preview","/api/cloud-storage/baidu/upload/commit",
      "/api/cloud-storage/baidu/verify-file"],"an explicit expired-grant comparison may only send a read-only request");
    assert.equal(pane.querySelector("[data-baidu-verify-file-run]"),null,"expired verifier cannot reuse the old grant");
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(localProbe){
    const read=()=>panel.querySelector("[data-baidu-preset-local-check]");
    const status=()=>panel.querySelector("[data-baidu-preset-local-result]");
    assert.match(button("paused").textContent,/new folder/);
    assert.equal(folderReads,0,"showing the saved preference must not read the file volume");
    assert.ok(read()?.isConnected,"a cold operator can verify the exact local folder before authorizing Baidu");
    const before=traces.length;
    const current=read();
    const pending=current.click();
    await current.listeners.click();
    if(localProbe==="retired"){
      const pane=root.children.find(x=>x.id==="provider-baidu");
      await pane.querySelector("[data-baidu-directory-begin]").click();
      await tick();
      assert.equal(current.isConnected,false);
      finishRead();
      await pending;
      assert.notEqual(status()?.dataset.baiduPresetLocalResult,"matched");
      assert.deepEqual(traces.filter(([,m])=>m==="POST"),[["/api/cloud-storage/baidu/directory/begin-reviewed","POST"]]);
    }else{
      await pending;
      const pass=["available","readonly","mounted"].includes(localProbe);
      assert.equal(status().dataset.baiduPresetLocalResult,pass?"matched":"unverified");
      assert.match(status().textContent,pass?/本机.*未核对百度/:/未能核对/);
      assert.ok(traces.slice(before).every(([url,m])=>m==="GET"&&
        ["/api/files/folders?parent="+d,"/api/cloud-storage/baidu/pair-preset"].includes(url)));
      if(pass)assert.equal(traces.length-before,2,"re-read the stored pair before reporting a match");
      if(readOnly)for(const id of ["edit","forget","choose"])assert.equal(button(id),null);
    }
    assert.equal(folderReads,1);
    if(/^(folder|saved)-/.test(localProbe)){
      assert.equal(traces.length-before,localProbe.startsWith("folder-")?1:2);
      const retry=traces.length;
      await read().click();
      assert.deepEqual(traces.slice(retry),[["/api/files/folders?parent="+d,"GET"],["/api/cloud-storage/baidu/pair-preset","GET"]]);
      assert.equal(status().dataset.baiduPresetLocalResult,"matched");
      assert.match(status().textContent,/本机.*未核对百度/);
      assert.equal(folderReads,2);
    }
    for(const id of ["use","start"])assert.equal(button(id),null);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(terminal){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const control=name=>pane.querySelector("[data-baidu-directory-"+name+"]");
    const posts=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url.split("/baidu/")[1]);
    const reads=()=>traces.filter(([url])=>url==="/api/cloud-storage/baidu/status").length;
    const poll=async()=>{for(const refresh of intervals)await refresh();await tick();};
    const receipt=()=>panel.querySelector("[data-schedule-receipt]");
    const totals=()=>{
      assert.equal(receipt().dataset.totalUploaded,3);
      assert.equal(receipt().dataset.totalImported,2);
      assert.match(receipt().textContent,/累计上传 3，导入 2/);
      assert.match(button("paused").textContent,/root.*approved/);
    };
    // The last full round can finish before the lease deadline. The saved
    // pair and receipt then stay unchanged when the consent later expires.
    pairReceipt={...completedPair,windowEnds:"2026-12-13T10:00:00Z",rounds:4,totalUploaded:3,totalImported:2};
    await poll();
    totals();
    const before=reads();
    await poll();
    assert.equal(reads(),before);
    await button("use").click();
    const stale=button("start");
    assert.ok(stale);
    serverTime="Sun, 13 Dec 2026 10:00:01 GMT";
    const later=terminal.startsWith("post-window-");
    if(terminal==="stopped"||later)pairReceipt.state="stopped";
    if(terminal==="late")holdFinishStatus=true;
    else if(terminal==="replaced")grant=grantB;
    else if(terminal==="unknown")failStatus=true;
    else if(terminal!=="current"&&!later)grant=null;
    if(terminal==="redirect")redirectRead=true;
    const pending=poll();
    if(terminal==="late"){
      await tick();
      assert.equal(typeof releaseFinishStatus,"function");
      permitStart=true;
      await stale.click();
      releaseFinishStatus();
      await pending;
      assert.deepEqual(posts(),["pair-schedule/start"]);
      assert.equal(receipt().dataset.state,"waiting");
      assert.equal(button("start"),null);
      assert.equal(control("begin"),null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await pending;
    assert.ok(reads()>before,"window completion needs an owner status read, not a timer-based expiry assumption");
    totals();
    const count=reads();
    await poll();await poll();
    assert.equal(reads(),count,"an unchanged terminal window cannot force endless status reads");
    totals();
    if(later){
      // Same owner, same saved pair and unchanged old worker deadline.
      // A new local consent after that deadline is not the reviewed lease.
      if(terminal==="post-window-replaced")grant=grantB;
      if(terminal==="post-window-offline")failStatus=true;
      permitStart=true;
      if(terminal==="post-window-active"){
        holdFinishStatus=true;
        const pending=stale.click();
        assert.ok(await Promise.race([priorStatus.promise.then(()=>true),pending.then(()=>false)]));
        assert.equal(typeof releaseFinishStatus,"function");
        pairReceipt={...completedPair,state:"waiting",active:true};
        await poll();
        releaseFinishStatus();
        await pending;
        assert.deepEqual(posts(),[]);
        assert.equal(receipt().dataset.state,"waiting");
        assert.equal(stale.isConnected,false);
        assert.deepEqual(unexpected,[]);
        return;
      }
      await stale.click();
      await stale.listeners.click();
      if(terminal!=="post-window-current"){
        assert.deepEqual(posts(),[],"do not send an old grant or assume an offline check means revoked");
        assert.equal(stale.isConnected,false);
        totals();
        assert.equal(control("begin"),null);
        const reload=panel.querySelector("[data-baidu-preset-reload]");
        assert.ok(reload?.isConnected);
        failStatus=false;
        await reload.click();await tick();
        totals();
        assert.equal(button("start"),null);
        assert.deepEqual(posts(),[]);
        await button("use").click();
        const fresh=button("start");
        assert.ok(fresh?.isConnected);
        await fresh.click();
        await fresh.listeners.click();
      }
      assert.deepEqual(posts(),["pair-schedule/start"]);
      assert.equal(receipt().dataset.state,"waiting");
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(terminal==="current"){
      assert.equal(button("start"),stale,"a current grant remains usable even after an old job window");
      assert.equal(control("begin"),null);
      assert.deepEqual(posts(),[]);
      return;
    }
    assert.equal(stale.isConnected,false);
    await stale.listeners.click();
    assert.equal(!!button("start"),false);
    assert.equal(!!button("use"),false);
    assert.deepEqual(posts(),[]);
    if(["unknown","redirect","replaced"].includes(terminal)){
      assert.equal(control("begin"),null,"an unavailable or changed grant is not proof of disconnection");
      const reload=panel.querySelector("[data-baidu-preset-reload]");
      assert.ok(reload);
      failStatus=false;redirectRead=false;
      await reload.click();await tick();
      totals();
      assert.equal(!!control("begin"),!grant);
      assert.equal(!!button("use"),!!grant);
      assert.equal(button("start"),null);
      assert.deepEqual(posts(),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    assert.ok(control("begin"));
    await control("begin").click();await tick();
    callbackReady=true;
    await consentPolls.shift()();
    assert.deepEqual(posts(),["directory/begin-reviewed"]);
    await control("finish").click();await tick();
    totals();
    assert.equal(grant,grantB);
    assert.equal(button("start"),null);
    assert.deepEqual(posts(),["directory/begin-reviewed","directory/finish"]);
    await button("use").click();
    assert.equal(folderReads,2);
    permitStart=true;
    if(terminal==="wrong-account")rejectedStart="wrong-account";
    const fresh=button("start");
    await fresh.click();
    await fresh.listeners.click();
    await poll();
    assert.deepEqual(posts(),["directory/begin-reviewed","directory/finish","pair-schedule/start"]);
    if(terminal==="wrong-account"){
      totals();
      assert.equal(receipt().dataset.state,"complete");
      assert.match(panel.querySelector("[data-baidu-saved-start-notice]").textContent,/这次启动未获准.*账号和原目录/);
    }else assert.equal(receipt().dataset.state,"waiting");
    assert.equal(button("start"),null);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(managedInstalled){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const control=name=>pane.querySelector("[data-baidu-directory-"+name+"]");
    if(kind==="managed-installed-missing"){
      assert.equal(control("begin"),null,"no installed revision cannot fall back to old Begin");
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
      return;
    }
    assert.match(control("begin").textContent,/领用.*已审核/);
    await control("begin").click();
    assert.ok(control("finish").disabled,"callback remains a separate exact confirmation");
    callbackReady=true;
    await consentPolls.shift()();
    await control("finish").click();
    await pane.querySelector("[data-action=baidu-browse]").click();
    assert.equal(pane.querySelector("[data-action=baidu-import-choose]"),null,"readonly selection does not offer local import");
    assert.ok(pane.querySelector("[data-action=baidu-browse]"));
    assert.equal(button("start"),null,"readonly selection does not offer schedules");
    assert.deepEqual(traces.filter(([,method])=>method==="POST").map(([route])=>route.split("/baidu/")[1]),
      ["directory/begin-reviewed","directory/finish"]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(coldConsent){
    const pane=root.children.find(x=>x.id==="provider-baidu");
    const control=name=>pane.querySelector("[data-baidu-directory-"+name+"]");
    const postRoutes=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url);
    assert.match(button("paused").textContent,/重启不运行/);
    assert.match(pane.querySelector("[data-baidu-preset-reconnect]")?.textContent??"",/原百度账号.*重新授权原目录.*手动确认启动同步/);
    assert.equal(button("use"),null,"cold state did not recover an old consent");
    assert.equal(button("start"),null);
    assert.deepEqual(postRoutes(),[]);
    const oldForget=button("forget");
    if(changedCallback)directoryCallback=initialDirectoryCallback+"-new";
    await control("begin").click();
    await tick();
    if(changedCallback){
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"]);
      assert.equal(begins,0,"the stale callback did not open a review");
      assert.equal(control("finish"),null,"a profile mismatch cannot authorize or start");
      assert.equal(grant,null);
      assert.equal(button("start"),null);
      await control("begin").click();
      assert.equal(begins,1,"only a new explicit review uses the newly displayed callback");
      assert.ok(control("finish")?.disabled);
      assert.deepEqual(postRoutes(),Array(2).fill("/api/cloud-storage/baidu/directory/begin-reviewed"));
      assert.deepEqual(unexpected,[]);
      return;
    }
    let finish=control("finish");
    if(retiredCancel){
      const oldCancel=finish.parent.children.find(n=>n.textContent===env.window.happyRegionalTranslate("baiduDirectoryCancel"));
      assert.ok(oldCancel?.isConnected);
      awaiting=false;
      await consentPolls.shift()();
      assert.equal(oldCancel.isConnected,false,"the expired consent view was retired");
      await control("begin").click();
      finish=control("finish");
      assert.equal(reviewID,"d".repeat(43));
      await oldCancel.listeners.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/begin-reviewed"],
        "obsolete cancel cannot submit a stale review action");
      assert.ok(finish.isConnected,"obsolete cancel cannot repaint the fresh explicit review");
      callbackReady=true;
      // An earlier detached polling closure is allowed to return without work.
      for(const poll of consentPolls.splice(0)){
        if(!finish.disabled)break;
        await poll();
      }
      assert.equal(finish.disabled,false);
      await finish.click();
      await tick();
      assert.equal(grant,reviewID);
      assert.ok(button("use"));
      assert.equal(button("start"),null,"archived pair remains unstarted after the new explicit authorization");
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/begin-reviewed",
        "/api/cloud-storage/baidu/directory/finish"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    assert.equal(finish.disabled,true,"pre-callback confirmation is still blocked");
    const authorization=finish.parent.children.find(node=>node.tag==="a");
    assert.ok(authorization?.href.startsWith("https://pan.baidu.com/union/oauth/authorize?"));
    assert.equal(authorization.rel,"noopener noreferrer");
    const query=new URL(authorization.href).searchParams;
    assert.deepEqual(Object.fromEntries(query),{authorization_type:"directory",response_type:"code",scope:"basic,netdisk",
      redirect_uri:directoryCallback,client_id:"owned-preview",state:"s".repeat(43)});
    assert.notEqual(query.get("state"),reviewID,"opaque OAuth state is not the UI review proof");
    await finish.listeners.click();
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"]);
    callbackReady=true;
    assert.ok(consentPolls.length,"active pending consent is polled locally");
    await consentPolls.shift()();
    assert.equal(finish.disabled,false);
    assert.equal(finish.parent.children.some(node=>node.tag==="a"),false,"consumed link is retired");
    assert.equal(button("start"),null);
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"],"callback alone never exchanges or starts");
    if(finishRecovery){
      const dispatched=finish.click();
      if(finishRecovery==="detached"){
        await tick();
        assert.equal(typeof releaseFinishRecovery,"function");
        const reads=traces.length;
        pane.remove();
        releaseFinishRecovery();
        await dispatched;
        assert.equal(traces.length,reads,"a detached operation cannot perform readback");
        return;
      }
      await dispatched;
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish"]);
      const status=feedback;
      if(finishRecovery==="accepted")assert.match(status?.textContent??"",/已确认.*原.*授权/);
      else if(["closed","closed-refused"].includes(finishRecovery)){
        const begin=control("begin");
        assert.ok(begin?.isConnected,"a settled disconnected review must return to a fresh start control");
        assert.ok(pane.querySelector("[data-baidu-directory-ended]"),"the ended review is explained");
        assert.equal(control("finish"),null);
        assert.equal(grant,null);
        assert.equal(button("start"),null);
        await finish.listeners.click();
        assert.equal(postRoutes().length,2,"an ended review cannot exchange again");
        await begin.click();
        assert.equal(postRoutes().length,3,"fresh consent requires an explicit click");
        assert.equal(postRoutes()[2],"/api/cloud-storage/baidu/directory/begin-reviewed");
        assert.notEqual(reviewID,grantB);
        assert.ok(control("finish")?.disabled);
        assert.equal(grant,null);
      }
      else {
        assert.match(status?.textContent??"",/无法确认.*原.*授权/);
        const check=control("finish-check");
        assert.ok(check?.isConnected);
        await finish.listeners.click();
        if(finishRecovery==="missing"){
          await check.click();
          const result=feedback;
          assert.match(result?.textContent??"",/已确认.*原.*授权/);
        }
        assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish"]);
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(finishStatusFault){
      injectFinishStatusFault=true;
      await finish.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"],
        "an ambiguous or contradictory local status cannot dispatch Finish");
      assert.equal(grant,null);
      assert.equal(finish.isConnected,false);
      const fresh=control("finish");
      assert.ok(fresh?.isConnected&&!fresh.disabled);
      await fresh.click();
      assert.equal(grant,reviewID,"a new confirmation with exact ready status still works");
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(replacedFinish){
      reviewID="d".repeat(43);
      const old=finish;
      await old.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"]);
      assert.equal(grant,null,"the old Finish cannot consume a replacement ready review");
      assert.equal(old.isConnected,false);
      finish=control("finish");
      assert.ok(finish?.isConnected&&!finish.disabled);
      await old.listeners.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"]);
      await finish.click();
      assert.equal(grant,reviewID);
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(detachedFinish){
      holdFinishStatus=true;
      const attempt=finish.click();
      assert.equal(typeof releaseFinishStatus,"function");
      pane.remove();
      assert.equal(finish.isConnected,false);
      releaseFinishStatus();
      await attempt;
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed"],"detached confirmation cannot exchange credentials after its status request");
      assert.equal(grant,null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await finish.click();
    await tick();
    assert.equal(grant,grantB);
    assert.equal(pane.querySelector("[data-baidu-preset-reconnect]"),null,"fresh authorization removes the reconnect hint");
    assert.ok(button("use"),"fresh exact consent enables a new deliberate saved-pair review");
    assert.equal(button("start"),null,"fresh consent does not pick or start a schedule");
    if(inbound){
      const section=pane.querySelector("[data-schedule-direction=inbound]");
      if(singleWindow)return exerciseWindow(pane,section);
      assert.deepEqual(inboundRequests,[]);
      await section.querySelector("[data-schedule-choose]").click();
      let start=section.querySelector("[data-schedule-start]");
      if(library){
        if(library==="swapped"||library==="unchanged"){
          assert.ok(start?.isConnected);
          await start.parent.children.find(n=>n.textContent===child.name).click();
          await start.listeners.click();
          assert.ok(!start.isConnected);
          start=section.querySelector("[data-schedule-start]");
        }
        assert.deepEqual(inboundRequests,[]);
        if(library==="unchanged"){
          assert.ok(start?.isConnected);
          await start.click();
          assert.equal(inboundRequests.length,1);
          assert.equal(inboundRequests[0].destination.parent,d);
          assert.equal(inboundRequests[0].localObservation,observation);
        }else assert.ok(!start);
        assert.deepEqual(unexpected,[]);
        return;
      }
      assert.ok(start?.isConnected);
      const reviewed=createHash("sha256").update("happy:baidu:scheduled-import:v1\x00")
        .update(createHash("sha256").update(grantB).digest()).digest("hex");
      if(kind==="cold-inbound-replaced")grant=grantA;
      if(kind==="cold-inbound-hidden"){
        pauseDigest=1;
        const waiting=new Promise(resolve=>{digestReached=resolve;});
        const attempt=start.click();
        await Promise.race([waiting,attempt]);
        assert.equal(typeof digestGate,"function");
        setHidden(true);setHidden(false);digestGate();
        await attempt;
        assert.deepEqual(inboundRequests,[]);
      }else{
        const attempt=start.click();
        await start.listeners.click();
        await attempt;
        await start.listeners.click();
        assert.deepEqual(inboundRequests,[{confirm:true,sourceFolder:"/approved",reviewedGrant:reviewed,localObservation:observation,
          destination:{parent:"root",parentRevision:1,version:3,generation:1}}]);
        assert.equal(start.isConnected,false);
        assert.equal(section.querySelector("[data-schedule-receipt]").dataset.state,inboundStarted?"waiting":"idle");
        if(kind==="cold-inbound-expired"||kind==="cold-inbound-interrupted"){
          const getReceipt=()=>section.querySelector("[data-schedule-receipt]");
          inboundReceipt={state:"complete",active:true,source:"/approved",destination:"root",rounds:1,
            copied:3,totalCopied:3,kept:1};
          for(const poll of intervals)await poll();
          assert.match(getReceipt().textContent,/累计确认导入 3/);
          const expired=kind==="cold-inbound-expired";
          if(expired)grant=null;
          inboundReceipt={...inboundReceipt,state:expired?"auth-failed":"check-local",active:false,
            rounds:2,copied:0,kept:0};
          for(let i=0;i<2;i++)for(const poll of intervals)await poll();
          assert.equal(getReceipt().dataset.state,inboundReceipt.state);
          assert.match(getReceipt().textContent,/累计确认导入 3/);
          assert.match(getReceipt().textContent,expired?/重新授权/:/核对本机/);
          if(expired)assert.ok(control("begin")?.isConnected);
          assert.equal(section.querySelector("[data-schedule-start]"),null);
          assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish",
            "/api/cloud-storage/baidu/schedule/start"],"refresh cannot restart or renew");
        }
        if(kind==="cold-inbound-fresh")assert.notEqual(feedback.textContent,env.window.happyRegionalTranslate("baiduPresetStartOutcomeUnknown"));
        const uncertain=kind==="cold-inbound-unknown"||kind.includes("-ack-");
        if(!inboundStarted||uncertain){
          const expected=kind==="cold-inbound-media"?"baiduPresetLocalUnverified":
            uncertain?"baiduPresetStartOutcomeUnknown":"baiduPresetStartRefused";
          assert.equal(feedback.textContent,env.window.happyRegionalTranslate(expected));
        }
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(savedRestart){
      assert.equal(oldForget.isConnected,false);
      await oldForget.listeners.click();
      assert.equal(record,original,"a queued Forget from before consent must not erase the saved pair after reauthorization");
      assert.ok(button("forget")?.isConnected);
    }
    await button("use").click();
    assert.ok(button("start"),"only an explicit fresh saved-pair review offers Start");
    assert.equal(panel.querySelector("[data-schedule-receipt]").dataset.state,"idle");
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish"]);
    if(savedRestart){
      permitStart=true;
      const start=button("start");
      if(mediaStop){
        const basePosts=postRoutes();
        const poll=async()=>{for(const refresh of intervals)await refresh();await tick();};
        let hashing;
        if(kind==="cold-media-stop-hashing"||kind==="cold-media-stop-account-hashing"){
          pauseDigest=1;
          const gate=new Promise(resolve=>{digestReached=resolve;});
          hashing=start.click();
          await Promise.race([gate,hashing]);
          assert.equal(typeof digestGate,"function");
        }
        // Another page ran and stopped the same owner's pair between idle polls.
        pairReceipt={...completedPair,state:kind.includes("-account")?"pair-account-changed":"pair-media-unavailable",windowEnds:"2026-12-13T10:00:00Z"};
        await poll();
        if(hashing){digestGate();await hashing;}
        await start.listeners.click();
        assert.deepEqual(postRoutes(),basePosts,"a newly observed media stop retires the old launch review");
        assert.equal(start.isConnected,false);
        assert.equal(button("start"),null);
        const reads=folderReads;
        await button("use").click();
        assert.equal(folderReads,reads+1);
        const fresh=button("start");
        assert.ok(fresh?.isConnected);
        await poll();
        assert.equal(button("start"),fresh,"same receipt cannot repeatedly clear a new folder review");
        if(kind==="cold-media-stop-again"){
          pairReceipt={...pairReceipt,windowEnds:"2026-12-13T10:01:00Z"};
          await poll();
          await fresh.listeners.click();
          assert.equal(fresh.isConnected,false);
          assert.deepEqual(postRoutes(),basePosts);
          await button("use").click();
          assert.equal(folderReads,reads+2);
        }
        await button("start").click();
        assert.deepEqual(postRoutes(),[...basePosts,"/api/cloud-storage/baidu/pair-schedule/start"]);
        assert.equal(panel.querySelector("[data-schedule-receipt]").dataset.state,"waiting");
        assert.deepEqual(unexpected,[]);
        return;
      }
      if(forgetting){
        const forget=button("forget");
        let hashing;
        if(kind==="cold-forget-hashing"){
          pauseDigest=1;
          const gate=new Promise(resolve=>{digestReached=resolve;});
          hashing=start.click();
          await Promise.race([gate,hashing]);
          assert.equal(typeof digestGate,"function");
        }
        const pending=forget.click();
        assert.equal(typeof releaseForget,"function");
        if(hashing){digestGate();await hashing;}
        await start.listeners.click();
        const expected=["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish","/api/cloud-storage/baidu/pair-preset/forget"];
        assert.deepEqual(postRoutes(),expected,"a Forget in progress retires the earlier launch confirmation");
        assert.equal(start.isConnected,false);
        assert.equal(forget.isConnected,false);
        await forget.listeners.click();
        for(const poll of intervals)await poll();
        assert.deepEqual(postRoutes(),expected);
        releaseForget();
        await pending;
        await tick();
        await start.listeners.click();
        await forget.listeners.click();
        assert.deepEqual(postRoutes(),expected);
        assert.equal(button("start"),null);
        assert.equal(!!button("use"),kind==="cold-forget-replaced");
        if(kind==="cold-forget-replaced")assert.match(button("paused").textContent,/new folder/);
        if(["cold-forget-lost","cold-forget-replaced","cold-forget-accepted","cold-forget-redirect"].includes(kind))
          assert.equal(feedback.textContent,env.window.happyRegionalTranslate("baiduPresetForgetUnconfirmed"));
        else assert.notEqual(feedback.textContent,env.window.happyRegionalTranslate("baiduPresetForgetUnconfirmed"));
        if(kind==="cold-forget-grant"){
          assert.equal(button("choose").hidden,true,"a replacement grant must not inherit a fresh destination");
          assert.ok(panel.querySelector("[data-baidu-preset-reload]")?.isConnected);
        }else if(kind==="cold-forget-offline"){
          assert.equal(button("choose").hidden,true);
          const retry=panel.querySelector("[data-baidu-preset-recheck]");
          assert.ok(retry?.isConnected);
          failStatus=false;
          await retry.click();
          assert.deepEqual(postRoutes(),expected,"refresh cannot repeat Forget or resume a saved job");
          assert.equal(button("start"),null);
          assert.equal(button("choose").hidden,false);
        }else if(kind==="cold-forget-ok")assert.equal(button("choose").hidden,false);
        assert.deepEqual(unexpected,[]);
        return;
      }
      await start.click();
      await start.listeners.click();
      assert.equal(panel.querySelector("[data-schedule-receipt]").dataset.state,"waiting");
      assert.equal(button("use"),null);
      assert.equal(button("forget"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/directory/begin-reviewed","/api/cloud-storage/baidu/directory/finish",
        "/api/cloud-storage/baidu/pair-schedule/start"],"explicit start reuses the original preset with the new reviewed grant exactly once");
      pairReceipt=completedPair;
      for(const refresh of intervals)await refresh();
      await tick();
      const currentForget=button("forget");
      assert.ok(currentForget?.isConnected);
      await currentForget.click();
      assert.equal(record,null,"an explicit Forget on the new paused row still removes the pair");
      assert.equal(button("use"),null);
      assert.equal(postRoutes().filter(url=>url.endsWith("/pair-preset/forget")).length,1);
    }
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(verification){
    const q=name=>panel.querySelector("[data-"+name+"]");
    const postRoutes=()=>traces.filter(([,m])=>m==="POST").map(([url])=>url);
    assert.equal(q("schedule-receipt").dataset.state,"check-remote");
    assert.ok(q("baidu-scheduled-check"));
    const chooser=q("baidu-scheduled-check");
    chooser.focus();
    await chooser.click();
    const picker=q("baidu-verify-file-input");
    if(kind.changedAtAdmission){
      assert.equal(chooser.isConnected,false);
      assert.ok(env.document.activeElement===picker,"opening the chooser moves keyboard focus to the new file input");
    }
    picker.files=[{name:"original.txt",size:originalBody.length,arrayBuffer:async()=>originalBody.slice().buffer}];
    picker.listeners.change();
    const run=q("baidu-verify-file-run");
    if(kind.localReadFault){
      const selected=picker.files[0];
      picker.files=[{...selected,arrayBuffer:async()=>{throw Error("local file moved");}}];
      picker.listeners.change();
      await run.click();
      assert.ok(q("baidu-verify-unconfirmed"));
      assert.deepEqual(postRoutes(),[]);
      await run.click();
      assert.deepEqual(postRoutes(),[]);
      picker.files=[selected];
      picker.listeners.change();
      assert.equal(q("baidu-verify-unconfirmed"),null);
    }
    const checking=run.click();
    if(kind.lateReceipt){
      await checking;
      assert.equal(verifiedReads,1);
      assert.equal(q("baidu-verify-file-result"),null,"a late reply cannot attest the current account or job");
      assert.equal(q("baidu-pair-verification-guidance"),null);
      assert.ok(q("baidu-scheduled-refresh-status"));
      await run.listeners.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.stopDuringVerification){
      assert.equal(await Promise.race([verificationReached.then(()=>true),checking.then(()=>false)]),true);
      const oldVerifier=q("baidu-scheduled-verifier");
      pairReceipt={...stoppedLocal,checkUploadName:"original.txt"};
      for(const refresh of intervals)await refresh();
      assert.equal(q("schedule-receipt").dataset.state,"pair-local-record-unverified");
      assert.equal(oldVerifier.isConnected,false);
      releaseVerification();
      await checking;
      assert.equal(oldVerifier.querySelector("[data-baidu-verify-file-result]"),null);
      await run.listeners.click();
      for(const refresh of intervals)await refresh();
      assert.equal(verifiedReads,1);
      assert.equal(q("baidu-verify-file-result"),null);
      assert.equal(q("baidu-scheduled-check"),null);
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.refreshWhileVerifying){
      assert.equal(await Promise.race([verificationReached.then(()=>true),checking.then(()=>false)]),true);
      const verifier=q("baidu-scheduled-verifier");
      const before=traces.filter(([url,method])=>method==="GET"&&url.endsWith("/pair-schedule/status")).length;
      if(kind.receiptWithoutPreset){
        if(kind.receiptWithoutPreset==="unavailable")assert.ok(q("baidu-preset-recheck"));
        // A's status was serialized before the new consent. Its reply is
        // in flight, but the subsequent authority read already observes B.
        holdPairRefresh=true;
        const polling=Promise.all(intervals.map(refresh=>refresh()));
        assert.equal(typeof releasePairRefresh,"function");
        grant=grantB;
        pairReceipt={...pairReceipt,checkUploadName:undefined,checkUploadReceiptRevision:undefined};
        releasePairRefresh();
        await polling;
        assert.equal(verifier.isConnected,false,"same folder and receipt cannot revive a comparison for the old grant");
        releaseVerification();
        await checking;
        await run.listeners.click();
        assert.equal(verifier.querySelector("[data-baidu-verify-file-result]"),null);
        assert.equal(q("baidu-verify-file-result"),null);
        assert.equal(q("baidu-pair-verification-guidance"),null);
        assert.equal(q("schedule-receipt").dataset.state,"check-remote");
        assert.equal(q("schedule-choose").hidden,true);
        await q("baidu-preset-reload").click();
        await tick();
        assert.equal(q("schedule-receipt").dataset.state,"check-remote");
        assert.equal(q("baidu-scheduled-check"),null,"B cannot inherit A's verification action");
        assert.equal(q("schedule-choose").hidden,false,"a new explicit folder review remains possible");
        assert.equal(q("baidu-verify-file-input"),null);
        assert.equal(verifiedReads,1);
        assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
        assert.deepEqual(unexpected,[]);
        return;
      }
      for(const refresh of intervals)await refresh();
      assert.equal(traces.filter(([url,method])=>method==="GET"&&url.endsWith("/pair-schedule/status")).length,before+1);
      assert.equal(q("baidu-scheduled-verifier"),verifier,"an identical receipt preserves the owner's open verifier");
      assert.equal(q("baidu-verify-file-result"),null,"refresh does not settle the pending comparison");
      releaseVerification();
      await checking;
      assert.equal(q("baidu-verify-file-result")?.dataset.baiduVerifyFileResult,"equal");
      assert.ok(q("baidu-pair-verification-guidance"),"equal result still explains the manual start boundary");
      assert.equal(postRoutes().length,1,"only the exact read-only verification was sent");
      assert.equal(verifiedReads,1);
      assert.equal(button("start"),null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    await checking;
    if(kind.refreshOriginal){
      const refresh=q("baidu-scheduled-refresh-status");
      assert.ok(refresh?.isConnected);
      for(const update of intervals)await update();
      assert.equal(q("baidu-scheduled-check"),null,"ordinary polling cannot reopen a refused verification");
      const before=traces.length;
      if(kind.refreshOriginal==="different folder")setupFolder="/other";
      if(kind.refreshOriginal==="replaced grant")grant=grantB;
      if(kind.refreshOriginal==="unavailable")failStatus=true;
      if(kind.refreshOriginal==="different source")pairReceipt={...pairReceipt,source:"different folder"};
      if(kind.refreshOriginal==="different file")pairReceipt={...pairReceipt,checkUploadName:"different.txt"};
      if(kind.refreshOriginal==="missing revision")pairReceipt={...pairReceipt,checkUploadReceiptRevision:undefined};
      await refresh.click();
      await tick();
      await run.listeners.click();
      if(!refresh.isConnected)await refresh.listeners.click();
      assert.equal(q("baidu-verify-file-input"),null);
      assert.equal(q("baidu-verify-file-result"),null);
      assert.equal(q("schedule-receipt").dataset.state,"check-remote");
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      const reads=traces.slice(before).map(([url,m])=>[url.split("/baidu/")[1],m]);
      assert.deepEqual(reads,[["pair-schedule/status","GET"],["status","GET"]].slice(0,reads.length));
      if(kind.refreshOriginal==="same"){
        assert.equal(reads.length,2);
        const fresh=q("baidu-scheduled-check");
        assert.ok(fresh?.isConnected,"unchanged confirmed receipt must allow a new file selection");
        assert.notEqual(fresh,chooser);
        await fresh.click();
        const input=q("baidu-verify-file-input");
        assert.notEqual(input,picker);
        input.files=[{name:"original.txt",size:originalBody.length,arrayBuffer:async()=>originalBody.slice().buffer}];
        input.listeners.change();
        await q("baidu-verify-file-run").click();
        assert.equal(q("baidu-verify-file-result")?.dataset.baiduVerifyFileResult,verification);
        assert.equal(verifiedReads,1);
        assert.deepEqual(postRoutes(),Array(2).fill("/api/cloud-storage/baidu/verify-pair-receipt"));
      }else assert.equal(q("baidu-scheduled-check"),null);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.accountAtVerification==="redirected"){
      assert.equal(verifiedReads,0);
      assert.equal(q("baidu-verify-account-unverified"),null);
      assert.ok(q("baidu-scheduled-refresh-status"));
      assert.equal(q("baidu-verify-file-result"),null);
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.accountAtVerification){
      assert.equal(verifiedReads,0);
      assert.match(q("baidu-verify-account-unverified")?.textContent??"",/用原账号重新授权/);
      assert.equal(q("baidu-verify-file-result"),null);
      assert.equal(q("baidu-scheduled-refresh-status"),null,"account guidance is distinct from a superseded receipt");
      assert.equal(q("baidu-verify-file-run"),null,"the spent comparison cannot be submitted again");
      await run.listeners.click();
      for(const refresh of intervals)await refresh();
      assert.ok(q("baidu-verify-account-unverified"),"ordinary polling does not re-open the refused verifier");
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind.changedAtAdmission){
      assert.equal(verifiedReads,0);
      assert.equal(q("baidu-verify-file-result"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      const beforeRefresh=traces.filter(([url,method])=>method==="GET"&&url.endsWith("/pair-schedule/status")).length;
      const refresh=q("baidu-scheduled-refresh-status");
      assert.ok(refresh,"the refused verifier offers an explicit read of current task status");
      setHidden(true);
      await refresh.click();
      assert.equal(traces.filter(([url,method])=>method==="GET"&&url.endsWith("/pair-schedule/status")).length,beforeRefresh);
      setHidden(false);
      holdPairRefresh=true;
      const fetching=refresh.click();
      assert.equal(typeof releasePairRefresh,"function");
      await refresh.listeners.click(); // Synthetic duplicate event; native disabled still fences it.
      setHidden(true);
      releasePairRefresh();
      await fetching;
      setHidden(false);
      await tick();
      assert.equal(traces.filter(([url,method])=>method==="GET"&&url.endsWith("/pair-schedule/status")).length,beforeRefresh+1);
      assert.equal(verifiedReads,0);
      assert.equal(q("baidu-verify-file-result"),null);
      assert.equal(button("start"),null);
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      await q("baidu-scheduled-check").click();
      const fresh=q("baidu-verify-file-input");
      fresh.files=[{name:"original.txt",size:originalBody.length,arrayBuffer:async()=>originalBody.slice().buffer}];
      fresh.listeners.change();
      await q("baidu-verify-file-run").click();
      assert.equal(verifiedReads,1);
      assert.equal(q("baidu-verify-file-result")?.dataset.baiduVerifyFileResult,verification);
      assert.deepEqual(postRoutes(),Array(2).fill("/api/cloud-storage/baidu/verify-pair-receipt"));
      assert.deepEqual(unexpected,[]);
      return;
    }
    assert.equal(q("baidu-verify-file-result")?.dataset.baiduVerifyFileResult,verification);
    const label=q("baidu-pair-verification-guidance")?.textContent??"";
    for(const refresh of intervals)await refresh();
    await tick();
    assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"],"only one read-only verification; polling never starts or retries");
    assert.equal(q("schedule-receipt").dataset.state,"check-remote");
    assert.equal(q("schedule-stop").hidden,true);
    assert.equal(button("start"),null);
    assert.match(button("paused").textContent,/root/);
    assert.equal(q("baidu-verify-file-result")?.dataset.baiduVerifyFileResult,verification);
    assert.deepEqual(unexpected,[]);
    if(kind.changeSource||kind.changeRevision){
      const oldVerifier=q("baidu-scheduled-verifier");
      const oldCheck=q("baidu-verify-file-run");
      assert.ok(oldVerifier&&oldVerifier.isConnected&&oldCheck);
      pairReceipt=kind.changeRevision?{...exactCold,checkUploadReceiptRevision:"2".repeat(48)}:{...exactCold,source:child.name};
      for(const refresh of intervals)await refresh();
      await tick();
      assert.equal(oldVerifier.isConnected,false,"the old result belongs only to the previous local source");
      assert.equal(q("baidu-verify-file-result"),null);
      assert.ok(q("baidu-scheduled-check"),"the new local source needs a separate explicit check");
      assert.equal(button("start"),null);
      await oldCheck.listeners.click();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(verification==="not-visible"){
      assert.ok(/仍未知/.test(label)&&/本次核对不会重传，也不会恢复同步/.test(label)&&!/上传失败|可重试/.test(label),
        "BAIDU_COLD_VERIFY_ABSENT_GUIDANCE_MISSING");
    }else{
      assert.ok(/本次核对不会恢复同步/.test(label)&&/另外手动确认启动/.test(label)&&!/上次上传成功/.test(label),
        "BAIDU_COLD_VERIFY_EQUAL_CONFIRMATION_MISSING");
      await button("use").click(); // Separate operator review; not verifier callback.
      assert.ok(button("start"));
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"]);
      if(suspendStart){
        const oldStart=button("start");
        let pending;
        if(suspendStart!=="before"){
          pauseDigest=suspendStart==="second-hide-show"?2:1;
          const reached=new Promise(resolve=>{digestReached=resolve;});
          pending=oldStart.click();
          assert.equal(await Promise.race([reached.then(()=>true),pending.then(()=>false)]),true,
            "actual WebCrypto await begins before the review context changes");
        }
        const hideShow=suspendStart.endsWith("hide-show");
        if(hideShow){
          setHidden(true);
          setHidden(false);
        }else if(suspendStart==="hidden")setHidden(true);
        else grant=grantB;
        for(const refresh of intervals)await refresh();
        await tick();
        if(pending){digestGate();await pending;}
        else await oldStart.click();
        assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt"],"retired review cannot submit or automatically start");
        for(const refresh of intervals)await refresh();
        await tick();
        assert.equal(q("schedule-receipt").dataset.state,"check-remote");
        if(suspendStart==="hidden")setHidden(false);
        else if(!hideShow)assert.equal(button("start"),null);
        assert.equal(visibilityListeners.size,0,"no dangling one-click visibility observer");
        await button("use").click();
        assert.ok(button("start"),"new snapshot needs a separate explicit review");
        assert.ok(button("forget"),"other saved-pair controls remain available");
      }
      permitStart=true;
      if(lostStart||rejectedStart){
        const lastRequest=traces.length;
        const originalStart=button("start");
        await originalStart.click();
        const activity=postRoutes();
        assert.deepEqual(activity,["/api/cloud-storage/baidu/verify-pair-receipt","/api/cloud-storage/baidu/pair-schedule/start"]);
        assert.equal(button("start"),null,"unknown outcome retired this exact confirmation");
        const noticePattern=["storage","uncertain-storage"].includes(kind?.rejectedStart)?/未启动：无法核对本地原始目录/:
          kind?.rejectedStart==="mount-proof"?/未启动：无法核对原挂载盘的唯一标识/:
          kind?.rejectedStart==="read-only-storage"?/未启动：配置的挂载位置处于只读状态。先确认挂载的是原存储且可写/:
          kind?.lostStart||["untyped-503","redirected-storage"].includes(kind?.rejectedStart)?/可能已经启动/:/这次启动未获准/;
        assert.match(q("baidu-saved-start-notice")?.textContent??"",noticePattern);
        assert.equal(traces.slice(lastRequest).filter(([path,method])=>path.endsWith("/pair-schedule/status")&&method==="GET").length,1,
          "Start refusal or missing acknowledgement triggers exactly one existing read-only status refresh");
        await originalStart.listeners.click();
        assert.deepEqual(postRoutes(),activity,"even the detached old confirmation cannot retry");
        assert.ok(button("forget"));
        await button("use").click();
        assert.ok(button("start"),"only a new explicit current review offers Start again");
        assert.deepEqual(postRoutes(),activity);
      }
      let oldPoll;
      if(kind.startWhileReading){
        holdPairRefresh=true;
        oldPoll=Promise.all(intervals.map(refresh=>refresh()));
        assert.equal(typeof releasePairRefresh,"function");
      }
      await button("start").click();
      assert.equal(q("baidu-saved-start-notice"),null,"a valid waiting receipt is not uncertain");
      if(oldPoll){
        const immediate=q("schedule-receipt").dataset.state;
        releasePairRefresh();
        await oldPoll;
        assert.equal(q("schedule-receipt").dataset.state,"waiting","a pre-start poll cannot restore an old verification receipt");
        assert.equal(immediate,"waiting");
        assert.equal(q("baidu-scheduled-check"),null);
        assert.equal(q("schedule-stop").hidden,false);
      }
      await tick();
      assert.deepEqual(postRoutes(),["/api/cloud-storage/baidu/verify-pair-receipt","/api/cloud-storage/baidu/pair-schedule/start",...(kind?.lostStart||kind?.rejectedStart?["/api/cloud-storage/baidu/pair-schedule/start"]:[])]);
      assert.equal(q("schedule-receipt").dataset.state,"waiting");
    }
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(reopening){
    const shown=panel.querySelector("[data-schedule-target]");
    const currentSaved=()=>button("paused")?.textContent??"";
    assert.match(currentSaved(),/new folder/,"a saved pair initially loads paused, without any report from before restart");
    assert.equal(button("start"),null);
    assert.equal(folderReads,0,"warmup never reads the original folder automatically");
    if(mountReview){
      const old=button("use");
      const retry=()=>panel.querySelector("[data-baidu-preset-mount-recheck]");
      await old.click();
      await tick();
      assert.equal(button("start"),null);
      if(["unknown","redirected"].includes(mountReview)){
        assert.equal(retry(),null);
        assert.match(panel.querySelector("[data-baidu-preset-local-unverified]").textContent,/未启动/);
        assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
        return;
      }
      assert.ok(retry(),"an exact read-only refusal needs an explicit local recheck");
      assert.match(panel.querySelector("[data-baidu-preset-local-read-only]").textContent,/只读/);
      assert.equal(button("use"),null);
      const before=traces.length;
      await old.listeners.click();
      assert.equal(traces.length,before);
      const check=retry();
      const pending=check.click();
      await check.listeners.click();
      if(mountReview==="late"){
        await tick();
        pairReceipt={active:true,state:"waiting",rounds:1};
        for(const refresh of intervals)await refresh();
        finishRead();
      }
      await pending;
      await tick();
      assert.equal(folderReads,2);
      assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
      assert.deepEqual(unexpected,[]);
      assert.equal(button("start"),null,"a recheck never starts or confirms a sync");
      if(mountReview==="recovered"){
        for(const path of ["pair-preset","pair-schedule/status","status"])
          assert.ok(traces.slice(before).some(([u,m])=>m==="GET"&&u==="/api/cloud-storage/baidu/"+path));
        assert.ok(button("use")?.isConnected);
        assert.equal(retry(),null);
        await button("use").click();
        assert.equal(folderReads,3);
        assert.ok(button("start"));
        assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
      }else{
        assert.equal(button("use"),null);
        const reload=panel.querySelector("[data-baidu-preset-reload]");
        if(mountReview==="ordinary"||mountReview==="changed-again"){
          assert.ok(reload,"ordinary enrollment omits mountedMedia; offer a fresh selection, not a mount attestation");
          for(const path of ["pair-preset","pair-schedule/status","status"])
            assert.ok(traces.slice(before).some(([u,m])=>m==="GET"&&u==="/api/cloud-storage/baidu/"+path));
          await reload.click();
          await tick();
          assert.equal(button("start"),null);
          assert.equal(folderReads,2);
          assert.ok(button("use"));
          await button("use").click();
          assert.equal(folderReads,3);
          assert.equal(!!button("start"),mountReview==="ordinary");
          assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
          assert.deepEqual(unexpected,[]);
        }
        if(["media","unrecognized"].includes(mountReview)){
          assert.equal(reload,null);
          assert.ok(retry());
        }
        if(mountReview==="still")assert.ok(retry());
        if(["status-failed","pair-failed"].includes(mountReview)){
          assert.ok(retry(),"a failed authority read must not turn into a generic pair reload");
          failStatus=false;
          presetReadIssue="";
          await retry().click();
          assert.equal(folderReads,3);
          assert.ok(button("use"));
          assert.equal(button("start"),null);
          assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
        }
      }
      return;
    }
    const use=button("use").click();
    if(reopening==="stale"){
      await tick();
      assert.equal(typeof finishRead,"function");
      pairReceipt={state:"scanning",active:true,source:child.name,destination:"/approved",rounds:0,
        copied:0,kept:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0};
      for(const refresh of intervals)await refresh();
      finishRead();
    }
    await use;
    await tick();
    assert.equal(folderReads,1);
    assert.equal(record,updated,"local review cannot change saved pair or original folder identity");
    assert.deepEqual(traces.filter(([,m])=>m==="POST"),[]);
    assert.deepEqual(unexpected,[]);
    if(reopening==="available"){
      assert.ok(button("start"),"fresh and explicit local review allows an explicit Start, not an automatic one");
      assert.match(shown.children[0].textContent,/new folder/);
      assert.match(currentSaved(),/new folder/);
    }else if(reopening==="stale"){
      assert.equal(!!button("start"),false,"BAIDU_COLD_LOCAL_STALE_REVIEW: delayed local read offered start after a newer active job");
    }else{
      assert.equal(button("start"),null);
      assert.match(currentSaved(),/new folder/);
      const note=panel.querySelector("[data-baidu-preset-local-unverified]");
      assert.ok(note&&/本地.{0,6}(原|保存)/.test(note.textContent)&&/不要|未启动/.test(note.textContent)&&!/重新授权|网盘账号/.test(note.textContent),
        "BAIDU_COLD_LOCAL_GUIDANCE_MISSING: "+reopening+" "+shown.children.map(x=>x.textContent).join(" ")+" "+feedback.textContent);
    }
    return;
  }
  if(journalReceipt){
    const check=()=>panel.querySelector("[data-baidu-scheduled-check]");
    const stop=()=>panel.querySelector("[data-schedule-stop]");
    const receipt=()=>panel.querySelector("[data-schedule-receipt]");
    const authorityReads=()=>traces.filter(([url,method])=>method==="GET"&&url==="/api/cloud-storage/baidu/status").length;
    assert.equal(receipt().dataset.state,journalReceipt.initial.state);
    const stale=check();
    assert.equal(!!stale,journalReceipt.initial.state==="check-remote","only a genuinely confirmable exact receipt offers a check");
    if(journalReceipt.afterEmpty){
      const mode=journalReceipt.afterEmpty;
      const poll=async()=>{for(const fn of intervals)await fn();await tick();};
      const presetReads=()=>traces.filter(([path])=>path.endsWith("/baidu/pair-preset")).length;
      const posts=()=>traces.filter(([,method])=>method==="POST").map(([url])=>url.split("/baidu/")[1]);
      assert.equal(button("use"),null);
      // A second page under the same owner can first save and start this
      // pair after this page already read a confirmed empty preset.
      if(mode!=="empty")record=original;
      pairReceipt={...completedPair,state:"waiting",active:true,presetLocked:true,windowEnds:journalReceipt.after.windowEnds};
      await poll();
      assert.equal(button("paused"),null);
      assert.equal(stop().hidden,false);
      if(mode==="grant")grant=grantB;
      if(mode==="offline")presetReadIssue="unavailable";
      const before=presetReads();
      if(mode==="complete"){pairReceipt=journalReceipt.after;await poll();}
      else await stop().click();
      await poll();await poll();
      assert.equal(receipt().dataset.state,journalReceipt.after.state);
      assert.equal(stop().hidden,true);
      const stopped=mode==="complete"?[]:["pair-schedule/stop"];
      assert.deepEqual(posts(),stopped);
      assert.equal(button("start"),null);
      const observedReads=presetReads()-before;
      if(mode==="empty"){
        assert.equal(button("use"),null);
        assert.equal(button("choose").hidden,false);
      }else if(mode==="grant"||mode==="late-grant"){
        assert.equal(button("use"),null);
        assert.ok(panel.querySelector("[data-baidu-preset-reload]"));
      }else{
        if(mode==="offline"){
          const retry=panel.querySelector("[data-baidu-preset-recheck]");
          assert.ok(retry,"failed lookup retains a local retry");
          presetReadIssue="";
          await retry.click();
        }
        assert.ok(button("use")?.isConnected,"the paused pair must be available without a page reload");
        assert.equal(button("start"),null);
        await button("use").click();
        assert.ok(button("start")?.isConnected);
        assert.deepEqual(posts(),stopped);
        permitStart=true;
        await button("start").click();
        assert.equal(receipt().dataset.state,"waiting");
        assert.deepEqual(posts(),[...stopped,"pair-schedule/start"]);
      }
      if(mode!=="grant")assert.equal(observedReads,1,"read a confirmed empty preset once on drain, not every poll");
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(journalReceipt.changedJob){
      await button("use").click();
      const old=button("start");
      assert.ok(old);
      let pending;
      if(journalReceipt.hashing){
        pauseDigest=1;
        const gate=new Promise(resolve=>{digestReached=resolve;});
        pending=old.click();
        await Promise.race([gate,pending]);
        assert.equal(typeof digestGate,"function");
      }
      pairReceipt=journalReceipt.after;
      const poll=async()=>{for(const refresh of intervals)await refresh();await tick();};
      await poll();
      if(pending){digestGate();await pending;}
      await old.listeners.click();
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[],"an earlier Start cannot replace a newer unverified job");
      assert.equal(old.isConnected,false);
      assert.equal(button("start"),null);
      assert.equal(!!check(),!!pairReceipt.checkUploadReceiptRevision);
      assert.equal(receipt().dataset.totalUploaded,2);
      assert.equal(receipt().dataset.totalImported,1);
      await button("use").click();
      const fresh=button("start");
      assert.ok(fresh);
      await poll();
      assert.equal(button("start"),fresh,"an unchanged receipt must not invalidate a fresh review");
      if(journalReceipt.partialRestart){
        assert.equal(receipt().dataset.state,journalReceipt.after.state);
        assert.equal(folderReads,2,"the new confirmation needs its own current folder");
        assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
        permitStart=true;
        await fresh.click();
        await fresh.listeners.click();
        await poll();
        assert.equal(receipt().dataset.state,"waiting");
        assert.equal(fresh.isConnected,false);
        assert.deepEqual(traces.filter(([,method])=>method==="POST"),[["/api/cloud-storage/baidu/pair-schedule/start","POST"]]);
      }
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(journalReceipt.initial.active){
      assert.equal(stop().hidden,false,"initial reviewed round is still running");
      assert.equal(button("paused"),null,"do not advertise paused controls during a live round");
    }
    if(journalReceipt.stopWhileReading){
      holdPairRefresh=true;
      const poll=Promise.all(intervals.map(refresh=>refresh()));
      assert.equal(typeof releasePairRefresh,"function");
      const beforeStop=traces.length;
      const releaseOld=releasePairRefresh;
      holdPairRefresh=!!journalReceipt.holdStoppedRead;
      const stopping=stop().click();
      if(journalReceipt.holdStoppedRead){
        await tick();
        assert.notEqual(releasePairRefresh,releaseOld,"stop reserves an independent status read");
        releaseOld();
        await poll;
        await Promise.all(intervals.map(refresh=>refresh()));
        // The old read's finally must not have opened a third request slot.
        releasePairRefresh();
      }
      await stopping;
      const immediatelyAfterStop=receipt().dataset.state;
      if(!journalReceipt.holdStoppedRead){
        releaseOld();
        await poll;
      }
      await tick();
      assert.equal(receipt().dataset.state,"stopped","an old active poll must not repaint a stopped pair");
      assert.equal(immediatelyAfterStop,"stopped","stop must read current status even if an old poll stalls");
      assert.equal(stop().hidden,true);
      assert.ok(button("paused"));
      assert.deepEqual(traces.slice(beforeStop).filter(([url])=>url.includes("/pair-schedule/")).map(([url,m])=>[url,m]),[
        ["/api/cloud-storage/baidu/pair-schedule/stop","POST"],
        ["/api/cloud-storage/baidu/pair-schedule/status","GET"],
      ]);
      assert.deepEqual(unexpected,[]);
      return;
    }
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
    }else if(pairReceipt.state==="pair-media-unavailable"){
      assert.match(receipt().textContent,/已停止：无法核对原挂载盘的唯一标识/);
      assert.doesNotMatch(receipt().textContent,/本轮完成|全部完成/);
      assert.equal(receipt().dataset.totalUploaded,2);
      assert.equal(receipt().dataset.totalImported,1);
    }else if(pairReceipt.state==="pair-round-limit"){
      const text=receipt().textContent;
      assert.match(text,/超过安全上限.*未开始传输.*不会自动分批/);
      assert.doesNotMatch(text,/本轮完成|全部完成/);
      assert.equal(receipt().dataset.uploaded,0);
      assert.equal(receipt().dataset.imported,0);
    }else if(pairReceipt.state==="pair-stopped"){
      assert.match(receipt().textContent,/已停止。请核对两边的目录；已核对的写入不会撤回/);
      assert.doesNotMatch(receipt().textContent,/本轮完成/);
      assert.equal(receipt().dataset.uploaded,1,"verified outbound survives incomplete inbound");
      assert.equal(receipt().dataset.imported,0,"unattempted local save is never a completed import");
      assert.equal(receipt().dataset.totalUploaded,2);
      assert.equal(receipt().dataset.totalImported,1);
      const rows=panel.querySelector("[data-regional-timed-pair-rows]").children;
      assert.deepEqual(rows.map(row=>[row.dataset.direction,row.dataset.outcome]),[["upload","verified"],["import","not-started"]]);
      assert.match(rows[0].textContent,/verified-remote\.txt/);
      assert.match(rows[1].textContent,/pending-local\.txt/);
    }else{
      assert.match(receipt().textContent,/本轮完成|完成/);
      assert.doesNotMatch(receipt().textContent,/记录无法|原始文件/);
    }
    return;
  }
  if(coldRead){
    const retry=()=>panel.querySelector("[data-baidu-preset-recheck]");
    const save=()=>panel.querySelector("[data-baidu-preset-save]");
    const reads=()=>traces.filter(([url])=>url.endsWith("/pair-preset")).length;
    assert.ok(retry()?.isConnected,"an unreadable preset needs a local retry");
    if(!readOnly){
      await button("choose").click();
      assert.ok(panel.querySelector("[data-baidu-schedule-review]"),"independent manual review remains available");
      assert.equal(save(),null,"failed read is not evidence of an empty preset");
    }
    const stale=panel.querySelector("[data-baidu-schedule-review]");
    const before=reads();
    assert.equal(before,kind==="preset-read-busy"?5:1);
    for(const refresh of intervals)await refresh();
    assert.equal(reads(),before,"no background preset reload loop");
    presetReadIssue="incomplete";
    const old=retry();
    await old.click();
    await old.listeners.click();
    if(stale){
      assert.equal(stale.isConnected,false);
      await stale.listeners.click();
    }
    assert.equal(reads(),before+1);
    assert.ok(retry()?.isConnected);
    assert.equal(save(),null);
    presetReadIssue="";
    if(kind==="preset-read-navigation"){
      holdFinishStatus=true;
      const delayed=retry().click();
      await tick();
      assert.equal(typeof releaseFinishStatus,"function");
      const pane=root.children.find(x=>x.id==="provider-baidu");
      await pane.querySelector("[data-action=baidu-browse]").click();
      releaseFinishStatus();
      await delayed;
      assert.equal(button("paused"),null);
      assert.ok(retry(),"the stale read must leave a fresh local retry");
      record=updated;
      await retry().click();
      assert.match(button("paused").textContent,/new folder/);
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind==="preset-read-replaced"){
      grant=grantB;
      await retry().click();
      assert.equal(button("paused"),null);
      assert.equal(button("edit"),null);
      assert.equal(button("use"),null);
      assert.equal(save(),null);
      assert.equal(retry(),null);
      assert.equal(button("choose").hidden,true);
      const reload=panel.querySelector("[data-baidu-preset-reload]");
      assert.ok(reload?.isConnected);
      await reload.click();
      await tick();
      assert.ok(button("use"));
      assert.equal(button("start"),null);
      assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
      assert.deepEqual(unexpected,[]);
      return;
    }
    if(kind==="preset-read-empty")record=null;
    await retry().click();
    assert.equal(reads(),before+2);
    assert.equal(retry(),null);
    if(record){
      assert.match(button("paused").textContent,/root/);
      assert.equal(!!button("use"),!readOnly);
      assert.equal(!!button("edit"),!readOnly);
      assert.equal(!!button("forget"),!readOnly);
      if(readOnly)assert.ok(panel.querySelector("[data-baidu-preset-read-only]"));
    }else{
      await button("choose").click();
      assert.ok(save());
    }
    assert.deepEqual(traces.filter(([,method])=>method==="POST"),[]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  if(firstSave){
    assert.equal(button("paused"),null);
    assert.equal(panel.querySelector("[data-baidu-preset-reconnect]"),null,"empty state does not need reconnection");
    await button("choose").click();
    await panel.querySelector("[data-baidu-preset-save]").click();
    await tick();
    assert.equal(feedback.textContent,kind==="first-save"?"baiduPresetSaved":"baiduPresetFirstSaveUnconfirmed");
    assert.match(button("paused").textContent,/root/);
    assert.equal(button("start"),null);
    for(const refresh of intervals)await refresh();
    assert.deepEqual(traces.filter(([,m])=>m==="POST"),[["/api/cloud-storage/baidu/pair-preset/save","POST"]]);
    assert.deepEqual(unexpected,[]);
    return;
  }
  const assertNoOtherPosts=()=>assert.deepEqual(traces.filter(([,m])=>m==="POST"),[["/api/cloud-storage/baidu/pair-preset/save","POST"]]);
  await button("edit").click();
  const picker=panel.querySelector("[data-schedule-target]");
  await picker.children.find(x=>x.textContent===child.name).click();
  const first=button("editSave");
  if(kind==="hidden-during-edit-review"){
    pauseDigest=2;
    const awaited=new Promise(resolve=>{digestReached=resolve;});
    const sending=first.click();
    await Promise.race([awaited,sending]);
    assert.equal(typeof digestGate,"function","save must still be computing review before the request");
    setHidden(true);
    setHidden(false);
    digestGate();
    await sending;
    assert.deepEqual(traces.filter(([,m])=>m==="POST"),[],"an interrupted edit review must not change the persisted pair");
    assert.equal(record.id,a);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    assert.deepEqual(unexpected,[]);
    return;
  }
  const sending=first.click();
  await Promise.race([saveStarted,sending]);
  if(lost){
    assert.equal(record.local.id,kind==="lost-before-commit"?"root":d);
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
  if(saveReply){
    assert.equal(feedback.textContent,"baiduPresetEditUnconfirmed");
    assert.match(button("paused").textContent,/new folder/);
    for(const refresh of intervals)await refresh();
    assert.equal(button("start"),null);
  }else switch(kind){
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
  case "lost-before-commit":
    assert.equal(feedback.textContent,"baiduPresetEditUnconfirmed");
    assert.match(button("paused").textContent,/root/);
    assert.equal(button("editSave"),null,"unchanged readback is not a definitive refusal or permission to replay");
    assert.equal(folderReads,2,"unchanged readback did not automatically open another folder review");
    await first.listeners.click();
    for(const refresh of intervals)await refresh();
    assertNoOtherPosts();
    assert.equal(button("start"),null);
    assert.equal(button("editSave"),null);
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
    assert.equal(panel.querySelector("[data-baidu-preset-reconnect]"),null,"read-only restore uses its own guidance");
    for(const action of ["edit", "editSave", "use", "forget", "choose", "start"])assert.equal(button(action),null);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    await first.listeners.click(); // Detached stale handler cannot write.
    break;
  case "durability-unknown":
    assert.equal(button("editSave"),null,"503 must retire the submitted Save");
    assert.equal(button("use"),null,"unreadable readback must not offer a start review");
    assert.equal(button("start"),null);
    assert.notEqual(feedback.textContent,"baiduPresetSaved");
    await first.listeners.click();
    assertNoOtherPosts();
    readbackBlocked=false;
    for(const refresh of intervals)await refresh();
    await tick();
    assert.equal(feedback.textContent,"baiduPresetEditUnconfirmed");
    assert.match(button("paused").textContent,/new folder/);
    assert.equal(button("editSave"),null,"authoritative readback does not recreate the previous Save");
    assert.equal(button("start"),null);
    await first.listeners.click();
    for(const refresh of intervals)await refresh();
    await tick();
    assertNoOtherPosts();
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
  "lost-before-commit":"does not revive the original Save when a lost reply left the old paused pair intact",
  "durability-unknown":"reads back a post-rename 503 without resubmitting or starting",
  ack:"reports a save only after receipt and current pair match",
  "hidden-during-edit-review":"does not save after a hide-show during confirmation",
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
const exactCold={...stoppedLocal,state:"check-remote",checkUploadName:"original.txt",checkUploadReceiptRevision:"1".repeat(48),pairRows:[
  {name:"original.txt",direction:"upload",state:"unknown"},{name:"pending.txt",direction:"import",state:"not-started"}
]};
test("Baidu local journal receipt: unavailable original gives local-only paused guidance",()=>scenario({initial:stoppedLocal}));
test("Baidu local journal receipt: a different original suppresses stale exact action without auto-start",()=>scenario({
  initial:exactCold,after:{...stoppedLocal,checkUploadName:"original.txt"}
}));
test("Baidu local journal receipt: ordinary unrelated namesake still completes without a recovery action",()=>scenario({initial:completedPair}));

test("Baidu partial scheduled receipt preserves verified upload and never retries a pending local import",()=>scenario({
  initial:{...completedPair,state:"scanning",active:true,uploaded:1,imported:1,totalUploaded:1,totalImported:1},
  after:{...completedPair,state:"pair-stopped",rounds:2,uploaded:1,imported:0,totalUploaded:2,totalImported:1,
    checkUploadName:"verified-remote.txt",checkUploadReceiptRevision:"2".repeat(48),pairRows:[
      {name:"verified-remote.txt",direction:"upload",state:"verified"},
      {name:"pending-local.txt",direction:"import",state:"not-started"},
    ]},
}));

test("Baidu owner claims only the installed read-only application from the actual page",()=>scenario("managed-installed"));
test("Baidu installed selection never uses old Begin without the exact revision",()=>scenario("managed-installed-missing"));
test("Baidu cold archived pair needs fresh explicit consent then a new manual start review",()=>scenario("cold-app-consent"));
test("Baidu cold Begin refuses a changed registered callback before a new explicit review",()=>scenario("cold-app-callback-changed"));
test("Baidu cold Finish cannot consume a replacement ready review",()=>scenario("cold-app-finish-review-replaced"));

test("Baidu cold saved pair: missing original local folder remains paused with local guidance",()=>scenario({reopen:"missing"}));
test("Baidu cold saved pair: moved original local folder remains paused with local guidance",()=>scenario({reopen:"moved"}));
test("Baidu cold saved pair: explicit review keeps unchanged original and does not start",()=>scenario({reopen:"available"}));
test("Baidu cold saved pair: a delayed local read cannot offer start once a newer job is active",()=>scenario({reopen:"stale"}));

test("Baidu cold exact receipt: unseen remote bytes stay explicitly unknown and paused after polling",()=>scenario({verify:"not-visible"}));
for(const lateReceipt of ["grant","missing","job","source","active","unreadable","accepted","redirect","wrong-revision","lost","locked","wrong-name","absent"]){
  test("Baidu scheduled pair with delayed read-only verdict: "+lateReceipt,()=>scenario({verify:"equal",lateReceipt}));
}
test("Baidu cold exact receipt: equal remote bytes still require a separate manual confirm",()=>scenario({verify:"equal"}));
test("Baidu cold exact receipt: unreadable local file requires reselection without a request",()=>scenario({verify:"equal",localReadFault:true}));
test("Baidu cold exact receipt: delayed equality cannot outlive a stopped local record",()=>scenario({verify:"equal",stopDuringVerification:true}));

test("Baidu saved review does not submit when a replacement was observed before confirmation",()=>scenario({verify:"equal",suspendStart:"before"}));
test("Baidu saved review does not submit when replacement arrives during digest",()=>scenario({verify:"equal",suspendStart:"during"}));

test("Baidu saved review does not submit when the page is hidden during digest",()=>scenario({verify:"equal",suspendStart:"hidden"}));

for(const [which,num] of [["first",1],["second",2]])test(`Baidu saved review rejects hide then show entirely inside WebCrypto await ${num}`,()=>scenario({verify:"equal",suspendStart:which+"-hide-show"}));

for(const route of ["cold-inbound","direct-outbound"])
  for(const mode of ["display","expired","stopped","incomplete","check-local","offline","replaced","click","current"])
    test("Baidu one-way deadline "+route+" "+mode,()=>scenario(route+"-window-"+mode));

for(const mode of ["accepted","truncated","other-local","other-remote","old","inactive","extra","no-window"]){
  for(const route of ["pair","outbound","inbound"]){
    test("Baidu "+route+" uncertain Start receipt: "+mode,()=>scenario((route==="inbound"?"cold-":"direct-")+route+"-ack-"+mode));
  }
  test("Baidu saved pair uncertain Start receipt: "+mode,()=>scenario({verify:"equal",lostStart:mode}));
}

test("Baidu saved review retires the exact confirmation after a lost Start reply",()=>scenario({verify:"equal",lostStart:true}));

test("Baidu saved review distinguishes refusal from a lost Start reply",()=>scenario({verify:"equal",rejectedStart:true}));

test("Baidu saved review reports a confirmed local storage refusal and never retries",()=>scenario({verify:"equal",rejectedStart:"storage"}));
test("Baidu saved review reports a read-only mount refusal without restarting",()=>scenario({verify:"equal",rejectedStart:"read-only-storage"}));
test("Baidu saved review confirms non-start when local media check is uncertain",()=>scenario({verify:"equal",rejectedStart:"uncertain-storage"}));
test("Baidu saved review keeps an unrecognized 503 start outcome uncertain",()=>scenario({verify:"equal",rejectedStart:"untyped-503"}));
test("Baidu saved review keeps a redirected 503 start outcome uncertain",()=>scenario({verify:"equal",rejectedStart:"redirected-storage"}));

for(const first of [true,false])for(const saveReply of ["accepted","redirect","extra","superseded"])
  test(`Baidu ${first?"first":"edited"} pair: ${saveReply} is not a current save receipt`,()=>scenario((first?"first":"edit")+"-reply-"+saveReply));
test("Baidu first saved pair uses the exact reviewed grant without starting",()=>scenario("first-save"));

test("a new local source with the same unresolved filename retires the previous result",()=>scenario({verify:"not-visible",changeSource:true}));

test("a replacement terminal receipt with identical local label and filename retires the old verifier",()=>scenario({verify:"not-visible",changeRevision:true}));

for(const refreshOriginal of ["same","different folder","replaced grant","unavailable","missing revision","different source","different file","redirected receipt","redirected authority"])
  test("Baidu explicit receipt refresh: "+refreshOriginal,()=>scenario({verify:"equal",refreshOriginal}));

test("a 412 for a superseded receipt makes no verdict or retry and requires explicit fresh verification",()=>scenario({verify:"not-visible",changedAtAdmission:"2".repeat(48)}));

test("Baidu terminal comparison asks for the original account and retires its refused verifier",()=>scenario({verify:"equal",accountAtVerification:true}));
test("Baidu terminal comparison keeps generic guidance when the account refusal was redirected",()=>scenario({verify:"equal",accountAtVerification:"redirected"}));

test("Baidu first Save 503 shows the visible paused pair without claiming durable success",()=>scenario("first-save-durability-unknown"));
test("Baidu first Save with an unrelated 200 receipt does not borrow visible paused state as success",()=>scenario("first-save-unrelated-receipt"));

test("Baidu cold exact receipt: an unchanged refresh keeps one in-flight original comparison",()=>scenario({verify:"equal",refreshWhileVerifying:true}));
for(const receiptWithoutPreset of ["empty","unavailable"])
  test("Baidu check-remote retires the old result after a same-path grant change with preset "+receiptWithoutPreset,
    ()=>scenario({verify:"equal",refreshWhileVerifying:true,receiptWithoutPreset}));

test("Baidu cold consent refuses a detached Finish while checking status",()=>scenario("cold-app-detached-finish"));

for(const phase of ["before","folder","offline","after","moved","unavailable","late","current"])
  test("Baidu lost single upload checks the original directory before and after verification: "+phase,()=>scenario("manual-prior-"+phase));
test("Baidu stale batch check discards the first result and sends no second digest after reauthorization",()=>scenario("orphan-swapped"));

test("Baidu single upload does not repeat an in-flight or detached uncertain confirmation",()=>scenario("manual-upload-uncertain"));

for(const importGate of ["changed-library","replaced-at-post","unsupported","revision","plain-revision","grant","directory","owner","blocked","redirect","next","cancel","same","plain-same"])
  test("Baidu single import rechecks original listing before saving: "+importGate,()=>scenario({save:"stored",importGate}));

for(const singleGate of ["reconnected","missing","revoked","revision","policy","moved","blocked","owner","offline","redirect","replace","cancel","same","manual","double"])
  test("Baidu single upload rechecks the selected directory before sending bytes: "+singleGate,()=>scenario({singleGate}));

test("Baidu reselecting a single upload retires the pending old preview",()=>scenario("manual-upload-reselect"));

for(const phase of ["before","during","path","confirm-replaced","confirm-unavailable","confirm-late"]){
  test("Baidu immediate pair discards an unverified authorization: "+phase,()=>scenario("manual-pair-"+phase));
}
test("Baidu cancelling a reviewed manual pair retires its queued confirmation",()=>scenario("manual-pair-closed-confirm"));

test("Baidu cold reauthorization ignores cancellation from the retired prior review",()=>scenario("cold-app-retired-cancel"));

test("Baidu over-limit scheduled pair stops without transfers, false completion, or automatic batches",()=>scenario({initial:{...completedPair,state:"pair-round-limit",uploaded:0,imported:0,totalUploaded:0,totalImported:0}}));

test("Every scheduled Baidu limit receipt explains both count and byte budgets",()=>{
  for(const locale of ["zh-Hans","zh-Hant","lzh-Hant","en","fr","eo"]){
    const window={}, document={documentElement:{},querySelectorAll:()=>[],querySelector:()=>null};
    vm.runInNewContext(localeSource,{window,document,localStorage:{getItem:()=>JSON.stringify({locale})}});
    assert.equal(document.documentElement.lang,locale);
    const receipt=window.happyRegionalTranslate("baiduSchedule-pair-round-limit");
    assert.match(receipt,/\b4\b.*16 MiB.*\b8\b.*32 MiB.*16 MiB/,locale);
  }
});

for(const mode of ["inbound","outbound","pair"])
  for(const action of ["observed","missing","changed","lost","malformed","drained","offline","offlinePoll","offlineGrant","offlineOwner","offlineChanged","offlineMalformed","offlineCurrent","leave","leaveAck","leaveGrant","leaveFolder"])
    test("Baidu explicit stop "+mode+" "+action,()=>scenario("guard-stop-"+mode+"-"+action));

test("Baidu stopping a pair retires an in-flight active poll before reading the stopped receipt",()=>scenario({
  initial:{...completedPair,state:"scanning",active:true,presetLocked:true},
  stopWhileReading:true,after:{...completedPair,state:"stopped"},
}));

test("Baidu starting a reviewed pair retires a delayed check-remote poll",()=>scenario({verify:"equal",startWhileReading:true}));

test("Baidu stale poll cannot release the status slot of the stop that replaced it",()=>scenario({
  initial:{...completedPair,state:"scanning",active:true,presetLocked:true},
  stopWhileReading:true,holdStoppedRead:true,after:{...completedPair,state:"stopped"},
}));

for(const mode of ["ok","lost","replaced","hashing","accepted","redirect","grant","offline"])
  test("Baidu Forget retires saved launch and reads back without replay: "+mode,()=>scenario("cold-forget-"+mode));
test("Baidu reauthorization retires the old Forget control and starts only the reviewed saved pair",()=>scenario("cold-app-saved-restart"));

test("Baidu batch selection changes retire the preview before any import",()=>scenario("baidu-batch-change"));
test("Baidu batch selection changes discard a late preview",()=>scenario("baidu-batch-delayed"));
test("Baidu batch import consumes the confirmation once and keeps its in-flight receipt",()=>scenario("baidu-batch-double"));

test("Baidu lost batch acknowledgement retains each original for explicit read-only reconciliation",()=>scenario("orphan-lost"));
test("Baidu mismatched batch receipt cannot claim partial success or replay an upload",()=>scenario("orphan-mismatch"));

for(const localProbe of ["available","readonly","mounted","folder-unknown-profile","folder-no-children","folder-partial","folder-redirect","saved-extra","saved-partial","saved-redirect","missing","remounted","readonly-mount","moved","renamed","replaced","preset-changed","retired"])
  test("Baidu cold local folder check before consent: "+localProbe,()=>scenario({localProbe}));

for(const change of ["sync","manual","loss","flap","retry"])
  test("Baidu setup reload uses current session capabilities after custody change: "+change,()=>scenario("setup-"+change));

for(const mode of ["drained","replaced","live","initial","idle","refresh","returned","returned-terminal"])
  test("Baidu lost custody allows only an explicit generation-bound local stop: "+mode,()=>scenario("setup-job-"+mode));

for(const mode of ["fresh","replaced","hidden","media","unknown","expired","interrupted"])
  test("Baidu inbound Start binds only the reviewed cold directory grant: "+mode,()=>scenario("cold-inbound-"+mode));

for(const outcome of ["busy","old-busy","redirected","lost","ack","replaced","stale","pending","ack-then-new","legacy","readonly"])
  test("Baidu disconnect retires old starts and recovers only from current owner status: "+outcome,()=>scenario("disconnect-"+outcome));

for(const outcome of ["retained","readonly","empty","busy","navigation","replaced"])
  test("Baidu cold pair lookup can be repeated without mutation after an unavailable or incomplete read: "+outcome,()=>scenario("preset-read-"+outcome));

for(const mode of ["restore","loss","flap","retry","stale","changed"])
  test("Baidu cold storage recheck before consent: "+mode,()=>scenario("setup-cold-"+mode));

for(const mountReview of ["recovered","still","ordinary","changed-again","unrecognized","media","moved","replaced","account","expired","status-failed","pair-failed","busy","late","unknown","redirected"])
  test("Baidu saved pair rechecks exact read-only mount refusal without Start: "+mountReview,()=>scenario({reopen:"mount",mountReview}));

for(const mode of ["before","during","renamed","path","confirm-change","confirm-lost","confirm-pair","confirm-cancel","success","child"])
  test("Baidu one-way fill keeps the original authorization and folders: "+mode,()=>scenario("one-way-"+mode));

test("Baidu saved pair retires its confirmation when the mount identity cannot be verified",()=>scenario({verify:"equal",rejectedStart:"mount-proof"}));
test("Baidu mounted pair stop retains prior totals and never auto-restarts",()=>scenario({initial:{...completedPair,state:"pair-media-unavailable",uploaded:0,imported:0,totalUploaded:2,totalImported:1}}));

for(const phase of ["idle","hashing","again","account","account-hashing"])
  test("Baidu newly observed media stop requires a new folder review: "+phase,()=>scenario("cold-media-stop-"+phase));

for(const phase of ["lost","wrong","order","count","completion","redirect","unknown","local","absent","ambiguous","missing","expired","replaced","late"])
  test("Baidu manual pair keeps reviewed operations without replay: "+phase,()=>scenario("manual-pair-recovery-"+phase));

for(const picker of ["first","edit","saved"])
  for(const reply of ["mounted","ordinary","unsupported","redirect","zero","late",...(picker==="saved"?[]:["read-only","root-profile"])])
    test("Baidu schedule location review "+picker+": "+reply,()=>scenario({picker,reply}));

for(const phase of ["before","hash","during","redirect-review","refused-review","replaced","expired","failed","folder","redirect-status","blocked","late","current"])
  test("Baidu device batch binds file selection to the current directory grant: "+phase,()=>scenario("device-grant-"+phase));

for(const phase of ["complete","stopped","current","replaced","unknown","redirect","wrong-account","late","post-window-replaced","post-window-offline","post-window-current","post-window-active"])
  test("Baidu terminal pair rechecks the original owner at the job deadline: "+phase,()=>scenario("terminal-window-"+phase));

for(const mode of ["redirect","201","202","extra","unknown","empty","invalid","delayed"])
  test("Baidu manual single check rejects a noncanonical reply and requires fresh selection: "+mode,()=>scenario("direct-verify-single-bad-"+mode));
test("Baidu manual redirected check never settles or replays an unconfirmed upload",()=>scenario("manual-prior-redirect"));

for(const flow of ["single","multi","wrong","before","hash","move","swap","single-swap","offline","late","between","stale-status","redirect","wrong-batch"])
  test("Owner checks local files against the original approved directory: "+flow,()=>scenario("direct-verify-"+flow));

for (const mode of ["lost","source","destination","hash","truncated","wrong-order","stopped","reserved","impossible","before","after","expired","late"])
  test("One-way fill verifies only reviewed snapshots after an uncertain reply: "+mode,()=>scenario("one-way-receipt-"+mode));

for(const mode of ["unavailable","empty","active","retry","grant","late","absent"])
  test("Baidu mount recovery re-reads an idle saved pair and current authority before restoring actions: "+mode,()=>scenario("setup-restore-"+mode));

for(const mode of ["current","reference","changed-before","changed-after","retired","expired","other","redirect","unavailable","incomplete"])
  test("Baidu compare source pins the reviewed directory: "+mode,()=>scenario("compare-source-"+mode));

for(const direction of ["pair","outbound"])
  for(const revisit of ["same","picked","done","owner","grant","folder","job","scope",...(direction==="pair"?["sent","spent","late"]:[])])
    test("Baidu "+direction+" rechecks the original scheduled receipt after browsing: "+revisit,()=>scenario(direction==="pair"?
      {verify:"equal",revisit,refreshWhileVerifying:revisit==="sent",accountAtVerification:revisit==="spent"}:
      "direct-outbound-recovery-revisit-"+revisit));

for(const direction of ["pair","outbound"])
  for(const mode of ["browse","refused","away","folder","review","approved","sent",...(direction==="pair"?["inbound"]:[])])
    test("Baidu "+direction+" retires the old schedule choice after browsing: "+mode,()=>scenario("direct-"+direction+"-browse-"+mode));

for(const direction of ["pair","outbound"])
  for(const mode of ["fresh","replaced","lost","hidden","missing","media","reselect","review-lost","review-invalid","review-redirect","review-denied"])
    test("Baidu direct "+direction+" start binds its own reviewed grant: "+mode,()=>scenario("direct-"+direction+"-"+mode));

for(const multi of [false,true])for(const mode of ["ok","before","before-grant","expired","late-picker","sent","sent-lost"]){
  const state=["late-picker","sent","sent-lost"].includes(mode)?"before-grant":mode;
  test("Baidu retired listing local import "+(multi?"batch":"single")+": "+mode,()=>scenario({
    importHandoff:"directory-download-"+state,[multi?"batchAck":"save"]:mode==="sent-lost"?"lost":"ok",
    sent:mode.startsWith("sent"),latePicker:mode==="late-picker"
  }));
}

for(const mode of ["plain","directory"])for(const action of ["download","export"]){
  for(const state of ["ok","before","after","expired","late","before-failure","after-failure",
    ...(mode==="directory"?["before-grant","after-grant","before-move"]:[])]){
    test("Baidu attachment "+mode+" "+action+" "+state,()=>scenario("handoff-"+mode+"-"+action+"-"+state));
  }
}

for(const state of ["delayed-revision","delayed-name","delayed-state","delayed-source","delayed-destination","delayed-idle","delayed-running","delayed-extra","delayed-partial","delayed-redirect","delayed-offline","delayed-lost","before","after","unavailable","current","prior","no-revision","changed","account","replaced","retry-before","retry-prior","retry-source","retry-grant","retry-folder","retry-offline","retry-late-grant"]){
  test("Baidu stopped upload: read-only comparison and separate restart decision "+state,()=>scenario("direct-outbound-recovery-"+state));
}

for(const phase of ["idle","hashing","running","stopped","stopped-hashing","complete","complete-hashing","incomplete","incomplete-hashing","remote","remote-hashing","remote-unnamed","prior","prior-hashing","mount","mount-hashing","account","account-hashing","remote-expired","prior-expired","auth-expired","remote-reconnected","prior-reconnected"]){
  test("Baidu upload retires a prior local review after another job or media stop: "+phase,()=>scenario("direct-outbound-retire-"+phase));
}

for(const afterEmpty of ["stop","complete","offline","grant","late-grant","empty"])
  test("Baidu saved pair: restore a previously empty view after "+afterEmpty,()=>scenario({
    afterEmpty,receiptWithoutPreset:"empty",stopWhileReading:true,
    initial:{active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0},
    after:{...completedPair,state:afterEmpty==="complete"?"complete":"stopped",windowEnds:"2026-12-13T21:59:00Z"},
  }));

for(const hashing of [false,true])for(const state of ["pair-stopped","pair-round-limit"])
  test(`Baidu saved pair: ${state} retires ${hashing?"pending digest":"old Start"} before explicit restart`,()=>scenario({
    changedJob:true,partialRestart:true,hashing,
    initial:{active:false,state:"idle",rounds:0,copied:0,kept:0,skipped:0,uploaded:0,imported:0,totalUploaded:0,totalImported:0},
    after:{...completedPair,state,windowEnds:"2026-12-13T21:34:15Z",rounds:2,kept:0,skipped:0,
      uploaded:state==="pair-stopped"?1:0,imported:0,totalUploaded:2,totalImported:1,
      ...(state==="pair-stopped"?{pairRows:[
        {name:"verified-remote.txt",direction:"upload",state:"verified"},
        {name:"pending-local.txt",direction:"import",state:"not-started"},
      ]}:{})},
  }));

for(const hashing of [false,true])for(const prior of ["completed","same-name","unverified"])
  test(`Baidu pair: new uncertain job retires ${hashing?"pending digest":"old Start"} (${prior})`,()=>scenario({
    changedJob:true,hashing,initial:prior==="completed"?completedPair:{...exactCold,totalUploaded:2,totalImported:1},
    after:{...(prior==="unverified"?stoppedLocal:{...exactCold,checkUploadReceiptRevision:"2".repeat(48)}),
      totalUploaded:2,totalImported:1},
  }));

for(const firstView of ["offline",503,401,403])
  test("Baidu saved pair: an interrupted first owner status does not strand the view "+firstView,()=>scenario({firstView}));

for(const singleReceipt of ["stored","lost"])
  test("Baidu submitted upload retention limit: "+singleReceipt,()=>scenario({singleReceipt,receiptLimit:true}));

for(const switchPicker of ["batch","verify","disconnect"])for(const singleReceipt of ["stored","lost","reserved"])
  test("Baidu submitted upload across "+switchPicker+": "+singleReceipt,()=>scenario({singleReceipt,switchPicker}));

for(const singleReceipt of ["stored","lost","reserved","conflict","cancel","draft","accepted","missing-id"])
  test("Baidu single upload keeps the original review through settlement: "+singleReceipt,()=>scenario({singleReceipt}));

for(const settling of ["stored","lost","cancel","partial","accepted","redirected","draft","checking"])
  test("Baidu device upload keeps the dispatched batch until settlement: "+settling,()=>scenario({settling}));

for(const importLibrary of ["absent","malformed","different-url","redirected","swapped"])
  test("Baidu manual import requires original library: "+importLibrary,()=>scenario({save:"stored",importLibrary}));

for(const save of ["missing-library","other-library","stored","next-stored","next-lost","lost","generic","accepted","redirect","other",
  "wrong-id","missing-id","no-trash","trashed","revision","hash","name","length","detach"])
  test("Baidu manual import keeps the exact local creation receipt: "+save,()=>scenario({save}));

for(const multi of [false,true])for(const target of ["mounted","ordinary","moved","ancestor","renamed","revision","generation","profile","unsupported","partial","redirect"])
  test("Baidu import destination lineage "+(multi?"batch":"single")+": "+target,()=>scenario({target,multi}));

for(const importLibrary of ["absent","malformed","different-url","swapped"])
  test("Baidu batch library continuity: "+importLibrary,()=>scenario({batchAck:"ok",importLibrary}));

for(const batchAck of ["pinned","retired","ambiguous","fake-stale","fake-ticket","fake-library","wrong-ticket","wrong-library","reverse","ok","partial","unavailable","lost","202","redirect","url","destination","short","order","repeat","size","missing","hash","unexpected","exists","preview","after-break","fake-stored","fake-dir","detach","capacity","recycle","skipped","changed-review","read-lost","reverse-lost","cap-pending","revoked"])
  test("Baidu exact local batch receipt: "+batchAck,()=>scenario({batchAck}));

for(const history of ["stored","missing","uncertain","redirect","wrong-file","wrong-id","wrong-preset","changed-input","changed-grant","replaced","forgotten","offline","overflow","owner-gone","double","hidden-input","hidden-reply","current-good","current-double","current-conflict","current-missing","current-grant","current-moved","current-revision","current-stale-file","current-receipt","current-denied","current-redirect","current-hidden","current-changed"]){
  test("Baidu saved pair historical receipt: "+history,()=>scenario({history}));
}

for(const direction of ["pair","outbound"])
  for(const mode of ["absent","malformed","swapped","redirected","different-url","unchanged"])
    test("Baidu original local library "+direction+": "+mode,()=>scenario("direct-"+direction+"-library-"+mode));

for(const mode of ["absent","malformed","swapped","redirected","different-url","unchanged"])
  test("Baidu inbound original library: "+mode,()=>scenario("cold-inbound-library-"+mode));

test("Baidu lost pair upload receipt waits for a fresh local check after busy status",()=>scenario({verify:"equal",revisit:"busy-status"}));

test("Baidu lost upload receipt waits for a fresh local check after busy status",()=>scenario("direct-outbound-recovery-busy-status"));

for(const action of ["download","export"])
  test("Baidu preserves the provider-listed digest in "+action,()=>scenario({listedDigest:true,attachmentHandoff:"directory-"+action+"-ok"}));
for(const multi of [false,true])
  test("Baidu preserves the provider-listed digest when choosing a "+(multi?"batch":"single")+" import",
    ()=>scenario({listedDigest:true,target:"ordinary",multi}));

test("Baidu later lost upload preserves the earlier confirmed total after read-only comparison",()=>scenario("direct-outbound-recovery-previous-confirmed"));

for(const mode of ["ack","lost","unknown"]) test("Baidu in-app mode requires fresh review and never starts or repeats a job: "+mode,()=>scenario("setup-mode-"+mode));

for(const finishStatusFault of ["redirect","ready","retired","connected","unavailable"]){
  test("Baidu cold Finish rejects inconsistent readiness: "+finishStatusFault,()=>scenario({finishStatusFault}));
}

for(const finishRecovery of ["accepted","replaced","pending","missing","new-owner","detached","closed","closed-refused","closed-changed","closed-ambiguous"]){
  test("Baidu exact Finish receipt after loss: "+finishRecovery,()=>scenario({finishRecovery}));
}

for (const browseGrant of ["current","stale"]) {
  test("Baidu directory browse uses the original grant: "+browseGrant,()=>scenario({attachmentHandoff:"download-ok",browseGrant}));
}

for (const action of ["download","export"]) {
  test("Baidu attachment request binds browser-to-provider authorization: "+action,()=>scenario({attachmentHandoff:"directory-"+action+"-ok",attachmentServerReview:true}));
}

for(const containerMode of ["disabled","expire","lost","okay","pending","sync"])test("Baidu first container staging: "+containerMode,()=>scenario({containerMode}));
