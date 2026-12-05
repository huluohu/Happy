import { readFileSync } from "node:fs";
import { harness, flush } from "./auth-static-harness.ts";
import { folderMoveCopy } from "../src/file-browser-folder-move-locales.ts";
import { validFileName } from "../src/file-browser-model.ts";
import { createFolderMoveController, folderMoveHTTPProof } from "../src/file-browser-folder-move-transport.ts";
import { folderReadManagementRequest, setExpectedSession } from "../src/api.ts";
import { initialFolderRead, reduceFolderRead } from "../src/file-browser-folders-model.ts";

let checkpoints=0;
function check(ok) {
  checkpoints++;
  if (!ok) throw new Error("mounted proof assertion");
}
async function run() {
  const { origin, proposal, username, password, fileID } = JSON.parse(readFileSync(0,"utf8"));
  check(/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin) && navigator.locks);
  const absoluteFetch=globalThis.fetch;
  const signal=AbortSignal.timeout(9000);
  const browse="/api/files/folders?parent="+proposal.folder;
  const preview="/api/files/folders/move/preview";
  const execute="/api/files/folders/move/execute";
  const allowed=new Set(["GET /api/auth/mode","POST /api/login","GET /api/state","POST "+preview,"POST "+execute,"GET "+browse]);
  let cookie;
  const dispatches=[];
  globalThis.fetch=async (path, options={})=>{
    const method=options.method??"GET";
    check(typeof path==="string" && allowed.has(method+" "+path));
    const headers=new Headers(options.headers);
    headers.set("Origin",origin);
    if(cookie) headers.set("Cookie",cookie);
    dispatches.push(path);
    return absoluteFetch(origin+path,{...options,headers,redirect:"error",signal:options.signal?AbortSignal.any([signal,options.signal]):signal});
  };
  async function loginStage(path, payload) {
    const response=await fetch(path,payload?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)}:{});
    check(response.status===200);
    const record=response.headers.getSetCookie().at(0);
    if(record) cookie=record.split(";")[0];
    const reader=response.body.getReader();
    const chunks=[];
    let bytes=0;
    try {
      for (;;) {
        const next=await reader.read();
        if(next.done) break;
        bytes+=next.value.length;
        if(bytes>65536) { await reader.cancel(); throw new Error("bootstrap bound"); }
        chunks.push(next.value);
      }
    } finally { reader.releaseLock(); }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  }
  await loginStage("/api/auth/mode");
  await loginStage("/api/login",{username,password});
  const state=await loginStage("/api/state");
  check(state.sessionStamp && state.ownerStamp && Number.isSafeInteger(state.identityVersion));
  setExpectedSession(state.sessionStamp);
  const scope={session:state.sessionStamp,owner:state.ownerStamp,identityVersion:state.identityVersion};
  const authority={scope,candidates:[proposal]};
  const choices=[{proposal,folder:"Owned nested folder",source:"Original parent",destination:"Chosen parent"}];
  const host=harness(async()=>{throw new Error("unexpected harness transport");},undefined,{imports:{"./file-browser-folder-move-locales.ts":{folderMoveCopy},"./file-browser-model.ts":{validFileName}}});
  let mounted;
  let completion=Promise.resolve();
  const controller=createFolderMoveController(folderMoveHTTPProof,Date.now,next=>{ if(mounted) mounted.props.state=next; });
  controller.setAuthority(authority);
  mounted=host.mount("FileBrowserFolderMovePane.vue",{
    state:controller.state,locale:"en",choices,now:Date.now,
    onIntent(event){ completion=controller.intent(event); },
  });
  const click=(name)=>{
    const button=host.nodes().find(node=>node.type==="button" && node.text===name);
    check(button && typeof button.props.onClick==="function");
    return button.props.onClick;
  };
  try {
    click(folderMoveCopy.en.choose)();
    await completion; await flush();
    check(controller.state.status==="review");
    const current=click(folderMoveCopy.en.confirm);
    check(host.nodes().some(node=>node.props.id==="file-folder-move-review"));
    check(host.nodes().filter(node=>node.type==="bdi").map(node=>node.text).join("|")==="Owned nested folder|Original parent|Chosen parent");
    check(!dispatches.includes(execute));
    current();
    await completion; await flush();
    check(dispatches.filter(path=>path===execute).length===1 && controller.state.status==="committed");
    const count=dispatches.length;
    current(); await flush(); // Retained callback belongs to the removed review.
    check(dispatches.length===count);
    let read=reduceFolderRead(initialFolderRead,{type:"scope",scope:{...scope,protocol:3,authorized:true,active:true}});
    read=reduceFolderRead(read,{type:"request",folder:proposal.folder});
    check(read.status==="loading");
    const value=await folderReadManagementRequest(proposal.folder,scope.session,signal);
    read=reduceFolderRead(read,{type:"response",ticket:read.ticket,value});
    check(read.status==="ready" && read.view.generation===controller.state.receipt.generation && read.view.parent===proposal.destination && read.view.files.length===1 && read.view.files[0].id===fileID);
  } finally {
    mounted.app.unmount(); setExpectedSession(""); globalThis.fetch=absoluteFetch;
  }
}
try { await run(); process.stdout.write("M25 NODE MODEL LOOPBACK OK\n"); }
catch { process.stdout.write("M25 MOUNTED CHECKPOINT "+checkpoints+"\n"); process.exitCode=1; }
