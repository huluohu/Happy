import { readFileSync } from "node:fs";
import { initialFolderMove, reduceFolderMove } from "./file-browser-folder-move-model.ts";
import { initialFolderRead, reduceFolderRead } from "./file-browser-folders-model.ts";

function requireProof(ok, stage) {
  if (!ok) throw new Error(stage);
}
async function run() {
  const { origin, proposal, username, password, fileID } = JSON.parse(readFileSync(0, "utf8"));
  requireProof(/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin), "origin");
  const signal = AbortSignal.timeout(6000);
  let cookie, stamp;
  const known = new Set(["/api/auth/mode", "/api/login", "/api/state", "/api/files/folders/move/preview", "/api/files/folders/move/execute", "/api/files/folders?parent="+proposal.folder]);
  async function request(path, payload, status=200) {
    requireProof(known.has(path), "path");
    const headers = { Origin: origin };
    if (cookie) headers.Cookie = cookie;
    if (stamp) headers["X-Happy-Session"] = stamp;
    if (path.startsWith("/api/files/")) headers["X-Happy-File-Protocol"] = "3";
    if (payload) headers["Content-Type"] = "application/json";
    const response = await fetch(origin+path, { method: payload ? "POST" : "GET", headers, body: payload ? JSON.stringify(payload) : undefined, signal, redirect: "manual" });
    requireProof(response.status === status, "HTTP "+path.split("?")[0]+" "+response.status);
    const reader = response.body?.getReader();
    let size=0;
    const chunks=[];
    if (reader) for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size+=value.length;
      if (size>65536) { await reader.cancel(); throw new Error("response bound"); }
      chunks.push(value);
    }
    return { response, body: Buffer.concat(chunks).toString() };
  }
  function takeCookie(response) {
    const value=response.headers.getSetCookie().at(0)?.split(";")[0];
    requireProof(value, "cookie");
    return value;
  }
  cookie=takeCookie((await request("/api/auth/mode")).response);
  cookie=takeCookie((await request("/api/login", {username,password})).response);
  const state=JSON.parse((await request("/api/state")).body);
  stamp=state.sessionStamp;
  requireProof(typeof stamp==="string" && stamp.length>0 && typeof state.ownerStamp==="string" && state.ownerStamp.length>0 && Number.isSafeInteger(state.identityVersion) && state.identityVersion>0, "session");
  const scope={session:stamp,owner:state.ownerStamp,identityVersion:state.identityVersion};
  let move=reduceFolderMove(initialFolderMove,{type:"authority", authority:{scope,candidates:[proposal]}});
  move=reduceFolderMove(move,{type:"preview", proposal});
  requireProof(move.status==="previewing", "preview state");
  const preview=JSON.parse((await request("/api/files/folders/move/preview",move.command)).body);
  move=reduceFolderMove(move,{type:"previewReply",ticket:move.ticket,value:preview,now:Date.now()});
  requireProof(move.status==="review", "review state");
  const retainedReview=move;
  requireProof(reduceFolderMove(move,{type:"confirm",ticket:Symbol(),acknowledge:true,now:Date.now()})===retainedReview, "unrelated review ticket");
  move=reduceFolderMove(move,{type:"confirm",ticket:retainedReview.ticket,acknowledge:true,now:Date.now()});
  requireProof(move.status==="pending", "pending state");
  const result=JSON.parse((await request("/api/files/folders/move/execute",move.command)).body);
  move=reduceFolderMove(move,{type:"executeReply",ticket:move.ticket,value:result});
  requireProof(move.status==="committed", "receipt state");
  let read=reduceFolderRead(initialFolderRead,{type:"scope",scope:{...scope,protocol:3,authorized:true,active:true}});
  read=reduceFolderRead(read,{type:"request",folder:proposal.folder});
  requireProof(read.status==="loading", "read state");
  const value=JSON.parse((await request("/api/files/folders?parent="+proposal.folder)).body);
  read=reduceFolderRead(read,{type:"response",ticket:read.ticket,value});
  requireProof(read.status==="ready" && read.view.generation===move.receipt.generation && read.view.parent===proposal.destination && read.view.files.length===1 && read.view.files[0].id===fileID,"same-root current read");
}
try { await run(); process.stdout.write("M25 NODE MODEL LOOPBACK OK\n"); }
catch (error) {
  const message=error instanceof Error && /^(?:HTTP \/api\/[a-z/-]+ [1-5]\d\d|[a-z ]{1,48})$/.test(error.message) ? error.message : "closed failure";
  process.stderr.write("M25 NODE MODEL: "+message+"\n"); process.exitCode=1;
}
