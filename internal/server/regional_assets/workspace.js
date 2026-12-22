"use strict";
(async () => {
  const t = window.happyRegionalTranslate || (key => key);
  const base = {credentials: "same-origin", cache: "no-store", redirect: "error"};
  const root = document.getElementById("workspace");
  const feedback = document.getElementById("feedback");
  const add = (at, tag, text) => {
    const e = document.createElement(tag);
    if (text) e.textContent = text;
    at.append(e);
    return e;
  };
  function baiduReviewedAuthorize(raw, approvedCallback) {
    try {
      const callback=new URL(approvedCallback), target=new URL(raw);
      if(callback.href!==approvedCallback || callback.protocol!=="http:" ||
         !["127.0.0.1","localhost","[::1]"].includes(callback.hostname) ||
         Number(callback.port)<1024 || !callback.port || callback.pathname==="/" ||
         callback.username || callback.password || callback.search || callback.hash ||
         target.origin!=="https://pan.baidu.com" || target.pathname!=="/union/oauth/authorize" ||
         target.username || target.password || target.hash) return null;
      const q=target.searchParams;
      const expected={authorization_type:"directory",response_type:"code",scope:"basic,netdisk",redirect_uri:approvedCallback};
      if([...q].length!==6 || Object.entries(expected).some(([key,value])=>q.getAll(key).length!==1||q.get(key)!==value) ||
         q.getAll("client_id").length!==1 || !q.get("client_id") ||
         q.getAll("state").length!==1 || !/^[A-Za-z0-9_-]{43}$/.test(q.get("state"))) return null;
      return target.href;
    }catch{ return null; }
  }
  let stamp;
  const report = (text) => { feedback.textContent = text; };
  try {
    const who = await fetch("/api/state", base);
    if (!who.ok) throw Error();
    stamp = (await who.json()).sessionStamp;
    if (!stamp) throw Error();
  } catch {
    report(t("login"));
    return;
  }
  const req = async (provider, action, payload, listReview) => {
    const headers = {"X-Happy-Session": stamp};
    if (provider==="alipan-open"&&action==="list"&&listReview) {
      headers["X-Happy-Alipan-Folder"]=listReview.folder;
      headers["X-Happy-Alipan-Read-Revision"]=listReview.revision;
    }
    if (provider==="baidu"&&["list","download","export"].includes(action)&&listReview)
      headers["X-Happy-Baidu-Directory-Grant"]=listReview.grant;
    const init = {...base, headers};
    if (payload !== undefined) {
      init.method = "POST";
      init.body = JSON.stringify(payload);
      headers["Content-Type"] = "application/json";
    }
    // A single Alipan import has a 65 s server deadline. Bound the browser
    // receipt wait slightly after it; an aborted response is not a failed save.
    if ((provider === "alipan-reference" && action === "import") ||
        (provider === "alipan-open" && action === "import-reviewed"))
      init.signal = AbortSignal.timeout(70_000);
    const r = await fetch("/api/cloud-storage/" + provider + "/" + action, init);
    if (!r.ok) {
      const failure=Object.assign(Error("refused"),{status:r.status});
      if((provider==="115-open"||provider==="alipan-open")&&action==="schedule/start"&&r.status===409&&!r.redirected&&
          (provider!=="alipan-open"||r.url===window.location.origin+"/api/cloud-storage/alipan-open/schedule/start")){
        try {
          const detail=await r.json();
          failure.staleOfficialReview=detail?.code===(provider==="115-open"?"official115_review_changed":"alipan_schedule_review_changed")&&Object.keys(detail).length===1;
        } catch { /* A lost response does not prove the job was refused. */ }
      }
      if(provider==="115-open"&&["list","download-pinned","import","import-target","import-reviewed"].includes(action)&&r.status===409&&!r.redirected){
        try {
          const detail=await r.json();
          failure.read115Refused=detail?.code==="cloud_storage_operation_refused"&&Object.keys(detail).length===1;
        } catch { /* Neither a generic conflict nor a transport error establishes expiry. */ }
      }
      if(provider==="baidu"&&action==="directory/begin-reviewed"&&r.status===412&&r.redirected===false&&
          r.url===window.location.origin+"/api/cloud-storage/baidu/directory/begin-reviewed"){
        try{
          const detail=await r.json();
          failure.changedBaiduSetup=detail?.code==="baidu_setup_profile_changed"&&Object.keys(detail).length===1;
        }catch{ /* An unknown reply does not prove a mismatch. */ }
      }
      if(provider==="baidu"&&["import-reviewed","batch/preview","batch/commit"].includes(action)&&r.status===412&&r.redirected===false&&
          r.url===window.location.origin+"/api/cloud-storage/baidu/"+action){
        try {
          const detail=await r.json();
          failure.changedBaiduImport=detail?.code==="baidu_import_review_changed"&&Object.keys(detail).length===1;
        } catch { /* Unknown outcome: never submit again. */ }
      }
      if(provider==="115-open"&&action==="import-reviewed"&&r.status===412&&r.redirected===false&&
          r.url===window.location.origin+"/api/cloud-storage/115-open/import-reviewed"){
        try {
          const detail=await r.json();
          failure.changed115Import=detail?.code==="official115_import_changed"&&Object.keys(detail).length===1;
        } catch { /* Unknown outcome: never submit again. */ }
      }
      if(provider==="alipan-open"&&(action==="import-reviewed"||action==="import-target")&&r.status===412&&r.redirected===false&&
          r.url===window.location.origin+"/api/cloud-storage/alipan-open/"+action){
        try {
          const detail=await r.json();
          failure.aliReviewChanged=detail?.code==="alipan_import_review_changed"&&Object.keys(detail).length===1;
        } catch { /* Never infer the fate of a copy from a malformed response. */ }
      }
      if(provider==="alipan-open"&&(action==="list"||action==="download-pinned"||action==="import-reviewed")&&r.status===409&&!r.redirected){
        try {
          const problem=await r.json();
          failure.alipanReadRefused=problem?.code==="cloud_storage_operation_refused"&&Object.keys(problem).length===1;
        } catch { /* A conflict alone is not proof that the local lease ended. */ }
      }
      if(provider==="baidu"&&(action==="pair-schedule/start"||action==="upload-schedule/start"||action==="schedule/start")&&r.status===503&&!r.redirected){
        try {
          const code=(await r.json())?.code;
          failure.localFolderUnavailable=code==="files_storage_unavailable"||code==="files_storage_uncertain";
          failure.pairMediaUnavailable=action==="pair-schedule/start"&&code==="baidu_pair_media_unavailable";
          failure.localFolderReadOnly=code==="files_storage_read_only";
        } catch { /* Keep an unrecognized reply uncertain. */ }
      }
      if(provider==="baidu"&&(action==="pair-schedule/start"||action==="upload-schedule/start")&&r.status===409&&!r.redirected){
        try { failure.accountReviewDenied=["baidu_schedule_account_review_required","baidu_schedule_account_changed"].includes((await r.json())?.code); } catch {}
      }
      if(provider==="baidu"&&action==="disconnect"&&r.status===409&&!r.redirected){
        try{
          const reply=await r.json();
          if(reply&&Object.keys(reply).length===1){
            if(reply.code==="baidu_disconnect_review_required")failure.disconnectNotice="baiduDisconnectNoChange";
            if(reply.code==="baidu_disconnect_draining")failure.disconnectNotice="baiduDisconnectPendingStop";
          }
        }catch{ /* Never infer a revocation from a generic conflict. */ }
      }
      if(provider==="115-reference" && (action==="write/preview"||action==="write/check") && r.status===410 && !r.redirected){
        try { failure.referenceExpired=(await r.json())?.code==="cloud_storage_grant_expired"; } catch { /* Not a confirmed expiry. */ }
      }
      if(provider==="baidu"&&action==="verify-files"&&r.status===412&&!r.redirected){
        try { failure.batchGrantChanged=(await r.json())?.code==="baidu_recovery_grant_unverified"; } catch { /* Do not infer a specific refusal. */ }
      }
      if(provider==="baidu"&&(action==="verify-pair-receipt"||action==="verify-upload-receipt")&&r.status===412&&!r.redirected){
        try { failure.pairAccountUnverified=(await r.json())?.code==="baidu_recovery_account_unverified"; } catch { /* Keep the normal stale-receipt path. */ }
      }
      throw failure;
    }
    return r;
  };
  async function withReviewedBaiduPresetSave(grant, stillCurrent, submit) {
    if(typeof grant!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(grant))return;
    let visibilityChanged=false;
    const observeVisibility=()=>{visibilityChanged=true;};
    const current=()=>!visibilityChanged&&!document.hidden&&stillCurrent();
    if(!current())return;
    document.addEventListener("visibilitychange",observeVisibility);
    const utf8=new TextEncoder(),bytes=utf8.encode(grant);
    const domain=utf8.encode("happy:baidu:pair-preset-save:v1\x00");
    const input=new Uint8Array(domain.length+32);
    try{
      const lease=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
      try{
        if(!current())return;
        input.set(domain);input.set(lease,domain.length);
        const reviewedGrant=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",input)),x=>x.toString(16).padStart(2,"0")).join("");
        if(current())return await submit(reviewedGrant);
      }finally{lease.fill(0);}
    }finally{
      bytes.fill(0);input.fill(0);
      document.removeEventListener("visibilitychange",observeVisibility);
    }
  }
  const saveVerified = async (response, name, mime, stillCurrent, beforeSave=null, reviewed115=null, expectedBytes=null) => {
    const bytes = await response.arrayBuffer();
    if (expectedBytes!==null && bytes.byteLength!==expectedBytes) throw Error();
    const sum = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
      (n) => n.toString(16).padStart(2, "0")).join("");
    if (sum !== response.headers.get("X-Happy-SHA256")) throw Error();
    if (reviewed115) {
      const content = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-1", bytes)),
        n => n.toString(16).padStart(2, "0")).join("");
      if (bytes.byteLength !== reviewed115.bytes || content !== reviewed115.version.split(":")[0]) throw Error();
    }
    if (beforeSave && !await beforeSave()) return;
    if (!stillCurrent()) return;
    const local = URL.createObjectURL(new Blob([bytes], {type: mime}));
    const link = document.createElement("a");
    link.href = local;
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(local), 1000);
    report(t("saved"));
  };
  report("");
  for (const [provider, label, host] of [["google", "Google Drive", "accounts.google.com"], ["baidu", t("baidu"), "openapi.baidu.com"], ["dropbox", "Dropbox", "www.dropbox.com"], ["alipan-reference", t("alipanReference"), ""], ["alipan-open", t("alipanOpen"), "openapi.alipan.com"], ["115-open", t("official115"), "passportapi.115.com"], ["115-reference", t("reference115"), ""], ["quark-reference", t("quarkOwned"), ""]]) {
    const pane = add(root, "section");
    pane.id = "provider-" + provider;
    const ref115=provider==="115-reference";
    const openAli=provider==="alipan-open";
    const open115=provider==="115-open";
    const ali=provider==="alipan-reference";
    const quark=provider==="quark-reference";
    if(provider==="alipan-reference"||openAli||open115||ref115||quark)pane.hidden=true;
    add(pane, "h2", label);
    const context = add(pane, "p");
    const setupArea = provider === "baidu" ? add(pane, "div") : null;
    const setup = setupArea ? add(setupArea, "p") : null;
    if (setup) {
      setup.dataset.baiduSetup = "";
      setup.setAttribute("role", "status");
    }
    const actions = add(pane, "div");
    actions.className = "actions";
    const outboundRecoveryNotice=provider==="baidu"?add(pane,"div"):null;
    const clearOutboundRecoveryNotice=()=>{
      if(outboundRecoveryNotice){
        delete outboundRecoveryNotice.dataset.baiduOutboundRecoveryNotice;
        outboundRecoveryNotice.replaceChildren();
      }
    };
    const alipanLocation = ali ? add(pane, "div") : null;
    const rows = add(pane, "ul");
    const exportPanel = add(pane, "div");
    exportPanel.className = "actions regional-export";
    const fill = add(pane, "div");
    fill.className = "dropbox-fill";
    const button = (at, label, action) => {
      const b = add(at, "button", label);
      b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        try { await action(); }
        catch { report(t("fail")); }
        finally { b.disabled = false; }
      });
      return b;
    };
    const importArea = add(pane, "div");
    importArea.className = "regional-import";
    const importPanel = provider==="baidu"?add(importArea,"div"):importArea;
    // Keep dispatched local saves separate from the next folder picker.
    let pendingBaiduSingle=null;
    const baiduImports = provider==="baidu"?add(importArea,"div"):null;
    const deviceReceipts = provider==="baidu"?add(importArea,"div"):null;
    let importLoad = 0;
    let openBaiduScheduleCheck = null;
    let refusedBaiduOutboundGrant = null;
    let baiduManualFillScope = null;
    // The pair and one-way upload panels of the 115 and Aliyun test channels
    // show the same saved folder pair; a save or removal in one repaints the others.
    const presetSiblings=[];
    const setupSchedule = (mode) => {
      const pair=mode==="pair", outbound=mode==="outbound";
      const officialInbound=(open115||openAli)&&mode==="inbound";
      const inboundJobKey=openAli?"officialAlipanJob":"official115Job";
      const inboundRevisionKey=openAli?"officialAlipanReadRevision":"official115ReadRevision";
      const officialReviewChanged=openAli?"alipanOpenScheduleReviewChanged":"official115ReviewChanged";
      const officialStartUnknown=openAli?"alipanOpenScheduleStartUnknown":"official115StartUnknown";
      const inboundFolderOK=value=>typeof value==="string"&&(openAli?
        /^(?!root$)[A-Za-z0-9_-]{1,192}$/.test(value):/^(0|[1-9][0-9]{0,19})$/.test(value));
      const inboundAuthority=(state,folder)=>openAli?
        state?.available===true&&state.folder===folder&&inboundFolderOK(folder)&&typeof state.connected==="boolean"&&
          alipanStatusKeys(state,["available","connected","folder","authorized","awaiting",inboundRevisionKey]):
        callback115Status(state,folder,device115Mode);
      const baiduPair=provider==="baidu"&&pair, baiduOutbound=provider==="baidu"&&outbound;
      const inboundBaidu=provider==="baidu"&&!pair&&!outbound;
      const showJobTotals=ali||(quark&&pair)||baiduPair;
      const route=pair?"pair-schedule":outbound?"upload-schedule":"schedule";
      const schedulePanel = add(pane,"div");
      schedulePanel.className="regional-import baidu-schedule";
      schedulePanel.dataset.scheduleDirection=mode;
      let scheduleEnabled=false, scheduleConnected=false, scheduleFolder="", scheduleSelection="", schedulePick=0;
      let scheduleGrant=null,savedStartNotice=null,lastUploadIssue=null;
      const showSavedStartNotice=()=>{
        schedulePanel.querySelector("[data-baidu-saved-start-notice]")?.remove();
        if(!savedStartNotice)return;
        const notice=add(schedulePanel,"p",t(savedStartNotice));
        notice.dataset.baiduSavedStartNotice="";
        notice.setAttribute("role","status");
      };
      let scheduleStatusRead=null, scheduleMutation=false, scheduledCheck=null, localPairOnly=false;
      // A status GET describes the current slot, not necessarily our POST.
      let slot115=null, grant115=null, launched115=null, unknown115=false;
      const job115=id=>typeof id==="string"&&/^[0-9a-f]{48}$/.test(id);
      // The server owns the deadline. Browser time only formats the receipt.
      // Keep nanoseconds: a next round one tick before the end is still valid.
      let launchedEnd115=null, observed115=null, pendingAlipanStop=null, scheduled115Candidate=null;
      const inboundCheckName=openAli?"officialAlipanCheckImportName":"official115CheckImportName";
      const checkOfficialInboundCandidate=(r,currentGrant)=>{
        const pane=schedulePanel.querySelector("[data-schedule-import-check]");
        if(!pane)return;
        const name=r?.[inboundCheckName],id=r?.[inboundJobKey],grant=r?.[inboundRevisionKey];
        if(!currentGrant||unknown115||!scheduleConnected||!name||launched115&&launched115!==id){
          scheduled115Candidate=null;
          pane.replaceChildren();
          return;
        }
        const b={name,id,grant,generation:pageGeneration};
        if(scheduled115Candidate?.name===name&&scheduled115Candidate.id===id&&scheduled115Candidate.grant===grant&&
           scheduled115Candidate.generation===b.generation&&scheduled115Candidate.pane===pane)return;
        scheduled115Candidate={...b,pane};
        const checkBinding=scheduled115Candidate;
        const current=()=>scheduled115Candidate===checkBinding&&pane.isConnected&&!document.hidden&&
          b.generation===pageGeneration&&b.grant===scheduleGrant&&slot115===b.id;
        pane.replaceChildren();
        const check=button(pane,t("official115ScheduleCheckImport")+" · "+name,async()=>{
          if(!current()||!check.isConnected||scheduleMutation)return;
          check.remove();
          const feedback=add(pane,"p");
          feedback.setAttribute("role","status");
          feedback.textContent=t("importCheck");
          try{
            const response=await req(provider,"schedule/check-import",{job:id,readRevision:grant});
            const data=await response.json();
            if(!current()||!feedback.isConnected)return;
            if(response.status!==200||response.redirected!==false||
               response.url!==window.location.origin+"/api/cloud-storage/"+provider+"/schedule/check-import"||
               data?.job!==id||Object.keys(data).some(k=>k!=="job"&&k!=="candidate"))throw Error();
            const x=data.candidate;
            if(x!==undefined&&(!/^f-[0-9a-f]{32}$/.test(x?.id)||x.name!==name||x.revision!==1||x.trashed!==false||
               !Number.isSafeInteger(x.bytes)||x.bytes<0||x.bytes>16*1024*1024||
               !/^[0-9a-f]{64}$/.test(x.sha256)))throw Error();
            feedback.textContent=x?t("alipanCandidate")+" · "+name+" · SHA-256 "+x.sha256:t("alipanNoEvidence");
          }catch{
            if(current()&&feedback.isConnected)feedback.textContent=t("alipanNoEvidence");
          }
        });
        check.dataset.scheduleCheckImport="";
      };
      const instant115=value=>{
        if(!validWindow(value))return null;
        const parts=/^(\d{4}-\d\d-\d\d)T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.(\d+))?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
        if(!parts||new Date(parts[1]).toISOString().slice(0,10)!==parts[1])return null;
        return BigInt(Date.parse(value.replace(/\.\d+/,"")))*1000000n+BigInt((parts[3]||"").padEnd(9,"0"));
      };
      const inboundReceiptStatus=(reply,r,starting=false)=>{
        if(reply?.status!==200||reply.redirected!==false||typeof r?.active!=="boolean"||openAli&&
           reply.url!==window.location.origin+"/api/cloud-storage/alipan-open/schedule/"+(starting?"start":"status"))return false;
        const fields=["state","active","rounds","copied","kept","skipped","uploaded","imported","totalUploaded","totalImported"];
        if(![r.rounds,r.copied,r.kept,r.skipped].every(n=>Number.isSafeInteger(n)&&n>=0)||
           [r.uploaded,r.imported,r.totalUploaded,r.totalImported].some(n=>n!==0))return false;
        const empty=!r.rounds&&!r.copied&&!r.kept&&!r.skipped;
        if(r.state==="idle")return !starting&&!r.active&&empty&&Object.keys(r).length===fields.length;
        const end=instant115(r.windowEnds),id=r[inboundJobKey];
        if(end===null||!job115(id)||!inboundFolderOK(r.source)||
           typeof r.destination!=="string"||!r.destination||
           (launched115===id&&launchedEnd115!==r.windowEnds)||
           (observed115?.id===id&&(observed115.end!==r.windowEnds||observed115.source!==r.source||
             observed115.destination!==r.destination||r.rounds<observed115.rounds||(r.totalCopied??0)<observed115.total||
             !observed115.active&&r.active||r[inboundRevisionKey]!==undefined&&observed115.grant!==r[inboundRevisionKey])))return false;
        fields.push(inboundJobKey,"source","destination","windowEnds");
        if(r[inboundRevisionKey]!==undefined){
          if(typeof r[inboundRevisionKey]!=="string"||!/^[0-9a-f]{64}$/.test(r[inboundRevisionKey]))return false;
          fields.push(inboundRevisionKey);
        }
        if(r[inboundCheckName]!==undefined){
          if(starting||r.active||r.state!=="check-local"||!r[inboundRevisionKey]||
             typeof r[inboundCheckName]!=="string"||!r[inboundCheckName]||
             r[inboundCheckName].length>255||/[\u0000-\u001f\u007f/\\]/.test(r[inboundCheckName]))return false;
          fields.push(inboundCheckName);
        }
        if(r.totalCopied!==undefined){
          if(!Number.isSafeInteger(r.totalCopied)||r.totalCopied<1||!r.rounds)return false;
          fields.push("totalCopied");
        }
        if((r.totalCopied??0)<r.copied||Object.keys(r).some(k=>k!=="next"&&!fields.includes(k)))return false;
        if(r.state==="waiting")return r.active&&empty&&r.next===undefined;
        if(starting)return false;
        if(r.state==="scanning")return r.active&&r.next===undefined;
        const finished=["complete","incomplete","throttled"].includes(r.state);
        if(!r.active)return r.next===undefined&&(r.state==="stopped"||r.rounds>0&&
          (finished||["check-local","auth-failed","check-remote-roster"].includes(r.state)));
        const next=instant115(r.next);
        return finished&&r.rounds>0&&next!==null&&next<end;
      };
      const observeOfficialInbound=r=>{
        const next=r?.state==="idle"?"idle":r?.[inboundJobKey]||null;
        const sameGrant=!!scheduleGrant&&r?.[inboundRevisionKey]===scheduleGrant&&r.source===scheduleFolder;
        const changed=next!==slot115||r?.active!==scheduleActive||r?.[inboundRevisionKey]!==grant115;
        if(r)grant115=r[inboundRevisionKey];
        if(r&&(!r.active||pendingAlipanStop!==next))pendingAlipanStop=null;
        if(!next||changed||r?.active){
          schedulePick++;
          schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
        }
        slot115=next;
        if(r?.[inboundJobKey])observed115={id:next,end:r.windowEnds,source:r.source,destination:r.destination,
          active:r.active,grant:r[inboundRevisionKey],rounds:r.rounds,total:r.totalCopied??0};
        if(!launched115&&!unknown115&&r?.active&&sameGrant){
          launched115=next;
          launchedEnd115=r.windowEnds;
        }
        const receipt=schedulePanel.querySelector("[data-schedule-receipt]");
        if(receipt)receipt.hidden=!next;
        const note=schedulePanel.querySelector("[data-schedule-verification]");
        if(note)note.textContent=unknown115?t(officialStartUnknown):
          !next||launched115&&launched115!==next||next!=="idle"&&!sameGrant?
            t("baiduScheduledTaskNotVerified")+(launched115?" · ID "+launched115:""):"";
        if(note&&!next&&launchedEnd115)note.textContent+=" · "+t("baiduPairWindowEnds").replace("{time}",new Date(launchedEnd115).toLocaleString());
        const stop=schedulePanel.querySelector("[data-schedule-stop]");
        if(stop)stop.hidden=!r?.active||!sameGrant||unknown115||pendingAlipanStop===next||!!launched115&&launched115!==next;
        checkOfficialInboundCandidate(r,sameGrant);
        if(!next){
          const choose=schedulePanel.querySelector("[data-schedule-choose]");
          if(choose)choose.hidden=true;
        }
      };
      // The one-way upload task of a reference write channel is its pair task
      // without the import direction: same saved choice, receipts and review.
      const referencePaired=(ref115||ali)&&(pair||outbound);
      const supportsPreset=(provider==="baidu"&&pair)||referencePaired;
      const requireSavedResume=referencePaired;
      let preset=null,presetLoaded=false,scheduleActive=false,presetGeneration=0;
      const alipanPair=ali&&(pair||outbound);
      const syncPresets=()=>{for(const view of presetSiblings)if(view!==scheduleView)view.repaintPreset?.();};
      let alipanReceipt=null,alipanCheckKey=null;
      const showAlipanCheck=view=>{
        const panel=schedulePanel.querySelector("[data-alipan-job-check]");
        if(!panel)return;
        const unknown=view?.pairRows?.filter(r=>r.state==="unknown");
        const revision=view?.alipanReceiptRevision;
        const eligible=scheduleConnected&&view?.active===false&&view.state==="alipan-upload-unknown"&&
          typeof revision==="string"&&/^[a-f0-9]{48}$/.test(revision)&&
          unknown?.length===1&&unknown[0].direction==="upload";
        const key=eligible?JSON.stringify([pageGeneration,view]):null;
        if(key===alipanCheckKey)return;
        alipanCheckKey=key;
        panel.replaceChildren();
        if(!eligible)return;
        const name=unknown[0].name, generation=pageGeneration;
        let busy=false;
        const current=()=>key===alipanCheckKey&&generation===pageGeneration&&
          check.isConnected&&scheduleConnected&&!scheduleMutation;
        const check=button(panel,t("alipanCheck")+" · "+name,async()=>{
          if(busy||!current()||document.hidden)return;
          busy=true;
          result.textContent=t("checking");delete result.dataset.outcome;
          let verified=false;
          try{
            // The server resolves the original upload. No name, path or
            // provider selector from this page can retarget that receipt.
            const reply=await req(provider,route+"/check",{receiptRevision:revision});
            const data=await reply.json();
            verified=reply.status===200&&!reply.redirected&&data?.state==="verified"&&
              data.receiptRevision===revision&&Object.keys(data).length===2;
          }catch{ /* A failed check never resolves an unknown upload. */ }
          finally{busy=false;}
          if(!current())return;
          result.dataset.outcome=verified?"verified":"unknown";
          result.textContent=name+" · "+t(verified?"alipanCheckVerified":"alipanCheckUnknown");
        });
        check.dataset.scheduleProof="";
        const result=add(panel,"p");
        result.dataset.scheduleProofResult="";
        result.setAttribute("role","status");
      };
      const alipanReady=()=>alipanReceipt!==null&&scheduleConnected&&!scheduleActive&&!scheduleMutation;
      const observeAlipan=receipt=>{
        if(receipt!==alipanReceipt){
          alipanReceipt=receipt;
          schedulePick++;
          schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
        }
        if(receipt===null){
          const choose=schedulePanel.querySelector("[data-schedule-choose]");
          if(choose)choose.hidden=true;
          schedulePanel.querySelector("[data-baidu-preset]")?.replaceChildren();
        }
      };
      let baiduScheduleKnown=false,restorePending=false,baiduEditing=false,baiduEditReceipt=null;
      const baiduEditFenced=()=>baiduPair&&baiduEditReceipt!==null;
      const validBaiduPreset=p=>p&&typeof p.id==="string"&&/^[a-f0-9]{48}$/.test(p.id)&&
        typeof p.remote==="string"&&p.remote.startsWith("/")&&p.remote.length<=512&&
        typeof p.local?.id==="string"&&/^(root|d-[a-f0-9]{32})$/.test(p.local.id)&&
        typeof p.local.name==="string"&&typeof p.local.parent==="string"&&
        Number.isSafeInteger(p.local.revision)&&p.local.revision>0;
      const sameBaiduFolder=(a,b)=>a.id===b.id&&a.name===b.name&&a.parent===b.parent&&a.revision===b.revision;
      const sameBaiduPreset=(a,b)=>validBaiduPreset(a)&&validBaiduPreset(b)&&
        a.id===b.id&&a.remote===b.remote&&sameBaiduFolder(a.local,b.local);
      const readBaiduSaveReceipt=async response=>{
        if(response.status!==200||response.redirected)return null;
        const wire=await response.json();
        return wire&&Object.keys(wire).length===1&&validBaiduPreset(wire.preset)?wire.preset:null;
      };
      const clearBaiduScheduleCheck=()=>{
        scheduledCheck=null;
        schedulePanel.querySelector("[data-baidu-scheduled-recovery]")?.replaceChildren();
      };
      const clearBaiduEdit=()=>{
        if(!baiduEditing)return;
        baiduEditing=false;schedulePick++;
        schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
      };
      const offerBaiduLocalCheck=(box,p,current)=>{
        let busy=false;
        const check=button(box,t("baiduPresetLocalCheck"),async()=>{
          if(busy||!current()||!check.isConnected)return;
          busy=true;
          result.dataset.baiduPresetLocalResult="checking";
          result.textContent=t("checking");
          let matched=false;
          try{
            const response=await fetch("/api/files/folders?parent="+p.local.id,{...base,headers:{"X-Happy-Session":stamp}});
            if(!current()||response.status!==200||response.redirected)return;
            const folder=await response.json();
            const entry=folder?.current;
            // The saved revision can predate legitimate file additions. Compare
            // identity and location, never reuse this snapshot to start a job.
            if(!current()||entry?.id!==p.local.id||entry.name!==p.local.name||entry.parent!==p.local.parent||
              !supportedBaiduListing(folder,entry.id)||!Array.isArray(folder.children)||
              ![entry.revision,folder.version,folder.generation].every(n=>Number.isSafeInteger(n)&&n>0))return;
            const readback=await req(provider,"pair-preset");
            if(!current()||readback.status!==200||readback.redirected)return;
            const saved=await readback.json();
            matched=!!saved&&Object.keys(saved).length===1&&sameBaiduPreset(saved.preset,p);
          }catch{
            // A missing volume, changed pairing or failed read proves no match.
          }finally{
            busy=false;
            if(current()&&check.isConnected){
              result.dataset.baiduPresetLocalResult=matched?"matched":"unverified";
              result.textContent=t(matched?"baiduPresetLocalMatch":"baiduPresetLocalCheckFailed");
            }
          }
        });
        check.dataset.baiduPresetLocalCheck="";
        const result=add(box,"p");
        result.setAttribute("role","status");
        result.dataset.baiduPresetLocalResult="idle";
      };
      function offerPresetRead(box,generation){
        if(!box.isConnected||generation!==presetGeneration||baiduEditFenced()||localPairOnly)return;
        preset=null;
        presetLoaded=false;
        box.replaceChildren();
        const retry=button(box,t("baiduPresetRecheck"),async()=>{
          if(!retry.isConnected||generation!==presetGeneration||scheduleMutation||baiduEditFenced()||localPairOnly)return;
          retry.remove();
          // Forget any reviewed selection, not the stored configuration.
          // A fresh manual pick is independent and must not inherit this read.
          schedulePick++;
          baiduEditing=false;
          schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
          await paintPreset(0,null,true);
        });
        retry.dataset.baiduPresetRecheck="";
      }
      const supportedBaiduListing=(f,id)=>!Object.hasOwn(f,"mountedMedia")||
        (id!=="root"&&f.mountedMedia==="mounted-media-v1");
      // A read-only mount error authenticates neither the disk nor the saved
      // target. Retire the row, then require a fresh explicit Use after recovery.
      function offerBaiduMountCheck(previous,pick){
        const box=schedulePanel.querySelector("[data-baidu-preset]");
        if(!box||!box.isConnected)return;
        const generation=++presetGeneration, grant=scheduleGrant;
        preset=null;presetLoaded=false;
        schedulePick++;
        pick.replaceChildren();
        box.replaceChildren();
        add(box,"p",t("baiduPresetPaused")+" · "+previous.local.name+" ↔ "+previous.remote).dataset.baiduPresetPaused="";
        const notice=add(box,"p",t("baiduPresetLocalReadOnly"));
        notice.dataset.baiduPresetLocalReadOnly="";
        notice.setAttribute("role","status");
        const live=()=>box.isConnected&&generation===presetGeneration&&
          grant===scheduleGrant&&scheduleConnected&&scheduleEnabled&&!localPairOnly&&baiduScheduleKnown&&
          !scheduleActive&&!scheduleMutation&&!baiduEditFenced();
        let busy=false;
        const retry=button(box,t("baiduPresetLocalCheck"),async()=>{
          if(!live()||!retry.isConnected||busy||document.hidden)return;
          busy=true;
          const selection=++schedulePick,page=pageGeneration;
          pick.replaceChildren();
          let message="baiduPresetLocalCheckFailed";
          notice.textContent=t("checking");
          const current=()=>live()&&selection===schedulePick&&page===pageGeneration&&retry.isConnected&&!document.hidden;
          try{
            const response=await fetch("/api/files/folders?parent="+previous.local.id,{...base,headers:{"X-Happy-Session":stamp}});
            if(!current())return;
            if(await readOnlyMount(response)){
              if(current())message="baiduPresetLocalReadOnly";
              return;
            }
            if(!current())return;
            if(response.status!==200||response.redirected)return;
            const f=await response.json(), entry=f?.current;
            // Ordinary enrolled mounts and root listings omit mountedMedia.
            // Missing is not a profile attestation: require a full reload and
            // a fresh manual folder selection. Reject unknown profiles.
            if(!current()||entry?.id!==previous.local.id||entry.name!==previous.local.name||entry.parent!==previous.local.parent||
               !supportedBaiduListing(f,entry.id)||!Array.isArray(f.children)||
               ![entry.revision,f.version,f.generation].every(n=>Number.isSafeInteger(n)&&n>0))return;
            const job=await req(provider,route+"/status");
            if(!current()||job.status!==200||job.redirected)return;
            const state=await job.json();
            if(!current()||state?.active!==false||!(state.presetLocked===false||state.presetLocked===undefined))return;
            await paintPreset(0,null,true,{previous,needsReload:!Object.hasOwn(f,"mountedMedia")});
          }catch{
            // A missing observation cannot restore the saved launch control.
          }finally{
            busy=false;
            if(retry.isConnected)notice.textContent=t(message);
          }
        });
        retry.dataset.baiduPresetMountRecheck="";
      }
      async function readOnlyMount(response){
        if(response.status!==503||response.redirected)return false;
        try{return (await response.json())?.code==="files_storage_read_only";}
        catch{return false;}
      }
      async function paintPreset(retries=4, editReadback=null, manualRead=false, recovered=null) {
        const box=schedulePanel.querySelector("[data-baidu-preset]");
        const readOnlyRestore=baiduPair&&!scheduleEnabled;
        if (!supportsPreset||!box||(baiduEditFenced()&&!editReadback&&!readOnlyRestore)) return;
        let wire;
        // A failed recovery stays on the same mount check, never a generic
        // reload that skips the folder and idle-state observations.
        if(!recovered)presetGeneration++;
        const generation=presetGeneration,page=pageGeneration,pick=schedulePick;
        const unavailable=()=>{if(!recovered)offerPresetRead(box,generation);};
        const current=()=>box.isConnected&&generation===presetGeneration;
        const reloadAuthority=()=>{
          scheduleConnected=false;
          box.replaceChildren();
          const choose=schedulePanel.querySelector("[data-schedule-choose]");
          if(choose)choose.hidden=true;
          const reload=button(box,t("baiduSetupReload"),async()=>{
            if(current()&&reload.isConnected&&!scheduleMutation&&!baiduEditFenced())await paint();
          });
          reload.dataset.baiduPresetReload="";
        };
        for(let attempt=0;attempt<=retries && box.isConnected && generation===presetGeneration;attempt++) {
          try {
            const response=await req(provider,"pair-preset");
            if(baiduPair&&(response.redirected||response.status!==200))break;
            wire=await response.json();
            break;
          }catch(e) {
            if(e.status!==409||attempt===retries)break;
            await new Promise(resolve=>setTimeout(resolve,125));
          }
        }
        if(!current())return;
        if(baiduPair&&!editReadback&&!baiduEditFenced()){
          const valid=wire&&Object.keys(wire).length===1&&(wire.preset===null||validBaiduPreset(wire.preset));
          if(!valid||page!==pageGeneration)return unavailable();
          if(manualRead){
            // A local owner GET only. Do not adopt a replaced grant, even
            // if the current account happens to show the same folder path.
            let authority;
            try{
              const response=await req(provider,"status");
              if(response.status===200&&!response.redirected)authority=await response.json();
            }catch{ /* Leave the local retry available. */ }
            if(!current()||localPairOnly)return;
            if(page!==pageGeneration||pick!==schedulePick||scheduleMutation||baiduEditFenced()||!authority)
              return unavailable();
            if((recovered&&(!sameBaiduPreset(wire.preset,recovered.previous)||recovered.needsReload||
               scheduleActive||!baiduScheduleKnown||document.hidden))||
               authority.available!==true||authority.directory!==true||authority.connected!==scheduleConnected||
               authority.folder!==scheduleFolder||(authority.baiduScheduleUpload===true)!==scheduleEnabled||
               (scheduleConnected&&(authority.authorized!==true||typeof scheduleGrant!=="string"||
                 !/^[A-Za-z0-9_-]{43}$/.test(scheduleGrant)||authority.baiduDirectoryGrant!==scheduleGrant))){
              reloadAuthority();
              return;
            }
          }
        }
        if(!wire)return;
        if(editReadback){
          if(!(wire.preset===null||validBaiduPreset(wire.preset))||!editReadback.current())return;
          if(!await editReadback.trustworthy()||!editReadback.current()||!box.isConnected||generation!==presetGeneration)return;
          baiduEditReceipt=null;
        }else if(baiduEditFenced()){
          // A restored view may observe the stored pair, never retire the edit fence.
          if(!readOnlyRestore||scheduleEnabled||!(wire.preset===null||validBaiduPreset(wire.preset)))return;
        }
        preset=wire.preset||null;presetLoaded=true;
        const observed={preset};
        const choose=schedulePanel.querySelector("[data-schedule-choose]");
        if(restorePending&&(manualRead||editReadback)){
          restorePending=false;
          if(choose)choose.hidden=scheduleActive||!scheduleConnected||baiduEditFenced()||!baiduScheduleKnown;
        }
        if(choose&&requireSavedResume)choose.hidden=scheduleActive||!scheduleConnected||!!preset||(alipanPair&&alipanReceipt===null);
        box.replaceChildren();
        if(!preset || (baiduPair&&scheduleEnabled&&(!baiduScheduleKnown||scheduleActive)) ||
           (alipanPair&&scheduleEnabled&&(alipanReceipt===null||scheduleActive))) return observed;
        const p=preset;
        const row=add(box,"p",t("baiduPresetPaused")+" · "+p.local.name+" ↔ "+p.remote);
        row.dataset.baiduPresetPaused="";
        // A fresh consent can display the very same saved ID on another row.
        // Only controls from the currently visible review may act on it.
        const currentBaiduPreset=()=>row.isConnected&&preset===p&&baiduScheduleKnown&&
          !scheduleActive&&!scheduleMutation&&!baiduEditFenced();
        if(scheduleEnabled && scheduleConnected && (!requireSavedResume||!scheduleActive) && (!ali||!!scheduleSelection) && p.remote===scheduleFolder) {
          if(baiduPair&&validBaiduPreset(p)&&typeof scheduleGrant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(scheduleGrant)){
            const grant=scheduleGrant, view=pageGeneration;
            const live=()=>view===pageGeneration&&currentBaiduPreset()&&scheduleConnected&&
              scheduleGrant===grant&&scheduleFolder===p.remote&&generation===presetGeneration;
            // History may run next to an open start or edit confirmation.
            // A changed scope invalidates that selection, not just this verdict.
            const retireSelection=()=>{
              schedulePick++;
              baiduEditing=false;
              schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
            };
            const open=button(box,t("baiduHistoryCheck"),()=>{
              if(!live()||!open.isConnected)return;
              open.remove();
              const group=add(box,"section");
              const input=add(add(group,"label",t("baiduHistoryScope")),"input");
              input.type="file";
              input.dataset.baiduHistoryFile="";
              const result=add(group,"p");
              result.dataset.baiduHistoryResult="";
              result.setAttribute("role","status");
              let choice=0,busy=false;
              input.addEventListener("change",()=>{choice++;result.textContent="";comparison.textContent=""});
              const inspect=async compare=>{
                if(busy||!live()||!input.isConnected||document.hidden)return;
                const selected=choice, f=input.files?.[0];
                const current=()=>live()&&input.isConnected&&choice===selected&&input.files?.[0]===f&&!document.hidden;
                if(compare)comparison.textContent=t("baiduCompare-unverified");
                else result.textContent=t("baiduHistoryUnknown");
                if(!f||input.files.length!==1||f.size<1||f.size>16*1024*1024)return;
                const invalidate=()=>{choice++;};
                document.addEventListener("visibilitychange",invalidate);
                busy=true;
                try{
                  const bytes=new Uint8Array(await f.arrayBuffer());
                  let sha256;
                  try{
                    if(!current()||bytes.byteLength!==f.size)return;
                    sha256=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),x=>x.toString(16).padStart(2,"0")).join("");
                  }finally{bytes.fill(0)}
                  if(!current())return;
                  const action=compare?"pair-schedule/compare-current":"pair-schedule/history";
                  const reply=await req(provider,action,{preset:p.id,grant,file:{name:f.name,size:f.size,sha256}});
                  if(!current()||reply.status!==200||reply.redirected)return;
                  const data=await reply.json();
                  if(!current()||data?.preset!==p.id||Object.keys(data).length!==3||
                     data.file?.name!==f.name||data.file.size!==f.size||data.file.sha256!==sha256||Object.keys(data.file).length!==3)return;
                  if(compare){
                    if(!["equal","conflict","not-visible","unverified"].includes(data.comparison))return;
                  }else if(typeof data.storedId!=="string"||!/^[1-9][0-9]{0,19}$/.test(data.storedId)||
                           data.storedId.length===20&&data.storedId>"18446744073709551615")return;
                  const saved=await req(provider,"pair-preset");
                  if(!current()||saved.status!==200||saved.redirected)return;
                  const read=await saved.json();
                  if(!current()||!read||Object.keys(read).length!==1||!(read.preset===null||validBaiduPreset(read.preset)))return;
                  if(!sameBaiduPreset(read.preset,p)){
                    retireSelection();
                    return offerPresetRead(box,generation);
                  }
                  const status=await req(provider,"status");
                  if(!current()||status.status!==200||status.redirected)return;
                  const state=await status.json();
                  if(!current())return;
                  if(state?.available!==true||state.authorized!==true||state.connected!==true||state.directory!==true||
                     state.baiduScheduleUpload!==true||state.folder!==p.remote||state.baiduDirectoryGrant!==grant){
                    retireSelection();
                    return reloadAuthority();
                  }
                  if(compare)comparison.textContent=t("baiduCompare-"+data.comparison);
                  else result.textContent=t("baiduHistoryStored")+" "+data.storedId+" · SHA-256 "+sha256;
                }catch{ /* Unknown is not a reason to submit again. */ }
                finally{document.removeEventListener("visibilitychange",invalidate);busy=false;}
              };
              button(group,t("baiduHistoryCheck"),()=>inspect(false)).dataset.baiduHistoryRead="";
              add(group,"p",t("baiduCurrentComparisonScope")).dataset.baiduHistoryScope="";
              const comparison=add(group,"p");
              comparison.setAttribute("role","status");
              comparison.dataset.baiduHistoryCurrent="";
              button(group,t("baiduVerifyFileOpen"),()=>inspect(true)).dataset.baiduHistoryCompare="";
            });
            open.dataset.baiduHistoryOpen="";
          }
          button(box,t("baiduPresetUse"),()=>{
            if(baiduPair&&!currentBaiduPreset())return;
            if(alipanPair&&(!alipanReady()||!row.isConnected||preset!==p))return;
            clearBaiduEdit();
            return chooseScheduleFolder(p.local.id,schedulePanel.querySelector("[data-schedule-target]"),p);
          }).dataset.baiduPresetUse="";
          if(baiduPair&&baiduScheduleKnown&&!scheduleActive){
            button(box,t("baiduPresetEditLocal"),()=>{
              if(!currentBaiduPreset())return;
              baiduEditing=true;
              return chooseScheduleFolder("root",schedulePanel.querySelector("[data-schedule-target]"),null,p);
            }).dataset.baiduPresetEdit="";
          }
        } else if(ali&&scheduleEnabled&&!scheduleActive) {
          add(box,"p",t("alipanPresetFind"));
        }
        if(baiduPair&&!scheduleConnected&&validBaiduPreset(p)){
          offerBaiduLocalCheck(box,p,()=>row.isConnected&&preset===p&&!scheduleConnected&&
            (!scheduleEnabled||currentBaiduPreset()));
        }
        if(baiduPair&&scheduleEnabled&&!scheduleConnected){
          const note=add(box,"p",t("baiduPresetReconnect"));
          note.dataset.baiduPresetReconnect="";
          note.setAttribute("role","status");
        }
        if(provider==="baidu"&&!scheduleEnabled){
          add(box,"p",t("baiduPresetReadOnly")).dataset.baiduPresetReadOnly="";
          return observed;
        }
        button(box,t("baiduPresetForget"),async()=>{
          if(baiduPair){
            if(!currentBaiduPreset()||!validBaiduPreset(p))return;
            // Forget and Start can coexist during review. Retire the exact
            // review before dispatch, not when the removal reply arrives.
            const page=pageGeneration;
            scheduleMutation=true;
            scheduleStatusRead=null;
            baiduScheduleKnown=false;
            // The grant can change while Forget is pending. Re-read the
            // saved pair and local authority before allowing a fresh choice.
            restorePending=true;
            presetGeneration++;
            schedulePick++;
            baiduEditing=false;
            clearBaiduScheduleCheck();
            box.replaceChildren();
            schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
            if(choose)choose.hidden=true;
            let acknowledged=false;
            try{
              const reply=await req(provider,"pair-preset/forget",{id:p.id});
              if(reply.status===200&&!reply.redirected){
                const receipt=await reply.json();
                acknowledged=receipt?.preset===null&&Object.keys(receipt).length===1;
              }
            }catch{ /* Lost replies and directory sync failure are both uncertain. */ }
            finally{
              scheduleMutation=false;
              // A fresh status re-reads the saved pair if still paused. No
              // read can stand in for the original durable removal receipt.
              await showScheduledImport().catch(()=>{});
            }
            if(!acknowledged&&page===pageGeneration&&box.isConnected)
              report(t("baiduPresetForgetUnconfirmed"));
            return;
          }
          await req(provider,"pair-preset/forget",{id:p.id}); schedulePick++;
          schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren(); await paintPreset(); syncPresets();
        }).dataset.baiduPresetForget="";
        return observed;
      }

      async function reconcileBaiduEdit(result) {
        const pending=baiduEditReceipt;
        const unlocked=status=>status?.active===false&&(status.presetLocked===false||status.presetLocked===undefined);
        if(!pending||!unlocked(result))return;
        const page=pageGeneration,grant=scheduleGrant,remote=scheduleFolder;
        const pick=schedulePanel.querySelector("[data-schedule-target]");
        const current=()=>baiduEditReceipt===pending&&scheduleConnected&&scheduleEnabled&&!scheduleMutation&&!scheduleActive&&
          page===pageGeneration&&grant===scheduleGrant&&typeof grant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(grant)&&
          remote===scheduleFolder&&pick?.isConnected&&pick===schedulePanel.querySelector("[data-schedule-target]");
        if(!current())return;
        try{
          const readback=await paintPreset(0,{current,trustworthy:async()=>{
            // Both gates are fetched after the pending preset read and before rendering/actions.
            const fresh=await(await req(provider,route+"/status")).json();
            if(!current()||!unlocked(fresh))return false;
            const authority=await(await req(provider,"status")).json();
            return current()&&authority.connected===true&&authority.baiduScheduleUpload===true&&
              authority.folder===remote&&authority.baiduDirectoryGrant===grant;
          }});
          if(!readback||page!==pageGeneration||grant!==scheduleGrant||remote!==scheduleFolder||
             !pick.isConnected||pick!==schedulePanel.querySelector("[data-schedule-target]"))return;
          if(pending.page!==page||pending.grant!==grant||pending.pick!==pick)return;
          if(sameBaiduPreset(pending.ack,readback.preset)){
            report(t("baiduPresetSaved"));
          }else if(pending.denied&&sameBaiduPreset(pending.previous,readback.preset)&&!scheduleActive){
            // Definite refusal with unchanged custody requires fresh folder review, never a replay.
            report(t("baiduPresetDenied"));
            baiduEditing=true;
            await chooseScheduleFolder(pending.requested.id,pick,null,readback.preset,true);
          }else{
            report(t("baiduPresetEditUnconfirmed"));
          }
        }catch{
          // No successful observation: leave all stale edit controls fenced.
        }
      }

      // The last normal round may finish before the directory grant runs
      // out. The job then stays "complete" even after the owner loses access.
      // Read local authority once on termination and once across the deadline;
      // a clock only schedules that observation, never decides authorization.
      let checkedWindow=null;
      const validWindow=end=>typeof end==="string"&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(end)&&Number.isFinite(Date.parse(end));
      async function terminalAuthority(){
        try{
          const reply=await req(provider,"status");
          if(reply.status===200&&!reply.redirected&&(!openAli||reply.url===window.location.origin+"/api/cloud-storage/alipan-open/status"))return await reply.json();
        }catch{ /* A failed observation cannot attest to the original grant. */ }
      }
      const terminalDirectory=(state,folder)=>state?.available===true&&state.directory===true&&
        state.folder===folder&&(inboundBaidu||state.baiduScheduleUpload===true);
      const terminalGrant=(state,folder,grant)=>terminalDirectory(state,folder)&&state.connected===true&&
        state.authorized===true&&(inboundBaidu||state.baiduUpload===true)&&typeof grant==="string"&&
        /^[A-Za-z0-9_-]{43}$/.test(grant)&&state.baiduDirectoryGrant===grant;
      async function checkTerminalWindow(result,serverTime,currentRead){
        if(!scheduleConnected||scheduleActive||scheduleMutation||baiduEditFenced()||baiduDisconnect||
           result.active!==false||!validWindow(result.windowEnds)||!scheduleGrant)return;
        const end=Date.parse(result.windowEnds);
        const now=Date.parse(serverTime);
        // Only an authenticated local status read may establish authority.
        // The response Date is a poll hint; the browser clock grants nothing.
        const due=Number.isFinite(now)&&now>=end;
        if(checkedWindow?.end===end&&(checkedWindow.due||!due))return;
        const grant=scheduleGrant, folder=scheduleFolder, view=paintRequest;
        const state=await terminalAuthority();
        if(!currentRead()||baiduDisconnect||view!==paintRequest||grant!==scheduleGrant||folder!==scheduleFolder||
           !schedulePanel.isConnected||scheduleActive||scheduleMutation||baiduEditFenced())return;
        checkedWindow={end,due};
        const same=terminalDirectory(state,folder);
        if(terminalGrant(state,folder,grant))return;
        retirePairReview();
        if(same&&state.connected===false&&!state.authorized&&!state.awaiting&&!state.baiduDirectoryGrant&&!state.baiduDirectoryReview){
          // Use this exact disconnected owner read. Do not race a new
          // explicit authorization by starting a second status request.
          scheduleStatusRead=null;
          await paint(null,state);
          return;
        }
        offerPairReload();
      }
      function retirePairReview(){
        clearBaiduScheduleCheck();
        scheduleConnected=false;
        baiduEditing=false;
        schedulePick++;
        presetGeneration++;
        schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
        const choose=schedulePanel.querySelector("[data-schedule-choose]");
        if(choose)choose.hidden=true;
      }
      function offerPairReload(){
        // Keep the original counters and pairing visible. Only an explicit
        // reload may replace this view after an ambiguous or changed grant.
        const box=schedulePanel.querySelector(baiduPair?"[data-baidu-preset]":"[data-schedule-target]");
        if(!box)return;
        box.replaceChildren();
        if(preset)add(box,"p",t("baiduPresetPaused")+" · "+preset.local.name+" ↔ "+preset.remote).dataset.baiduPresetPaused="";
        add(box,"p",t("baiduSetupUnavailable")).setAttribute("role","status");
        const reload=button(box,t("baiduSetupReload"),()=>{
          if(reload.isConnected&&!scheduleMutation&&!baiduEditFenced())return paint();
        });
        reload.dataset.baiduPresetReload="";
      }

      // Replace the control, not just the payload, when another tab starts
      // a different worker. Even a queued click must retain the job it saw.
      let stopJob=null;
      function showBaiduStop(job){
        const old=schedulePanel.querySelector("[data-schedule-stop]");
        if(old&&stopJob===job)return;
        old?.remove();
        stopJob=job;
        const stop=button(schedulePanel,t(pair?"baiduPairScheduleStop":outbound?"baiduUploadScheduleStop":"baiduScheduleStop"),async()=>{
          if(!job||!stop.isConnected||stop.hidden||!scheduleActive||scheduleMutation||localPairOnly||job!==stopJob)return;
          scheduleStatusRead=null;
          scheduleMutation=true;
          const notice=schedulePanel.querySelector("[data-baidu-stop-unknown]");
          const receipt=schedulePanel.querySelector("[data-schedule-receipt]");
          const page=pageGeneration, grant=scheduleGrant, folder=scheduleFolder;
          showBaiduStop(null);
          let drained=false;
          try{
            const r=await req(provider,route+"/stop",{job});
            const ack=await r.json();
            drained=r.status===200&&!r.redirected&&ack?.stopped===true&&Object.keys(ack).length===1;
          }catch{ /* A delayed stop may already have completed. Never replay it. */ }
          finally{scheduleMutation=false;}
          // Browse can advance the page while retaining both DOM nodes.
          // Only the regular poll may populate a replacement view.
          if(page!==pageGeneration||grant!==scheduleGrant||folder!==scheduleFolder||baiduDisconnect||localPairOnly||
             !notice?.isConnected||!receipt?.isConnected||notice!==schedulePanel.querySelector("[data-baidu-stop-unknown]")||
             receipt!==schedulePanel.querySelector("[data-schedule-receipt]"))return;
          notice.textContent=drained?"":t("baiduStopUnconfirmed");
          if(!drained){
            // The earlier live state is not a post-Stop observation. Keep
            // its counts/rows intact until the ordinary poll or a local GET.
            receipt.hidden=true;
            const retry=button(schedulePanel,t("baiduScheduledRefreshStatus"),async()=>{
              if(!retry.isConnected||retry.hidden||page!==pageGeneration||baiduDisconnect||localPairOnly||
                 grant!==scheduleGrant||folder!==scheduleFolder||scheduleMutation||stopJob)return;
              await showScheduledImport(null,{job,grant,folder,retry}).catch(()=>{});
            });
            retry.dataset.baiduStopRefresh="";
            retry.hidden=!scheduleConnected||!grant;
          }
          if(drained)await showScheduledImport();
          else await showScheduledImport().catch(()=>{});
        });
        stop.dataset.scheduleStop="";
        stop.hidden=!job;
      }
      async function showScheduledImport(refreshBinding=null,stopRead=null) {
        if(!scheduleEnabled||scheduleStatusRead||scheduleMutation||document.hidden||(baiduPair&&pendingLocalStop))return;
        // An explicit schedule change can retire a pending read. Its late response
        // must neither restore old controls nor release a newer read's slot.
        const read={}, generation=pageGeneration, pendingEdit=baiduEditReceipt;
        scheduleStatusRead=read;
        const localStopEpoch=localStops;
        const currentRead=()=>scheduleStatusRead===read&&generation===pageGeneration&&(!baiduPair||localStopEpoch===localStops);
        try {
          let result, statusReply;
          try{
            statusReply=await req(provider,route+"/status");
            result=await statusReply.json();
          }catch(error){
            if(officialInbound&&currentRead()){observeOfficialInbound(null);return;}
            if(alipanPair&&currentRead()){observeAlipan(null);showAlipanCheck(null);}
            if((baiduPair||baiduOutbound)&&currentRead()&&!refreshBinding&&!stopRead&&error.status===409&&
               schedulePanel.querySelector("[data-baidu-scheduled-check]")){
              // The original folder proof is temporarily unreadable. Retire
              // the unopened comparison until a fresh receipt can offer it
              // again; a busy poll must not interrupt a comparison in flight.
              clearBaiduScheduleCheck();
            }
            // The mount can disappear before the first poll or after an idle
            // view. Neither proves the absence of a worker in this session.
            if(baiduPair&&currentRead()&&error.status===404&&!localPairOnly){
              localPairOnly=true;
              // An absent status route says nothing about the durable pair.
              // Even a formerly empty read cannot admit first-save on return.
              restorePending=true;
              presetGeneration++;
              preset=null;
              presetLoaded=false;
              baiduScheduleKnown=false;
              baiduEditing=false;
              schedulePick++;
              schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
              schedulePanel.querySelector("[data-baidu-preset]")?.replaceChildren();
              clearBaiduScheduleCheck();
              for(const selector of ["[data-schedule-stop]","[data-schedule-choose]"]){
                const old=schedulePanel.querySelector(selector);
                if(old)old.hidden=true;
              }
              const stopRefresh=schedulePanel.querySelector("[data-baidu-stop-refresh]");
              if(stopRefresh)stopRefresh.hidden=true;
              if(!localPair.children.length)await readLocalPair(setupRequest);
            }
            throw error;
          }
          if(!currentRead()||baiduEditReceipt!==pendingEdit||(baiduPair||alipanPair)&&scheduleMutation)return;
          if(provider==="baidu"){
            const retry=schedulePanel.querySelector("[data-baidu-stop-refresh]");
            if(stopRead&&!retry)return;
            if(retry){
              if(statusReply.status!==200||statusReply.redirected||typeof result?.active!=="boolean"||
                 typeof result.state!=="string"||!result.state||
                 (result.presetLocked!==undefined&&typeof result.presetLocked!=="boolean"))return;
              if(stopRead){
                // An inactive read may have no job token. It describes the
                // current slot only and never settles the lost Stop receipt.
                if(stopRead.retry!==retry||!scheduleConnected||!stopRead.grant||
                   (result.stopJob!==undefined&&result.stopJob!==stopRead.job)||
                   ((result.active||result.presetLocked)&&result.stopJob!==stopRead.job))return;
                const authority=await terminalAuthority();
                if(!currentRead()||!retry.isConnected||scheduleMutation||baiduDisconnect||localPairOnly||
                   authority?.available!==true||authority.directory!==true||authority.authorized!==true||
                   authority.connected!==true||authority.folder!==stopRead.folder||
                   authority.baiduDirectoryGrant!==stopRead.grant||scheduleGrant!==stopRead.grant)return;
              }
              retry.remove();
              const receipt=schedulePanel.querySelector("[data-schedule-receipt]");
              if(receipt)receipt.hidden=false;
            }
            const bound=statusReply.status===200&&!statusReply.redirected&&
              (result?.active===true||(baiduPair&&result?.presetLocked===true))&&
              typeof result.stopJob==="string"&&/^[0-9a-f]{64}$/.test(result.stopJob);
            showBaiduStop(bound?result.stopJob:null);
          }
          if(officialInbound){
            if(!inboundReceiptStatus(statusReply,result)){observeOfficialInbound(null);return;}
            const lost=(grant115===scheduleGrant||observed115?.id===result[inboundJobKey]&&observed115?.grant===scheduleGrant)&&
              scheduleGrant&&result.state!=="idle"&&!result[inboundRevisionKey];
            observeOfficialInbound(result);
            if(lost&&scheduleConnected){
              // The original grant is gone. Only a fresh local read can
              // reopen a picker; the previous confirmation was retired.
              scheduleConnected=false;
              schedulePanel.querySelector("[data-schedule-choose]").hidden=true;
              const now=await terminalAuthority();
              if(!currentRead()||scheduleMutation)return;
              if(inboundAuthority(now,scheduleFolder)&&
                 (!now.connected||now[inboundRevisionKey]!==scheduleGrant)){
                scheduleStatusRead=null;
                await paint(null,now);
                return;
              }
            }
          }
          const firstAlipan=alipanPair&&alipanReceipt===null;
          if(alipanPair){
            // The server does not issue a reusable permission to restart.
            // Only an unchanged, inactive local receipt keeps a choice valid.
            if(statusReply.status!==200||statusReply.redirected||typeof result?.active!=="boolean"||
               typeof result.state!=="string"||!/^[a-z][a-z0-9-]{0,63}$/.test(result.state)||
               ![result.rounds,result.uploaded,result.imported,result.kept,result.totalUploaded,result.totalImported].every(n=>Number.isSafeInteger(n)&&n>=0)||
               (result.state==="idle"&&(result.active||result.windowEnds||result.source||result.destination||result.pairRows||
                 result.rounds||result.uploaded||result.imported||result.kept||result.totalUploaded||result.totalImported))||
               (result.state!=="idle"&&(typeof result.source!=="string"||!result.source||
                 typeof result.destination!=="string"||!result.destination||typeof result.windowEnds!=="string"||!Number.isFinite(Date.parse(result.windowEnds))))||
               (result.pairRows!==undefined&&(!Array.isArray(result.pairRows)||!result.pairRows.every(row=>
                 typeof row?.name==="string"&&row.name&&["upload","import"].includes(row.direction)&&
                 ["verified","kept","unknown","not-started"].includes(row.state))))){
              observeAlipan(null);showAlipanCheck(null);
              return;
            }
            // Show valid stopped/error rows independently of restart eligibility.
            const eligible=!result.active&&["idle","complete","stopped","pair-stopped",
              "check-remote-roster","alipan-scope-stopped"].includes(result.state)&&
              !result.pairRows?.some(row=>row.state==="unknown");
            observeAlipan(eligible?JSON.stringify(result):null);
            showAlipanCheck(result);
          }
          if(restorePending&&(statusReply.status!==200||statusReply.redirected||
              typeof result?.active!=="boolean"||!(result.presetLocked===undefined||typeof result.presetLocked==="boolean")))return;
          if(localPairOnly){
            localPairOnly=false;
            // The normal receipt supersedes an in-flight local fallback,
            // even when the operator has not changed the setup view.
            localPairEpoch++;
            localPair.replaceChildren();
          }
          const info=schedulePanel.querySelector("[data-schedule-receipt]");
          if(info) {
            // Another tab can finish between polls, even without an error.
            // A changed terminal receipt retires a review even mid-digest.
            // Equal counters do not identify a job or authorize a restart.
            const baiduWindow=provider==="baidu"&&result.state!=="idle"&&statusReply.status===200&&
              !statusReply.redirected&&validWindow(result.windowEnds);
            if(baiduOutbound||inboundBaidu){
              const finished=result.active===false&&["stopped","complete","incomplete"].includes(result.state);
              const issue=finished||["check-local","check-remote","check-prior","auth-failed","pair-media-unavailable","upload-account-changed","upload-record-unverified"].includes(result.state)||
                baiduOutbound&&result.state==="pair-local-record-unverified"?
                JSON.stringify([result.state,result.windowEnds,result.source,result.destination,result.rounds,result.copied,result.kept,
                  result.checkUploadName,result.checkUploadReceiptRevision]):null;
              if((result.active===true&&!scheduleActive)||(issue!==null&&issue!==lastUploadIssue)){
                schedulePick++;
                schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
              }
              lastUploadIssue=issue;
            }
            // Another tab can start and stop a pair between inactive polls.
            // Retire an older review (even mid-digest) on new uncertainty.
            // A repeated receipt must leave a fresh manual choice usable.
            if(baiduPair){
              const issue=["check-remote","pair-local-record-unverified","pair-media-unavailable","pair-account-changed",
                "pair-stopped","pair-round-limit"].includes(result.state)?
                JSON.stringify([result.state,result.windowEnds,result.source,result.destination,
                  result.checkUploadName,result.checkUploadReceiptRevision]):null;
              if(issue!==null&&issue!==lastUploadIssue){
                baiduEditing=false;
                schedulePick++;
                schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
              }
              lastUploadIssue=issue;
            }
            if(officialInbound)info.dataset.totalCopied=String(result.totalCopied??0);
            info.dataset.state=result.state;
            info.dataset.rounds=result.rounds;
            info.dataset.copied=result.copied;
            info.dataset.kept=result.kept;
            info.dataset.uploaded=result.uploaded;
            info.dataset.imported=result.imported;
            if ((ali&&result.windowEnds)||baiduWindow||officialInbound&&result.windowEnds) info.dataset.windowEnds=result.windowEnds;
            else delete info.dataset.windowEnds;
            if (baiduOutbound&&Number.isSafeInteger(result.totalUploaded)&&result.totalUploaded>=0) info.dataset.totalUploaded=String(result.totalUploaded);
            if (showJobTotals) {
              info.dataset.totalUploaded=result.totalUploaded;
              info.dataset.totalImported=result.totalImported;
            }
            const label=t(openAli&&result.state==="check-remote-roster"?"alipanOpenReadRefused":quark&&pair&&result.state==="check-prior"?"quarkPairCheckPrior":quark&&(outbound||pair)&&result.state==="check-remote"?"quarkOwnedOutboundUnknown":ali&&result.state==="alipan-scope-stopped"?"alipanPairScopeStopped":ali&&result.state==="alipan-upload-unknown"?"alipanPairUploadUnknown":ref115&&result.state==="auth-failed"?"reference115Expired":(ref115||officialInbound)&&result.state==="check-remote-roster"?"reference115ReadRefused":quark&&result.state==="check-remote-roster"?"quarkOwnedScheduleStopped":"baiduSchedule-"+result.state);
            info.textContent=result.state==="idle"?"":label+" · "+result.source+(pair?" ↔ ":" → ")+result.destination+
              (pair||referencePaired?" · "+t(ref115?"reference115Upload":ali?"alipanUpload":"baiduPair-upload")+": "+result.uploaded+(pair?" · "+t("baiduPair-import")+": "+result.imported:""):
              " · "+t("baiduScheduleAdded")+result.copied)+" · "+t("baiduScheduleKept")+result.kept+
              (officialInbound?" · ID "+result[inboundJobKey]:"")+
              (inboundBaidu&&Number.isSafeInteger(result.totalCopied)&&result.totalCopied>0||officialInbound?
                " · "+t("baiduInboundTotals").replace("{count}",result.totalCopied??0):"")+
              (baiduOutbound&&Number.isSafeInteger(result.totalUploaded)&&result.totalUploaded>0?
                " · "+t("baiduOutboundTotals").replace("{count}",result.totalUploaded):"")+
              (showJobTotals?" · "+t("alipanPairTotals").replace("{up}",result.totalUploaded).replace("{down}",result.totalImported):"")+
              (result.next?" · "+new Date(result.next).toLocaleTimeString():"")+
              (ali&&result.windowEnds?" · "+(result.state==="complete"&&!result.active?t("alipanPairWindowFinished"):
                t("alipanPairWindowEnds").replace("{time}",new Date(result.windowEnds).toLocaleTimeString())):"")+
              (officialInbound?" · "+t("baiduPairWindowEnds").replace("{time}",new Date(result.windowEnds).toLocaleString())+
                (!result.active?" · "+t("official115Ended"):""):"")+
              (baiduWindow&&result.active===true?" · "+t("baiduPairWindowEnds").replace("{time}",new Date(result.windowEnds).toLocaleTimeString()):"");
          }
          const rows=schedulePanel.querySelector("[data-quark-outbound-rows]");
          if(rows){
            rows.replaceChildren();
            for(const row of Array.isArray(result.rows)?result.rows:[]){
              const k={verified:"reference115-verified",kept:"reference115-kept",unknown:"fill-unknown","not-started":"fill-not-applied"}[row.state];
              if(k&&typeof row.name==="string")add(rows,"li",row.name+" · "+t(k)).dataset.outcome=row.state;
            }
          }
          const paired=schedulePanel.querySelector("[data-quark-timed-pair-rows], [data-alipan-timed-pair-rows], [data-regional-timed-pair-rows]");
          if(paired){
            paired.replaceChildren();
            for(const row of Array.isArray(result.pairRows)?result.pairRows:[]){
              const k={verified:"baiduPair-verified",kept:"baiduPair-kept",unknown:"fill-unknown","not-started":"baiduPair-not-started","import-stopped":"quarkPairImportStopped","check-prior":"quarkPairCheckPrior",conflict:"fill-conflict",equal:"fill-equal"}[row.state];
              const direction=["upload","import"].includes(row.direction)?t("baiduPair-"+row.direction)+" · ":"";
              if(k&&typeof row.name==="string"){
                const line=add(paired,"li",row.name+" · "+direction+t(k));
                line.dataset.outcome=row.state;line.dataset.direction=row.direction;
              }
            }
          }
          let restoreCheck;
          if(baiduPair||baiduOutbound){
            const entry=schedulePanel.querySelector("[data-baidu-scheduled-recovery]");
            const comparable=(baiduPair&&result.state==="check-remote"&&result.presetLocked!==true)||
              (baiduOutbound&&["check-remote","check-prior"].includes(result.state));
            const unresolved=comparable&&typeof result.checkUploadName==="string"?result.checkUploadName:"";
            const opener=openBaiduScheduleCheck;
            const eligibleGrant=!baiduOutbound||scheduleGrant!==refusedBaiduOutboundGrant;
            const receiptRevision=typeof result.checkUploadReceiptRevision==="string"&&
              /^[a-f0-9]{48}$/.test(result.checkUploadReceiptRevision)?result.checkUploadReceiptRevision:"";
            const name=!result.active&&scheduleConnected&&result.destination===scheduleFolder&&opener&&unresolved&&eligibleGrant&&
              receiptRevision?unresolved:null;
            const source=typeof result.source==="string"?result.source:"";
            const target=typeof result.destination==="string"?result.destination:"";
            const state=result.state;
            const changed=name?scheduledCheck?.name!==name||scheduledCheck.source!==source||
              scheduledCheck.target!==target||scheduledCheck.state!==state||scheduledCheck.receiptRevision!==receiptRevision:scheduledCheck!==null;
            const displayCheck=()=>{
              const binding=name?{name,source,target,state,receiptRevision}:null;
              scheduledCheck=binding;
              entry.replaceChildren();
              if(name){
                const check=button(entry,t("baiduVerifyFileOpen")+" · "+name,()=>{
                  if(!current()||!check.isConnected)return;
                  check.remove();
                  const review=add(entry,"section");
                  review.dataset.baiduScheduledVerifier="";
                  opener(review,()=>current()&&review.isConnected,name,mode,receiptRevision,()=>showScheduledImport(binding),source,state);
                  if(baiduPair&&current())review.querySelector("[data-baidu-verify-file-input]")?.focus({preventScroll:true});
                });
                const current=()=>generation===pageGeneration&&scheduledCheck===binding&&!scheduleMutation&&!baiduEditFenced()&&openBaiduScheduleCheck===opener&&entry.isConnected;
                check.dataset.baiduScheduledCheck="";
              }
            };
            // A failed read may have been transient. Only the owner's explicit
            // refresh can replace a spent verifier for the same exact receipt.
            if(entry&&refreshBinding&&scheduledCheck===refreshBinding&&name){
              if(statusReply.status!==200||statusReply.redirected||result.active!==false)return;
              if(refreshBinding.afterBrowse&&refreshBinding.receiptRevision!==receiptRevision){
                clearBaiduScheduleCheck();
                return;
              }
              // A different revision can only offer a separate, blank check.
              // The same revision cannot change its scope in place.
              if(refreshBinding.receiptRevision===receiptRevision&&changed){
                if(baiduOutbound)return;
                retirePairReview();
                offerPairReload();
                return;
              }
              restoreCheck=displayCheck;
            }else if(entry&&changed)displayCheck();
          }
          const before=scheduleActive;
          scheduleActive=!!result.active||(baiduPair&&result.presetLocked===true);
          const firstBaiduStatus=baiduPair&&!baiduScheduleKnown;
          if(baiduPair){
            baiduScheduleKnown=true;
            if(scheduleActive){
              clearBaiduEdit();
              if(!before){
                schedulePick++;
                schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
              }
            }
          }
          const drainedEmpty=baiduPair&&before&&!scheduleActive&&presetLoaded&&!preset&&
            !restorePending&&!baiduEditFenced()&&result.active===false&&
            (result.presetLocked===undefined||result.presetLocked===false);
          if(baiduEditFenced())await reconcileBaiduEdit(result);
          else if(restorePending){
            // Read local owner data once at the first unlocked poll. A failed
            // lookup leaves the explicit GET retry rather than a polling loop.
            if(!scheduleActive&&(firstBaiduStatus||before))await paintPreset(0,null,true);
          }else if((requireSavedResume||baiduPair)&&preset&&(firstBaiduStatus||firstAlipan||before!==scheduleActive))await paintPreset();
          if(!currentRead())return;
          const start=schedulePanel.querySelector("[data-schedule-choose]");
          const stop=schedulePanel.querySelector("[data-schedule-stop]");
          if(start)start.hidden=(alipanPair&&alipanReceipt===null)||restorePending||scheduleActive||!scheduleConnected||baiduEditFenced()||(requireSavedResume&&(!presetLoaded||!!preset));
          if(stop&&provider!=="baidu"&&!officialInbound)stop.hidden=!scheduleActive;
          const terminalOneWay=(baiduOutbound||inboundBaidu)&&
            ["incomplete","check-local","check-remote-roster","upload-account-changed","pair-media-unavailable"].includes(result.state);
          if(provider==="baidu"&&statusReply.status===200&&!statusReply.redirected&&
             (terminalOneWay||result.state==="complete"||result.state==="stopped")){
            await checkTerminalWindow(result,statusReply.headers?.get("Date"),currentRead);
            // A different page can save and run the owner's first pair
            // after we saw an empty preset. Read back once on drain and
            // check the original grant again before offering manual Use.
            if(drainedEmpty&&currentRead()&&scheduleConnected&&!scheduleMutation&&!baiduEditFenced()&&!baiduDisconnect)
              await paintPreset(0,null,true);
            return;
          }
          // Both upload outcomes can lose their original grant. The server
          // then withholds the pending name even if the folder still matches.
          const mayHaveLostBaiduGrant=(provider==="baidu"&&(outbound||pair)&&result.state==="check-remote")||
            (baiduOutbound&&result.state==="check-prior"&&!result.checkUploadName);
          if((result.state==="auth-failed"||mayHaveLostBaiduGrant||restoreCheck)&&scheduleConnected) {
            const view=paintRequest;
            const authorityReply=await req(provider,"status");
            const authority=await authorityReply.json();
            if(restoreCheck){
              if(!currentRead()||view!==paintRequest||baiduDisconnect||scheduleMutation||baiduEditFenced()||
                 refreshBinding!==scheduledCheck||!schedulePanel.isConnected)return;
              if(authorityReply.status===200&&!authorityReply.redirected&&authority?.available===true&&
                 authority.authorized===true&&authority.connected===true&&authority.directory===true&&
                 authority.folder===scheduleFolder&&authority.baiduDirectoryGrant===scheduleGrant){
                restoreCheck();
              }else if(baiduPair){
                retirePairReview();
                offerPairReload();
              }
              return;
            }
            // A manual pair can have a durable receipt but no saved preset.
            // A matching name and receipt cannot carry the old comparison
            // across a known directory-lease change at the same path.
            if(baiduPair&&mayHaveLostBaiduGrant&&!preset&&authority?.connected&&
               (authorityReply.redirected||authorityReply.status!==200||
                authority.folder!==scheduleFolder||authority.baiduDirectoryGrant!==scheduleGrant)){
              if(currentRead()&&view===paintRequest&&!baiduDisconnect&&!scheduleMutation&&!baiduEditFenced()){
                retirePairReview();
                offerPairReload();
              }
              return;
            }
            const reviewedLeaseChanged=baiduPair&&!!preset&&authority.connected&&
              (typeof authority.baiduDirectoryGrant==="string"?authority.baiduDirectoryGrant:null)!==scheduleGrant;
            // Explicit comparison refreshes have their own narrow receipt
            // scope. Only an ordinary poll may replace the directory view.
            const uploadLeaseChanged=baiduOutbound&&!refreshBinding&&!stopRead&&view===paintRequest&&
              !scheduleMutation&&!baiduDisconnect&&authorityReply.status===200&&!authorityReply.redirected&&
              authority?.available===true&&authority.connected===true&&authority.authorized===true&&authority.directory===true&&
              typeof authority.baiduDirectoryGrant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(authority.baiduDirectoryGrant)&&
              (authority.folder!==scheduleFolder||authority.baiduDirectoryGrant!==scheduleGrant);
            if(currentRead()&&(!authority.connected||reviewedLeaseChanged||uploadLeaseChanged)){
              if(baiduPair)clearBaiduScheduleCheck();
              scheduleConnected=false;
              await paint();
            }
          }
        }finally{if(scheduleStatusRead===read)scheduleStatusRead=null}
      }
      function scheduleView(state){
        schedulePanel.replaceChildren();
        localPairOnly=false;
        restorePending=false;
        if(baiduPair)showSavedStartNotice();
        preset=null;presetLoaded=false;scheduleActive=false;
        checkedWindow=null;
        baiduScheduleKnown=false;baiduEditing=false;
        scheduleConnected=!!state.connected;
        scheduleFolder=state.folder;
        scheduleGrant=typeof state.baiduDirectoryGrant==="string"?state.baiduDirectoryGrant:null;
        if(officialInbound){
          slot115=null;
          scheduleGrant=state.authorized===true&&typeof state[inboundRevisionKey]==="string"&&
            /^[0-9a-f]{64}$/.test(state[inboundRevisionKey])?state[inboundRevisionKey]:null;
          scheduleConnected=scheduleConnected&&!!scheduleGrant;
        }
        scheduleSelection="";
        lastUploadIssue=null;
        if(alipanPair){alipanReceipt=null;alipanCheckKey=null;scheduleStatusRead=null;}
        if(provider==="baidu"||officialInbound)scheduleStatusRead=null; // Let the replacement view read its receipt immediately.
        scheduledCheck=null;
        scheduleEnabled=(officialInbound&&!pair&&!outbound&&state.available)||(quark&&(!(outbound||pair)||!!state.quarkOwnedWrite))||(provider==="baidu"&&!!state.directory&&(!(outbound||pair)||!!state.baiduScheduleUpload))||((pair||outbound)&&(ref115&&!!state.reference115Write||ali&&!!state.alipanWrite));
        schedulePick++;
        if(!scheduleEnabled) {
          if((requireSavedResume||(pair&&provider==="baidu"&&state.directory))&&state.available) {
            add(schedulePanel,"div").dataset.baiduPreset="";
            queueMicrotask(()=>paintPreset().catch(()=>{}));
          }
          return;
        }
        add(schedulePanel,"h3",t(officialInbound?(openAli?"alipanOpenSchedule":"official115Schedule"):quark&&pair?"quarkTimedPair":quark&&outbound?"quarkOwnedOutbound":referencePaired&&outbound?(ref115?"reference115UploadSchedule":"alipanUploadSchedule"):pair?"baiduPairSchedule":outbound?"baiduUploadSchedule":"baiduSchedule"));
        add(schedulePanel,"p",t(officialInbound?(openAli?"alipanOpenScheduleScope":"official115ScheduleScope"):quark&&pair?"quarkTimedPairScope":quark&&outbound?"quarkOwnedOutboundScope":quark?"quarkOwnedScheduleScope":referencePaired&&outbound?(ref115?"reference115UploadScheduleScope":"alipanUploadScheduleScope"):pair?"baiduPairScheduleScope":outbound?"baiduUploadScheduleScope":"baiduScheduleScope"));
        if(officialInbound&&state.connected&&!scheduleConnected)add(schedulePanel,"p",t(officialReviewChanged));
        const pick=add(schedulePanel,"div");
        pick.dataset.scheduleTarget="";
        if(supportsPreset){add(schedulePanel,"div").dataset.baiduPreset="";queueMicrotask(()=>paintPreset().catch(()=>{}));}
        if(provider==="baidu"){
          const notice=add(schedulePanel,"p");
          notice.dataset.baiduStopUnknown="";
          notice.setAttribute("role","status");
        }
        const receipt=add(schedulePanel,"p");
        receipt.setAttribute("role","status");receipt.dataset.scheduleReceipt="";
        if(officialInbound){
          const note=add(schedulePanel,"p");
          note.dataset.scheduleVerification="";
          note.setAttribute("role","status");
          add(schedulePanel,"div").dataset.scheduleImportCheck="";
          const refresh=button(schedulePanel,t("baiduScheduledRefreshStatus"),async()=>{
            if(refresh.isConnected&&!document.hidden&&!scheduleMutation)await showScheduledImport();
          });
          refresh.dataset.scheduleRefresh="";
        }
        if(quark&&outbound)add(schedulePanel,"ul").dataset.quarkOutboundRows="";
        if(quark&&pair)add(schedulePanel,"ul").dataset.quarkTimedPairRows="";
        if(alipanPair){
          add(schedulePanel,"ul").dataset.alipanTimedPairRows="";
          add(schedulePanel,"div").dataset.alipanJobCheck="";
        }
        if(pair&&(provider==="baidu"||ref115)||ref115&&outbound)add(schedulePanel,"ul").dataset.regionalTimedPairRows="";
        if(baiduPair||baiduOutbound)add(schedulePanel,"div").dataset.baiduScheduledRecovery="";
        const choose=button(schedulePanel,t("baiduScheduleChoose"),()=>{
          if(officialInbound&&(!slot115||!choose.isConnected||!scheduleConnected||scheduleMutation||scheduleActive))return;
          clearBaiduEdit();
          return chooseScheduleFolder("root",pick);
        });
        choose.dataset.scheduleChoose="";choose.hidden=officialInbound||!scheduleConnected||requireSavedResume||baiduEditFenced()||baiduPair;
        if(ali&&(pair||outbound)) choose.textContent=t("baiduScheduleChoose")+" · "+scheduleFolder;
        if(provider==="baidu")showBaiduStop(null);
        else{
          const stop=button(schedulePanel,t(pair?"baiduPairScheduleStop":outbound?"baiduUploadScheduleStop":"baiduScheduleStop"),async()=>{
            if(officialInbound){
              if(!stop.isConnected||stop.hidden||!job115(slot115)||!scheduleActive||scheduleMutation||document.hidden)return;
              stop.hidden=true;
              scheduleStatusRead=null;
              if(openAli)pendingAlipanStop=slot115;
            }
            scheduleMutation=true;
            if(alipanPair)scheduleStatusRead=null;
            try{await req(provider,route+"/stop",officialInbound?{job:slot115}:{});}
            catch(error){
              if(!openAli)throw error;
              // Stop may already be draining. Read the current exact receipt;
              // do not send Stop again or create another job from this reply.
              if(stop.isConnected)report(t("baiduStopUnconfirmed"));
            }finally{scheduleMutation=false;await showScheduledImport()}
          });
          stop.dataset.scheduleStop="";stop.hidden=true;
        }
        void Promise.resolve().then(()=>showScheduledImport()).catch(()=>{});
      }
      async function chooseScheduleFolder(id,pick,prior=null,edit=null,denied=false,originalListing=null) {
        if(alipanPair&&(!alipanReady()||!presetLoaded||preset!==prior||!pick.isConnected))return;
        if(baiduPair&&(restorePending||!baiduScheduleKnown||scheduleActive||scheduleMutation||baiduEditFenced()))return;
        if(!/^(root|d-[a-f0-9]{32})$/.test(id)||!scheduleConnected||scheduleSelection===null)throw Error();
        const generation=++schedulePick, editPage=pageGeneration, editGrant=scheduleGrant;
        const currentEdit=()=>generation===schedulePick&&editPage===pageGeneration&&editGrant===scheduleGrant&&
          pick.isConnected&&pick===schedulePanel.querySelector("[data-schedule-target]")&&baiduEditing&&scheduleConnected&&
          !scheduleActive&&preset?.id===edit.id&&edit.remote===scheduleFolder;
        pick.replaceChildren();
        add(pick,"p",t("checking"));
        const reviewingSavedBaidu=baiduPair&&!!prior;
        const savedReviewCurrent=()=>generation===schedulePick&&editPage===pageGeneration&&editGrant===scheduleGrant&&
          typeof editGrant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(editGrant)&&
          pick.isConnected&&pick===schedulePanel.querySelector("[data-schedule-target]")&&scheduleConnected&&!scheduleActive&&
          !baiduEditFenced()&&prior.remote===scheduleFolder&&sameBaiduPreset(preset,prior);
        const selectionCurrent=()=>reviewingSavedBaidu?savedReviewCurrent():edit?currentEdit():
          generation===schedulePick&&editPage===pageGeneration&&editGrant===scheduleGrant&&
          scheduleConnected&&!scheduleActive&&!scheduleMutation&&!baiduEditFenced()&&
          pick.isConnected&&pick===schedulePanel.querySelector("[data-schedule-target]");
        const localUnverified=(readOnly=false)=>{
          if(!selectionCurrent())return;
          pick.replaceChildren();
          const notice=add(pick,"p",t(readOnly?"baiduPresetLocalReadOnly":"baiduPresetLocalUnverified"));
          notice.dataset.baiduPresetLocalUnverified="";
          notice.setAttribute("role","status");
        };
        let response;
        try{response=await fetch("/api/files/folders?parent="+id,{...base,headers:{"X-Happy-Session":stamp}});}
        catch(e){if(baiduPair)return localUnverified();throw e;}
        if(baiduPair&&!selectionCurrent())return;
        if(!response.ok){
          if(baiduPair&&await readOnlyMount(response)){
            if(reviewingSavedBaidu){
              if(savedReviewCurrent()&&!scheduleMutation)offerBaiduMountCheck(prior,pick);
            }else localUnverified(true);
            return;
          }
          if(baiduPair)return localUnverified();
          throw Error();
        }
        let f;
        try{f=await response.json();}
        catch(e){if(baiduPair)return localUnverified();throw e;}
        if(generation!==schedulePick||(baiduPair&&!selectionCurrent()))return;
        // Browsing, replacing and reopening a pair must all use the same
        // current folder evidence. Omission never proves a storage type.
        const counters=[f?.current?.revision,f?.version,f?.generation];
        const directBaidu=baiduOutbound||(baiduPair&&!prior&&!edit);
        let localObservation;
        if(officialInbound||directBaidu||inboundBaidu){
          localObservation=response.headers?.get?.("X-Happy-Folder-Observation");
          if(response.status!==200||response.redirected!==false||response.url!==window.location.origin+"/api/files/folders?parent="+id||
             typeof localObservation!=="string"||!/^[a-f0-9]{64}$/.test(localObservation)||
             !counters.every(n=>Number.isSafeInteger(n)&&n>0)||
             (originalListing&&(originalListing.observation!==localObservation||originalListing.version!==f.version||
               originalListing.generation!==f.generation||originalListing.grant!==editGrant))){
            if(directBaidu||inboundBaidu)return localUnverified();
            pick.replaceChildren();
            add(pick,"p",t(officialReviewChanged));return;
          }
          originalListing={observation:localObservation,version:f.version,generation:f.generation,grant:editGrant};
        }
        if(f?.current?.id!==id||!Array.isArray(f.children)||!counters.every(Number.isSafeInteger)||
           (baiduPair&&(response.status!==200||response.redirected||!supportedBaiduListing(f,id)||
             counters.some(n=>n<1)||typeof f.current.name!=="string"||typeof f.current.parent!=="string"))){
          if(baiduPair)return localUnverified();
          throw Error();
        }
        if(prior&&(f.current.name!==prior.local.name||f.current.parent!==prior.local.parent||prior.remote!==scheduleFolder)){
          if(reviewingSavedBaidu){localUnverified();return;}
          pick.replaceChildren();add(pick,"p",t("baiduPresetDenied"));return;
        }
        pick.replaceChildren();
        add(pick,"p",pair?f.current.name+" ↔ "+scheduleFolder:outbound?f.current.name+" → "+scheduleFolder:scheduleFolder+" → "+f.current.name);
        if(baiduPair){
          const rule=Object.hasOwn(f,"mountedMedia")?"baiduPairMountedRule":"baiduPairLocationUndeclared";
          add(pick,"p",t(rule)).dataset.baiduPairLocation="";
        }
        if(!prior){
          const navigate=next=>{
            if((officialInbound||directBaidu||inboundBaidu)&&(generation!==schedulePick||editPage!==pageGeneration||editGrant!==scheduleGrant||!pick.isConnected||scheduleMutation||scheduleActive))return;
            return chooseScheduleFolder(next,pick,null,edit,false,originalListing);
          };
          if(id!=="root")button(pick,t("rootCompare"),()=>navigate("root"));
          for(const child of f.children)button(pick,child.name,()=>navigate(child.id));
          if(edit){
            const denial=add(pick,"p",denied?t("baiduPresetDenied"):"");denial.dataset.baiduPresetEditDenied="";denial.setAttribute("role","status");
            button(pick,t("baiduPresetApplyEdit"),()=>withReviewedBaiduPresetSave(editGrant,()=>{
              return currentEdit()&&!scheduleMutation&&!baiduEditFenced();
            },async(reviewedGrant)=>{
              const pending={page:editPage,grant:editGrant,pick,previous:edit,requested:f.current,ack:null,denied:false};
              baiduEditReceipt=pending;
              scheduleMutation=true;
              clearBaiduScheduleCheck();
              clearBaiduEdit();
              schedulePanel.querySelector("[data-baidu-preset]")?.replaceChildren();
              const choose=schedulePanel.querySelector("[data-schedule-choose]");
              if(choose)choose.hidden=true;
              report(t("baiduPresetEditChecking"));
              try{
                const local={parent:id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
                const ack=await readBaiduSaveReceipt(await req(provider,"pair-preset/save",{id:edit.id,local,reviewedGrant}));
                if(ack&&ack.id!==edit.id&&ack.remote===edit.remote&&sameBaiduFolder(ack.local,pending.requested))pending.ack=ack;
              }catch(e){
                pending.denied=e.status===409;
              }finally{
                scheduleMutation=false;
                await showScheduledImport().catch(()=>{});
              }
            })).dataset.baiduPresetApplyEdit="";
            button(pick,t("cancelFill"),()=>clearBaiduEdit());
            return;
          }
          if(supportsPreset&&(!baiduPair||(presetLoaded&&!preset))&&(!ali||!!scheduleSelection))button(pick,t("baiduPresetSave"),async()=>{
            if(generation!==schedulePick||!scheduleConnected||baiduPair&&(!presetLoaded||preset))return;
            if(alipanPair&&(!alipanReady()||!pick.isConnected))return;
            const local={parent:id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
            if(baiduPair)return withReviewedBaiduPresetSave(editGrant,()=>{
              return generation===schedulePick&&editPage===pageGeneration&&editGrant===scheduleGrant&&
                scheduleConnected&&!scheduleActive&&presetLoaded&&!preset&&!scheduleMutation&&!baiduEditFenced()&&pick.isConnected&&
                pick===schedulePanel.querySelector("[data-schedule-target]");
            },async(reviewedGrant)=>{
              const page=pageGeneration, remote=scheduleFolder;
              const currentPicker=()=>pick.isConnected&&pick===schedulePanel.querySelector("[data-schedule-target]");
              let receipt=null, refused=false, readback;
              scheduleMutation=true;
              schedulePick++;
              pick.replaceChildren();
              try{
                receipt=await readBaiduSaveReceipt(await req(provider,"pair-preset/save",{id:"",local,reviewedGrant}));
              }catch(e){
                // Visibility on readback alone is not proof of a durable save.
                // Never retry or start when the original receipt is missing.
                refused=e?.status===409;
              }finally{
                scheduleMutation=false;
                // Browsing may advance the page generation without replacing this picker.
                if(currentPicker()){
                  readback=await paintPreset().catch(()=>{});
                  await showScheduledImport().catch(()=>{});
                }
              }
              if(page===pageGeneration&&editGrant===scheduleGrant&&currentPicker()){
                // Another page can replace the saved pair before this view reads it back.
                const acknowledged=receipt&&receipt.remote===remote&&sameBaiduFolder(receipt.local,f.current)&&
                  sameBaiduPreset(receipt,readback?.preset)&&sameBaiduPreset(receipt,preset);
                report(t(acknowledged?"baiduPresetSaved":refused?"fail":"baiduPresetFirstSaveUnconfirmed"));
              }
            });
            await req(provider,"pair-preset/save",{id:preset?.id||"",local,...(ali?{remoteFolder:scheduleSelection}:{})});
            report(t("baiduPresetSaved"));
            if(requireSavedResume) {schedulePick++;pick.replaceChildren();}
            await paintPreset(); syncPresets();
          }).dataset.baiduPresetSave="";
        }
        const denial=baiduPair&&prior?add(pick,"div"):null;
        const selectedPage=pageGeneration;
        const current=()=>generation===schedulePick&&selectedPage===pageGeneration&&scheduleConnected&&pick.isConnected&&
          (!reviewingSavedBaidu||savedReviewCurrent());
        const freshBaidu=inboundBaidu||directBaidu;
        const needsGrantReview=reviewingSavedBaidu||freshBaidu;
        const grantCurrent=()=>freshBaidu?
          current()&&editPage===pageGeneration&&!scheduleActive&&editGrant===scheduleGrant&&typeof editGrant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(editGrant):
          savedReviewCurrent();
        let checkingGrant=false;
        if(denial){
          denial.dataset.baiduPresetDenied="";
          denial.setAttribute("role","status");
        }
        const renderLaunch=(accountReview="")=>{
          const reviewing=directBaidu&&!accountReview;
          const launch=button(pick,t(reviewing?"baiduScheduleAccountReview":pair?"baiduPairScheduleStart":outbound?"baiduUploadScheduleStart":"baiduScheduleStart"),()=>submit(launch,reviewing,accountReview));
          if(reviewing)launch.dataset.baiduScheduleReview="";
          else launch.dataset.scheduleStart="";
        };
        const submit=async(launch,reviewing,accountReview)=>{
          if(!launch.isConnected)return;
          if(checkingGrant||generation!==schedulePick||!scheduleConnected||
             (baiduPair&&(scheduleMutation||baiduEditFenced()))||(denial&&!current()))return;
          if(alipanPair){
            if(!alipanReady()||!current()||document.hidden)return;
            // Recheck the local job on the explicit click, not the provider.
            checkingGrant=true;
            scheduleStatusRead=null;
            try{await showScheduledImport();}finally{checkingGrant=false;}
            if(!alipanReady()||!current()||document.hidden||preset!==prior)return;
            observeAlipan(null);
          }
          if(officialInbound){
            // Re-read only Happy's local status. Never substitute a new
            // connection for the one shown when choosing the destination.
            if(!current()||document.hidden||scheduleActive||scheduleMutation||!editGrant)return;
            checkingGrant=true;
            let valid=false;
            try{
              const now=await terminalAuthority();
              valid=inboundAuthority(now,scheduleFolder)&&now.connected===true&&now.authorized===true&&!now.awaiting&&
                now.folder===scheduleFolder&&now[inboundRevisionKey]===editGrant&&
                (openAli||(now.official115Device===true)===device115Mode);
            }catch{ /* Cannot confirm the selection. */ }
            finally{checkingGrant=false;}
            if(!current()||document.hidden||scheduleActive||scheduleMutation)return;
            if(!valid||editGrant!==scheduleGrant){
              schedulePick++;
              pick.replaceChildren();
              report(t(officialReviewChanged));
              return;
            }
          }
          if(freshBaidu&&(scheduleMutation||!grantCurrent()))return;
          if(denial)denial.textContent="";
          if(reviewingSavedBaidu){savedStartNotice=null;showSavedStartNotice();}
          if(baiduOutbound&&!reviewing){
            clearBaiduScheduleCheck();
            clearOutboundRecoveryNotice();
          }
          let ownsMutation=!needsGrantReview;
          if(needsGrantReview)checkingGrant=true;
          else scheduleMutation=true;
          let submitted=false,visibilityEpoch=0;
          const observeVisibility=()=>{visibilityEpoch++;};
          const reviewedVisibility=visibilityEpoch;
          const visibilityCurrent=()=>!document.hidden&&reviewedVisibility===visibilityEpoch;
          if(needsGrantReview)document.addEventListener("visibilitychange",observeVisibility);
          try{
            const local={parent:id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
            let reviewedGrant;
            if(needsGrantReview){
              const utf8=new TextEncoder();
              const bytes=utf8.encode(editGrant);
              const domain=utf8.encode(inboundBaidu?"happy:baidu:scheduled-import:v1\x00":
                baiduOutbound?"happy:baidu:scheduled-upload:v1\x00":
                reviewingSavedBaidu?"happy:baidu:saved-pair-start:v1\x00":"happy:baidu:scheduled-pair:v1\x00");
              const input=new Uint8Array(domain.length+32);
              try{
                const lease=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
                try{
                  if(!visibilityCurrent()||!grantCurrent())return;
                  input.set(domain);
                  input.set(lease,domain.length);
                  reviewedGrant=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",input)),x=>x.toString(16).padStart(2,"0")).join("");
                }finally{lease.fill(0);}
              }finally{bytes.fill(0);input.fill(0);}
              if(!visibilityCurrent()||!grantCurrent()||scheduleMutation)return;
              if(checkedWindow){
                // The terminal receipt can outlive its grant. Recheck only
                // Happy's local authority before explicit review or Start.
                const view=paintRequest;
                const authority=await terminalAuthority();
                if(!visibilityCurrent()||!grantCurrent()||scheduleMutation||baiduDisconnect||
                   baiduEditFenced()||view!==paintRequest)return;
                if(!terminalGrant(authority,scheduleFolder,editGrant)){
                  retirePairReview();
                  offerPairReload();
                  return;
                }
              }
              if(reviewing){
                // No writes or timer: the owner must use the separate Start
                // button after the short-lived account review comes back.
                submitted=true;
                const reply=await req(provider,route+"/review",{confirm:true,remoteFolder:scheduleFolder,localSource:local,localObservation,reviewedGrant});
                const approval=reply.status===200&&!reply.redirected&&await reply.json();
                if(!grantCurrent()||!visibilityCurrent()||scheduleMutation||!launch.isConnected)return;
                if(!approval||Object.keys(approval).length!==1||typeof approval.accountReview!=="string"||
                   !/^[a-f0-9]{48}$/.test(approval.accountReview))throw Error();
                launch.remove();
                add(pick,"p",t("baiduScheduleAccountReady")).setAttribute("role","status");
                renderLaunch(approval.accountReview);
                return;
              }
              ownsMutation=true;
              scheduleMutation=true;
            }
            if(inboundBaidu||baiduOutbound||officialInbound)scheduleStatusRead=null;
            if(baiduPair){
              scheduleStatusRead=null;
              clearBaiduScheduleCheck();
            }
            submitted=true;
            const remote=(outbound||pair)?scheduleSelection||scheduleFolder:scheduleFolder;
            const startResponse=await req(provider,route+"/start",(outbound||pair)?{confirm:true,remoteFolder:remote,localSource:local,...(prior?{presetId:prior.id}:{}),...(reviewedGrant?{reviewedGrant}:{}),...(directBaidu?{accountReview}:{})}:
              {confirm:true,sourceFolder:remote,destination:local,...(inboundBaidu?{reviewedGrant,localObservation}:officialInbound?{readRevision:editGrant,previousJob:slot115,localObservation}:{})});
            if(officialInbound){
              const ack=await startResponse.json();
              if(!current())return;
              if(!inboundReceiptStatus(startResponse,ack,true)||ack.source!==remote||ack.destination!==f.current.name||
                 ack[inboundRevisionKey]!==editGrant||slot115===ack[inboundJobKey])throw Error();
              observed115={id:ack[inboundJobKey],end:ack.windowEnds,source:ack.source,destination:ack.destination,
                active:true,grant:editGrant,rounds:0,total:0};
              launchedEnd115=ack.windowEnds;
              launched115=ack[inboundJobKey];
              unknown115=false;
            }
            if(needsGrantReview){
              // Happy returns the initial waiting snapshot, never an async ticket
              // or a later status. An ambiguous reply is not a refusal or a retry.
              const ack=startResponse.status===200&&!startResponse.redirected&&await startResponse.json();
              const initial={active:true,state:"waiting",source:inboundBaidu?remote:f.current.name,
                destination:inboundBaidu?f.current.name:remote,rounds:0,copied:0,uploaded:0,imported:0,
                totalUploaded:0,totalImported:0,kept:0,skipped:0};
              if(!validWindow(ack?.windowEnds))throw Error();
              initial.windowEnds=ack.windowEnds;
              if(!ack||Object.keys(ack).length!==Object.keys(initial).length||
                 !Object.entries(initial).every(([key,value])=>ack[key]===value))throw Error();
            }
            if((denial||freshBaidu||officialInbound)&&!current())return;
            pick.replaceChildren();schedulePick++;
          }catch(e){
            if(officialInbound&&submitted){
              if(current()){
                schedulePick++;
                pick.replaceChildren();
                if(!e?.staleOfficialReview){unknown115=true;launched115=null;launchedEnd115=null;}
                report(t(e?.staleOfficialReview?officialReviewChanged:officialStartUnknown));
              }
              return;
            }
            if(freshBaidu&&submitted){
              if(current()){
                schedulePick++;
                pick.replaceChildren();
                report(t(e?.pairMediaUnavailable?"baiduPairMediaUnavailable":e?.localFolderReadOnly?"baiduPresetLocalReadOnly":e?.localFolderUnavailable?"baiduPresetLocalUnverified":
                  reviewing||e?.accountReviewDenied?"baiduScheduleAccountRetry":e?.status===409?"baiduPresetStartRefused":"baiduPresetStartOutcomeUnknown"));
              }
              return;
            }
            if(!prior)throw e;
            if(denial){
              if(current()){
                if(submitted){
                  // Retire this exact confirmation before the read-only status refresh.
                  schedulePick++;
                  pick.replaceChildren();
                  savedStartNotice=e?.pairMediaUnavailable?"baiduPairMediaUnavailable":e?.localFolderReadOnly?"baiduPresetLocalReadOnly":e?.localFolderUnavailable?"baiduPresetLocalUnverified":
                    e?.status===409?"baiduPresetStartRefused":"baiduPresetStartOutcomeUnknown";
                  showSavedStartNotice();
                }else denial.textContent=t("baiduPresetStartUnconfirmed");
              }
            }else report(t("baiduPresetDenied"));
          }finally{
            if(needsGrantReview)document.removeEventListener("visibilitychange",observeVisibility);
            checkingGrant=false;
            if(ownsMutation)scheduleMutation=false;
            if(!reviewing)await showScheduledImport();
          }
        };
        renderLaunch();
        button(pick,t("cancelFill"),()=>{schedulePick++;pick.replaceChildren()});
      }
      if(provider==="baidu" || (officialInbound&&!pair&&!outbound) || quark || ((ref115||ali)&&(pair||outbound)))window.setInterval(()=>showScheduledImport().catch(()=>{}),1500);
      scheduleView.retireBaiduChoice=()=>{
        // A new cloud listing invalidates the folder review, even if the
        // listing fails. Leave a dispatched mutation and its receipt alone.
        if(provider!=="baidu"||scheduleMutation||baiduEditFenced())return;
        const stopRefresh=schedulePanel.querySelector("[data-baidu-stop-refresh]");
        if(stopRefresh)stopRefresh.hidden=true;
        // Browsing also retires the page-bound scheduled verifier. Keep a
        // completed verdict visible but never carry over a selected file.
        const binding=scheduledCheck, opener=openBaiduScheduleCheck;
        const entry=schedulePanel.querySelector("[data-baidu-scheduled-recovery]");
        if(binding&&entry?.querySelector("[data-baidu-scheduled-check], [data-baidu-verify-file-input], [data-baidu-scheduled-refresh-status]")){
          binding.afterBrowse=true;
          if(entry.querySelector("[data-baidu-verify-file-result], [data-baidu-scheduled-refresh-status]")){
            const file=entry.querySelector("[data-baidu-verify-file-input]");
            (file?.parentElement||file)?.remove();
            entry.querySelector("[data-baidu-verify-file-run]")?.remove();
            entry.querySelector("[data-baidu-scheduled-refresh-status]")?.remove();
          }else entry.replaceChildren();
          const refresh=button(entry,t("baiduScheduledRefreshStatus"),async()=>{
            if(!refresh.isConnected||binding!==scheduledCheck||opener!==openBaiduScheduleCheck||
               !scheduleConnected||baiduDisconnect||
               scheduleMutation||baiduEditFenced()||scheduleActive)return;
            await showScheduledImport(binding);
          });
          refresh.dataset.baiduScheduledRefreshStatus="";
        }
        const pick=schedulePanel.querySelector("[data-schedule-target]");
        if(!pick?.children.length)return;
        schedulePick++;
        baiduEditing=false;
        pick.replaceChildren();
      };
      scheduleView.selectRemote=(selection,path)=>{
        if(!ali||!(pair||outbound))return;
        // A new listing invalidates the prior button before the next local job poll.
        // Only a fresh status may offer the original read; never replay it here.
        if(selection===null)showAlipanCheck(null);
        scheduleSelection=selection;
        scheduleFolder=path;
        schedulePick++;
        schedulePanel.querySelector("[data-schedule-target]")?.replaceChildren();
        const choose=schedulePanel.querySelector("[data-schedule-choose]");
        if(choose){choose.textContent=t("baiduScheduleChoose")+" · "+path; choose.disabled=selection===null;}
        paintPreset().catch(()=>{});
      };
      if(supportsPreset){
        scheduleView.repaintPreset=()=>paintPreset().catch(()=>{});
        presetSiblings.push(scheduleView);
      }
      return scheduleView;
    };
    const scheduleView=setupSchedule("inbound");
    const uploadScheduleView=setupSchedule("outbound");
    const pairScheduleView=setupSchedule("pair");
    let alipanQR = null;
    // A sent import has its own result; retiring a list must not erase it.
    const receipt115=open115?add(pane,"div"):null;
    let device115Mode=false, receiptScope115=null;
    const completed115=[];
    // A lost import reply is not proof of success or permission to retry.
    // Keep a local-only comparison attached to its original receipt.
    const inspect115Import=(panel,original)=>{
      const inspector=add(panel,"div");
      const scope=receiptScope115;
      const live=()=>inspector.isConnected&&!document.hidden&&!!scope&&
        scope.scope===receiptScope115?.scope&&scope.revision===receiptScope115?.revision&&
        scope.revision===original.source.readRevision;
      let busy=false;
      const check=button(inspector,t("alipanInspectLocal"),async()=>{
        if(busy||!live())return;
        busy=true;
        const page=pageGeneration;
        const current=()=>live()&&page===pageGeneration;
        evidence.replaceChildren();
        add(evidence,"p",t("checking"));
        try{
          const response=await req(provider,"import-observe",original);
          if(!current())return;
          if(response.status!==200||response.redirected!==false||
             response.url!==window.location.origin+"/api/cloud-storage/115-open/import-observe")throw Error();
          const result=await response.json(),item=result?.candidate;
          if(!current())return;
          if(result?.target!==original.target||Object.keys(result).length!==2||
             !item||Object.keys(item).length!==6||typeof item.id!=="string"||
             !/^f-[a-f0-9]{32}$/.test(item.id)||item.name!==original.source.selected.name||
             item.bytes!==original.source.selected.bytes||item.revision!==1||item.trashed!==false||
             typeof item.sha256!=="string"||!/^[a-f0-9]{64}$/.test(item.sha256))throw Error();
          // The local-only comparison may arrive after another page retired
          // the grant. Validate the exact local status, not another 115 read.
          const read=await req(provider,"status");
          if(!current())return;
          if(read.status!==200||read.redirected!==false||
             read.url!==window.location.origin+"/api/cloud-storage/115-open/status")throw Error();
          const now=await read.json();
          if(!current())return;
          if(!callback115Status(now,original.source.folder,device115Mode)||!now.connected||
             !now.authorized||now.official115ReadRevision!==original.source.readRevision)throw Error();
          evidence.replaceChildren();
          add(evidence,"p",t("alipanCandidate"));
          add(evidence,"p","ID "+item.id);
          add(evidence,"p","SHA-256 "+item.sha256);
        }catch{
          if(!current())return;
          evidence.replaceChildren();
          add(evidence,"p",t("alipanNoEvidence"));
        }finally{busy=false;}
      });
      check.dataset.action="115-open-import-observe";
      const evidence=add(inspector,"div");
    };
    // Keep the original local result visible after an expiry, but never
    // attach it to another folder, device flow or newly authorized account.
    const bindReceipts115=s=>{
      const scope=JSON.stringify([s.folder,s.official115Device===true]);
      const revision=s.authorized===true&&typeof s.official115ReadRevision==="string"&&
        /^[0-9a-f]{64}$/.test(s.official115ReadRevision)?s.official115ReadRevision:null;
      if(!s.available||scope!==receiptScope115?.scope||
         (s.connected!==false&&(!revision||revision!==receiptScope115?.revision))){
        receipt115.replaceChildren();
        completed115.length=0;
        receiptScope115=null;
      }
      if(s.connected===true&&revision)receiptScope115={scope,revision};
    };
    const retire115=async(listed,folder,error,notice)=>{
      if(listed!==pageGeneration)return;
      const turn=++pageGeneration;
      importLoad++;
      rows.replaceChildren();
      importPanel.replaceChildren();
      exportPanel.replaceChildren();
      report(t(notice));
      if(!error?.read115Refused)return;
      // Happy's local status may show disconnection, but a connected
      // folder is not proof that the original grant or listing survived.
      try{
        const response=await req(provider,"status");
        if(response.status!==200||response.redirected)return;
        const now=await response.json();
        if(turn!==pageGeneration||now?.connected!==false||now.available!==true||now.folder!==folder||
           typeof folder!=="string"||!/^(0|[1-9][0-9]{0,19})$/.test(folder)||
           (device115Mode?now.official115Device!==true:Object.hasOwn(now,"official115Device"))||
           Object.keys(now).some(k=>!["available","connected","folder","official115Device"].includes(k)))return;
        await paint(null,now);
        if(pageGeneration===turn+1)report(t("official115ReadReconnect"));
      }catch{ /* Keep the selection retired. No automatic retry or authorization. */ }
    };
    let official115Device=null;
    let officialAlipanDevice=null;
    const alipanQRReply=async(action,payload)=>{
      const r=await req(provider,action,payload);
      if(r.status!==200||r.redirected!==false||r.url!==window.location.origin+"/api/cloud-storage/alipan-open/"+action)throw Error();
      return r.json();
    };
    const callback115Status=(s,folder,device=false)=>{
      if(s?.available!==true||typeof folder!=="string"||!/^(0|[1-9][0-9]{0,19})$/.test(folder)||s.folder!==folder)return false;
      const allowed=["available","connected","folder"];
      if(device){
        if(s.official115Device!==true)return false;
        allowed.push("official115Device");
      }
      if(s.connected===true&&s.authorized===true){
        allowed.push("authorized");
        if(typeof s.official115ReadRevision==="string"&&/^[0-9a-f]{64}$/.test(s.official115ReadRevision))
          allowed.push("official115ReadRevision");
      }
      else if(s.connected!==false)return false;
      else if(s.awaiting===true)allowed.push("awaiting");
      else if(device&&s.official115Setup===true)allowed.push("official115Setup");
      return Object.keys(s).every(k=>allowed.includes(k));
    };
    // Recheck only Happy's live owner status. A matching object digest is
    // not evidence that this tab still has its original 115 authorization.
    const check115Download=async(listed,generation,current)=>{
      if(!current()||document.hidden)return false;
      const revision=listed.official115ReadRevision;
      const device=listed.official115Device===true;
      const valid=s=>callback115Status(s,listed.folder,device);
      let now;
      try{
        if(!valid(listed)||!listed.connected||typeof revision!=="string"||!/^[0-9a-f]{64}$/.test(revision))throw Error();
        const r=await req(provider,"status");
        if(r.status!==200||r.redirected!==false||r.url!==window.location.origin+"/api/cloud-storage/115-open/status")throw Error();
        now=await r.json();
      }catch{ /* Unverified responses cannot release a retained download. */ }
      if(!current()||document.hidden)return false;
      if(valid(now)){
        if(now.connected&&now.official115ReadRevision===revision)return true;
        if(!now.connected||now.official115ReadRevision){
          // A replacement may be displayed, never used for the old click.
          await paint(null,now);
          if(generation+1===pageGeneration)report(t(!now.connected&&!now.awaiting?"official115ReadReconnect":"baiduDownloadRebrowse"));
          return false;
        }
      }
      await retire115(generation,listed.folder,null,"baiduDownloadRebrowse");
      return false;
    };
    const read115CallbackStatus=async folder=>{
      const r=await req(provider,"status");
      if(r.status!==200||r.redirected)throw Error();
      const s=await r.json();
      if(!callback115Status(s,folder))throw Error();
      return s;
    };
    let alipanQRGeneration = 0;
    let alipanExpiryTimer;
    let paintRequest = 0;
    let folderLoad = 0;
    let pageGeneration = 0;
    const renderBaiduPair = async (id, remote, label=remote, scope=null) => {
      const baidu=provider==="baidu";
      if(baidu&&(!scope||scope!==baiduManualFillScope||scope.folder!==remote))return;
      if (!/^(root|d-[a-f0-9]{32})$/.test(id)) throw Error();
      const generation = ++folderLoad;
      const current = () => generation === folderLoad&&(!baidu||scope===baiduManualFillScope);
      fill.replaceChildren();
      add(fill,"h3",t(quark?"quarkOwnedPair":ref115?"reference115Pair":ali?"alipanPair":"baiduPair"));
      add(fill,"p",t(quark?"quarkOwnedPairScope":"baiduPairBoundary"));
      const content=add(fill,"div");
      add(content,"p",t("checking"));
      const response=await fetch("/api/files/folders?parent="+id,{...base,headers:{"X-Happy-Session":stamp}});
      if (!response.ok) throw Error();
      const f=await response.json();
      if (!current()) return;
      if (f.current?.id!==id || !Array.isArray(f.children) ||
          ![f.current.revision,f.version,f.generation].every(Number.isSafeInteger)) throw Error();
      const local={parent:id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
      const pairLabel=f.current.name+" ↔ "+label;
      const close=()=>{folderLoad++;fill.replaceChildren()};
      content.replaceChildren();
      add(content,"p",pairLabel);
      if (id!=="root") button(content,t("rootCompare"),()=>renderBaiduPair("root",remote,label,scope));
      for (const child of f.children) button(content,child.name,()=>renderBaiduPair(child.id,remote,label,scope)).dataset.pairFolder=child.id;
      // Manual pair steps are ordered exactly like runBaiduPair: after
      // an unresolved operation only unattempted steps are possible.
      const matchesReceipt=(draft,result)=>{
        if(result?.local!==draft.local||result.remote!==draft.remote||typeof result.stopped!=="boolean"||
            !Array.isArray(result.steps)||result.steps.length!==draft.steps.length)return false;
        let uploaded=0, imported=0, kept=draft.kept, interrupted=false;
        for(const [i,row] of result.steps.entries()){
          const planned=draft.steps[i];
          if(row?.name!==planned.name||row.direction!==planned.direction||
             (interrupted&&row.state!=="not-started"))return false;
          if(row.state==="verified"){
            if(row.direction==="upload")uploaded++;
            else imported++;
          }else if(row.state==="kept")kept++;
          else if(row.state==="unknown"||row.state==="not-started")interrupted=true;
          else return false;
        }
        return (!interrupted||result.stopped)&&uploaded===result.uploaded&&imported===result.imported&&kept===result.kept;
      };
      const offerSnapshot=(line,name)=>{
        // Only compare against the unique live item from the exact folder
        // revision used in the preview. Never read replacement bytes by name.
        if(response.status!==200||response.redirected||!Array.isArray(f.items))return;
        const matches=f.items.filter(item=>item?.name===name);
        const item=matches[0];
        if(matches.length!==1||item.trashed!==false||!Number.isSafeInteger(item.bytes)||
           item.bytes<1||item.bytes>16*1024*1024||typeof item.sha256!=="string"||!/^[a-f0-9]{64}$/.test(item.sha256))return;
        const body=Object.freeze({name,size:item.bytes,sha256:item.sha256,grant:scope.grant});
        add(line,"p",t("baiduStoppedFillSnapshotScope"));
        const output=add(line,"p");
        output.setAttribute("role","status");
        const live=()=>current()&&output.isConnected;
        const show=status=>{
          if(!live())return;
          output.dataset.baiduPairSnapshotResult=status;
          output.textContent=t(status==="equal"?"baiduVerifyFileMatch":status==="closed"?"baiduManualRecoveryClosed":"baiduCompare-"+status);
        };
        const check=button(line,t("baiduVerifyFileRun")+" · "+name,async()=>{
          if(!live()||!check.isConnected)return;
          check.remove();
          output.textContent=t("checking");
          try{
            if(!await leaseCurrent()||!live())return show("closed");
            const reply=await req(provider,"verify-file",body);
            const result=reply.status===200&&!reply.redirected&&(await reply.json())?.result;
            if(!live()||!await leaseCurrent())return show("closed");
            show(["equal","conflict","not-visible"].includes(result)?result:"unverified");
          }catch(error){
            show([401,403,404,410,412].includes(error.status)?"closed":"unverified");
          }
        });
        check.dataset.baiduPairSnapshotCheck="";
      };
      const draw=(result,receipt,unconfirmed=false)=>{
        content.replaceChildren();
        add(content,"p",pairLabel);
        const summary=add(content,"p",unconfirmed?t("baiduPairCheck"):receipt ?
          t(result.stopped?"baiduPairStopped":"baiduPairComplete")+" · "+t(ref115?"reference115Upload":ali?"alipanUpload":"baiduPair-upload")+": "+result.uploaded+" · "+
          t("baiduPair-import")+": "+result.imported+" · "+t("baiduScheduleKept")+result.kept :
          t("baiduScheduleKept")+result.kept);
        summary.setAttribute("role","status");
        summary.dataset.pairState=unconfirmed?"unconfirmed":receipt?(result.stopped?"stopped":"complete"):"preview";
        const rows=add(content,"ul");
        for (const step of result.steps) {
          if(quark&&!step.direction){
            const row=add(rows,"li",step.name+" · "+t(step.state==="equal"?"fill-equal":"fill-conflict"));
            row.dataset.pairDirection="";row.dataset.pairResult=step.state;continue;
          }
          const row=add(rows,"li",step.name+" · "+t(step.direction==="upload"&&ref115?"reference115Upload":step.direction==="upload"&&ali?"alipanUpload":"baiduPair-"+step.direction)+" · "+t("baiduPair-"+step.state));
          row.dataset.pairDirection=step.direction;
          row.dataset.pairResult=step.state;
          if(baidu&&receipt&&step.direction==="upload"&&step.state==="unknown")offerSnapshot(row,step.name);
        }
      };
      // The manual review is lease-bound on the server, but a different tab
      // can replace that lease before the preview even begins. Never carry
      // the operator's original selection into a new account at the same path.
      const discard=()=>{
        if(!current())return;
        const retired=++folderLoad;
        content.replaceChildren();
        add(content,"p",t("baiduPairReviewChanged")).setAttribute("role","status");
        const reload=button(content,t("baiduSetupReload"),()=>{
          if(retired===folderLoad&&reload.isConnected)return paint();
        });
        reload.dataset.baiduPairReload="";
      };
      const leaseCurrent=async()=>{
        try{
          const response=await req(provider,"status");
          const s=response.status===200&&!response.redirected&&await response.json();
          if(s?.available===true&&s.authorized===true&&s.directory===true&&s.connected===true&&
             s.baiduUpload===true&&s.baiduScheduleUpload===true&&s.folder===remote&&s.baiduDirectoryGrant===scope.grant)
            return current();
        }catch{ /* No positive evidence of the reviewed lease. */ }
        return false;
      };
      const reviewCurrent=async(control)=>{
        if(!current()||!control.isConnected)return false;
        if(await leaseCurrent()&&current()&&control.isConnected)return true;
        if(control.isConnected)discard();
        return false;
      };
      const preview=button(content,t("baiduPairPreview"),async()=>{
        if(baidu&&(!await reviewCurrent(preview)||!current()||!preview.isConnected))return;
        const reply=await req(provider,"pair/preview",{local,remote,confirm:false,...(baidu?{grant:scope.grant}:{})});
        if(baidu&&(reply.status!==200||reply.redirected))return discard();
        const draft=await reply.json();
        if (!current()) return;
        if(baidu){
          if(draft?.local!==f.current.name||draft.remote!==remote||!Number.isSafeInteger(draft.kept)||draft.kept<0||
             !Array.isArray(draft.steps)||draft.steps.length>12||new Set(draft.steps.map(row=>row?.name)).size!==draft.steps.length||
             draft.steps.some(row=>typeof row?.name!=="string"||!row.name||row.state!=="planned"||
               !["upload","import"].includes(row.direction)))return discard();
          if(!await reviewCurrent(preview)||!current()||!preview.isConnected)return;
        }
        if (!/^[A-Za-z0-9_-]{43}$/.test(draft.review)) throw Error();
        draw(draft,false);
        if(quark?draft.steps.some(step=>step.direction):draft.steps.length){
          let sent=false;
          const confirm=button(content,t("baiduPairConfirm"),async()=>{
            if(provider==="baidu"&&(!current()||!confirm.isConnected||sent))return;
            sent=true;
            if(baidu&&(!await reviewCurrent(confirm)||!current()||!confirm.isConnected))return;
            try {
              const reply=await req(provider,"pair/commit",{local,remote,review:draft.review,confirm:true,...(baidu?{grant:scope.grant}:{})});
              const receipt=await reply.json();
              if (!current()) return;
              if(baidu&&(reply.status!==200||reply.redirected||!matchesReceipt(draft,receipt)))throw Error();
              draw(receipt,true);
            } catch {
              if (!current()) return;
              if(baidu){
                // The review is consumed. Retain exactly what was approved,
                // but infer neither completion nor which side wrote first.
                draw({steps:draft.steps.map(step=>({...step,state:"unknown"}))},true,true);
              }else{
                content.replaceChildren();
                add(content,"p",t("baiduPairCheck")).setAttribute("role","status");
              }
            }
            button(content,t("baiduPairReopen"),()=>renderBaiduPair(id,remote,label,scope));
            button(content,t("cancelFill"),close);
          });
          confirm.dataset.pairConfirm="";
        }
        button(content,t("cancelFill"),close);
      });
      preview.dataset.pairPreview="";
      button(content,t("cancelFill"),close);
    };
    const renderDropboxFill = async (folder) => {
      if (!/^(root|d-[a-f0-9]{32})$/.test(folder)) throw Error();
      const generation = ++folderLoad;
      fill.replaceChildren();
      add(fill, "p", t("checking"));
      const rsp = await fetch("/api/files/folders?parent=" + folder, {...base, headers:{"X-Happy-Session":stamp}});
      if (!rsp.ok) throw Error();
      const dir = await rsp.json();
      if (generation !== folderLoad) return;
      if (dir.current?.id !== folder || !Array.isArray(dir.children)) throw Error();
      fill.replaceChildren();
      add(fill,"h3",t("fill"));
      add(fill,"p",t("pickLocal") + " " + (dir.current.name || folder));
      const choices = add(fill,"div");
      choices.className = "actions";
      if (folder !== "root") button(choices,t("rootCompare"),()=>renderDropboxFill("root"));
      for (const child of dir.children) button(choices,child.name,()=>renderDropboxFill(child.id));
      const showRows = (payload,title) => {
        fill.replaceChildren();
        add(fill,"h3",title);
        const list = add(fill,"ul");
        for (const row of payload) {
          const shown = add(list,"li",row.name + " · " + t("fill-" + row.result) +
            (row.existingName ? " (" + row.existingName + ")" : "") + " · " + row.size + " B · SHA-256 " + row.sha256);
          shown.dataset.result = row.result;
        }
      };
      button(fill,t("preview"),async()=>{
        const review = await (await req(provider,"fill/preview",{folder})).json();
        if (!review.id || !Array.isArray(review.rows)) throw Error();
        showRows(review.rows,t("review"));
        add(fill,"p",review.source + " → " + review.destination);
        add(fill,"p",t("onlyNew"));
        const controls=add(fill,"div");controls.className="actions";
        const accept=button(controls,t("confirmFill"),async()=>{
          reject.disabled=true;
          try{
            const receipt=await (await req(provider,"fill/commit",{reviewId:review.id,confirm:true})).json();
            if(!Array.isArray(receipt.rows))throw Error();
            showRows(receipt.rows,t("receipt"));
            button(fill,t("again"),()=>renderDropboxFill(folder));
          }catch{
            fill.replaceChildren();
            add(fill,"p",t("unknownFill"));
            button(fill,t("again"),()=>renderDropboxFill(folder));
          }
        });
        const reject=button(controls,t("cancelFill"),async()=>{
          accept.disabled=true;
          try{await req(provider,"fill/cancel",{reviewId:review.id});await renderDropboxFill(folder);}
          finally{accept.disabled=false}
        });
      });
    };
    const renderBaiduCompare = async (folder, write=false, scope=null) => {
      if((write&&!scope)||(scope&&scope!==baiduManualFillScope))return;
      if (!/^(root|d-[a-f0-9]{32})$/.test(folder)) throw Error();
      const generation = ++folderLoad;
      const current = () => generation === folderLoad&&(!scope||scope===baiduManualFillScope);
      const again = () => renderBaiduCompare(folder,write,scope);
      const cancel = () => { folderLoad++; fill.replaceChildren(); };
      fill.replaceChildren();
      add(fill, "p", t("checking"));
      const response = await fetch("/api/files/folders?parent="+folder, {...base, headers:{"X-Happy-Session":stamp}});
      if (!current()) return;
      fill.replaceChildren();
      if (!response.ok) { add(fill,"p",t("importUnavailable")); return; }
      const dir = await response.json();
      if (!current()) return;
      if (dir.current?.id !== folder || !Array.isArray(dir.children)) throw Error();
      add(fill,"h3",t(write?"baiduFill":"baiduCompare"));
      add(fill,"p",t("pickLocal")+" "+(dir.current.name||folder));
      const choices=add(fill,"div");
      choices.className="actions";
      if(folder!=="root")button(choices,t("rootCompare"),()=>renderBaiduCompare("root",write,scope));
      for(const child of dir.children)button(choices,child.name,()=>renderBaiduCompare(child.id,write,scope));
      button(choices,t("cancelFill"),cancel);
      const statuses=["equal","conflict","not-visible","unverified"];
      const receiptMap={"stored":"fill-verified","reserved":"fill-fenced","unknown":"fill-unknown","not-attempted":"fill-not-applied"};
      const draw=(payload,receipt=false,lost=false,waiting=0)=>{
        if(!Array.isArray(payload.rows)||payload.rows.length<1||payload.rows.length>(write?4:8)||
           typeof payload.source!=="string"||typeof payload.destination!=="string")throw Error();
        for(const row of payload.rows) {
          if(typeof row.name!=="string"||!(statuses.includes(row.result)||receipt&&Object.hasOwn(receiptMap,row.result))||
             !Number.isSafeInteger(row.bytes)||row.bytes<0||!/^[a-f0-9]{64}$/.test(row.sha256))throw Error();
        }
        if(write&&!receipt&&(new Set(payload.rows.map(r=>r.name)).size!==payload.rows.length||
           payload.rows.some(r=>r.result==="not-visible"&&(!r.name||r.bytes<1||r.bytes>16*1024*1024))))throw Error();
        fill.replaceChildren();
        add(fill,"h3",t(lost?"unknownFill":receipt?"receipt":write?"baiduFill":"baiduCompare"));
        add(fill,"p",payload.source+" → "+payload.destination);
        add(fill,"p",t(write?"baiduFillBoundary":"baiduCompareBoundary"));
        const listing=add(fill,"ul");
        for(const row of payload.rows){
          const key=Object.hasOwn(receiptMap,row.result)?receiptMap[row.result]:write&&row.result==="not-visible"?"fill-conditional-create":"baiduCompare-"+row.result;
          const line=add(listing,"li",row.name+" · "+t(key)+
            (row.existingName&&row.existingName!==row.name?" ("+row.existingName+")":"")+
            (write?" · "+row.bytes+" B · SHA-256 "+row.sha256:""));
          if(write)line.dataset.baiduFillResult=row.result;
          else line.dataset.baiduCompareResult=row.result;
          if(receipt&&(row.result==="unknown"||row.result==="reserved"))offerSnapshot(line,row,waiting);
        }
      };
      // Commit preserves the preview order and the exact reviewed metadata.
      // After a stopped create, later candidates cannot have been attempted.
      const matchesReceipt=(draft,result)=>{
        if(result?.source!==draft.source||result.destination!==draft.destination||
           !Array.isArray(result.rows)||result.rows.length!==draft.rows.length)return false;
        let stopped=false;
        for(const [i,row] of result.rows.entries()){
          const original=draft.rows[i];
          if(row?.name!==original.name||row.bytes!==original.bytes||row.sha256!==original.sha256||
             row.existingName!==original.existingName)return false;
          if(original.result!=="not-visible"){
            if(row.result!==original.result)return false;
          }else{
            if(stopped&&row.result!=="not-attempted")return false;
            if(["reserved","unknown","not-attempted"].includes(row.result))stopped=true;
            else if(!["stored","conflict"].includes(row.result))return false;
          }
        }
        return true;
      };
      const grantCurrent=async requiresWrite=>{
        try{
          const response=await req(provider,"status");
          const s=response.status===200&&!response.redirected&&await response.json();
          return s?.available===true&&s.authorized===true&&s.directory===true&&s.connected===true&&
            (!requiresWrite||s.baiduUpload===true&&s.baiduScheduleUpload===true)&&
            s.folder===scope.folder&&s.baiduDirectoryGrant===scope.grant;
        }catch{return false;}
      };
      const offerSnapshot=(line,exact,waiting)=>{
        const body=Object.freeze({name:exact.name,size:exact.bytes,sha256:exact.sha256,grant:scope.grant});
        const panel=add(line,"div");
        add(panel,"p",t("baiduStoppedFillSnapshotScope"));
        const output=add(panel,"p");
        output.setAttribute("role","status");
        const live=()=>waiting===folderLoad&&scope===baiduManualFillScope&&panel.isConnected;
        const show=result=>{
          if(!live())return;
          output.dataset.baiduFillVerifyOutcome=result;
          output.textContent=t(result==="equal"?"baiduVerifyFileMatch":result==="closed"?"baiduManualRecoveryClosed":"baiduCompare-"+result);
        };
        const check=button(panel,t("baiduVerifyFileRun")+" · "+exact.name,async()=>{
          if(!live()||!check.isConnected)return;
          check.remove();
          output.textContent=t("checking");
          try{
            if(!await grantCurrent(false)||!live())return show("closed");
            const reply=await req(provider,"verify-file",body);
            const result=reply.status===200&&!reply.redirected&&(await reply.json())?.result;
            if(!live()||!await grantCurrent(false))return show("closed");
            show(statuses.includes(result)?result:"unverified");
          }catch(error){
            show([401,403,404,410,412].includes(error.status)?"closed":"unverified");
          }
        });
        check.dataset.baiduFillVerify="";
      };
      const discard=()=>{
        if(!current())return;
        const retired=++folderLoad;
        fill.replaceChildren();
        add(fill,"p",t("baiduPairReviewChanged")).setAttribute("role","status");
        const reload=button(fill,t("baiduSetupReload"),()=>{
          if(retired===folderLoad&&reload.isConnected)return paint();
        });
        reload.dataset.baiduFillReload="";
      };
      const live=control=>current()&&control.isConnected;
      const verifyFill=async(control)=>{
        if(!live(control))return false;
        if(await grantCurrent(write))return live(control);
        if(live(control))discard();
        return false;
      };
      const preview=button(choices,t(write?"preview":"baiduCompareRun"),async()=>{
        if(!live(preview))return;
        if(scope&&(!await verifyFill(preview)||!live(preview)))return;
        let response;
        try{
          response=await req(provider,write?"fill/preview":"compare",scope&&!write?{folder,grant:scope.grant}:{folder});
        }catch(error){
          if(scope&&!write&&[404,410,412].includes(error.status))return discard();
          throw error;
        }
        if(!live(preview))return;
        if(scope&&(response.status!==200||response.redirected))return discard();
        const reply=await response.json();
        if(!live(preview))return;
        if(scope){
          if(reply?.source!==(dir.current.name||folder)||reply.destination!==scope.folder)return discard();
          if(!await verifyFill(preview)||!live(preview))return;
        }
        if(write&&(typeof reply.review!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(reply.review)))throw Error();
        draw(reply);
        if(write&&reply.rows.some(row=>row.result==="not-visible")){
          let sent=false;
          const confirm=button(fill,t("confirmFill"),async()=>{
            if(!live(confirm)||sent)return;
            sent=true;
            if(!await verifyFill(confirm)||!live(confirm))return;
            const waiting=++folderLoad;
            fill.replaceChildren();
            add(fill,"p",t("checking"));
            let receipt=null;
            try{
              const response=await req(provider,"fill/commit",{folder,review:reply.review,confirm:true});
              const result=response.status===200&&!response.redirected&&await response.json();
              if(matchesReceipt(reply,result))receipt=result;
            }catch{ /* The write may already have reached the provider. */ }
            if(waiting!==folderLoad||scope!==baiduManualFillScope)return;
            // Without an exact receipt we cannot infer which writes ran.
            // Only the reviewed create candidates have an uncertain effect.
            draw(receipt||{source:reply.source,destination:reply.destination,
              rows:reply.rows.filter(row=>row.result==="not-visible").map(row=>({...row,result:"unknown"}))},true,!receipt,waiting);
            button(fill,t("again"),again);
            button(fill,t("cancelFill"),cancel);
          });
          confirm.dataset.action="baidu-fill-commit";
        }
        button(fill,t("again"),again);
        button(fill,t("cancelFill"),cancel);
      });
      preview.dataset.action=write?"baidu-fill-preview":"baidu-compare";
    };
    // A list refresh or a second destination is not a new authorization.
    // Keep each sent local copy separate until this connection view retires.
    const aliImports=openAli?add(pane,"div"):null;
    const aliCopies=[];
    const setAliCopy=(copy,state,line)=>{
      copy.state=state;
      copy.panel.dataset.alipanImportReceipt=state;
      copy.notice.textContent=line;
    };
    const retireAliCopies=()=>{
      for(const copy of aliCopies){
        copy.inspector?.remove();
        delete copy.inspector;
        if(copy.state==="pending")setAliCopy(copy,"unconfirmed",t("importCheck"));
      }
    };
    // The server checks its original local object and bytes. This later
    // observation still does not replace the response or replay the request.
    const inspectAliCopy=(copy,original)=>{
      const inspector=copy.inspector=add(copy.panel,"div");
      let busy=false;
      const live=()=>copy.state==="unconfirmed"&&copy.inspector===inspector&&inspector.isConnected;
      const check=button(inspector,t("alipanInspectLocal"),async()=>{
        if(busy||!live()||document.hidden)return;
        busy=true;
        evidence.replaceChildren();
        add(evidence,"p",t("checking"));
        const currentPage=pageGeneration;
        try{
          const response=await req(provider,"import-observe",original);
          if(response.status!==200||response.redirected!==false||
             response.url!==window.location.origin+"/api/cloud-storage/alipan-open/import-observe")throw Error();
          const result=await response.json();
          const item=result?.candidate;
          if(currentPage!==pageGeneration||document.hidden||result?.target!==original.target||
             Object.keys(result).length!==2||!item||Object.keys(item).length!==6||
             typeof item.id!=="string"||!/^f-[0-9a-f]{32}$/.test(item.id)||
             item.name!==original.selected.name||item.bytes!==original.selected.bytes||
             item.revision!==1||item.trashed!==false||typeof item.sha256!=="string"||
             !/^[0-9a-f]{64}$/.test(item.sha256))throw Error();
          // The local observation can arrive after another tab has replaced
          // this grant. Recheck it before showing even a tentative match.
          if(!live())return;
          const now=await readAlipanGrant(original.review.folder,true,true,true);
          if(currentPage!==pageGeneration||document.hidden||
             aliReviewFor(now)?.revision!==original.review.revision)throw Error();
          if(!live())return;
          evidence.replaceChildren();
          add(evidence,"p",t("alipanCandidate"));
          add(evidence,"p","ID "+item.id);
          add(evidence,"p","SHA-256 "+item.sha256);
        }catch{
          if(!live())return;
          evidence.replaceChildren();
          add(evidence,"p",t("alipanNoEvidence"));
        }finally{busy=false;}
      });
      check.dataset.action="alipan-open-import-observe";
      const evidence=add(inspector,"div");
    };
    const alipanStatusKeys=(state,keys)=>{
      if(state.officialAlipanQR===true)keys=[...keys,"officialAlipanQR"];
      if(state.officialAlipanSetup===true&&state.officialAlipanQR===true&&state.connected===false&&!state.awaiting)
        keys=[...keys,"officialAlipanSetup"];
      return Object.keys(state).every(key=>keys.includes(key));
    };
    const alipanPending = status => status?.available===true&&status.connected===false&&status.awaiting===true&&
      typeof status.folder==="string"&&/^[A-Za-z0-9_-]{1,192}$/.test(status.folder)&&status.folder!=="root"&&
      alipanStatusKeys(status,["available","connected","folder","awaiting"]);
    const aliReviewFor = s => s?.available===true&&s.connected===true&&s.authorized===true&&!s.awaiting&&
      typeof s.folder==="string"&&/^[A-Za-z0-9_-]{1,192}$/.test(s.folder)&&s.folder!=="root"&&
      typeof s.officialAlipanReadRevision==="string"&&/^[0-9a-f]{64}$/.test(s.officialAlipanReadRevision)?
      {folder:s.folder,revision:s.officialAlipanReadRevision}:null;
    const readAlipanGrant = async (folder, includeConnected=false, includePending=false, exactRoute=false) => {
      try {
        const response=await req(provider,"status");
        if(response.status!==200||response.redirected)return;
        if(exactRoute&&(response.redirected!==false||response.url!==window.location.origin+"/api/cloud-storage/alipan-open/status"))return;
        const now=await response.json();
        if(now?.available!==true||typeof folder!=="string"||!folder||now.folder!==folder)return;
        if(includePending&&alipanPending(now))return now;
        if(now.connected===false&&alipanStatusKeys(now,["available","connected","folder"]))return now;
        if(includeConnected&&now.connected===true&&now.authorized===true&&
           (!Object.hasOwn(now,"officialAlipanReadRevision")||aliReviewFor(now))&&
           alipanStatusKeys(now,["available","connected","folder","authorized","officialAlipanReadRevision"]))return now;
      } catch { /* A failed status read does not establish disconnection. */ }
    };
    // A folder can move without changing its ID. Never combine the old
    // breadcrumb with a new namespace version accepted by the import CAS.
    const pinSingleImport=provider==="baidu"||open115||openAli;
    const importChildPin=(dir,child)=>pinSingleImport?{
      parent:dir.current.id,name:child.name,revision:child.revision,
      version:dir.version,generation:dir.generation,profile:dir.mountedMedia
    }:null;
    const validImportTarget=(response,dir,id,from)=>{
      const row=dir?.current;
      if(response.status!==200||response.redirected||row?.id!==id||!Array.isArray(dir.children)||
         typeof row.name!=="string"||!row.name||typeof row.parent!=="string"||
         ![row.revision,dir.version,dir.generation].every(v=>Number.isSafeInteger(v)&&v>0))return false;
      // Root omits the profile. The first child establishes whether this
      // library reports a mounted profile; deeper levels must agree.
      if(id==="root")return !from&&row.parent===""&&!Object.hasOwn(dir,"mountedMedia");
      return !!from&&row.parent===from.parent&&row.name===from.name&&row.revision===from.revision&&
        dir.version===from.version&&dir.generation===from.generation&&
        (!Object.hasOwn(dir,"mountedMedia")||dir.mountedMedia==="mounted-media-v1")&&
        (from.parent==="root"||dir.mountedMedia===from.profile);
    };
    const baiduImportListing=(response,dir,folder,review)=>{
      const localObservation=response.headers?.get?.("X-Happy-Folder-Observation");
      if(response.redirected!==false||response.url!==window.location.origin+"/api/files/folders?parent="+folder||
         typeof localObservation!=="string"||!/^[a-f0-9]{64}$/.test(localObservation)||
         (review.localObservation&&(review.localObservation!==localObservation||
          review.version!==dir.version||review.generation!==dir.generation)))return null;
      return {...review,localObservation,version:dir.version,generation:dir.generation};
    };
    const renderSingleImport = async (folder, lineage, file, listed, remoteFolder, from=null, verifySource=null) => {
      if (!/^(root|d-[a-f0-9]{32})$/.test(folder) || listed !== pageGeneration) return;
      const generation = ++importLoad;
      if(baiduImports)pendingBaiduSingle=generation;
      importPanel.replaceChildren();
      add(importPanel, "p", t("checking"));
      const source115=open115?{folder:remoteFolder,readRevision:verifySource.readRevision,selected:file}:null;
      let rsp,dir;
      try{
        rsp=openAli?await req(provider,"import-target",{review:verifySource.review,selected:file,parent:folder}):
          open115?await req(provider,"import-target",{source:source115,parent:folder}):
          await fetch("/api/files/folders?parent=" + folder,{...base,headers:{"X-Happy-Session":stamp}});
        if(generation!==importLoad||listed!==pageGeneration)return;
        importPanel.replaceChildren();
        if(!rsp.ok){add(importPanel,"p",t("importUnavailable"));return;}
        dir=await rsp.json();
      }catch(error){
        if(openAli){
          if(generation!==importLoad||listed!==pageGeneration)return;
          importPanel.replaceChildren();
          if(error?.aliReviewChanged){
            clearCurrentView();
            report(t("alipanOpenReadRefused"));
            await paint();
          }else add(importPanel,"p",t("importUnavailable"));
          return;
        }
        if(!open115)throw error;
        if(generation===importLoad)return retire115(listed,remoteFolder,error,"importUnavailable");
        return;
      }
      if (generation !== importLoad || listed !== pageGeneration) return;
      if(pinSingleImport&&!validImportTarget(rsp,dir,folder,from)){
        add(importPanel,"p",t("importUnavailable"));
        return;
      }
      if(baiduImports){
        verifySource=baiduImportListing(rsp,dir,folder,verifySource);
        if(!verifySource){
          add(importPanel,"p",t("importUnavailable"));
          return;
        }
      }
      if(open115||openAli){
        if(rsp.redirected!==false||rsp.url!==window.location.origin+"/api/cloud-storage/"+provider+"/import-target"||
            ![dir.library,dir.target].every(x=>typeof x==="string"&&/^[a-f0-9]{64}$/.test(x))||
            (verifySource.library&&verifySource.library!==dir.library)){
          add(importPanel,"p",t("importUnavailable"));
          return;
        }
        verifySource={...verifySource,library:dir.library};
      }
      if (dir.current?.id !== folder || !Array.isArray(dir.children) ||
          ![dir.current.revision,dir.version,dir.generation].every(Number.isSafeInteger)) throw Error();
      const folderPath = [...lineage, dir.current.name ?? folder];
      add(importPanel,"h3",t("importTitle"));
      add(importPanel,"p",file.name + " → " + folderPath.join(" / "));
      add(importPanel,"p",t("importNoOverwrite"));
      const choices = add(importPanel,"div");
      choices.className="actions";
      const currentChoice=()=>!pinSingleImport||(generation===importLoad&&listed===pageGeneration&&choices.isConnected);
      if (folder !== "root") button(choices,t("rootCompare"),()=>currentChoice()&&renderSingleImport("root",[],file,listed,remoteFolder,null,verifySource));
      for (const child of dir.children) button(choices,child.name,()=>currentChoice()&&
        renderSingleImport(child.id,folderPath,file,listed,remoteFolder,importChildPin(dir,child),verifySource));
      button(choices,t("cancelFill"),()=>{if(!currentChoice())return;importLoad++;importPanel.replaceChildren()});
      let submitted=false;
      const confirm = button(choices,t("importConfirm"),async()=>{
        if (generation !== importLoad || listed !== pageGeneration) return;
        let receipt,save,save115,copy;
        if(baiduImports){
          if(submitted||!confirm.isConnected)return;
          submitted=true;
          // A listed entry is not an authorization to import it under a new lease.
          // A delayed check belongs only to the picker that issued it.
          const live=()=>currentChoice()&&confirm.isConnected&&pendingBaiduSingle===generation;
          if(!verifySource||!live()||!await verifySource.check(live)||!live())return;
          pendingBaiduSingle=null;
          save=add(baiduImports,"section");
          save.setAttribute("role","status");
          add(save,"p",file.name+" → "+folderPath.join(" / "));
          receipt=add(save,"p",t("checking"));
        }
        if(open115){
          if(submitted||!confirm.isConnected)return;
          submitted=true;
          save115=add(receipt115,"section");
          save115.setAttribute("role","status");
          add(save115,"p",file.name+" → "+folderPath.join(" / "));
          receipt=add(save115,"p",t("checking"));
        }
        if(openAli){
          if(submitted||!confirm.isConnected)return;
          submitted=true;
          if(aliCopies.length>=16){
            const i=aliCopies.findIndex(x=>x.state==="stored");
            if(i<0){
              choices.replaceChildren();
              add(importPanel,"p",t("importUnavailable"));
              return;
            }
            aliCopies.splice(i,1)[0].panel.remove();
          }
          const panel=add(aliImports,"section");
          panel.setAttribute("role","status");
          add(panel,"p",file.name+" → "+folderPath.join(" / "));
          copy={turn:generation,panel,notice:add(panel,"p")};
          setAliCopy(copy,"pending",t("importPending"));
          aliCopies.push(copy);
        }
        if(save||copy)importPanel.replaceChildren();
        else{
          choices.replaceChildren();
          add(importPanel,"p",t(provider==="alipan-reference"?"importPending":"checking"));
        }
        const destination={parent:folder,name:file.name,parentRevision:dir.current.revision,version:dir.version,generation:dir.generation};
        try {
          const response = await req(provider,save||copy||open115?"import-reviewed":"import",{
            ...(save||copy?{review:verifySource.review}:{}),
            ...(save?{localObservation:verifySource.localObservation}:{}),
            ...(copy?{target:dir.target}:{}),
            ...(open115?{source:source115,target:dir.target}:{selected:file}),
            destination,
            confirm:true,
          });
          if(save&&(response.status!==201||response.redirected!==false||
             response.url!==window.location.origin+"/api/cloud-storage/baidu/import-reviewed"))throw Error();
          if(open115&&(response.status!==201||response.redirected!==false||
             response.url!==window.location.origin+"/api/cloud-storage/115-open/import-reviewed"))throw Error();
          // A successful fetch is not necessarily this import's creation receipt.
          if(openAli&&(response.status!==201||response.redirected!==false||
             response.url!==window.location.origin+"/api/cloud-storage/alipan-open/import-reviewed"))throw Error();
          const item=await response.json();
          if (item.name!==file.name || item.bytes!==file.bytes || !/^[a-f0-9]{64}$/.test(item.sha256)) throw Error();
          if(save){
            if(!save.isConnected)return;
            if(item.localObservation!==verifySource.localObservation||Object.keys(item).length!==7||typeof item.id!=="string"||!/^f-[0-9a-f]{32}$/.test(item.id)||item.revision!==1||
               item.trashed!==false||typeof item.sha256!=="string")throw Error();
            receipt.textContent=t("importSuccess");
            add(save,"p","ID "+item.id);
            add(save,"p","SHA-256 "+item.sha256);
            return;
          }
          if(open115){
            if(!save115.isConnected)return;
            if(item.target!==dir.target||Object.keys(item).length!==7||typeof item.id!=="string"||!/^f-[0-9a-f]{32}$/.test(item.id)||
               item.revision!==1||item.trashed!==false||typeof item.sha256!=="string")throw Error();
            receipt.textContent=t("importSuccess");
            add(save115,"p","ID "+item.id);
            add(save115,"p","SHA-256 "+item.sha256);
            // Keep the last sixteen successes in receipt order. An older request
            // can finish last; don't evict it or any unconfirmed request.
            completed115.push(save115);
            if(completed115.length>16)completed115.shift().remove();
            if(generation===importLoad&&listed===pageGeneration)importPanel.replaceChildren();
            return;
          }
          if(copy){
            if(!copy.panel.isConnected||copy.state!=="pending")return;
            if(item.target!==dir.target||Object.keys(item).length!==7||typeof item.id!=="string"||!/^f-[0-9a-f]{32}$/.test(item.id)||
               item.revision!==1||item.trashed!==false||typeof item.sha256!=="string")throw Error();
            setAliCopy(copy,"stored",t("importSuccess")+" "+folderPath.join(" / ")+" / "+item.name);
            add(copy.panel,"p","ID "+item.id);
            add(copy.panel,"p","SHA-256 "+item.sha256);
            return;
          }
          if (generation !== importLoad || listed !== pageGeneration) return;
          importPanel.replaceChildren();
          const success=t("importSuccess") + " " + folderPath.join(" / ") + " / " + item.name;
          add(importPanel,"p",success);
          add(importPanel,"p","SHA-256 " + item.sha256);
        } catch (error) {
          if(save){
            if(!save.isConnected)return;
            receipt.textContent=t(error?.changedBaiduImport?"baiduManualImportChanged":"importCheck");
            if(error?.status!==410)return;
          }
          if(copy){
            if(!copy.panel.isConnected||copy.state!=="pending")return;
            if(error?.aliReviewChanged){
              copy.panel.remove();
              aliCopies.splice(aliCopies.indexOf(copy),1);
              if(generation===importLoad&&listed===pageGeneration){
                clearCurrentView();
                report(t("alipanOpenReadRefused"));
                await paint();
              }
              return;
            }
            setAliCopy(copy,"unconfirmed",t("importCheck"));
            inspectAliCopy(copy,{review:verifySource.review,selected:file,target:dir.target,destination});
          }
          const notice115=error?.changed115Import?"official115ReviewChanged":"importCheck";
          if(open115&&receipt.isConnected){
            receipt.textContent=t(notice115);
            if(!error?.changed115Import&&save115.isConnected&&receiptScope115?.revision===source115.readRevision)
              inspect115Import(save115,{source:source115,target:dir.target,destination});
          }
          if (generation !== importLoad || listed !== pageGeneration) return;
          if(open115)return retire115(listed,remoteFolder,error,notice115);
          if (provider === "baidu" && error?.status === 410) {
            // Refresh Happy's status only. A fresh grant requires explicit consent.
            await paint();
            if (pageGeneration === listed + 1 && importLoad === generation + 1)
              report(t("baiduManualImportExpired"));
            return;
          }
          if(!copy){
            importPanel.replaceChildren();
            add(importPanel,"p",t("importCheck"));
          }
          if(openAli&&error?.alipanReadRefused){
            // A lost acknowledgement is not proof of a failed local save. Never retry.
            const now=await readAlipanGrant(remoteFolder);
            if(!now||generation!==importLoad||listed!==pageGeneration)return;
            await paint(null,now);
            if(pageGeneration===listed+1&&importLoad===generation+1){
              report(t("alipanOpenReconnect"));
            }
          }
        }
      });
      confirm.dataset.action=provider+"-import-confirm";
    };
    // An unsent Baidu batch belongs to the exact file selection it previewed.
    // Once sent, preserve its receipt even if the user selects the next files.
    let pendingBaiduBatch=null;
    const renderCloudBatch = async (folder, lineage, selected, listed, from=null, source=null) => {
      if (!/^(root|d-[a-f0-9]{32})$/.test(folder) || listed !== pageGeneration) return;
      const generation = ++importLoad;
      if(provider==="baidu")pendingBaiduBatch=generation;
      const current = () => generation === importLoad && listed === pageGeneration;
      const reviewing = panel => current() && panel.isConnected && (provider!=="baidu" || pendingBaiduBatch===generation);
      const cancel = panel => {
        if(!reviewing(panel))return;
        importLoad++;
        importPanel.replaceChildren();
      };
      importPanel.replaceChildren();
      add(importPanel,"p",t("checking"));
      const res = await fetch("/api/files/folders?parent="+folder,{...base,headers:{"X-Happy-Session":stamp}});
      if (!current()) return;
      importPanel.replaceChildren();
      if (!res.ok) { add(importPanel,"p",t("importUnavailable")); return; }
      const dir=await res.json();
      if (!current()) return;
      if(baiduImports){
        source=validImportTarget(res,dir,folder,from)&&baiduImportListing(res,dir,folder,source);
        if(!source){
          add(importPanel,"p",t("importUnavailable"));
          return;
        }
      }
      const original=baiduImports?{review:source.review,localObservation:source.localObservation}:{};
      if (dir.current?.id!==folder || !Array.isArray(dir.children) ||
          ![dir.current.revision,dir.version,dir.generation].every(Number.isSafeInteger)) throw Error();
      const folderPath=[...lineage,dir.current.name || folder];
      const destination={parent:folder,parentRevision:dir.current.revision,version:dir.version,generation:dir.generation};
      add(importPanel,"h3",t("batchTitle"));
      add(importPanel,"p",folderPath.join(" / "));
      const choices=add(importPanel,"div");
      choices.className="actions";
      if(folder!=="root")button(choices,t("rootCompare"),()=>reviewing(choices)&&renderCloudBatch("root",[],selected,listed,null,source));
      for(const child of dir.children) button(choices,child.name,()=>reviewing(choices)&&renderCloudBatch(child.id,folderPath,selected,listed,importChildPin(dir,child),source));
      // Validate the entire reply before painting even one stored row.
      // A check-destination or not-run ends the writable suffix; existing
      // names are skipped independently, including after a partial failure.
      const baiduRows=async(reply,review)=>{
        const action=review?"commit":"preview";
        if(reply.status!==200||reply.redirected!==false||
           reply.url!==window.location.origin+"/api/cloud-storage/baidu/batch/"+action)throw Error();
        const payload=await reply.json();
        if(payload?.destination!==dir.current.name||Object.keys(payload).length!==4||
           payload.localObservation!==original.localObservation||
           typeof payload.selection!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(payload.selection)||
           (review&&payload.selection!==review.selection)||
           !Array.isArray(payload.rows)||payload.rows.length!==selected.length)throw Error();
        let ended=false;
        for(const [i,row] of payload.rows.entries()){
          if(row?.name!==selected[i].name||row.bytes!==selected[i].bytes)throw Error();
          const stored=row.status==="stored";
          if(Object.keys(row).length!==(stored?4:3)||
             (stored&&(typeof row.sha256!=="string"||!/^[0-9a-f]{64}$/.test(row.sha256))))throw Error();
          if(!review){
            if(!["available","exists"].includes(row.status))throw Error();
            continue;
          }
          if((review.rows[i].status==="exists")!==(row.status==="exists"))throw Error();
          if(row.status==="exists")continue;
          if(!["stored","source-unavailable","check-destination","not-run"].includes(row.status)||
             (ended&&row.status!=="not-run"))throw Error();
          if(row.status==="check-destination"||row.status==="not-run")ended=true;
        }
        return payload;
      };
      const table=(payload,title,at=importPanel)=>{
        if (!Array.isArray(payload.rows) || payload.rows.length!==selected.length) throw Error();
        at.replaceChildren();
        add(at,"h3",title);
        add(at,"p",folderPath.join(" / "));
        const ul=add(at,"ul");
        payload.rows.forEach((row,i)=>{
          if (row.name!==selected[i].name || row.bytes!==selected[i].bytes || !["available","exists","stored","source-unavailable","source-conflict","check-destination","not-run"].includes(row.status)) throw Error();
          const item=add(ul,"li",row.name+" · "+t("batch-"+row.status)+(row.sha256 ? " · SHA-256 "+row.sha256 : ""));
          item.dataset.batchStatus=row.status;
        });
      };
      button(choices,t("cancelFill"),()=>cancel(choices));
      let previewing=false;
      button(choices,t("batchPreview"),async()=>{
        if (!reviewing(choices)||previewing)return;
        previewing=!!baiduImports;
        let preview;
        try{
          const response=await req(provider,"batch/preview",{selected,destination,confirm:false,...original});
          preview=baiduImports?await baiduRows(response,null):await response.json();
        }catch(error){
          if(!baiduImports)throw error;
          if(reviewing(choices)){
            importPanel.replaceChildren();
            add(importPanel,"p",t(error?.changedBaiduImport?"baiduManualImportChanged":"importUnavailable"));
          }
          return;
        }
        if(!reviewing(choices))return;
        table(preview,t("batchPreview"));
        add(importPanel,"p",t("batchBoundary"));
        const controls=add(importPanel,"div");
        controls.className="actions";
        if(preview.rows.some(r=>r.status==="available")){
          button(controls,t("batchCommit"),async()=>{
            if (!reviewing(controls))return;
            if(baiduImports){
              pendingBaiduBatch=null;
              importPanel.replaceChildren();
              const held=[...baiduImports.querySelectorAll("[data-baidu-batch-receipt]")];
              if(held.length>=16){
                const oldest=held.find(x=>x.dataset.baiduBatchReceipt==="settled");
                if(!oldest){add(importPanel,"p",t("baiduBatchReceiptsFull"));return;}
                oldest.remove();
              }
              // A later choice may reuse the picker. Only the original
              // receipt section can receive this answer, until disconnect.
              const save=add(baiduImports,"section");
              save.dataset.baiduBatchReceipt="pending";
              save.setAttribute("role","status");
              add(save,"h3",t("batchReceipt"));
              add(save,"p",folderPath.join(" / "));
              const pending=add(save,"ul");
              for(const file of selected)add(pending,"li",file.name);
              const notice=add(save,"p",t("checking"));
              try{
                const reply=await req(provider,"batch/commit",{selected,destination,confirm:true,...original,selection:preview.selection});
                const result=await baiduRows(reply,preview);
                if(!save.isConnected)return;
                table(result,t("batchReceipt"),save);
                save.dataset.baiduBatchReceipt=result.rows.some(row=>row.status==="check-destination")?"unconfirmed":"settled";
              }catch(error){
                if(!save.isConnected)return;
                save.dataset.baiduBatchReceipt=error?.changedBaiduImport?"settled":"unconfirmed";
                notice.textContent=t(error?.changedBaiduImport?"baiduManualImportChanged":"importCheck");
              }
              return;
            }
            controls.replaceChildren();
            add(importPanel,"p",t("checking"));
            try{
              const review=provider==="google"||provider==="dropbox";
              const approval=review ? {selection:preview.selection} : {};
              if(review && !/^[A-Za-z0-9_-]{43}$/.test(approval.selection))throw Error();
              const result=await(await req(provider,"batch/commit",{selected,destination,confirm:true,...approval})).json();
              if (current()) table(result,t(provider==="google"?"googleBatchReceipt":"batchReceipt"));
            }catch{if(current()) {importPanel.replaceChildren();add(importPanel,"p",t("importCheck"));}}
          });
        }
        button(controls,t("cancelFill"),()=>cancel(controls));
      });
    };
    let setupRequest = 0, baiduConsentNotice = "";
    const dispatchedBaiduReviews=new Set();
    let displayedBaiduUpload=null, displayedColdPair=null, reloadBaiduActions=null;
    const coldPairScope=s=>s?.available===true&&s.directory===true&&s.connected===false&&
      !s.authorized&&!s.awaiting&&!s.baiduDirectoryGrant&&!s.baiduDirectoryReview&&!s.baiduUpload&&
      typeof s.folder==="string"&&s.folder.startsWith("/")&&
      (s.baiduScheduleUpload===undefined||typeof s.baiduScheduleUpload==="boolean")?
      {folder:s.folder,enabled:s.baiduScheduleUpload===true}:null;
    const localPair=setupArea?add(setupArea,"div"):null;
    let pendingLocalStop=false, localStops=0, localPairEpoch=0;
    const readLocalPair=async ticket=>{
      if(pendingLocalStop)return;
      const epoch=localPairEpoch;
      const current=()=>ticket===setupRequest&&epoch===localPairEpoch&&localPair.isConnected;
      try{
        const view=await(await req(provider,"pair-schedule/local-status")).json();
        if(!current())return;
        if(view.running===false&&!view.state)return;
        if(typeof view.running!=="boolean"||typeof view.state!=="string"||
           ![view.totalUploaded,view.totalImported].every(x=>Number.isSafeInteger(x)&&x>=0)||
           (view.running&&(typeof view.job!=="string"||!/^[0-9a-f]{64}$/.test(view.job))))throw Error();
        const summary=add(localPair,"p",t("baiduPairSchedule")+" · "+t("baiduSchedule-"+view.state)+" · "+
          t("alipanPairTotals").replace("{up}",view.totalUploaded).replace("{down}",view.totalImported));
        summary.dataset.baiduLocalPairState=view.state;
        summary.setAttribute("role","status");
        if(!view.running)return;
        const stop=button(localPair,t("baiduPairScheduleStop"),async()=>{
          if(!current()||!stop.isConnected||pendingLocalStop)return;
          pendingLocalStop=true;
          localStops++;
          stop.remove();
          summary.textContent=t("checking");
          let drained=false;
          try{
            const result=await(await req(provider,"pair-schedule/local-stop",{job:view.job})).json();
            drained=result.stopped===true;
          }catch{ /* No automatic retry: the original worker may have drained. */ }
          finally{pendingLocalStop=false;}
          if(!current()||!summary.isConnected)return;
          summary.dataset.baiduLocalPairState=drained?"drained":"unconfirmed";
          summary.textContent=t(drained?"baiduLocalPairDrained":"baiduLocalPairUnconfirmed");
        });
        stop.dataset.baiduLocalPairStop="";
      }catch{
        if(current())add(localPair,"p",t("baiduLocalPairUnconfirmed"));
      }
    };
    let baiduModeControl=null, baiduModeApplying=false;
    const paintBaiduSetup = async (explicit=false) => {
      // The local stop owns this receipt until its response settles. A
      // manual recheck must not retire it or present a second stop.
      if (!setup || baiduModeApplying || (explicit&&pendingLocalStop)) return;
      const ticket = ++setupRequest;
      localPair.replaceChildren();
      baiduModeControl?.remove();
      baiduModeControl=null;
      reloadBaiduActions?.remove();
      reloadBaiduActions=null;
      setup.textContent = t("checking");
      delete setup.dataset.mode;
      try {
        const health = await (await req(provider, "setup/status")).json();
        if (ticket !== setupRequest) return;
        const label = new Map([
          ["not-configured", "baiduSetupHostRequired"],
          ["managed-read-only", "baiduSetupReadOnly"],
          ["managed-manual-upload", "baiduSetupManualUpload"],
          ["managed-sync", "baiduSetupSync"],
          ["mode-change-unconfirmed", "baiduModeDurabilityUnknown"],
        ]).get(health.mode);
        if (!label || typeof health.settingsEditable !== "boolean") throw Error();
        setup.dataset.mode = health.mode;
        setup.textContent = t(label) + (health.writeCustody === "blocked" ? " " + t("baiduSetupCustodyBlocked") : "");
        if (explicit&&health.settingsEditable&&health.consent==="connected"&&health.writeCustody==="ready"&&
            ["managed-sync","managed-manual-upload"].includes(health.mode)) {
          const view=pageGeneration;
          const original=health.mode==="managed-sync"?"timed":"manual";
          const mode=original==="timed"?"manual":"timed";
          const turn=()=>ticket===setupRequest&&view===pageGeneration&&setup.isConnected;
          baiduModeControl=add(setupArea,"div","");
          const panel=baiduModeControl;
          const review=button(panel,t(mode==="manual"?"baiduModeToManual":"baiduModeToTimed"),async()=>{
            if(!turn()||!review.isConnected||baiduModeApplying)return;
            review.disabled=true;
            let revision, folder;
            try{
              const response=await req(provider,"status");
              const current=await response.json();
              if(!turn()||!review.isConnected||response.redirected||response.status!==200||
                 current.baiduScheduleUpload!==(original==="timed"))throw Error();
              revision=disconnectRevision(current);
              if(!revision||typeof current.folder!=="string"||!current.folder||current.folder.length>512)throw Error();
              folder=current.folder;
            }catch{if(turn()&&review.isConnected)report(t("baiduModeUnknown"));return;}
            panel.replaceChildren();
            add(panel,"p",t("baiduModeReview"));
            add(panel,"p",t("folder")+folder);
            const confirm=button(panel,t("baiduModeConfirm"),async()=>{
              if(!turn()||!confirm.isConnected||baiduModeApplying)return;
              baiduModeApplying=true;
              panel.replaceChildren();
              clearCurrentView();
              scheduleView({});
              let saved=false;
              try{
                const response=await req(provider,"setup/mode",{revision,expected:original,mode});
                const body=await response.json();
                saved=!response.redirected&&response.status===200&&body.state==="mode_saved"&&body.mode===mode;
              }catch{/* Never resend a changed capability. */}
              finally{baiduModeApplying=false;}
              if(!panel.isConnected)return;
              await paint();
              report(t(saved?"baiduModeSaved":"baiduModeUnknown"));
            });
            confirm.dataset.baiduModeConfirm="";
            button(panel,t("cancelFill"),()=>{if(turn()&&!baiduModeApplying)void paintBaiduSetup(true);});
          });
          review.dataset.baiduModeReview="";
        }
        // A local custody check never grants write access or replaces an
        // outstanding review. Only an explicit reload reads fresh controls.
        const known=["ready","blocked"].includes(health.writeCustody);
        const ready=health.writeCustody==="ready";
        const connectedChange=displayedBaiduUpload!==null&&health.consent==="connected"&&
          ["managed-sync","managed-manual-upload"].includes(health.mode)&&displayedBaiduUpload!==ready;
        let cold=null;
        if(explicit&&known&&displayedColdPair&&health.directory===true&&health.mode==="managed-sync"&&
           health.consent==="required"&&displayedColdPair.enabled!==ready){
          // Custody has no folder identifier. Only offer a cold reload if
          // the current owner still sees the same unconnected directory.
          const previous=displayedColdPair;
          const response=await req(provider,"status");
          const scope=coldPairScope(await response.json());
          if(ticket!==setupRequest||previous!==displayedColdPair)return;
          if(!response.redirected&&response.status===200&&scope?.folder===previous.folder&&scope.enabled===ready)
            cold={ticket,previous};
        }
        if(explicit&&known&&(connectedChange||cold)){
          const reload=button(setupArea,t("baiduSetupReload"),async()=>{
            if(ticket!==setupRequest||!reload.isConnected||pendingLocalStop)return;
            await paint(cold);
          });
          reload.dataset.baiduSetupReload="";
          reloadBaiduActions=reload;
        }
        if(health.mode==="managed-sync"&&health.directory===true&&health.writeCustody==="blocked")
          await readLocalPair(ticket);
      } catch {
        if (ticket === setupRequest) setup.textContent = t("baiduSetupUnavailable");
      }
    };
    let retryFirstStatus=false, refreshingFirstStatus=false;
    if (setupArea)
      button(setupArea,t("baiduSetupRefresh"),async()=>{
        if(pendingLocalStop||refreshingFirstStatus)return;
        if(!retryFirstStatus||pageGeneration!==0)return paintBaiduSetup(true);
        // There is no prior page to replace. Recover the missing local
        // snapshot, not a consent, transfer or schedule request.
        refreshingFirstStatus=true;
        retryFirstStatus=false;
        try{await paint();}
        finally{refreshingFirstStatus=false;}
      }).dataset.baiduSetupRefresh="";
    const clearCurrentView=()=>{
      actions.replaceChildren();
      alipanLocation?.replaceChildren();
      baiduImports?.replaceChildren();
      deviceReceipts?.replaceChildren();
      if(openAli)retireAliCopies();
      rows.replaceChildren();
      exportPanel.replaceChildren();
      pageGeneration++;
      importLoad++;
      importPanel.replaceChildren();
      folderLoad++;
      fill.replaceChildren();
    };
    // A detached page must not cancel a later QR attempt or disconnect the
    // account another tab connected. After dispatch, only read local status.
    const reconcile115=async (request,scan=null)=>{
      official115Device=null;
      clearCurrentView();
      scheduleView({});
      const turn=pageGeneration;
      const check=async challenge=>{
        if(turn!==pageGeneration)return;
        context.textContent=t("checking");
        let now;
        try{
          const r=await req(provider,"status");
          if(r.status!==200||r.redirected!==false||r.url!==window.location.origin+"/api/cloud-storage/115-open/status")throw Error();
          const value=await r.json();
          if(scan){
            if(callback115Status(value,scan.folder,true)&&(!value.connected||value.official115ReadRevision))now=value;
          }else if(callback115Status(value,value?.folder,value?.official115Device===true))now=value;
        }catch{ /* A missing reply is not evidence of disconnection. */ }
        if(turn!==pageGeneration)return;
        if(now){
          // Only an acknowledged Begin may show a QR. A recovery read cannot
          // identify a pending challenge, so it never restarts device polling.
          if(challenge&&now.awaiting)official115Device=challenge;
          await paint(null,now);
          if(pageGeneration===turn+1){
            const notice=now.connected?"official115Connected":now.awaiting?"official115PendingClose":
              scan?.expired?"official115DeviceExpired":"disconnected";
            report(official115Device||(scan&&now.connected)?"":t(notice).replace("{name}",label));
          }
          return;
        }
        context.textContent=t("official115CloseUnknown");
        report(context.textContent);
        const retry=button(actions,t("official115CallbackRecheck"),async()=>{
          if(turn!==pageGeneration||!retry.isConnected)return;
          retry.remove();
          await check();
        });
      };
      report(t("checking"));
      if(request){
        try{await req(provider,"disconnect",request);}catch{ /* No automatic retry. */ }
      }
      await check(scan?.challenge);
    };
    const close115=request=>reconcile115(request);
    const scanReply115=async(action,payload)=>{
      const r=await req(provider,action,payload);
      if(r.status!==200||r.redirected!==false||r.url!==window.location.origin+"/api/cloud-storage/115-open/"+action)throw Error();
      return r.json();
    };
    function offerOfficialDeviceSetup(paintID, repaint, alipan=false) {
      const path="/api/cloud-storage/"+(alipan?"alipan-open":"115-open")+"/";
      const key=alipan?"officialAlipanSetup":"official115Setup";
      const current=()=>paintID===paintRequest&&actions.isConnected&&!document.hidden;
      const exact=(response,route)=>response.status===200&&!response.redirected&&
        response.url===window.location.origin+path+route;
      const open=button(actions,t(key+"Open"),async()=>{
        if(!current()||!open.isConnected)return;
        try{
          const response=await req(provider,"setup/status");
          const saved=await response.json();
          if(!current()||!open.isConnected)return;
          if(!exact(response,"setup/status")||saved?.editable!==true||typeof saved.configured!=="boolean"||
             !/^[-_A-Za-z0-9]{43}$/.test(saved.revision||""))throw Error();
          open.remove();
          const panel=add(actions,"div");
          const fields=add(panel,"div");
          const field=(name,initial,limit)=>{
            const label=add(fields,"label",t(key+name));
            const input=add(label,"input");
            input.type="text";input.required=true;input.maxLength=limit;
            input.autocomplete="off";input.spellcheck=false;input.setAttribute("dir","ltr");
            input.value=typeof initial==="string"?initial:"";
            input.dataset[key+name]="";
            return input;
          };
          const app=field("App",saved.appId,192);
          const account=alipan?field("Account",saved.account,192):null;
          const drive=alipan?field("Drive",saved.drive,192):null;
          const folder=field("Folder",saved.folder,alipan?192:20), origin=field("Origin",saved.downloadOrigin,261);
          add(fields,"p",t(key+"Hint"));
          const review=button(fields,t(key+"Review"),()=>{
            if(!current()||!review.isConnected)return;
            const next={revision:saved.revision,appId:app.value.trim(),folder:folder.value.trim(),downloadOrigin:origin.value.trim()};
            const id=/^[A-Za-z0-9_-]{1,192}$/;
            if(alipan){next.account=account.value.trim();next.drive=drive.value.trim();}
            const validFolder=alipan?id.test(next.folder)&&next.folder.toLowerCase()!=="root":/^[1-9][0-9]{0,19}$/.test(next.folder);
            if(!id.test(next.appId)||!validFolder||(alipan&&!(id.test(next.account)&&id.test(next.drive)))||
               !/^https:\/\/[a-z0-9.-]+$/.test(next.downloadOrigin)){
              report(t(key+"Invalid"));return;
            }
            fields.remove();
            const details=add(panel,"dl");
            const rows=[["App",next.appId]];
            if(alipan)rows.push(["Account",next.account],["Drive",next.drive]);
            rows.push(["Folder",next.folder],["Origin",next.downloadOrigin]);
            for(const [name,value] of rows){
              add(details,"dt",t(key+name));
              add(details,"dd",value).setAttribute("dir","ltr");
            }
            let sent=false;
            const confirm=button(panel,t(key+"Confirm"),async()=>{
              if(sent||!current()||!confirm.isConnected)return;
              sent=true;
              try{
                const ack=await req(provider,"setup/device",next);
                const result=await ack.json();
                if(!current()||!confirm.isConnected)return;
                if(!exact(ack,"setup/device")||result?.configured!==true)throw Error();
                await repaint();
              }catch{
                if(current()&&confirm.isConnected){
                  confirm.remove();
                  report(t(key+"Unconfirmed"));
                }
              }
            });
            confirm.dataset[key+"Confirm"]="";
          });
          review.dataset[key+"Review"]="";
          button(panel,t("cancelFill"),()=>{if(current())void repaint();});
        }catch{if(current())report(t(key+"Unconfirmed"));}
      });
      open.dataset[key+"Open"]="";
    }
    function offerBaiduContainerEnrollment(paintID, repaint, canSync) {
      const alive=()=>paintID===paintRequest&&actions.isConnected;
      let pending=false;
      const call=async(action)=>{
        const path="/api/cloud-storage/baidu/setup/container/"+action;
        const res=await fetch(path,{...base,method:"POST",headers:{"X-Happy-Session":stamp}});
        if(res.redirected||res.url!==window.location.origin+path)throw Error();
        return res;
      };
      const choices=[];
      const show=(sync)=>{
        const prefix=sync?"sync/":"";
        const open=button(actions,t(sync?"baiduContainerPrepareSync":"baiduContainerPrepare"),async()=>{
          if(!alive()||pending||document.hidden)return;
          pending=true;
          try{
            const ack=await call(prefix+"prepare");
            if(!alive()||!open.isConnected)return;
            if(ack.status===409){
              report(t("baiduContainerPending"));
              if(!actions.querySelector("[data-baidu-container-reset]")){
                const reset=button(actions,t("baiduContainerCancel"),async()=>{
                  if(!alive()||pending||document.hidden)return;
                  pending=true;
                  try{
                    const result=await call("cancel");
                    if(alive()&&result.status===204)await repaint();
                    else if(alive())report(t("baiduContainerNeedsCheck"));
                  }catch{if(alive())report(t("baiduContainerNeedsCheck"));}
                  finally{pending=false;}
                });
                reset.dataset.baiduContainerReset="";
              }
              return;
            }
            if(ack.status!==200)throw Error();
            const prep=await ack.json();
            if(!alive()||!open.isConnected)return;
            if(!prep||Object.keys(prep).length!==1||typeof prep.ticket!=="string"||!/^[-_a-zA-Z0-9]{43}$/.test(prep.ticket))throw Error();
            for(const choice of choices)choice.remove();
            const panel=add(actions,"div");
            panel.dataset.baiduContainerEnrollment="";
            const note=add(panel,"p",t(sync?"baiduContainerSyncHostInstruction":"baiduContainerHostInstruction"));
            note.setAttribute("role","status");
            const key=add(panel,"code",prep.ticket);
            key.dataset.baiduContainerTicket="";
            key.setAttribute("dir","ltr");
            const current=()=>alive()&&panel.isConnected;
            const forget=()=>key.remove();
            const cancel=button(panel,t("baiduContainerCancel"),async()=>{
              if(!current()||pending||document.hidden)return;
              pending=true;
              try{
                const result=await call("cancel");
                if(!current())return;
                if(result.status!==204)throw Error();
                forget();await repaint();
              }catch{if(current()){forget();report(t("baiduContainerNeedsCheck"));}}
              finally{pending=false;}
            });
            const confirm=button(panel,t("baiduContainerConfirm"),async()=>{
              if(!current()||pending||document.hidden)return;
              pending=true; cancel.disabled=true;
              try{
                const result=await call(prefix+"confirm");
                if(!current())return;
                if(result.status===412){
                  note.textContent=t("baiduContainerNoStaged");
                  return;
                }
                const ack=result.status===200?await result.json():null;
                if(!current())return;
                if(!ack||Object.keys(ack).length!==1||ack.configured!==true)throw Error();
                forget();await repaint();
              }catch{if(current()){forget();confirm.remove();report(t("baiduContainerNeedsCheck"));}}
              finally{pending=false;if(cancel.isConnected)cancel.disabled=false;}
            });
            cancel.dataset.baiduContainerCancel="";
            confirm.dataset.baiduContainerConfirm="";
            window.setTimeout(()=>{if(current()){forget();note.textContent=t("baiduContainerCodeExpired");}},120000);
            confirm.focus({preventScroll:true});
          }catch{if(alive())report(t("baiduContainerNeedsCheck"));}
          finally{pending=false;}
        });
        if(sync)open.dataset.baiduContainerPrepareSync="";
        else open.dataset.baiduContainerPrepare="";
        choices.push(open);
      };
      show(false);
      if(canSync)show(true);
    }
    let baiduDisconnect=null;
    const disconnectRevision=s=>s?.connected===true&&s.authorized===true&&!s.awaiting&&
      typeof s.baiduDisconnectRevision==="string"&&/^[0-9a-f]{64}$/.test(s.baiduDisconnectRevision)?
      s.baiduDisconnectRevision:null;
    const paint = async (cold=null,disconnectedStatus=null) => {
      if(baiduDisconnect?.pending)return;
      const paintID = ali || setup ? ++paintRequest : 0;
      if (setup&&!cold) void paintBaiduSetup();
      try {
        const response=disconnectedStatus?null:await req(provider,"status");
        const s=disconnectedStatus||await response.json();
        if (paintID!==paintRequest) return;
        const installedBaiduReadonly=provider==="baidu"&&s?.baiduManagedReadonly===true;
        const installedBaiduSync=provider==="baidu"&&s?.baiduManagedSync===true;
        const installedBaidu=installedBaiduReadonly||installedBaiduSync;
        if(provider==="baidu"&&s&&((Object.hasOwn(s,"baiduManagedReadonly")&&!installedBaiduReadonly)||
           (Object.hasOwn(s,"baiduManagedSync")&&!installedBaiduSync)||installedBaiduReadonly&&installedBaiduSync))throw Error();
        const sameBaiduSetup=current=>!installedBaidu||
          (current?.baiduManagedReadonly===true)===installedBaiduReadonly&&(current?.baiduManagedSync===true)===installedBaiduSync;
        if(cold){
          if(cold.ticket!==setupRequest||cold.previous!==displayedColdPair||pendingLocalStop)return;
          if(response.redirected||response.status!==200||coldPairScope(s)?.folder!==cold.previous.folder){
            reloadBaiduActions?.remove();
            report(t("baiduSetupUnavailable"));
            return;
          }
          void paintBaiduSetup();
        }
        if(baiduDisconnect){
          // The owner-authenticated status is the only way to recover. A
          // busy stop can follow revocation; neither the POST nor a custody
          // probe identifies the current connection.
          if(response.redirected||response.status!==200||s?.available!==true||
             (s.directory===true)!==baiduDisconnect.directory||typeof s.connected!=="boolean"||
             typeof s.folder!=="string"||!s.folder||
             (s.connected?(!disconnectRevision(s)||s.directory&&(typeof s.baiduDirectoryGrant!=="string"||
               !/^[A-Za-z0-9_-]{43}$/.test(s.baiduDirectoryGrant))):s.baiduDirectoryGrant||s.authorized||s.baiduDisconnectRevision))throw Error();
          report(baiduDisconnect.acknowledged&&!s.connected&&!s.awaiting?t("disconnected").replace("{name}",label):t(baiduDisconnect.notice));
          baiduDisconnect=null;
        }
        if (ali) {
          window.clearTimeout(alipanExpiryTimer);
          // Refresh only the local status when the proven QR grant ends.
          // No authorization, file access or schedule is started by this timer.
          if (s.connected && Number.isSafeInteger(s.alipanGrantMillis) && s.alipanGrantMillis>0 && s.alipanGrantMillis<=900000) {
            alipanExpiryTimer=window.setTimeout(()=>{
              if (paintID===paintRequest) paint().catch(()=>{});
            },s.alipanGrantMillis+75);
          }
        }
        clearCurrentView();
        context.textContent = s.available ? (s.folder ? t("folder") + s.folder : t("wait")) : t("off");
        const observed115Setup=open115&&s.official115Setup===true&&response?.status===200&&!response.redirected&&
          response.url===window.location.origin+"/api/cloud-storage/115-open/status";
        // reconcile115 passes a previously verified same-origin status after a
        // disconnect. Its exact device shape also allows settings to reappear.
        const offered115=open115&&s.official115Setup===true&&s.connected===false&&!s.awaiting&&
          (observed115Setup||disconnectedStatus&&callback115Status(s,s.folder,true));
        if(provider==="alipan-reference"||openAli||open115||ref115||quark){pane.hidden=!s.available&&!offered115;}
        const observedAlipanSetup=openAli&&s.officialAlipanSetup===true&&response?.status===200&&!response.redirected&&
          response.url===window.location.origin+"/api/cloud-storage/alipan-open/status";
        const offeredAlipan=openAli&&s.officialAlipanSetup===true&&s.connected===false&&!s.awaiting&&
          (observedAlipanSetup||disconnectedStatus&&s.officialAlipanQR===true);
        if(offeredAlipan)pane.hidden=false;
        if(offered115||offeredAlipan)offerOfficialDeviceSetup(paintID,paint,offeredAlipan);
        if(provider==="baidu"){
          reloadBaiduActions?.remove();
          reloadBaiduActions=null;
          displayedBaiduUpload=s.connected===true?s.baiduUpload===true:null;
          displayedColdPair=installedBaiduReadonly?null:coldPairScope(s);
          openBaiduScheduleCheck=null;
          baiduManualFillScope=null;
          if(s.connected)baiduConsentNotice="";
          const scheduleState=installedBaiduReadonly?{}:s;
          scheduleView(scheduleState);uploadScheduleView(scheduleState);pairScheduleView(scheduleState);
        }
        if(quark){scheduleView(s);uploadScheduleView(s);pairScheduleView(s);}
        if(open115){bindReceipts115(s);device115Mode=s.official115Device===true;scheduleView(s);}
        if(openAli)scheduleView(s);
        // Recovery after an expired 115 preview may only refresh local status.
        if((ref115&&!disconnectedStatus)||ali){pairScheduleView(s);uploadScheduleView(s);}
        if (!s.available){
          if(provider==="baidu"&&s.baiduContainerEnrollment===true&&s.connected===false&&
             response?.status===200&&!response.redirected&&response.url===window.location.origin+"/api/cloud-storage/baidu/status")
            offerBaiduContainerEnrollment(paintID,paint,s.baiduContainerSyncEnrollment===true);
          return;
        }
        if (provider === "115-open") add(context,"span"," "+t("official115Scope"));
        if (openAli) {
          // A fresh connected status has no proof of the earlier grant.
          if(s.connected!==false||s.awaiting){
            aliCopies.length=0;
            aliImports.replaceChildren();
          }
          add(context,"span"," "+t("alipanOpenScope"));
        }
        if (provider === "google") {
          const detail=t("google");
          context.textContent += context.textContent.endsWith("。")&&detail.startsWith("。") ? detail.slice(1) : detail;
        }
        if (s.picker && s.authorized) {
          const mode = s.connected ? "files" : "folder";
          button(actions, s.connected ? t("files") : t("select"), async () => {
            location.assign("/cloud-storage/google-picker#" + mode);
          });
          if (!s.connected) {
            button(actions, t("disconnect"), async () => {
              await req(provider, "disconnect", {});
              await paint();
            });
            return;
          }
        }
        if (provider==="baidu" && s.directory && !s.connected) {
          if(installedBaidu&&s.baiduContainerReselect===true&&!s.awaiting&&
             /^[-_a-zA-Z0-9]{43}$/.test(s.baiduInstalledSelection||"")&&
             response?.status===200&&!response.redirected&&response.url===window.location.origin+"/api/cloud-storage/baidu/status"){
            let submitted=false;
            const reselect=button(actions,t("baiduContainerReselect"),async()=>{
              if(paintID!==paintRequest||!reselect.isConnected||submitted||document.hidden)return;
              submitted=true;
              try{
                const result=await req(provider,"setup/container/reset",{selection:s.baiduInstalledSelection});
                if(paintID!==paintRequest||!reselect.isConnected)return;
                if(result.status!==204||result.redirected||
                   result.url!==window.location.origin+"/api/cloud-storage/baidu/setup/container/reset")throw Error();
                await paint();
              }catch{if(paintID===paintRequest&&reselect.isConnected)report(t("baiduContainerNeedsCheck"));}
            });
            reselect.dataset.baiduContainerReselect="";
          }
          add(context,"span"," "+t("baiduDirectoryHint"));
          if (!s.awaiting) {
            if(baiduConsentNotice){
              const notice=add(actions,"p",t(baiduConsentNotice));
              notice.setAttribute("role","status");
              notice.dataset.baiduDirectoryEnded="";
            }
            if(typeof s.baiduDirectoryCallback!=="string" || !s.baiduDirectoryCallback || typeof s.folder!=="string" || !s.folder)throw Error();
            add(actions,"p",t("baiduDirectoryCallback")+" "+s.baiduDirectoryCallback);
            const selection=s.baiduInstalledSelection;
            if(installedBaidu&&(typeof selection!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(selection))){
              report(t("baiduSetupUnavailable"));
              button(actions,t("baiduSetupReload"),()=>paint());
              return;
            }
            const appLabel=add(actions,"label",t("baiduDirectoryAppReview")+" ");
            const appInput=add(appLabel,"input");
            appInput.type="text";appInput.maxLength=192;appInput.autocomplete="off";appInput.spellcheck=false;
            appInput.dataset.baiduDirectoryAppReview="";
            let preparing=false;
            const begin=button(actions,t(installedBaidu?"baiduDirectoryClaimInstalled":"baiduDirectoryBegin"),async()=>{
              if(!begin.isConnected||preparing)return;
              preparing=true;
              begin.disabled=true;
              const old=displayedColdPair;
              displayedColdPair=null;
              reloadBaiduActions?.remove();
              const input={folder:s.folder,callback:s.baiduDirectoryCallback};
              if(installedBaidu)input.installedSelection=selection;
              if(appInput.value!=="")input.appId=appInput.value;
              appInput.value="";
              appInput.disabled=true;
              try{await req(provider,"directory/begin-reviewed",input);}
              catch(error){
                if(!begin.isConnected)return;
                if(old)displayedColdPair={...old};
                if(error.changedBaiduSetup===true){
                  if(installedBaidu)await paint(); // Read current local proof; never retry Begin.
                  else {preparing=false;begin.disabled=false;appInput.disabled=false;}
                  report(t("baiduDirectoryAppMismatch"));
                  return;
                }
                // A lost response might still have opened the callback. Read
                // owner status rather than dispatching Begin a second time.
                report(t("baiduSetupUnavailable"));
              }
              if(!begin.isConnected)return;
              baiduConsentNotice="";
              await paint();
            });
            begin.dataset.baiduDirectoryBegin="";
          } else {
            const review=s.baiduDirectoryReview;
            if(typeof review!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(review))throw Error();
            let link;
            if (s.baiduPendingUrl) {
              const approved=baiduReviewedAuthorize(s.baiduPendingUrl,s.baiduDirectoryCallback);
              if(!approved)throw Error();
              link=add(actions,"a",t("authorize"));
              link.href=approved;link.target="_blank";link.rel="noopener noreferrer";
            }
            const consent=add(actions,"p");
            consent.setAttribute("role","status");
            consent.dataset.baiduDirectoryStatus="";
            let finishing=false, sent=dispatchedBaiduReviews.has(review), reconciling=false, check=null;
            const finish=add(actions,"button",t("baiduDirectoryFinish"));
            finish.type="button";
            finish.dataset.baiduDirectoryFinish="";
            const ownsConsentControl=()=>paintID===paintRequest&&finish.isConnected;
            const exactFinish=(reply,current)=>reply.status===200&&!reply.redirected&&
              current?.available===true&&current.directory===true&&current.connected===true&&current.authorized===true&&
              sameBaiduSetup(current)&&
              (current.awaiting===undefined||current.awaiting===false)&&(current.ready===undefined||current.ready===false)&&
              current.baiduDirectoryReview===undefined&&current.baiduDirectoryGrant===review&&
              current.folder===s.folder&&current.baiduDirectoryCallback===s.baiduDirectoryCallback;
            const endedOriginal=(reply,current)=>reply.status===200&&!reply.redirected&&
              current?.available===true&&current.directory===true&&current.connected===false&&
              sameBaiduSetup(current)&&
              (current.authorized===undefined||current.authorized===false)&&
              (current.awaiting===undefined||current.awaiting===false)&&(current.ready===undefined||current.ready===false)&&
              current.baiduDirectoryReview===undefined&&current.baiduDirectoryGrant===undefined&&
              current.baiduDisconnectRevision===undefined&&current.baiduPendingUrl===undefined&&
              current.folder===s.folder&&current.baiduDirectoryCallback===s.baiduDirectoryCallback;
            const confirmOriginal=async current=>{
              report(t("baiduDirectoryFinishConfirmed"));
              await paint(null,current);
            };
            const checkOriginal=async()=>{
              if(!ownsConsentControl()||!sent||reconciling||document.hidden)return;
              reconciling=true;
              try{
                // Only the local status route accepts our original session stamp.
                // It never exchanges the callback code again.
                const reply=await req(provider,"status");
                const current=await reply.json();
                if(!ownsConsentControl())return;
                if(exactFinish(reply,current)){
                  await confirmOriginal(current);
                  return;
                }
                if(endedOriginal(reply,current)){
                  // A current disconnected view lets the owner prepare a new
                  // review, but does not tell us whether Baidu saw the old exchange.
                  baiduConsentNotice="baiduDirectoryEnded";
                  report(t(baiduConsentNotice));
                  await paint(null,current);
                  return;
                }
              }catch{ /* Keep the original exchange unconfirmed. */ }
              finally{reconciling=false;}
              if(!ownsConsentControl())return;
              showUnknown();
            };
            const showUnknown=()=>{
              consent.textContent=t("baiduDirectoryFinishUnknown");
              finish.disabled=true;
              link?.remove();
              report(consent.textContent);
              if(!check){
                check=button(actions,t("baiduDirectoryFinishCheck"),checkOriginal);
                check.dataset.baiduDirectoryFinishCheck="";
              }
            };
            finish.addEventListener("click",async()=>{
              if(!ownsConsentControl()||finishing||sent||finish.disabled)return;
              finishing=true;
              finish.disabled=true;
              cancel.disabled=true;
              try {
                const checked=await req(provider,"status");
                const current=await checked.json();
                if(!ownsConsentControl())return;
                // Only an exact pending and ready local observation can
                // authorize this click to dispatch the one-shot exchange.
                if(checked.status!==200||checked.redirected||current?.available!==true||current.directory!==true||
                   !sameBaiduSetup(current)||typeof current.connected!=="boolean"||
                   (current.awaiting!==undefined&&typeof current.awaiting!=="boolean")||
                   (current.ready!==undefined&&typeof current.ready!=="boolean")||
                   (current.ready===true&&(current.awaiting!==true||current.connected))){
                  report(t("baiduSetupUnavailable"));
                  return;
                }
                if(current.ready!==true||current.awaiting!==true||current.connected!==false||
                   current.baiduDirectoryReview!==review||current.folder!==s.folder||current.baiduDirectoryCallback!==s.baiduDirectoryCallback){
                  if(!current.awaiting&&!current.connected)baiduConsentNotice="baiduDirectoryEnded";
                  else if(!current.connected)report(t("baiduDirectoryWaiting"));
                  return;
                }
                sent=true;
                dispatchedBaiduReviews.add(review);
                const reply=await req(provider,"directory/finish",{review});
                const outcome=await reply.json();
                if(!ownsConsentControl())return;
                if(exactFinish(reply,outcome))await confirmOriginal(outcome);
                else await checkOriginal();
              } catch {
                if(ownsConsentControl()){
                  if(sent)await checkOriginal();
                  else report(t("fail"));
                }
              } finally {
                if(ownsConsentControl()){
                  if(!sent)await paint();
                  else {finishing=false;cancel.disabled=false;}
                }
              }
            });
            const showConsent=(ready,available=true)=>{
              const message=t(!available?"baiduSetupUnavailable":ready?"baiduDirectoryReady":"baiduDirectoryWaiting");
              if(consent.textContent!==message)consent.textContent=message;
              finish.disabled=!ready;
              if(ready)link?.remove();
            };
            if(sent)showUnknown();
            else showConsent(s.ready===true);
            const cancel=button(actions,t("baiduDirectoryCancel"),async()=>{
              if(!ownsConsentControl()||!cancel.isConnected||finishing)return;
              finishing=true;
              finish.disabled=true;
              try{
                await req(provider,"directory/cancel",{review});
                if(ownsConsentControl())baiduConsentNotice="baiduDirectoryCancelled";
              } catch(error) {
                if(ownsConsentControl())throw error;
              } finally{if(ownsConsentControl())await paint();}
            });
            const pending=()=>paintID===paintRequest&&finish.isConnected&&!finishing&&!sent;
            const checkConsent=async()=>{
              if(!pending())return;
              if(!document.hidden){
                try {
                  // Local session status only. The callback cannot exchange
                  // credentials without the owner's explicit Finish click.
                  const current=await(await req(provider,"status")).json();
                  if(!pending())return;
                  if(!current.awaiting||current.connected||current.baiduDirectoryReview!==review||current.folder!==s.folder||current.baiduDirectoryCallback!==s.baiduDirectoryCallback){
                    if(!current.awaiting&&!current.connected)baiduConsentNotice="baiduDirectoryEnded";
                    await paint();
                    return;
                  }
                  showConsent(current.ready===true);
                } catch (error) {
                  if(pending())showConsent(false,false);
                  if(error.status===401||error.status===403)return;
                }
              }
              if(pending())window.setTimeout(checkConsent,1000);
            };
            window.setTimeout(checkConsent,1000);
          }
          return;
        }
        if (open115 && s.official115Device && !s.connected) {
          if (!s.awaiting) {
            official115Device=null;
            const start=button(actions,t("official115DeviceStart"),async()=>{
              if(!start.isConnected)return;
              let challenge=null;
              try{
                const x=await scanReply115("begin",{});
                if(x?.folder===s.folder&&Object.keys(x).length===3&&typeof x.handle==="string"&&/^[A-Za-z0-9_-]{43}$/.test(x.handle)&&
                   typeof x.qrPng==="string"&&x.qrPng.length<=16384&&/^iVBORw0KGgo[A-Za-z0-9+/=]+$/.test(x.qrPng))
                  challenge={handle:x.handle,png:x.qrPng,state:"wait",polling:false};
              }catch{ /* Begin may already have created a challenge. */ }
              if(start.isConnected)await reconcile115(null,{folder:s.folder,challenge});
            });
            start.dataset.action="115-device-start";
          } else {
            const view=official115Device;
            if(view){
              const card=add(actions,"div");
              card.className="official115Device";
              const image=add(card,"img");
              image.alt=t("official115DeviceScan");
              image.width=240;image.height=240;
              image.src="data:image/png;base64,"+view.png;
              const detail=add(card,"p",t(view.state==="scanned"?"official115DeviceConfirm":"official115DeviceScan"));
              detail.setAttribute("role","status");
              detail.dataset.action="115-device-status";
              if(!view.polling){
                view.polling=true;
                const poll=async()=>{
                  if(official115Device!==view)return;
                  try {
                    const result=await scanReply115("device/poll",{handle:view.handle});
                    if(official115Device!==view)return;
                    if(Object.keys(result).length!==1)throw Error();
                    if(result.state==="connected"||result.state==="expired"){
                      return reconcile115(null,{folder:s.folder,expired:result.state==="expired"});
                    }
                    if(result.state!=="wait"&&result.state!=="scanned")throw Error();
                    view.state=result.state;
                    detail.textContent=t(view.state==="scanned"?"official115DeviceConfirm":"official115DeviceScan");
                    setTimeout(poll,2200);
                  }catch{
                    if(official115Device===view)await reconcile115(null,{folder:s.folder});
                  }
                };
                setTimeout(poll,0);
              }
            }else{
              add(actions,"p",t("official115DeviceRestart"));
            }
            const cancel=button(actions,t(view?"cancelFill":"official115CallbackRecheck"),async()=>{
              if(!cancel.isConnected||official115Device!==view)return;
              if(view)await close115({handle:view.handle});
              else await reconcile115(null,{folder:s.folder});
            });
            cancel.dataset.action=view?"115-device-cancel":"115-device-recheck";
          }
          return;
        }
        if (provider==="alipan-reference" && s.alipanQR && !s.connected) {
          add(context,"span"," "+t(s.alipanWrite?"alipanQRWriteScope":"alipanQRScope"));
          if (!s.awaiting) {
            alipanQR = null;
            button(actions,t("alipanQRBegin"),async()=>{
              const x=await(await req(provider,"begin",{})).json(), u=new URL(x.url);
              if(u.origin!==s.alipanQROrigin || u.protocol!=="https:" ||
                 !["127.0.0.1","localhost"].includes(u.hostname) || u.username || u.password || u.hash ||
                 !/^[A-Za-z0-9_-]{43}$/.test(x.handle)) {
                await req(provider,"disconnect",{}); throw Error();
              }
              alipanQR={link:u.href,handle:x.handle};
              await paint();
            });
          } else {
            if(alipanQR) {
              const link=add(actions,"a",t("alipanQRLink"));
              link.href=alipanQR.link;link.target="_blank";link.rel="noopener noreferrer";
              button(actions,t("alipanQRPoll"),async()=>{
                const generation=alipanQRGeneration;
                try {
                  const result=await(await req(provider,"qr/poll",{handle:alipanQR.handle})).json();
                  if(generation!==alipanQRGeneration)return;
                  if(result.state==="LoginSuccess"||result.state==="QRCodeExpired"){
                    alipanQR=null;
                    await paint();
                    report(t(result.state==="LoginSuccess"?"alipanQRConnected":"alipanQRExpired"));
                  }else{
                    report(t(result.state==="ScanSuccess"?"alipanQRConfirm":"alipanQRWait"));
                  }
                }catch{
                  if(generation===alipanQRGeneration){alipanQR=null;await paint();throw Error();}
                }
              });
            }
            button(actions,t("cancelFill"),async()=>{
              ++alipanQRGeneration;
              alipanQR=null;
              await req(provider,"disconnect",{});
              await paint();
            });
          }
          return;
        }
        if (quark) {
          add(context,"span"," "+t(s.quarkOwnedWrite?"quarkOwnedWriteScope":"quarkOwnedScope"));
          if (!s.connected) {
            button(actions,t("quarkOwnedConsent"),async()=>{
              await req(provider,"begin",{});
              await paint();
            }).dataset.action="quark-owned-consent";
            return;
          }
        }
        if(open115&&!s.official115Device&&s.awaiting){
          if(!callback115Status(s,s.folder))throw Error();
          add(context,"span",t("official115CallbackPending"));
          const check=button(actions,t("official115CallbackRecheck"),async()=>{
            if(!check.isConnected||document.hidden)return;
            const now=await read115CallbackStatus(s.folder);
            if(!check.isConnected||document.hidden)return;
            await paint(null,now);
            report("");
          });
          return;
        }
        if(openAli&&s.officialAlipanQR===true&&!s.connected){
          if(!s.awaiting){
            officialAlipanDevice=null;
            const choose=button(actions,t("officialAlipanDeviceStart"),async()=>{
              if(!choose.isConnected||document.hidden)return;
              try {
                const next=await alipanQRReply("begin",{});
                if(!choose.isConnected)return;
                if(next?.folder!==s.folder||Object.keys(next).length!==3||!/^[-_A-Za-z0-9]{43}$/.test(next.handle||"")||
                   typeof next.qrPng!=="string"||next.qrPng.length>16384||!/^iVBORw0KGgo[A-Za-z0-9+/=]+$/.test(next.qrPng))throw Error();
                officialAlipanDevice={handle:next.handle,png:next.qrPng,state:"WaitLogin",polling:false};
                await paint();
              }catch{if(choose.isConnected)await paint();}
            });
            choose.dataset.action="alipan-open-device-start";
          }else{
            const view=officialAlipanDevice;
            if(view){
              const card=add(actions,"div");
              card.className="official115Device";
              const image=add(card,"img");
              image.alt=t("officialAlipanDeviceStart");image.width=240;image.height=240;
              image.src="data:image/png;base64,"+view.png;
              const detail=add(card,"p",t(view.state==="ScanSuccess"?"alipanQRConfirm":"alipanQRWait"));
              detail.setAttribute("role","status");
              detail.dataset.action="alipan-open-device-status";
              if(!view.polling){
                view.polling=true;
                const poll=async()=>{
                  if(officialAlipanDevice!==view)return;
                  try{
                    const result=await alipanQRReply("qr/poll",{handle:view.handle});
                    if(officialAlipanDevice!==view)return;
                    if(Object.keys(result).length!==1||!["WaitLogin","wait","ScanSuccess","LoginSuccess","QRCodeExpired"].includes(result.state))throw Error();
                    if(result.state==="LoginSuccess"||result.state==="QRCodeExpired"){
                      officialAlipanDevice=null;
                      return paint();
                    }
                    view.state=result.state;
                    detail.textContent=t(view.state==="ScanSuccess"?"alipanQRConfirm":"alipanQRWait");
                    window.setTimeout(poll,2200);
                  }catch{if(officialAlipanDevice===view){officialAlipanDevice=null;await paint();}}
                };
                window.setTimeout(poll,0);
              }
            } else add(actions,"p",t("alipanOpenPending"));
            const cancel=button(actions,t(view?"cancelFill":"alipanOpenRecheck"),async()=>{
              if(!cancel.isConnected||officialAlipanDevice!==view||document.hidden)return;
              officialAlipanDevice=null;
              if(view){
                try{await req(provider,"qr/cancel",{handle:view.handle});}catch{/* Recheck locally, never replay cancellation. */}
              }
              if(cancel.isConnected)await paint();
            });
            cancel.dataset.action=view?"alipan-open-device-cancel":"alipan-open-device-recheck";
          }
          return;
        }
        if(openAli&&s.awaiting){
          if(!alipanPending(s))throw Error();
          add(context,"span",t("alipanOpenPending"));
          const check=button(actions,t("alipanOpenRecheck"),async()=>{
            if(!check.isConnected||document.hidden)return;
            const now=await readAlipanGrant(s.folder,true,true);
            if(!check.isConnected||document.hidden)return;
            if(!now)throw Error();
            await paint(null,now);
            report("");
          });
          return;
        }
        if (!s.connected) {
          const authorize=button(actions, t(ref115?"reference115Consent":provider==="alipan-reference"?"alipanReferenceConsent":"authorize"), async () => {
            const current=()=>authorize.isConnected&&!document.hidden;
            if(open115){
              if(!current())return;
              if(!callback115Status(s,s.folder)||s.connected!==false||s.awaiting)throw Error();
              const now=await read115CallbackStatus(s.folder);
              if(!current())return;
              if(now.connected||now.awaiting){
                await paint(null,now);
                report("");
                return;
              }
            }
            if(openAli){
              if(!current())return;
              if(s.available!==true||s.connected!==false||typeof s.folder!=="string"||
                 !/^[A-Za-z0-9_-]{1,192}$/.test(s.folder)||s.folder==="root"||
                 Object.keys(s).some(key=>!["available","connected","folder"].includes(key)))throw Error();
              // Another tab may have started or completed authorization.
              // Begin also checks the lease under the connection lock.
              const now=await readAlipanGrant(s.folder,true,true);
              if(!current())return;
              if(!now)throw Error();
              if(now.connected||now.awaiting){
                await paint(null,now);
                report("");
                return;
              }
            }
            const response=await req(provider, "begin", {});
            const consent=await response.json();
            if(openAli||open115){
              if(!current())return;
              if(response.status!==200||response.redirected||consent?.folder!==s.folder||
                 typeof consent.url!=="string"||Object.keys(consent).length!==2)throw Error();
            }
            const url = new URL(consent.url);
            if (url.protocol !== "https:" || url.username || url.password) throw Error();
            if (provider==="alipan-reference"||ref115) {
              if (url.origin!==s.referenceOrigin || !["127.0.0.1","localhost"].includes(url.hostname) || url.pathname!==(ref115?"/owned-reference/115/consent":"/owned-reference/consent") || url.hash) throw Error();
            } else if(url.host!==host || (open115 && (url.pathname!=="/open/authorize" || url.hash)) || (openAli && (url.pathname!=="/oauth/authorize" || url.hash))) throw Error();
            location.assign(url.href);
          });
          return;
        }
        if (provider === "baidu"&&!s.directory) {
          button(actions,t("baiduCompare"),()=>renderBaiduCompare("root"));
        }
        const mountBaiduVerifier=(mount,current,onExpired,expected=null)=>{
          add(mount,"p",t("baiduVerifyFileScope"));
          const label=add(mount,"label",t("baiduUploadFile"));
          const picker=add(label,"input");
          picker.type="file";
          picker.multiple=!expected;
          picker.dataset.baiduVerifyFileInput="";
          const output=add(mount,"div");
          output.setAttribute("role","status");
          let selection=0, accountRefused=false, reselect=false;
          // Keep the explicit one-way directory rechecks in addition to
          // the job-bound receipt checks for both scheduled directions.
          const checkDirectory=!expected?.pairReceipt;
          const scope=baiduManualFillScope;
          const closeSelection=()=>{
            ++selection;
            mount.replaceChildren();
            add(mount,"p",t("baiduVerifyChanged")).setAttribute("role","status");
            const reload=button(mount,t("baiduSetupReload"),()=>{
              if(current()&&reload.isConnected)return paint();
            });
            reload.dataset.baiduVerifyReload="";
          };
          const originalDirectory=async selected=>{
            const live=()=>current()&&selected===selection&&picker.isConnected;
            if(!live())return false;
            let unavailable=false;
            try{
              const reply=await req(provider,"status");
              const state=reply.status===200&&!reply.redirected&&await reply.json();
              if(scope&&(!expected||expected.grant===scope.grant)&&scope===baiduManualFillScope&&state?.available===true&&state.authorized===true&&
                 state.connected===true&&state.directory===true&&state.folder===scope.folder&&
                 state.baiduDirectoryGrant===scope.grant)return live();
            }catch(error){
              // A transient local read failure does not prove loss of consent.
              unavailable=!error.status||error.status===503;
            }
            if(live()){
              if(expected){
                ++selection;
                await onExpired(false,unavailable);
                return false;
              }
              closeSelection();
            }
            return false;
          };
          const clearResult=()=>{delete output.dataset.baiduVerifyFileResult;output.replaceChildren()};
          picker.addEventListener("change",()=>{selection++;reselect=false;clearResult()});
          button(mount,t("baiduVerifyFileRun"),async()=>{
            if(accountRefused||reselect||!picker.isConnected||!current())return;
            const selected=++selection;
            clearResult();
            const files=Array.from(picker.files||[]);
            if(!files.length||files.length>8||files.some(f=>f.size<1||f.size>16*1024*1024)||
              files.reduce((size,f)=>size+f.size,0)>64*1024*1024){report(t("baiduVerifyFilesLimit"));return}
            const mismatch=()=>add(output,"p",t(expected?.scheduled?"baiduScheduledCheckWrongName":"baiduManualRecoveryMismatch")).dataset.baiduManualRecoveryMismatch="";
            if(expected&&(files.length!==1||files[0].name!==expected.name||(!expected.scheduled&&files[0].size!==expected.size))){mismatch();return;}
            const digests=[];
            try {
              for(const file of files){
                if(!current()||selected!==selection)return;
                const bytes=new Uint8Array(await file.arrayBuffer());
                try {
                  if(!current()||selected!==selection)return;
                  const sha256=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),x=>x.toString(16).padStart(2,"0")).join("");
                  digests.push({name:file.name,sha256,size:file.size});
                } finally {bytes.fill(0)}
              }
            } catch {
              if(!current()||selected!==selection)return;
              reselect=true;
              picker.value="";
              add(output,"p",t("baiduCompare-unverified")).dataset.baiduVerifyUnconfirmed="";
              return;
            }
            if(!current()||selected!==selection)return;
            if(expected&&!expected.scheduled&&digests[0].sha256!==expected.sha256){mismatch();return;}
            if(checkDirectory&&(!await originalDirectory(selected)||!current()||selected!==selection))return;
            const isBatch=digests.length>1;
            const payload=isBatch?{files:digests,grant:scope.grant}:expected?{...digests[0],grant:expected.grant,...(expected.scheduled?{receiptRevision:expected.receiptRevision}:{})}:{...digests[0],grant:scope.grant};
            let response;
            try {
              const reply=await req(provider,isBatch?"verify-files":expected?.pairReceipt?"verify-pair-receipt":expected?.scheduled?"verify-upload-receipt":"verify-file",payload);
              if(expected?.scheduled&&(reply.status!==200||reply.redirected)){
                if(current()&&selected===selection)await onExpired(false,true);
                return;
              }
              if(isBatch&&(reply.status!==200||reply.redirected)){
                if(current()&&selected===selection)closeSelection();
                return;
              }
              if(!isBatch&&!expected?.scheduled){
                if(reply.status===200&&!reply.redirected){
                  try{response=await reply.json();}catch{ /* Incomplete read, not a verdict. */ }
                }
                if(!current()||selected!==selection)return;
                if(!response||Object.keys(response).length!==1||!["equal","conflict","not-visible","unverified"].includes(response.result)){
                  reselect=true;
                  picker.value="";
                  add(output,"p",t("baiduCompare-unverified")).dataset.baiduVerifyUnconfirmed="";
                  return;
                }
              }else response=await reply.json();
            } catch(error) {
              if(!current()||selected!==selection)return;
              if(isBatch&&error.batchGrantChanged)return closeSelection();
              if(expected?.scheduled&&error.pairAccountUnverified){
                accountRefused=true;
                mount.replaceChildren();
                const notice=add(mount,"p",t("baiduVerifyAccountUnverified"));
                notice.dataset.baiduVerifyAccountUnverified="";
                notice.setAttribute("role","status");
                return;
              }
              if(expected?.scheduled&&error.status===422){
                add(output,"p",t("baiduManualRecoveryMismatch")).dataset.baiduManualRecoveryMismatch="";
                return;
              }
              if(expected?.scheduled&&!expected.pairReceipt&&error.status===412){
                // A replacement job can share the same lease. Do not retire
                // the entire directory just because its older job is gone.
                if(await originalDirectory(selected)&&current()&&selected===selection)await onExpired(true);
                return;
              }
              if(error.status===410||expected&&[404,412].includes(error.status)){
                await onExpired();
                return;
              }
              if(expected?.scheduled){
                await onExpired(false,true);
                return;
              }
              if(error.status!==412)throw error;
              if(checkDirectory&&(!await originalDirectory(selected)||!current()||selected!==selection))return;
              add(output,"p",t("baiduVerifyAccountUnverified")).dataset.baiduVerifyAccountUnverified="";
              return;
            }
            if(!current()||selected!==selection)return;
            if(expected?.scheduled){
              // Another tab can retire the grant or job after the server
              // sent a verdict but before the next status poll. Recheck
              // only Happy's local records, never the remote bytes.
              if(!response||Object.keys(response).length!==1||!["equal","conflict","not-visible","unverified"].includes(response.result)){
                await onExpired(false,true);
                return;
              }
              let job;
              try{
                const reply=await req(provider,expected.pairReceipt?"pair-schedule/status":"upload-schedule/status");
                if(reply.status===200&&!reply.redirected)job=await reply.json();
              }catch{ /* A missing local receipt cannot certify a delayed result. */ }
              if(!current()||selected!==selection)return;
              if(!expected.pairReceipt&&(!await originalDirectory(selected)||!current()||selected!==selection))return;
              if(!expected.source||job?.active!==false||(job.presetLocked!==undefined&&job.presetLocked!==false)||job.state!==expected.state||
                 job.source!==expected.source||job.destination!==scope?.folder||
                 job.checkUploadName!==expected.name||job.checkUploadReceiptRevision!==expected.receiptRevision){
                // A retired job is not a revoked directory. Let the owner
                // re-read local status without carrying over the chosen file.
                await onExpired(false,true);
                return;
              }
              if(expected.pairReceipt&&(!await originalDirectory(selected)||!current()||selected!==selection))return;
            }else if(checkDirectory&&(!await originalDirectory(selected)||!current()||selected!==selection))return;
            const results=isBatch?response.results:[response.result];
            const valid=Array.isArray(results)&&results.length===files.length;
            for(const [i,file] of files.entries()){
              const result=valid?results[i]:"unverified";
              const status=["equal","conflict","not-visible","unverified"].includes(result)?result:"unverified";
              if(!isBatch)output.dataset.baiduVerifyFileResult=status;
              add(output,"p",file.name+" · "+t(status==="equal"?"baiduVerifyFileMatch":"baiduCompare-"+status)).dataset.baiduVerifyRow=status;
              if(expected?.scheduled&&!expected.pairReceipt&&(status==="not-visible"||status==="equal")){
                add(output,"p",t(status==="equal"?"baiduUploadVerificationManualStart":"baiduUploadVerificationStillUnknown"))
                  .dataset.baiduScheduledUploadGuidance=status;
              }
              if(expected?.pairReceipt&&(status==="not-visible"||status==="equal")){
                add(output,"p",t(status==="equal"?"baiduPairVerificationManualStart":"baiduPairVerificationStillUnknown"))
                  .dataset.baiduPairVerificationGuidance=status;
              }
            }
          }).dataset.baiduVerifyFileRun="";
        };
        const offerOriginalCheck=(parent,current,original,action)=>{
          if(!s.directory||!s.connected||typeof original.grant!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(original.grant))return;
          const recover=button(parent,t("baiduVerifyFileOpen"),()=>{
            if(!current()||!recover.isConnected)return;
            recover.remove();
            const readOnly=add(parent,"section");
            add(readOnly,"p",t("baiduManualRecoveryScope"));
            mountBaiduVerifier(readOnly,()=>current()&&readOnly.isConnected,()=>{
              readOnly.replaceChildren();
              add(readOnly,"p",t("baiduManualRecoveryClosed"));
            },original);
          });
          recover.dataset[action]="";
        };
        if (provider === "baidu" && s.directory && !installedBaiduReadonly) {
          if(typeof s.baiduDirectoryGrant==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s.baiduDirectoryGrant)){
            baiduManualFillScope=Object.freeze({folder:s.folder,grant:s.baiduDirectoryGrant});
            openBaiduScheduleCheck=(review,current,name,mode,receiptRevision,refreshStatus,source,state)=>{
              add(review,"p",t("baiduScheduledCheckScope"));
              mountBaiduVerifier(review,current,(replaced=false,unavailable=false)=>{
                if(mode!=="outbound"||replaced||unavailable){
                  review.replaceChildren();
                  add(review,"p",t("baiduScheduledTaskNotVerified")).setAttribute("role","status");
                  const refresh=button(review,t("baiduScheduledRefreshStatus"),async()=>{
                    if(!current())return;
                    try {if(replaced)await paint();else await refreshStatus();}
                    catch {if(current())report(t("fail"));}
                  });
                  refresh.dataset.baiduScheduledRefreshStatus="";
                  return;
                }
                const wasFocused=review.contains(document.activeElement);
                review.replaceChildren();
                // Do not reopen the refused chooser on a local repaint,
                // even before the host reports that the lease was replaced.
                refusedBaiduOutboundGrant=s.baiduDirectoryGrant;
                clearOutboundRecoveryNotice();
                outboundRecoveryNotice.dataset.baiduOutboundRecoveryNotice="";
                const notice=add(outboundRecoveryNotice,"p",t("baiduScheduledUploadRecoveryExpired"));
                notice.setAttribute("role","status");
                const go=button(outboundRecoveryNotice,t("baiduScheduledUploadGoToAuth"),async()=>{
                  // Refresh local authority controls only. The owner must
                  // explicitly disconnect, start consent or finish a review.
                  const before=pageGeneration;
                  await paint();
                  if(!go.isConnected)return;
                  if(pageGeneration===before){report(t("fail"));return;}
                  const target=actions.querySelector("[data-baidu-directory-begin], [data-baidu-directory-finish]:enabled, a[target=_blank], [data-baidu-directory-disconnect]");
                  if(!target)return;
                  clearOutboundRecoveryNotice();
                  target.focus();
                });
                if(wasFocused)go.focus({preventScroll:true});
              },{name,grant:s.baiduDirectoryGrant,scheduled:true,pairReceipt:mode==="pair",receiptRevision,source,state});
            };
          }
          const verifiedDirectory=baiduManualFillScope;
          if(verifiedDirectory&&s.baiduScheduleUpload)button(actions,t("baiduTimedOriginalOpen"),async()=>{
            if(verifiedDirectory!==baiduManualFillScope||!importPanel.isConnected)return;
            const page=pageGeneration,generation=++importLoad;
            const current=()=>page===pageGeneration&&generation===importLoad&&verifiedDirectory===baiduManualFillScope&&
              importPanel.isConnected&&!document.hidden;
            importPanel.replaceChildren();
            add(importPanel,"p",t("baiduTimedOriginalScope"));
            const view=add(importPanel,"section");
            let turn=0;
            const walk=async id=>{
              if(!current()||!view.isConnected||!/^(root|d-[0-9a-f]{32})$/.test(id))return;
              const before=++turn;
              const live=()=>current()&&view.isConnected&&before===turn;
              view.replaceChildren();
              const message=add(view,"p",t("checking"));
              message.setAttribute("role","status");
              const path="/api/files/folders?parent="+id;
              try{
                const response=await fetch(path,{...base,headers:{"X-Happy-Session":stamp}});
                const observation=response.headers?.get?.("X-Happy-Folder-Observation");
                if(response.status!==200||response.redirected!==false||response.url!==window.location.origin+path||
                   !/^[0-9a-f]{64}$/.test(observation))throw Error();
                const listing=await response.json(),folder=listing?.current;
                if(!live())return;
                if(folder?.id!==id||typeof folder.name!=="string"||typeof folder.parent!=="string"||
                   !Number.isSafeInteger(folder.revision)||folder.revision<1||!Array.isArray(listing.children)||listing.items!==undefined&&!Array.isArray(listing.items))throw Error();
                const selection=add(view,"section");
                message.textContent=folder.name;
                if(folder.parent)button(view,t("up"),()=>live()&&walk(folder.parent));
                for(const child of listing.children){
                  if(child?.parent===id&&typeof child.name==="string"&&/^d-[0-9a-f]{32}$/.test(child.id)){
                    button(view,child.name,()=>live()&&walk(child.id));
                  }
                }
                for(const item of listing.items||[]){
                  if(!/^f-[0-9a-f]{32}$/.test(item?.id)||typeof item.name!=="string"||!item.name||
                     !Number.isSafeInteger(item.bytes)||item.bytes<1||item.bytes>16*1024*1024||!(/^[0-9a-f]{64}$/.test(item.sha256))||
                     !Number.isSafeInteger(item.revision)||item.revision<1||item.trashed!==false)continue;
                  const select=button(view,item.name,()=>{
                    if(!live()||!select.isConnected)return;
                    selection.replaceChildren();
                    const detail=add(selection,"p",item.name+" · SHA-256 "+item.sha256);
                    const out=add(selection,"p");
                    out.dataset.baiduTimedOriginalResult="";
                    out.setAttribute("role","status");
                    let pending=false;
                    const check=button(selection,t("baiduVerifyFileRun"),async()=>{
                      const same=()=>live()&&detail.isConnected&&check.isConnected&&out.isConnected;
                      if(!same()||pending)return;
                      pending=true;
                      out.textContent=t("checking");
                      try{
                        const reply=await req(provider,"verify-timed-upload-original",{
                          grant:verifiedDirectory.grant,folder:{id:folder.id,name:folder.name,parent:folder.parent,revision:folder.revision},
                          item:{id:item.id,name:item.name,bytes:item.bytes,sha256:item.sha256,revision:item.revision,trashed:false},localObservation:observation
                        });
                        const data=await reply.json();
                        if(reply.status!==200||reply.redirected!==false||
                           reply.url!==window.location.origin+"/api/cloud-storage/baidu/verify-timed-upload-original"||
                           Object.keys(data).length!==1||!["equal","conflict","not-visible","unverified"].includes(data.comparison))throw Error();
                        if(!same())return;
                        const statusReply=await req(provider,"status");
                        const status=await statusReply.json();
                        if(!same())return;
                        if(statusReply.status!==200||statusReply.redirected!==false||
                           statusReply.url!==window.location.origin+"/api/cloud-storage/baidu/status"||
                           !status.connected||!status.directory||status.folder!==verifiedDirectory.folder||
                           status.baiduDirectoryGrant!==verifiedDirectory.grant)throw Error();
                        out.textContent=t(data.comparison==="equal"?"baiduVerifyFileMatch":"baiduCompare-"+data.comparison);
                      }catch{
                        if(same())out.textContent=t("baiduHistoryUnknown");
                      }finally{pending=false;}
                    });
                    check.dataset.baiduTimedOriginalCheck="";
                  });
                  select.dataset.baiduTimedOriginalFile="";
                }
              }catch{
                if(live())message.textContent=t("baiduHistoryUnknown");
              }
            };
            await walk("root");
          }).dataset.baiduTimedOriginalOpen="";
          if(verifiedDirectory)button(actions,t("baiduCompare"),()=>renderBaiduCompare("root",false,verifiedDirectory));
          if(verifiedDirectory)button(actions,t("baiduVerifyFileOpen"),()=>{
            if(verifiedDirectory!==baiduManualFillScope||!importPanel.isConnected)return;
            const page=pageGeneration, generation=++importLoad;
            const current=()=>page===pageGeneration&&generation===importLoad;
            importPanel.replaceChildren();
            mountBaiduVerifier(importPanel,current,async()=>{
              await paint();
              if(pageGeneration===page+1&&importLoad===generation+1)report(t("baiduBrowseGrantExpired"));
            });
          }).dataset.baiduVerifyFileOpen="";
        }
        if (provider === "baidu" && s.baiduUpload) {
          if(s.directory&&s.baiduScheduleUpload) {
            const scope=baiduManualFillScope;
            if(scope)button(actions,t("baiduPair"),()=>renderBaiduPair("root",s.folder,s.folder,scope)).dataset.action="baidu-pair-open";
            if(scope)button(actions,t("baiduFill"),()=>renderBaiduCompare("root",true,scope)).dataset.action="baidu-fill-open";
            const openDeviceBatch=scope&&button(actions,t("baiduDeviceBatchOpen"),()=>{
              if(openDeviceBatch.hidden||!openDeviceBatch.isConnected||scope!==baiduManualFillScope||!importPanel.isConnected)return;
              const page=pageGeneration, generation=++importLoad;
              const current=()=>page===pageGeneration&&generation===importLoad&&
                scope===baiduManualFillScope&&importPanel.isConnected;
              importPanel.replaceChildren();
              // The server's single-use ticket belongs to the lease that
              // prepared it. Do not silently get a ticket for another lease
              // after file selection, even at the same directory path.
              const retire=()=>{
                if(!current())return;
                const retired=++importLoad;
                importPanel.replaceChildren();
                add(importPanel,"p",t("baiduDeviceBatchReviewChanged")).setAttribute("role","status");
                const reload=button(importPanel,t("baiduSetupReload"),()=>{
                  if(retired===importLoad&&page===pageGeneration&&reload.isConnected)return paint();
                });
                reload.dataset.baiduDeviceBatchReload="";
              };
              const verifyGrant=async live=>{
                if(!live())return false;
                try{
                  const reply=await req(provider,"status");
                  const status=reply.status===200&&!reply.redirected&&await reply.json();
                  if(status?.available===true&&status.authorized===true&&status.connected===true&&
                     status.directory===true&&status.baiduUpload===true&&status.baiduScheduleUpload===true&&
                     status.folder===scope.folder&&status.baiduDirectoryGrant===scope.grant)return live();
                }catch{ /* No positive local observation; never retry a batch. */ }
                if(live())retire();
                return false;
              };
              const label=add(importPanel,"label",t("baiduDeviceBatchFiles"));
              const picker=add(label,"input");
              picker.type="file";
              picker.multiple=true;
              picker.dataset.baiduDeviceBatchFiles="";
              add(importPanel,"p",t("baiduDeviceBatchLimit"));
              let selection=0;
              picker.addEventListener("change",()=>{selection++});
              const showReceipt=(receipt,expired=false,unconfirmed=[])=>{
                importPanel.replaceChildren();
                const heading=add(importPanel,"h3",t("baiduDeviceBatchReceipt"));
                heading.setAttribute("aria-live","polite");
                if(!receipt){
                  // No trustworthy receipt: don't infer where the server stopped.
                  // Reconcile against the reviewed metadata, never replay the body.
                  add(importPanel,"p",t("folder")+s.folder);
                  const list=add(importPanel,"ul");
                  for(const original of unconfirmed){
                    const row=add(list,"li",original.name+" · "+t("baiduUploadUnknown"));
                    row.dataset.baiduDeviceBatchStatus="unknown";
                    add(row,"p",original.size+" B · SHA-256 "+original.sha256);
                    offerOriginalCheck(row,current,{...original,grant:s.baiduDirectoryGrant},"baiduDeviceBatchRecovery");
                  }
                  return;
                }
                const statusLabel={stored:"baiduUploadStored",conflict:"fill-conflict","prior-reservation":"baiduUploadReserved",unknown:"baiduUploadUnknown","not-attempted":"baiduDeviceBatchNotAttempted"};
                const list=add(importPanel,"ul");
                for(const row of receipt.rows){
                  const item=add(list,"li",row.name+" · "+t(statusLabel[row.status]));
                  item.dataset.baiduDeviceBatchStatus=row.status;
                  if(row.status==="stored")add(item,"p","SHA-256 "+row.sha256);
                }
                if(expired||receipt.grantExpired)add(importPanel,"p",t("baiduBrowseGrantExpired"));
                if(!expired&&!receipt.grantExpired&&s.connected&&receipt.stopped&&
                  receipt.rows.some(row=>row.status==="unknown"||row.status==="prior-reservation")){
                  const recovery=button(importPanel,t("baiduVerifyFileOpen"),()=>{
                    if(!current()||!recovery.isConnected)return;
                    recovery.remove();
                    const readOnly=add(importPanel,"section");
                    add(readOnly,"p",t("folder")+s.folder);
                    mountBaiduVerifier(readOnly,()=>current()&&readOnly.isConnected,()=>refreshExpired(receipt));
                  });
                  recovery.dataset.baiduDeviceBatchVerify="";
                }
              };
              const refreshExpired=async(receipt)=>{
                if(!current())return;
                try {await paint();}
                catch {if(current())showReceipt(receipt,true);return}
                if(pageGeneration===page+1&&importLoad===generation+1)showReceipt(receipt,true);
              };
              button(importPanel,t("baiduUploadReview"),async()=>{
                if(!current()||!picker.isConnected)return;
                const selected=++selection, files=Array.from(picker.files||[]);
                const stillSelected=()=>current()&&selected===selection;
                const picking=()=>stillSelected()&&picker.isConnected;
                if(!picking())return;
                if(!files.length||files.length>4||files.some(file=>file.size<1||file.size>16*1024*1024)||
                  files.reduce((total,file)=>total+file.size,0)>32*1024*1024){
                  report(t("baiduDeviceBatchLimit"));return;
                }
                if(!await verifyGrant(picking)||!picking())return;
                const items=[];
                for(const file of files){
                  if(!picking())return;
                  const bytes=new Uint8Array(await file.arrayBuffer());
                  try {
                    const sha256=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),x=>x.toString(16).padStart(2,"0")).join("");
                    items.push({name:file.name,size:file.size,sha256});
                  } finally {bytes.fill(0)}
                }
                if(!await verifyGrant(picking)||!picking())return;
                let prepared;
                try {
                  const reply=await req(provider,"device-batch/preview",{items});
                  if(!picking())return;
                  if(reply.status!==200||reply.redirected)return retire();
                  prepared=await reply.json();
                }catch(error){
                  if(!picking())return;
                  if(error.status===410)await refreshExpired({rows:[],grantExpired:true});
                  else retire();
                  return;
                }
                if(!picking())return;
                if(!prepared||typeof prepared.review!=="string"||!(/^[A-Za-z0-9_-]{43}$/).test(prepared.review)||prepared.folder!==scope.folder||
                  !Array.isArray(prepared.items)||prepared.items.length!==items.length||
                  !prepared.items.every((item,i)=>item&&item.name===items[i].name&&item.size===items[i].size&&item.sha256===items[i].sha256)){
                  return retire();
                }
                if(!await verifyGrant(picking)||!picking())return;
                importPanel.replaceChildren();
                add(importPanel,"h3",t("review"));
                add(importPanel,"p",t("folder")+prepared.folder);
                add(importPanel,"p",t("baiduDeviceBatchBoundary"));
                const entries=add(importPanel,"ol");
                for(const item of items)add(entries,"li",item.name+" · "+item.size+" B · SHA-256 "+item.sha256);
                let sent=false;
                const cancel=button(importPanel,t("cancelFill"),()=>{
                  if(!current()||!cancel.isConnected||sent)return;
                  importLoad++;importPanel.replaceChildren();
                });
                let dispatched=false;
                button(importPanel,t("baiduDeviceBatchConfirm"),async()=>{
                  if(!stillSelected()||dispatched)return;
                  dispatched=true;
                  const reviewing=()=>stillSelected()&&cancel.isConnected;
                  if(!await verifyGrant(reviewing)||!reviewing())return;
                  // Keep the draft replaceable through the local grant check,
                  // but never replace an already submitted batch with a new picker.
                  cancel.disabled=true;
                  sent=true;
                  openDeviceBatch.hidden=true;
                  let result;
                  try{
                    const response=await fetch("/api/cloud-storage/baidu/device-batch/commit",{...base,method:"POST",
                      headers:{"X-Happy-Session":stamp,"Content-Type":"application/octet-stream","X-Happy-Upload-Review":prepared.review},
                      body:new Blob(files)});
                    if(!current())return;
                    if(response.redirected)throw Error();
                    if(response.status===410){await refreshExpired({rows:[],grantExpired:true});return}
                    if(response.status!==200)throw Error();
                    result=await response.json();
                    if(!result||!Array.isArray(result.rows)||result.rows.length!==items.length||
                      Object.hasOwn(result,"grantExpired")&&typeof result.grantExpired!=="boolean"||
                      Object.hasOwn(result,"stopped")&&typeof result.stopped!=="boolean"||
                      !result.rows.every((row,i)=>row&&row.name===items[i].name&&
                        ["stored","conflict","prior-reservation","unknown","not-attempted"].includes(row.status)&&
                        (row.status==="stored"?typeof row.id==="string"&&row.id.length>0&&row.sha256===items[i].sha256:
                          !Object.hasOwn(row,"id")&&!Object.hasOwn(row,"sha256"))))throw Error();
                  } catch {
                    if(current())showReceipt(null,false,items);
                    return;
                  } finally {
                    openDeviceBatch.hidden=false;
                  }
                  if(!current())return;
                  if(result.grantExpired)await refreshExpired(result);
                  else showReceipt(result);
                }).dataset.action="baidu-device-batch-confirm";
              }).dataset.action="baidu-device-batch-preview";
            });
            if(openDeviceBatch)openDeviceBatch.dataset.action="baidu-device-batch-open";
          }
          const openUpload=button(actions,t("baiduUploadOpen"),()=>{
            if(!openUpload.isConnected||openUpload.hidden)return;
            const generation=++importLoad;
            const current=()=>generation===importLoad;
            importPanel.replaceChildren();
            const label=add(importPanel,"label",t("baiduUploadFile"));
            const picker=add(label,"input");
            picker.type="file";
            let selection=0;
            picker.addEventListener("change",()=>{selection++});
            button(importPanel,t("baiduUploadReview"),async()=>{
              const selected=++selection;
              const stillSelected=()=>current()&&picker.isConnected&&selected===selection;
              if(!stillSelected())return;
              const file=picker.files?.[0];
              if(!file||file.size<1||file.size>16*1024*1024){report(t("baiduUploadLimit"));return}
              const data=await file.arrayBuffer();
              if(!stillSelected()){new Uint8Array(data).fill(0);return}
              let prepared,digest;
              try{
                digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)),x=>x.toString(16).padStart(2,"0")).join("");
                if(!stillSelected()){new Uint8Array(data).fill(0);return}
                prepared=await(await req(provider,"upload/preview",{name:file.name,sha256:digest,size:file.size,grant:s.baiduDirectoryGrant})).json();
              }catch(e){
                new Uint8Array(data).fill(0);
                if(stillSelected())throw e;
                return;
              }
              if(!stillSelected()){new Uint8Array(data).fill(0);return}
              importPanel.replaceChildren();
              add(importPanel,"p",file.name+" → "+s.folder);
              add(importPanel,"p","SHA-256 "+digest);
              add(importPanel,"p",t(s.baiduScheduleUpload&&!s.baiduAddOnly?"baiduUploadBoundary":"onlyNew"));
              let dispatched=false;
              const cancel=button(importPanel,t("cancelFill"),()=>{
                if(dispatched||!current()||!cancel.isConnected)return;
                new Uint8Array(data).fill(0);importLoad++;importPanel.replaceChildren();
              });
              const original={name:file.name,size:file.size,sha256:digest,grant:s.baiduDirectoryGrant};
              const scope=baiduManualFillScope, revision=disconnectRevision(s);
              let checking=false;
              const confirm=button(importPanel,t("baiduUploadConfirm"),async()=>{
                const live=()=>current()&&confirm.isConnected&&cancel.isConnected&&openUpload.isConnected&&!dispatched;
                if(checking||!live())return;
                checking=true;
                let verified=false;
                try{
                  const reply=await req(provider,"status");
                  const now=reply.status===200&&!reply.redirected&&await reply.json();
                  verified=scope&&scope===baiduManualFillScope&&scope.grant===original.grant&&
                    now?.available===true&&now.authorized===true&&now.connected===true&&!now.awaiting&&
                    (revision!==null?disconnectRevision(now)===revision:
                      s.baiduDisconnectRevision===undefined&&now.baiduDisconnectRevision===undefined)&&
                    typeof scope.folder==="string"&&scope.folder!==""&&scope.folder===s.folder&&
                    now.directory===true&&now.baiduUpload===true&&now.folder===scope.folder&&
                    now.baiduDirectoryGrant===scope.grant&&now.baiduAddOnly===s.baiduAddOnly;
                }catch{ /* An unavailable directory is not permission to send the file. */ }
                checking=false;
                if(!live()){new Uint8Array(data).fill(0);return;}
                if(!verified){
                  new Uint8Array(data).fill(0);
                  const retired=++importLoad;
                  importPanel.replaceChildren();
                  add(importPanel,"p",t("baiduDeviceBatchReviewChanged")).setAttribute("role","status");
                  button(importPanel,t("baiduSetupReload"),()=>{
                    if(retired===importLoad&&openUpload.isConnected)return paint();
                  }).dataset.baiduUploadReload="";
                  return;
                }
                const held=[...deviceReceipts.querySelectorAll("[data-baidu-device-receipt]")];
                if(held.length>=16){
                  const oldest=held.find(row=>row.dataset.baiduDeviceReceipt==="settled");
                  if(!oldest){report(t("fail"));return;}
                  oldest.remove();
                }
                dispatched=true;
                // A submitted upload belongs to this connection, not the next
                // draft in the shared picker. Never reuse its reply on repaint.
                const receipt=add(deviceReceipts,"section");
                receipt.dataset.baiduDeviceReceipt="pending";
                receipt.setAttribute("role","status");
                add(receipt,"p",original.name+" → "+s.folder);
                add(receipt,"p","SHA-256 "+original.sha256);
                const notice=add(receipt,"p",t("checking"));
                const retained=()=>openUpload.isConnected&&receipt.isConnected;
                const showUnconfirmed=message=>{
                  receipt.dataset.baiduDeviceReceipt="unconfirmed";
                  notice.textContent=t(message);
                  offerOriginalCheck(receipt,retained,original,"baiduManualRecovery");
                };
                openUpload.hidden=true;
                cancel.disabled=true;
                try{
                  const reply=await fetch("/api/cloud-storage/baidu/upload/commit",{...base,method:"POST",headers:{"X-Happy-Session":stamp,"Content-Type":"application/octet-stream","X-Happy-Upload-Review":prepared.review},body:data});
                  const result=reply.status===200&&!reply.redirected?await reply.json():null;
                  if(!retained())return;
                  if(result?.status==="stored"&&typeof result.name==="string"&&result.name&&result.sha256===digest&&
                     typeof result.id==="string"&&/^[1-9][0-9]{0,19}$/.test(result.id)&&
                     (result.id.length<20||result.id<="18446744073709551615")) {
                    receipt.dataset.baiduDeviceReceipt="settled";
                    notice.textContent=t("baiduUploadStored")+" "+result.name;
                    add(receipt,"p","ID "+result.id);
                  } else if(result?.status==="conflict"){
                    receipt.dataset.baiduDeviceReceipt="settled";
                    notice.textContent=t("fill-conflict");
                  } else showUnconfirmed(result?.status==="reserved"?"baiduUploadReserved":"baiduUploadUnknown");
                } catch {
                  if(retained())showUnconfirmed("baiduUploadUnknown");
                } finally {
                  new Uint8Array(data).fill(0);
                  if(current()&&confirm.isConnected)importPanel.replaceChildren();
                  openUpload.hidden=false;
                }
              });
              confirm.dataset.action="baidu-upload-confirm";
            });
          });
        }
        if (provider === "google" && s.googleUpload) {
          button(actions,t("googleUploadOpen"),()=>{
            const generation=++importLoad;
            const current=()=>generation===importLoad;
            importPanel.replaceChildren();
            const label=add(importPanel,"label",t("baiduUploadFile"));
            const picker=add(label,"input");
            picker.type="file";
            const describe=async()=>{
              const file=picker.files?.[0];
              if(!file||file.size<1||file.size>16*1024*1024){report(t("baiduUploadLimit"));return null}
              const data=await file.arrayBuffer();
              const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)),x=>x.toString(16).padStart(2,"0")).join("");
              if(!current()){new Uint8Array(data).fill(0);return}
              return {data, input:{name:file.name,sha256:digest,size:file.size}};
            };
            const render=(result, input)=>{
              importPanel.replaceChildren();
              const label={stored:"baiduUploadStored",conflict:"fill-conflict",reserved:"googleUploadReserved",unknown:"googleUploadUnknown"};
              add(importPanel,"p",t(label[result.status]||label.unknown)+(result.name?" "+result.name:""));
              if (result.status==="stored") add(importPanel,"p","SHA-256 "+result.sha256);
              else button(importPanel,t("googleUploadCheck"),async()=>{
                const response=await(await req(provider,"upload/check",input)).json();
                if(current())render(response,input);
              });
            };
            button(importPanel,t("googleUploadCheck"),async()=>{
              const item=await describe();
              if(!item)return;
              new Uint8Array(item.data).fill(0);
              const response=await(await req(provider,"upload/check",item.input)).json();
              if(current())render(response,item.input);
            });
            button(importPanel,t("baiduUploadReview"),async()=>{
              const item=await describe();
              if(!item)return;
              const {data,input}=item;
              let prepared;
              try{prepared=await(await req(provider,"upload/preview",input)).json()}
              catch(e){new Uint8Array(data).fill(0);throw e}
              if(!current()){new Uint8Array(data).fill(0);return}
              importPanel.replaceChildren();
              add(importPanel,"p",input.name+" → "+s.folder);
              add(importPanel,"p","SHA-256 "+input.sha256);
              add(importPanel,"p",t("googleUploadBoundary"));
              const cancel=button(importPanel,t("cancelFill"),()=>{new Uint8Array(data).fill(0);importLoad++;importPanel.replaceChildren()});
              button(importPanel,t("baiduUploadConfirm"),async()=>{
                if(!current())return;
                cancel.disabled=true;
                try{
                  const reply=await fetch("/api/cloud-storage/google/upload/commit",{...base,method:"POST",headers:{"X-Happy-Session":stamp,"Content-Type":"application/octet-stream","X-Happy-Upload-Review":prepared.review},body:data});
                  const result=reply.ok?await reply.json():{status:"unknown"};
                  if(!current())return;
                  render(result,input);
                } catch {
                  if(current())render({status:"unknown"},input);
                } finally {new Uint8Array(data).fill(0);}
              }).dataset.action="google-upload-confirm";
            });
          });
        }
        if (provider==="dropbox" && s.writeAvailable) {
          if (s.writeAuthorized) button(actions,t("fill"),()=>renderDropboxFill("root"));
          else button(actions,t("approveWrite"),async()=>{
            const start=await (await req(provider,"write/begin",{})).json();
            const url=new URL(start.url);
            if(url.protocol!=="https:"||url.host!==host||url.username||url.password||url.pathname!=="/oauth2/authorize")throw Error();
            location.assign(url.href);
          });
        }
        let childUploadTools;
        const uploadEnabled=(ref115 && s.reference115Write) || s.alipanWrite;
        const quarkWrite=quark && !!s.quarkOwnedWrite;
        if (uploadEnabled || quarkWrite || (ali && s.alipanRecovery)) {
          const mark=(el, action)=>el.setAttribute("data-"+(quarkWrite?"quark-owned":ref115?"reference115":"alipan")+"-"+action,"");
          if(quarkWrite) button(actions,t("quarkOwnedPair"),()=>renderBaiduPair("root",s.folder)).dataset.action="quark-owned-pair-open";
          if(uploadEnabled) button(actions,t(ref115?"reference115Pair":"alipanPair"),()=>renderBaiduPair("root",s.folder)).dataset.action=ref115?"115-pair-open":"alipan-pair-open";
          const receipt=(panel, result, checked=false)=>{
            panel.replaceChildren();
            const key=quarkWrite&&result.state==="unknown"?"fill-unknown":quarkWrite&&result.state==="not-started"?"fill-not-applied":ali&&checked?(result.state==="verified"?"alipanCheckVerified":"alipanCheckUnknown"):"reference115-"+result.state;
            const line=add(panel,"p",t(key)+(result.name?" · "+result.name:""));
            line.setAttribute("role","status");line.setAttribute("data-"+(quarkWrite?"quark-owned":ref115?"reference115":"alipan")+"-result",result.state);
          };
          const readReference115Expiry=async()=>{
            clearCurrentView();
            pairScheduleView({});
            uploadScheduleView({});
            const page=pageGeneration;
            context.textContent=t("reference115Expired");
            let now;
            try {
              const reply=await req(provider,"status");
              if(reply.status===200&&!reply.redirected)now=await reply.json();
            }catch{ /* Do not assume the current grant on a failed read. */ }
            if(page!==pageGeneration)return;
            if(now?.available===true&&now.connected===false&&!now.authorized&&
               now.folder===s.folder&&now.referenceOrigin===s.referenceOrigin){
              await paint(null,now);
              if(pageGeneration===page+1)report(t("reference115Expired"));
            }else{
              const retry=button(actions,t("baiduSetupReload"),()=>{
                if(page===pageGeneration&&retry.isConnected)return paint();
              });
            }
          };
          const uploadAt=(container, selection="", expected=s.folder)=>mark(button(container,t(selection?"alipanUploadChild":quarkWrite?"quarkOwnedWriteOpen":ref115?"reference115Upload":"alipanUpload"),()=>{
            const generation=pageGeneration, turn=++importLoad;
            const current=()=>generation===pageGeneration&&turn===importLoad;
            importPanel.replaceChildren();
            add(importPanel,"p",t(selection?"alipanChildWriteScope":quarkWrite?"quarkOwnedWriteScope":"reference115WriteScope"));
            const input=add(importPanel,"input");
            input.type="file";mark(input,"upload");
            mark(button(importPanel,t("baiduUploadReview"),async()=>{
              if(!current())return;
              const file=input.files?.[0];
              if(!file || file.size<1 || file.size>16*1024*1024)throw Error();
              const reviewing=()=>current()&&(!ref115||(input.isConnected&&input.files?.[0]===file));
              const data=await file.arrayBuffer();
              try {
                const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)),v=>v.toString(16).padStart(2,"0")).join("");
                if(ref115&&!reviewing())return;
                const result=await(await req(provider,"write/preview",{name:file.name,sha256:hash,size:file.size,...(selection?{selection}:{})})).json();
                if(!reviewing())return;
                if (!/^[A-Za-z0-9_-]{43}$/.test(result.review) || result.folder!==expected)throw Error();
                importPanel.replaceChildren();
                add(importPanel,"p",file.name+" → "+result.folder);
                const confirm=button(importPanel,t("baiduUploadConfirm"),async()=>{
                  if(!current())return;
                  try {
                    const raw=await fetch("/api/cloud-storage/"+provider+"/write/commit",{...base,method:"POST",headers:{"X-Happy-Session":stamp,"Content-Type":"application/octet-stream","X-Happy-Upload-Review":result.review},body:file});
                    const out=raw.ok?await raw.json():{state:"unknown",name:file.name};
                    if(current())receipt(importPanel,out);
                  } catch {if(current())receipt(importPanel,{state:"unknown",name:file.name});}
                });
                mark(confirm,"confirm");
              } catch(error) {
                if(!reviewing())return;
                if(!ref115||!error?.referenceExpired){
                  receipt(importPanel,{state:"not-started",name:file.name});
                  return;
                }
                await readReference115Expiry();
              }
              finally {new Uint8Array(data).fill(0);}
            }),"preview");
          }),selection?"child-open":"open");
          const checkLabel=t(quarkWrite?"quarkOwnedWriteCheck":ref115?"reference115Check":"alipanCheck");
          const recoveryCheckAt=(container,selection="")=>{
            const live=()=>open.isConnected&&!open.hidden&&paintID===paintRequest&&
              !document.hidden&&s.connected&&s.authorized;
            const open=button(container,checkLabel,()=>{
              if(!live())return;
              const generation=pageGeneration, turn=++importLoad;
              importPanel.replaceChildren();
              add(importPanel,"p",t("alipanCheckScope"));
              const input=add(importPanel,"input");
              input.type="text";input.maxLength=255;mark(input,"check-name");
              input.setAttribute("aria-label",checkLabel);
              let checking=false;
              mark(button(importPanel,t("checking"),async()=>{
                const name=input.value;
                const reviewed=()=>generation===pageGeneration&&turn===importLoad&&
                  live()&&input.isConnected&&input.value===name;
                if(checking||!name.trim()||!reviewed())return;
                checking=true;
                try{
                  const response=await req(provider,"write/check",{name,...(selection?{selection}:{})});
                  const reply=await response.json();
                  if(!reviewed())return;
                  // A single read proves only this original file. Never show a
                  // provider identifier, digest or permission to resume a job.
                  const verified=response.status===200&&!response.redirected&&reply?.name===name&&
                    reply.state==="verified"&&typeof reply.sha256==="string"&&/^[a-f0-9]{64}$/.test(reply.sha256);
                  receipt(importPanel,{name,state:verified?"verified":"unknown"},true);
                }finally{checking=false}
              }),"check-submit");
            });
            mark(open,selection?"child-check":"check");
          };
          const checkAt=ali&&s.alipanRecovery&&!s.alipanWrite?recoveryCheckAt:(container,selection="")=>mark(button(container,checkLabel,()=>{
            const generation=pageGeneration, turn=++importLoad;
            importPanel.replaceChildren();
            if(quarkWrite || ali)add(importPanel,"p",t(quarkWrite?"quarkOwnedWriteCheckScope":"alipanCheckScope"));
            const input=add(importPanel,"input");
            input.type="text";input.maxLength=255;mark(input,"check-name");
            input.setAttribute("aria-label",checkLabel);
            mark(button(importPanel,t("checking"),async()=>{
              const name=input.value;
              const reviewed=()=>generation===pageGeneration&&turn===importLoad&&input.isConnected&&input.value===name;
              if(ref115&&!reviewed())return;
              try{
                const reply=await(await req(provider,"write/check",{name,...(selection?{selection}:{})})).json();
                if(ref115?reviewed():generation===pageGeneration&&turn===importLoad)receipt(importPanel,reply,true);
              }catch(error){
                if(!ref115)throw error;
                if(!reviewed())return;
                if(error?.referenceExpired)await readReference115Expiry();
                else receipt(importPanel,{name,state:"unknown"},true);
              }
            }),"check-submit");
          }),selection?"child-check":"check");
          if(uploadEnabled || quarkWrite) uploadAt(actions);
          checkAt(actions);
          if(ali) childUploadTools=(at,selection,path)=>{
            if(uploadEnabled) uploadAt(at,selection,path);
            checkAt(at,selection);
            if(uploadEnabled) button(at,t("alipanPairChild"),()=>renderBaiduPair("root",selection,path)).dataset.action="alipan-child-pair-open";
          };
        }
        const browse = async (handle="") => {
          if (quark) report("");
          const nested = ali && s.alipanQR;
          const generation = ++pageGeneration;
          if(provider==="baidu"){
            for(const view of [scheduleView,uploadScheduleView,pairScheduleView])view.retireBaiduChoice();
          }
          importLoad++;
          importPanel.replaceChildren();
          rows.replaceChildren();
          exportPanel.replaceChildren();
          if (nested) {
            pairScheduleView.selectRemote(null,s.folder);
            uploadScheduleView.selectRemote(null,s.folder);
            alipanLocation.replaceChildren();
            fill.replaceChildren();
            folderLoad++;
            for (const el of actions.querySelectorAll("[data-alipan-open],[data-alipan-check],[data-action=alipan-pair-open]")) el.hidden=true;
          }
          const refError=async(e,turn=importLoad)=>{
            if(generation!==pageGeneration)return;
            if(open115)return retire115(generation,s.folder,e,"official115ListRefused");
            if(openAli&&e?.alipanReadRefused){
              // Read Happy's status once. Never replay the transfer or start OAuth here.
              if(turn!==importLoad)return;
              const now=await readAlipanGrant(s.folder,true,true,true);
              if(generation!==pageGeneration||turn!==importLoad)return;
              const replacement=aliReviewFor(now);
              const changed=now&&(!now.connected||replacement&&replacement.revision!==aliReviewFor(s)?.revision);
              if(changed&&!importPanel.children.length&&!aliCopies.some(x=>x.turn===turn||x.state!=="stored")){
                // Paint only the new local snapshot. Never run the refused
                // read against a replacement or start a pending approval.
                await paint(null,now);
                if(pageGeneration===generation+1&&importLoad===turn+1)
                  report(t(replacement?"alipanOpenReadRefused":now.awaiting?"alipanOpenPending":"alipanOpenReconnect"));
                return;
              }
            }
            if(quark||openAli){rows.replaceChildren();report(t(openAli?"alipanOpenReadRefused":"quarkOwnedReadRefused"));return;}
            if(provider==="baidu" && e?.status===410){
              await paint();
              if(pageGeneration===generation+1)report(t("baiduBrowseGrantExpired"));
              return;
            }
            if(!ref115)throw e;
            rows.replaceChildren();
            if(e.status===410){await paint();report(t("reference115Expired"));}
            else report(t(e.status===503?"reference115Unavailable":"reference115ReadRefused"));
          };
          // A session may acquire a replacement reader while this tab is open.
          // Check local custody on both sides of the one requested listing.
          const currentAliList=()=>generation===pageGeneration&&listButton.isConnected&&!document.hidden;
          const alipanListReview=openAli?aliReviewFor(s):null;
          const baiduDirectoryBrowse=provider==="baidu"&&s.directory===true;
          const baiduListReview=baiduDirectoryBrowse&&typeof s.baiduDirectoryGrant==="string"&&
            /^[A-Za-z0-9_-]{43}$/.test(s.baiduDirectoryGrant)?{grant:s.baiduDirectoryGrant}:null;
          if(baiduDirectoryBrowse&&!baiduListReview){
            report(t("baiduDownloadRebrowse"));
            return;
          }
          const verifyAliList=async()=>{
            const original=alipanListReview;
            if(!currentAliList())return false;
            const now=original&&await readAlipanGrant(original.folder,true,true,true);
            if(!currentAliList())return false;
            if(original&&aliReviewFor(now)?.revision===original.revision)return true;
            if(now&&!aliCopies.length)await paint(null,now);
            if(generation===pageGeneration||generation+1===pageGeneration)report(t("alipanOpenReadRefused"));
            return false;
          };
          if(openAli&&(!await verifyAliList()||!currentAliList()))return;
          let snapshot;
          try {
            const response=await (nested ? req(provider,"folder/list",{handle}) : req(provider,"list",undefined,alipanListReview||baiduListReview));
            if(baiduListReview&&(response.status!==200||response.redirected===true))throw Error();
            if(openAli&&(response.status!==200||response.redirected!==false||
               response.url!==window.location.origin+"/api/cloud-storage/alipan-open/list"))throw Error();
            snapshot=await response.json();
          }
          catch(e){
            if(baiduListReview&&e?.status===412){
              if(generation!==pageGeneration||!listButton.isConnected)return;
              // Read local status only. The old click must never browse a
              // replacement grant, even if its directory name is unchanged.
              listButton.remove();
              await paint();
              if(pageGeneration===generation+1)report(t("baiduDownloadRebrowse"));
            }else await refError(e);
            return;
          }
          if (generation !== pageGeneration) return;
          if(openAli&&(!await verifyAliList()||!currentAliList()))return;
          if(ref115||quark||openAli)report("");
          if (snapshot.coverage !== "authorized-subset" || !Array.isArray(snapshot.entries)) throw Error();
          if (nested) {
            if (!Array.isArray(snapshot.path) || !snapshot.path.every(part=>typeof part==="string") ||
                typeof snapshot.up!=="string") throw Error();
            const isChild = snapshot.path.length>0;
            if (isChild) {
              report("");
              const path=[s.folder,...snapshot.path].join(" / ");
              add(alipanLocation,"p",t("folder")+path);
              const selectable=!!childUploadTools && /^ali-view\.[A-Za-z0-9_-]{32}$/.test(snapshot.selection||"");
              add(alipanLocation,"p",t(selectable && uploadEnabled?"alipanChildWriteScope":"alipanChildReadOnly"));
              if (selectable) {
                childUploadTools(alipanLocation,snapshot.selection,path);
                if(uploadEnabled){pairScheduleView.selectRemote(snapshot.selection,path);uploadScheduleView.selectRemote(snapshot.selection,path);}
              }
              button(alipanLocation,t("alipanParent"),()=>generation===pageGeneration&&browse(snapshot.up)).dataset.action="alipan-folder-up";
            }
            if (!isChild){pairScheduleView.selectRemote("",s.folder);uploadScheduleView.selectRemote("",s.folder);}
            for (const el of actions.querySelectorAll("[data-alipan-open],[data-alipan-check],[data-action=alipan-pair-open]")) el.hidden=isChild;
          }
          if (!snapshot.entries.length) add(rows, "li", t("empty"));
          // The server pins a single read operation, not the connection
          // displayed before a different tab reauthorized this session.
          // Recheck locally before dispatch and after hashing, never retry.
          let attachmentsClosed=false;
          const attachmentCurrent=()=>generation===pageGeneration&&!attachmentsClosed;
          const retireAttachments=expired=>{
            if(!attachmentCurrent())return;
            attachmentsClosed=true;
            // The same retired listing also supplied any unsent local picker.
            // Invalidate a delayed folder reply, not an already sent receipt
            // or a separate device-to-cloud upload in the shared panel.
            if(baiduImports){
              listButton.remove();
              if(pendingBaiduSingle===importLoad||pendingBaiduBatch===importLoad){
                importLoad++;
                pendingBaiduSingle=pendingBaiduBatch=null;
                importPanel.replaceChildren();
              }
            }
            rows.replaceChildren();
            exportPanel.replaceChildren();
            // Keep any separate import results visible until explicit reload.
            report(t(expired?"baiduBrowseGrantExpired":"baiduDownloadRebrowse"));
            const reload=button(exportPanel,t("baiduSetupReload"),()=>{
              if(generation===pageGeneration&&reload.isConnected)return paint();
            });
            reload.dataset.baiduAttachmentReload="";
          };
          const checkAttachment=provider==="baidu"?async(stillSelected=attachmentCurrent)=>{
            if(!attachmentCurrent())return false;
            const revision=disconnectRevision(s);
            if(revision&&s.available===true&&typeof s.folder==="string"&&s.folder){
              try{
                const reply=await req(provider,"status");
                const now=reply.status===200&&!reply.redirected&&await reply.json();
                if(now?.available===true&&disconnectRevision(now)===revision&&now.folder===s.folder&&
                   (s.directory===true?now.directory===true&&typeof s.baiduDirectoryGrant==="string"&&
                    /^[A-Za-z0-9_-]{43}$/.test(s.baiduDirectoryGrant)&&s.baiduDirectoryGrant===now.baiduDirectoryGrant:
                    [s,now].every(x=>(x.directory===undefined||x.directory===false)&&!Object.hasOwn(x,"baiduDirectoryGrant"))))
                  return attachmentCurrent();
              }catch{ /* No proof of the selected authorization. */ }
            }
            if(stillSelected())retireAttachments(false);
            return false;
          }:null;
          const importReview=baiduImports?Object.freeze({folder:s.folder,revision:disconnectRevision(s),grant:s.baiduDirectoryGrant||""}):null;
          const selected = new Map();
          const checkboxes = [];
          let busy = false;
          let exportButton, batchButton, batchScope;
          const updateSelection = () => {
            const bytes = [...selected.values()].reduce((total, file) => total + file.bytes, 0);
            exportButton.disabled = busy || !selected.size || selected.size > 8 || bytes > 32 * 1024 * 1024;
            exportButton.textContent = t("export") + " (" + selected.size + ")";
            if(batchButton) {
              const outsideCurrent=provider==="google" && [...selected.keys()].some(id=>!s.googleImportIds?.includes(id));
              batchButton.disabled=exportButton.disabled||outsideCurrent;
              batchButton.textContent=t("batchOpen")+" ("+selected.size+")";
              if(batchScope)batchScope.hidden=!outsideCurrent;
            }
            for (const box of checkboxes) box.disabled = busy;
          };
          for (const file of snapshot.entries) {
            const row = add(rows, "li");
            if (file.kind === "binary") {
              const size = file.bytes ?? 0;
              if (provider!=="alipan-reference" && !openAli && !open115 && !ref115 && !quark && Number.isSafeInteger(size) && size >= 0 && size <= 16 * 1024 * 1024) {
                const label = add(row, "label");
                const checkbox = add(label, "input");
                checkbox.type = "checkbox";
                checkbox.value = file.id;
                add(label, "span", file.name);
                checkboxes.push(checkbox);
                checkbox.addEventListener("change", () => {
                  if (provider==="baidu" && (generation!==pageGeneration || !checkbox.isConnected)) return;
                  if (provider==="baidu" && pendingBaiduBatch===importLoad) {
                    pendingBaiduBatch=null;
                    importLoad++;
                    importPanel.replaceChildren();
                  }
                  if (checkbox.checked) selected.set(file.id, {...file, bytes: size});
                  else selected.delete(file.id);
                  updateSelection();
                });
                if (provider === "baidu" && !installedBaiduReadonly) button(row,t("importChoose"),()=>attachmentCurrent()&&row.isConnected&&renderSingleImport("root",[],{...file,bytes:size},generation,s.folder,null,{
                  check:checkAttachment,
                  review:importReview
                })).dataset.action="baidu-import-choose";
              } else add(row, "span", file.name);
              if(openAli && (typeof file.id!=="string" || !file.id || typeof file.name!=="string" || !file.name ||
                 typeof file.version!=="string" || !/^ali-v1\.[0-9a-f]{64}$/.test(file.version))) {
                add(row,"span",t("alipanOpenReadRefused"));
                continue;
              }
              if(open115 && (typeof file.id!=="string" || !/^[1-9][0-9]{0,19}$/.test(file.id) ||
                typeof file.name!=="string" || !file.name || typeof file.version!=="string" ||
                !/^[0-9a-f]{40}:-?[0-9]+$/.test(file.version) || !Number.isSafeInteger(size) ||
                size<0 || size>16*1024*1024)) continue;
              if(open115&&callback115Status(s,s.folder,device115Mode)&&s.connected&&s.official115ReadRevision){
                const selected={id:file.id,name:file.name,kind:file.kind,bytes:size,version:file.version};
                const approval={readRevision:s.official115ReadRevision};
                button(row,t("importChoose"),()=>row.isConnected&&
                  renderSingleImport("root",[],selected,generation,s.folder,null,approval)).dataset.action=provider+"-import-choose";
              }
              if((provider==="alipan-reference"||openAli&&aliReviewFor(s)||ref115||quark) && file.id && Number.isSafeInteger(size) && size>=0 && size<=16*1024*1024)
                button(row,t("importChoose"),()=> (!(openAli||open115)||row.isConnected)&&renderSingleImport("root",[],{...file,bytes:size},generation,s.folder,null,openAli?{review:aliReviewFor(s)}:null)).dataset.action=provider+"-import-choose";
              if ((!quark || file.id) && (!openAli || aliReviewFor(s) && Number.isSafeInteger(size) && size>=0 && size<=16*1024*1024)) button(row, t("download"), async () => {
                if (generation !== pageGeneration || ((openAli||open115)&&!row.isConnected)) return;
                const turn=importLoad;
                try {
                  if(openAli){
                    const reviewed={id:file.id,name:file.name,kind:file.kind,version:file.version,bytes:size};
                    const original=aliReviewFor(s);
                    const current=()=>attachmentCurrent()&&row.isConnected&&!document.hidden;
                    // A valid digest is not proof this tab still owns the original grant.
                    // Never replay a click, even for a replacement in the same folder.
                    const check=async()=>{
                      if(!original||!current())return false;
                      const now=await readAlipanGrant(original.folder,true,true,true);
                      if(!current())return false;
                      if(aliReviewFor(now)?.revision===original.revision)return true;
                      rows.replaceChildren();
                      if(now&&turn===importLoad&&!importPanel.children.length&&!aliCopies.length)await paint(null,now);
                      if(generation===pageGeneration||generation+1===pageGeneration)report(t("alipanOpenReadRefused"));
                      return false;
                    };
                    if(!await check()||!current())return;
                    const response=await req(provider,"download-pinned",{folder:original.folder,readRevision:original.revision,selected:reviewed});
                    if(response.status!==200 || response.redirected!==false ||
                      response.url!==window.location.origin+"/api/cloud-storage/alipan-open/download-pinned" ||
                      response.headers.get("X-Happy-Alipan-ID")!==reviewed.id ||
                      response.headers.get("X-Happy-Alipan-Version")!==reviewed.version ||
                      decodeURIComponent(response.headers.get("X-Happy-Alipan-Name")||"")!==reviewed.name ||
                      response.headers.get("Content-Length")!==String(reviewed.bytes)) throw Error();
                    await saveVerified(response,reviewed.name,"application/octet-stream",
                      current,check,null,reviewed.bytes);
                    return;
                  }
                  if(open115){
                    const selected={id:file.id,name:file.name,kind:file.kind,bytes:size,version:file.version};
                    const current=()=>attachmentCurrent()&&row.isConnected;
                    const check=()=>check115Download(s,generation,current);
                    if(!await check()||!current()||document.hidden)return;
                    const response=await req(provider,"download-pinned",{
                      folder:s.folder,readRevision:s.official115ReadRevision,selected,
                    });
                    if(response.status!==200 || response.redirected!==false ||
                      response.url!==window.location.origin+"/api/cloud-storage/115-open/download-pinned" ||
                      response.headers.get("X-Happy-115-ID")!==selected.id ||
                      response.headers.get("X-Happy-115-Version")!==selected.version ||
                      decodeURIComponent(response.headers.get("X-Happy-115-Name")||"")!==selected.name ||
                      response.headers.get("Content-Length")!==String(selected.bytes)) throw Error();
                    await saveVerified(response,selected.name,"application/octet-stream",()=>current()&&!document.hidden,check,selected);
                    return;
                  }
                  const selected = provider === "baidu"
                    ? {id: file.id, selected: {id: file.id, name: file.name, kind: file.kind, bytes: size,...(file.version?{version:file.version}:{})}}
                    : {id: file.id};
                  if(checkAttachment&&(!await checkAttachment()||!attachmentCurrent()))return;
                  const response = await req(provider, "download", selected,baiduListReview);
                  await saveVerified(response, file.name, "application/octet-stream", attachmentCurrent, checkAttachment);
                } catch(e) {
                  if (open115) {
                    if(attachmentCurrent())await retire115(generation,s.folder,e,"baiduDownloadRebrowse");
                    return;
                  }
                  if (checkAttachment&&!attachmentCurrent())return;
                  if (checkAttachment&&e?.status===410)return retireAttachments(true);
                  if (baiduListReview&&e?.status===412)return retireAttachments(false);
                  if (provider === "baidu" && e?.status === 409 && generation === pageGeneration)
                    report(t("baiduDownloadRebrowse"));
                  else if(!openAli||row.isConnected)await refError(e,turn);
                }
              }).dataset.action=provider+"-download";
            } else {
              add(row, "span", file.name);
              if (nested && file.kind === "folder" && file.id) {
                const open=button(row,t("alipanEnter"),()=>generation===pageGeneration&&browse(file.id));
                open.dataset.action="alipan-folder-open";
                open.setAttribute("aria-label",t("alipanEnter")+" "+file.name);
              }
              if (provider === "google" && file.kind === "native-document" &&
                  s.googleImportIds?.includes(file.id) && ["docx", "xlsx", "pptx"].includes(file.documentExport)) {
                const extension = file.documentExport;
                button(row, t("download") + " (." + extension + ")", async () => {
                  if (generation !== pageGeneration) return;
                  const response = await req(provider, "document-download",
                    {id: file.id, name: file.name, version: file.version, extension});
                  await saveVerified(response, file.name + "." + extension, "application/octet-stream", () => generation === pageGeneration);
                }).dataset.action = "google-document-download";
              }
            }
          }
          if (checkboxes.length && provider!=="alipan-reference" && !ref115) {
            add(exportPanel, "p", t("exportLimit"));
            exportButton = add(exportPanel, "button", t("export"));
            exportButton.type = "button";
            exportButton.addEventListener("click", async () => {
              if (generation !== pageGeneration || busy || exportButton.disabled) return;
              const files = [...selected.values()];
              busy = true;
              updateSelection();
              try {
                if(checkAttachment&&(!await checkAttachment()||!attachmentCurrent()))return;
                const response = await req(provider, "export", {selected: files},baiduListReview);
                await saveVerified(response, "Happy-" + provider + "-export.zip", "application/zip", attachmentCurrent, checkAttachment);
              } catch(e) {
                if(checkAttachment&&e?.status===410)return retireAttachments(true);
                if(baiduListReview&&e?.status===412)return retireAttachments(false);
                if (attachmentCurrent()) report(t("exportFail"));
              } finally {
                busy = false;
                updateSelection();
              }
            });
            if ((provider==="baidu"&&!installedBaiduReadonly) || provider==="dropbox" || (provider==="google"&&s.googleImport)) {
              if(provider==="google"){batchScope=add(exportPanel,"p",t("googleBatchScope")); batchScope.hidden=true;}
              batchButton=button(exportPanel,t("batchOpen"),
                ()=>(!baiduImports||attachmentCurrent())&&renderCloudBatch("root",[],[...selected.values()],generation,null,{review:importReview}));
            }
            updateSelection();
          }
        };
        const listButton=button(actions,t("browse"),()=> (!(openAli||open115||provider==="baidu")||listButton.isConnected)&&browse());
        listButton.dataset.action=provider+"-browse";
        const disconnect=button(actions, t("disconnect"), async () => {
          if(open115){
            if(!disconnect.isConnected)return;
            const readRevision=s.official115ReadRevision;
            const current=callback115Status(s,s.folder,s.official115Device===true)&&s.connected&&readRevision;
            return close115(current?{readRevision}:null);
          }
          if(openAli){
            if(!disconnect.isConnected)return;
            if(s.connected!==true||s.authorized!==true||typeof s.folder!=="string"||
               !/^[A-Za-z0-9_-]{1,192}$/.test(s.folder)||s.folder==="root"){
              report(t("alipanOpenDisconnectUnknown"));
              return;
            }
            const review=aliReviewFor(s);
            // Retire this view synchronously. An acknowledgement alone says
            // nothing about a later grant, and a lost reply is not a retry.
            clearCurrentView();
            const generation=pageGeneration;
            context.textContent=t("checking");
            report(t("checking"));
            let drainUnconfirmed=false;
            const check=async()=>{
              const now=await readAlipanGrant(s.folder,true,true,true);
              if(generation!==pageGeneration)return;
              if(now&&(!now.connected||aliReviewFor(now))){
                await paint(null,now);
                if(pageGeneration===generation+1){
                  const label=t(now.connected?"alipanOpenStillConnected":now.awaiting?"alipanOpenPending":"alipanOpenReconnect");
                  report(drainUnconfirmed&&!now.connected&&!now.awaiting?label+" · "+t("baiduStopUnconfirmed"):label);
                }
                return;
              }
              context.textContent=t("alipanOpenDisconnectUnknown");
              report(context.textContent);
              const retry=button(actions,t("alipanOpenRecheck"),async()=>{
                if(generation!==pageGeneration||!retry.isConnected)return;
                retry.remove();
                context.textContent=t("checking");
                await check();
              });
            };
            if(review){
              try{await req(provider,"disconnect",review);}
              catch(error){drainUnconfirmed=error?.status===409; /* Query Happy, not the provider. */ }
            }
            if(generation===pageGeneration)await check();
            return;
          }
          if(provider==="baidu"){
            if(!disconnect.isConnected||baiduDisconnect)return;
            if(pendingLocalStop){report(t("checking"));return;}
            // Never acquire a later revision to act on an earlier click.
            const revision=disconnectRevision(s);
            baiduDisconnect={pending:true,acknowledged:false,directory:s.directory===true,
              notice:revision?"baiduDisconnectUnconfirmed":"baiduDisconnectNoChange"};
            // Invalidate the old page, outstanding reads and all three
            // schedule pickers before the first await, not after a reply.
            paintRequest++;
            setupRequest++;
            clearCurrentView();
            reloadBaiduActions?.remove();
            displayedBaiduUpload=null;
            openBaiduScheduleCheck=null;
            baiduManualFillScope=null;
            localPair.replaceChildren();
            clearOutboundRecoveryNotice();
            scheduleView({});uploadScheduleView({});pairScheduleView({});
            context.textContent=t("checking");
            if(revision){
              try{
                const response=await req(provider,"disconnect",{revision});
                baiduDisconnect.acknowledged=response.status===200&&!response.redirected&&(await response.json())?.disconnected===true;
              }catch(error){
                // RPC loss or old server conflict codes cannot prove revocation.
                if(error?.disconnectNotice)baiduDisconnect.notice=error.disconnectNotice;
              }
            }
            baiduDisconnect.pending=false;
            await paint();
            return;
          }
          pageGeneration++;
          await req(provider, "disconnect", {});
          await paint();
          report(t("disconnected").replace("{name}",label));
        });
        if(provider==="baidu"){
          if(s.directory)disconnect.dataset.baiduDirectoryDisconnect="";
          else disconnect.dataset.baiduReadDisconnect="";
        }
      } catch(error) {
        if(paintID!==paintRequest)return;
        if(cold){
          if(cold.ticket===setupRequest&&cold.previous===displayedColdPair)report(t("baiduSetupUnavailable"));
          return;
        }
        if(baiduDisconnect){
          actions.replaceChildren();
          context.textContent=t(baiduDisconnect.notice);
          report(context.textContent);
          const retry=button(actions,t("baiduDisconnectRecheck"),async()=>{
            if(!retry.isConnected||!baiduDisconnect)return;
            retry.remove();
            await paint();
          });
          retry.dataset.baiduDisconnectRecheck="";
        }else if(provider==="baidu"&&pageGeneration===0&&(!error?.status||error.status===503)){
          retryFirstStatus=true;
          context.textContent=t("baiduSetupUnavailable");
        }else context.textContent = t("owner");
      }
    };
    await paint();
  }
})();
