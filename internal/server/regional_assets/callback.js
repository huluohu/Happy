"use strict";
(async () => {
  const t = window.happyRegionalTranslate || (key => key);
  const {origin,searchParams:query} = new URL(location.href);
  history.replaceState(null, "", location.pathname);
  const message = document.getElementById("status");
  let retired=false;
  const current=()=>!retired&&message.isConnected;
  const exact = (r,path) => r.status===200 && r.redirected===false && r.url===origin+path;
  const aliStatus = async (response,path) => {
    if(!exact(response,path))return;
    const s=await response.json();
    if(s?.available!==true||typeof s.folder!=="string"||s.folder==="root"||
       !/^[A-Za-z0-9_-]{1,192}$/.test(s.folder))return;
    const keys=Object.keys(s);
    if(s.connected===true&&s.authorized===true&&keys.length===5&&
       typeof s.officialAlipanReadRevision==="string"&&/^[a-f0-9]{64}$/.test(s.officialAlipanReadRevision))return s;
    if(s.connected===false&&(keys.length===3||(keys.length===4&&s.awaiting===true)))return s;
  };
  // A later local connection is not proof that this callback succeeded.
  // Only the first matching readback can complete navigation. Manual checks
  // never consume a second authorization code or start another exchange.
  const finishAlipan = async (base,stamp,exchange) => {
    const prefix="/api/cloud-storage/alipan-open/";
    let receipt;
    try{receipt=await aliStatus(await exchange,prefix+"complete");}catch{ /* No receipt. */ }
    const check=async original=>{
      if(!current())return;
      let now;
      try{
        const path=prefix+"status";
        now=await aliStatus(await fetch(path,{...base,headers:{"X-Happy-Session":stamp}}),path);
      }catch{ /* Local status remains unknown. */ }
      if(!current())return;
      if(original?.connected&&now?.connected&&original.folder===now.folder&&
         original.officialAlipanReadRevision===now.officialAlipanReadRevision){
        location.replace("/cloud-storage");
        return;
      }
      message.textContent=t(!now?"alipanReturnUnknown":now.connected?"alipanReturnConnected":
        now.awaiting?"alipanReturnPending":"alipanReturnIdle");
      const button=document.createElement("button");
      button.type="button";
      button.textContent=t("alipanOpenRecheck");
      button.addEventListener("click",async()=>{
        if(!current()||!button.isConnected)return;
        button.remove();
        message.textContent=t("checking");
        await check();
      });
      message.after(button);
    };
    await check(receipt);
  };
  try {
    const provider = location.pathname.split("/")[3];
    const phase = provider === "dropbox" && location.pathname.split("/")[4] === "write" ? "write/" : "";
    if (!["google", "baidu", "dropbox", "115-reference", "115-open", "alipan-reference", "alipan-open"].includes(provider)) throw Error();
    for (const key of query.keys()) {
      if (!["state", "code", "scope", "authuser", "prompt", "error", "error_description", "iss"].includes(key) ||
          query.getAll(key).length !== 1) throw Error();
    }
    if (query.has("error") || (query.has("iss") &&
        (provider !== "google" || query.get("iss") !== "https://accounts.google.com"))) throw Error();
    const state = query.get("state") || "";
    const code = query.get("code") || "";
    if (!/^[\w-]{43}$/.test(state) || !code || code.length > 8192) throw Error();
    const base = {credentials: "same-origin", cache: "no-store", redirect: "error"};
    if (provider==="alipan-open")window.addEventListener?.("pagehide",()=>{retired=true;},{once:true});
    const authenticated = await fetch("/api/state", base);
    if (!authenticated.ok || (provider==="alipan-open"&&!exact(authenticated,"/api/state"))) throw Error();
    const {sessionStamp} = await authenticated.json();
    if (!sessionStamp) throw Error();
    if (provider==="alipan-open"&&!current())return;
    const exchange = fetch("/api/cloud-storage/" + provider + "/" + phase + "complete", {
      ...base, method: "POST", headers: {"Content-Type": "application/json", "X-Happy-Session": sessionStamp},
      body: JSON.stringify({state, code})
    });
    if (provider==="alipan-open")return finishAlipan(base,sessionStamp,exchange);
    const completed=await exchange;
    if (!completed.ok) throw Error();
    location.replace("/cloud-storage");
  } catch {
    message.textContent = t("consentfail");
  }
})();
