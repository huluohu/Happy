<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { Locale } from "./preferences";

const props=defineProps<{active:boolean; blocked:boolean;locale:Locale}>();
const emit=defineEmits<{unauthorized:[]}>();
type Device={id:string;label:string;expires:string;revoked:boolean};
type View={revision:number;host?:string;listen?:string;devices:Device[]};
type Response={state:View;pfx?:string};
const language: Record<Locale,readonly string[]> = {
  "zh-Hans":["浏览器设备证书","设备名称","导出密码（至少 12 个字符）","签发并下载 PFX","保护的 HTTPS 站点","监听地址","启用设备验证","已撤权","撤销设备","确认撤权","停用站点验证","确认停用","操作没完成，请刷新后核对。","明确授权本次更改","妥善保存下载的 PFX 和密码；Happy 不保留设备私钥。","刷新","取消"],
  "zh-Hant":["瀏覽器裝置憑證","裝置名稱","匯出密碼（至少 12 個字元）","簽發並下載 PFX","受保護的 HTTPS 網站","監聽位址","啟用裝置驗證","已撤權","撤銷裝置","確認撤權","停用網站驗證","確認停用","操作未完成，請重新整理後查證。","明確授權此次變更","請妥善保存 PFX 與密碼；Happy 不保留裝置私鑰。","重新整理","取消"],
  "lzh-Hant":["瀏覽器器憑","器之名","匯出之密（至少十二字元）","頒而取 PFX","所護 HTTPS 之站","監聽之址","啟器驗","許已撤","撤其器許","允撤其許","止站驗","允止","事未成，請更而核之。","明許此次之更","善藏 PFX 與其密；Happy 不留器之私鑰。","更新","罷"],
  en:["Browser device certificates","Device name","Export password (at least 12 characters)","Issue and download PFX","Protected HTTPS hostname","Listener address","Require device certificates","Revoked","Revoke device","Confirm revocation","Turn off site protection","Confirm turn off","The change did not complete. Refresh to check.","Authorize this change","Keep the PFX and password safe. Happy does not retain the device private key.","Refresh","Cancel"],
  fr:["Certificats d’appareil","Nom de l’appareil","Mot de passe d’export (12 caractères min.)","Émettre et télécharger le PFX","Site HTTPS protégé","Adresse d’écoute","Exiger un certificat","Révoqué","Révoquer l’appareil","Confirmer la révocation","Désactiver la protection","Confirmer la désactivation","Modification inachevée. Actualisez pour vérifier.","Autoriser la modification","Gardez le PFX et son mot de passe. Happy ne conserve pas la clé privée.","Actualiser","Annuler"],
  eo:["Atestiloj de retumilaj aparatoj","Nomo de aparato","Eksporta pasvorto (almenaŭ 12 signoj)","Eldoni kaj elŝuti PFX","Protektita HTTPS-gastiganto","Aŭskulta adreso","Postuli aparatan atestilon","Revokita","Revoki aparaton","Konfirmi revokon","Malŝalti protekton","Konfirmi malŝalton","La ŝanĝo ne finiĝis. Refreŝigu por kontroli.","Rajtigi la ŝanĝon","Gardu la PFX kaj ĝian pasvorton. Happy ne konservas la privatan ŝlosilon.","Refreŝigi","Nuligi"],
};
const replacement: Record<Locale,readonly [string,string,string]> = {
  "zh-Hans":["重签证书","新证书签发后，此设备的旧证书立即失效。","确认重签并下载"],
  "zh-Hant":["重簽憑證","新憑證簽發後，此裝置的舊憑證立即失效。","確認重簽並下載"],
  "lzh-Hant":["更頒器憑","新憑既頒，此器故憑即廢。","允更頒而取之"],
  en:["Replace certificate","Issuing a replacement immediately invalidates this device’s old certificate.","Confirm replacement and download"],
  fr:["Remplacer le certificat","Le nouveau certificat invalide immédiatement l’ancien certificat de cet appareil.","Confirmer le remplacement et télécharger"],
  eo:["Anstataŭigi la atestilon","Eldono tuj nuligas la malnovan atestilon de ĉi tiu aparato.","Konfirmi anstataŭigon kaj elŝuti"],
};
const replaceCopy=computed(()=>replacement[props.locale]);
const copy=computed(()=>language[props.locale]);
const view=ref<View|null>(null);
const busy=ref(false),failed=ref(false);
const label=ref(""),password=ref(""),host=ref(""),listen=ref("");
const confirmIssue=ref(false),confirmProtect=ref(false);
const review=ref("");
const reissuePassword=ref(""),approveReissue=ref(false);
function chooseReview(value="") {
  review.value=value;
  reissuePassword.value="";
  approveReissue.value=false;
}
let epoch=0;
const endpoint="http/tls/device-gate";
function problem(e:unknown) {
  if(e instanceof APIError&&e.code==="unauthorized") emit("unauthorized");
  else failed.value=true;
}
async function load() {
  if(!props.active||busy.value) return;
  const stamp=++epoch;
  busy.value=true;failed.value=false;chooseReview();
  try {
    const data=await api<View>(endpoint);
    if(stamp===epoch&&props.active) view.value=data;
  } catch(e){if(stamp===epoch) problem(e);}
  finally{if(stamp===epoch) busy.value=false;}
}
function download(contents:string) {
  const data=Uint8Array.from(atob(contents),x=>x.charCodeAt(0));
  const url=URL.createObjectURL(new Blob([data],{type:"application/x-pkcs12"}));
  data.fill(0);
  const link=document.createElement("a");
  link.href=url;link.download="happy-device.p12";
  link.click();
  window.setTimeout(()=>URL.revokeObjectURL(url),3000);
}
async function mutate(action:"issue"|"protect"|"revoke"|"reissue"|"clear",id="") {
  const d=view.value;
  if(!d||!props.active||props.blocked||busy.value) return;
  if(action==="issue"&&!confirmIssue.value||action==="protect"&&!confirmProtect.value||
     action==="revoke"&&review.value!==id||
     action==="reissue"&&(review.value!=="reissue:"+id||!approveReissue.value||reissuePassword.value.length<12)||
     action==="clear"&&review.value!=="clear") return;
  const body={action,revision:d.revision,confirm:true,...(
    action==="issue"?{label:label.value.trim(),password:password.value}:
    action==="protect"?{host:host.value.trim(),listen:listen.value.trim()}:
    action==="revoke"?{id}:
    action==="reissue"?{id,password:reissuePassword.value}:{host:d.host,listen:d.listen}
  )};
  const stamp=++epoch;
  busy.value=true;failed.value=false;
  chooseReview();password.value="";confirmIssue.value=false;confirmProtect.value=false;
  try{
    const result=await authenticationTransaction(()=>api<Response>(endpoint,body),()=>props.active&&stamp===epoch);
    if(!props.active||stamp!==epoch) return;
    view.value=result.state;
    if((action==="issue"||action==="reissue")&&result.pfx){
      download(result.pfx);
      if(action==="issue") label.value="";
    }
  }catch(e){if(stamp===epoch)problem(e);}
  finally{if(stamp===epoch)busy.value=false;}
}
watch(()=>props.active,active=>{
  if(active) void load();
  else{++epoch;busy.value=false;view.value=null;password.value="";chooseReview();confirmIssue.value=false;confirmProtect.value=false;}
},{immediate:true});
</script>

<template>
  <section v-if="active" id="frontend-devices" aria-labelledby="frontend-devices-heading">
    <h3 id="frontend-devices-heading">{{copy[0]}}</h3>
    <p>{{copy[14]}}</p>
    <p v-if="failed" role="alert">{{copy[12]}}</p>
    <button type="button" id="frontend-device-refresh" :disabled="busy" @click="load">{{copy[15]}}</button>
    <template v-if="view">
      <form @submit.prevent="mutate('issue')">
        <label>{{copy[1]}}<input id="frontend-device-label" v-model="label" maxlength="40" required /></label>
        <label>{{copy[2]}}<input id="frontend-device-password" v-model="password" type="password" minlength="12" maxlength="96" autocomplete="new-password" required /></label>
        <label><input id="frontend-device-approve-issue" v-model="confirmIssue" type="checkbox" />{{copy[13]}}</label>
        <button id="frontend-device-issue" type="submit" :disabled="blocked||busy||!confirmIssue">{{copy[3]}}</button>
      </form>
      <ul id="frontend-device-list">
        <li v-for="device in view.devices" :key="device.id">
          <strong>{{device.label}}</strong> <code :title="device.id">{{device.id.slice(-12)}}</code> <time :datetime="device.expires">{{device.expires.slice(0,10)}}</time>
          <span v-if="device.revoked" role="status">{{copy[7]}}</span>
          <form v-else-if="review==='reissue:'+device.id" @submit.prevent="mutate('reissue',device.id)">
            <p>{{replaceCopy[1]}}</p>
            <label>{{copy[2]}}<input id="frontend-device-reissue-password" v-model="reissuePassword" type="password" minlength="12" maxlength="96" autocomplete="new-password" required /></label>
            <label><input id="frontend-device-approve-reissue" v-model="approveReissue" type="checkbox" />{{copy[13]}}</label>
            <button type="submit" class="frontend-device-confirm-reissue" :disabled="blocked||busy||!approveReissue||reissuePassword.length<12">{{replaceCopy[2]}}</button>
            <button type="button" @click="chooseReview()">{{copy[16]}}</button>
          </form>
          <template v-else-if="review===device.id">
            <button type="button" class="frontend-device-confirm-revoke" :disabled="blocked||busy" @click="mutate('revoke',device.id)">{{copy[9]}}</button>
            <button type="button" @click="chooseReview()">{{copy[16]}}</button>
          </template>
          <template v-else>
            <button type="button" class="frontend-device-review-reissue" :disabled="blocked||busy" @click="chooseReview('reissue:'+device.id)">{{replaceCopy[0]}}</button>
            <button type="button" class="frontend-device-review-revoke" :disabled="blocked||busy" @click="chooseReview(device.id)">{{copy[8]}}</button>
          </template>
        </li>
      </ul>
      <p v-if="view.host" id="frontend-device-protected" role="status">{{copy[4]}}： <code>{{view.host}}</code> <small>{{view.listen}}</small></p>
      <template v-if="view.host">
        <button v-if="review!=='clear'" type="button" :disabled="blocked||busy" @click="chooseReview('clear')">{{copy[10]}}</button>
        <template v-else>
          <button type="button" :disabled="blocked||busy" @click="mutate('clear')">{{copy[11]}}</button>
          <button type="button" @click="chooseReview()">{{copy[16]}}</button>
        </template>
      </template>
      <form v-else @submit.prevent="mutate('protect')">
        <label>{{copy[4]}}<input id="frontend-device-host" v-model="host" placeholder="example.test" required /></label>
        <label>{{copy[5]}}<input id="frontend-device-listen" v-model="listen" placeholder="127.0.0.1:18443" required /></label>
        <label><input id="frontend-device-approve-protect" v-model="confirmProtect" type="checkbox" />{{copy[13]}}</label>
        <button id="frontend-device-protect" type="submit" :disabled="blocked||busy||!confirmProtect">{{copy[6]}}</button>
      </form>
    </template>
  </section>
</template>

<style scoped>
section{display:grid;gap:.65rem;padding:1rem;border:1px solid var(--border);border-radius:.9rem}
form,li{display:flex;gap:.6rem;align-items:end;flex-wrap:wrap}
label{display:grid;gap:.2rem}label:has(input[type=checkbox]){display:flex;align-items:center}
ul{margin:0;padding-left:1.25rem}li{margin:.25rem 0}h3,p{margin:0}button{justify-self:start}
</style>
