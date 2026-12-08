<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { FrontendPairRenewal } from "./frontend-tls-model";
import type { Locale } from "./preferences";

const props=defineProps<{pair:FrontendPairRenewal; active:boolean; blocked:boolean; locale:Locale}>();
const emit=defineEmits<{changed:[]; unauthorized:[]}>();
type Review=NonNullable<FrontendPairRenewal["grantReview"]>;
type Action="extend-preview"|"extend-confirm"|"extend-cancel";
const copy={
  "zh-Hans":["续批自动续签","从现在起授权多少天（1–730）","核对续批","原到期时间","新到期时间","确认续批","取消","续批后仍保持暂停。确认启用后才会继续下单。","续批未确认。请刷新后核对，新的期限必须晚于原期限。"],
  "zh-Hant":["續批自動續簽","從現在起授權多少天（1–730）","查核續批","原到期時間","新到期時間","確認續批","取消","續批後仍保持暫停。確認啟用後才會繼續建立訂單。","續批未確認。請重新整理後查核，新期限須晚於原期限。"],
  "lzh-Hant":["續准自續","自今許幾日（一至七百三十）","覆核續准","舊准之終","新准之終","確認續准","罷","續准仍止，另啟乃下單。","未可確證。請重載覆核，新限須逾舊限。"],
  en:["Extend automatic renewal authorization","Days from now (1–730)","Review extension","Current expiry","New expiry","Confirm extension","Cancel","Renewal stays paused. Enable it separately to resume ordering.","The extension was not confirmed. Refresh to check. The new expiry must be later."],
  fr:["Prolonger l’autorisation de renouvellement","Jours à partir de maintenant (1–730)","Vérifier la prolongation","Échéance actuelle","Nouvelle échéance","Confirmer la prolongation","Annuler","Le renouvellement reste en pause. Activez-le séparément pour reprendre les commandes.","Prolongation non confirmée. Actualisez. La nouvelle échéance doit être ultérieure."],
  eo:["Plilongigi la renovigan permeson","Tagoj ekde nun (1–730)","Kontroli la plilongigon","Nuna limdato","Nova limdato","Konfirmi plilongigon","Nuligi","Renovigo restas paŭzita. Ebligu ĝin aparte por remendi.","La plilongigo ne estas konfirmita. Reŝargu. La nova limdato devas esti posta."],
} as const satisfies Record<Locale, readonly string[]>;
const t=computed(()=>copy[props.locale]);
const days=ref<number|string>("");
const review=ref<Review>();
const busy=ref(false), problem=ref(false);
let epoch=0;
function clear(){
  ++epoch;review.value=undefined;busy.value=false;problem.value=false;days.value="";
}
watch(()=>[props.pair.binding,props.pair.revision,props.active],clear);
onUnmounted(clear);
async function act(action:Action){
  if(!props.active||props.blocked||busy.value||!props.pair.grantExtendable)return;
  const currentEpoch=++epoch;
  const current=()=>epoch===currentEpoch&&props.active;
  const data={action,binding:props.pair.binding,revision:props.pair.revision,
    ...(action==="extend-preview" ? {renewalDays:Number(days.value)}:
      {review:review.value?.token,confirm:action==="extend-confirm"})};
  if(action!=="extend-preview"&&!review.value)return;
  busy.value=true;problem.value=false;
  try{
    const out=await authenticationTransaction(()=>api<FrontendPairRenewal>("http/tls/pair-renewal",data),current);
    if(!current())return;
    review.value=out.grantReview;
    if(action==="extend-confirm"){days.value="";emit("changed");}
  }catch(e){
    if(!current())return;
    review.value=undefined;
    if(e instanceof APIError&&e.code==="unauthorized")emit("unauthorized");else problem.value=true;
    if(action==="extend-confirm")emit("changed");
  }finally{
    if(current())busy.value=false;
  }
}
</script>

<template>
  <section id="compose-pair-grant-extension" aria-labelledby="compose-grant-extension-heading">
    <h4 id="compose-grant-extension-heading">{{t[0]}}</h4>
    <p>{{t[7]}}</p>
    <form v-if="!review" @submit.prevent="act('extend-preview')">
      <label for="compose-grant-extend-days">{{t[1]}}</label>
      <input id="compose-grant-extend-days" v-model.number="days" type="number" min="1" max="730" step="1" required :disabled="blocked||busy" />
      <button id="compose-grant-extend-review" type="submit" :disabled="blocked||busy">{{t[2]}}</button>
    </form>
    <template v-else>
      <p id="compose-grant-extension-review">
        {{t[3]}}: <time :datetime="review.current">{{new Date(review.current).toLocaleString()}}</time>
        · {{t[4]}}: <time :datetime="review.proposed">{{new Date(review.proposed).toLocaleString()}}</time>
      </p>
      <p class="technical-wrap">TLS SHA-256: <bdi>{{review.activeLeafSHA256}}</bdi></p>
      <button id="compose-grant-extend-confirm" type="button" :disabled="blocked||busy" @click="act('extend-confirm')">{{t[5]}}</button>
      <button id="compose-grant-extend-cancel" type="button" :disabled="blocked||busy" @click="act('extend-cancel')">{{t[6]}}</button>
    </template>
    <p v-if="problem" role="alert">{{t[8]}}</p>
  </section>
</template>
