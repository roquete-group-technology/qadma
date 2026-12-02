import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../../demo-account.mjs";
import {validateGatewayAnonJwt} from './gateway-validation.mjs';
export const EDGE_ROOT='https://qkiiwopkbcslquyfhdec.supabase.co/functions/v1/qadma-demo-successor-edge';
const ORG='10000000-0000-0000-0000-000000000002',ACCOUNT=DEMO_WHATSAPP_ACCOUNT;
const reply=(status,body={ok:false})=>Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
const timeout=n=>{if(!Number.isSafeInteger(n)||n<1||n>60000)throw Error('timeout');};
function bounded(work,ms){timeout(ms);let t;return Promise.race([Promise.resolve(work),new Promise((_,no)=>{t=setTimeout(()=>no(Error('deadline_uncertain')),ms);})]).finally(()=>clearTimeout(t));}
async function jsonBody(response,max,ms){const end=Date.now()+ms,reader=response.body?.getReader();if(!reader)throw Error('body');let size=0,chunks=[];try{for(;;){const r=await bounded(reader.read(),Math.max(1,end-Date.now()));if(Date.now()>end)throw Error('deadline');if(r.done)break;size+=r.value.length;if(size>max)throw Error('body_limit');chunks.push(Buffer.from(r.value));}return JSON.parse(Buffer.concat(chunks).toString());}finally{void reader.cancel().catch(()=>{});}}
// Care has only a gateway anon JWT + exclusive signed envelope, never the
// privileged RPC credential. No endpoint supplied by caller/browser.
export function successorHttpTransport({gatewayAnonJwt,channel='runtime',fetchImpl=fetch,timeoutMs=7000,maxCalls=128}){
 if(!['control','runtime'].includes(channel))throw Error('channel');if(!Number.isSafeInteger(maxCalls)||maxCalls<1||maxCalls>256)throw Error('call_budget');timeout(timeoutMs);validateGatewayAnonJwt(gatewayAnonJwt);let uncertain=false,calls=0;
 return async envelope=>{
  if(uncertain)throw Error('transport_quarantined');if(calls>=maxCalls){uncertain=true;throw Error('transport_budget_exhausted_review_required');}calls++;validateGatewayAnonJwt(gatewayAnonJwt);const abort=new AbortController();
  try{return await bounded((async()=>{const r=await fetchImpl(EDGE_ROOT+'/'+channel,{method:'POST',redirect:'error',credentials:'omit',signal:abort.signal,headers:{apikey:gatewayAnonJwt,authorization:'Bearer '+gatewayAnonJwt,'content-type':'application/json'},body:JSON.stringify(envelope)});if(r.status!==200||r.redirected)throw Error('edge_unconfirmed');return jsonBody(r,800000,timeoutMs);})(),timeoutMs);}
  catch{uncertain=true;abort.abort();throw Error('edge_uncertain_no_retry');}
 };
}
