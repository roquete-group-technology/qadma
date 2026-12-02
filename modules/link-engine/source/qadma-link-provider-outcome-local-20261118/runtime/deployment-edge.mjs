import {Buffer} from 'node:buffer';
import {createHmac,timingSafeEqual,createHash} from 'node:crypto';
const ROOT='https://qkiiwopkbcslquyfhdec.supabase.co';
const names=Object.freeze({control:'qadma_successor_control',runtime:'qadma_successor_runtime'});
function within(work,deadline){
 let timer;const left=deadline-Date.now();const pending=Promise.resolve(work);
 if(left<=0){void pending.catch(()=>{});return Promise.reject(Error('deadline'));}
 return Promise.race([pending,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('deadline')),left);})]).finally(()=>clearTimeout(timer));
}
async function boundedBody(response,deadline){const reader=response.body?.getReader();let size=0,chunks=[];if(!reader)throw Error('body');try{for(;;){const r=await within(reader.read(),deadline);if(r.done)break;size+=r.value.length;if(size>800000)throw Error('limit');chunks.push(Buffer.from(r.value));}return JSON.parse(Buffer.concat(chunks).toString());}finally{await within(Promise.resolve().then(()=>reader.cancel()),deadline);}}
function validTimeout(n){return Number.isSafeInteger(n)&&n>=1&&n<=8000;}
// Server credential is injected by the authorized deployment composition only.
// Never accepts it from a browser/body and never reads env in this module.
export function fixedRpcTransport({serverCredential,fetchImpl=fetch,timeoutMs=5000}){
 if(typeof serverCredential!=='string'||!(/^(sb_secret_[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.test(serverCredential))||!validTimeout(timeoutMs))throw Error('rpc_config');let uncertain=false;
 return async(channel,envelope)=>{
  if(uncertain||!Object.hasOwn(names,channel))throw Error('rpc_denied');const abort=new AbortController();let timer;const deadline=Date.now()+timeoutMs;const headers={apikey:serverCredential,'content-type':'application/json'};if(!serverCredential.startsWith('sb_secret_'))headers.authorization=`Bearer ${serverCredential}`;
  try{return await Promise.race([(async()=>{const r=await fetchImpl(`${ROOT}/rest/v1/rpc/${names[channel]}`,{method:'POST',redirect:'error',credentials:'omit',signal:abort.signal,headers,body:JSON.stringify(envelope)});if(r.status!==200||r.redirected)throw Error('rpc_status');return boundedBody(r,deadline);})(),new Promise((_,reject)=>{timer=setTimeout(()=>{abort.abort();reject(Error('timeout'));},timeoutMs);})]);}
  catch{uncertain=true;abort.abort();throw Error('rpc_uncertain_no_retry');}finally{clearTimeout(timer);}
 };
}
// Minimal Edge Request handler. Platform gateway auth is retained; exclusive
// signatures and durable SQL nonces are required in addition. No redirect/network
// destination from request, no logs, no browser session/cookie, no provider.
export function createDeploymentEdge({enabled=false,operationId,qrKey,runtimeKey,legacyKeySha,invokeRpc,timeoutMs=8000}){
 if(!validTimeout(timeoutMs))throw Error('timeout_config');
 if(enabled&&(!Buffer.isBuffer(qrKey)||!Buffer.isBuffer(runtimeKey)||qrKey.length!==32||runtimeKey.length!==32||qrKey.equals(runtimeKey)||
 [qrKey,runtimeKey].some(k=>createHash('sha256').update(k).digest('hex')===legacyKeySha)))throw Error('exclusive_keys');
 return async req=>{
  if(!enabled)return Response.json({ok:false},{status:503});
  try{
   const path=new URL(req.url).pathname,channel=path==='/qadma-demo-successor-edge/control'?'control':path==='/qadma-demo-successor-edge/runtime'?'runtime':null;
   if(req.method!=='POST'||!channel||req.headers.has('cookie')||req.headers.has('origin'))throw Error('server_only');
   const deadline=Date.now()+timeoutMs;const e=await boundedBody(req,deadline);if(Object.keys(e).sort().join(',')!=='nonce,raw,signature,stamp'||typeof e.raw!=='string'||Buffer.byteLength(e.raw)>786432||!Number.isSafeInteger(e.stamp)||Math.abs(Date.now()/1000-e.stamp)>60||! /^[a-f0-9-]{36}$/.test(e.nonce)||! /^[a-f0-9]{64}$/.test(e.signature))throw Error('envelope');
   if(JSON.parse(e.raw).operationId!==operationId)throw Error('scope');
   const domain=channel==='control'?'qadma-exclusive-qr-sql-v1':'qadma-successor-runtime-v1';const key=channel==='control'?qrKey:runtimeKey;
   const sig=createHmac('sha256',key).update(`${domain}\n${e.stamp}\n${e.nonce}\n${e.raw}`).digest();if(!timingSafeEqual(sig,Buffer.from(e.signature,'hex')))throw Error('signature');
   return Response.json(await within(invokeRpc(channel,e),deadline),{headers:{'cache-control':'no-store'}});
  }catch{return Response.json({ok:false,uncertain:true},{status:409,headers:{'cache-control':'no-store'}});}
 };
}
