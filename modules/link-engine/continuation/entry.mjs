import {createHmac,timingSafeEqual} from 'node:crypto';
import {runOriginalRequestContinuation} from './runtime.mjs';
import {safeFailure} from '../build/contracts.mjs';
export const PATH='/internal/delivery/resume-original';
const UUID=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const FIELDS=['executionId','jobId','nonce','operationId','organizationId','releaseDigest','stamp'];
const canonical=b=>['qadma-original-request-v3',...FIELDS.map(k=>b[k])].join('\n');
export function signContinuation(key,body){return 'Qadma-Resume '+createHmac('sha256',key).update(canonical(body)).digest('hex');}
const reply=(status,body)=>Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
async function bodyOf(request){const reader=request.body?.getReader();if(!reader)throw Error('body');let timer,bytes=0;const chunks=[];try{return await Promise.race([(async()=>{for(;;){const r=await reader.read();if(r.done)break;bytes+=r.value.length;if(bytes>2048)throw Error('body_limit');chunks.push(Buffer.from(r.value));}return JSON.parse(Buffer.concat(chunks).toString());})(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('body_deadline')),1000);})]);}finally{clearTimeout(timer);void reader.cancel().catch(()=>{});}}
// Deadline is supplied by the official server invocation API, never headers.
// Durable execution/owners exclude replay across cold starts. No provider load
// occurs until the signed database binding is verified by runtime.mjs.
export function continuationEntry({enabled=false,loadProtectedConfig,loadProvider,makeTransport}={}){
 let closing=false;const active=new Set();
 const handler=async (request,{deadline}={})=>{
  const u=new URL(request.url);if(u.pathname!==PATH||u.search)return reply(404,{ok:false});
  if(!enabled||closing)return reply(503,{ok:false,code:'continuation_disabled'});
  if(request.method!=='POST')return reply(405,{ok:false});
  if(request.headers.has('cookie')||request.headers.has('origin'))return reply(403,{ok:false});
  if(request.headers.get('content-type')!=='application/json')return reply(415,{ok:false});
  let b,c;try{
   if(!Number.isSafeInteger(deadline)||deadline-Date.now()<91000||deadline-Date.now()>300000)throw Error('invocation_budget');
   b=await bodyOf(request);if(!b||Object.keys(b).sort().join()!==FIELDS.join()||!['executionId','jobId','nonce','operationId','organizationId'].every(k=>UUID.test(b[k]??''))||!Number.isSafeInteger(b.stamp)||!Number.isSafeInteger(b.stamp*1000)||!/^[a-f0-9]{64}$/.test(b.releaseDigest??'')||Date.now()-b.stamp*1000>60000||b.stamp*1000>Date.now()+5000)throw Error('shape');
   c=await loadProtectedConfig();
   if(['dispatchKey','runtimeKey','vaultKey','journalKey'].some(k=>!Buffer.isBuffer(c[k])||c[k].length!==32)||new Set(['dispatchKey','runtimeKey','vaultKey','journalKey'].map(k=>c[k].toString('hex'))).size!==4||c.serverCredential||c.qrKey)throw Error('key_scope');
   if(['organizationId','operationId','releaseDigest'].some(k=>b[k]!==c[k]))throw Error('scope');
   const expected=signContinuation(c.dispatchKey,b),actual=request.headers.get('authorization')??'';
   if(actual.length!==expected.length||!timingSafeEqual(Buffer.from(actual),Buffer.from(expected))||request.signal.aborted||Date.now()-b.stamp*1000>60000)throw Error('auth');
  }catch{return reply(403,{ok:false,code:'continuation_denied'});}
  if(closing)return reply(503,{ok:false,code:'continuation_disabled'});
  const controller=new AbortController(),abort=()=>controller.abort();let settled;const operation={controller,done:new Promise(resolve=>{settled=resolve;})};active.add(operation);request.signal.addEventListener('abort',abort,{once:true});if(request.signal.aborted)abort();
  const timer=setTimeout(abort,Math.max(1,Math.min(75000,deadline-Date.now()-16000)));
  try{
   const result=await runOriginalRequestContinuation({enabled:true,operationId:b.operationId,executionId:b.executionId,releaseDigest:b.releaseDigest,expectedOrganization:b.organizationId,expectedJob:b.jobId,runtimeKey:c.runtimeKey,vaultKey:c.vaultKey,journalKey:c.journalKey,transport:makeTransport(c),loadProvider,signal:controller.signal,deadline});
   return reply(200,{ok:true,state:result.state,deliveryConfirmed:result.state==='delivered',retryAllowed:false});
  }catch(error){return reply(409,{ok:false,code:'continuation_unconfirmed',retryAllowed:false,failureDiagnostic:safeFailure(error)});}
  finally{clearTimeout(timer);request.signal.removeEventListener('abort',abort);active.delete(operation);settled();}
 };
 handler.shutdown=async()=>{closing=true;const pending=[...active];pending.forEach(x=>x.controller.abort());let timer;try{const drained=await Promise.race([Promise.all(pending.map(x=>x.done)).then(()=>true),new Promise(resolve=>{timer=setTimeout(()=>resolve(false),15000);})]);return {drained,closureProven:false};}finally{clearTimeout(timer);}};
 return handler;
}
