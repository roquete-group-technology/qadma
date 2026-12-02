import {automaticPairing} from './automatic-pairing.mjs';
import {controlAuthority} from './control-authority.mjs';
import {protectedConfigLoader} from './operational-config.mjs';
import {platformDeadline} from './invocation-budget.mjs';
import {qrBudget} from './qr-budget.mjs';
import http from 'node:http';import {Readable} from 'node:stream';
import {successorHttpTransport} from './transport.mjs';
import {composeControl} from './control-composition.mjs';
import {verifyControlAuthorization} from './control-handler.mjs';
import {startDbBootstrapPhase} from './db-bootstrap.mjs';
import {createPrivateBootstrapSseHandler} from './private-sse-adapter.mjs';
import {createQrRequestLifecycle} from './request-lifecycle.mjs';
import {GATES,RELEASE} from './release-lock.mjs';
const QR='/internal/admin/isolated-pairing',CONTROL='/internal/qr-replacement/v1';
function reply(res,status,body){if(res.destroyed||res.writableEnded)return;res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(body));}
async function webHandler(handler,req,res){const abort=new AbortController();req.once('aborted',()=>abort.abort());res.once('close',()=>{if(!res.writableEnded)abort.abort();});const r=await handler(new Request('http://care.local'+req.url,{method:req.method,headers:req.headers,signal:abort.signal,...(['GET','HEAD'].includes(req.method)?{}:{body:Readable.toWeb(req),duplex:'half'})}));if(!res.destroyed){res.writeHead(r.status,Object.fromEntries(r.headers));res.end(Buffer.from(await r.arrayBuffer()));}}
async function requestBound(work,signal,ms=3000){
 if(signal.aborted)throw Error('request_aborted');let timer,listener;
 try{return await Promise.race([Promise.resolve(work),new Promise((_,reject)=>{listener=()=>reject(Error('request_aborted'));signal.addEventListener('abort',listener,{once:true});timer=setTimeout(()=>reject(Error('request_deadline')),ms);})]);}finally{clearTimeout(timer);if(listener)signal.removeEventListener('abort',listener);}
}
import {linkedAuthVerifier} from './linked-auth.mjs';
async function realProvider({signal}){if(signal?.aborted)throw Error('aborted');const b=await import('@whiskeysockets/baileys'),p=await import('pino'),curve=await import('libsignal/src/curve.js');if(signal?.aborted)throw Error('aborted');return {verifyLinkedAuth:linkedAuthVerifier({...b,verifySignature:curve.default.verifySignature}),initAuthCreds:b.initAuthCreds,codec:{stringify:x=>JSON.stringify(x,b.BufferJSON.replacer),parse:x=>JSON.parse(x,b.BufferJSON.reviver)},decodeAppState:x=>b.proto.Message.AppStateSyncKeyData.fromObject(x),makeSocket:x=>b.default({...x,logger:p.default({level:'silent'})})};}
// Production boot always uses GATES. Overrides exist only for local synthetic tests.
// No credential is read at import/boot or during OFF requests.
export function createCareService({gates=GATES,loadProtectedConfig=protectedConfigLoader(),loadProvider=realProvider,loadStageVerifier,fetchImpl=fetch,deadlineForRequest=platformDeadline,drainMs=15000}={}){
 if(gates.dispatch||gates.transport)throw Error('pairing_only_release');
 let control,closing,admitted=false,activeController;const configs=new Map();const getConfig=kind=>{if(!configs.has(kind))configs.set(kind,Promise.resolve().then(()=>loadProtectedConfig(kind)));return configs.get(kind);};
 const lifecycle=createQrRequestLifecycle(async(req,res)=>{
  const receivedAt=Date.now();const invocation=new AbortController();const abort=()=>invocation.abort();req.once('aborted',abort);res.once('close',abort);res.once('finish',()=>{req.off('aborted',abort);});if(req.aborted||res.destroyed)abort();
  const check=()=>{if(invocation.signal.aborted)throw Error('request_aborted');};
  if(req.method==='GET'&&req.url==='/health'){const deadline=await deadlineForRequest(req);return reply(res,200,{ok:true,release:RELEASE,gates,whatsappReady:false,storage:'supabase-successor',configuredInvocationBudgetMs:null,platformDeadlineAvailable:Number.isSafeInteger(deadline),dispatchBudgetAvailable:Number.isSafeInteger(deadline)&&deadline-Date.now()>=55000});}
  if(![QR,CONTROL].includes(req.url))return reply(res,404,{error:'route_not_found'});
  if(req.method!=='POST')return reply(res,405,{error:'method_not_allowed'});
  const kind=req.url===QR?'qr':'control';
  if(!gates[kind]||(kind!=='control'&&!gates.provider))return reply(res,503,{error:kind==='qr'?'pairing_disabled':kind+'_disabled'});
  if(req.headers.cookie)return reply(res,403,{error:'private_request_denied'});
  if(req.headers.origin!=='https://demo.qadma.online'||req.headers['sec-fetch-site']!=='same-origin'||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(req.headers.authorization??''))return reply(res,403,{error:'private_request_denied'});
  const c=await requestBound(getConfig(kind),invocation.signal);check();
  if(kind==='control'){control??=await composeControl({enabled:true,loadProtectedConfig:async()=>c,transport:successorHttpTransport({gatewayAnonJwt:c.gatewayAnonJwt,channel:'control',fetchImpl}),loadVerifiedRevocation:undefined,loadLinkedAuthVerifier:loadStageVerifier});return webHandler(control.handler,req,res);}
  if(req.headers.accept!=='text/event-stream'||req.headers['transfer-encoding']||Number(req.headers['content-length']??0)!==0)return reply(res,403,{error:'private_request_denied'});
  // Never derive a platform deadline from browser headers or a process uptime.
  const deadline=await deadlineForRequest(req);let budget;try{budget=qrBudget(deadline,drainMs,Date.now(),receivedAt);}catch{return reply(res,503,{error:'invocation_budget_unverified'});}
  const transport=successorHttpTransport({gatewayAnonJwt:c.gatewayAnonJwt,channel:'control',fetchImpl});
  const authority=controlAuthority({...c,phase:c.stagePhase,transport});
  let claims;let requestSignal;let recoveryPhase=1;const verifyApproval=request=>authority.approve(claims,request,{signal:requestSignal});
  const sse=createPrivateBootstrapSseHandler({drainMs,workDeadline:budget.workDeadline,lifetimeMs:budget.lifetimeMs,verifyRequest:async(_req,{signal})=>{requestSignal=signal;
   claims=verifyControlAuthorization(req.headers.authorization,c.publicKeys);if(claims.sub!==c.binding.actor||claims.session_id!==c.binding.session)throw Error('scope');
   const a=await verifyApproval({adminSessionId:claims.session_id,organization:c.binding.organization,account:c.binding.account});recoveryPhase=a.recoveryPhase??1;return {...a,sessionId:claims.session_id,csrfVerified:true};
  },startBootstrap:async({renderSurface,signal})=>{
   if(admitted)throw Error('admission_consumed');admitted=true;
   requestSignal=signal;const primitives=await requestBound(loadProvider({signal}),signal,Math.max(1,Math.min(5000,budget.workDeadline-Date.now())));if(signal.aborted)throw Error('aborted');
   activeController=await automaticPairing({phase:recoveryPhase===2?2:c.stagePhase,signal,deadlineAt:Math.min(budget.workDeadline,Date.now()+110000),onResult:(phase,r)=>console.info(JSON.stringify({event:'qadma_pairing_result',phase,reason:r.reason,disconnectCode:r.disconnectCode??null,socketClosed:r.socketClosed===true,vaultFlushed:r.vaultFlushed===true,paired:r.paired===true})),startPhase:(phase,phaseDeadline,phaseSignal)=>startDbBootstrapPhase({phase,stageOptions:{binding:c.binding,claims,qrKey:c.qrKey,stageKey:c.stageKey,successorKey:c.successorKey,codec:primitives.codec,verifyLinkedAuth:primitives.verifyLinkedAuth,transport},bootstrapOptions:{recoverLinkedParent:recoveryPhase===2,organization:c.binding.organization,account:c.binding.account,adminSessionId:claims.session_id,verifyAdminApproval:verifyApproval,renderSurface,...primitives,signal:phaseSignal},invocationDeadlineAt:phaseDeadline})});return activeController;
  }});return sse(req,res);
 },{drainMs});
 return Object.freeze({handler:lifecycle.handler,close(){if(closing)return closing;closing=(async()=>{const drain=await lifecycle.close();let timer;const states=await Promise.race([Promise.allSettled([activeController?.stop()]),new Promise(r=>{timer=setTimeout(()=>r([{status:'rejected'}]),5000);})]);clearTimeout(timer);return {closed:drain.closed&&!admitted,uncertain:drain.uncertain||admitted||states.some(x=>x.status==='rejected'),providerClosureProven:false};})();return closing;}});
}
export async function listenCareService({port,host='0.0.0.0',...options}){if(!Number.isSafeInteger(port)||port<0||port>65535)throw Error('port');const service=createCareService(options),server=http.createServer({maxHeaderSize:16384},service.handler);server.requestTimeout=5000;server.headersTimeout=5000;await new Promise((ok,no)=>{server.once('error',no);server.listen(port,host,ok);});let stopping;return {server,close:()=>stopping??=(async()=>{server.close();server.closeIdleConnections();try{return await service.close();}finally{server.closeAllConnections();}})()};}
