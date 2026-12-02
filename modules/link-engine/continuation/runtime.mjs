import {createHash,createHmac,randomUUID} from 'node:crypto';
import {runScopedGatewayJob,ScopedRunner,ScopedVault,dbJournalFactory} from '../build/contracts.mjs';
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
// Server-only. No environment discovery, browser tokens, PostgreSQL connection,
// provider import or automatic retry. OFF path reads no protected configuration.
export async function runOriginalRequestContinuation({enabled=false,operationId,executionId,releaseDigest,runtimeKey,vaultKey,journalKey=vaultKey,codec,transport,makeSocket,decodeAppState,loadProvider,expectedOrganization,expectedJob,signal,deadline,receiptWaitMs=30000,rpcTimeoutMs=5000,onLifecycle=()=>{}}={}){
 if(!enabled)return {state:'disabled'};
 if(!uuid(operationId)||!uuid(executionId)||!/^[a-f0-9]{64}$/.test(releaseDigest??'')||!Buffer.isBuffer(runtimeKey)||runtimeKey.length!==32||!Buffer.isBuffer(vaultKey)||vaultKey.length!==32||typeof transport!=='function'||(typeof makeSocket!=='function'&&typeof loadProvider!=='function')||!Number.isSafeInteger(deadline)||deadline-Date.now()<76000||!Number.isSafeInteger(rpcTimeoutMs)||rpcTimeoutMs<1||rpcTimeoutMs>8000)throw Error('continuation_config');
 let uncertain=false,cleanupDeadline=null,owner,globalFence,localFence,jobId,lease;
 const invoke=async(mode,params={},callSignal)=>{
  if(uncertain)throw Error('continuation_rpc_quarantined');
  if(callSignal?.aborted)throw Error('operation_aborted');
  if(cleanupDeadline!==null&&!['verify','vault_read','vault_write','vault_release','journal_read','journal_write','finish','receipt','release_local','release_global'].includes(mode))throw Error('cleanup_only_denied');
  const stopAt=Math.min(deadline-1000,cleanupDeadline??Infinity,Date.now()+rpcTimeoutMs);if(stopAt<=Date.now())throw Error('continuation_deadline');
  const raw=JSON.stringify({operationId,operation:'resume_v3',args:{executionId,releaseDigest,mode,params}}),stamp=Math.floor(Date.now()/1000),nonce=randomUUID();
  const envelope={raw,stamp,nonce,signature:createHmac('sha256',runtimeKey).update(`qadma-successor-runtime-v1\n${stamp}\n${nonce}\n${raw}`).digest('hex')};
  let timer;const abort=new AbortController(),stop=()=>abort.abort();callSignal?.addEventListener('abort',stop,{once:true});
  try{const result=await Promise.race([Promise.resolve().then(()=>transport(envelope,{signal:abort.signal})),new Promise((_,reject)=>{timer=setTimeout(()=>{abort.abort();reject(Error('continuation_rpc_uncertain'));},stopAt-Date.now());})]);if(abort.signal.aborted||Date.now()>=stopAt)throw Error('continuation_rpc_uncertain');return result;}
  catch(error){uncertain=true;abort.abort();throw error;}finally{clearTimeout(timer);callSignal?.removeEventListener('abort',stop);}
 };
 const b=await invoke('describe',{},signal);
 if(b.operationId!==operationId||b.executionId!==executionId||b.releaseDigest!==releaseDigest||!uuid(b.organization)||!uuid(b.jobId)||!/^wa:\d{8,15}$/.test(b.account??'')||b.namespace!=='qr/'+operationId||!Number.isSafeInteger(b.generation)||b.generation<1||!Number.isSafeInteger(b.expiresAt)||b.expiresAt<Date.now()+76000)throw Error('continuation_server_binding');
 jobId=b.jobId;
 if((expectedOrganization!==undefined&&b.organization!==expectedOrganization)||(expectedJob!==undefined&&b.jobId!==expectedJob)||signal?.aborted)throw Error('continuation_expected_binding');
 if(loadProvider){let timer;const end=Math.min(deadline-61000,Date.now()+10000);try{const p=await Promise.race([Promise.resolve().then(()=>loadProvider({signal})),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('provider_load_deadline')),Math.max(1,end-Date.now()));})]);if(signal?.aborted||Date.now()>=end)throw Error('provider_load_aborted');codec=p.codec;makeSocket=p.makeSocket;decodeAppState=p.decodeAppState;}finally{clearTimeout(timer);}}
 if(typeof makeSocket!=='function'||typeof codec?.stringify!=='function'||typeof codec?.parse!=='function')throw Error('provider_contract');
 const scoped=(mode,data={},sig)=>invoke(mode,{owner,globalFence,localFence,data},sig);
 const sideAdapter=side=>({acquire:async(a,o)=>{if(a!==b.account)throw Error('account');const f=await invoke('acquire',{owner:o,side},signal);owner=o;if(side==='global')globalFence=f;else localFence=f;return f;},verify:async(a,o,f,sig)=>a===b.account&&o===owner&&f===(side==='global'?globalFence:localFence)&&await scoped('verify',{},sig),release:async(a,o,f)=>a===b.account&&o===owner&&f===(side==='global'?globalFence:localFence)&&await scoped('release_'+side)});
 const registry={...sideAdapter('global'),authorizeRoute:async(a,environment,tenant,version)=>a===b.account&&environment==='demo'&&tenant===b.organization&&version==='v2',assertOwnership:async(a,o,g,l,sig)=>a===b.account&&o===owner&&g===globalFence&&l===localFence&&await scoped('verify',{},sig)};
 const vaultApi=async({organization,operation,lease:requested,entry,payload,signal:sig})=>{
  if(organization!==b.organization||(!['acquire','release'].includes(operation)&&entry!=='auth'))throw Error('vault_binding');
  const out=await scoped('vault_'+operation,operation==='acquire'?{lease:requested}:operation==='write'?{payload}:{},sig);if(operation==='acquire')lease=requested;else if(requested!==lease)throw Error('vault_lease');return out;
 };
 class GenerationVault extends ScopedVault {aad(n){return Buffer.from(`qadma-successor-v1:${b.organization}:${b.namespace}:${b.generation}:${this.name(n)}`);}}
 const recordId=createHash('sha256').update(JSON.stringify(['scoped-continuation-v3','demo',b.organization,jobId,executionId])).digest('hex');
 const openStore=dbJournalFactory({binding:b,key:journalKey,adapters:{journal:async a=>{if(a.recordId!==recordId)throw Error('continuation_record_id');return scoped('journal_'+a.mode,a.mode==='read'?{}:{expected:a.expected,phase:a.phase,payload:a.payload});}}});
 class ContinuationRunner extends ScopedRunner {key(){return recordId;}}
 const rpc=async(name,p,sig)=>{
  if(p.p_job!==jobId)throw Error('job_scope');
  if(name==='claim_existing')return scoped('claim',{},sig);
  if(name==='begin_dispatch')return scoped('begin',{},sig);
  if(name==='prepare_existing'){if(p.p_lease!==executionId)throw Error('execution_lease');return scoped('prepare',{},sig);}
  if(['finish_existing','record_receipt'].includes(name)){if(name==='finish_existing'&&p.p_lease!==executionId)throw Error('execution_lease');return scoped(name==='record_receipt'?'receipt':'finish',{attempt:p.p_attempt,message:p.p_message,status:p.p_status},sig);}
  throw Error('continuation_rpc_name');
 };
 return runScopedGatewayJob({binding:{environment:'demo',tenant:b.organization,account:b.account,senderPhone:b.account.slice(3),origin:'https://demo.qadma.online'},jobId,registry,local:sideAdapter('local'),vaultApi,vaultKey,codec,decodeAppState,VaultClass:GenerationVault,openStore,RunnerClass:ContinuationRunner,rpc,makeSocket,signal,invocationDeadline:Math.min(deadline,b.expiresAt),timeoutMs:rpcTimeoutMs,startupTimeoutMs:15000,cleanupTimeoutMs:15000,receiptWaitMs,onLifecycle,onConnected:()=>scoped('connected'),beforeProvider:()=>scoped('permit',{},signal),beginCleanup:({deadline:d})=>{cleanupDeadline=d;}});
}
