import {createCipheriv,createDecipheriv,randomBytes,randomUUID,createHash} from 'node:crypto';
import {FencedRemoteStore} from './fenced-remote-store.mjs';
import {createIsolatedAuthSink} from './isolated-auth-sink.mjs';
import {signedEnvelope} from './control-handler.mjs';
import {resealStage} from './reseal-stage.mjs';
const journals=new WeakMap();
export const isDurableJournalFactory=(fn,b)=>journals.get(fn)===b.operationId+'/'+b.generation+'/'+b.jobId;
const hash=x=>createHash('sha256').update(x).digest('hex');
export function dbJournalFactory({binding,key,adapters}){
 if(!Buffer.isBuffer(key)||key.length!==32||typeof adapters?.journal!=='function'||binding.namespace!=='qr/'+binding.operationId)throw Error('db_journal_config');
 const factory=async(context,{signal}={})=>{
  if(signal?.aborted||context.account!==binding.account||context.tenant!==binding.organization||context.environment!=='demo')throw Error('journal_binding');
  let uncertain=false;
  const api=async(mode,a)=>{
   if(uncertain||signal?.aborted)throw Error('journal_quarantined');
   const aad=Buffer.from(JSON.stringify(['qadma-successor-journal-v1',binding.organization,binding.account,binding.namespace,binding.generation,binding.jobId,a.id]));
   try{
    const args={mode,recordId:a.id,expected:null,payload:null,phase:null};
    if(mode==='write'){
     if(a.record?.id!==a.id||a.record.job!==binding.jobId||a.record.tenant!==binding.organization||a.record.account!==binding.account||a.record.environment!=='demo'||!Number.isSafeInteger(a.expected)||a.expected<0)throw Error('journal_record_scope');
     const text=JSON.stringify(a.record);if(Buffer.byteLength(text)>32000)throw Error('journal_limit');
     const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(aad);const ciphertext=Buffer.concat([c.update(text),c.final()]);args.payload=Buffer.concat([Buffer.from([1]),iv,c.getAuthTag(),ciphertext]).toString('base64');args.expected=a.expected;args.phase=a.record.phase;
    }
    const r=await adapters.journal(args,context);if(!Number.isSafeInteger(r?.revision)||r.revision<0)throw Error('journal_reply');
    if(mode==='write')return r;
    if(r.revision===0){if(r.payload!==null||r.phase!==null)throw Error('journal_empty');return {revision:0,record:null};}
    const blob=Buffer.from(r.payload,'base64');if(blob.length<30||blob[0]!==1)throw Error('journal_cipher');const d=createDecipheriv('aes-256-gcm',key,blob.subarray(1,13));d.setAAD(aad);d.setAuthTag(blob.subarray(13,29));const record=JSON.parse(Buffer.concat([d.update(blob.subarray(29)),d.final()]).toString());
    if(record.id!==a.id||record.phase!==r.phase||record.job!==binding.jobId||record.tenant!==binding.organization||record.account!==binding.account)throw Error('journal_record_scope');return {revision:r.revision,record};
   }catch{uncertain=true;throw Error('journal_uncertain_no_retry');}
  };
  return new FencedRemoteStore({api,context});
 };journals.set(factory,binding.operationId+'/'+binding.generation+'/'+binding.jobId);return factory;
}
// This factory is called only by the private control composition after JWT
// verification. Every operation rechecks actor/session/MFA/phase in SQL.
// It opens no socket, has no old auth reader and never retries a mutation.
export function dbStageAdapter({binding,claims,qrKey,stageKey,successorKey,codec,verifyLinkedAuth,transport,phase=1,parent=null}){
 if(binding.namespace!=='qr/'+binding.operationId||claims.sub!==binding.actor||claims.session_id!==binding.session||!Number.isSafeInteger(claims.exp))throw Error('stage_server_scope');
 const lease=randomUUID();let uncertain=false,entry,closed=false;
 const call=async(operation,args={})=>{
  if(uncertain||claims.exp<=Date.now()/1000)throw Error('stage_quarantined');
  const a={namespace:binding.namespace,generation:binding.generation,phase,parentEntry:parent?.entry??null,parentRevision:parent?.revision??null,parentSha:parent?.ciphertextSha256??null,outcome:null,lease:null,entry:null,expectedRevision:null,ciphertext:null,sha256:null,...args};
  try{const r=await transport(signedEnvelope(qrKey,{operation,operationId:binding.operationId,args:a,auth:claims}),claims.exp);if(claims.exp<=Date.now()/1000)throw Error('expired');return r;}catch{uncertain=true;throw Error('stage_uncertain_no_retry');}
 };
 const sink=createIsolatedAuthSink({organization:binding.organization,account:binding.account,key:stageKey,codec,
  reserveEntry:async x=>{entry=x.entry;return call('stage_reserve',{entry,lease,expectedRevision:0});},
  writeEncrypted:x=>call('stage_write',{entry,lease,expectedRevision:x.expectedRevision,ciphertext:x.ciphertext,sha256:hash(x.ciphertext)}),
  sealEntry:x=>{if(!closed)throw Error('new_socket_closure_required');return call('stage_seal',{entry,lease,expectedRevision:x.expectedRevision,sha256:x.ciphertextSha256});}
 });
 return Object.freeze({sink,
  async closeNewStage({closeSocket,timeoutMs=5000,outcome='other'}){
   if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>10000||closed||uncertain)throw Error('stage_close_config');let timer,expired=false;
   try{await Promise.race([(async()=>{await closeSocket();const proof=await sink.flush();if(expired)throw Error('late_close');await call('stage_close',{entry,lease,expectedRevision:proof.revision,sha256:proof.ciphertextSha256,outcome});if(expired)throw Error('late_close');closed=true;})(),new Promise((_,reject)=>{timer=setTimeout(()=>{expired=true;reject(Error('close_timeout'));},timeoutMs);})]);}catch{uncertain=true;throw Error('stage_close_uncertain');}finally{clearTimeout(timer);}
  },
  readSealedStage:()=>call('stage_read'),
  async loadStageWrite({operation}){let stage=await call('stage_read');if(stage.recoveryParent===true||stage.outcome==='restart_required')stage=await call('stage_read',{phase:2});if(operation==='seal')return {expectedRevision:1};if(operation!=='write')throw Error('stage_operation');return {expectedRevision:0,...resealStage({...binding,stage,stageKey,successorKey,codec,verifyLinkedAuth})};}
 });
}
