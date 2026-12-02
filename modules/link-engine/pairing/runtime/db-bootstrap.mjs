import {startIsolatedQrBootstrap,verifyStagedSession} from './bootstrap.mjs';
import {dbStageAdapter} from './db-durable.mjs';
// Explicit invocation, never an automatic reconnect. Phase 2 may run in a new
// request/process ONLY from an immutable, positively closed 515 phase-1 stage.
async function startDbBootstrapPhaseCore({phase,stageOptions,bootstrapOptions,invocationDeadlineAt,drainMarginMs=6000}){
 if(![1,2].includes(phase)||!Number.isSafeInteger(invocationDeadlineAt)||!Number.isSafeInteger(drainMarginMs)||drainMarginMs<1000||drainMarginMs>15000)throw Error('invocation_budget');
 const left=invocationDeadlineAt-Date.now()-drainMarginMs;if(left<1000)throw Error('coldstart_budget_insufficient');
 const abort=new AbortController(),signal=bootstrapOptions.signal?AbortSignal.any([abort.signal,bootstrapOptions.signal]):abort.signal;
 let timer,late=false;const check=()=>{if(late||signal.aborted||Date.now()>=invocationDeadlineAt-drainMarginMs)throw Error('invocation_expired');};
 timer=setTimeout(()=>{late=true;abort.abort();},left);
 try{
  let parent=null;
  if(phase===2){parent=await dbStageAdapter({...stageOptions,phase:1}).readSealedStage();check();if(parent.phase!==1||!(parent.outcome==='restart_required'||(bootstrapOptions.recoverLinkedParent===true&&parent.recoveryParent===true&&parent.outcome==='other'))||!parent.sealed||parent.closure?.socketClosed!==true||parent.closure?.vaultFlushed!==true)throw Error('phase2_positive_parent_required');}
  const stage=dbStageAdapter({...stageOptions,phase,parent});
  const config={...bootstrapOptions,sink:stage.sink,signal,timeoutMs:Math.min(bootstrapOptions.timeoutMs??120000,Math.max(1,invocationDeadlineAt-Date.now()-drainMarginMs)),closeTimeoutMs:Math.min(bootstrapOptions.closeTimeoutMs??5000,drainMarginMs-500),
   makeSocket:args=>{check();return bootstrapOptions.makeSocket(args);},
   onDurableEvidence:async evidence=>{
    // Called by real bootstrap only after transport closed + auth writer drain.
    if(evidence.socketClosed&&!evidence.vaultFlushed&&evidence.reason!=='closure_unconfirmed'){
     if(late)throw Error('deadline_review_required');
     const outcome=evidence.accountVerified?'account_verified':(evidence.reason==='restart_required'&&evidence.linkedIdentityVerified?'restart_required':'other');
     await stage.closeNewStage({closeSocket:async()=>{},outcome,timeoutMs:Math.min(5000,drainMarginMs-500)});
    }
    if(evidence.vaultFlushed){if(late)throw Error('deadline_review_required');const durable=await stage.readSealedStage();if(durable.revision!==evidence.stageRevision||durable.ciphertextSha256!==evidence.stageCiphertextSha256)throw Error('durable_evidence_mismatch');}
   }
  };
  check();const controller=phase===1?await startIsolatedQrBootstrap(config):await verifyStagedSession({...config,stage:parent,key:stageOptions.stageKey,codec:stageOptions.codec,readSealedStage:async()=>parent});
  const finished=controller.finished.finally(()=>clearTimeout(timer));
  return Object.freeze({...controller,finished,phase,stage});
 }catch(e){clearTimeout(timer);abort.abort();throw e;}
}

// Bound both startup and the returned invocation. A late continuation sees the
// same aborted signal and cannot create a socket after the caller gets failure.
export async function startDbBootstrapPhase(options){
 const abort=new AbortController();const margin=options.drainMarginMs??6000;
 const left=options.invocationDeadlineAt-Date.now()-margin;
 if(!Number.isSafeInteger(options.invocationDeadlineAt)||left<1000)throw Error('coldstart_budget_insufficient');
 const signal=options.bootstrapOptions.signal?AbortSignal.any([abort.signal,options.bootstrapOptions.signal]):abort.signal;
 const bounded=async(work,ms)=>{let timer;try{return await Promise.race([work,new Promise((_,reject)=>{timer=setTimeout(()=>{abort.abort();reject(Error('invocation_deadline_uncertain'));},Math.max(1,ms));})]);}finally{clearTimeout(timer);}};
 const controller=await bounded(startDbBootstrapPhaseCore({...options,bootstrapOptions:{...options.bootstrapOptions,signal}}),left);
 const finished=bounded(controller.finished,options.invocationDeadlineAt-Date.now()).catch(()=>({phase:options.phase,reviewRequired:true,socketClosed:false,vaultFlushed:false,evidencePersisted:false,paired:false,promotionAllowed:false,reason:'invocation_deadline_uncertain'}));
 return Object.freeze({...controller,finished});
}
