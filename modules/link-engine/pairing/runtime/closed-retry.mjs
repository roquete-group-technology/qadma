import {signedEnvelope} from './control-handler.mjs';
import {proveUnregistered} from './retry-proof.mjs';
import {loadLinkedAuthVerifier} from './provider-auth.mjs';
export function closedRetryControl({binding,qrKey,stageKey,codec,transport,closedRetry}){
 const id=/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
 if(!id.test(closedRetry?.parentOperationId)||closedRetry.parentOperationId===binding.operationId||!Number.isSafeInteger(closedRetry.parentGeneration)||closedRetry.parentGeneration<1||binding.generation!==closedRetry.parentGeneration+1)throw Error('retry_scope');
 const check=(claims,signal)=>{if(signal?.aborted||claims.sub!==binding.actor||claims.session_id!==binding.session||!Number.isSafeInteger(claims.exp)||claims.exp*1000<=Date.now())throw Error('retry_expired');};
 const confirm=async({claims,signal})=>{
  check(claims,signal);const r=await transport(signedEnvelope(qrKey,{operation:'control_status',operationId:binding.operationId,args:{namespace:binding.namespace,generation:binding.generation,phase:1},auth:claims}),claims.exp);check(claims,signal);
  if(closedRetry.freshRestart===true&&r.freshRestartAuthorized!==true)throw Error('fresh_restart_not_authorized');
  if(!['operationId','organization','account','namespace','actor','session'].every(k=>r?.[k]===binding[k])||r.retryParentOperationId!==closedRetry.parentOperationId||r.state!=='replaced'||r.contained!==true||r.previousDeviceRevoked!==true||r.ownerApproved!==true||r.admitted!==false||!Number.isSafeInteger(r.expiresAt)||r.expiresAt-Date.now()<180000)throw Error('retry_not_ready');
  return {ok:true,providerStarted:false,dispatchEnabled:false,oldProcessClosure:'unknown'};
 };
 return {confirm,proof:async({claims,signal})=>{
  await confirm({claims,signal});check(claims,signal);
  if(closedRetry.freshRestart===true){const proof=await transport(signedEnvelope(qrKey,{operation:'fresh_parent',operationId:binding.operationId,args:{},auth:claims}),claims.exp);check(claims,signal);if(proof.retiredAttempt!==true||proof.parentOperationId!==closedRetry.parentOperationId)throw Error('fresh_proof');return proof;}
  const stage=await transport(signedEnvelope(qrKey,{operation:'retry_parent',operationId:binding.operationId,args:{},auth:claims}),claims.exp);check(claims,signal);
  const verifyLinkedAuth=await loadLinkedAuthVerifier();check(claims,signal);
  const proof=proveUnregistered({stage,key:stageKey,codec,binding,...closedRetry,verifyLinkedAuth});check(claims,signal);return proof;
 }};
}
