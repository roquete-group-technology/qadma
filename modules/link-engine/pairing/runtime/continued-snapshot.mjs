import {signedEnvelope} from './control-handler.mjs';
// Immutable deployment configuration only. Never accepted from the browser.
export function continuedSnapshotConfirmation({binding,qrKey,transport,continuation}){
 const id=/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
 if(!id.test(continuation?.parentOperationId)||continuation.parentOperationId===binding.operationId)throw Error('continuation_scope');
 return async({claims,signal})=>{
  const check=()=>{if(signal?.aborted||claims.sub!==binding.actor||claims.session_id!==binding.session||!Number.isSafeInteger(claims.exp)||claims.exp*1000<=Date.now())throw Error('continuation_denied');};check();
  const r=await transport(signedEnvelope(qrKey,{operation:'control_status',operationId:binding.operationId,args:{namespace:binding.namespace,generation:binding.generation,phase:1},auth:claims}),claims.exp);check();
  if(!['operationId','organization','account','namespace','actor','session'].every(k=>r?.[k]===binding[k])||r.predecessorOperationId!==continuation.parentOperationId||r.state!=='snapshotted'||r.contained!==true||r.admitted!==false||r.previousDeviceRevoked!==false
   ||!Number.isSafeInteger(r.snapshotAt)||r.snapshotAt<=0||r.snapshotAt>Date.now()||!Number.isSafeInteger(r.expiresAt)||r.expiresAt-Date.now()<360000)throw Error('continuation_not_ready');
  return {ok:true,providerStarted:false,dispatchEnabled:false,oldProcessClosure:'unknown'};
 };
}
