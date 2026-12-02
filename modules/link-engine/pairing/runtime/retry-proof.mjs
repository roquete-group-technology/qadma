import {createHash,createDecipheriv} from 'node:crypto';
// Server-only. Never logs or returns auth material. No socket, old vault or send.
export function proveUnregistered({stage,key,codec,binding,parentOperationId,parentGeneration,verifyLinkedAuth,persistenceRecovery=false}){
 if(!Buffer.isBuffer(key)||key.length!==32||!stage||stage.operationId!==parentOperationId||stage.generation!==parentGeneration||stage.organization!==binding.organization||stage.account!==binding.account||stage.phase!==1||!(stage.outcome==='other'||(persistenceRecovery===true&&stage.outcome==='restart_required'))||stage.closed!==true||stage.sealed!==true||!Number.isSafeInteger(stage.revision)||stage.revision<1||!/^auth_bootstrap_[a-f0-9]{32}$/.test(stage.entry)||typeof stage.ciphertext!=='string'||stage.ciphertext.length>524288||createHash('sha256').update(stage.ciphertext).digest('hex')!==stage.ciphertextSha256)throw Error('retry_stage_proof');
 let plaintext;
 try{
  const blob=Buffer.from(stage.ciphertext,'base64');if(blob.length<29)throw Error();
  const d=createDecipheriv('aes-256-gcm',key,blob.subarray(0,12));d.setAAD(Buffer.from(`qadma-gateway-v1:${binding.organization}:${stage.entry}`));d.setAuthTag(blob.subarray(12,28));
  plaintext=Buffer.concat([d.update(blob.subarray(28)),d.final()]);const auth=codec.parse(plaintext.toString('utf8'));
  if(!auth?.keys||typeof auth.keys!=='object'||Array.isArray(auth.keys))throw Error();
  if(typeof verifyLinkedAuth==='function'&&verifyLinkedAuth(auth.creds)===true)return {parentOperationId,entry:stage.entry,revision:stage.revision,sha256:stage.ciphertextSha256,linkedIdentityVerified:true};
  if(persistenceRecovery===true)throw Error('linked_recovery_identity_required');
  // Partial or invalid identity is never treated as an empty session.
  if(auth.creds?.registered!==false||auth.creds.me!=null||auth.creds.account!=null)throw Error();
  return {parentOperationId,entry:stage.entry,revision:stage.revision,sha256:stage.ciphertextSha256,registered:false};
 }catch{throw Error('retry_unregistered_not_proven');}finally{plaintext?.fill(0);}
}
