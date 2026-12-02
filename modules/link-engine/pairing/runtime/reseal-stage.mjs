import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../../demo-account.mjs";
import {createHash,createDecipheriv,createCipheriv,randomBytes} from 'node:crypto';
// Trusted server only; no read of legacy auth. The source is an explicitly
// sealed QR stage, with positive closure evidence for THAT NEW stage socket.
// This says nothing about closure of the old process.
export function resealStage({organization,account,operationId,namespace,generation,stage,stageKey,successorKey,codec,verifyLinkedAuth}){
 if(organization!=='10000000-0000-0000-0000-000000000002'||account!==DEMO_WHATSAPP_ACCOUNT||namespace!==`qr/${operationId}`||!Number.isSafeInteger(generation)||generation<1||
 !Buffer.isBuffer(stageKey)||stageKey.length!==32||!Buffer.isBuffer(successorKey)||successorKey.length!==32||
 !/^auth_bootstrap_[a-f0-9]{32}$/.test(stage?.entry)||!Number.isSafeInteger(stage.revision)||stage.revision<1||stage.sealed!==true||
 stage.closure?.socketClosed!==true||stage.closure?.vaultFlushed!==true||stage.closure.stageRevision!==stage.revision||stage.closure.stageCiphertextSha256!==stage.ciphertextSha256)throw Error('sealed_stage_required');
 if(typeof stage.ciphertext!=='string'||stage.ciphertext.length>524288||createHash('sha256').update(stage.ciphertext).digest('hex')!==stage.ciphertextSha256)throw Error('stage_hash');
 let plaintext;
 try{
  const b=Buffer.from(stage.ciphertext,'base64'),d=createDecipheriv('aes-256-gcm',stageKey,b.subarray(0,12));
  d.setAAD(Buffer.from(`qadma-gateway-v1:${organization}:${stage.entry}`));d.setAuthTag(b.subarray(12,28));plaintext=Buffer.concat([d.update(b.subarray(28)),d.final()]);
  const auth=codec.parse(plaintext.toString('utf8'));
  if(typeof verifyLinkedAuth!=='function'||verifyLinkedAuth(auth?.creds)!==true||auth.creds.me?.id?.replace(/:\d+(?=@)/,'')!==(account.slice(3)+'@s.whatsapp.net')||!auth.keys||typeof auth.keys!=='object'||Array.isArray(auth.keys))throw Error('stage_identity');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',successorKey,iv);c.setAAD(Buffer.from(`qadma-successor-v1:${organization}:${namespace}:${generation}:auth`));
  const body=Buffer.concat([c.update(plaintext),c.final()]);return {ciphertext:Buffer.concat([iv,c.getAuthTag(),body]).toString('base64'),sourceEntry:stage.entry,sourceRevision:stage.revision,sourceSha256:stage.ciphertextSha256};
 }finally{plaintext?.fill(0);}
}
