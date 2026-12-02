import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../../demo-account.mjs";
import {createHash} from 'node:crypto';
import {validateGatewayAnonJwt} from './gateway-validation.mjs';
const id=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const org='10000000-0000-0000-0000-000000000002',account=DEMO_WHATSAPP_ACCOUNT;
// Read only when the immutable release gate permits this channel. No enumeration,
// logging, fallback credential or privileged RPC key in Care.
export function protectedConfigLoader(read=name=>process.env[name],loadCodec=async()=>{const b=await import('@whiskeysockets/baileys');return {stringify:x=>JSON.stringify(x,b.BufferJSON.replacer),parse:x=>JSON.parse(x,b.BufferJSON.reviver)};}){
 return async channel=>{
  if(!['dispatch','control','qr','transport'].includes(channel))throw Error('protected_channel_invalid');
  try{
   const text=n=>{const v=read(n);if(typeof v!=='string'||!v)throw Error();return v;};
   const hex=n=>{const v=text(n);if(!/^[a-f0-9]{64}$/.test(v))throw Error();return v;};
   if(channel==='transport'){
    const binding=JSON.parse(text('QADMA_TRANSPORT_BINDING_JSON'));
    if(Object.keys(binding).sort().join(',')!=='account,actor,generation,jobId,namespace,operationId,organization,purpose,releaseDigest,session'||binding.purpose!=='transport-test'||binding.organization!==org||binding.account!==account||!['actor','session','operationId','jobId'].every(k=>id.test(binding[k]))||binding.namespace!=='qr/'+binding.operationId||!Number.isSafeInteger(binding.generation)||binding.generation<1||!/^[a-f0-9]{64}$/.test(binding.releaseDigest))throw Error();
    const runtimeKey=Buffer.from(hex('QADMA_SUCCESSOR_RUNTIME_KEY_HEX'),'hex'),legacySha=hex('QADMA_LEGACY_RUNTIME_KEY_SHA256');if(createHash('sha256').update(runtimeKey).digest('hex')===legacySha)throw Error();
    const gatewayAnonJwt=text('QADMA_DEMO_GATEWAY_ANON_JWT');validateGatewayAnonJwt(gatewayAnonJwt);
    return Object.freeze({binding:Object.freeze(binding),runtimeKey,gatewayAnonJwt,dispatchSecret:hex('QADMA_EXACT_DISPATCH_SECRET'),vaultKey:Buffer.from(hex('QADMA_SUCCESSOR_VAULT_KEY_HEX'),'hex'),journalKey:Buffer.from(hex('QADMA_SUCCESSOR_JOURNAL_KEY_HEX'),'hex')});
   }
   if(channel!=='dispatch'){
    const binding=JSON.parse(text('QADMA_QR_BINDING_JSON'));
    if(Object.keys(binding).sort().join(',')!=='account,actor,generation,namespace,operationId,organization,session'||binding.organization!==org||binding.account!==account||!['actor','session','operationId'].every(k=>id.test(binding[k]))||binding.namespace!=='qr/'+binding.operationId||!Number.isSafeInteger(binding.generation)||binding.generation<1)throw Error();
    const qrKey=Buffer.from(hex('QADMA_SUCCESSOR_QR_KEY_HEX'),'hex'),runtimeKey=Buffer.from(hex('QADMA_SUCCESSOR_RUNTIME_KEY_HEX'),'hex'),legacyKeySha=Buffer.from(hex('QADMA_LEGACY_RUNTIME_KEY_SHA256'),'hex');
    if(qrKey.equals(runtimeKey)||[qrKey,runtimeKey].some(k=>createHash('sha256').update(k).digest().equals(legacyKeySha)))throw Error();
    const publicKeys=JSON.parse(text('QADMA_DEMO_ADMIN_PUBLIC_KEYS_JSON')),revocationKeys=JSON.parse(text('QADMA_REVOCATION_PUBLIC_KEYS_JSON')),revocationIssuer=text('QADMA_REVOCATION_ISSUER');
    for(const keys of [publicKeys,revocationKeys]){if(!keys||Array.isArray(keys)||!Object.keys(keys).length||Object.keys(keys).length>5||Object.values(keys).some(v=>typeof v!=='string'||!v.startsWith('-----BEGIN PUBLIC KEY-----')))throw Error();}
    if(Object.values(publicKeys).some(v=>Object.values(revocationKeys).includes(v)))throw Error();
    const stagePhase=Number(text('QADMA_QR_STAGE_PHASE'));if(![1,2].includes(stagePhase))throw Error();
    const gatewayAnonJwt=text('QADMA_DEMO_GATEWAY_ANON_JWT');validateGatewayAnonJwt(gatewayAnonJwt);
    const stageKey=Buffer.from(hex('QADMA_QR_STAGE_KEY_HEX'),'hex'),successorKey=Buffer.from(hex('QADMA_SUCCESSOR_VAULT_KEY_HEX'),'hex');
    const keySet=[qrKey,runtimeKey,stageKey,successorKey];if(new Set(keySet.map(k=>k.toString('hex'))).size!==4||[stageKey,successorKey].some(k=>createHash('sha256').update(k).digest().equals(legacyKeySha)))throw Error();
    return Object.freeze({binding:Object.freeze(binding),qrKey,legacyKeySha,publicKeys,revocationKeys,revocationIssuer,stagePhase,gatewayAnonJwt,stageKey,successorKey,codec:await loadCodec()});
   }
   const binding=JSON.parse(text('QADMA_SUCCESSOR_BINDING_JSON'));
   if(Object.keys(binding).sort().join(',')!=='account,actor,generation,jobId,namespace,operationId,organization,releaseDigest,session'||binding.organization!==org||binding.account!==account||!['actor','session','operationId','jobId'].every(k=>id.test(binding[k]))||binding.namespace!=='qr/'+binding.operationId||!Number.isSafeInteger(binding.generation)||binding.generation<1||!/^[a-f0-9]{64}$/.test(binding.releaseDigest))throw Error();
   const runtimeKey=Buffer.from(hex('QADMA_SUCCESSOR_RUNTIME_KEY_HEX'),'hex'),legacyRuntimeClientKeyHex=hex('QADMA_LEGACY_RUNTIME_CLIENT_KEY_HEX');
   if(runtimeKey.equals(Buffer.from(legacyRuntimeClientKeyHex,'hex')))throw Error();
   const expected=hex('QADMA_LEGACY_RUNTIME_KEY_SHA256');
   if(createHash('sha256').update(Buffer.from(legacyRuntimeClientKeyHex,'hex')).digest('hex')!==expected)throw Error();
   const gatewayAnonJwt=text('QADMA_DEMO_GATEWAY_ANON_JWT');validateGatewayAnonJwt(gatewayAnonJwt);
   return Object.freeze({binding:Object.freeze(binding),runtimeKey,legacyRuntimeClientKeyHex,gatewayAnonJwt,dispatchSecret:hex('QADMA_EXACT_DISPATCH_SECRET'),vaultKey:Buffer.from(hex('QADMA_SUCCESSOR_VAULT_KEY_HEX'),'hex'),journalKey:Buffer.from(hex('QADMA_SUCCESSOR_JOURNAL_KEY_HEX'),'hex')});
  }catch{throw Error('protected_config_invalid');}
 };
}
