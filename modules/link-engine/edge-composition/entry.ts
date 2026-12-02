import{Buffer}from'node:buffer';
import{composeEdge as legacyEdge}from'./legacy/edge-entry.mjs';
import{composeEdge as nextEdge}from'../source/qadma-link-provider-outcome-local-20261118/runtime/edge-entry.mjs';
import{composePreservingEdge}from'./router.mjs';
// Legacy pins verified in deployed v15. No environment switch can enable V4.
const legacyOperation='10abbce2-7f41-43a3-9af4-d2bb68c27217';
const successorEnabled=typeof V4_SUCCESSOR_ENABLED==='boolean'?V4_SUCCESSOR_ENABLED:false;
const successorOperation=typeof V4_SUCCESSOR_OPERATION==='string'?V4_SUCCESSOR_OPERATION:'';
const readHex=(name:string)=>{const value=Deno.env.get(name);if(!value||!/^[a-f0-9]{64}$/.test(value))throw Error('protected_config_invalid');return Buffer.from(value,'hex');};
const legacyConfig=async()=>({operationId:legacyOperation,qrKey:readHex('QADMA_SUCCESSOR_QR_KEY_HEX'),runtimeKey:readHex('QADMA_SUCCESSOR_RUNTIME_KEY_HEX'),legacyKeySha:readHex('QADMA_LEGACY_RUNTIME_KEY_SHA256').toString('hex'),serverCredential:Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')});
const nextConfig=async()=>{const qrKey=readHex('QADMA_V4_QR_KEY_HEX'),runtimeKey=readHex('QADMA_V4_RUNTIME_KEY_HEX');
 const previous=[readHex('QADMA_SUCCESSOR_QR_KEY_HEX'),readHex('QADMA_SUCCESSOR_RUNTIME_KEY_HEX')];
 if(qrKey.equals(runtimeKey)||previous.some(k=>k.equals(qrKey)||k.equals(runtimeKey)))throw Error('exclusive_generation_keys');
 return{operationId:successorOperation,qrKey,runtimeKey,legacyKeySha:readHex('QADMA_LEGACY_RUNTIME_KEY_SHA256').toString('hex'),serverCredential:Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')};};
const legacyControl=await legacyEdge({enabled:true,allowedChannels:['control'],loadProtectedConfig:legacyConfig});
const legacyRuntime=await legacyEdge({enabled:true,allowedChannels:['runtime'],loadProtectedConfig:legacyConfig});
const successorControl=await nextEdge({enabled:successorEnabled,allowedChannels:['control'],loadProtectedConfig:nextConfig});
const successorRuntime=await nextEdge({enabled:successorEnabled,allowedChannels:['runtime'],loadProtectedConfig:nextConfig});
export default composePreservingEdge({legacyControl,legacyRuntime,successorEnabled,successorOperationId:successorOperation,successorControl,successorRuntime});
