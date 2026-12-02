import {protectedConfigLoader} from './runtime/operational-config.mjs';
// These values must be supplied by the reviewed server build, never the request.
export function pairingConfigLoader(binding,read=n=>process.env[n],codecFactory){
 const aliases={QADMA_SUCCESSOR_QR_KEY_HEX:'QADMA_V4_QR_KEY_HEX',QADMA_SUCCESSOR_RUNTIME_KEY_HEX:'QADMA_V4_RUNTIME_KEY_HEX',QADMA_QR_STAGE_KEY_HEX:'QADMA_V4_STAGE_KEY_HEX',QADMA_SUCCESSOR_VAULT_KEY_HEX:'QADMA_V4_VAULT_KEY_HEX'};
 const load=protectedConfigLoader(n=>n==='QADMA_QR_BINDING_JSON'?JSON.stringify(binding):n==='QADMA_QR_STAGE_PHASE'?'1':read(aliases[n]??n),codecFactory);
 return async channel=>{if(!['control','qr'].includes(channel))throw Error('pairing_channel');return {...await load(channel),serverOwnerReport:true};};
}
