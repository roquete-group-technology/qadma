import {validateGatewayAnonJwt} from '../source/qadma-link-provider-outcome-local-20261118/care/runtime/gateway-validation.mjs';
// This executable never receives the legacy runtime key or the QR authority key.
export function continuationConfigLoader(scope,read=n=>process.env[n]){return async()=>{
 try{const get=n=>{const v=read(n);if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error();return Buffer.from(v,'hex');};
  const c={...scope,runtimeKey:get('QADMA_V4_RUNTIME_KEY_HEX'),vaultKey:get('QADMA_V4_VAULT_KEY_HEX'),journalKey:get('QADMA_V4_JOURNAL_KEY_HEX'),dispatchKey:get('QADMA_EXACT_DISPATCH_SECRET'),gatewayAnonJwt:read('QADMA_DEMO_GATEWAY_ANON_JWT')};
  validateGatewayAnonJwt(c.gatewayAnonJwt);if(new Set([c.runtimeKey,c.vaultKey,c.journalKey,c.dispatchKey].map(k=>k.toString('hex'))).size!==4)throw Error();return Object.freeze(c);
 }catch{throw Error('continuation_protected_config_invalid');}
};}
