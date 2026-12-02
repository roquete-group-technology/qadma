import {linkedAuthVerifier} from './linked-auth.mjs';
// Imported only inside authenticated control write or gated provider startup.
// Importing crypto code never creates a socket or loads stored credentials.
export async function loadLinkedAuthVerifier(){
 const [b,curve]=await Promise.all([import('@whiskeysockets/baileys'),import('libsignal/src/curve.js')]);
 return linkedAuthVerifier({...b,verifySignature:curve.default.verifySignature});
}
