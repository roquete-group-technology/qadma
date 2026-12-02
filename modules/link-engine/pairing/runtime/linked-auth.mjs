import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../../demo-account.mjs";
// Server-only provider contract. No socket, network, environment or logging.
// A signed identity is eligibility for verification, NOT proof of live connection.
export function linkedAuthVerifier({verifySignature,proto,WA_ADV_ACCOUNT_SIG_PREFIX,WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX,WA_ADV_DEVICE_SIG_PREFIX}) {
 return creds=>{
  try {
   if(typeof creds?.me?.id!=='string'||creds.me.id.replace(/:\d+(?=@)/,'')!==DEMO_WHATSAPP_JID)return false;
   // Protobuf toJSON serializes account fields as base64 even with BufferJSON.
   // Restore that official representation before checking length/signatures.
   if(!creds.account||JSON.stringify(creds.account).length>20000)return false;
   const a=proto.ADVSignedDeviceIdentity.fromObject(creds.account),k=creds.signedIdentityKey;
   const bytes=(v,n)=>v instanceof Uint8Array&&(n===undefined?v.length>0:v.length===n);
   if(!bytes(k?.public,32)||!bytes(a?.details)||a.details.length>4096||!bytes(a.accountSignatureKey,32)||!bytes(a.accountSignature,64)||!bytes(a.deviceSignature,64))return false;
   const identity=proto.ADVDeviceIdentity.decode(a.details);
   const prefix=identity.deviceType===proto.ADVEncryptionType.HOSTED?WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX:WA_ADV_ACCOUNT_SIG_PREFIX;
   const publicKey=x=>Buffer.concat([Buffer.from([5]),x]);
   return verifySignature(publicKey(a.accountSignatureKey),Buffer.concat([prefix,a.details,k.public]),a.accountSignature)===true&&
    verifySignature(publicKey(k.public),Buffer.concat([WA_ADV_DEVICE_SIG_PREFIX,a.details,k.public,a.accountSignatureKey]),a.deviceSignature)===true;
  }catch{return false;}
 };
}
