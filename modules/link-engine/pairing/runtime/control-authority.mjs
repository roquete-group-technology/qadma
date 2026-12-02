import {createPublicKey,verify} from 'node:crypto';
import {signedEnvelope} from './control-handler.mjs';
const fail=()=>{throw Error('control_authority_denied');};
// The browser may carry a signed record, but cannot supply the authority/key or
// attest on its own. Issuance is a separate human verification responsibility.
export function verifyRevocationRecord(token,{keys,issuer,binding,status,claims,now=Date.now()}){
 if(typeof token!=='string'||token.length>8192)fail();
 const p=token.split('.');if(p.length!==3||p.some(x=>!x||!/^[A-Za-z0-9_-]+$/.test(x)))fail();
 const h=JSON.parse(Buffer.from(p[0],'base64url')),c=JSON.parse(Buffer.from(p[1],'base64url'));
 if(Object.keys(h).sort().join(',')!=='alg,kid,typ'||h.alg!=='EdDSA'||h.typ!=='qadma-revocation-v1'||!Object.hasOwn(keys,h.kid))fail();
 const key=createPublicKey(keys[h.kid]);if(key.asymmetricKeyType!=='ed25519'||!verify(null,Buffer.from(p[0]+'.'+p[1]),key,Buffer.from(p[2],'base64url')))fail();
 const fields='account,actor,aud,device,evidenceId,expiresAt,issuedAt,iss,kind,namespace,observedAt,operationId,organization,session,snapshotAt';
 if(Object.keys(c).sort().join(',')!==fields.split(',').sort().join(',')||c.iss!==issuer||c.aud!=='qadma-care-replacement'||c.kind!=='owner-authoritative-unlink'||!['operationId','organization','account','namespace','actor','session'].every(k=>c[k]===binding[k])||claims.sub!==c.actor||claims.session_id!==c.session||c.device!==status.device||typeof c.evidenceId!=='string'||!/^[a-f0-9-]{36}$/.test(c.evidenceId))fail();
 if(!['issuedAt','expiresAt','observedAt','snapshotAt'].every(k=>Number.isSafeInteger(c[k])&&c[k]>0)||c.snapshotAt!==status.snapshotAt||c.observedAt<=c.snapshotAt||c.observedAt>c.issuedAt||c.issuedAt>now||c.expiresAt<=now||c.expiresAt<=c.issuedAt||c.expiresAt-c.issuedAt>900000||status.state!=='snapshotted'||status.contained!==true)fail();
 return Object.freeze({kind:c.kind,confirmed:true,device:c.device,evidenceId:c.evidenceId,observedAt:c.observedAt});
}
export function controlAuthority({binding,qrKey,transport,revocationKeys,revocationIssuer,phase,serverOwnerReport=false}){
 const status=async(claims,{signal}={})=>{
  const check=()=>{if(signal?.aborted||claims.sub!==binding.actor||claims.session_id!==binding.session||!Number.isSafeInteger(claims.exp)||claims.exp*1000<=Date.now())fail();};check();
  const r=await transport(signedEnvelope(qrKey,{operation:'control_status',operationId:binding.operationId,args:{namespace:binding.namespace,generation:binding.generation,phase},auth:claims}));check();
  if(!['operationId','organization','account','namespace','actor','session'].every(k=>r?.[k]===binding[k])||!Number.isSafeInteger(r.expiresAt)||r.expiresAt<=Date.now())fail();return r;
 };
 return Object.freeze({
  async approve(claims,request,{signal}={}){
   if(request.adminSessionId!==binding.session||request.organization!==binding.organization||request.account!==binding.account)fail();
   const r=await status(claims,{signal});if([r.ownerApproved,r.previousDeviceRevoked,r.admitted,r.contained].some(v=>v!==true))fail();
   if(r.recoveryPhase!==undefined&&![1,2].includes(r.recoveryPhase))fail();
   return {authorized:true,ownerApproved:true,previousDeviceRevoked:true,privateQrChannel:true,organization:binding.organization,account:binding.account,adminSessionId:binding.session,expiresAt:Math.min(r.expiresAt,claims.exp*1000),recoveryPhase:r.recoveryPhase??1};
  },
  async revocation({claims,attestation,signal}){
   const r=await status(claims,{signal});return verifyRevocationRecord(serverOwnerReport?r.ownerReport:attestation,{keys:revocationKeys,issuer:revocationIssuer,binding,status:r,claims});
  }
 });
}
