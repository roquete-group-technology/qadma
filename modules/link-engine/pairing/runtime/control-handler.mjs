import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../../demo-account.mjs";
// Local Edge-compatible handler. Production transport remains the existing
// server-to-server RPC pattern; Care never receives a postgres connection/key.
import { createHmac, createHash, createPublicKey, verify, randomUUID } from 'node:crypto';
const ISS = 'https://qkiiwopkbcslquyfhdec.supabase.co/auth/v1';
const ORG = '10000000-0000-0000-0000-000000000002', ACCOUNT = DEMO_WHATSAPP_ACCOUNT;
const ID = /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const fail = () => { throw Error('denied'); };
export function signedEnvelope(key, body, nonce = randomUUID(), stamp = Math.floor(Date.now()/1000)) {
  const raw = JSON.stringify(body);
  const signature = createHmac('sha256', key).update(`qadma-exclusive-qr-sql-v1\n${stamp}\n${nonce}\n${raw}`).digest('hex');
  return { raw, stamp, nonce, signature };
}
export function verifyControlAuthorization(header, keys) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ') || header.length > 16384) fail();
  const parts = header.slice(7).split('.'); if(parts.length !== 3 || parts.some(p=>!p||!/^[a-zA-Z0-9_-]+$/.test(p))) fail();
  const h = JSON.parse(Buffer.from(parts[0],'base64url')), c = JSON.parse(Buffer.from(parts[1],'base64url'));
  if(h.alg!=='ES256'||h.typ!=='JWT'||!Object.hasOwn(keys,h.kid)||h.jwk||h.jku||h.x5u||h.crit) fail();
  const key=createPublicKey(keys[h.kid]);
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails.namedCurve!=='prime256v1'||
    !verify('sha256',Buffer.from(parts[0]+'.'+parts[1]),{key,dsaEncoding:'ieee-p1363'},Buffer.from(parts[2],'base64url'))) fail();
  const now=Math.floor(Date.now()/1000);
  if(c.iss!==ISS||c.aud!=='authenticated'||c.role!=='authenticated'||c.aal!=='aal2'||!ID.test(c.sub)||!ID.test(c.session_id)||
    !Number.isSafeInteger(c.exp)||c.exp<=now||!Number.isSafeInteger(c.iat)||c.iat>now||c.exp<=c.iat||
    (c.nbf!==undefined&&(!Number.isSafeInteger(c.nbf)||c.nbf>now))) fail();
  return {iss:ISS,aal:'aal2',sub:c.sub,session_id:c.session_id,exp:c.exp};
}
export function createEdge({enabled=false, qrKey, legacyKeySha, binding, publicKeys={}, transport, loadVerifiedRevocation, loadStageWrite, confirmContinuedSnapshot, serverOwnerReport=false, closedRetryControl}) {
  if(enabled) {
    if(!Buffer.isBuffer(qrKey)||qrKey.length!==32||!Buffer.isBuffer(legacyKeySha)||legacyKeySha.length!==32||
      createHash('sha256').update(qrKey).digest().equals(legacyKeySha)) throw Error('exclusive_key_required');
    if(!binding||binding.org!==ORG||binding.account!==ACCOUNT||!ID.test(binding.operationId)||
      binding.namespace!=='qr/'+binding.operationId) throw Error('server_scope');
  }
  return async req => {
    if(!enabled) return Response.json({ok:false},{status:503});
    try {
      if(req.method!=='POST'||new URL(req.url).pathname!=='/internal/qr-replacement/v1'||
        req.headers.get('origin')!=='https://demo.qadma.online'||req.headers.get('sec-fetch-site')!=='same-origin'||req.headers.has('cookie')) fail();
      const claims=verifyControlAuthorization(req.headers.get('authorization'),publicKeys);
      if(claims.sub!==binding.actor||claims.session_id!==binding.session)fail();
      // Bound total body ingestion; abort rather than accept arbitrary browser arguments.
      const reader=req.body?.getReader();let chunks=[],size=0;const deadline=Date.now()+3000;
      const wait=async promise=>{let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('body_timeout')),Math.max(1,deadline-Date.now()));})]);}finally{clearTimeout(timer);}};
      if(reader) { try { for(;;) { const {done,value}=await wait(reader.read());if(done)break;size+=value.length;if(size>40000)fail();chunks.push(Buffer.from(value)); } } finally { void reader.cancel().catch(()=>{}); } }
      const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if(Object.keys(input).sort().join(',')!=='args,operation') fail();
      if(!['snapshot','replace','admit','write','seal'].includes(input.operation)||!input.args||Array.isArray(input.args)||typeof input.args!=='object') fail();
      let args=input.args;
      if(input.operation==='replace'&&!serverOwnerReport){if(Object.keys(args).sort().join(',')!=='attestation'||typeof args.attestation!=='string')fail();}else if(Object.keys(args).length) fail();
      if(closedRetryControl&&['snapshot','replace'].includes(input.operation)){
        const result=await closedRetryControl.confirm({claims,signal:req.signal});
        if(req.signal.aborted||claims.exp<=Math.floor(Date.now()/1000))fail();
        return Response.json(result,{headers:{'cache-control':'no-store'}});
      }
      if(closedRetryControl&&input.operation==='admit')args=await closedRetryControl.proof({claims,signal:req.signal});
      if(input.operation==='snapshot'&&confirmContinuedSnapshot){
        const result=await confirmContinuedSnapshot({claims,signal:req.signal});
        if(req.signal.aborted||claims.exp<=Math.floor(Date.now()/1000))fail();
        return Response.json(result,{status:200,headers:{'cache-control':'no-store'}});
      }
      if(input.operation==='write'||input.operation==='seal') {
        args=await loadStageWrite({operation:input.operation,operationId:binding.operationId,namespace:binding.namespace,actor:claims.sub,session:claims.session_id,claims});
        if(!args||!Number.isSafeInteger(args.expectedRevision)||args.expectedRevision<0) fail();
        if(input.operation==='write'&&(typeof args.ciphertext!=='string'||!args.ciphertext||Buffer.byteLength(args.ciphertext)>524288)) fail();
      }
      if(input.operation==='replace') {
        args=await loadVerifiedRevocation({attestation:args.attestation,signal:req.signal,operationId:binding.operationId,actor:claims.sub,session:claims.session_id,claims});
        if(!args||args.kind!=='owner-authoritative-unlink'||args.confirmed!==true||!Number.isSafeInteger(args.observedAt)||
          typeof args.device!=='string'||!args.device||typeof args.evidenceId!=='string'||!args.evidenceId) fail();
      }
      if(req.signal.aborted||claims.exp<=Math.floor(Date.now()/1000)) fail();
      const result=await transport(signedEnvelope(qrKey,{operation:input.operation,operationId:binding.operationId,args,auth:claims}),claims.exp);
      return Response.json(result,{status:200,headers:{'cache-control':'no-store'}});
    } catch { return Response.json({ok:false,uncertain:true},{status:409,headers:{'cache-control':'no-store'}}); }
  };
}
