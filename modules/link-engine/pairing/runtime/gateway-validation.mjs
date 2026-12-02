export function validateGatewayAnonJwt(jwt,nowMs=Date.now()){
 try{
  if(typeof jwt!=='string'||jwt.length>8192||!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(jwt))throw Error();
  const [h,p]=jwt.split('.'),header=JSON.parse(Buffer.from(h,'base64url').toString('utf8')),claims=JSON.parse(Buffer.from(p,'base64url').toString('utf8'));
  if(!header||Array.isArray(header)||header.alg!=='HS256'||(header.typ!==undefined&&header.typ!=='JWT')||!claims||Array.isArray(claims)||claims.role!=='anon'||claims.ref!=='qkiiwopkbcslquyfhdec'||(claims.iss!==undefined&&claims.iss!=='supabase')||!Number.isSafeInteger(claims.exp)||claims.exp<=Math.floor(nowMs/1000))throw Error();
  return jwt;
 }catch{throw Error('edge_gateway_anon_jwt_required');}
}
