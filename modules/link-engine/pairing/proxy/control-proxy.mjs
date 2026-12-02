export const ROUTE='/care-qr/internal/qr-replacement/v1';
const pinnedOrigin=typeof PAIRING_ORIGIN==='string'?PAIRING_ORIGIN:'';
export const TARGET=pinnedOrigin+"/internal/qr-replacement/v1";
const origin='https://demo.qadma.online',shape=x=>typeof x==='string'&&x.length<=16384&&/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(x);
const blocked=['cookie','x-vercel-trusted-oidc-idp-token','x-vercel-protection-bypass','x-vercel-set-bypass-cookie','x-qadma-caller-oidc'];
export function createControlProxy({enabled=false,getServerOidc,fetchImpl=fetch,timeoutMs=15000}){
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<10||timeoutMs>15000)throw Error('budget');
 return async(req,res)=>{
  const reply=(status,body)=>{if(!res.destroyed&&!res.writableEnded){res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff'});res.end(JSON.stringify(body));}};
  if(req.url!==ROUTE)return reply(404,{error:'not_found'});if(req.method!=='POST')return reply(405,{error:'method_denied'});if(!enabled)return reply(503,{error:'control_proxy_disabled'});
  const h=req.headers,seen=new Set();
  for(let i=0;i<(req.rawHeaders?.length??0);i+=2){const n=req.rawHeaders[i].toLowerCase();if(seen.has(n))return reply(403,{error:'private_request_denied'});seen.add(n);}
  if(blocked.some(k=>h[k]!==undefined)||Object.values(h).some(Array.isArray)||h.origin!==origin||h['sec-fetch-site']!=='same-origin'||h['content-type']!=='application/json'||!h.authorization?.startsWith('Bearer ')||!shape(h.authorization.slice(7))||h['transfer-encoding']||!/^[0-9]+$/.test(h['content-length']??'')||Number(h['content-length'])>10000)return reply(403,{error:'private_request_denied'});
  const abort=new AbortController();const stop=()=>abort.abort();req.once('aborted',stop);res.once('close',stop);
  let reader;const total=setTimeout(stop,timeoutMs);
  const bounded=(promise,ms)=>new Promise((resolve,reject)=>{let timer;const finish=(fn,x)=>{clearTimeout(timer);abort.signal.removeEventListener('abort',cancel);fn(x);};const cancel=()=>finish(reject,Error('aborted'));if(abort.signal.aborted)return cancel();abort.signal.addEventListener('abort',cancel,{once:true});timer=setTimeout(stop,ms);Promise.resolve(promise).then(x=>finish(resolve,x),x=>finish(reject,x));});
  try{
   const raw=await bounded((async()=>{const chunks=[];let size=0;for await(const c of req){size+=c.length;if(size>10000)throw Error('body');chunks.push(Buffer.from(c));}return Buffer.concat(chunks);})(),1000);
   if(raw.length!==Number(h['content-length']))throw Error('length');const body=JSON.parse(raw.toString('utf8'));
   if(Object.keys(body).sort().join(',')!=='args,operation'||!['snapshot','replace','admit','write','seal'].includes(body.operation)||!body.args||Array.isArray(body.args)||typeof body.args!=='object')throw Error('contract');
   if(Object.keys(body.args).length)throw Error('args'); // Evidence is resolved and verified exclusively by Care.
   const oidc=await bounded(Promise.resolve().then(()=>{if(abort.signal.aborted)throw Error('abort');return getServerOidc();}),1500);
   if(!shape(oidc)||(h['x-vercel-oidc-token']!==undefined&&h['x-vercel-oidc-token']!==oidc)||abort.signal.aborted)throw Error('oidc');
   const upstream=await bounded(fetchImpl(TARGET,{method:'POST',redirect:'error',credentials:'omit',cache:'no-store',signal:abort.signal,headers:{authorization:h.authorization,origin,'sec-fetch-site':'same-origin','content-type':'application/json','x-vercel-trusted-oidc-idp-token':oidc},body:raw}),10000);
   if(upstream.redirected||upstream.status!==200){void upstream.body?.cancel().catch(()=>{});return reply(upstream.status===503?503:409,{error:'control_unconfirmed',retryAllowed:false});}
   if(!/^application\/json(?:;|$)/i.test(upstream.headers.get('content-type')??''))throw Error('content');
   reader=upstream.body?.getReader();if(!reader)throw Error('body');
   const result=await bounded((async()=>{const chunks=[];let size=0;for(;;){const r=await reader.read();if(r.done)break;size+=r.value.length;if(size>1024)throw Error('size');chunks.push(Buffer.from(r.value));}return JSON.parse(Buffer.concat(chunks).toString('utf8'));})(),1000);
   // No arbitrary upstream JSON, credential material or SQL errors reach browser.
   if(Object.keys(result).sort().join(',')!=='dispatchEnabled,ok,oldProcessClosure,providerStarted'||result.ok!==true||result.providerStarted!==false||result.dispatchEnabled!==false||result.oldProcessClosure!=='unknown')throw Error('result');
   reply(200,result);
  }catch{reply(409,{error:'control_unconfirmed',retryAllowed:false});}
  finally{clearTimeout(total);stop();void reader?.cancel().catch(()=>{});req.off('aborted',stop);res.off('close',stop);}
 };
}
