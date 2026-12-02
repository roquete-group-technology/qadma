export const ROUTE='/care-qr/internal/admin/isolated-pairing';
const pinnedOrigin=typeof PAIRING_ORIGIN==='string'?PAIRING_ORIGIN:'';
export const TARGET=pinnedOrigin+"/internal/admin/isolated-pairing";
const ORIGIN='https://demo.qadma.online';
const DENIED_HEADERS=['x-vercel-oidc-token','x-vercel-trusted-oidc-idp-token','x-qadma-caller-oidc','x-vercel-protection-bypass','x-vercel-set-bypass-cookie'];
const PRIVATE_HEADERS={'cache-control':'no-store, no-cache, must-revalidate','pragma':'no-cache','x-content-type-options':'nosniff','referrer-policy':'no-referrer','x-accel-buffering':'no'};
const tokenShape=x=>typeof x==='string'&&x.length>=16&&x.length<=16384&&/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(x);

// Pure factory. No env discovery, network, credential lookup or logging on import.
export function createQrProxy({env,getServerOidc,fetchImpl=globalThis.fetch,limits={},allowRuntimeOidcHeader=false}) {
 if(typeof allowRuntimeOidcHeader!=='boolean')throw Error('proxy_identity_config');
 const forbidden=name=>DENIED_HEADERS.includes(name)&&!(allowRuntimeOidcHeader&&name==='x-vercel-oidc-token');
 const budget={totalMs:125000,bodyMs:500,oidcMs:1500,headersMs:5000,idleMs:90000,drainMs:5000,maxBytes:131072,...limits};
 for(const [name,value]of Object.entries(budget))if(!Number.isInteger(value)||value<1||value>({totalMs:125000,bodyMs:500,oidcMs:1500,headersMs:5000,idleMs:90000,drainMs:5000,maxBytes:131072}[name]??0))throw Error('proxy_limits');
 if(typeof getServerOidc!=='function'||typeof fetchImpl!=='function')throw Error('proxy_dependencies');
 return async(req,res)=>{
  const deny=(status,error)=>{if(res.destroyed||res.writableEnded)return;res.writeHead(status,{...PRIVATE_HEADERS,'content-type':'application/json','connection':'close'});res.end(JSON.stringify({error}));};
  if(req.url!==ROUTE)return deny(404,'route_denied');
  if(req.method!=='POST')return deny(405,'method_denied');
  if(env?.QADMA_QR_PROXY_ENABLED!=='true')return deny(503,'qr_proxy_disabled');
  if(env.VERCEL!=='1'||env.VERCEL_ENV!=='preview'||env.VERCEL_PROJECT_ID!=='prj_ARR5wfZPLFyTAvsNUHeK3VgegWuM'||env.VERCEL_ORG_ID!=='team_tFAOMtfNMXw36X1jDTXQrOAs')return deny(503,'qr_proxy_binding_denied');
  const h=req.headers??{};
  const protectedNames=new Set(['authorization','origin','sec-fetch-site','accept','content-length','cookie','transfer-encoding',...DENIED_HEADERS]);
  const seen=new Set();
  for(let i=0;i<(req.rawHeaders?.length??0);i+=2){const name=String(req.rawHeaders[i]).toLowerCase();if(forbidden(name)||(protectedNames.has(name)&&seen.has(name)))return deny(403,'private_request_denied');seen.add(name);}
  const emptyParsedBody=req.body===undefined||req.body===null||req.body===''||(Buffer.isBuffer(req.body)&&req.body.length===0);
  if(Object.entries(h).some(([k,v])=>Array.isArray(v)||forbidden(k.toLowerCase()))||h.cookie!==undefined||h['transfer-encoding']!==undefined||h.origin!==ORIGIN||h['sec-fetch-site']!=='same-origin'||h.accept!=='text/event-stream'||(h['content-length']!==undefined&&h['content-length']!=='0')||typeof h.authorization!=='string'||!h.authorization.startsWith('Bearer ')||!tokenShape(h.authorization.slice(7))||!emptyParsedBody)return deny(403,'private_request_denied');

  const abort=new AbortController();let reader,oidc='',headersSent=false;
  const stop=()=>abort.abort();req.once('aborted',stop);res.once('close',stop);
  const total=setTimeout(stop,budget.totalMs);
  // Every wait also observes client disconnect/total deadline. Late operations
  // cannot trigger a request/retry or rewrite the already uncertain outcome.
  const bounded=(work,ms)=>new Promise((resolve,reject)=>{
    let timer;const done=(fn,value)=>{clearTimeout(timer);abort.signal.removeEventListener('abort',cancel);fn(value);};
    const cancel=()=>done(reject,Error('proxy_aborted'));
    if(abort.signal.aborted){reject(Error('proxy_aborted'));return;}
    abort.signal.addEventListener('abort',cancel,{once:true});
    timer=setTimeout(()=>{stop();},ms);
    Promise.resolve(work).then(v=>done(resolve,v),e=>done(reject,e));
  });
  const cancelReader=()=>{try{void reader?.cancel().catch(()=>{});}catch{}};
  try {
    if(req.aborted||res.destroyed)throw Error('proxy_aborted');
    await bounded((async()=>{for await(const chunk of req){if(chunk?.length)throw Error('nonempty_body');}})(),budget.bodyMs);
    if(abort.signal.aborted)throw Error('proxy_aborted');
    oidc=await bounded(Promise.resolve().then(()=>{if(abort.signal.aborted)throw Error('proxy_aborted');return getServerOidc();}),budget.oidcMs);
    if(abort.signal.aborted||!tokenShape(oidc))throw Error('server_identity_missing');
    const runtimeCopies=Object.entries(h).filter(([k])=>k.toLowerCase()==='x-vercel-oidc-token');
    if(runtimeCopies.length>1||(runtimeCopies.length===1&&(!allowRuntimeOidcHeader||runtimeCopies[0][1]!==oidc)))throw Error('runtime_identity_copy_mismatch');
    const request={method:'POST',credentials:'omit',redirect:'error',cache:'no-store',signal:abort.signal,headers:{authorization:h.authorization,origin:ORIGIN,'sec-fetch-site':'same-origin',accept:'text/event-stream','content-length':'0','x-vercel-trusted-oidc-idp-token':oidc}};
    const work=Promise.resolve().then(()=>{if(abort.signal.aborted)throw Error('proxy_aborted');return fetchImpl(TARGET,request);}).then(response=>{if(abort.signal.aborted){void response.body?.cancel().catch(()=>{});throw Error('proxy_aborted');}return response;});
    oidc='';
    const upstream=await bounded(work,budget.headersMs);
    // One whitelisted diagnostic, never return upstream content or headers.
    if(!upstream.redirected&&[401,403].includes(upstream.status)){void upstream.body?.cancel().catch(()=>{});return deny(403,'qr_authorization_denied');}
    if(!upstream.redirected&&upstream.status===503&&/^application\/json(?:\s*;|\s*$)/i.test(upstream.headers.get('content-type')??'')&&upstream.body){
      let disabled=false;
      try{
        reader=upstream.body.getReader();
        disabled=await bounded((async()=>{let size=0;const chunks=[];for(;;){const x=await reader.read();if(x.done)break;size+=x.value.byteLength;if(size>256)throw Error('diagnostic_limit');chunks.push(Buffer.from(x.value));}
          const text=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));
          return /^\s*\{\s*"error"\s*:\s*"pairing_disabled"\s*\}\s*$/.test(text);
        })(),500);
      }catch{/* Every unknown/oversize/timeout stays generic; no logs. */}
      return deny(503,disabled?'qr_upstream_pairing_disabled':'qr_upstream_unavailable');
    }
    if(upstream.redirected||upstream.status!==200||!/^text\/event-stream(?:\s*;|\s*$)/i.test(upstream.headers.get('content-type')??'')||!upstream.body){void upstream.body?.cancel().catch(()=>{});return deny(upstream.status===503?503:502,'qr_upstream_unavailable');}
    reader=upstream.body.getReader();
    res.writeHead(200,{...PRIVATE_HEADERS,'content-type':'text/event-stream; charset=utf-8'});headersSent=true;res.flushHeaders?.();
    let bytes=0;
    while(!abort.signal.aborted){
      const {done,value}=await bounded(reader.read(),budget.idleMs);if(done)break;
      bytes+=value.byteLength;if(bytes>budget.maxBytes)throw Error('stream_limit');
      if(!res.write(Buffer.from(value))){
        let drained;
        const work=new Promise(resolve=>{drained=resolve;res.once('drain',drained);});
        try{await bounded(work,budget.drainMs);}finally{res.off('drain',drained);}
      }
    }
    if(abort.signal.aborted)throw Error('proxy_aborted');
    if(!res.writableEnded&&!res.destroyed)res.end();
  } catch {
    if(headersSent){if(!res.destroyed)res.destroy();}
    else deny(abort.signal.aborted?504:502,'qr_proxy_unconfirmed');
  } finally {
    oidc='';clearTimeout(total);stop();cancelReader();
    req.off('aborted',stop);res.off('close',stop);
  }
 };
}



