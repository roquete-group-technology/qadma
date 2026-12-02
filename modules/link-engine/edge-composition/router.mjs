// Server-pinned successor discriminator. Routing is not authorization: both
// branches still verify HMAC, operation, channel, durable nonce and SQL scope.
export function composePreservingEdge({legacyControl,legacyRuntime,successorEnabled=false,successorOperationId,successorControl,successorRuntime}){
 if(typeof legacyControl!=='function'||typeof legacyRuntime!=='function')throw Error('legacy_handlers_required');
 if(successorEnabled&&(!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(successorOperationId)||typeof successorControl!=='function'||typeof successorRuntime!=='function'))throw Error('successor_binding_required');
 return async req=>{
  const u=new URL(req.url),channel=['control','runtime'].find(c=>['/functions/v1/qadma-demo-successor-edge/'+c,'/qadma-demo-successor-edge/'+c].includes(u.pathname));
  if(!channel||u.search)return Response.json({ok:false},{status:404});
  const old=channel==='control'?legacyControl:legacyRuntime;
  if(!successorEnabled)return old(req); // unchanged body and legacy validation
  if(req.method!=='POST'||req.headers.has('cookie')||req.headers.has('origin'))return Response.json({ok:false},{status:409});
  const reader=req.body?.getReader();if(!reader)return Response.json({ok:false},{status:409});
  let timer,listener,size=0;const chunks=[];
  const cancelled=new Promise((_,reject)=>{listener=()=>reject(Error('cancelled'));req.signal.addEventListener('abort',listener,{once:true});if(req.signal.aborted)listener();timer=setTimeout(()=>reject(Error('body_deadline')),1000);});
  try{
   for(;;){const x=await Promise.race([reader.read(),cancelled]);if(x.done)break;size+=x.value.byteLength;if(size>800000)throw Error('body_limit');chunks.push(x.value);}
   const bytes=new Uint8Array(size);let offset=0;for(const b of chunks){bytes.set(b,offset);offset+=b.length;}
   const envelope=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),body=JSON.parse(envelope.raw);
   const handler=body.operationId===successorOperationId?(channel==='control'?successorControl:successorRuntime):old;
   if(req.signal.aborted)throw Error('cancelled');
   // A rejected/uncertain successor NEVER falls back to the legacy handler.
   return await handler(new Request(req.url,{method:req.method,headers:req.headers,body:bytes,signal:req.signal,redirect:'error'}));
  }catch{return Response.json({ok:false,uncertain:true},{status:409,headers:{'cache-control':'no-store'}});}
  finally{clearTimeout(timer);req.signal.removeEventListener('abort',listener);void reader.cancel().catch(()=>{});}
 };
}
