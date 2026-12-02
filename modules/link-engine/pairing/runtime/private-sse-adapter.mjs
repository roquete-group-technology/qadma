// Not mounted. Requires real authenticated-session + CSRF verifier and trusted bootstrap factory.
export function createPrivateBootstrapSseHandler({verifyRequest,startBootstrap,lifetimeMs=120000,verifyTimeoutMs=3000,drainMs=15000,workDeadline}){
 if(workDeadline!==undefined&&!Number.isSafeInteger(workDeadline))throw Error('private_sse_deadline');
 if(!Number.isSafeInteger(drainMs)||drainMs<1||drainMs>20000)throw Error('private_sse_drain_budget');
 if(typeof verifyRequest!=='function'||typeof startBootstrap!=='function'||!Number.isInteger(lifetimeMs)||lifetimeMs<1||lifetimeMs>120000||!Number.isInteger(verifyTimeoutMs)||verifyTimeoutMs<1||verifyTimeoutMs>5000)throw Error('private_sse_dependencies');
 return async(req,res)=>{
  if(req.url!=='/internal/admin/isolated-pairing'||req.method!=='POST'){res.writeHead(404);res.end();return;}
  if(req.headers.origin!=='https://demo.qadma.online'||req.headers.accept!=='text/event-stream'||req.headers['transfer-encoding']||Number(req.headers['content-length']??0)!==0){res.writeHead(403);res.end();return;}
  const abortController=new AbortController();const earlyAbort=()=>abortController.abort();req.once('aborted',earlyAbort);res.once('close',earlyAbort);
  let approved,verificationTimer;try{approved=await Promise.race([Promise.resolve().then(()=>verifyRequest(req,{signal:abortController.signal})),new Promise((_,reject)=>{verificationTimer=setTimeout(()=>{earlyAbort();reject(Error('verification_timeout'));},verifyTimeoutMs);})]);}catch{req.off('aborted',earlyAbort);res.off('close',earlyAbort);if(!res.destroyed&&!res.writableEnded){res.writeHead(403);res.end();}return;}finally{clearTimeout(verificationTimer);}
  if(abortController.signal.aborted){req.off('aborted',earlyAbort);res.off('close',earlyAbort);return;}
  if(approved?.authorized!==true||approved.ownerApproved!==true||approved.csrfVerified!==true||typeof approved.sessionId!=='string'||!approved.sessionId||!Number.isSafeInteger(approved.expiresAt)||approved.expiresAt<=Date.now()){req.off('aborted',earlyAbort);res.off('close',earlyAbort);res.writeHead(403);res.end();return;}
 let controller,aborted=false,timer,stopWork,startWork;const stop=()=>{aborted=true;abortController.abort();if(controller&&!stopWork){stopWork=Promise.resolve().then(()=>controller.stop());void stopWork.catch(()=>{});}};
 const untilAbort=async work=>{let listener;try{return await Promise.race([work,new Promise((_,reject)=>{listener=()=>reject(Error('private_surface_closed'));if(abortController.signal.aborted)listener();else abortController.signal.addEventListener('abort',listener,{once:true});})]);}finally{abortController.signal.removeEventListener('abort',listener);}};
  req.once('aborted',stop);res.once('close',stop);req.off('aborted',earlyAbort);res.off('close',earlyAbort);
  const write=(event,data)=>{if(aborted||res.destroyed||res.writableEnded)throw Error('private_surface_closed');if(res.write('event: '+event+'\ndata: '+JSON.stringify(data)+'\n\n')===false)throw Error('private_surface_backpressure');};
  res.writeHead(200,{'content-type':'text/event-stream; charset=utf-8','cache-control':'no-store, no-cache, must-revalidate','pragma':'no-cache','x-content-type-options':'nosniff','referrer-policy':'no-referrer','x-accel-buffering':'no'});res.flushHeaders?.();
  timer=setTimeout(stop,Math.max(0,Math.min(lifetimeMs,approved.expiresAt-Date.now(),workDeadline===undefined?Infinity:workDeadline-Date.now())));
  try{
   const renderSurface=Object.freeze({kind:'owner-private-session',sessionId:approved.sessionId,renderQr:async({adminSessionId,qr,expiresAt})=>{if(adminSessionId!==approved.sessionId||typeof qr!=='string'||qr.length>8192||Date.now()>=approved.expiresAt)throw Error('private_surface_scope');write('qr',{qr,expiresAt});},clearQr:async({adminSessionId})=>{if(adminSessionId!==approved.sessionId)throw Error('private_surface_scope');if(!aborted)write('clear',{});}});
   startWork=Promise.resolve().then(()=>{if(abortController.signal.aborted)throw Error('private_surface_closed');return startBootstrap({adminSessionId:approved.sessionId,renderSurface,signal:abortController.signal});}).then(c=>{controller=c;if(aborted)stop();return c;});
   controller=await untilAbort(startWork);
   if(!controller||typeof controller.stop!=='function'||!controller.finished)throw Error('bootstrap_controller');if(aborted){stop();return;}
   const result=await untilAbort(controller.finished);
   if(!aborted)write('finished',{paired:result?.paired===true,accountVerified:result?.accountVerified===true,socketClosed:result?.socketClosed===true,vaultFlushed:result?.vaultFlushed===true,reviewRequired:result?.reviewRequired!==false,promotionAllowed:false,nextPhaseAllowed:result?.reason==='restart_required'&&result?.linkedIdentityVerified===true&&result?.socketClosed===true&&result?.vaultFlushed===true&&result?.evidencePersisted===true});
  }catch{if(!aborted){try{write('blocked',{reviewRequired:true});}catch{}}stop();}
  finally{clearTimeout(timer);stop();let drainTimer;try{if(startWork)await Promise.race([startWork.then(c=>Promise.allSettled([stopWork,c.finished])).catch(()=>{}),new Promise(resolve=>{drainTimer=setTimeout(resolve,drainMs);})]);}finally{clearTimeout(drainTimer);req.off('aborted',stop);res.off('close',stop);if(!res.writableEnded)res.end();}}
 };
}
