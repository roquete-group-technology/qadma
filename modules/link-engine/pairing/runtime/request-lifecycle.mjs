// Inert request lifecycle wrapper. Drained HTTP alone never proves socket/vault closure.
export function createQrRequestLifecycle(handler,{drainMs=15000}={}){
 if(typeof handler!=='function'||!Number.isInteger(drainMs)||drainMs<1||drainMs>20000)throw Error('qr_lifecycle_config');
 const active=new Map();let stopping=false,closing;
 return Object.freeze({handler(req,res){
  if(stopping||active.size>=1){res.writeHead(503,{'cache-control':'no-store'});res.end();return Promise.resolve();}
  const work=Promise.resolve().then(()=>{if(stopping){res.writeHead(503,{'cache-control':'no-store'});res.end();return;}return handler(req,res)}).catch(()=>{try{if(!res.headersSent)res.writeHead(503);res.end();}catch{}});
  active.set(work,{req,res});work.finally(()=>active.delete(work));return work;
 },close(){if(closing)return closing;stopping=true;const hadActive=active.size>0;
  for(const {req} of active.values())req.emit('aborted');
  closing=(async()=>{let timer;try{const drained=await Promise.race([Promise.all([...active.keys()]).then(()=>true),new Promise(r=>{timer=setTimeout(()=>r(false),drainMs)})]);return {closed:drained&&!hadActive,uncertain:!drained||hadActive};}finally{clearTimeout(timer);for(const {res} of active.values()){try{res.end();}catch{}}}})();return closing;
 }});
}

