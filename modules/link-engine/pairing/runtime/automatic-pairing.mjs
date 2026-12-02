// A stop during a pending factory also fences its late result. The durable
// factory MUST check the provided signal before its socket. No phase is a retry.
export async function automaticPairing({startPhase,phase=1,signal,deadlineAt,now=Date.now,onResult=()=>{}}){
 if(![1,2].includes(phase)||!Number.isSafeInteger(deadlineAt))throw Error('pairing_completion_budget');
 const abort=new AbortController(),stops=new WeakMap();let active,pending,stopped=false;
 const stopOne=c=>{if(!c)return Promise.resolve();if(!stops.has(c))stops.set(c,Promise.resolve().then(()=>c.stop()));return stops.get(c);};
 const stop=()=>{stopped=true;abort.abort();const work=Promise.all([stopOne(active),pending?.then(stopOne,()=>{})]);void work.catch(()=>{});return work;};
 const externalStop=()=>{void stop();};
 const check=()=>{if(stopped||signal?.aborted||deadlineAt-now()<12000)throw Error('pairing_completion_budget');};
 const start=async(p,d)=>{check();pending=Promise.resolve().then(()=>{check();return startPhase(p,d,abort.signal);});const c=await pending;active=c;if(stopped||signal?.aborted){await stopOne(c);throw Error('pairing_completion_budget');}return c;};
 signal?.addEventListener('abort',externalStop,{once:true});
 try{check();active=await start(phase,Math.min(deadlineAt,now()+(phase===1?80000:110000)));}
 catch(e){signal?.removeEventListener('abort',externalStop);await stop();throw e;}
 const finished=(async()=>{
  try{
   let r=await active.finished;onResult(phase,r);
   if(phase===1&&r.reason==='restart_required'&&r.linkedIdentityVerified===true&&r.socketClosed===true&&r.vaultFlushed===true&&r.evidencePersisted===true){
    check();active=await start(2,deadlineAt);r=await active.finished;onResult(2,r);
   }
   return r;
  }finally{signal?.removeEventListener('abort',externalStop);}
 })();
 return Object.freeze({finished,stop});
}
