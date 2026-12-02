import{createCareService}from'./runtime/service.mjs';
// Exact routes select a phase; they never replace SQL parent/lease/auth checks.
export function createPairingEndpoint({phase=1,...options}={}){
 if(![1,2].includes(phase))throw Error('pairing_phase');
 const base=['/internal/admin/isolated-pairing','/internal/qr-replacement/v1'];
 const load=options.loadProtectedConfig;
 const service=createCareService({...options,...(load?{loadProtectedConfig:async kind=>({...await load(kind),stagePhase:phase})}:{})});
 return Object.freeze({close:()=>service.close(),async handler(req,res){
  const original=req.url,expected=phase===2?base.map(p=>'/phase2'+p):[...base,'/health'];
  if(!expected.includes(original)){res.writeHead(404,{'cache-control':'no-store'});res.end();return;}
  if(phase===2)req.url=original.slice('/phase2'.length);
  try{return await service.handler(req,res);}finally{req.url=original;}
 }});
}
