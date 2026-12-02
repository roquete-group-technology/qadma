import {createDeploymentEdge,fixedRpcTransport} from './deployment-edge.mjs';
const reply=status=>Response.json({ok:false},{status,headers:{'cache-control':'no-store'}});
export async function composeEdge({enabled=false,allowedChannels=['control','runtime'],loadProtectedConfig,fetchImpl=fetch}){
 if(!enabled)return async()=>reply(503);
 if(!Array.isArray(allowedChannels)||!allowedChannels.length||allowedChannels.some(v=>!['control','runtime'].includes(v)))throw Error('channel_config');
 const c=await loadProtectedConfig();
 // A fresh transport belongs to one HTTP request. SQL nonces/CAS remain durable.
 return req=>{
  const u=new URL(req.url);const allowed=['/control','/runtime'];const suffix=allowed.find(s=>u.pathname==='/functions/v1/qadma-demo-successor-edge'+s||u.pathname==='/qadma-demo-successor-edge'+s);
  if(!suffix||u.search)return Promise.resolve(reply(404));
  if(!allowedChannels.includes(suffix.slice(1)))return Promise.resolve(reply(503));
  u.pathname='/qadma-demo-successor-edge'+suffix;const handler=createDeploymentEdge({...c,enabled:true,invokeRpc:fixedRpcTransport({serverCredential:c.serverCredential,fetchImpl})});return handler(new Request(u,req));
 };
}
