import { Readable } from 'node:stream';
import { createIntegratedContinuation } from './integrated-continuation.mjs';
import { continuationConfigLoader } from './continuation/config.mjs';
import { successorHttpTransport } from './build/contracts.mjs';
import { platformDeadline } from './source/qadma-link-provider-outcome-local-20261118/runtime/invocation-budget.mjs';

async function loadProvider({signal}={}) {
  if (signal?.aborted) throw Error('aborted');
  const [b,p] = await Promise.all([import('@whiskeysockets/baileys'),import('pino')]);
  if (signal?.aborted) throw Error('aborted');
  return {
    codec:{stringify:x=>JSON.stringify(x,b.BufferJSON.replacer),parse:x=>JSON.parse(x,b.BufferJSON.reviver)},
    decodeAppState:x=>b.proto.Message.AppStateSyncKeyData.fromObject(x),
    makeSocket:x=>b.default({...x,logger:p.default({level:'silent'})}),
  };
}
export function createDemoRuntimeHandler({enabled=false,scope,read=key=>process.env[key],readDeadline=platformDeadline,
  transport=c=>successorHttpTransport({gatewayAnonJwt:c.gatewayAnonJwt}),provider=loadProvider}={}) {
  if (enabled && (!scope || scope.organizationId !== '10000000-0000-0000-0000-000000000002' ||
      !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(scope.operationId??'') ||
      !/^[a-f0-9]{64}$/.test(scope.releaseDigest??'') || /^0+$/.test(scope.releaseDigest))) {
    throw Error('demo_release_scope_required');
  }
  const continuation = createIntegratedContinuation({enabled,readDeadline,loadProtectedConfig:continuationConfigLoader(scope,read),
    makeTransport:transport,loadProvider:provider});
  const handler = async (req,res) => {
    const controller = new AbortController();
    const abort = () => controller.abort();
    const closed = () => {if (!res.writableEnded) abort();};
    req.once('aborted',abort);
    res.once('close',closed);
    if (req.aborted || res.destroyed) abort();
    try {
      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//')) throw Error('request_target');
      const request = new Request('https://qadma.invalid'+req.url,{method:req.method,headers:req.headers,signal:controller.signal,
        ...(['GET','HEAD'].includes(req.method)?{}:{body:Readable.toWeb(req),duplex:'half'})});
      const response = await continuation(request);
      if (!res.destroyed && !res.writableEnded) {
        res.writeHead(response.status,Object.fromEntries(response.headers));
        res.end(Buffer.from(await response.arrayBuffer()));
      }
    } catch {
      if (!res.destroyed && !res.writableEnded) {
        if (!res.headersSent) res.writeHead(503,{'cache-control':'no-store','content-type':'application/json'});
        res.end('{"ok":false,"code":"request_unavailable"}');
      }
    } finally {
      req.off('aborted',abort);
      res.off('close',closed);
    }
  };
  handler.shutdown = continuation.shutdown;
  return handler;
}
// Local/rehearsal output cannot enter dispatch mode. The active entry needs a
// build-pinned release, scope, and verified hosting and pairing configuration.
export function demoMotorEnabled(env = process.env) {
  return env.MOTOR_ENABLED === 'true' && env.VERCEL === '1' &&
    env.VERCEL_ENV === 'preview' &&
    env.VERCEL_PROJECT_ID === 'prj_ARR5wfZPLFyTAvsNUHeK3VgegWuM' &&
    env.VERCEL_ORG_ID === 'team_tFAOMtfNMXw36X1jDTXQrOAs';
}
// Demo scope must also be pinned by the reviewed deployment, never by callers.
const scope = typeof DEMO_MOTOR_RELEASE_SCOPE === 'object' ? DEMO_MOTOR_RELEASE_SCOPE : null;
export default createDemoRuntimeHandler({ enabled: Boolean(scope) && demoMotorEnabled(), scope });
