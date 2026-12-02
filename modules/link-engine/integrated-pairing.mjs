import { PassThrough, Readable } from 'node:stream';
import { demoMotorEnabled } from './demo-runtime-entry.mjs';
import { createPairingEndpoint } from './pairing/phase-entry.mjs';
import { createQrProxy, ROUTE as QR, TARGET as QR_TARGET } from './pairing/proxy/qr-proxy.mjs';
import { createControlProxy, ROUTE as CONTROL, TARGET as CONTROL_TARGET } from './pairing/proxy/control-proxy.mjs';

// The existing edge filters still own browser auth/shape, response limits and deadlines.
// This transport has no network fallback and maps only the two fixed proxy targets.
export function inProcessPairingFetch({ endpoint, retainWork, phase = 1 }) {
  if (![1, 2].includes(phase) || typeof endpoint?.handler !== 'function' || typeof retainWork !== 'function') {
    throw new Error('pairing_in_process_configuration');
  }
  const prefix = phase === 2 ? '/phase2' : '';
  const routes = new Map([[QR_TARGET, prefix + '/internal/admin/isolated-pairing'], [CONTROL_TARGET, prefix + '/internal/qr-replacement/v1']]);
  return (target, init) => {
    const url = routes.get(target);
    if (!url || init?.method !== 'POST' || !init.signal || init.signal.aborted) {
      return Promise.reject(new Error('pairing_in_process_denied'));
    }
    const req = Readable.from(init.body?.length ? [Buffer.from(init.body)] : []);
    req.url = url;
    req.method = 'POST';
    req.headers = Object.fromEntries(new Headers(init.headers));
    req.headers['content-length'] = String(init.body?.length ?? 0);
    req.aborted = false;
    const res = new PassThrough({ highWaterMark: 16384 });
    res.headersSent = false;
    return new Promise((resolve, reject) => {
      const abort = () => {
        if (!req.aborted) { req.aborted = true; req.emit('aborted'); req.destroy(); }
        if (!res.destroyed) res.destroy(new Error('pairing_in_process_closed'));
        if (!res.headersSent) reject(new Error('pairing_in_process_closed'));
      };
      res.on('error', () => { if (!res.headersSent) reject(new Error('pairing_in_process_closed')); });
      res.once('close', () => {
        init.signal.removeEventListener('abort', abort);
        if (!res.writableFinished) abort();
      });
      init.signal.addEventListener('abort', abort, { once: true });
      res.writeHead = (status, headers) => {
        if (res.headersSent || res.destroyed) throw new Error('pairing_in_process_response');
        const response = new Response(Readable.toWeb(res), { status, headers });
        res.headersSent = true;
        resolve(response);
        return res;
      };
      res.flushHeaders = () => {};
      const work = Promise.resolve().then(() => {
        if (!req.aborted && !res.destroyed) return endpoint.handler(req, res);
      }).then(() => {
        if (!res.headersSent || !res.writableEnded) abort();
      }, abort);
      try { retainWork(work); } catch { abort(); }
    });
  };
}

// Candidate only: do not mount on Demo until protected config and platform
// deadline are verified. Both public routes remain OFF unless explicitly enabled.
export function createIntegratedPairing({ env = {}, getServerOidc, retainWork, pairingOptions, endpoint } = {}) {
  if (pairingOptions?.phase !== undefined && pairingOptions.phase !== 1) throw new Error('public_pairing_phase');
  const service = endpoint ?? createPairingEndpoint(pairingOptions);
  const fetchImpl = inProcessPairingFetch({ endpoint: service, retainWork, phase: pairingOptions?.phase });
  const protectedEnv = demoMotorEnabled(env) ? env : { ...env, QADMA_QR_PROXY_ENABLED: 'false', QADMA_QR_CONTROL_ENABLED: 'false' };
  const qr = createQrProxy({ env: protectedEnv, getServerOidc, fetchImpl });
  const control = createControlProxy({
    enabled: protectedEnv.QADMA_QR_PROXY_ENABLED === 'true' && protectedEnv.QADMA_QR_CONTROL_ENABLED === 'true' &&
      env.VERCEL === '1' && env.VERCEL_ENV === 'preview' &&
      env.VERCEL_PROJECT_ID === 'prj_ARR5wfZPLFyTAvsNUHeK3VgegWuM' &&
      env.VERCEL_ORG_ID === 'team_tFAOMtfNMXw36X1jDTXQrOAs',
    getServerOidc, fetchImpl,
  });
  return Object.freeze({
    async handler(req, res) {
      if (req.url === QR) return qr(req, res);
      if (req.url === CONTROL) return control(req, res);
      res.writeHead(404, { 'cache-control': 'no-store' }); res.end();
    },
    close: () => service.close?.(),
  });
}
