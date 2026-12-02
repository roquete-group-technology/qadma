import { continuationEntry, PATH } from './continuation/entry.mjs';

export const QADMA_RESUME_PATH = '/care-delivery/internal/delivery/resume-original';

const reply = (status, code) => Response.json({ ok: false, code }, {
  status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});

const platformOnly = ['x-vercel-oidc-token', 'x-vercel-trusted-oidc-idp-token',
  'x-vercel-protection-bypass', 'x-vercel-set-bypass-cookie', 'x-qadma-caller-oidc'];

// Co-located entry: do not issue an HTTP request to our own deployment or
// accept an upstream address. The recovered entry still checks the request
// signature, release scope and deadline before it touches the durable vault.
export function createIntegratedContinuation({ enabled = false, readDeadline, ...dependencies } = {}) {
  if (typeof enabled !== 'boolean' || (enabled && typeof readDeadline !== 'function')) {
    throw new TypeError('invalid integrated continuation configuration');
  }
  const continuation = continuationEntry({ ...dependencies, enabled });
  const handler = async (request) => {
    const url = new URL(request.url);
    if (url.pathname !== QADMA_RESUME_PATH || url.search) return reply(404, 'route_denied');
    if (!enabled) return reply(503, 'continuation_disabled');
    if (request.method !== 'POST') return reply(405, 'method_denied');
    if (request.signal.aborted || ['cookie', 'origin', ...platformOnly].some(h => request.headers.has(h))) {
      return reply(403, 'request_denied');
    }
    if (request.headers.get('content-type') !== 'application/json' ||
        !/^Qadma-Resume [a-f0-9]{64}$/.test(request.headers.get('authorization') ?? '') ||
        !request.body) {
      return reply(403, 'request_denied');
    }
    let deadline;
    try { deadline = await readDeadline(); }
    catch { return reply(503, 'deadline_unavailable'); }
    if (!Number.isSafeInteger(deadline) || deadline - Date.now() < 91_000 ||
        deadline - Date.now() > 300_000) return reply(503, 'deadline_unavailable');

    const internal = new Request(new URL(PATH, 'https://qadma.invalid'), {
      method: 'POST', headers: request.headers, body: request.body,
      signal: request.signal, duplex: 'half',
    });
    return continuation(internal, { deadline });
  };
  handler.shutdown = continuation.shutdown;
  return handler;
}