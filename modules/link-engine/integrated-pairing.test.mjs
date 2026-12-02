import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { createIntegratedPairing, inProcessPairingFetch } from './integrated-pairing.mjs';
import { ROUTE as QR, TARGET as QR_TARGET } from './pairing/proxy/qr-proxy.mjs';
import { ROUTE as CONTROL, TARGET as CONTROL_TARGET } from './pairing/proxy/control-proxy.mjs';

const env = {
  MOTOR_ENABLED:'true', QADMA_QR_PROXY_ENABLED: 'true', QADMA_QR_CONTROL_ENABLED: 'true',
  VERCEL: '1', VERCEL_ENV: 'preview',
  VERCEL_PROJECT_ID: 'prj_ARR5wfZPLFyTAvsNUHeK3VgegWuM', VERCEL_ORG_ID: 'team_tFAOMtfNMXw36X1jDTXQrOAs',
};
const shape = 'synthetic.token.fixture';
const controlResult = { dispatchEnabled: false, ok: true, oldProcessClosure: 'unknown', providerStarted: false };
function client(url, body, extra) {
  const req = Readable.from(body ? [Buffer.from(body)] : []);
  req.url = url; req.method = 'POST';
  req.headers = { origin: 'https://demo.qadma.online', 'sec-fetch-site': 'same-origin', authorization: 'Bearer ' + shape, ...(body ?
    { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : { accept: 'text/event-stream' }), ...extra };
  req.rawHeaders = Object.entries(req.headers).flat();
  const chunks = [];
  const res = new Writable({ write(chunk, _encoding, cb) { chunks.push(chunk); cb(); } });
  res.writeHead = (status, headers) => { res.status = status; res.headers = headers; };
  return { req, res, output: () => Buffer.concat(chunks).toString('utf8') };
}
test('new routes are off and internal paths are not exposed', async () => {
  const app = createIntegratedPairing({ env: {}, endpoint: { handler() { assert.fail('endpoint reached'); } },
    retainWork() { assert.fail('work retained'); }, getServerOidc() { assert.fail('OIDC read'); } });
  for (const [route, expected] of [[QR, 503], [CONTROL, 503], ['/internal/qr-replacement/v1', 404]]) {
    const c = client(route);
    await app.handler(c.req, c.res);
    assert.equal(c.res.status, expected);
  }
});
test('QR streams from the fixed local endpoint, with the original privacy headers', async () => {
  const retained = [];
  const app = createIntegratedPairing({ env, getServerOidc: () => shape, retainWork: p => retained.push(p),
    endpoint: { async handler(req, res) {
      assert.equal(req.url, '/internal/admin/isolated-pairing');
      assert.equal(req.headers['x-vercel-trusted-oidc-idp-token'], shape);
      assert.equal(req.headers.authorization, 'Bearer ' + shape);
      res.writeHead(200, { 'content-type': 'text/event-stream', 'set-cookie': 'unforwarded=1' });
      res.flushHeaders(); res.end('event: clear\ndata: {}\n\n');
    } } });
  const c = client(QR);
  await app.handler(c.req, c.res);
  await Promise.all(retained);
  assert.equal(c.res.status, 200);
  assert.match(c.res.headers['cache-control'], /no-store/);
  assert.equal(c.res.headers['set-cookie'], undefined);
  assert.equal(c.output(), 'event: clear\ndata: {}\n\n');
  assert.equal(retained.length, 1);
});
test('control validates its envelope and forwards only the narrow response', async () => {
  let reached = 0;
  const app = createIntegratedPairing({ env, getServerOidc: () => shape, retainWork() {},
    endpoint: { async handler(req, res) {
      reached++;
      assert.equal(req.url, '/internal/qr-replacement/v1');
      const parts = []; for await (const chunk of req) parts.push(chunk);
      assert.deepEqual(JSON.parse(Buffer.concat(parts)), { operation: 'snapshot', args: {} });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(controlResult));
    } } });
  const c = client(CONTROL, JSON.stringify({ operation: 'snapshot', args: {} }));
  await app.handler(c.req, c.res); assert.equal(c.res.status, 200); assert.deepEqual(JSON.parse(c.output()), controlResult);
  const denied = client(QR, null, { cookie: 'not-forwarded=1' });
  await app.handler(denied.req, denied.res); assert.equal(denied.res.status, 403); assert.equal(reached, 1);
});
test('transport rejects unknown destinations and aborts its local request', async () => {
  let calls = 0, aborts = 0, phase2;
  const ac = new AbortController();
  const fetch = inProcessPairingFetch({ phase: 2, retainWork() {}, endpoint: { handler(req, res) {
    calls++; phase2 = req.url;
    return new Promise(resolve => {
      req.once('aborted', () => { aborts++; resolve(); });
      res.writeHead(200, { 'content-type': 'text/event-stream' });
    });
  } } });
  await assert.rejects(fetch(QR_TARGET + '/other', { method: 'POST', signal: ac.signal }));
  assert.equal(calls, 0);
  const response = await fetch(QR_TARGET, { method: 'POST', signal: ac.signal });
  const read = response.body.getReader().read();
  ac.abort();
  await assert.rejects(read);
  assert.equal(aborts, 1);
  assert.equal(phase2, '/phase2/internal/admin/isolated-pairing');
  await assert.rejects(fetch(CONTROL_TARGET, { method: 'POST', signal: ac.signal }));
});

test('real recovered service remains inert even behind an enabled candidate proxy', async () => {
  const app = createIntegratedPairing({ env, getServerOidc: () => shape, retainWork() {},
    pairingOptions: { loadProtectedConfig() { assert.fail('read secret while off'); },
      loadProvider() { assert.fail('provider started while off'); } } });
  const c = client(QR);
  await app.handler(c.req, c.res);
  assert.equal(c.res.status, 503);
  assert.deepEqual(JSON.parse(c.output()), { error: 'qr_upstream_pairing_disabled' });
  assert.throws(() => createIntegratedPairing({ pairingOptions: { phase: 2 } }), /public_pairing_phase/);
});
