import test from 'node:test';
import assert from 'node:assert/strict';
import { createIntegratedContinuation, QADMA_RESUME_PATH } from './integrated-continuation.mjs';
import { signContinuation } from './continuation/entry.mjs';

const id = n => '30000000-0000-0000-0000-' + String(n).padStart(12, '0');
const scope = { operationId: id(1), organizationId: id(2), releaseDigest: '1'.repeat(64) };
const dispatchKey = Buffer.alloc(32, 1);
function body() {
  return { ...scope, executionId: id(3), jobId: id(4), nonce: id(5), stamp: Math.floor(Date.now() / 1000) };
}
const request = (payload, headers = {}, path = QADMA_RESUME_PATH) =>
  new Request('https://demo.qadma.online' + path, {
    method: 'POST', headers: {
      'content-type': 'application/json',
      authorization: signContinuation(dispatchKey, payload), ...headers,
    }, body: JSON.stringify(payload),
  });
function subject() {
  const calls = { clock: 0, config: 0, transport: 0, provider: 0 };
  const handler = createIntegratedContinuation({
    enabled: true,
    readDeadline: () => { calls.clock++; return Date.now() + 120_000; },
    loadProtectedConfig: async () => {
      calls.config++;
      return { ...scope, dispatchKey, runtimeKey: Buffer.alloc(32, 2),
        vaultKey: Buffer.alloc(32, 3), journalKey: Buffer.alloc(32, 4) };
    },
    makeTransport: () => {
      return async () => { calls.transport++; throw new Error('simulated_database_offline'); };
    },
    loadProvider: () => { calls.provider++; throw new Error('provider_must_stay_off'); },
  });
  return { handler, calls };
}

test('OFF does not read configuration or invocation deadline', async () => {
  const fail = () => assert.fail('OFF invoked a dependency');
  const run = createIntegratedContinuation({ readDeadline: fail, loadProtectedConfig: fail });
  assert.equal((await run(request(body()))).status, 503);
});
test('local bridge accepts only the exact route and no browser or forwarded identity headers', async () => {
  const { handler, calls } = subject();
  assert.equal((await handler(request(body(), {}, QADMA_RESUME_PATH + '?extra=1'))).status, 404);
  for (const key of ['origin', 'cookie', 'x-vercel-trusted-oidc-idp-token', 'x-vercel-protection-bypass']) {
    assert.equal((await handler(request(body(), { [key]: 'rejected' }))).status, 403);
  }
  assert.deepEqual(calls, { clock: 0, config: 0, transport: 0, provider: 0 });
});
test('platform deadline is mandatory and unavailable time never reaches configuration', async () => {
  const run = createIntegratedContinuation({ enabled: true,
    readDeadline: () => null, loadProtectedConfig: () => assert.fail('missing deadline was accepted'),
  });
  assert.equal((await run(request(body()))).status, 503);
});
test('signature and release scope are checked before the database or provider', async () => {
  const { handler, calls } = subject();
  assert.equal((await handler(request(body(), { authorization: 'Qadma-Resume ' + '0'.repeat(64) }))).status, 403);
  assert.equal((await handler(request({ ...body(), releaseDigest: '2'.repeat(64) }))).status, 403);
  assert.equal(calls.config, 2);
  assert.equal(calls.transport, 0);
  assert.equal(calls.provider, 0);
});
test('signed request reaches the recovered entry in-process; database failure never sends or auto-retries', async () => {
  const { handler, calls } = subject();
  const r = await handler(request(body()));
  assert.equal(r.status, 409);
  assert.equal((await r.json()).retryAllowed, false);
  assert.ok(calls.transport > 0);
  assert.equal(calls.provider, 0);
  assert.equal((await handler.shutdown()).drained, true);
});