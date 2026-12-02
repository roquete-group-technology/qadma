import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PassThrough, Readable } from 'node:stream';
import { createDemoRuntimeHandler, demoMotorEnabled } from './demo-runtime-entry.mjs';
import { QADMA_RESUME_PATH } from './integrated-continuation.mjs';

const fail = () => assert.fail('disabled endpoint must not touch external dependencies');
test('hosted handler answers exact route without touching settings or provider', async()=>{
  const handler = createDemoRuntimeHandler({read:fail,readDeadline:fail,transport:fail,provider:fail});
  const req = Readable.from(['{}']);
  Object.assign(req,{method:'POST',url:QADMA_RESUME_PATH,headers:{'content-type':'application/json'}});
  const res = new PassThrough();
  res.writeHead = (status,headers)=>Object.assign(res,{status,responseHeaders:headers});
  const response = [];
  res.on('data',v=>response.push(v));
  await handler(req,res);
  assert.equal(res.status,503);
  assert.equal(res.responseHeaders['cache-control'],'no-store');
  assert.equal(JSON.parse(Buffer.concat(response)).code,'continuation_disabled');
  assert.equal(req.listenerCount('aborted'),0);
});
test('active endpoint refuses missing or commercial scope at construction',()=>{
  assert.throws(()=>createDemoRuntimeHandler({enabled:true}),/demo_release_scope_required/);
  assert.throws(()=>createDemoRuntimeHandler({enabled:true,scope:{organizationId:'10000000-0000-0000-0000-000000000003',operationId:'10000000-0000-0000-0000-000000000004',releaseDigest:'1'.repeat(64)}}),/demo_release_scope_required/);
});

test('only an explicit Demo preview flag enables the gate',()=> {
  const env={VERCEL:'1',VERCEL_ENV:'preview',VERCEL_PROJECT_ID:'prj_ARR5wfZPLFyTAvsNUHeK3VgegWuM',VERCEL_ORG_ID:'team_tFAOMtfNMXw36X1jDTXQrOAs'};
  assert.equal(demoMotorEnabled(env),false);
  assert.equal(demoMotorEnabled({...env,MOTOR_ENABLED:'false'}),false);
  assert.equal(demoMotorEnabled({...env,MOTOR_ENABLED:'true'}),true);
  assert.equal(demoMotorEnabled({...env,VERCEL_ENV:'production',MOTOR_ENABLED:'true'}),false);
  assert.equal(demoMotorEnabled({...env,VERCEL_PROJECT_ID:'another',MOTOR_ENABLED:'true'}),false);
});
