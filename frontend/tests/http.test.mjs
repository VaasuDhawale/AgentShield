import assert from 'node:assert/strict';
import { afterEach, beforeEach, test } from 'node:test';
import { ApiError, apiRequest, request } from '../src/services/http.ts';

const fixtureOrigin = 'http://127.0.0.1:3000';
const FIXTURE_CSRF = 'synthetic-csrf';
const FIXTURE_BODY = { value: 'fixture' };
const FIXTURE_SCHEMA = { parse(value) { assert.deepEqual(value, FIXTURE_BODY); return value; } };
const originalFetch = globalThis.fetch;

beforeEach(() => {
  globalThis.location = new URL(fixtureOrigin);
  globalThis.document = { cookie: `ash_csrf=${FIXTURE_CSRF}; another=not-sent-directly` };
  globalThis.window = new EventTarget();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  delete globalThis.location;
  delete globalThis.document;
  delete globalThis.window;
});

test('mutation sends the CSRF cookie value only in the same-origin request header', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url.origin, fixtureOrigin);
    assert.equal(url.pathname, '/api/v1/policies/simulate');
    assert.equal(options.method, 'POST');
    assert.equal(options.headers.get('X-CSRF-Token'), FIXTURE_CSRF);
    assert.equal(options.headers.get('X-Tenant-ID'), 'fixture-workspace');
    assert.equal(options.headers.has('Authorization'), false);
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
    return Response.json(FIXTURE_BODY);
  };
  assert.deepEqual(await request('/api/v1/policies/simulate', FIXTURE_SCHEMA, { method: 'POST', body: {}, tenant: 'fixture-workspace' }), FIXTURE_BODY);
});

test('read parameters are encoded and do not include CSRF or bearer credentials', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url.searchParams.get('after'), 'id&severity=CRITICAL');
    assert.equal(url.searchParams.has('severity'), false);
    assert.equal(options.headers.has('X-CSRF-Token'), false);
    assert.equal(options.headers.has('Authorization'), false);
    return Response.json(FIXTURE_BODY);
  };
  await request('/api/v1/audit', FIXTURE_SCHEMA, { query: { after: 'id&severity=CRITICAL' } });
});

test('cross-origin paths and cookie mutations without CSRF fail before making a request', async () => {
  globalThis.fetch = async () => assert.fail('No network request expected');
  await assert.rejects(request('//fixture.example.invalid/v1/audit', FIXTURE_SCHEMA), error => error instanceof ApiError && error.status === 400);
  document.cookie = '';
  await assert.rejects(request('/api/v1/approvals/fixture/approve', FIXTURE_SCHEMA, { method: 'POST' }), error => error instanceof ApiError && error.status === 401);
});

test('expired requests signal session cleanup and never include the server error body', async () => {
  let expired = 0;
  window.addEventListener('agentshield:session-expired', () => { expired += 1; });
  globalThis.fetch = async () => Response.json({ detail: 'FIXTURE_PRIVATE_RESPONSE_TEXT' }, { status: 401 });
  await assert.rejects(request('/api/v1/audit', FIXTURE_SCHEMA), error => error instanceof ApiError && error.status === 401 && !error.message.includes('FIXTURE_PRIVATE'));
  assert.equal(expired, 1);
});

test('an unexpected response schema fails closed', async () => {
  globalThis.fetch = async () => Response.json({ invalid: true });
  await assert.rejects(request('/api/v1/audit', FIXTURE_SCHEMA), error => error instanceof ApiError && error.status === 502);
});

test('oversized JSON responses are cancelled before schema validation', async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(16 * 1024 * 1024 + 1)); },
    cancel() { cancelled = true; },
  });
  globalThis.fetch = async () => new Response(stream, { headers: { 'Content-Type': 'application/json' } });
  const schema = { parse() { assert.fail('Oversized data must be rejected before parsing'); } };
  await assert.rejects(request('/api/v1/audit', schema), error => error instanceof ApiError && error.status === 502);
  assert.equal(cancelled, true);
});

test('generated endpoint templates encode parameters and accept a real no-content deletion', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url.pathname, '/v1/tenants/current/members/fixture%3Ftenant%3Dother');
    assert.equal(url.search, '');
    assert.equal(options.method, 'DELETE');
    assert.equal(options.headers.get('X-CSRF-Token'), FIXTURE_CSRF);
    return new Response(null, { status: 204 });
  };
  const response = await apiRequest('delete', '/v1/tenants/current/members/{user_id}', {
    parse(value) { assert.equal(value, undefined); return value; },
  }, { params: { user_id: 'fixture?tenant=other' } });
  assert.equal(response, undefined);
});
