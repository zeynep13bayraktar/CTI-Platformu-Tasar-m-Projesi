import test from 'node:test';
import assert from 'node:assert/strict';
import { apiRequest, probeApi, ApiError } from '../src/api/client.js';
const reply = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
const denied = () => reply(401, { detail: 'Invalid credentials or session' }, { 'WWW-Authenticate': 'Bearer' });
const mock = response => async () => response;

test('probe uses relative protected route, without credentials or token', async () => {
  const result = await probeApi({ fetchImpl: async (url, opts) => {
    assert.equal(url, '/api/v1/auth/me'); assert.equal(opts.method, 'GET');
    assert.equal(opts.headers.Authorization, undefined); assert.equal(opts.credentials, 'omit');
    assert.equal(opts.cache, 'no-store'); assert.equal(opts.redirect, 'error'); return denied();
  }});
  assert.equal(result.state, 'reachable');
});
test('wrong 401 body is not accepted', async () => assert.equal((await probeApi({ fetchImpl: mock(reply(401, { detail: 'Other' }, { 'WWW-Authenticate': 'Bearer' })) })).state, 'unexpected'));
test('wrong 401 challenge is not accepted', async () => assert.equal((await probeApi({ fetchImpl: mock(reply(401, { detail: 'Invalid credentials or session' })) })).state, 'unexpected'));
test('unexpected 200 JSON is not accepted', async () => assert.equal((await probeApi({ fetchImpl: mock(reply(200, {})) })).state, 'unexpected'));
test('HTML fallback is not accepted', async () => assert.equal((await probeApi({ fetchImpl: mock(new Response('<html/>', { headers: {'content-type':'text/html'} })) })).state, 'unexpected'));
test('404 is not accepted', async () => assert.equal((await probeApi({ fetchImpl: mock(reply(404, {detail:'Not Found'})) })).state, 'unexpected'));
test('503 is unavailable', async () => assert.equal((await probeApi({ fetchImpl: mock(reply(503, {})) })).state, 'unavailable'));
test('proxy 502 text is unavailable', async () => assert.equal((await probeApi({ fetchImpl: mock(new Response('Bad Gateway', {status:502})) })).state, 'unavailable'));
test('network failure is unavailable', async () => assert.equal((await probeApi({ fetchImpl: async () => { throw new TypeError('offline'); } })).state, 'unavailable'));
test('timeout aborts fetch', async () => {
  const result = await probeApi({ timeoutMs: 5, fetchImpl: async (_, { signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('abort')), {once:true})) });
  assert.equal(result.state, 'unavailable'); assert.match(result.message, /zaman aşımı/);
});
test('JSON and bearer request building', async () => {
  const value = await apiRequest('/auth/login', { method:'POST', body:{email:'test'}, token:'dummy', fetchImpl: async (url, opts) => {
    assert.equal(url, '/api/v1/auth/login'); assert.equal(opts.method,'POST'); assert.equal(opts.headers.Authorization,'Bearer dummy'); assert.equal(opts.headers['Content-Type'],'application/json'); assert.equal(opts.body,'{"email":"test"}'); return reply(200,{ok:true});
  }}); assert.deepEqual(value,{ok:true});
});
test('absolute and traversal paths rejected', async () => {
  for (const path of ['https://example.invalid','//example.invalid','/../auth/me','/auth/%2e%2e']) await assert.rejects(apiRequest(path), error => error instanceof ApiError && error.kind === 'invalid-path');
});
test('HTTP errors retain status and detail', async () => await assert.rejects(apiRequest('/auth/me', {fetchImpl:mock(denied())}), error => error instanceof ApiError && error.status===401 && error.detail==='Invalid credentials or session'));
test('invalid JSON rejected', async () => await assert.rejects(apiRequest('/auth/me', {fetchImpl:mock(new Response('not json',{headers:{'content-type':'application/json'}}))}), error => error.kind==='unexpected-response'));
