import test from 'node:test';
import assert from 'node:assert/strict';
import { openSession, readIdentity, closeSession, validateIdentity, authMessage } from '../src/api/session.js';
import { ApiError } from '../src/api/client.js';
const email = 'demo@example.invalid';
const token = 'x'.repeat(43);
const identity = { user_id:1, organization_id:1, email, authenticated:true };
const issued = { access_token:token, token_type:'bearer', expires_in:1800 };
const reply = (body, status=200) => new Response(JSON.stringify(body), {status,headers:{'content-type':'application/json'}});
const sequence = (...responses) => async () => { assert.ok(responses.length); return responses.shift(); };
test('login sends exact form then verifies bearer identity', async () => {
  let count=0;
  const result = await openSession(email,'mock-password', {fetchImpl: async (url,opts) => {
    count++;
    if(count===1){assert.equal(url,'/api/v1/auth/login');assert.equal(opts.method,'POST');assert.equal(opts.headers.Authorization,undefined);assert.deepEqual(JSON.parse(opts.body),{email,password:'mock-password'});return reply(issued);}
    assert.equal(url,'/api/v1/auth/me');assert.equal(opts.method,'GET');assert.equal(opts.headers.Authorization,`Bearer ${token}`);return reply(identity);
  }});
  assert.equal(count,2); assert.deepEqual(result.identity,identity);assert.equal(result.token,token);assert.ok(result.expiresAt > Date.now());assert.ok(result.expiresAt <= Date.now()+1800000);assert.equal(Object.hasOwn(result,'password'),false);
});
test('wrong credentials do not reach me', async()=> {let n=0;await assert.rejects(openSession(email,'bad',{fetchImpl:async()=>{n++;return reply({},401);}}),e=>e.status===401);assert.equal(n,1);});
test('429 and 503 preserved', async()=>{for(const status of [429,503])await assert.rejects(openSession(email,'bad',{fetchImpl:sequence(reply({},status))}),e=>e.status===status);});
test('invalid token envelope rejected',async()=>{for(const body of [{...issued,access_token:'short'},{...issued,token_type:'Basic'},{...issued,expires_in:0},{...issued,expires_in:1801},{...issued,expires_in:'1800'}])await assert.rejects(openSession(email,'x',{fetchImpl:sequence(reply(body))}),e=>e.kind==='unexpected-response');});
test('identity must be authenticated with valid positive IDs and email',()=>{for(const body of [null,{}, {...identity,authenticated:false},{...identity,user_id:0},{...identity,organization_id:'1'},{...identity,email:''}])assert.throws(()=>validateIdentity(body),e=>e.kind==='unexpected-response');});
test('identity strips extra fields',()=>assert.deepEqual(validateIdentity({...identity,role:'admin',secret:'x'}),identity));
test('me failure triggers best effort logout and denies login',async()=>{const calls=[];await assert.rejects(openSession(email,'x',{fetchImpl:async(url)=>{calls.push(url);return calls.length===1?reply(issued):calls.length===2?reply({},503):reply({status:'logged_out'});}}),e=>e.status===503);assert.deepEqual(calls,['/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout']);});
test('mismatched identity denied even when cleanup fails',async()=>await assert.rejects(openSession(email,'x',{fetchImpl:sequence(reply(issued),reply({...identity,email:'other@example.invalid'}),reply({},503))}),e=>e.kind==='unexpected-response'));
test('me uses token and validates identity',async()=>assert.deepEqual(await readIdentity(token,{fetchImpl:async(url,opts)=>{assert.equal(url,'/api/v1/auth/me');assert.equal(opts.headers.Authorization,`Bearer ${token}`);return reply(identity);}}),identity));
test('logout POST confirms explicit revocation',async()=>assert.equal(await closeSession(token,{fetchImpl:async(url,opts)=>{assert.equal(url,'/api/v1/auth/logout');assert.equal(opts.method,'POST');assert.equal(opts.headers.Authorization,`Bearer ${token}`);return reply({status:'logged_out'});}}),true));
test('logout 401 is not treated as confirmed revocation',async()=>assert.equal(await closeSession(token,{fetchImpl:sequence(reply({},401))}),false));
test('logout bad response or offline never claims success',async()=>{await assert.rejects(closeSession(token,{fetchImpl:sequence(reply({status:'other'}))}),e=>e.kind==='unexpected-response');await assert.rejects(closeSession(token,{fetchImpl:async()=>{throw new Error('offline');}}),e=>e.kind==='network');});
test('invalid local token never sent',async()=>{const fetchImpl=async()=>{assert.fail('network called');};await assert.rejects(readIdentity('invalid',{fetchImpl}),e=>e.kind==='unexpected-response');await assert.rejects(closeSession('invalid',{fetchImpl}),e=>e.kind==='unexpected-response');});
test('auth error text is safe and actionable',()=>{assert.match(authMessage(new ApiError('http',429,'secret')),/Çok fazla/);assert.match(authMessage(new ApiError('http',503)),/PostgreSQL/);assert.match(authMessage(new ApiError('http',401)),/geçersiz/);assert.doesNotMatch(authMessage(new ApiError('http',500,'secret')),/secret/);});

// 4.6.A: actual multi-user API normalizes ASCII email addresses.
test('normalized email matches the server profile; password remains exact', async () => {
  let calls = 0;
  const next = await openSession('  ANALYST@EXAMPLE.INVALID  ', '  mock pass  ', {fetchImpl: async (url, opts) => {
    calls++;
    if (calls === 1) {
      assert.equal(url, '/api/v1/auth/login');
      assert.deepEqual(JSON.parse(opts.body), {email:'analyst@example.invalid', password:'  mock pass  '});
      return reply(issued);
    }
    assert.equal(opts.headers.Authorization, `Bearer ${token}`);
    return reply({...identity, user_id:900000000441, email:'analyst@example.invalid'});
  }});
  assert.equal(calls, 2);
  assert.equal(next.identity.user_id, 900000000441);
});
test('foreign organization identity remains distinct', async () => {
  const foreign = {...identity, user_id:900000000442, organization_id:900000000441, email:'foreign@example.invalid'};
  const next = await openSession(foreign.email, 'mock', {fetchImpl:sequence(reply(issued),reply(foreign))});
  assert.deepEqual(next.identity, foreign);
});
test('invalid or non-ASCII email rejected without network request', async () => {
  for (const email of [null,'','a@@b','a b@c','a@','ü@example.invalid']) {
    await assert.rejects(openSession(email,'mock',{fetchImpl:async()=>assert.fail('network called')}),e=>e.kind==='unexpected-response');
  }
});
