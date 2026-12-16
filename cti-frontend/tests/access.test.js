import test from 'node:test';
import assert from 'node:assert/strict';
import { validateAccess, readVerifiedAccess } from '../src/api/access.js';
const token = 'x'.repeat(43);
const identity = { user_id: 1, organization_id: 1, email: 'demo@example.invalid', authenticated: true };
const profile = { user_id: 1, organization_id: 1, email: identity.email, organization_name:'els', assigned_roles:['CTI v2 Viewer'], effective_permissions:['stix.object.read'] };
const reply = (body, status=200) => new Response(JSON.stringify(body), {status,headers:{'content-type':'application/json'}});
function sequence(...responses) { return async () => { assert.ok(responses.length); return responses.shift(); }; }
test('valid access profile is copied without extra fields',()=>{
  const input={...profile, extra:'ignored'}; const output=validateAccess(input,identity);
  assert.deepEqual(output,profile); assert.notEqual(output.assigned_roles,input.assigned_roles); assert.notEqual(output.effective_permissions,input.effective_permissions);
});
test('empty lists are valid and distinct from unavailable',()=>{
  const empty={...profile,assigned_roles:[],effective_permissions:[]}; assert.deepEqual(validateAccess(empty,identity),empty);
});
test('rejects invalid identity fields and mismatches',()=>{
  for(const p of [{...profile,user_id:2},{...profile,organization_id:2},{...profile,email:'other@example.invalid'}]) assert.throws(()=>validateAccess(p,identity),e=>e.kind==='identity-mismatch');
  for(const p of [null,{}, {...profile,user_id:'1'}, {...profile,organization_id:0}, {...profile,email:''}]) assert.throws(()=>validateAccess(p,identity),e=>e.kind==='unexpected-response');
});
test('rejects malformed roles permissions and organization name',()=>{
  for(const p of [{...profile,organization_name:' '},{...profile,assigned_roles:null},{...profile,assigned_roles:['']},{...profile,assigned_roles:['x','x']},{...profile,effective_permissions:[1]},{...profile,effective_permissions:'x'}]) assert.throws(()=>validateAccess(p,identity),e=>e.kind==='unexpected-response');
});
test('read uses current me and access with same token',async()=>{
  const paths=[]; const result=await readVerifiedAccess(token,identity,{fetchImpl:async(path,opts)=>{paths.push(path);assert.equal(opts.headers.Authorization,`Bearer ${token}`);assert.equal(opts.method,'GET');assert.equal(opts.cache,'no-store');return reply(paths.length===1?identity:profile);}});
  assert.deepEqual(paths,['/api/v1/auth/me','/api/v1/auth/access']); assert.deepEqual(result,profile);
});
test('identity mismatch from me prevents access request',async()=>{
  let calls=0; await assert.rejects(readVerifiedAccess(token,identity,{fetchImpl:async()=>{calls++;return reply({...identity,user_id:2});}}),e=>e.kind==='identity-mismatch'); assert.equal(calls,1);
});
test('invalid token never makes network request',async()=>await assert.rejects(readVerifiedAccess('bad',identity,{fetchImpl:async()=>assert.fail('network called')}),e=>e.kind==='unexpected-response'));
test('rejects mismatched access response',async()=>await assert.rejects(readVerifiedAccess(token,identity,{fetchImpl:sequence(reply(identity),reply({...profile,organization_id:2}))}),e=>e.kind==='identity-mismatch'));
test('401 and 503 propagate without fallback',async()=>{
  for(const status of [401,503]) { await assert.rejects(readVerifiedAccess(token,identity,{fetchImpl:sequence(reply({},status))}),e=>e.status===status); await assert.rejects(readVerifiedAccess(token,identity,{fetchImpl:sequence(reply(identity),reply({},status))}),e=>e.status===status); }
});
test('refresh returns updated permissions without retaining previous roles',async()=>{
  const first=await readVerifiedAccess(token,identity,{fetchImpl:sequence(reply(identity),reply(profile))});
  const next=await readVerifiedAccess(token,identity,{fetchImpl:sequence(reply(identity),reply({...profile,assigned_roles:[],effective_permissions:[]}))});
  assert.deepEqual(first.effective_permissions,['stix.object.read']); assert.deepEqual(next.effective_permissions,[]); assert.deepEqual(next.assigned_roles,[]);
});
test('foreign user retains its own organization and role',async()=>{
 const foreign={...identity,user_id:900000000442,organization_id:900000000441,email:'foreign@example.invalid'};
 const own={...profile,user_id:foreign.user_id,organization_id:foreign.organization_id,email:foreign.email,organization_name:'fixture org'};
 assert.deepEqual(await readVerifiedAccess(token,foreign,{fetchImpl:sequence(reply(foreign),reply(own))}),own);
});
