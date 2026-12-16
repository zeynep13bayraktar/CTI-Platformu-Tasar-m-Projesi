import test from 'node:test';import assert from 'node:assert/strict';
import {validateCatalog,loadCatalog} from '../src/api/taxiiCatalog.js';
const empty={totals:{collections:0,memberships:0},collections:[],memberships:[]};
const id='6ce4fc49-3f12-4d70-98c4-d2c1f44a7401',date='2026-12-15T00:00:00+00:00';
const positive={totals:{collections:1,memberships:1},collections:[{id,title:'Fixture',owner_organization_id:1,created_at:date,visible_memberships:1}],memberships:[{id:1,collection_id:id,collection_title:'Fixture',version_id:2,stix_id:'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7402',object_type:'identity',date_added:date}]};
test('empty catalog is real empty, not synthetic',()=>assert.deepEqual(validateCatalog(empty),empty));
test('positive metadata',()=>assert.deepEqual(validateCatalog(positive),positive));
for(const [label,mutate] of [['sensitive collection field',d=>d.collections[0].url='secret'],['payload',d=>d.memberships[0].payload={}],['wrong type',d=>d.memberships[0].object_type='malware'],['wrong link',d=>d.memberships[0].collection_title='other'],['wrong count',d=>d.totals.memberships=2]])test(label,()=>{const d=structuredClone(positive);mutate(d);assert.throws(()=>validateCatalog(d));});
test('GET and actor bearer, no fallback on failure',async()=>{const token='A'.repeat(43);const f=async(path,opts)=>{assert.equal(path,'/api/v1/data/taxii/catalog');assert.equal(opts.headers.Authorization,'Bearer '+token);assert.equal(opts.method,'GET');return new Response(JSON.stringify(empty),{headers:{'Content-Type':'application/json'}});};assert.deepEqual(await loadCatalog(token,{fetchImpl:f}),empty);await assert.rejects(loadCatalog(token,{fetchImpl:async()=>{throw Error('offline');}}));});
