import test from 'node:test';import assert from 'node:assert/strict';import {sectionLabels,validateIAM} from '../src/api/iamSummary.js';
const fixture=(k='membership')=>({organization_id:1,...Object.fromEntries(Object.entries(sectionLabels).map(([s,v])=>[s,s===k?Object.fromEntries(Object.keys(v).map(x=>[x,0])):null]))});
test('each independent block',()=>{for(const k of Object.keys(sectionLabels))assert.deepEqual(validateIAM(fixture(k),1),fixture(k));});
test('wrong org',()=>assert.throws(()=>validateIAM(fixture(),2)));
test('unknown top fields',()=>assert.throws(()=>validateIAM({...fixture(),email:'test'},1)));
test('unknown nested fields',()=>{const d=fixture();d.membership.auth_subject='test';assert.throws(()=>validateIAM(d,1));});
test('bad counts',()=>{for(const n of [-1,true,1.5,2**53,'0',null]){const d=fixture();d.membership.primary_accounts=n;assert.throws(()=>validateIAM(d,1));}});
test('all denied',()=>assert.throws(()=>validateIAM(fixture('none'),1)));
test('inconsistent',()=>{const d=fixture();d.membership.active_primary_accounts=1;assert.throws(()=>validateIAM(d,1));});
