import test from 'node:test';
import assert from 'node:assert/strict';
import { profileView } from '../src/data/profileView.js';
import { findLivePages } from '../src/data/liveWorkspaceSearch.js';
import { createNavigationAccess } from '../src/config/accessNavigation.js';
const identity={user_id:1,organization_id:1,email:'demo@example.invalid',authenticated:true};
const profile={...identity,organization_name:'els',assigned_roles:['Viewer'],effective_permissions:['stix.object.read'],secret:'hidden'};
const nav=(perms, state='reachable')=>createNavigationAccess(identity,{...profile,effective_permissions:perms},state).canNavigate;
test('verified profile is projected, with no extra fields or token',()=>{
 const v=profileView(identity,profile,'reachable'); assert.equal(v.kind,'verified'); assert.deepEqual(v.profile,{user_id:1,organization_id:1,email:identity.email,organization_name:'els',assigned_roles:['Viewer'],effective_permissions:['stix.object.read']});
 v.profile.assigned_roles.push('Other'); assert.deepEqual(profile.assigned_roles,['Viewer']);
});
test('demo, checking, unavailable and mismatched profile never return stale identity',()=>{
 assert.deepEqual(profileView(null,profile,'reachable'),{kind:'demo',profile:null});
 assert.deepEqual(profileView(identity,profile,'checking'),{kind:'checking',profile:null});
 for(const [p,s] of [[profile,'unavailable'],[{...profile,organization_id:2},'reachable'],[null,'reachable'],[{...profile,effective_permissions:['x','x']},'reachable']]) assert.deepEqual(profileView(identity,p,s),{kind:'unavailable',profile:null});
});
test('assigned role is not an effective permission; empty verified scope is valid',()=>{
 const p=profileView(identity,{...profile,assigned_roles:['Admin'],effective_permissions:[]},'reachable');assert.equal(p.kind,'verified');assert.deepEqual(p.profile.effective_permissions,[]);
});
test('module search uses Turkish labels and aliases; only safe page fields',()=>{
 assert.equal(findLivePages('SİSTEM SAGLIGI',nav(['stix.object.read']))[0].id,'health');
 assert.equal(findLivePages('profile',nav(['stix.object.read']))[0].id,'settings');
 assert.deepEqual(Object.keys(findLivePages('profile',nav(['stix.object.read']))[0]).sort(),['group','id','label']);
});
test('source and audit pages independently obey current permissions',()=>{
 assert.equal(findLivePages('audit',nav(['stix.object.read'])).length,0);
 assert.equal(findLivePages('audit',nav(['audit.read','stix.object.read']))[0].id,'audit');
 assert.equal(findLivePages('audit',nav(['audit.read','stix.object.read'],'checking')).length,0);
 assert.equal(findLivePages('veri kaynakları',nav(['source.document.read']))[0].id,'sources');
 assert.equal(findLivePages('veri kaynakları',nav(['stix.object.read'])).length,0);
});
test('no demo management records or identity search; malformed or empty query is empty',()=>{
 const allowed=()=>true;
 for(const q of ['analist@example.invalid','demo@example.invalid','', '   ', null, 'a'.repeat(201)]) assert.deepEqual(findLivePages(q,allowed),[]);
 assert.deepEqual(findLivePages('profile',null),[]);
});
